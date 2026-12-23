'use strict';

const express = require('express');
const path = require('path');
const { loadSecurityTestResults } = require('./testResults');

function installDashboard(app, config, audit, pool, dashboardAuth) {
  if (!config.dashboardEnabled) return;

  function identity(req) {
    return dashboardAuth.getSession(req);
  }

  function protect(requiredRole = 'admin') {
    return async (req, res, next) => {
      try {
        const current = await identity(req);
        if (current && (current.role === 'owner' || current.role === 'admin' || current.role === requiredRole)) {
          req.dashboardUser = current;
          return next();
        }
        return res.status(401).json({
          error: 'unauthorized',
          message: requiredRole === 'admin'
            ? 'Dashboard administrator login is required.'
            : 'An authenticated dashboard session is required.',
        });
      } catch (error) {
        console.error('[dashboard] authentication check failed:', error.code || error.name || 'unknown');
        return res.status(503).json({
          error: 'authentication_unavailable',
          message: 'Dashboard authentication is temporarily unavailable.',
        });
      }
    };
  }

  app.use('/dashboard/assets', express.static(path.join(__dirname, '..', 'dashboard', 'dist', 'assets')));
  app.use('/assets', express.static(path.join(__dirname, '..', 'dashboard', 'dist', 'assets')));
  const adminPages = new Set(['/rules', '/policies', '/ip-lists', '/services', '/users', '/audit', '/tests', '/api-request-tester', '/admin']);
  const dashboardPages = [
    '/', '/dashboard', '/dashboard/', '/login', '/signup', '/traffic', '/threats', '/scans',
    '/rules', '/policies', '/ip-lists', '/services', '/users', '/audit', '/api-request-tester',
    '/tests', '/admin',
  ];
  app.get(dashboardPages, async (req, res) => {
    if (!['/login', '/signup'].includes(req.path)) {
      const current = await identity(req);
      if (!current) return res.redirect(302, '/login');
      if (adminPages.has(req.path) && current.role !== 'admin' && current.role !== 'owner') {
        return res.status(403).type('text').send('Administrator access required.');
      }
    }
    return res.sendFile(path.join(__dirname, '..', 'dashboard', 'dist', 'index.html'));
  });

  async function metricsFromPostgres(sinceMs = null) {
    if (!pool) return null;
    const hasSince = sinceMs != null && Number.isFinite(Number(sinceMs));
    const sinceIso = hasSince ? new Date(Number(sinceMs)).toISOString() : null;
    const { rows } = hasSince
      ? await pool.query(`
        SELECT
          COUNT(*)::int AS total,
          COUNT(*) FILTER (WHERE action = 'ALLOW')::int AS allowed,
          COUNT(*) FILTER (WHERE action = 'BLOCK')::int AS blocked,
          COUNT(*) FILTER (WHERE action = 'THROTTLE')::int AS throttled,
          COALESCE(AVG(latency_ms), 0)::float AS "avgLatencyMs",
          COUNT(*) FILTER (WHERE timestamp >= GREATEST($1::timestamptz, NOW() - INTERVAL '5 minutes'))::int AS recent
        FROM security_events
        WHERE timestamp >= GREATEST($1::timestamptz, NOW() - INTERVAL '24 hours')
      `, [sinceIso])
      : await pool.query(`
        SELECT
          COUNT(*)::int AS total,
          COUNT(*) FILTER (WHERE action = 'ALLOW')::int AS allowed,
          COUNT(*) FILTER (WHERE action = 'BLOCK')::int AS blocked,
          COUNT(*) FILTER (WHERE action = 'THROTTLE')::int AS throttled,
          COALESCE(AVG(latency_ms), 0)::float AS "avgLatencyMs",
          COUNT(*) FILTER (WHERE timestamp >= NOW() - INTERVAL '5 minutes')::int AS recent
        FROM security_events
        WHERE timestamp >= NOW() - INTERVAL '24 hours'
      `);
    const { rows: topBlockedIps } = hasSince
      ? await pool.query(`
        SELECT client_ip AS ip, COUNT(*)::int AS count
        FROM security_events
        WHERE action = 'BLOCK' AND client_ip IS NOT NULL
          AND timestamp >= GREATEST($1::timestamptz, NOW() - INTERVAL '24 hours')
        GROUP BY client_ip ORDER BY count DESC, ip ASC LIMIT 10
      `, [sinceIso])
      : await pool.query(`
        SELECT client_ip AS ip, COUNT(*)::int AS count
        FROM security_events
        WHERE action = 'BLOCK' AND client_ip IS NOT NULL
          AND timestamp >= NOW() - INTERVAL '24 hours'
        GROUP BY client_ip ORDER BY count DESC, ip ASC LIMIT 10
      `);
    return { ...rows[0], topBlockedIps };
  }

  app.get('/shield/api/metrics', protect('analyst'), async (req, res) => {
    try {
      const sinceMs = req.dashboardUser?.loginAt ?? null;
      const db = await metricsFromPostgres(sinceMs);
      if (db) return res.json({ ...db, source: 'postgresql' });
      const topBlockedIps = new Map();
      const cutoff = sinceMs != null
        ? Math.max(Date.now() - 24 * 60 * 60_000, Number(sinceMs))
        : Date.now() - 24 * 60 * 60_000;
      for (const event of audit.recent(10_000)) {
        const ts = Date.parse(event.timestamp);
        if (event.action !== 'BLOCK' || !event.ip || !Number.isFinite(ts) || ts < cutoff) continue;
        topBlockedIps.set(event.ip, (topBlockedIps.get(event.ip) || 0) + 1);
      }
      const blockedIps = [...topBlockedIps.entries()]
        .map(([ip, count]) => ({ ip, count }))
        .sort((left, right) => right.count - left.count || left.ip.localeCompare(right.ip))
        .slice(0, 10);
      res.json({ ...audit.metrics(Date.now(), sinceMs), topBlockedIps: blockedIps, source: 'memory' });
    } catch (e) {
      res.status(503).json({ error: 'telemetry_unavailable', message: e.message });
    }
  });

  app.get('/shield/api/events', protect('analyst'), async (req, res) => {
    const page = req.query.page === undefined ? 1 : Number(req.query.page);
    const limit = req.query.limit === undefined ? 100 : Number(req.query.limit);
    if (!Number.isInteger(page) || page < 1 || !Number.isInteger(limit) || limit < 1 || limit > 100) {
      return res.status(400).json({ error: 'invalid_pagination', message: 'Page must be positive and limit must be between 1 and 100.' });
    }
    const from = req.query.from ? new Date(String(req.query.from)) : null;
    const to = req.query.to ? new Date(String(req.query.to)) : null;
    if (to && /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.to))) {
      to.setUTCHours(23, 59, 59, 999);
    }
    if ((from && !Number.isFinite(from.getTime())) || (to && !Number.isFinite(to.getTime()))
      || (from && to && from > to)) {
      return res.status(400).json({ error: 'invalid_date_filter', message: 'Enter a valid start and end date.' });
    }
    const statusMap = {
      allow: 'ALLOW', allowed: 'ALLOW',
      block: 'BLOCK', blocked: 'BLOCK',
      throttle: 'THROTTLE', throttled: 'THROTTLE',
      monitor: 'MONITOR',
    };
    const status = req.query.status ? statusMap[String(req.query.status).toLowerCase()] : null;
    if (req.query.status && !status) {
      return res.status(400).json({ error: 'invalid_status', message: 'Choose Allowed, Throttled, Blocked, or Monitor.' });
    }
    const endpoint = typeof req.query.endpoint === 'string' ? req.query.endpoint.trim() : '';
    if (endpoint.length > 512) {
      return res.status(400).json({ error: 'invalid_endpoint', message: 'Endpoint filter is too long.' });
    }
    const sinceMs = req.dashboardUser?.loginAt ?? null;
    if (pool) {
      try {
        const conditions = [];
        const values = [];
        const add = (sql, value) => {
          values.push(value);
          conditions.push(sql.replace('?', `$${values.length}`));
        };
        if (sinceMs != null) add('timestamp >= ?', new Date(Number(sinceMs)).toISOString());
        if (from) add('timestamp >= ?', from.toISOString());
        if (to) add('timestamp <= ?', to.toISOString());
        if (status) add('action = ?', status);
        if (endpoint) add('LOWER(route) = LOWER(?)', endpoint);
        const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
        const count = await pool.query(`SELECT COUNT(*)::int AS total FROM security_events ${where}`, values);
        const pageValues = [...values, limit, (page - 1) * limit];
        const result = await pool.query(
          `SELECT timestamp, request_id AS "requestId", client_ip AS ip, method, route,
                  action, rule_id AS "ruleId", reasons, http_status AS "httpStatus",
                  latency_ms AS "latencyMs", auth_method AS "authMethod", subject,
                  threat_score AS "threatScore"
           FROM security_events ${where} ORDER BY timestamp DESC, id DESC
           LIMIT $${pageValues.length - 1} OFFSET $${pageValues.length}`,
          pageValues
        );
        return res.json({
          success: true,
          data: result.rows,
          meta: { page, limit, total: count.rows[0].total },
        });
      } catch (e) {
        return res.status(503).json({ error: 'telemetry_unavailable', message: e.message });
      }
    }
    const events = audit.recent(10_000).reverse().filter((event) => {
      const timestamp = new Date(event.timestamp).getTime();
      if (sinceMs != null && (!Number.isFinite(timestamp) || timestamp < Number(sinceMs))) return false;
      if (from && timestamp < from.getTime()) return false;
      if (to && timestamp > to.getTime()) return false;
      if (status && event.action !== status) return false;
      if (endpoint && String(event.route || '').toLowerCase() !== endpoint.toLowerCase()) return false;
      return true;
    });
    const offset = (page - 1) * limit;
    return res.json({
      success: true,
      data: events.slice(offset, offset + limit),
      meta: { page, limit, total: events.length },
    });
  });

  app.get('/shield/api/events/:requestId', protect('analyst'), async (req, res) => {
    const requestId = req.params.requestId;
    if (!/^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/i.test(requestId)) {
      return res.status(400).json({ error: 'invalid_request_id', message: 'A valid request ID is required.' });
    }

    const sinceMs = req.dashboardUser?.loginAt ?? null;
    const event = audit.find(requestId);
    if (event) {
      if (sinceMs != null && Date.parse(event.timestamp) < Number(sinceMs)) {
        return res.status(404).json({ error: 'event_not_found', message: 'No security event was found for this request.' });
      }
      return res.json(event);
    }
    if (!pool) {
      return res.status(404).json({ error: 'event_not_found', message: 'No security event was found for this request.' });
    }

    try {
      const { rows } = sinceMs != null
        ? await pool.query(
          `SELECT timestamp, request_id AS "requestId", client_ip AS ip, method, route,
                  action, rule_id AS "ruleId", reasons, http_status AS "httpStatus",
                  latency_ms AS "latencyMs", auth_method AS "authMethod", subject,
                  threat_score AS "threatScore"
           FROM security_events WHERE request_id = $1 AND timestamp >= $2 LIMIT 1`,
          [requestId, new Date(Number(sinceMs)).toISOString()]
        )
        : await pool.query(
          `SELECT timestamp, request_id AS "requestId", client_ip AS ip, method, route,
                  action, rule_id AS "ruleId", reasons, http_status AS "httpStatus",
                  latency_ms AS "latencyMs", auth_method AS "authMethod", subject,
                  threat_score AS "threatScore"
           FROM security_events WHERE request_id = $1 LIMIT 1`,
          [requestId]
        );
      if (rows.length) return res.json(rows[0]);
      return res.status(404).json({ error: 'event_not_found', message: 'No security event was found for this request.' });
    } catch (e) {
      return res.status(503).json({ error: 'telemetry_unavailable', message: e.message });
    }
  });

  app.get('/shield/api/stream', protect('analyst'), (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();
    const sinceMs = req.dashboardUser?.loginAt ?? null;
    const send = (event) => {
      if (sinceMs != null && Date.parse(event.timestamp) < Number(sinceMs)) return;
      res.write(`data: ${JSON.stringify(event)}\n\n`);
    };
    audit.on('event', send);
    req.on('close', () => audit.off('event', send));
  });

  app.get('/shield/api/test-results', protect('admin'), (req, res) => {
    try {
      res.json(loadSecurityTestResults());
    } catch (e) {
      res.status(500).json({ error: 'test_results_unavailable', message: e.message });
    }
  });
}

module.exports = { installDashboard };
