'use strict';

const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');

class SqliteDatabase {
  constructor(file) {
    this.file = file;
    if (file !== ':memory:') fs.mkdirSync(path.dirname(file), { recursive: true });
    this.db = new Database(file);
    this.db.pragma('foreign_keys = ON');
    this.db.pragma('journal_mode = WAL');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS security_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        request_id TEXT,
        user_id TEXT,
        client_ip TEXT,
        method TEXT,
        route TEXT,
        action TEXT NOT NULL,
        rule_id TEXT,
        reasons TEXT NOT NULL DEFAULT '[]',
        http_status INTEGER,
        latency_ms REAL,
        auth_method TEXT,
        subject TEXT,
        threat_score INTEGER
      );
      CREATE UNIQUE INDEX IF NOT EXISTS security_events_request_id_idx
        ON security_events(request_id) WHERE request_id IS NOT NULL;
      CREATE INDEX IF NOT EXISTS security_events_user_timestamp_idx
        ON security_events(user_id, timestamp DESC);
      CREATE TABLE IF NOT EXISTS security_scans (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        target_url TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
        score INTEGER,
        findings TEXT NOT NULL DEFAULT '[]',
        error_message TEXT,
        created_at TEXT NOT NULL,
        started_at TEXT,
        completed_at TEXT
      );
      CREATE INDEX IF NOT EXISTS security_scans_user_created_idx
        ON security_scans(user_id, created_at DESC);
      CREATE TABLE IF NOT EXISTS security_scan_results (
        id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL REFERENCES security_scans(id) ON DELETE CASCADE,
        case_id TEXT NOT NULL,
        name TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN (
          'Passed', 'Failed', 'Vulnerability Detected', 'Not Tested', 'Error'
        )),
        severity TEXT,
        summary TEXT NOT NULL,
        evidence TEXT NOT NULL DEFAULT '{}',
        duration_ms INTEGER,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (scan_id, case_id)
      );
      CREATE INDEX IF NOT EXISTS security_scan_results_scan_idx
        ON security_scan_results(scan_id, case_id);
    `);
    this.insertEvent = this.db.prepare(`
      INSERT OR IGNORE INTO security_events
        (timestamp, request_id, user_id, client_ip, method, route, action, rule_id,
         reasons, http_status, latency_ms, auth_method, subject, threat_score)
      VALUES
        (@timestamp, @requestId, @userId, @ip, @method, @route, @action, @ruleId,
         @reasons, @httpStatus, @latencyMs, @authMethod, @subject, @threatScore)
    `);
  }

  saveEvent(event) {
    this.insertEvent.run({
      ...event,
      userId: event.userId || null,
      requestId: event.requestId || null,
      reasons: JSON.stringify(event.reasons || []),
    });
  }

  importAuditFile(file) {
    if (!file || !fs.existsSync(file)) return;
    const fd = fs.openSync(file, 'r');
    const buffer = Buffer.allocUnsafe(64 * 1024);
    let remaining = '';
    let imported = 0;
    const insertBatch = this.db.transaction((events) => {
      for (const event of events) {
        this.saveEvent({
          timestamp: event.timestamp || new Date().toISOString(),
          requestId: event.requestId || null,
          userId: event.userId || null,
          ip: event.ip || null,
          method: event.method || null,
          route: event.route || null,
          action: event.action || 'MONITOR',
          ruleId: event.ruleId || null,
          reasons: event.reasons || [],
          httpStatus: event.httpStatus ?? null,
          latencyMs: event.latencyMs ?? null,
          authMethod: event.authMethod || null,
          subject: event.subject || null,
          threatScore: event.threatScore ?? null,
        });
        imported += 1;
      }
    });
    try {
      let bytesRead;
      while ((bytesRead = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0) {
        const lines = (remaining + buffer.toString('utf8', 0, bytesRead)).split(/\r?\n/);
        remaining = lines.pop() || '';
        const parsed = [];
        for (const line of lines) {
          if (!line.trim()) continue;
          try { parsed.push(JSON.parse(line)); }
          catch { console.warn('[audit] skipping an invalid legacy audit record during SQLite import.'); }
        }
        if (parsed.length) insertBatch(parsed);
      }
      if (remaining.trim()) {
        try { insertBatch([JSON.parse(remaining)]); }
        catch { console.warn('[audit] skipping an invalid final legacy audit record during SQLite import.'); }
      }
    } finally {
      fs.closeSync(fd);
    }
    if (imported) console.log(`[audit] imported ${imported} legacy audit records into SQLite.`);
  }

  metrics(userId, now = Date.now()) {
    const since = new Date(now - 5 * 60 * 1000).toISOString();
    const totals = this.db.prepare(`
      SELECT COUNT(*) AS total,
        SUM(CASE WHEN action = 'ALLOW' THEN 1 ELSE 0 END) AS allowed,
        SUM(CASE WHEN action = 'BLOCK' THEN 1 ELSE 0 END) AS blocked,
        SUM(CASE WHEN action = 'THROTTLE' THEN 1 ELSE 0 END) AS throttled,
        COALESCE(AVG(latency_ms), 0) AS avgLatencyMs,
        SUM(CASE WHEN timestamp >= ? THEN 1 ELSE 0 END) AS recent
      FROM security_events WHERE user_id = ?
    `).get(since, String(userId));
    const topBlockedIps = this.db.prepare(`
      SELECT client_ip AS ip, COUNT(*) AS count
      FROM security_events
      WHERE user_id = ? AND action = 'BLOCK' AND client_ip IS NOT NULL
      GROUP BY client_ip ORDER BY count DESC, ip ASC LIMIT 10
    `).all(String(userId));
    return {
      total: Number(totals.total) || 0,
      allowed: Number(totals.allowed) || 0,
      blocked: Number(totals.blocked) || 0,
      throttled: Number(totals.throttled) || 0,
      avgLatencyMs: Number(totals.avgLatencyMs) || 0,
      recent: Number(totals.recent) || 0,
      topBlockedIps,
    };
  }

  attributeLegacyEvents(userId) {
    return this.db.prepare(`
      UPDATE security_events SET user_id = ?
      WHERE user_id IS NULL AND auth_method = 'jwt' AND subject = ?
    `).run(String(userId), String(userId)).changes;
  }

  listEvents(userId, { from, to, status, endpoint, limit = 100, offset = 0 } = {}) {
    const conditions = ['user_id = ?'];
    const values = [String(userId)];
    if (from) {
      conditions.push('timestamp >= ?');
      values.push(from.toISOString());
    }
    if (to) {
      conditions.push('timestamp <= ?');
      values.push(to.toISOString());
    }
    if (status) {
      conditions.push('action = ?');
      values.push(status);
    }
    if (endpoint) {
      conditions.push('LOWER(route) = LOWER(?)');
      values.push(endpoint);
    }
    const where = conditions.join(' AND ');
    const total = this.db.prepare(`SELECT COUNT(*) AS total FROM security_events WHERE ${where}`)
      .get(...values).total;
    const rows = this.db.prepare(`
      SELECT timestamp, request_id AS requestId, client_ip AS ip, method, route,
        action, rule_id AS ruleId, reasons, http_status AS httpStatus,
        latency_ms AS latencyMs, auth_method AS authMethod, subject,
        threat_score AS threatScore
      FROM security_events WHERE ${where}
      ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?
    `).all(...values, limit, offset);
    return {
      data: rows.map((row) => ({ ...row, reasons: JSON.parse(row.reasons || '[]') })),
      total: Number(total),
    };
  }

  getEvent(userId, requestId) {
    const row = this.db.prepare(`
      SELECT timestamp, request_id AS requestId, client_ip AS ip, method, route,
        action, rule_id AS ruleId, reasons, http_status AS httpStatus,
        latency_ms AS latencyMs, auth_method AS authMethod, subject,
        threat_score AS threatScore
      FROM security_events WHERE user_id = ? AND request_id = ? LIMIT 1
    `).get(String(userId), requestId);
    return row ? { ...row, reasons: JSON.parse(row.reasons || '[]') } : null;
  }

  close() {
    this.db.close();
  }
}

module.exports = { SqliteDatabase };
