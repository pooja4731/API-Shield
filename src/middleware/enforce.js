'use strict';
const { forward } = require('../proxy/forward');

const BODY = {
  400: { error: 'bad_request', message: 'Malformed JSON request body.' },
  401: { error: 'unauthorized', message: 'Valid authentication credentials are required.' },
  403: { error: 'forbidden', message: 'Request blocked by API Shield.' },
  429: { error: 'too_many_requests', message: 'Rate limit exceeded. Slow down and retry later.' },
};

/** Executes the decision: ALLOW/MONITOR forward; BLOCK/THROTTLE answer 403/429. Always audits. */
module.exports = function enforce({ config, monitor, audit }) {
  return (req, res) => {
    const s = req.shield;
    const d = s.decision;
    const auth = s.results.auth || {};
    const detectedRules = Array.isArray(s.results.threat?.matches)
      ? s.results.threat.matches.map((match) => match.ruleId).filter((ruleId) => typeof ruleId === 'string')
      : [];

    res.on('finish', () => {
      const reasons = [...new Set([
        ...(d.reasons || []),
        ...detectedRules,
        ...(s.results.ipList?.ruleId ? [s.results.ipList.ruleId] : []),
      ])];
      monitor.recordOutcome(s, d.action, res.statusCode);
      audit.log({
        timestamp: s.timestamp,
        requestId: s.requestId,
        ip: s.ip,
        method: s.method,
        route: s.path,
        action: d.action,
        ruleId: d.ruleId,
        reasons,
        httpStatus: res.statusCode,
        latencyMs: Number(process.hrtime.bigint() - s.startedAt) / 1e6,
        authMethod: auth.method || null,
        subject: auth.subject || null,
        userId: req.workspaceUserId || null,
        threatScore: d.riskScore ?? (s.results.threat ? s.results.threat.score : 0),
      });
    });

    if (d.action === 'ALLOW' || d.action === 'MONITOR'
      || (config.observeMode && d.ruleId !== 'IP_BLOCK_LIST')) {
      return forward(config, req, res, (status) => {
        monitor.observeResponse(s, status).catch((e) => console.error('[behavior] record failed:', e.message));
      });
    }

    // Rejected credentials feed brute-force tracking (skip when already banned or only insufficient scope).
    if (auth.required && !auth.valid && auth.reason !== 'INSUFFICIENT_SCOPE' && d.ruleId !== 'BEHAVIOR_IP_BANNED') {
      monitor.recordAuthFailure(s.ip).catch((e) => console.error('[behavior] record failed:', e.message));
    }
    if (d.action === 'THROTTLE') res.set('Retry-After', String(d.retryAfterSec));
    res.status(d.status).json({ ...BODY[d.status], requestId: s.requestId });
  };
};
