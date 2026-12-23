'use strict';
const { decide } = require('../policy/decisionEngine');

const THROTTLE_FLAG_TTL_MS = 5 * 60 * 1000;
const BLOCK_FLAG_TTL_MS = 15 * 60 * 1000;

module.exports = function policyDecision(store, config = {}) {
  return async (req, res, next) => {
    const decision = decide(req.shield.results);
    if (decision.action === 'THROTTLE' && decision.ruleId !== 'RATE_LIMIT_EXCEEDED') {
      const serviceId = req.shield.serviceId || 'default';
      try {
        await store.setFlag(`throttle:${serviceId}:${req.shield.ip}`, THROTTLE_FLAG_TTL_MS, '1');
      } catch (error) {
        console.error('[policy] failed to persist throttle flag:', error.message);
      }
    }
    if (decision.action === 'BLOCK' && decision.riskScore >= 80 && !config.observeMode) {
      const serviceId = req.shield.serviceId || 'default';
      try {
        await store.setFlag(`block:${serviceId}:${req.shield.ip}`, BLOCK_FLAG_TTL_MS, 'RISK_SCORE_BLOCK');
      } catch (error) {
        console.error('[policy] failed to persist block flag:', error.message);
      }
    }
    req.shield.decision = decision;
    next();
  };
};
