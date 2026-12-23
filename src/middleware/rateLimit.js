'use strict';
const { fingerprint } = require('../utils');

const THROTTLED_CLIENT_WINDOW_MS = 60000;
const THROTTLED_CLIENT_MAX = 10;
const ENDPOINT_RATE_LIMIT_METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE']);

/** Rate Limiting Module: sliding-window counters per client IP and per presented credential. */
module.exports = function rateLimit(config, store) {
  return async (req, res, next) => {
    const s = req.shield;
    if (s.ipList?.list_type === 'block') {
      s.results.rateLimit = { exceeded: false, skipped: true };
      return next();
    }
    const { windowMs, ipMax, keyMax, endpointMax } = config.rateLimit;
    try {
      const ip = await store.slidingHit(`rl:ip:${s.ip}`, windowMs, ipMax);
      const cred = s.apiKey || s.bearerToken;
      const key = cred ? await store.slidingHit(`rl:key:${fingerprint(cred)}`, windowMs, keyMax) : null;
      const serviceId = s.serviceId || 'default';
      const endpoint = ENDPOINT_RATE_LIMIT_METHODS.has(String(s.method).toUpperCase())
        && /^\/api\/v1(?:\/|$)/.test(s.path)
        ? await store.slidingHit(
          `rl:endpoint:${s.ip}:${fingerprint(`${serviceId}:${s.path}`)}`,
          windowMs,
          endpointMax
        )
        : null;
      const throttleFlag = await store.getFlag(`throttle:${serviceId}:${s.ip}`);
      const throttledClient = throttleFlag && throttleFlag.value === '1'
        ? await store.slidingHit(`rl:throttle:${serviceId}:${s.ip}`, THROTTLED_CLIENT_WINDOW_MS, THROTTLED_CLIENT_MAX)
        : null;
      s.results.rateLimit = {
        exceeded: !ip.allowed
          || (key !== null && !key.allowed)
          || (endpoint !== null && !endpoint.allowed)
          || (throttledClient !== null && !throttledClient.allowed),
        retryAfterMs: Math.max(
          ip.retryAfterMs,
          key ? key.retryAfterMs : 0,
          endpoint ? endpoint.retryAfterMs : 0,
          throttledClient ? throttledClient.retryAfterMs : 0
        ),
        ipCount: ip.count,
        keyCount: key ? key.count : null,
        endpointCount: endpoint ? endpoint.count : null,
        endpointExceeded: endpoint !== null && !endpoint.allowed,
        throttledClientCount: throttledClient ? throttledClient.count : null,
      };
    } catch (e) {
      // Fail open: a Redis outage must not take the protected API offline.
      console.error('[rate-limit] store error, failing open:', e.message);
      s.results.rateLimit = { exceeded: false, error: e.message };
    }
    next();
  };
};
