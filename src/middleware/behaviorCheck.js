'use strict';

/** Reads the IP/Behavior Monitor state (is this IP already flagged high-risk?). */
module.exports = function behaviorCheck(monitor) {
  return async (req, res, next) => {
    if (req.shield.ipList?.list_type === 'allow') {
      req.shield.results.behavior = {
        banned: false,
        score: 0,
        historyWindows: 0,
        skipped: true,
      };
      return next();
    }
    if (!monitor.isStoreAvailable()) {
      req.shield.results.behavior = {
        banned: false,
        score: 0,
        historyWindows: 0,
        skipped: true,
      };
      return next();
    }

    try {
      const ban = await monitor.check(req.shield.ip, req.shield.serviceId);
      const baseline = monitor.assess(req.shield);
      req.shield.results.behavior = {
        ...ban,
        ...baseline,
      };
    } catch (e) {
      console.error('[behavior] store error, failing open:', e.message);
      req.shield.results.behavior = {
        banned: false,
        score: 0,
        historyWindows: 0,
        skipped: true,
        error: e.message,
      };
    }
    next();
  };
};
