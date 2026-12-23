'use strict';
const { inspect } = require('../threat/engine');

/** Threat Detection Engine: SQLi / XSS / traversal / malformed payload inspection. */
module.exports = function threatDetection(config) {
  return (req, res, next) => {
    if (req.shield.ipList?.list_type === 'allow') {
      req.shield.results.threat = {
        score: 0,
        rulePoints: 0,
        riskScore: 0,
        flagged: false,
        matches: [],
      };
      return next();
    }
    req.shield.results.threat = inspect(req.shield, config);
    next();
  };
};
