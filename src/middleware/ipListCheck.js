'use strict';
const { ipMatchesCidr } = require('../utils');

function isActive(entry, now) {
  const expiresAt = entry.expires_at || entry.expiresAt;
  if (!expiresAt) return true;
  const timestamp = Date.parse(expiresAt);
  return Number.isFinite(timestamp) && timestamp > now;
}

module.exports = function ipListCheck(management) {
  return async (req, res, next) => {
    try {
      const entries = await management.listIpLists();
      const now = Date.now();
      const matches = entries.filter((entry) => (
        isActive(entry, now)
        && ipMatchesCidr(req.shield.ip, entry.ip_or_cidr)
      ));
      const block = matches.find((entry) => String(entry.list_type).toLowerCase() === 'block');
      if (block) {
        req.shield.ipList = { list_type: 'block', id: block.id };
        return next();
      }

      const allow = matches.find((entry) => String(entry.list_type).toLowerCase() === 'allow');
      if (allow) {
        req.shield.ipList = { list_type: 'allow', id: allow.id };
        req.shield.results.ipList = { action: 'ALLOW', ruleId: 'IP_ALLOW_LIST' };
      }
      return next();
    } catch (error) {
      console.error('[ip-list] lookup failed:', error.message);
      return res.status(503).json({
        error: 'ip_list_unavailable',
        message: 'IP-list policy is unavailable.',
        requestId: req.shield.requestId,
      });
    }
  };
};
