'use strict';
const jwt = require('jsonwebtoken');

const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function isPublic(path, publicPaths) {
  return publicPaths.some((p) => path === p || path.startsWith(p.endsWith('/') ? p : p + '/'));
}

function hasScope(scopes, method) {
  if (scopes.includes('admin')) return true;
  if (READ_METHODS.has(method)) return scopes.includes('read') || scopes.includes('write');
  return scopes.includes('write');
}

function checkJwt(token, secret) {
  if (!secret) return { valid: false, reason: 'JWT_NOT_CONFIGURED' };
  try {
    const p = jwt.verify(token, secret, { algorithms: ['HS256'] });
    const scopes = Array.isArray(p.scope) ? p.scope : String(p.scope || '').split(/\s+/).filter(Boolean);
    return {
      valid: true,
      subject: p.sub || 'jwt-user',
      scopes,
      role: p.role || null,
      userEmail: typeof p.email === 'string' ? p.email : null,
      adminSession: p.adminSession === true,
      dashboardSession: p.dashboardSession === true,
      sessionVersion: p.sessionVersion,
      loginAt: Number.isFinite(Number(p.loginAt)) ? Number(p.loginAt) : null,
    };
  } catch (e) {
    return { valid: false, reason: e.name === 'TokenExpiredError' ? 'TOKEN_EXPIRED' : 'INVALID_TOKEN' };
  }
}

/** Auth / Key Validator: API key (x-api-key) or Bearer JWT, plus read/write scope check. */
module.exports = function authenticate(config, keyStore, adminUsers, dashboardAccounts) {
  return async (req, res, next) => {
    const s = req.shield;
    if (isPublic(s.path, config.publicPaths)) {
      s.results.auth = { required: false, valid: true, method: 'none', scopes: [] };
      return next();
    }
    let result;
    let method;
    try {
      if (s.apiKey) {
        method = 'api-key';
        await keyStore.ready;
        result = keyStore.verify(s.apiKey);
      } else if (s.bearerToken) {
        method = 'jwt';
        result = checkJwt(s.bearerToken, config.jwtSecret);
        if (result.valid && (result.dashboardSession || result.adminSession) && dashboardAccounts) {
          const account = result.dashboardSession
            ? await dashboardAccounts.getById(String(result.subject))
            : null;
          if (!account || !account.active || !account.verified
            || Number(account.sessionVersion || 0) !== Number(result.sessionVersion || 0)) {
            result = { valid: false, reason: 'ADMIN_SESSION_INVALID', subject: result.subject };
          }
        } else if (result.valid && result.userEmail && adminUsers) {
          const user = await adminUsers.getById(String(result.subject));
          if (!user || !user.active || user.email.toLowerCase() !== result.userEmail.trim().toLowerCase()) {
            result = { valid: false, reason: 'USER_INACTIVE', subject: result.subject };
          }
        }
      } else {
        method = 'none';
        result = { valid: false, reason: 'MISSING_CREDENTIALS' };
      }

      const authenticated = result.valid;
      if (result.valid && !hasScope(result.scopes, s.method)) {
        result = {
          valid: false,
          reason: 'INSUFFICIENT_SCOPE',
          subject: result.subject,
          role: result.role,
          authenticated: true,
        };
      }
      s.results.auth = { required: true, method, authenticated, ...result };
      return next();
    } catch (error) {
      console.error('[auth] credential store unavailable:', error.message);
      return res.status(503).json({
        error: 'authentication_unavailable',
        message: 'Authentication could not be verified.',
      });
    }
  };
};
