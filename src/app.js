'use strict';
const express = require('express');
const { loadConfig } = require('./config');
const { createStore } = require('./services/store');
const { KeyStore } = require('./services/keyStore');
const { AuditLogger } = require('./services/auditLogger');
const { BehaviorMonitor } = require('./services/behaviorMonitor');
const preprocess = require('./middleware/preprocess');
const rateLimit = require('./middleware/rateLimit');
const authenticate = require('./middleware/authenticate');
const ipListCheck = require('./middleware/ipListCheck');
const threatDetection = require('./middleware/threatDetection');
const behaviorCheck = require('./middleware/behaviorCheck');
const policyDecision = require('./middleware/policyDecision');
const enforce = require('./middleware/enforce');
const { createPostgres, initializePostgres } = require('./services/postgres');
const { SqliteDatabase } = require('./services/sqliteDatabase');
const { installDashboard } = require('./dashboard');
const { createDashboardAuth } = require('./middleware/dashboardAuth');
const { DashboardAccountStore } = require('./services/dashboardAccountStore');
const { ScanStore } = require('./services/scanStore');
const { installScanRoutes } = require('./routes/scanRoutes');
const { AdminUserStore } = require('./services/adminUserStore');
const { ManagementStore } = require('./services/managementStore');
const { AdminAuditLogger } = require('./services/adminAuditLogger');
const { readCookie } = require('./utils');
const { RULES } = require('./threat/rules');
const { validateUpstreamUrl } = require('./security/upstreamUrl');

function validationError(res, message) {
  return res.status(400).json({ success: false, error: 'VALIDATION_ERROR', message });
}

function isAdminManagementRequest(method, pathname) {
  if (/^\/api\/v1\/users\/[^/]+$/.test(pathname)) return ['PATCH', 'DELETE'].includes(method);
  return /^\/api\/v1\/(?:services(?:\/[^/]+(?:\/(?:keys|policy))?)?|keys\/[^/]+|rules(?:\/[^/]+)?|ip-lists(?:\/[^/]+)?|users|audit-logs)$/.test(pathname);
}

function isPhaseAMutation(method, pathname) {
  return (
    (method === 'DELETE' && /^\/api\/v1\/(?:services|ip-lists|rules|keys)\/[^/]+$/.test(pathname))
    || (method === 'POST' && pathname === '/api/v1/users')
    || (method === 'PATCH' && /^\/api\/v1\/(?:users|keys)\/[^/]+$/.test(pathname))
    || (method === 'DELETE' && /^\/api\/v1\/users\/[^/]+$/.test(pathname))
  );
}

function shouldProxyUsersRequest(method, pathname, auth) {
  if (method !== 'GET' || pathname !== '/api/v1/users') return false;
  if (auth.method !== 'api-key' && auth.method !== 'jwt') return false;
  if (auth.scopes && auth.scopes.includes('admin')) return false;
  return auth.role !== 'analyst';
}

function listResponse(req, res, items) {
  const page = req.query.page === undefined ? 1 : Number(req.query.page);
  const limit = req.query.limit === undefined ? 25 : Number(req.query.limit);
  if (!Number.isInteger(page) || page < 1 || !Number.isInteger(limit) || limit < 1 || limit > 100) {
    return validationError(res, 'Page must be positive and limit must be between 1 and 100.');
  }
  const offset = (page - 1) * limit;
  return res.json({
    success: true,
    data: items.slice(offset, offset + limit),
    meta: { page, limit, total: items.length },
  });
}

function safeConfiguredUpstream(value) {
  try {
    const url = new URL(value);
    url.username = '';
    url.password = '';
    url.search = '';
    url.hash = '';
    return url.toString();
  } catch {
    return null;
  }
}

function validEntityId(id) {
  return typeof id === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(id);
}

function publicService(record) {
  return {
    id: record.id,
    name: record.name,
    slug: record.slug,
    mode: record.mode,
    active: record.active !== false && record.is_active !== false,
  };
}

function publicRule(record) {
  return {
    id: record.id,
    name: record.name,
    category: record.category,
    target: record.target,
    severity: record.severity,
    points: record.points,
    is_enabled: record.is_enabled !== false,
  };
}

function publicIpList(record) {
  return {
    id: record.id,
    ip_or_cidr: record.ip_or_cidr,
    list_type: record.list_type,
  };
}

function publicKey(record) {
  return {
    id: record.id,
    name: record.name || record.label || 'API key',
    active: record.active !== false && !record.revoked_at,
    revoked_at: record.revoked_at || null,
  };
}

function publicUser(record) {
  return {
    id: String(record.id),
    email: record.email,
    name: record.name,
    active: record.active !== false,
    role: record.role || 'member',
    verified: record.verified === true,
    createdAt: record.createdAt || null,
  };
}

function managementError(res, error) {
  if (error.code === 'INVALID_STATE' || error.code === 'LAST_ACTIVE_ADMIN') {
    return res.status(400).json({ success: false, error: error.code, message: error.message });
  }
  console.error('[management] mutation failed:', error.message);
  return res.status(503).json({
    success: false,
    error: 'MANAGEMENT_STORE_UNAVAILABLE',
    message: 'The management change could not be completed.',
  });
}

/**
 * Builds the API Shield gateway. Pipeline order mirrors the workflow flowchart:
 * pre-processing -> rate limit -> authentication -> threat detection -> behavior state
 * -> policy decision -> enforce (forward / block / throttle) -> audit log.
 */
function createApp(options = {}) {
  const { emailSender, emailValidator, otpGenerator, scanResolver, ...overrides } = options;
  const config = loadConfig(overrides);
  const store = createStore(config.redisUrl, config.keyPrefix);
  const pool = createPostgres(config.databaseUrl);
  const localDatabase = pool ? null : new SqliteDatabase(config.localDatabaseFile);
  const postgresReady = pool ? initializePostgres(pool) : Promise.resolve();
  if (pool) postgresReady.catch((e) => console.error('[postgres] schema initialization failed:', e.message));
  const defaultService = {
    id: 'default',
    name: 'Default upstream',
    slug: 'default',
    upstream_url: safeConfiguredUpstream(config.backendUrl),
    mode: config.observeMode ? 'observe' : 'enforce',
    is_active: true,
    active: true,
  };
  const keyStore = new KeyStore({
    file: config.apiKeysFile,
    keys: config.apiKeys,
    pool,
    ready: postgresReady,
  });
  const audit = new AuditLogger(config.auditLogFile, 500, pool, postgresReady, localDatabase);
  const adminAudit = new AdminAuditLogger({
    file: config.auditLogFile ? `${config.auditLogFile}.admin.jsonl` : null,
    pool,
    ready: postgresReady,
  });
  const monitor = new BehaviorMonitor(config, store);
  const adminUsers = new AdminUserStore({ file: config.adminUsersFile, pool, ready: postgresReady });
  const dashboardAccounts = new DashboardAccountStore({
    file: config.dashboardAccountsFile,
    pool,
    ready: postgresReady,
  });
  const scanStore = new ScanStore({
    file: config.scanDataFile,
    pool,
    db: localDatabase,
    ready: postgresReady,
  });
  const dashboardAuth = createDashboardAuth(config, dashboardAccounts, {
    emailSender,
    emailValidator,
    otpGenerator,
  });
  const cleanupTimer = setInterval(() => {
    dashboardAccounts.cleanupUnverified().catch((error) => {
      console.error('[auth] Unverified account cleanup failed:', error.message);
    });
  }, 60 * 60 * 1000);
  cleanupTimer.unref();
  dashboardAccounts.cleanupUnverified().catch((error) => {
    console.error('[auth] Unverified account cleanup failed:', error.message);
  });
  const management = new ManagementStore({
    file: config.managementDataFile,
    pool,
    ready: postgresReady,
    defaultService,
  });

  const app = express();
  const enforceRequest = enforce({ config, monitor, audit });
  app.disable('x-powered-by');
  installDashboard(app, config, audit, pool, dashboardAuth);
  const authRoute = (handler) => async (req, res) => {
    try {
      return await handler(req, res);
    } catch (error) {
      console.error('[auth] request failed:', error.code || error.name || 'unknown');
      return res.status(503).json({
        error: 'auth_unavailable',
        message: 'Authentication is temporarily unavailable. Please try again.',
      });
    }
  };
  app.post('/shield/api/signup', express.json({ limit: '16kb' }), authRoute(dashboardAuth.signup));
  app.post('/shield/api/verify-email', express.json({ limit: '16kb' }), authRoute(dashboardAuth.verifyEmail));
  app.post('/shield/api/resend-verification', express.json({ limit: '16kb' }), authRoute(dashboardAuth.resendVerification));
  app.post('/shield/api/login', express.json({ limit: '16kb' }), authRoute(dashboardAuth.login));
  app.post('/shield/api/forgot-password', express.json({ limit: '16kb' }), authRoute(dashboardAuth.forgotPassword));
  app.post('/shield/api/reset-password', express.json({ limit: '16kb' }), authRoute(dashboardAuth.resetPassword));
  app.post('/shield/api/change-password', express.json({ limit: '16kb' }), authRoute(dashboardAuth.changePassword));
  app.post('/shield/api/logout', dashboardAuth.logout);
  app.get('/shield/api/me', authRoute(dashboardAuth.me));
  installScanRoutes(app, {
    config,
    dashboardAuth,
    scanStore,
    resolveAll: scanResolver,
  });
  app.all(['/auth/google', '/auth/google/callback'], (req, res) => res.status(404).json({ error: 'not_found' }));
  app.get('/health', (req, res) => res.json({
    status: 'ok',
    redis: config.redisUrl ? 'configured' : 'memory',
    postgres: pool ? 'configured' : 'disabled',
  }));
  app.use(express.raw({ type: () => true, limit: config.maxBodyBytes })); // keep raw bytes for inspection + forwarding
  app.use(preprocess(config, defaultService.id));
  app.use(ipListCheck(management));
  app.use(rateLimit(config, store));
  app.use(authenticate(config, keyStore, adminUsers, dashboardAccounts));
  app.use(async (req, res, next) => {
    const auth = req.shield.results.auth || {};
    if (auth.valid && auth.dashboardSession) {
      req.workspaceUserId = String(auth.subject);
      return next();
    }
    if (!readCookie(req, 'api_shield_session')) return next();
    try {
      const session = await dashboardAuth.getSession(req);
      if (session) req.workspaceUserId = session.id;
      return next();
    } catch (error) {
      console.error('[audit] dashboard workspace attribution failed:', error.code || error.name || 'unknown');
      return next();
    }
  });
  app.use((req, res, next) => {
    if (req.shield.ipList?.list_type !== 'block') return next();
    req.shield.results.ipList = { action: 'BLOCK', ruleId: 'IP_BLOCK_LIST' };
    req.shield.decision = {
      action: 'BLOCK',
      status: 403,
      ruleId: 'IP_BLOCK_LIST',
      reasons: ['IP_BLOCK_LIST'],
      retryAfterSec: 0,
      riskScore: 0,
    };
    return enforceRequest(req, res);
  });
  app.use((req, res, next) => {
    if (!isAdminManagementRequest(req.method, req.shield.path)) return next();
    const auth = req.shield.results.auth || {};
    if (shouldProxyUsersRequest(req.method, req.shield.path, auth)) return next();
    if (auth.valid && Array.isArray(auth.scopes) && auth.scopes.includes('admin')) return next();
    if (isPhaseAMutation(req.method, req.shield.path) && !auth.valid && !auth.authenticated) {
      return res.status(401).json({ error: 'unauthorized', message: 'Administrator credentials are required.' });
    }
    return res.status(auth.authenticated ? 403 : 401).json({
      error: auth.authenticated ? 'forbidden' : 'unauthorized',
      message: 'Administrator credentials are required.',
    });
  });

  app.get('/api/v1/services', async (req, res) => {
    try { return listResponse(req, res, await management.listServices()); }
    catch (error) { return managementError(res, error); }
  });
  app.get('/api/v1/services/:serviceId/keys', async (req, res) => {
    try {
      const services = await management.listServices();
      if (!services.some((service) => service.id === req.params.serviceId)) {
        return res.status(404).json({ success: false, error: 'NOT_FOUND', message: 'Service not found.' });
      }
      await keyStore.ready;
      const keys = keyStore.list().filter((key) => !key.serviceId || key.serviceId === defaultService.id);
      return listResponse(req, res, keys);
    } catch (error) {
      return managementError(res, error);
    }
  });
  app.get('/api/v1/services/:serviceId/policy', async (req, res) => {
    try {
      const services = await management.listServices();
      if (!services.some((service) => service.id === req.params.serviceId)) {
        return res.status(404).json({ success: false, error: 'NOT_FOUND', message: 'Service not found.' });
      }
      return res.json({
        success: true,
        data: {
          serviceId: defaultService.id,
          monitor_min: 30,
          throttle_min: 60,
          block_min: 80,
          rate_limit: config.rateLimit.ipMax,
          endpoint_rate_limit: config.rateLimit.endpointMax,
          window_seconds: Math.floor(config.rateLimit.windowMs / 1000),
          block_minutes: 15,
          mode: defaultService.mode,
        },
      });
    } catch (error) {
      return managementError(res, error);
    }
  });
  app.get('/api/v1/rules', async (req, res) => {
    try {
      const builtInRules = RULES.map((rule) => ({
        id: rule.id,
        name: rule.id,
        category: rule.id.split('_')[0].toLowerCase(),
        pattern: rule.re ? String(rule.re) : 'dynamic detection',
        target: rule.target || 'url, headers, body',
        severity: rule.severity,
        points: rule.points,
        is_enabled: true,
      }));
      return listResponse(req, res, [...builtInRules, ...await management.listCustomRules()]);
    } catch (error) {
      return managementError(res, error);
    }
  });
  app.get('/api/v1/ip-lists', async (req, res) => {
    try { return listResponse(req, res, await management.listIpLists()); }
    catch (error) { return managementError(res, error); }
  });
  app.get('/api/v1/users', async (req, res, next) => {
    const auth = req.shield.results.auth || {};
    if (shouldProxyUsersRequest(req.method, req.shield.path, auth)) return next();
    try {
      const users = await dashboardAccounts.list();
      const visible = auth.dashboardSession
        ? users.filter((entry) => String(entry.id) === String(auth.subject)
          || String(entry.invitedBy || '') === String(auth.subject))
        : users;
      return listResponse(req, res, visible);
    } catch {
      return res.status(503).json({ success: false, error: 'MANAGEMENT_STORE_UNAVAILABLE', message: 'User records are unavailable.' });
    }
  });
  app.post('/api/v1/users', async (req, res) => {
    const body = req.shield.body;
    if (req.shield.bodyError || !body || typeof body !== 'object' || Array.isArray(body)
      || typeof body.email !== 'string') {
      return validationError(res, 'A valid email address is required.');
    }
    try {
      const invitation = await dashboardAuth.inviteAdmin(req, body.email);
      if (invitation.status !== 201) return res.status(invitation.status).json(invitation.body);
      await adminAudit.log({
        adminId: req.shield.results.auth.subject,
        action: 'TEAM_EMAIL_ALLOWED',
        entity: 'team-email',
        entityId: body.email,
        before: null,
        after: invitation.body.data,
      });
      return res.status(201).json({ success: true, ...invitation.body });
    } catch (error) {
      return managementError(res, error);
    }
  });
  app.get('/api/v1/audit-logs', async (req, res) => {
    const auth = req.shield.results.auth || {};
    const userId = req.workspaceUserId || (auth.dashboardSession ? String(auth.subject) : null);
    const page = req.query.page === undefined ? 1 : Number(req.query.page);
    const limit = req.query.limit === undefined ? 25 : Number(req.query.limit);
    if (!Number.isInteger(page) || page < 1 || !Number.isInteger(limit) || limit < 1 || limit > 100) {
      return validationError(res, 'Page must be positive and limit must be between 1 and 100.');
    }
    if (!userId) {
      return res.json({ success: true, data: [], meta: { page, limit, total: 0 } });
    }
    try {
      const result = await audit.listForUser(userId, { limit, offset: (page - 1) * limit });
      return res.json({
        success: true,
        data: result.data,
        meta: { page, limit, total: result.total },
      });
    } catch (error) {
      console.error('[audit] account history unavailable:', error.message);
      return res.status(503).json({
        success: false,
        error: 'AUDIT_STORE_UNAVAILABLE',
        message: 'Audit history is unavailable.',
      });
    }
  });
  app.post('/api/v1/services', async (req, res, next) => {
    const body = req.shield.body;
    if (req.shield.bodyError || !body || typeof body !== 'object' || Array.isArray(body)) {
      return validationError(res, 'A JSON service definition is required.');
    }
    if (
      typeof body.name !== 'string' || !body.name.trim()
      || typeof body.slug !== 'string' || !/^[a-z0-9](?:[a-z0-9-]{0,62})$/.test(body.slug)
    ) {
      return validationError(res, 'Service name and a valid slug are required.');
    }
    try {
      await validateUpstreamUrl(body.upstream_url);
      return next();
    } catch (error) {
      return validationError(res, error.message);
    }
  });

  app.delete('/api/v1/services/:id', async (req, res) => {
    const { id } = req.params;
    if (!validEntityId(id)) return validationError(res, 'A valid service ID is required.');
    try {
      const result = await management.deleteService(id);
      if (!result) return res.status(404).json({ success: false, error: 'NOT_FOUND', message: 'Service not found.' });
      await adminAudit.log({
        adminId: req.shield.results.auth.subject,
        action: 'SERVICE_DELETED',
        entity: 'service',
        entityId: id,
        before: publicService(result.before),
        after: publicService(result.after),
      });
      return res.json({ success: true, data: { id } });
    } catch (error) {
      return managementError(res, error);
    }
  });

  app.delete('/api/v1/ip-lists/:id', async (req, res) => {
    const { id } = req.params;
    if (!validEntityId(id)) return validationError(res, 'A valid IP-list ID is required.');
    try {
      const result = await management.deleteIpList(id);
      if (!result) return res.status(404).json({ success: false, error: 'NOT_FOUND', message: 'IP-list entry not found.' });
      await adminAudit.log({
        adminId: req.shield.results.auth.subject,
        action: 'IP_LIST_DELETED',
        entity: 'ip_list',
        entityId: id,
        before: publicIpList(result.before),
        after: null,
      });
      return res.json({ success: true, data: { id } });
    } catch (error) {
      return managementError(res, error);
    }
  });

  app.delete('/api/v1/rules/:id', async (req, res) => {
    const { id } = req.params;
    if (!validEntityId(id)) return validationError(res, 'A valid rule ID is required.');
    if (RULES.some((rule) => rule.id === id)) {
      return res.status(409).json({ success: false, error: 'BUILT_IN_RULE', message: 'Built-in rules cannot be deleted.' });
    }
    try {
      const result = await management.deleteCustomRule(id);
      if (!result) return res.status(404).json({ success: false, error: 'NOT_FOUND', message: 'Custom rule not found.' });
      await adminAudit.log({
        adminId: req.shield.results.auth.subject,
        action: 'CUSTOM_RULE_DELETED',
        entity: 'rule',
        entityId: id,
        before: publicRule(result.before),
        after: null,
      });
      return res.json({ success: true, data: { id } });
    } catch (error) {
      return managementError(res, error);
    }
  });

  app.delete('/api/v1/keys/:id', async (req, res) => {
    const { id } = req.params;
    if (!validEntityId(id)) return validationError(res, 'A valid API-key ID is required.');
    try {
      const result = await keyStore.setActive(id, false);
      if (!result) return res.status(404).json({ success: false, error: 'NOT_FOUND', message: 'API key not found.' });
      await adminAudit.log({
        adminId: req.shield.results.auth.subject,
        action: 'API_KEY_REVOKED',
        entity: 'api_key',
        entityId: id,
        before: publicKey(result.before),
        after: publicKey(result.after),
      });
      return res.json({ success: true, data: { id, active: false, revoked_at: result.after.revoked_at } });
    } catch (error) {
      return managementError(res, error);
    }
  });

  app.patch('/api/v1/keys/:id', async (req, res) => {
    const { id } = req.params;
    if (!validEntityId(id)) return validationError(res, 'A valid API-key ID is required.');
    const body = req.shield.body;
    if (req.shield.bodyError || !body || body.active !== true) {
      return validationError(res, 'Set active to true to unblock an API key.');
    }
    try {
      const result = await keyStore.setActive(id, true);
      if (!result) return res.status(404).json({ success: false, error: 'NOT_FOUND', message: 'API key not found.' });
      await adminAudit.log({
        adminId: req.shield.results.auth.subject,
        action: 'API_KEY_UNBLOCKED',
        entity: 'api_key',
        entityId: id,
        before: publicKey(result.before),
        after: publicKey(result.after),
      });
      return res.json({ success: true, data: { id, active: true, revoked_at: null } });
    } catch (error) {
      return managementError(res, error);
    }
  });

  app.patch('/api/v1/users/:id', async (req, res) => {
    const owner = await dashboardAuth.getSession(req);
    if (!owner || owner.role !== 'owner') {
      return res.status(403).json({ success: false, error: 'OWNER_REQUIRED', message: 'Only the owner can manage the Team allowlist.' });
    }
    const { id } = req.params;
    if (!validEntityId(id)) return validationError(res, 'A valid user ID is required.');
    const body = req.shield.body;
    if (req.shield.bodyError || !body || typeof body.active !== 'boolean') {
      return validationError(res, 'Set active to true or false to update the user.');
    }
    try {
      const user = await dashboardAccounts.getAllowedById(id);
      if (!user) return res.status(404).json({ success: false, error: 'NOT_FOUND', message: 'User not found.' });
      if (body.active === false && String(req.shield.results.auth.subject) === id) {
        return res.status(400).json({ success: false, error: 'SELF_BLOCK_FORBIDDEN', message: 'The owner cannot disable their own access.' });
      }
      if (user.role === 'owner') {
        return res.status(400).json({ success: false, error: 'OWNER_PROTECTED', message: 'The owner cannot be removed from the Team allowlist.' });
      }
      const updated = await dashboardAccounts.setActive(id, body.active);
      if (!updated) return res.status(404).json({ success: false, error: 'NOT_FOUND', message: 'User not found.' });
      await adminAudit.log({
        adminId: req.shield.results.auth.subject,
        action: body.active ? 'USER_UNBLOCKED' : 'USER_BLOCKED',
        entity: 'user',
        entityId: id,
        before: publicUser(user),
        after: publicUser(updated),
      });
      return res.json({ success: true, data: publicUser(updated) });
    } catch (error) {
      return managementError(res, error);
    }
  });

  app.delete('/api/v1/users/:id', async (req, res) => {
    const owner = await dashboardAuth.getSession(req);
    if (!owner || owner.role !== 'owner') {
      return res.status(403).json({ success: false, error: 'OWNER_REQUIRED', message: 'Only the owner can manage the Team allowlist.' });
    }
    const { id } = req.params;
    if (!validEntityId(id)) return validationError(res, 'A valid user ID is required.');
    try {
      const user = await dashboardAccounts.getAllowedById(id);
      if (!user) return res.status(404).json({ success: false, error: 'NOT_FOUND', message: 'User not found.' });
      const auth = req.shield.results.auth;
      const isSelf = String(auth.subject) === id
        || (auth.userEmail && auth.userEmail.trim().toLowerCase() === user.email.toLowerCase());
      if (isSelf) {
        return res.status(400).json({ success: false, error: 'SELF_DELETE_FORBIDDEN', message: 'The owner cannot remove their own access.' });
      }
      if (user.role === 'owner') {
        return res.status(400).json({ success: false, error: 'OWNER_PROTECTED', message: 'Workspace owners cannot remove another owner.' });
      }

      const result = await dashboardAccounts.deleteById(id);
      if (!result) return res.status(404).json({ success: false, error: 'NOT_FOUND', message: 'User not found.' });
      await adminAudit.log({
        adminId: auth.subject,
        action: 'TEAM_EMAIL_REMOVED',
        entity: 'team-email',
        entityId: id,
        before: publicUser(result.before),
        after: null,
      });
      return res.json({ success: true, data: { id } });
    } catch (error) {
      return managementError(res, error);
    }
  });

  app.use(async (req, res, next) => {
    try {
      const services = await management.listServices();
      if (!services.some((service) => service.id === defaultService.id)) {
        return res.status(404).json({ error: 'service_not_found', message: 'The configured upstream service is inactive.' });
      }
      return next();
    } catch (error) {
      return managementError(res, error);
    }
  });

  app.use(threatDetection(config));
  app.use(behaviorCheck(monitor));
  app.use(policyDecision(store, config));
  app.use(enforceRequest);

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    const status = err.status || err.statusCode || 400;
    if (status === 400 || err.type === 'entity.parse.failed') {
      return res.status(400).json({
        success: false,
        error: 'VALIDATION_ERROR',
        message: 'Request body must be valid JSON.',
      });
    }
    res.status(status).json({
      error: status === 413 ? 'payload_too_large' : 'bad_request',
      message: status === 413 ? 'Request body exceeds the allowed size.' : 'Malformed request.',
    });
  });

  return {
    app, config, store, keyStore, audit, adminAudit, adminUsers, dashboardAccounts,
    dashboardEmailSender: dashboardAuth.createEmailSender, management, monitor, scanStore,
    async close() {
      clearInterval(cleanupTimer);
      await audit.close();
      await adminAudit.close();
      dashboardAccounts.close();
      await store.close();
      if (localDatabase) localDatabase.close();
      if (pool) await pool.end();
    },
  };
}

module.exports = { createApp };
