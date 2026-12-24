
'use strict';
const path = require('path');

const int = (v, d) => (v === undefined || v === '' ? d : parseInt(v, 10));
const isPlain = (v) => v && typeof v === 'object' && !Array.isArray(v);

function merge(target, src) {
  for (const [k, v] of Object.entries(src || {})) {
    if (isPlain(v) && isPlain(target[k])) merge(target[k], v);
    else target[k] = v;
  }
  return target;
}

function loadConfig(overrides = {}) {
  const env = process.env;
  const root = path.join(__dirname, '..');

  const cfg = {
    port: int(env.PORT, 3000),
    backendUrl: env.BACKEND_URL || 'http://127.0.0.1:4000',
    gatewaySecret: env.GATEWAY_SHARED_SECRET || '',
    upstreamTimeoutMs: int(env.UPSTREAM_TIMEOUT_MS, 15000),
    trustProxy: env.TRUST_PROXY === 'true',
    trustedProxies: (env.TRUSTED_PROXIES || '').split(',').map((ip) => ip.trim()).filter(Boolean),
    maxBodyBytes: int(env.MAX_BODY_BYTES, 1024 * 1024),
    redisUrl: env.REDIS_URL || '',
    databaseUrl: env.DATABASE_URL || '',
    allowPrivateScanTargets: env.ALLOW_PRIVATE_SCAN_TARGETS === 'true',
    dashboardEnabled: env.DASHBOARD_ENABLED !== 'false',
    observeMode: env.OBSERVE_MODE === 'true',
    keyPrefix: 'shield:',
    jwtSecret: env.JWT_SECRET || '',
    jwtExpiresIn: env.JWT_EXPIRES_IN || '1d',
    appUrl: env.APP_URL || '',

    apiKeysFile: env.API_KEYS_FILE || path.join(root, 'config', 'api-keys.json'),
    adminUsersFile: env.ADMIN_USERS_FILE || path.join(root, 'config', 'admin-users.json'),
    dashboardAccountsFile: env.DASHBOARD_AUTH_FILE || path.join(root, 'config', 'dashboard-auth.json'),
    scanDataFile: env.SCAN_DATA_FILE || path.join(root, 'config', 'scan-data.json'),
    localDatabaseFile: env.LOCAL_DATABASE_FILE || path.join(root, 'config', 'api-shield.sqlite'),
    disposableDomainsFile: env.DISPOSABLE_EMAIL_DOMAINS_FILE
      || path.join(root, 'config', 'disposable-email-domains.txt'),
    managementDataFile: env.MANAGEMENT_DATA_FILE || path.join(root, 'config', 'management-data.json'),

    nodeEnv: env.NODE_ENV || 'development',

    // Google Apps Script email configuration
    googleAppsScriptUrl: env.GOOGLE_APPS_SCRIPT_URL || '',
    apiShieldSecret: env.API_SHIELD_SECRET || '',

    apiKeys: null,
    publicPaths: (env.PUBLIC_PATHS || '/health,/api/v1/auth/login').split(',').map((p) => p.trim()),

    // Backend responses on these paths with 401/403 count as credential failures.
    authFailurePaths: ['/api/v1/auth/login'],

    rateLimit: {
      windowMs: int(env.RATE_LIMIT_WINDOW_MS, 60000),
      ipMax: int(env.RATE_LIMIT_IP_MAX, 100),
      keyMax: int(env.RATE_LIMIT_KEY_MAX, 100),
      endpointMax: int(env.RATE_LIMIT_ENDPOINT_MAX, int(env.RATE_LIMIT_IP_MAX, 100)),
    },

    loginRateLimit: {
      maxFailures: 5,
      windowMs: 15 * 60 * 1000,
      lockMs: 15 * 60 * 1000,
    },

    // e.g. 5 failed attempts within 10 seconds -> IP flagged high-risk
    bruteForce: {
      maxFailures: 5,
      windowMs: 10000,
      banMs: 60000,
    },

    // Endpoint scanning: many 404 responses from one IP
    scan: {
      maxHits: 15,
      windowMs: 30000,
    },

    threat: {
      blockScore: 10,
    },

    behaviorBaseline: {
      windowMs: 60000,
      minWindows: 10,
      alpha: 0.3,
    },

    auditLogFile: env.AUDIT_LOG_FILE || path.join(root, 'logs', 'audit.jsonl'),
  };

  return merge(cfg, overrides);
}

module.exports = { loadConfig };
