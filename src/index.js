'use strict';
const { createApp } = require('./app');
const { loadConfig } = require('./config');
const { validateDashboardConfig } = require('./middleware/dashboardAuth');

const startupConfig = loadConfig();
validateDashboardConfig(startupConfig);
const shield = createApp(startupConfig);
const { config } = shield;

if (!config.redisUrl) console.warn('[shield] REDIS_URL not set: using in-memory state (development only).');
if (!config.databaseUrl) console.warn('[shield] DATABASE_URL not set: dashboard users, security events, and scan history use the development file/memory fallback.');
if (config.nodeEnv === 'development'
  && ![config.smtpHost, config.smtpPort, config.smtpUser, config.smtpPass, config.mailFrom].some(Boolean)) {
  console.warn('[auth] SMTP not configured: verification and reset OTPs will be printed to this development console.');
}

const server = shield.app.listen(config.port, () => {
  console.log(`[shield] API Shield listening on :${config.port} -> backend ${config.backendUrl}`);
});

async function stop() {
  server.close();
  await shield.close();
  process.exit(0);
}
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
