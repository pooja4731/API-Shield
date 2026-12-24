import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import Redis from 'ioredis';
import pg from 'pg';
import http from 'node:http';
import jwt from 'jsonwebtoken';
import { randomUUID } from 'node:crypto';
import { buildGatewayRequest } from '../dashboard/src/requestTester.mjs';
import appModule from '../src/app.js';
import utils from '../src/utils.js';
import auditLoggerModule from '../src/services/auditLogger.js';
import riskScore from '../src/policy/riskScore.js';
import decisionEngine from '../src/policy/decisionEngine.js';
import threatRules from '../src/threat/rules.js';
import dashboardTestHelpers from './helpers.js';

const { Pool } = pg;
const { createApp } = appModule;
const { AuditLogger } = auditLoggerModule;
const { sha256 } = utils;
const { calculateRiskScore } = riskScore;
const { decide } = decisionEngine;
const { RULES } = threatRules;
const { createDashboardSession, createTestEmailSender } = dashboardTestHelpers;
const API_KEY = 'ask_test_integration_read_write';
const JWT_SECRET = 'api-shield-isolated-test-secret-at-least-32-bytes';
const activeStacks = [];
let testUrls;

function isolatedUrls() {
  const redis = new URL(process.env.API_SHIELD_TEST_REDIS_URL || '');
  const database = new URL(process.env.API_SHIELD_TEST_DATABASE_URL || '');
  const redisDb = Number(redis.pathname.slice(1));
  const databaseName = decodeURIComponent(database.pathname.slice(1));

  if (!['127.0.0.1', '::1'].includes(redis.hostname)
    || !Number.isInteger(redisDb) || redisDb < 1) {
    throw new Error('API_SHIELD_TEST_REDIS_URL must use loopback and a nonzero Redis database.');
  }
  if (!['127.0.0.1', '::1'].includes(database.hostname)
    || !/_test(?:_|$)/i.test(databaseName)) {
    throw new Error('API_SHIELD_TEST_DATABASE_URL must use loopback and a database name containing _test.');
  }
  return { redis: redis.toString(), database: database.toString(), databaseName };
}

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return server.address().port;
}

function closeServer(server) {
  if (!server?.listening) return Promise.resolve();
  server.closeAllConnections?.();
  return new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
}

async function makeMockUpstream() {
  const received = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const requestData = {
        method: req.method,
        url: req.url,
        headers: req.headers,
        body: Buffer.concat(chunks),
      };
      received.push(requestData);

      if (req.url.startsWith('/api/v1/slow')) return;
      if (req.url === '/api/v1/auth/login') {
        res.writeHead(401, { 'content-type': 'application/json' });
        return res.end('{"error":"invalid_credentials"}');
      }
      if (req.url.startsWith('/api/v1/missing/')) {
        res.writeHead(404, { 'content-type': 'application/json' });
        return res.end('{"error":"not_found"}');
      }
      res.writeHead(202, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({
        method: req.method,
        url: req.url,
        headers: req.headers,
        body: requestData.body.toString('utf8'),
      }));
    });
  });
  const port = await listen(server);
  return {
    server,
    port,
    received,
    close: () => closeServer(server),
  };
}

async function makeStack(overrides = {}) {
  const upstream = await makeMockUpstream();
  const prefix = `api-shield-test:${randomUUID()}:`;
  const { awaitDatabase = true, ...configOverrides } = overrides;
  const emailSender = createTestEmailSender();
  const shield = createApp({
    backendUrl: `http://127.0.0.1:${upstream.port}`,
    gatewaySecret: '',
    jwtSecret: JWT_SECRET,
    appUrl: 'http://localhost:3000',
    emailSender,
    apiKeys: [{
      id: 'isolated-test-key',
      hash: sha256(API_KEY),
      scopes: ['read', 'write'],
      active: true,
    }],
    keyPrefix: prefix,
    auditLogFile: null,
    databaseUrl: testUrls.database,
    localDatabaseFile: ':memory:',
    redisUrl: testUrls.redis,
    upstreamTimeoutMs: 15000,
    rateLimit: { windowMs: 60000, ipMax: 100, keyMax: 100, endpointMax: 100 },
    behaviorBaseline: { windowMs: 60000, minWindows: 10, alpha: 0.3 },
    bruteForce: { maxFailures: 5, windowMs: 10000, banMs: 60000 },
    scan: { maxHits: 15, windowMs: 30000 },
    ...configOverrides,
  });
  const gateway = await new Promise((resolve, reject) => {
    const server = shield.app.listen(0, '127.0.0.1', () => resolve(server));
    server.once('error', reject);
  });
  const stack = {
    shield,
    upstream,
    gateway,
    prefix,
    closeUpstream: upstream.close,
    async close() {
      await closeServer(gateway);
      await upstream.close();
      await shield.close();
    },
  };
  activeStacks.push(stack);

  if (awaitDatabase) {
    await Promise.all([
      shield.management.ready,
      shield.keyStore.ready,
      shield.adminUsers.ready,
      shield.dashboardAccounts.ready,
    ]);
    await shield.dashboardAccounts.pool.query('DELETE FROM users');
  }
  return stack;
}

async function requestThroughTester(stack, query) {
  const origin = `http://127.0.0.1:${stack.gateway.address().port}`;
  const dashboardSession = await createDashboardSession(
    stack.shield, 'request-tester@integration.test', 'TestDashboard123', JWT_SECRET,
  );
  const built = buildGatewayRequest({
    method: 'GET',
    endpoint: '/api/v1/orders',
    query,
    headersText: JSON.stringify({ 'x-api-key': API_KEY }),
    bodyText: '',
    includeDashboardSession: false,
    origin,
  });
  const parsedQuery = Object.fromEntries(new URL(built.url).searchParams.entries());
  const response = await fetch(built.url, built.options);
  const responseBody = await response.json();
  const requestId = response.headers.get('x-shield-request-id') || responseBody.requestId;
  const eventResponse = await fetch(`${origin}/shield/api/events/${requestId}`, {
    headers: { cookie: dashboardSession.cookie },
  });

  return {
    parsedQuery,
    response,
    event: await eventResponse.json(),
  };
}

async function clearRedisPrefix(prefix) {
  const client = new Redis(testUrls.redis, { maxRetriesPerRequest: 1, commandTimeout: 1000 });
  try {
    let cursor = '0';
    do {
      const [next, keys] = await client.scan(cursor, 'MATCH', `${prefix}*`, 'COUNT', '100');
      cursor = next;
      if (keys.length) await client.del(...keys);
    } while (cursor !== '0');
  } finally {
    await client.quit();
  }
}

async function warmBaseline(stack, spikeRequests) {
  const monitor = stack.shield.monitor;
  const windowMs = stack.shield.config.behaviorBaseline.windowMs;
  const base = Math.floor((Date.now() - 13 * windowMs) / windowMs) * windowMs + 1;
  const client = { ip: '127.0.0.1', apiKey: API_KEY, method: 'GET', path: '/steady' };

  for (let index = 0; index < 11; index += 1) {
    const at = base + index * windowMs;
    monitor.assess(client, at);
    monitor.recordOutcome(client, 'ALLOW', 200);
  }

  const now = Date.now();
  monitor.assess(client, now);
  monitor.recordOutcome(client, 'ALLOW', 200);
  for (let index = 0; index < spikeRequests; index += 1) {
    monitor.assess(client, now + index + 1);
    monitor.recordOutcome(client, 'ALLOW', 200);
  }
}

async function waitForFlag(store, key) {
  const deadline = Date.now() + 2000;
  while (Date.now() < deadline) {
    const flag = await store.getFlag(key);
    if (flag) return flag;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  return null;
}

beforeAll(async () => {
  testUrls = isolatedUrls();
  const redis = new Redis(testUrls.redis, { maxRetriesPerRequest: 1, commandTimeout: 1000 });
  const pool = new Pool({ connectionString: testUrls.database, connectionTimeoutMillis: 1000 });
  try {
    expect(await redis.ping()).toBe('PONG');
    const result = await pool.query('SELECT current_database() AS name');
    expect(result.rows[0].name).toBe(testUrls.databaseName);
  } finally {
    await redis.quit();
    await pool.end();
  }
});

afterEach(async () => {
  while (activeStacks.length) {
    const stack = activeStacks.pop();
    try {
      await stack.close();
    } finally {
      await clearRedisPrefix(stack.prefix);
    }
  }
});

describe('API Shield isolated integration', () => {
  it('proxies method, query, selected headers and exact body bytes', async () => {
    const stack = await makeStack();
    const rawBody = Buffer.from(JSON.stringify({ name: "D'Souza", note: 'select a song' }));
    const response = await request(stack.gateway)
      .patch('/api/v1/echo?tag=two%20words&n=7')
      .set('x-api-key', API_KEY)
      .set('x-correlation-id', 'request-header-unchanged')
      .set('authorization', 'Bearer isolated-upstream-token')
      .set('content-type', 'application/json')
      .send(rawBody.toString('utf8'));

    expect(response.status).toBe(202);
    expect(response.body.method).toBe('PATCH');
    expect(response.body.url).toBe('/api/v1/echo?tag=two%20words&n=7');
    expect(response.body.headers['x-correlation-id']).toBe('request-header-unchanged');
    expect(response.body.headers.authorization).toBe('Bearer isolated-upstream-token');
    expect(response.body.headers['x-api-key']).toBeUndefined();
    expect(stack.upstream.received.at(-1).body).toEqual(rawBody);
  });

  it('returns 502 for an unavailable upstream', async () => {
    const stack = await makeStack();
    await stack.closeUpstream();
    const response = await request(stack.gateway).get('/api/v1/users').set('x-api-key', API_KEY);
    expect(response.status).toBe(502);
    expect(response.body.error).toBe('bad_gateway');
  });

  it('returns 504 after the configured upstream timeout', async () => {
    const stack = await makeStack();
    const response = await request(stack.gateway).get('/api/v1/slow').set('x-api-key', API_KEY);
    expect(response.status).toBe(504);
    expect(response.body).toMatchObject({ error: 'bad_gateway', message: 'Backend timed out' });
  }, 20000);

  it('detects each attack alone and URL-encoded, including combined inputs', async () => {
    const cases = [
      ['SQL injection', 'SQLI_TAUTOLOGY', '/api/v1/users?q=%27%20OR%201%3D1'],
      ['encoded SQL injection', 'SQLI_TAUTOLOGY', `/api/v1/users?q=${encodeURIComponent("' OR 1=1")}`],
      ['command injection', 'COMMAND_INJECTION', '/api/v1/run?cmd=whoami'],
      ['encoded command injection', 'COMMAND_INJECTION', `/api/v1/run?${encodeURIComponent('cmd=whoami')}`],
      ['XSS', 'XSS_SCRIPT_TAG', '/api/v1/search?q=%3Cscript%3Ealert(1)%3C/script%3E'],
      ['encoded XSS', 'XSS_SCRIPT_TAG', `/api/v1/search?q=${encodeURIComponent('<script>alert(1)</script>')}`],
      ['path traversal', 'PATH_TRAVERSAL', '/api/v1/files?path=../../etc/passwd'],
      ['encoded path traversal', 'PATH_TRAVERSAL', `/api/v1/files?path=${encodeURIComponent('../../etc/passwd')}`],
      ['NoSQL injection', 'NOSQL_OPERATOR', '/api/v1/search?filter=%7B%22%24ne%22%3Anull%7D'],
      ['encoded NoSQL injection', 'NOSQL_OPERATOR', `/api/v1/search?filter=${encodeURIComponent('{"$ne":null}')}`],
    ];

    for (const [label, ruleId, path] of cases) {
      const stack = await makeStack();
      const response = await request(stack.gateway).get(path).set('x-api-key', API_KEY);
      const event = stack.shield.audit.find(response.headers['x-shield-request-id']);
      expect(event?.reasons, label).toContain(ruleId);
      const isCriticalRule = ruleId.startsWith('SQLI') || ruleId === 'COMMAND_INJECTION';
      expect(response.status, label).toBe(isCriticalRule ? 403 : 202);
    }

    const stack = await makeStack();
    const combined = await request(stack.gateway)
      .get('/api/v1/search?q=1%20UNION%20SELECT%20%3Cscript%3Ealert(1)%3C%2Fscript%3E&cmd=whoami')
      .set('x-api-key', API_KEY);
    const combinedEvent = stack.shield.audit.find(combined.headers['x-shield-request-id']);
    expect(combined.status).toBe(403);
    expect(combinedEvent?.reasons).toEqual(expect.arrayContaining([
      'SQLI_UNION_SELECT',
      'XSS_SCRIPT_TAG',
      'COMMAND_INJECTION',
    ]));
  });

  it('allows ordinary names and text that mention SQL vocabulary', async () => {
    const stack = await makeStack();
    const response = await request(stack.gateway)
      .post('/api/v1/search')
      .set('x-api-key', API_KEY)
      .send({ name: "D'Souza", note: 'select a song' });

    expect(response.status).toBe(202);
    expect(stack.upstream.received).toHaveLength(1);
    expect(stack.shield.audit.find(response.headers['x-shield-request-id']).action).toBe('ALLOW');
  });

  it('detects NoSQL operators in exact Request Tester query parameter names', async () => {
    const stack = await makeStack();
    const result = await requestThroughTester(stack, 'username[$ne]=x&password[$ne]=x');

    expect(result.parsedQuery).toEqual({
      'username[$ne]': 'x',
      'password[$ne]': 'x',
    });
    expect(result.event.reasons).toEqual(['NOSQL_OPERATOR']);
    expect(result.event.threatScore).toBe(36);
    expect(result.event.action).toBe('MONITOR');
    expect(result.response.status).toBe(202);
  });

  it('lets a Critical SQL injection BLOCK win over an active client throttle', async () => {
    const stack = await makeStack();
    await stack.shield.store.setFlag('throttle:default:127.0.0.1', 5 * 60 * 1000, '1');
    for (let index = 0; index < 10; index += 1) {
      const requestResult = await requestThroughTester(stack, `warmup=${index}`);
      expect(requestResult.response.status).toBe(202);
    }

    const throttleKey = `${stack.shield.store.prefix}rl:throttle:default:127.0.0.1`;
    expect(await stack.shield.store.redis.zcard(throttleKey)).toBe(10);

    const result = await requestThroughTester(
      stack,
      "search=1' OR '1'='1' UNION SELECT NULL--",
    );
    expect(result.parsedQuery).toEqual({
      search: "1' OR '1'='1' UNION SELECT NULL--",
    });
    expect(result.event.reasons).toEqual([
      'SQLI_UNION_SELECT',
      'SQLI_TAUTOLOGY',
      'SQLI_QUOTE_BREAKOUT',
      'RATE_LIMIT_EXCEEDED',
    ]);
    expect(result.event.threatScore).toBe(85);
    expect(result.event.action).toBe('BLOCK');
    expect(result.event.ruleId).toBe('SQLI_UNION_SELECT');
    expect(result.response.status).toBe(403);
  });

  it('BLOCKs the exact command injection payload from the Request Tester', async () => {
    const stack = await makeStack();
    const result = await requestThroughTester(stack, 'host=127.0.0.1; cat /etc/passwd');

    expect(result.parsedQuery).toEqual({
      host: '127.0.0.1; cat /etc/passwd',
    });
    expect(result.event.reasons).toEqual(['COMMAND_INJECTION']);
    expect(result.event.threatScore).toBe(85);
    expect(result.event.action).toBe('BLOCK');
    expect(result.response.status).toBe(403);
  });

  it('gives individual Critical SQLi and command rules at least 85 risk and BLOCKs', async () => {
    const cases = [
      ['SQL injection', '/api/v1/users?q=1%20UNION%20SELECT%20username', 'SQLI_UNION_SELECT'],
      ['command injection', '/api/v1/run?cmd=whoami', 'COMMAND_INJECTION'],
    ];
    const observations = [];
    for (const [label, path, ruleId] of cases) {
      const stack = await makeStack();
      const response = await request(stack.gateway).get(path).set('x-api-key', API_KEY);
      const event = stack.shield.audit.find(response.headers['x-shield-request-id']);
      observations.push({
        label,
        status: response.status,
        action: event.action,
        score: event.threatScore,
        reasons: event.reasons,
      });
      expect(event.reasons).toContain(ruleId);
    }

    for (const observation of observations) {
      expect(observation.score).toBeGreaterThanOrEqual(85);
      expect(observation.action).toBe('BLOCK');
      expect(observation.status).toBe(403);
    }
    expect(RULES.filter((rule) => rule.id.startsWith('XSS_')).map((rule) => rule.severity))
      .toEqual(['High', 'High', 'High']);
  });

  it('uses the project risk formula and ALLOW/MONITOR/THROTTLE/BLOCK boundaries', async () => {
    expect(calculateRiskScore(90, 0)).toBe(54);
    for (const [score, action] of [
      [29, 'ALLOW'], [30, 'MONITOR'], [59, 'MONITOR'],
      [60, 'THROTTLE'], [79, 'THROTTLE'], [80, 'BLOCK'],
    ]) {
      expect(decide({
        rateLimit: { exceeded: false },
        auth: { required: false, valid: true },
        threat: { flagged: false, matches: [] },
        behavior: { score: 0, banned: false },
        riskScore: score,
      }).action).toBe(action);
    }

    const stack = await makeStack();
    const adminToken = jwt.sign(
      { sub: 'test-admin', scope: 'admin', iss: 'api-shield' },
      JWT_SECRET,
      { algorithm: 'HS256' },
    );
    const policy = await request(stack.gateway)
      .get('/api/v1/services/default/policy')
      .set('authorization', `Bearer ${adminToken}`);
    expect(policy.status).toBe(200);
    expect(policy.body.data).toMatchObject({
      monitor_min: 30,
      throttle_min: 60,
      block_min: 80,
      rate_limit: 100,
      endpoint_rate_limit: 100,
      window_seconds: 60,
      block_minutes: 15,
    });
  });

  it('creates a five-minute throttle flag when a request reaches THROTTLE', async () => {
    const stack = await makeStack();
    const response = await request(stack.gateway)
      .get('/api/v1/users?path=../../etc/passwd&filter=%7B%22%24ne%22%3Anull%7D')
      .set('x-api-key', API_KEY);

    expect(response.status).toBe(429);
    expect(stack.shield.audit.find(response.body.requestId).action).toBe('THROTTLE');
    const flag = await stack.shield.store.getFlag('throttle:default:127.0.0.1');
    expect(flag?.value).toBe('1');
    expect(flag?.ttlMs).toBeGreaterThan(299000);
    expect(flag?.ttlMs).toBeLessThanOrEqual(300000);

    for (let index = 0; index < 10; index += 1) {
      expect((await request(stack.gateway).get('/api/v1/users').set('x-api-key', API_KEY)).status).toBe(202);
    }
    const overThrottleLimit = await request(stack.gateway).get('/api/v1/users').set('x-api-key', API_KEY);
    expect(overThrottleLimit.status).toBe(429);
    expect(Number(overThrottleLimit.headers['retry-after'])).toBeGreaterThanOrEqual(1);
  });

  it('stores a 15-minute risk block and rejects later requests from that client', async () => {
    const stack = await makeStack();
    await warmBaseline(stack, 8);
    const response = await request(stack.gateway)
      .get('/api/v1/users?q=1%20UNION%20SELECT%20password')
      .set('x-api-key', API_KEY);

    expect(response.status).toBe(403);
    expect(stack.shield.audit.find(response.body.requestId).action).toBe('BLOCK');
    const block = await stack.shield.store.getFlag('block:default:127.0.0.1');
    expect(block, 'expected a risk block to create a 15-minute block flag').not.toBeNull();
    if (block) {
      expect(block.ttlMs).toBeGreaterThan(14 * 60 * 1000);
      expect(block.ttlMs).toBeLessThanOrEqual(15 * 60 * 1000);
    }

    const upstreamRequests = stack.upstream.received.length;
    const later = await request(stack.gateway).get('/api/v1/users').set('x-api-key', API_KEY);
    expect(later.status).toBe(403);
    expect(stack.shield.audit.find(later.headers['x-shield-request-id']).action).toBe('BLOCK');
    expect(stack.upstream.received).toHaveLength(upstreamRequests);
  });

  it('warms the EWMA for ten windows, then raises the score on a spike', async () => {
    const stack = await makeStack();
    const monitor = stack.shield.monitor;
    const windowMs = stack.shield.config.behaviorBaseline.windowMs;
    const base = Math.floor((Date.now() - 13 * windowMs) / windowMs) * windowMs + 1;
    const client = { ip: '192.0.2.77', apiKey: null, method: 'GET', path: '/steady' };

    for (let index = 0; index < 10; index += 1) {
      const at = base + index * windowMs;
      expect(monitor.assess(client, at).score).toBe(0);
      monitor.recordOutcome(client, 'ALLOW', 200);
    }
    monitor.assess(client, base + 10 * windowMs);
    const spikeAt = Date.now();
    let spike = monitor.assess(client, spikeAt);
    for (let index = 1; index < 20; index += 1) {
      spike = monitor.assess(client, spikeAt + index);
    }
    expect(spike.historyWindows).toBeGreaterThanOrEqual(10);
    expect(spike.score).toBe(100);
  });

  it('records brute force, scanner user-agent, and protocol anomalies', async () => {
    const stack = await makeStack();
    const scanner = await request(stack.gateway)
      .get('/api/v1/users')
      .set('x-api-key', API_KEY)
      .set('user-agent', 'sqlmap/1.7');
    expect(stack.shield.audit.find(scanner.headers['x-shield-request-id']).reasons).toContain('SCANNER_SIGNATURE');

    const protocol = await request(stack.gateway)
      .post('/api/v1/echo')
      .set('x-api-key', API_KEY)
      .set('content-type', 'text/plain')
      .send('plain body');
    expect(protocol.status).toBe(202);
    expect(stack.shield.audit.find(protocol.headers['x-shield-request-id']).reasons).toContain('PROTOCOL_ANOMALY');

    for (let index = 0; index < 5; index += 1) {
      const response = await request(stack.gateway)
        .post('/api/v1/auth/login')
        .send({ username: 'test-user', password: 'wrong-test-password' });
      expect(response.status).toBe(401);
    }
    const ban = await waitForFlag(stack.shield.store, 'ban:127.0.0.1');
    expect(ban).toMatchObject({ value: 'BRUTE_FORCE' });
    expect(ban?.ttlMs).toBeGreaterThan(59000);
    expect(ban?.ttlMs).toBeLessThanOrEqual(60000);
    const banned = await request(stack.gateway).get('/api/v1/users').set('x-api-key', API_KEY);
    expect(banned.status).toBe(403);
    await stack.shield.store.setFlag('ban:127.0.0.1', 30, 'BRUTE_FORCE');
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(await stack.shield.monitor.check('127.0.0.1')).toEqual({ banned: false });
  });

  it('enforces the configured rate limit on the next request and concurrently', async () => {
    const stack = await makeStack();
    for (let index = 0; index < 100; index += 1) {
      expect((await request(stack.gateway).get('/api/v1/users').set('x-api-key', API_KEY)).status).toBe(202);
    }
    const excess = await request(stack.gateway).get('/api/v1/users').set('x-api-key', API_KEY);
    expect(excess.status).toBe(429);
    expect(Number(excess.headers['retry-after'])).toBeGreaterThanOrEqual(1);
  });

  it('atomically permits only 100 of 150 concurrent requests', async () => {
    const stack = await makeStack();
    const responses = await Promise.all(Array.from({ length: 150 }, () => (
      request(stack.gateway).get('/api/v1/users').set('x-api-key', API_KEY)
    )));
    expect(responses.filter((response) => response.status === 202)).toHaveLength(100);
    expect(responses.filter((response) => response.status === 429)).toHaveLength(50);
  });

  it('fails open on Redis outage while still running threat detection', async () => {
    const redisDown = new URL(testUrls.redis);
    redisDown.port = '1';
    const stack = await makeStack({ redisUrl: redisDown.toString() });
    const response = await request(stack.gateway)
      .get('/api/v1/users?q=1%20UNION%20SELECT%20password')
      .set('x-api-key', API_KEY);
    expect(response.status).toBe(403);
    expect(stack.shield.audit.find(response.headers['x-shield-request-id']).reasons).toContain('SQLI_UNION_SELECT');
  });

  it('continues serving traffic when PostgreSQL is unavailable', async () => {
    const databaseDown = new URL(testUrls.database);
    databaseDown.port = '1';
    databaseDown.searchParams.set('connect_timeout', '1');
    const stack = await makeStack({
      databaseUrl: databaseDown.toString(),
      awaitDatabase: false,
    });
    stack.shield.management.ready.catch(() => {});
    stack.shield.keyStore.ready.catch(() => {});
    stack.shield.adminUsers.ready.catch(() => {});
    const response = await request(stack.gateway).get('/api/v1/users').set('x-api-key', API_KEY);
    expect(response.status).toBe(202);
    expect(stack.shield.audit.find(response.headers['x-shield-request-id']).action).toBe('ALLOW');

    const invalidKey = await request(stack.gateway).get('/api/v1/users').set('x-api-key', 'invalid-key');
    expect(invalidKey.status).toBe(403);
    const untrustedAdminToken = jwt.sign(
      { sub: 'not-a-cached-admin', email: 'attacker@example.test', scope: 'admin' },
      JWT_SECRET,
    );
    const unauthorizedAdmin = await request(stack.gateway)
      .get('/api/v1/services')
      .set('authorization', `Bearer ${untrustedAdminToken}`);
    expect(unauthorizedAdmin.status).toBe(401);

    const timestamp = new Date().toISOString();
    for (let index = 0; index < 510; index += 1) {
      stack.shield.audit.log({
        timestamp,
        requestId: `buffer-${index}`,
        ip: '127.0.0.1',
        method: 'GET',
        route: '/buffer',
        action: 'ALLOW',
        reasons: [],
        httpStatus: 200,
        latencyMs: 1,
      });
    }
    expect(stack.shield.audit.pendingWrites.length).toBeLessThanOrEqual(500);
    expect(stack.shield.audit.droppedWrites).toBeGreaterThan(0);
  });

  it('retries buffered audit writes after PostgreSQL recovers and caps the queue', async () => {
    let available = false;
    const insertedRequestIds = [];
    const pool = {
      async query(_sql, values) {
        if (!available) throw new Error('database unavailable');
        insertedRequestIds.push(values[1]);
        return { rows: [] };
      },
    };
    const audit = new AuditLogger(null, 2, pool);
    const logEvent = (requestId) => audit.log({
      timestamp: new Date().toISOString(),
      requestId,
      ip: '127.0.0.1',
      method: 'GET',
      route: '/audit-buffer-test',
      action: 'ALLOW',
      reasons: [],
      httpStatus: 200,
      latencyMs: 1,
    });
    const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

    logEvent('first');
    await settle();
    logEvent('second');
    await settle();
    logEvent('third');
    await settle();
    logEvent('fourth');
    await settle();
    expect(audit.pendingWrites).toHaveLength(2);
    expect(audit.droppedWrites).toBeGreaterThan(0);
    const retainedRequestIds = audit.pendingWrites.map((event) => event.requestId);
    expect(retainedRequestIds).toContain('fourth');

    available = true;
    await audit.flushPending();
    expect(insertedRequestIds).toEqual(retainedRequestIds);
    expect(audit.pendingWrites).toHaveLength(0);
    await audit.close();
  });

  it('blocks a request from an IP block-list entry', async () => {
    const stack = await makeStack({
      observeMode: true,
      trustProxy: true,
      trustedProxies: ['192.0.2.10'],
    });
    const blockId = `blocked-${randomUUID()}`;
    await stack.shield.management.pool.query(
      'INSERT INTO ip_lists (id, ip_or_cidr, list_type, reason) VALUES ($1, $2, $3, $4)',
      [blockId, '127.0.0.0/8', 'block', 'isolated test'],
    );
    let blocked;
    try {
      blocked = await request(stack.gateway)
        .get('/api/v1/users')
        .set('x-api-key', API_KEY)
        .set('x-forwarded-for', '198.51.100.77');
    } finally {
      await stack.shield.management.pool.query('DELETE FROM ip_lists WHERE id = $1', [blockId]);
    }
    expect(blocked.status).toBe(403);
    const event = stack.shield.audit.find(blocked.headers['x-shield-request-id']);
    expect(event.action).toBe('BLOCK');
    expect(event.ruleId).toBe('IP_BLOCK_LIST');
    expect(event.ip).toBe('127.0.0.1');
    expect(stack.upstream.received).toHaveLength(0);
  });

  it('lets an IP allow-list entry skip scoring', async () => {
    const stack = await makeStack();
    const allowId = `allowed-${randomUUID()}`;
    await stack.shield.management.pool.query(
      'INSERT INTO ip_lists (id, ip_or_cidr, list_type, reason) VALUES ($1, $2, $3, $4)',
      [allowId, '127.0.0.0/8', 'allow', 'isolated test'],
    );
    let allowed;
    try {
      allowed = await request(stack.gateway)
        .get('/api/v1/users?q=1%20UNION%20SELECT%20password')
        .set('x-api-key', API_KEY);
    } finally {
      await stack.shield.management.pool.query('DELETE FROM ip_lists WHERE id = $1', [allowId]);
    }
    const allowedEvent = stack.shield.audit.find(allowed.headers['x-shield-request-id']);
    expect(allowed.status).toBe(202);
    expect(allowedEvent.action).toBe('ALLOW');
    expect(allowedEvent.threatScore).toBe(0);
    expect(allowedEvent.reasons).toContain('IP_ALLOW_LIST');
    expect(allowedEvent.reasons).not.toContain('SQLI_UNION_SELECT');
    expect(stack.upstream.received).toHaveLength(1);
  });

  it('observe mode forwards a BLOCK decision and records the original action', async () => {
    const stack = await makeStack({ observeMode: true });
    await warmBaseline(stack, 8);
    const response = await request(stack.gateway)
      .get('/api/v1/users?q=1%20UNION%20SELECT%20password')
      .set('x-api-key', API_KEY);
    const event = stack.shield.audit.find(response.headers['x-shield-request-id']);
    expect(response.status).toBe(202);
    expect(event.action).toBe('BLOCK');
    expect(event.httpStatus).toBe(202);
    expect(await stack.shield.store.getFlag('block:default:127.0.0.1')).toBeNull();
  });

  it('creates the first email-verified account as dashboard owner', async () => {
    const stack = await makeStack();
    const owner = await createDashboardSession(stack.shield, `first-owner-${randomUUID()}@example.test`, undefined, JWT_SECRET);
    expect(owner.account.role).toBe('owner');
    const current = await request(stack.gateway)
      .get('/shield/api/me')
      .set('cookie', owner.cookie);
    expect(current.status).toBe(200);
    expect(current.body.user.email).toBe(owner.account.email);
  });

  it('persists verified accounts and decision events across an app restart', async () => {
    const email = `persistent-${randomUUID()}@example.test`;
    const requestId = randomUUID();
    const options = {
      jwtSecret: JWT_SECRET,
      appUrl: 'http://localhost:3000',
      databaseUrl: testUrls.database,
      redisUrl: '',
      allowPrivateScanTargets: true,
      auditLogFile: null,
      emailSender: createTestEmailSender(),
      localDatabaseFile: ':memory:',
      localDatabaseFile: ':memory:',
    };
    const upstream = await makeMockUpstream();
    const first = createApp(options);
    let session;
    let scanId;
    try {
      await first.dashboardAccounts.ready;
      await first.dashboardAccounts.pool.query('DELETE FROM users');
      session = await createDashboardSession(first, email, undefined, JWT_SECRET);
      const scanStart = await request(first.app)
        .post('/shield/api/scans')
        .set('cookie', session.cookie)
        .send({
          targetUrl: `http://127.0.0.1:${upstream.port}/api/v1/orders`,
          permissionConfirmed: true,
        });
      expect(scanStart.status).toBe(202);
      scanId = scanStart.body.data.id;
      let scan;
      for (let attempt = 0; attempt < 30; attempt += 1) {
        scan = await first.scanStore.getById(session.account.id, scanId);
        if (scan?.status === 'completed') break;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      expect(scan?.status).toBe('completed');
      expect(scan.testResults).toHaveLength(5);
      expect(scan.testResults.every((result) => result.status !== 'Not Tested')).toBe(true);
      first.audit.log({
        timestamp: new Date().toISOString(),
        requestId,
        ip: '192.0.2.45',
        method: 'GET',
        route: '/api/v1/persisted',
        action: 'BLOCK',
        ruleId: 'TEST_PERSISTENCE',
        reasons: ['TEST_PERSISTENCE'],
        httpStatus: 403,
        latencyMs: 1,
        authMethod: null,
        subject: null,
        threatScore: 80,
      });
      await first.audit.flushPending();
    } finally {
      await upstream.close();
      await first.close();
    }

    const second = createApp(options);
    try {
      await second.dashboardAccounts.ready;
      const account = await second.dashboardAccounts.getByEmail(email);
      expect(account).toMatchObject({ email, role: 'owner', verified: true });
      const { rows } = await second.audit.pool.query(
        'SELECT action, client_ip FROM security_events WHERE request_id = $1',
        [requestId]
      );
      expect(rows).toEqual([{ action: 'BLOCK', client_ip: '192.0.2.45' }]);
      const persistedScan = await second.scanStore.getById(account.id, scanId);
      expect(persistedScan).toMatchObject({ status: 'completed', targetUrl: expect.stringContaining('/api/v1/orders') });
      expect(persistedScan.testResults).toHaveLength(5);
      const metrics = await request(second.app)
        .get('/shield/api/metrics')
        .set('cookie', session.cookie);
      expect(metrics.status).toBe(200);
      expect(metrics.body.blocked).toBeGreaterThanOrEqual(1);
    } finally {
      await second.audit.pool.query('DELETE FROM security_events WHERE request_id = $1', [requestId]);
      await second.audit.pool.query('DELETE FROM security_scans WHERE id = $1', [scanId]);
      await second.audit.pool.query('DELETE FROM users WHERE email = $1', [email]);
      await second.close();
    }
  });

  it('allows only a verified workspace owner to create an independently owned account', async () => {
    const stack = await makeStack();
    const ownerEmail = `existing-owner-${randomUUID()}@example.test`;
    const owner = await createDashboardSession(stack.shield, ownerEmail, undefined, JWT_SECRET);
    const email = `provisioned-${randomUUID()}@example.test`;
    const created = await request(stack.gateway)
      .post('/api/v1/users')
      .set('cookie', owner.cookie)
      .send({ email });

    expect(created.status).toBe(201);
    expect(created.body.data).toMatchObject({ email, role: 'owner', active: true, verified: false });
    expect((await stack.shield.dashboardAccounts.getByEmail(email))).toMatchObject({ email, verified: false });

    const analystToken = jwt.sign(
      { sub: 'test-analyst', role: 'analyst', scope: 'read', iss: 'api-shield' },
      JWT_SECRET,
      { algorithm: 'HS256' },
    );
    const deniedEmail = `denied-${randomUUID()}@example.test`;
    const denied = await request(stack.gateway)
      .post('/api/v1/users')
      .set('authorization', `Bearer ${analystToken}`)
      .send({ email: deniedEmail });
    expect(denied.status).toBe(403);
    expect((await stack.shield.dashboardAccounts.list()).some((entry) => entry.email === deniedEmail)).toBe(false);

    const anonymousEmail = `anonymous-${randomUUID()}@example.test`;
    const anonymous = await request(stack.gateway)
      .post('/api/v1/users')
      .send({ email: anonymousEmail });
    expect(anonymous.status).toBe(401);
    expect((await stack.shield.dashboardAccounts.list()).some((entry) => entry.email === anonymousEmail)).toBe(false);
  });

  it('authenticates email dashboard sessions and rejects legacy analyst tokens', async () => {
    const stack = await makeStack();
    const email = `admin-${randomUUID()}@example.test`;
    const session = await createDashboardSession(stack.shield, email, undefined, JWT_SECRET);
    const cookie = session.cookie;
    expect((await request(stack.gateway).get('/shield/api/me').set('cookie', cookie)).body.user.role).toBe('owner');
    expect((await request(stack.gateway).get('/api/v1/services').set('cookie', cookie)).status).toBe(200);

    const analyst = jwt.sign(
      { sub: 'test-analyst', role: 'analyst', scope: 'read', iss: 'api-shield' },
      JWT_SECRET,
      { algorithm: 'HS256' },
    );
    expect((await request(stack.gateway).get('/shield/api/metrics').set('authorization', `Bearer ${analyst}`)).status).toBe(401);
    expect((await request(stack.gateway).get('/api/v1/services').set('authorization', `Bearer ${analyst}`)).status).toBe(403);
  });

  it('does not log passwords, tokens, cookies, or Authorization values', async () => {
    const stack = await makeStack();
    const secrets = [
      'test-only-password-marker',
      'test-only-bearer-token-marker',
      'test-only-cookie-marker',
      'test-only-api-key-marker',
    ];
    const response = await request(stack.gateway)
      .post('/api/v1/echo')
      .set('x-api-key', API_KEY)
      .set('authorization', `Bearer ${secrets[1]}`)
      .set('cookie', `session=${secrets[2]}`)
      .send({ password: secrets[0], note: 'normal test payload' });
    expect(response.status).toBe(202);
    const logs = JSON.stringify(stack.shield.audit.recent());
    for (const secret of secrets) expect(logs).not.toContain(secret);
    expect(logs).not.toContain(API_KEY);
  });
});
