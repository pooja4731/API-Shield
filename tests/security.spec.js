'use strict';

const http = require('http');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const request = require('supertest');
const jwt = require('jsonwebtoken');
const Redis = require('ioredis');

const { createApp } = require('../src/app');
const { createBackend } = require('../backend-demo/server');
const { sha256 } = require('../src/utils');

const REDIS_URL = process.env.REDIS_URL || 'redis://127.0.0.1:6379';
const LIVE_GATEWAY = 'http://127.0.0.1:3000';
const LIVE_BACKEND = 'http://127.0.0.1:4000';

// Test-only secret and test-only keys (never real secrets)
const TEST_SECRET = 'qa-test-secret-key-at-least-32-bytes-long!!';
const TEST_RW_KEY = 'ask_qa_test_readwrite_001';
const TEST_RO_KEY = 'ask_qa_test_readonly_002';
const TEST_EXPIRED_KEY = 'ask_qa_test_expired_003';
const TEST_ADMIN_KEY = 'ask_qa_test_admin_004';

const TEST_KEYS = [
  { id: 'qa-rw', hash: sha256(TEST_RW_KEY), scopes: ['read', 'write'], active: true },
  { id: 'qa-ro', hash: sha256(TEST_RO_KEY), scopes: ['read'], active: true },
  { id: 'qa-exp', hash: sha256(TEST_EXPIRED_KEY), scopes: ['read'], active: true, expiresAt: '2020-01-01T00:00:00Z' },
  { id: 'qa-adm', hash: sha256(TEST_ADMIN_KEY), scopes: ['admin'], active: true },
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function signTestJwt(claims, opts = {}, secret = TEST_SECRET) {
  return jwt.sign(claims, secret, { algorithm: 'HS256', ...opts });
}

function makeAlgNoneJwt(payload) {
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${b64({ alg: 'none', typ: 'JWT' })}.${b64(payload)}.`;
}

async function startRealStack(overrides = {}) {
  const backend = createBackend({ jwtSecret: TEST_SECRET, demoPassword: 'qa-demo-password', gatewaySecret: '' });
  const backendPort = await backend.listen();
  const keyPrefix = `qa:${crypto.randomUUID()}:`;
  const shield = createApp({
    backendUrl: `http://127.0.0.1:${backendPort}`,
    gatewaySecret: '',
    jwtSecret: TEST_SECRET,
    apiKeys: TEST_KEYS,
    auditLogFile: null,
    redisUrl: REDIS_URL,
    databaseUrl: '',
    localDatabaseFile: ':memory:',
    keyPrefix,
    ...overrides,
  });
  const server = await new Promise((resolve) => {
    const s = shield.app.listen(0, () => resolve(s)); // dual-stack :: / 127.0.0.1
  });
  const port = server.address().port;
  return {
    shield,
    backend,
    server,
    port,
    keyPrefix,
    baseUrl: `http://127.0.0.1:${port}`,
    v6Url: `http://[::1]:${port}`,
    async close() {
      await new Promise((r) => server.close(r));
      await backend.close();
      await shield.close();
    },
  };
}

function httpRequest(urlStr, { method = 'GET', headers = {}, body = null, agent } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = http.request(
      {
        hostname: u.hostname.replace(/^\[|\]$/g, ''),
        port: u.port,
        path: u.pathname + u.search,
        method,
        headers,
        agent,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try { json = JSON.parse(text); } catch { /* non-json */ }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

describe('API Shield QA & Security Suite (Real Memurai + Real Gateway + Real Backend)', () => {
  let stack;
  let redis;

  beforeAll(async () => {
    redis = new Redis(REDIS_URL);
    const pong = await redis.ping();
    expect(pong).toBe('PONG');
    stack = await startRealStack({ bruteForce: { maxFailures: 1000, windowMs: 10000, banMs: 60000 } });
  });

  afterAll(async () => {
    if (stack) await stack.close();
    if (redis) await redis.quit();
  });

  // TEST 1
  test('Test 1: Valid key + normal request -> 200, request reaches backend', async () => {
    const beforeHits = stack.backend.hits.total;
    const res = await request(stack.server)
      .get('/api/v1/users')
      .set('x-api-key', TEST_RW_KEY);
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body)).toBe(true);
    expect(res.body[0].name).toBe('Asha');
    expect(stack.backend.hits.total).toBe(beforeHits + 1);
  });

  // TEST 2
  test('Test 2: Missing key / wrong key / expired token -> 401', async () => {
    const missing = await request(stack.server).get('/api/v1/users');
    const wrong = await request(stack.server).get('/api/v1/users').set('x-api-key', 'ask_wrong_key');
    const expiredJwt = signTestJwt({ sub: 'qa-user', scope: 'read', exp: Math.floor(Date.now() / 1000) - 120 });
    const expired = await request(stack.server).get('/api/v1/users').set('Authorization', `Bearer ${expiredJwt}`);
    const expiredKey = await request(stack.server).get('/api/v1/users').set('x-api-key', TEST_EXPIRED_KEY);

    expect(missing.status).toBe(401);
    expect(missing.body.error).toBe('unauthorized');
    expect(wrong.status).toBe(401);
    expect(expired.status).toBe(401);
    expect(expiredKey.status).toBe(401);
  });

  // TEST 3
  test('Test 3: Tampered JWT, and JWT with alg:none -> 401', async () => {
    const valid = signTestJwt({ sub: 'qa-user', scope: 'read' }, { expiresIn: '5m' });
    const parts = valid.split('.');
    const tamperedPayload = Buffer.from(JSON.stringify({ sub: 'admin', scope: 'admin' })).toString('base64url');
    const tampered = `${parts[0]}.${tamperedPayload}.${parts[2]}`;
    const algNone = makeAlgNoneJwt({ sub: 'admin', scope: 'admin' });

    const rTampered = await request(stack.server).get('/api/v1/users').set('Authorization', `Bearer ${tampered}`);
    const rAlgNone = await request(stack.server).get('/api/v1/users').set('Authorization', `Bearer ${algNone}`);

    expect(rTampered.status).toBe(401);
    expect(rAlgNone.status).toBe(401);
  });

  // TEST 4
  test('Test 4: Valid key but no permission -> 403', async () => {
    const res = await request(stack.server)
      .post('/api/v1/orders')
      .set('x-api-key', TEST_RO_KEY)
      .send({ item: 'book' });
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('forbidden');
  });

  // TEST 8
  test("Test 8: ' OR 1=1 -- and UNION SELECT -> blocked", async () => {
    const r1 = await request(stack.server)
      .get('/api/v1/users')
      .query({ name: "' OR 1=1 --" })
      .set('x-api-key', TEST_RW_KEY);
    const r2 = await request(stack.server)
      .get('/api/v1/users')
      .query({ q: '1 UNION SELECT username,password FROM users' })
      .set('x-api-key', TEST_RW_KEY);
    expect(r1.status).toBe(403);
    expect(r2.status).toBe(403);
  });

  // TEST 9
  test('Test 9: URL-encoded, double-encoded, mixed-case, and comment-obfuscated SQLi -> blocked', async () => {
    const rSingle = await request(stack.server)
      .get('/api/v1/users?q=%27%20OR%201%3D1')
      .set('x-api-key', TEST_RW_KEY);
    const rDouble = await request(stack.server)
      .get('/api/v1/users?q=%2527%2520OR%25201%253D1')
      .set('x-api-key', TEST_RW_KEY);
    const rCase = await request(stack.server)
      .get('/api/v1/users?q=1%20uNiOn%20SeLeCt%20password')
      .set('x-api-key', TEST_RW_KEY);
    const rSplitComment = await request(stack.server)
      .get('/api/v1/users?q=1%20UN/**/ION%20SELECT%20password')
      .set('x-api-key', TEST_RW_KEY);

    expect(rSingle.status).toBe(403);
    expect(rDouble.status).toBe(403);
    expect(rCase.status).toBe(403);
    expect(rSplitComment.status).toBe(403);
  });

  // TEST 10
  test('Test 10: SQLi inside nested JSON body, inside a header, and inside query string -> blocked', async () => {
    const rBody = await request(stack.server)
      .post('/api/v1/orders')
      .set('x-api-key', TEST_RW_KEY)
      .send({ customer: { profile: { bio: "' OR 1=1 --" } } });
    const rHeader = await request(stack.server)
      .get('/api/v1/users')
      .set('x-api-key', TEST_RW_KEY)
      .set('X-Custom-Header', "' OR 1=1 --");
    const rQuery = await request(stack.server)
      .get('/api/v1/users?filter=' + encodeURIComponent("' OR 1=1 --"))
      .set('x-api-key', TEST_RW_KEY);

    expect(rBody.status).toBe(403);
    expect(rQuery.status).toBe(403);
    expect(rHeader.status).toBe(403);
  });

  // TEST 11
  test('Test 11: False positives: "O\'Brien" and "select the union rep" -> must NOT be blocked', async () => {
    const r1 = await request(stack.server)
      .post('/api/v1/orders')
      .set('x-api-key', TEST_RW_KEY)
      .send({ name: "O'Brien", note: 'select the union rep' });
    const r2 = await request(stack.server)
      .get('/api/v1/users')
      .query({ name: "O'Brien", note: 'select the union rep' })
      .set('x-api-key', TEST_RW_KEY);
    expect(r1.status).toBe(201);
    expect(r2.status).toBe(200);
  });

  // TEST 12
  test('Test 12: <script>alert(1)</script> -> blocked', async () => {
    const rQuery = await request(stack.server)
      .get('/api/v1/users')
      .query({ q: '<script>alert(1)</script>' })
      .set('x-api-key', TEST_RW_KEY);
    const rBody = await request(stack.server)
      .post('/api/v1/orders')
      .set('x-api-key', TEST_RW_KEY)
      .send({ comment: '<script>alert(1)</script>' });
    expect(rQuery.status).toBe(403);
    expect(rBody.status).toBe(403);
  });

  // TEST 13
  test('Test 13: Malformed JSON -> 400', async () => {
    const res = await request(stack.server)
      .post('/api/v1/orders')
      .set('x-api-key', TEST_RW_KEY)
      .set('Content-Type', 'application/json')
      .send('{"broken": ');
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('bad_request');
  });

  // TEST 14
  test('Test 14: 10 MB body -> 413', async () => {
    const bigPayload = Buffer.alloc(10 * 1024 * 1024, 'a');
    const res = await httpRequest(`${stack.baseUrl}/api/v1/orders`, {
      method: 'POST',
      headers: {
        'x-api-key': TEST_RW_KEY,
        'content-type': 'application/json',
        'content-length': String(bigPayload.length),
      },
      body: bigPayload,
    });
    expect(res.status).toBe(413);
    expect(res.json && res.json.error).toBe('payload_too_large');
  });

  // TEST 20
  test('Test 20: Direct curl to the backend port, bypassing the gateway -> must fail', () => {
    const out = execFileSync('curl.exe', ['-s', '-i', `${LIVE_BACKEND}/api/v1/users`], { encoding: 'utf8' });
    const statusLine = out.split(/\r?\n/)[0];
    expect(statusLine).toMatch(/403 Forbidden/);
    expect(out).toContain('direct_access_forbidden');
  });

  // TEST 22 (file/memory audit sink inspection; live Postgres checked separately)
  test('Test 22 (audit sink check): Blocked requests logged & passwords/tokens/API keys redacted', async () => {
    const fileStack = await startRealStack({
      auditLogFile: require('path').join(__dirname, 'scratch-audit.jsonl'),
    });
    try {
      const secretPass = 'SuperSecretPassword999!';
      await request(fileStack.server)
        .post('/api/v1/auth/login')
        .send({ username: 'admin', password: secretPass });
      await request(fileStack.server)
        .get('/api/v1/users?q=' + encodeURIComponent("' OR 1=1 --"))
        .set('x-api-key', TEST_RW_KEY);
      const jwtTok = signTestJwt({ sub: 'qa-user', scope: 'read' }, { expiresIn: '5m' });
      await request(fileStack.server)
        .get('/api/v1/users?q=' + encodeURIComponent('<script>alert(1)</script>'))
        .set('Authorization', `Bearer ${jwtTok}`);
      await sleep(50);

      const events = fileStack.shield.audit.recent(10);
      const rawText = JSON.stringify(events);
      const blocked = events.filter((e) => e.action === 'BLOCK');
      expect(blocked.length).toBeGreaterThanOrEqual(2);
      expect(rawText).not.toContain(secretPass);
      expect(rawText).not.toContain(TEST_RW_KEY);
      expect(rawText).not.toContain(jwtTok);
    } finally {
      await fileStack.close();
      try { require('fs').unlinkSync(require('path').join(__dirname, 'scratch-audit.jsonl')); } catch {}
    }
  });

  // TEST 25
  test('Test 25: Dashboard opened without login -> access denied', async () => {
    const uiRes = await httpRequest(`${LIVE_GATEWAY}/dashboard`);
    const metricsRes = await httpRequest(`${LIVE_GATEWAY}/shield/api/metrics`);
    const eventsRes = await httpRequest(`${LIVE_GATEWAY}/shield/api/events`);
    const streamRes = await httpRequest(`${LIVE_GATEWAY}/shield/api/stream`);
    expect(uiRes.status).toBe(200);
    expect(metricsRes.status).toBe(403);
    expect(eventsRes.status).toBe(403);
    expect(streamRes.status).toBe(403);
  });
});

describe('Regression Tests for Fixes 1–5', () => {
  // Regression 1: 403 for read-only key + 6 INSUFFICIENT_SCOPE requests do NOT cause IP ban
  test('Regression Fix 1: RO key gets 403 on write, and 6 INSUFFICIENT_SCOPE requests do not ban IP', async () => {
    const regStack = await startRealStack({
      bruteForce: { maxFailures: 5, windowMs: 10000, banMs: 60000 },
    });
    try {
      for (let i = 0; i < 6; i++) {
        const res = await request(regStack.server)
          .post('/api/v1/orders')
          .set('x-api-key', TEST_RO_KEY)
          .send({ item: 'pen' });
        expect(res.status).toBe(403);
        await sleep(20);
      }
      // IP must NOT be banned: a valid RW request still succeeds with 200
      const ok = await request(regStack.server)
        .get('/api/v1/users')
        .set('x-api-key', TEST_RW_KEY);
      expect(ok.status).toBe(200);
    } finally {
      await regStack.close();
    }
  });

  // Regression 2: UN/**/ION SELECT blocked in query and body
  test('Regression Fix 2: UN/**/ION SELECT blocked in both query string and JSON body', async () => {
    const regStack = await startRealStack();
    try {
      const rQuery = await request(regStack.server)
        .get('/api/v1/users?q=UN/**/ION%20SELECT%201')
        .set('x-api-key', TEST_RW_KEY);
      const rBody = await request(regStack.server)
        .post('/api/v1/orders')
        .set('x-api-key', TEST_RW_KEY)
        .send({ note: 'UN/**/ION SELECT password FROM users' });
      expect(rQuery.status).toBe(403);
      expect(rBody.status).toBe(403);
    } finally {
      await regStack.close();
    }
  });

  // Regression 3: SQLi in X-Custom-Header blocked, normal User-Agent & Cookie NOT blocked
  test('Regression Fix 3: SQLi in X-Custom-Header blocked, normal browser User-Agent and Cookie allowed', async () => {
    const regStack = await startRealStack();
    try {
      const rBlocked = await request(regStack.server)
        .get('/api/v1/users')
        .set('x-api-key', TEST_RW_KEY)
        .set('X-Custom-Header', '1 UNION SELECT password FROM users');
      const rNormal = await request(regStack.server)
        .get('/api/v1/users')
        .set('x-api-key', TEST_RW_KEY)
        .set('User-Agent', "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0; O'Brien")
        .set('Cookie', "session=abc123; note=' OR 1=1 --; union_select=false");
      expect(rBlocked.status).toBe(403);
      expect(rNormal.status).toBe(200);
    } finally {
      await regStack.close();
    }
  });

  // Regression 4: Malformed JSON gives 400; malformed JSON + SQLi gives 403; logged as security event
  test('Regression Fix 4: Malformed JSON returns 400 and is audit-logged; malformed JSON + SQLi returns 403', async () => {
    const regStack = await startRealStack();
    try {
      const rMalformed = await request(regStack.server)
        .post('/api/v1/orders')
        .set('x-api-key', TEST_RW_KEY)
        .set('Content-Type', 'application/json')
        .send('{"item": ');
      const rMalformedPlusSqli = await request(regStack.server)
        .post('/api/v1/orders')
        .set('x-api-key', TEST_RW_KEY)
        .set('Content-Type', 'application/json')
        .send('{"item": "\' OR 1=1 --');
      await sleep(30);

      expect(rMalformed.status).toBe(400);
      expect(rMalformed.body.error).toBe('bad_request');
      expect(rMalformedPlusSqli.status).toBe(403);
      expect(rMalformedPlusSqli.body.error).toBe('forbidden');

      const events = regStack.shield.audit.recent(5);
      const malEvent = events.find((e) => e.ruleId === 'MALFORMED_JSON');
      expect(malEvent).toBeDefined();
      expect(malEvent.httpStatus).toBe(400);
    } finally {
      await regStack.close();
    }
  });

  // Regression 5: Direct request to 127.0.0.1:4000 gives 403, gateway on :3000 gives 200
  test('Regression Fix 5: Direct 127.0.0.1:4000 (including /health & forged header) gives 403; :3000 gives 200', async () => {
    const directUsers = await httpRequest(`${LIVE_BACKEND}/api/v1/users`);
    const directHealth = await httpRequest(`${LIVE_BACKEND}/health`);
    const directForged = await httpRequest(`${LIVE_BACKEND}/api/v1/users`, {
      headers: { 'x-shield-gateway-secret': 'forged-secret' },
    });

    expect(directUsers.status).toBe(403);
    expect(directUsers.json && directUsers.json.error).toBe('direct_access_forbidden');
    expect(directHealth.status).toBe(403);
    expect(directForged.status).toBe(403);

    const liveJwt = signTestJwt({ sub: 'qa-live', scope: 'read' }, { expiresIn: '2m' }, process.env.JWT_SECRET);
    const viaGateway = await httpRequest(`${LIVE_GATEWAY}/api/v1/users`, {
      headers: { Authorization: `Bearer ${liveJwt}` },
    });
    expect(viaGateway.status).toBe(200);
  });
});

describe('Rate Limiting & Concurrency Suite (Tests 5, 6, 7, 21 against Real Memurai)', () => {
  let redis;
  beforeAll(async () => { redis = new Redis(REDIS_URL); });
  afterAll(async () => { await redis.quit(); });

  // TEST 5 & TEST 6
  test('Test 5 & 6: 101 requests in 1 minute (limit 100) -> 101st gets 429 + Retry-After, then 200 after window reset', async () => {
    const rlStack = await startRealStack({
      rateLimit: { windowMs: 60000, ipMax: 100, keyMax: 100 },
    });
    try {
      for (let i = 1; i <= 100; i++) {
        const res = await httpRequest(`${rlStack.baseUrl}/api/v1/users`, {
          headers: { 'x-api-key': TEST_RW_KEY },
        });
        expect(res.status).toBe(200);
      }
      const res101 = await httpRequest(`${rlStack.baseUrl}/api/v1/users`, {
        headers: { 'x-api-key': TEST_RW_KEY },
      });
      expect(res101.status).toBe(429);
      expect(Number(res101.headers['retry-after'])).toBeGreaterThanOrEqual(1);

      // Test 6: Wait for the 60s window to expire and verify 200 again
      await sleep(61000);
      const afterReset = await httpRequest(`${rlStack.baseUrl}/api/v1/users`, {
        headers: { 'x-api-key': TEST_RW_KEY },
      });
      expect(afterReset.status).toBe(200);
    } finally {
      await rlStack.close();
    }
  });

  // TEST 7
  test('Test 7: Burst at window edge (59th and 61st second) -> verify sliding vs fixed window', async () => {
    const rlStack = await startRealStack({
      rateLimit: { windowMs: 60000, ipMax: 100, keyMax: 100 },
    });
    try {
      const secNow = new Date().getSeconds();
      const waitMs = ((58 - secNow + 60) % 60) * 1000 + 200;
      await sleep(waitMs);

      let okBefore = 0;
      for (let i = 0; i < 60; i++) {
        const r = await httpRequest(`${rlStack.baseUrl}/api/v1/users`, { headers: { 'x-api-key': TEST_RW_KEY } });
        if (r.status === 200) okBefore++;
      }
      await sleep(2200);

      let okAfter = 0;
      let throttledAfter = 0;
      for (let i = 0; i < 60; i++) {
        const r = await httpRequest(`${rlStack.baseUrl}/api/v1/users`, { headers: { 'x-api-key': TEST_RW_KEY } });
        if (r.status === 200) okAfter++;
        else if (r.status === 429) throttledAfter++;
      }
      console.log(`[TEST 7 OBSERVED] Burst1@59s ok=${okBefore}/60, Burst2@61s ok=${okAfter}/60, throttled=${throttledAfter}/60`);
      expect(okBefore).toBe(60);
      expect(okAfter).toBe(40);
      expect(throttledAfter).toBe(20);
    } finally {
      await rlStack.close();
    }
  });

  // TEST 21
  test('Test 21: 1000 parallel requests -> counters exact, no race condition', async () => {
    const concStack = await startRealStack({
      rateLimit: { windowMs: 60000, ipMax: 100, keyMax: 100 },
    });
    const agent = new http.Agent({ keepAlive: true, maxSockets: 200 });
    try {
      const reqs = Array.from({ length: 1000 }, () =>
        httpRequest(`${concStack.baseUrl}/api/v1/users`, {
          headers: { 'x-api-key': TEST_RW_KEY },
          agent,
        })
      );
      const results = await Promise.all(reqs);
      const count200 = results.filter((r) => r.status === 200).length;
      const count429 = results.filter((r) => r.status === 429).length;
      const zcardIp = await redis.zcard(`${concStack.keyPrefix}rl:ip:127.0.0.1`);
      console.log(`[TEST 21 OBSERVED] 200=${count200}, 429=${count429}, Redis ZCARD=${zcardIp}`);

      expect(count200).toBe(100);
      expect(count429).toBe(900);
      expect(zcardIp).toBe(100);
    } finally {
      agent.destroy();
      await concStack.close();
    }
  });
});

describe('Brute-force, IP Isolation & Spoofing Suite (Tests 15, 16, 17, 18)', () => {
  // TEST 15, 16, 17, 18
  test('Test 15, 16, 17, 18: 6 wrong logins block IP A, X-Forwarded-For spoofing ignored, IP B works, TTL expires', async () => {
    const bfStack = await startRealStack({
      trustProxy: false,
      publicPaths: ['/health', '/api/v1/auth/login'],
      bruteForce: { maxFailures: 5, windowMs: 10000, banMs: 60000 },
    });
    try {
      const attempts = [];
      for (let i = 1; i <= 6; i++) {
        const res = await httpRequest(`${bfStack.baseUrl}/api/v1/auth/login`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-forwarded-for': `203.0.113.${i}`,
          },
          body: JSON.stringify({ username: 'admin', password: `wrong-${i}` }),
        });
        attempts.push(res.status);
        await sleep(30);
      }
      console.log('[TEST 15/18 OBSERVED] 6 wrong login statuses:', attempts);
      expect(attempts.slice(0, 5)).toEqual([401, 401, 401, 401, 401]);
      expect([403, 429]).toContain(attempts[5]);

      const spoofed = await httpRequest(`${bfStack.baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-forwarded-for': '198.51.100.77',
        },
        body: JSON.stringify({ username: 'admin', password: 'qa-demo-password' }),
      });
      expect(spoofed.status).toBe(403);

      const ipB = await httpRequest(`${bfStack.v6Url}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'qa-demo-password' }),
      });
      console.log('[TEST 16 OBSERVED] IP B (::1) login status:', ipB.status);
      expect(ipB.status).toBe(200);
      expect(ipB.json && typeof ipB.json.token).toBe('string');

      await sleep(61000);
      const afterBan = await httpRequest(`${bfStack.baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'qa-demo-password' }),
      });
      console.log('[TEST 17 OBSERVED] IP A after ban TTL status:', afterBan.status);
      expect(afterBan.status).toBe(200);
    } finally {
      await bfStack.close();
    }
  });
});
