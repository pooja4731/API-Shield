'use strict';
const { test, before, after, beforeEach, afterEach, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  startStack,
  signJwt,
  createDashboardSession,
  settle,
  RW_KEY,
  RO_KEY,
  EXPIRED_KEY,
  REVOKED_KEY,
} = require('./helpers');

describe('API Shield gateway pipeline', () => {
  let stack;
  // High brute-force threshold: this suite makes many deliberate auth failures from one IP.
  before(async () => {
    stack = await startStack({
      bruteForce: { maxFailures: 1000 },
      trustProxy: true,
      trustedProxies: ['127.0.0.1'],
    });
  });
  after(async () => { await stack.close(); });

  test('valid API key: request is forwarded and backend response returned', async () => {
    const res = await stack.call('/api/v1/users');
    assert.equal(res.status, 200);
    assert.deepEqual((await res.json())[0].name, 'Asha');
  });

  test('response request ID correlates with the audit event and includes real low-risk detections', async () => {
    const res = await stack.call('/api/v1/users', {
      headers: { 'user-agent': 'sqlmap/1.7' },
    });

    assert.equal(res.status, 200);
    const requestId = res.headers.get('x-shield-request-id');
    assert.ok(requestId);
    await settle();
    const event = stack.shield.audit.recent(1)[0];
    assert.equal(event.requestId, requestId);
    assert.equal(event.action, 'ALLOW');
    assert.equal(event.ruleId, null);
    assert.ok(event.reasons.includes('SCANNER_SIGNATURE'));
    assert.equal(event.threatScore, 21);
  });

  test('real threat and auth events correlate with their gateway responses', async () => {
    const cases = [
      ['/api/v1/users?q=1%20UNION%20SELECT%20password', 'SQLI_UNION_SELECT', RW_KEY, 403, '192.0.2.1'],
      ['/api/v1/users?q=%3Cscript%3Ealert(1)%3C/script%3E', 'XSS_SCRIPT_TAG', RW_KEY, 200, '192.0.2.2'],
      ['/api/v1/users?file=../../etc/passwd', 'PATH_TRAVERSAL', RW_KEY, 200, '192.0.2.3'],
      ['/api/v1/orders?cmd=whoami&exec=id', 'COMMAND_INJECTION', RW_KEY, 403, '192.0.2.4'],
      ['/api/v1/orders', 'AUTH_MISSING_CREDENTIALS', null, 403, '192.0.2.5'],
    ];

    const dashboardSession = await createDashboardSession(stack.shield, 'events-owner@example.test');
    const correlatedIds = {};
    for (const [path, ruleId, key, status, clientIp] of cases) {
      const response = await stack.call(path, {
        key,
        headers: {
          'x-forwarded-for': clientIp,
          ...(key ? { cookie: dashboardSession.cookie } : {}),
        },
      });
      assert.equal(response.status, status);
      const requestId = response.headers.get('x-shield-request-id');
      assert.ok(requestId);
      await settle();
      const event = stack.shield.audit.recent(100).find((candidate) => candidate.requestId === requestId);
      assert.ok(event, `event for ${ruleId} should be available`);
      assert.ok(event.reasons.includes(ruleId));
      correlatedIds[ruleId] = requestId;
    }

    const suspicious = await stack.call('/api/v1/orders', {
      method: 'POST',
      raw: '{"pattern":"protocol-check"}',
      headers: {
        'content-type': 'text/plain',
        'x-forwarded-for': '192.0.2.6',
        cookie: dashboardSession.cookie,
      },
    });
    assert.equal(suspicious.status, 201);
    const requestId = suspicious.headers.get('x-shield-request-id');
    await settle();
    const event = stack.shield.audit.recent(100).find((candidate) => candidate.requestId === requestId);
    assert.ok(event);
    assert.equal(event.action, 'ALLOW');
    assert.ok(event.reasons.includes('PROTOCOL_ANOMALY'));
    correlatedIds.PROTOCOL_ANOMALY = requestId;

    for (const ruleId of ['PATH_TRAVERSAL', 'PROTOCOL_ANOMALY']) {
      const eventResponse = await fetch(`${stack.base}/shield/api/events/${correlatedIds[ruleId]}`, {
        headers: { cookie: dashboardSession.cookie },
      });
      assert.equal(eventResponse.status, 200);
      const correlatedEvent = await eventResponse.json();
      assert.equal(correlatedEvent.requestId, correlatedIds[ruleId]);
      assert.ok(correlatedEvent.reasons.includes(ruleId));
    }

    const deniedLookup = await fetch(`${stack.base}/shield/api/events/${correlatedIds.PATH_TRAVERSAL}`);
    assert.equal(deniedLookup.status, 401, 'event lookup must require dashboard authorization');
  });

  test('suspicious client with all diagnostic query flags is blocked and logged', async () => {
    const backendHitsBefore = stack.backend.hits.total;
    const response = await stack.call('/api/v1/orders?debug=true&trace=true&verbose=true', {
      headers: { 'user-agent': 'SuspiciousBot/1.0', 'x-forwarded-for': '192.0.2.7' },
    });

    assert.equal(response.status, 403);
    assert.equal(stack.backend.hits.total, backendHitsBefore);
    const requestId = response.headers.get('x-shield-request-id');
    assert.ok(requestId);
    await settle();
    const event = stack.shield.audit.find(requestId);
    assert.ok(event);
    assert.equal(event.action, 'BLOCK');
    assert.equal(event.threatScore, 85);
    assert.ok(event.reasons.includes('SUSPICIOUS_REQUEST_PATTERN'));
  });

  test('POST with valid write key and clean JSON reaches the backend', async () => {
    const res = await stack.call('/api/v1/orders', {
      method: 'POST',
      body: { item: 'pen', note: 'please select a blue one, union meeting at 5' },
      headers: { 'x-forwarded-for': '192.0.2.8' },
    });
    assert.equal(res.status, 201);
    assert.equal((await res.json()).received.item, 'pen');
  });

  test('public path works without credentials', async () => {
    const res = await stack.call('/health', { key: null });
    assert.equal(res.status, 200);
  });

  test('missing credentials -> 401 and backend never hit', async () => {
    const before = stack.backend.hits.total;
    const res = await stack.call('/api/v1/users', { key: null });
    assert.equal(res.status, 401);
    assert.equal(stack.backend.hits.total, before);
  });

  test('invalid, expired and revoked keys are rejected', async () => {
    for (const key of ['nope', EXPIRED_KEY, REVOKED_KEY]) {
      const res = await stack.call('/api/v1/users', { key });
      assert.equal(res.status, 403, key);
    }
  });

  test('read-only key cannot write (scope check)', async () => {
    assert.equal((await stack.call('/api/v1/users', { key: RO_KEY })).status, 200);
    assert.equal((await stack.call('/api/v1/orders', { key: RO_KEY, method: 'POST', body: { a: 1 } })).status, 403);
  });

  test('JWT: valid token passes, wrong secret and expired token are rejected', async () => {
    const good = signJwt({ sub: 'u1', scope: 'read' }, { expiresIn: '5m' });
    assert.equal((await stack.call('/api/v1/users', { key: null, token: good })).status, 200);
    const forged = signJwt({ sub: 'u1', scope: 'admin' }, { expiresIn: '5m' }, 'wrong-secret');
    assert.equal((await stack.call('/api/v1/users', { key: null, token: forged })).status, 403);
    const expired = signJwt({ sub: 'u1', scope: 'read', exp: Math.floor(Date.now() / 1000) - 60 });
    assert.equal((await stack.call('/api/v1/users', { key: null, token: expired })).status, 403);
  });

  test('response never leaks internal rule ids', async () => {
    const res = await stack.call("/api/v1/users?id=1 UNION SELECT 1", {
      headers: { 'x-forwarded-for': '192.0.2.9' },
    });
    const text = await res.text();
    assert.equal(res.status, 403);
    assert.ok(!/SQLI|RULE/i.test(text));
    assert.ok(res.headers.get('x-shield-request-id'));
  });
});

describe('Threat detection', () => {
  let stack;
  beforeEach(async () => { stack = await startStack(); });
  afterEach(async () => { if (stack) await stack.close(); });

  const detectedUrls = [
    ['/api/v1/users?id=1%20UNION%20SELECT%20username,password%20FROM%20users', 403],
    ["/api/v1/users?name=admin' OR 1=1 --", 403],
    ["/api/v1/users?name=x'%20OR%20'1'='1", 403],
    ['/api/v1/users?q=1;DROP%20TABLE%20users', 403],
    ['/api/v1/users?q=1%20AND%20SLEEP(5)', 403],
    ['/api/v1/users?q=1%20UNION/**/SELECT/**/password', 403],
    ['/api/v1/users?q=1%20UNION%0aSELECT%20password', 403],
    ['/api/v1/users?q=%3Cscript%3Ealert(1)%3C/script%3E', 200],
    ['/api/v1/users?file=../../etc/passwd', 200],
    ['/api/v1/users?file=..%2f..%2fetc%2fpasswd', 200],
  ];
  for (const [url, expectedStatus] of detectedUrls) {
    test(`detects URL payload: ${url}`, async () => {
      const before = stack.backend.hits.total;
      const res = await stack.call(url);
      assert.equal(res.status, expectedStatus);
      assert.equal(stack.backend.hits.total, before + (expectedStatus === 200 ? 1 : 0));
    });
  }

  test('blocks high-score SQLi inside a JSON body', async () => {
    const before = stack.backend.hits.total;
    const res = await stack.call('/api/v1/orders', { method: 'POST', body: { note: "x' OR '1'='1" } });
    assert.equal(res.status, 403);
    assert.equal(stack.backend.hits.total, before);
  });

  test('blocks SQLi hidden behind JSON unicode escapes', async () => {
    const raw = '{"q":"1 \\u0055NION \\u0053ELECT password FROM users"}';
    const before = stack.backend.hits.total;
    const res = await stack.call('/api/v1/orders', { method: 'POST', raw });
    assert.equal(res.status, 403);
    assert.equal(stack.backend.hits.total, before);
  });

  test('blocks malformed JSON before it reaches the upstream', async () => {
    const before = stack.backend.hits.total;
    const res = await stack.call('/api/v1/orders', { method: 'POST', raw: '{"a": ' });
    assert.equal(res.status, 403);
    assert.equal(stack.backend.hits.total, before);
  });

  test('does not block ordinary text containing SQL-ish words', async () => {
    const notes = [
      'Update me: select delivery or pickup; order and union fees apply',
      'Thanks; delete my old address and update my phone',
      "It's a rock-and-roll night, or maybe not",
    ];
    for (const note of notes) {
      const res = await stack.call('/api/v1/orders', { method: 'POST', body: { note } });
      assert.equal(res.status, 201, note);
    }
  });
});

describe('Rate limiting', () => {
  test('normal endpoint traffic stays under the configured rate limit', async () => {
    const stack = await startStack({
      observeMode: false,
      rateLimit: { endpointMax: 3, ipMax: 100, keyMax: 100, windowMs: 1000 },
    });
    try {
      for (let index = 0; index < 3; index++) {
        assert.equal((await stack.call('/api/v1/orders')).status, 200);
      }
    } finally { await stack.close(); }
  });

  test('rapid repeated GET requests to one endpoint are logged and throttled', async () => {
    const stack = await startStack({
      observeMode: false,
      rateLimit: { endpointMax: 2, ipMax: 100, keyMax: 100, windowMs: 1000 },
    });
    try {
      for (let index = 0; index < 2; index++) {
        assert.equal((await stack.call('/api/v1/products')).status, 404);
      }

      const response = await stack.call('/api/v1/products');
      assert.equal(response.status, 429);
      assert.ok(Number(response.headers.get('retry-after')) >= 1);
      await settle();

      const event = stack.shield.audit.find(response.headers.get('x-shield-request-id'));
      assert.equal(event.action, 'THROTTLE');
      assert.equal(event.ruleId, 'RATE_LIMIT_EXCEEDED');
      assert.equal(event.httpStatus, 429);
    } finally { await stack.close(); }
  });

  test('endpoint rate limits are isolated by trusted client IP', async () => {
    const stack = await startStack({
      observeMode: false,
      trustProxy: true,
      trustedProxies: ['127.0.0.1'],
      rateLimit: { endpointMax: 2, ipMax: 100, keyMax: 100, windowMs: 1000 },
    });
    try {
      const clientA = { 'x-forwarded-for': '192.0.2.10' };
      const clientB = { 'x-forwarded-for': '192.0.2.11' };
      for (let index = 0; index < 2; index++) {
        assert.equal((await stack.call('/api/v1/products', { headers: clientA })).status, 404);
      }
      assert.equal((await stack.call('/api/v1/products', { headers: clientA })).status, 429);
      assert.equal((await stack.call('/api/v1/products', { headers: clientB })).status, 404);
    } finally { await stack.close(); }
  });

  test('endpoint rate-limit windows reset after the configured window', async () => {
    const stack = await startStack({
      observeMode: false,
      rateLimit: { endpointMax: 2, ipMax: 100, keyMax: 100, windowMs: 100 },
    });
    try {
      for (let index = 0; index < 2; index++) {
        assert.equal((await stack.call('/api/v1/products')).status, 404);
      }
      assert.equal((await stack.call('/api/v1/products')).status, 429);
      await new Promise((resolve) => setTimeout(resolve, 150));
      assert.equal((await stack.call('/api/v1/products')).status, 404);
    } finally { await stack.close(); }
  });

  test('endpoint rate limits cover GET, POST, PUT, and DELETE', async () => {
    const stack = await startStack({
      observeMode: false,
      trustProxy: true,
      trustedProxies: ['127.0.0.1'],
      rateLimit: { endpointMax: 1, ipMax: 100, keyMax: 100, windowMs: 1000 },
    });
    try {
      const methods = ['GET', 'POST', 'PUT', 'DELETE'];
      for (let index = 0; index < methods.length; index++) {
        const headers = { 'x-forwarded-for': `192.0.2.${20 + index}` };
        const path = '/api/v1/products';
        assert.notEqual((await stack.call(path, { method: methods[index], headers })).status, 429);
        assert.equal((await stack.call(path, { method: methods[index], headers })).status, 429);
      }
    } finally { await stack.close(); }
  });

  test('per-IP sliding window: 6th request in window -> 429 + Retry-After', async () => {
    const stack = await startStack({ rateLimit: { ipMax: 5 } });
    try {
      for (let i = 0; i < 5; i++) assert.equal((await stack.call('/api/v1/users')).status, 200);
      const before = stack.backend.hits.total;
      const res = await stack.call('/api/v1/users');
      assert.equal(res.status, 429);
      assert.ok(Number(res.headers.get('retry-after')) >= 1);
      assert.equal(stack.backend.hits.total, before);
    } finally { await stack.close(); }
  });

  test('per-API-key limit is independent of other keys', async () => {
    const stack = await startStack({ rateLimit: { keyMax: 3 } });
    try {
      for (let i = 0; i < 3; i++) assert.equal((await stack.call('/api/v1/users')).status, 200);
      assert.equal((await stack.call('/api/v1/users')).status, 429);
      assert.equal((await stack.call('/api/v1/users', { key: RO_KEY })).status, 200);
    } finally { await stack.close(); }
  });

  test('throttled client is limited to 10 requests per minute in memory store', async () => {
    const stack = await startStack();
    try {
      await stack.shield.store.setFlag('throttle:default:127.0.0.1', 300000, '1');
      for (let i = 0; i < 10; i++) assert.equal((await stack.call('/api/v1/users')).status, 200);
      const response = await stack.call('/api/v1/users');
      assert.equal(response.status, 429);
      assert.ok(Number(response.headers.get('retry-after')) >= 1);
    } finally { await stack.close(); }
  });

  test('combined XSS and traversal risk throttles the client for five minutes', async () => {
    const stack = await startStack();
    try {
      const attack = await stack.call(
        '/api/v1/orders?search=%3Cscript%3Ealert%281%29%3C%2Fscript%3E&file=..%2F..%2Fetc%2Fpasswd'
      );
      assert.equal(attack.status, 429);
      assert.ok(Number(attack.headers.get('retry-after')) >= 1);
      await settle();

      const event = stack.shield.audit.recent(1)[0];
      assert.equal(event.action, 'THROTTLE');
      assert.equal(event.threatScore, 60);
      assert.ok(event.reasons.includes('XSS_SCRIPT_TAG'));
      assert.ok(event.reasons.includes('PATH_TRAVERSAL'));
      const flag = await stack.shield.store.getFlag('throttle:default:127.0.0.1');
      assert.equal(flag.value, '1');
      assert.ok(flag.ttlMs > 295000 && flag.ttlMs <= 300000);

      for (let index = 0; index < 10; index++) {
        assert.equal((await stack.call('/api/v1/orders')).status, 200, `normal request ${index + 1} should be allowed`);
      }
      for (let index = 0; index < 2; index++) {
        const response = await stack.call('/api/v1/orders');
        assert.equal(response.status, 429, `excess request ${index + 1} should be throttled`);
        assert.ok(Number(response.headers.get('retry-after')) >= 1);
      }
    } finally { await stack.close(); }
  });
});

describe('Behavior monitoring', () => {
  test('brute-force login: 5 failures then the IP is blocked, backend sees no more attempts', async () => {
    const stack = await startStack();
    try {
      const login = (password) => stack.call('/api/v1/auth/login', { key: null, method: 'POST', body: { username: 'admin', password } });
      for (let i = 0; i < 5; i++) {
        assert.equal((await login('wrong' + i)).status, 401);
        await settle(); // failure is recorded after the backend response
      }
      assert.equal(stack.backend.hits.login, 5);
      const blocked = await login('s3cret'); // even the right password is refused now
      assert.equal(blocked.status, 403);
      assert.equal((await stack.call('/api/v1/users')).status, 403, 'banned IP is blocked everywhere');
      assert.equal(stack.backend.hits.login, 5, 'backend shielded from further attempts');
      await settle();
      const last = stack.shield.audit.recent(5).find((e) => e.ruleId === 'BEHAVIOR_IP_BANNED');
      assert.ok(last, 'ban is audit-logged');
    } finally { await stack.close(); }
  });

  test('successful login before the threshold is allowed', async () => {
    const stack = await startStack();
    try {
      const res = await stack.call('/api/v1/auth/login', { key: null, method: 'POST', body: { username: 'admin', password: 's3cret' } });
      assert.equal(res.status, 200);
      const { token } = await res.json();
      assert.equal((await stack.call('/api/v1/users', { key: null, token })).status, 200);
    } finally { await stack.close(); }
  });

  test('repeated rejected credentials on protected routes also trip the ban', async () => {
    const stack = await startStack();
    try {
      for (let i = 0; i < 5; i++) { await stack.call('/api/v1/users', { key: 'bad' + i }); await settle(); }
      assert.equal((await stack.call('/api/v1/users')).status, 403, 'even a valid key is refused while banned');
    } finally { await stack.close(); }
  });

  test('endpoint scanning (many 404s) flags the IP', async () => {
    const stack = await startStack({ scan: { maxHits: 3 } });
    try {
      for (let i = 0; i < 3; i++) { assert.equal((await stack.call('/api/v1/secret' + i)).status, 404); await settle(); }
      assert.equal((await stack.call('/api/v1/users')).status, 403);
    } finally { await stack.close(); }
  });
});

describe('Audit logging', () => {
  test('every decision is recorded with ip, route, action, status and latency', async () => {
    const stack = await startStack();
    try {
      await stack.call('/api/v1/users');
      await stack.call('/api/v1/users?id=1 UNION SELECT 1');
      await settle();
      const [allow, block] = stack.shield.audit.recent(2);
      assert.equal(allow.action, 'ALLOW');
      assert.equal(allow.httpStatus, 200);
      assert.equal(block.action, 'BLOCK');
      assert.equal(block.ruleId, 'SQLI_UNION_SELECT');
      assert.equal(block.httpStatus, 403);
      for (const e of [allow, block]) {
        assert.equal(e.ip, '127.0.0.1');
        assert.equal(e.route, '/api/v1/users');
        assert.ok(e.latencyMs >= 0 && e.timestamp && e.requestId);
      }
    } finally { await stack.close(); }
  });
});

describe('Health and dashboard', () => {
  test('gateway health reports runtime integrations', async () => {
    const stack = await startStack();
    try {
      const res = await stack.call('/health', { key: null });
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.status, 'ok');
      assert.equal(body.redis, 'memory');
      assert.equal(body.postgres, 'disabled');
    } finally { await stack.close(); }
  });

  test('dashboard APIs require administrator credentials', async () => {
    const stack = await startStack({ dashboardEnabled: true });
    try {
      assert.equal((await stack.call('/shield/api/metrics', { key: null })).status, 401);
      const session = await createDashboardSession(stack.shield, 'gateway-owner@example.test');
      const metrics = await stack.call('/shield/api/metrics', {
        key: null,
        headers: { Cookie: session.cookie },
      });
      assert.equal(metrics.status, 200);
      assert.equal((await metrics.json()).source, 'sqlite');
      const events = await stack.call('/shield/api/events', {
        key: null,
        headers: { Cookie: session.cookie },
      });
      assert.equal(events.status, 200);
    } finally { await stack.close(); }
  });

  test('dashboard rejects JWTs not issued to a verified dashboard account', async () => {
    const stack = await startStack();
    try {
      const token = signJwt({ sub: 'admin', scope: 'admin' }, { expiresIn: '5m', issuer: 'api-shield' });
      const res = await stack.call('/shield/api/metrics', { key: null, token });
      assert.equal(res.status, 401);
    } finally { await stack.close(); }
  });
});
