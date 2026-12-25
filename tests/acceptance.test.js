'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { startStack, signJwt, createDashboardSession, RW_KEY, SECRET, settle } = require('./helpers');
const { loadConfig } = require('../src/config');
const { BehaviorMonitor } = require('../src/services/behaviorMonitor');
const { MemoryStore } = require('../src/services/store');
const behaviorCheck = require('../src/middleware/behaviorCheck');

async function withStack(t, overrides = {}) {
  const stack = await startStack(overrides);
  t.after(() => stack.close());
  return stack;
}

test('acceptance: normal JSON requests reach the upstream unchanged', async (t) => {
  const stack = await withStack(t);
  const payload = {
    item: 'pen',
    note: 'preserve this text: union fees are part of the order',
    nested: { count: 2 },
  };
  const response = await request(stack.shield.app)
    .post('/api/v1/orders')
    .set('x-api-key', RW_KEY)
    .send(payload);

  assert.equal(response.status, 201);
  assert.deepEqual(response.body.received, payload);
  assert.equal(stack.backend.hits.total, 1);
});

test('acceptance: normal, SQL injection, normal is evaluated per request', async (t) => {
  const stack = await withStack(t);
  const normalBefore = await request(stack.shield.app)
    .get('/api/v1/users')
    .set('x-api-key', RW_KEY);
  assert.equal(normalBefore.status, 200);

  const malicious = await request(stack.shield.app)
    .get('/api/v1/users?q=1%20UNION%20SELECT%20password')
    .set('x-api-key', RW_KEY);
  assert.equal(malicious.status, 403);

  const normalAfter = await request(stack.shield.app)
    .get('/api/v1/users')
    .set('x-api-key', RW_KEY);
  assert.equal(normalAfter.status, 200);
});

test('acceptance: GET orders returns the demo backend collection through the gateway', async (t) => {
  const stack = await withStack(t);
  const response = await request(stack.shield.app)
    .get('/api/v1/orders?page=1&limit=10')
    .set('x-api-key', RW_KEY);

  assert.equal(response.status, 200);
  assert.match(response.headers['content-type'], /application\/json/);
  assert.deepEqual(response.body, []);

  const created = await request(stack.shield.app)
    .post('/api/v1/orders')
    .set('x-api-key', RW_KEY)
    .send({ item: 'test order' });
  assert.equal(created.status, 201);

  const collection = await request(stack.shield.app)
    .get('/api/v1/orders?page=1&limit=10')
    .set('x-api-key', RW_KEY);
  assert.deepEqual(collection.body, [created.body]);
  assert.equal(stack.backend.hits.total, 3);
});

test('acceptance: SQL injection is blocked and appears in the dashboard threat feed', async (t) => {
  const stack = await withStack(t);
  const session = await createDashboardSession(stack.shield, 'owner@acceptance.test');
  const before = stack.backend.hits.total;
  const blocked = await request(stack.shield.app)
    .get('/api/v1/users')
    .query({ q: '1 UNION SELECT password FROM users' })
    .set('x-api-key', RW_KEY)
    .set('Cookie', session.cookie);

  assert.equal(blocked.status, 403);
  assert.equal(stack.backend.hits.total, before);
  await settle();

  const feed = await request(stack.shield.app)
    .get('/shield/api/events')
    .set('Cookie', session.cookie);
  assert.equal(feed.status, 200);
  assert.ok(feed.body.data.some((event) => (
    event.action === 'BLOCK' && event.ruleId === 'SQLI_UNION_SELECT'
  )));
});

test('acceptance: the 101st request in a minute is throttled by the default limit', async (t) => {
  const stack = await withStack(t);
  for (let index = 0; index < 100; index++) {
    const response = await request(stack.shield.app)
      .get('/api/v1/users')
      .set('x-api-key', RW_KEY);
    assert.equal(response.status, 200, `request ${index + 1} should be allowed`);
  }

  const response = await request(stack.shield.app)
    .get('/api/v1/users')
    .set('x-api-key', RW_KEY);
  assert.equal(response.status, 429);
  assert.ok(Number(response.headers['retry-after']) >= 1);
});

test('acceptance: a traffic spike raises the behaviour score after ten baseline windows', async (t) => {
  const windowMs = 1000;
  const store = new MemoryStore();
  t.after(() => store.close());
  const monitor = new BehaviorMonitor(loadConfig({
    behaviorBaseline: { windowMs, minWindows: 10, alpha: 0.3 },
  }), store);
  const client = { ip: '192.0.2.25', apiKey: null, method: 'GET', path: '/steady' };

  for (let window = 0; window < 10; window++) {
    const now = window * windowMs + 10;
    const baseline = monitor.assess(client, now);
    assert.equal(baseline.score, 0, 'score remains zero during warm-up');
    monitor.recordOutcome(client, 'ALLOW', 200, now);
  }

  const spikeStart = 10 * windowMs + 10;
  let spike = monitor.assess(client, spikeStart);
  for (let requestIndex = 1; requestIndex < 20; requestIndex++) {
    spike = monitor.assess(client, spikeStart + requestIndex);
  }

  assert.equal(spike.historyWindows, 10);
  assert.equal(spike.score, 100);
});

test('behavior baseline is not initialized while Redis is unavailable', () => {
  const monitor = new BehaviorMonitor(loadConfig(), {
    redis: { status: 'end' },
  });
  const client = { ip: '192.0.2.40', apiKey: null, path: '/users' };

  const result = monitor.assess(client, 1000);
  monitor.recordOutcome(client, 'ALLOW', 200);

  assert.deepEqual(result, { score: 0, historyWindows: 0, skipped: true });
  assert.equal(monitor.baselines.size, 0);
  assert.equal(client.behaviorContext, undefined);
});

test('behavior middleware skips updates to existing baselines during Redis outage', async () => {
  const store = {
    redis: { status: 'ready' },
    getFlag: async () => null,
  };
  const monitor = new BehaviorMonitor(loadConfig({
    behaviorBaseline: { windowMs: 1000, minWindows: 1, alpha: 0.3 },
  }), store);
  const inFlight = { ip: '192.0.2.41', apiKey: null, path: '/users' };
  monitor.assess(inFlight, 100);
  const state = monitor.baselines.get(monitor.clientKey(inFlight));
  const before = {
    lastSeen: state.lastSeen,
    requests: state.current.requests,
    active: state.current.active,
    errors: state.current.errors,
    pending: state.pending.size,
    windows: state.windows.length,
    baseline: state.baseline,
  };

  store.redis.status = 'end';
  monitor.recordOutcome(inFlight, 'ALLOW', 200);
  const req = {
    shield: {
      ip: inFlight.ip,
      apiKey: null,
      path: '/other',
      results: {},
    },
  };
  let continued = false;
  await behaviorCheck(monitor)(req, {}, () => { continued = true; });
  monitor.recordOutcome(req.shield, 'ALLOW', 200);

  assert.equal(continued, true);
  assert.deepEqual(req.shield.results.behavior, {
    banned: false,
    score: 0,
    historyWindows: 0,
    skipped: true,
  });
  assert.equal(monitor.baselines.size, 1);
  assert.deepEqual({
    lastSeen: state.lastSeen,
    requests: state.current.requests,
    active: state.current.active,
    errors: state.current.errors,
    pending: state.pending.size,
    windows: state.windows.length,
    baseline: state.baseline,
  }, before);
});

test('acceptance: high-risk SQL injection is blocked when Redis is unavailable', async (t) => {
  const stack = await withStack(t, { redisUrl: 'redis://127.0.0.1:1' });
  const allowed = await request(stack.shield.app)
    .get('/api/v1/users')
    .set('x-api-key', RW_KEY);
  const blocked = await request(stack.shield.app)
    .get('/api/v1/users')
    .query({ q: "' OR 1=1 --" })
    .set('x-api-key', RW_KEY);

  assert.equal(allowed.status, 200);
  assert.equal(blocked.status, 403);
  assert.equal(stack.shield.monitor.baselines.size, 0);
  await settle();
  assert.equal(stack.shield.audit.recent(1)[0].action, 'BLOCK');
});

test('acceptance: observe mode records a BLOCK decision and forwards the request', async (t) => {
  const stack = await withStack(t, { observeMode: true });
  const response = await request(stack.shield.app)
    .get('/api/v1/users')
    .query({ q: '1 UNION SELECT password FROM users' })
    .set('x-api-key', RW_KEY);

  assert.equal(response.status, 200);
  assert.equal(stack.backend.hits.total, 1);
  await settle();
  const event = stack.shield.audit.recent(1)[0];
  assert.equal(event.action, 'BLOCK');
  assert.equal(event.ruleId, 'SQLI_UNION_SELECT');
  assert.equal(event.httpStatus, 200);
});

test('acceptance: dashboard analytics require an authenticated account session', async (t) => {
  const stack = await withStack(t);
  const analystToken = signJwt({ sub: 'analyst-1', role: 'analyst', scope: 'read', iss: 'api-shield' });
  const denied = await request(stack.shield.app)
    .get('/shield/api/metrics')
    .set('Authorization', `Bearer ${analystToken}`);
  assert.equal(denied.status, 401);
  const session = await createDashboardSession(stack.shield, 'verified@acceptance.test');
  const response = await request(stack.shield.app)
    .get('/shield/api/metrics')
    .set('Cookie', session.cookie);

  assert.equal(response.status, 200);
});

test('acceptance: audit logs never include passwords, bearer tokens, API keys, or cookies', async (t) => {
  const stack = await withStack(t);
  const markers = {
    password: 'acceptance-password-secret',
    token: 'acceptance-bearer-secret',
    cookie: 'acceptance-cookie-secret',
  };
  const response = await request(stack.shield.app)
    .post('/api/v1/orders')
    .set('x-api-key', RW_KEY)
    .set('Authorization', `Bearer ${markers.token}`)
    .set('Cookie', `session=${markers.cookie}`)
    .send({ password: markers.password, note: 'safe test request' });

  assert.equal(response.status, 201);
  await settle();
  const log = JSON.stringify(stack.shield.audit.recent(1));
  for (const secret of Object.values(markers)) assert.ok(!log.includes(secret));
  assert.ok(!log.includes(RW_KEY));
});
