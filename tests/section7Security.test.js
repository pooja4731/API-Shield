'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const request = require('supertest');
const {
  startStack,
  signJwt,
  createDashboardSession,
  SECRET,
  settle,
} = require('./helpers');

async function withStack(t, overrides = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'api-shield-section7-'));
  const stack = await startStack({
    adminUsersFile: path.join(directory, 'admin-users.json'),
    auditLogFile: null,
    databaseUrl: '',
    redisUrl: '',
    ...overrides,
  });
  t.after(async () => {
    await stack.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });
  return stack;
}

test('section 7: request_logs and threat_events omit credentials and tokens', async (t) => {
  const stack = await withStack(t, { databaseUrl: process.env.DATABASE_URL || '' });
  const markers = {
    authorization: 'section7-bearer-secret',
    cookie: 'section7-cookie-secret',
    password: 'section7-password-secret',
    token: 'section7-body-token-secret',
  };
  const response = await stack.call('/api/v1/orders', {
    method: 'POST',
    body: { password: markers.password, token: markers.token },
    headers: {
      Authorization: `Bearer ${markers.authorization}`,
      Cookie: `session=${markers.cookie}`,
    },
  });
  assert.equal(response.status, 201);
  await settle();

  const pool = stack.shield.audit.pool;
  const auditEvent = stack.shield.audit.recent(1)[0];
  const auditText = JSON.stringify(auditEvent);
  for (const marker of Object.values(markers)) {
    assert.ok(!auditText.includes(marker), 'a sensitive value was retained in the in-memory audit event');
  }
  if (!pool) {
    t.skip('DATABASE_URL is not configured; no database log tables can be queried.');
    return;
  }

  const event = auditEvent;
  let requestRows;
  let threatRows;
  try {
    requestRows = await pool.query(
      'SELECT to_jsonb(r) AS row FROM request_logs r WHERE request_id = $1',
      [event.requestId]
    );
    threatRows = await pool.query(
      `SELECT to_jsonb(t) AS row
       FROM threat_events t
       JOIN request_logs r ON r.id = t.request_log_id
       WHERE r.request_id = $1`,
      [event.requestId]
    );
  } catch (error) {
    if (['28P01', '3D000', 'ECONNREFUSED', 'ETIMEDOUT'].includes(error.code)) {
      t.skip(`PostgreSQL is unavailable for verification (${error.code}).`);
      return;
    }
    throw error;
  }

  const serialized = JSON.stringify([
    ...requestRows.rows.map((row) => row.row),
    ...threatRows.rows.map((row) => row.row),
  ]);
  for (const marker of Object.values(markers)) {
    assert.ok(!serialized.includes(marker), 'a sensitive value was persisted in an event row');
  }
});

test('section 7: email login sets an HttpOnly, SameSite=Strict session cookie', async (t) => {
  const stack = await withStack(t, { jwtSecret: SECRET });
  const credentials = { email: 'cookie-check@example.test', password: 'CookieCheck123' };
  await createDashboardSession(stack.shield, credentials.email, credentials.password, SECRET);
  const response = await request(stack.shield.app).post('/shield/api/login').send(credentials);
  assert.equal(response.status, 200);
  const cookies = response.headers['set-cookie'];
  assert.ok(cookies.length > 0, 'email login did not set an authentication cookie');
  assert.ok(cookies.some((cookie) => /;\s*httponly(?:;|$)/i.test(cookie)));
  assert.ok(cookies.some((cookie) => /;\s*samesite=strict(?:;|$)/i.test(cookie)));

  const sessionCookie = cookies.find((cookie) => cookie.startsWith('api_shield_session=')).split(';', 1)[0];
  const session = await stack.call('/shield/api/me', { key: null, headers: { Cookie: sessionCookie } });
  assert.equal(session.status, 200);
  assert.equal((await session.json()).user.email, credentials.email);

  const dashboard = await stack.call('/shield/api/metrics', { key: null, headers: { Cookie: sessionCookie } });
  assert.equal(dashboard.status, 200);

  const logout = await stack.call('/shield/api/logout', {
    method: 'POST',
    key: null,
    headers: { Cookie: sessionCookie },
  });
  assert.equal(logout.status, 200);
  assert.match(logout.headers.get('set-cookie'), /api_shield_session=;/i);
});

test('section 7: service registration rejects a cloud metadata upstream URL', async (t) => {
  const stack = await withStack(t, { jwtSecret: SECRET });
  const adminToken = signJwt({ sub: 'section7-admin', scope: 'admin' });
  const response = await stack.call('/api/v1/services', {
    method: 'POST',
    key: null,
    token: adminToken,
    body: { name: 'metadata-test', slug: 'metadata-test', upstream_url: 'http://169.254.169.254' },
  });

  assert.equal(response.status, 400);
  const body = await response.json().catch(() => ({}));
  assert.equal(body.error, 'VALIDATION_ERROR');
});

test('section 7: service registration rejects loopback and IPv6 local upstreams', async (t) => {
  const stack = await withStack(t, { jwtSecret: SECRET });
  const adminToken = signJwt({ sub: 'section7-admin', scope: 'admin' });
  for (const [index, upstream_url] of ['http://127.0.0.1:5000', 'http://[::1]:5000'].entries()) {
    const response = await stack.call('/api/v1/services', {
      method: 'POST',
      key: null,
      token: adminToken,
      body: { name: `local-test-${index}`, slug: `local-test-${index}`, upstream_url },
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'VALIDATION_ERROR');
  }
});

test('section 7: X-Forwarded-For is honored only for a trusted sender', async (t) => {
  const stack = await withStack(t, {
    trustProxy: true,
    trustedProxies: ['192.0.2.10'],
  });
  await stack.call('/api/v1/users', {
    headers: { 'X-Forwarded-For': '198.51.100.77' },
  });

  const event = stack.shield.audit.recent(1)[0];
  assert.equal(event.ip, '127.0.0.1');
});

test('section 7: X-Forwarded-For is honored when the immediate sender is trusted', async (t) => {
  const stack = await withStack(t, {
    trustProxy: true,
    trustedProxies: ['127.0.0.1'],
  });
  await stack.call('/api/v1/orders', {
    method: 'POST',
    body: { item: 'trusted-proxy-check' },
    headers: { 'X-Forwarded-For': '198.51.100.77' },
  });

  const event = stack.shield.audit.recent(1)[0];
  assert.equal(event.ip, '198.51.100.77');
});

test('section 7: analyst role receives 403 on each section 4 admin route', async (t) => {
  const stack = await withStack(t, { jwtSecret: SECRET });
  const analystToken = signJwt({
    sub: 'section7-analyst',
    role: 'analyst',
    scope: 'read',
  });
  const adminRoutes = [
    ['GET', '/api/v1/users'],
    ['GET', '/api/v1/services'],
    ['POST', '/api/v1/services'],
    ['PATCH', '/api/v1/services/service-1'],
    ['DELETE', '/api/v1/services/service-1'],
    ['GET', '/api/v1/services/service-1/keys'],
    ['POST', '/api/v1/services/service-1/keys'],
    ['DELETE', '/api/v1/keys/key-1'],
    ['GET', '/api/v1/rules'],
    ['POST', '/api/v1/rules'],
    ['PATCH', '/api/v1/rules/rule-1'],
    ['DELETE', '/api/v1/rules/rule-1'],
    ['GET', '/api/v1/services/service-1/policy'],
    ['PUT', '/api/v1/services/service-1/policy'],
    ['GET', '/api/v1/ip-lists'],
    ['POST', '/api/v1/ip-lists'],
    ['DELETE', '/api/v1/ip-lists/ip-list-1'],
    ['PATCH', '/api/v1/users/user-1'],
  ];

  for (const [method, route] of adminRoutes) {
    await t.test(`${method} ${route}`, async () => {
      const response = await stack.call(route, {
        method,
        key: null,
        token: analystToken,
        body: ['POST', 'PATCH', 'PUT'].includes(method) ? {} : undefined,
      });
      assert.equal(response.status, 403);
    });
  }
});

test('section 7: administrator can read management collections', async (t) => {
  const stack = await withStack(t, { jwtSecret: SECRET });
  const adminToken = signJwt({ sub: 'section7-admin', scope: 'admin' });
  const adminRoutes = [
    '/api/v1/services',
    '/api/v1/services/default/keys',
    '/api/v1/services/default/policy',
    '/api/v1/rules',
    '/api/v1/ip-lists',
    '/api/v1/users',
    '/api/v1/audit-logs',
  ];

  for (const route of adminRoutes) {
    const response = await stack.call(route, { key: null, token: adminToken });
    assert.equal(response.status, 200, route);
    assert.equal((await response.json()).success, true, route);
  }
});

test('section 7: unverified email account cannot create a dashboard session', async (t) => {
  const stack = await withStack(t);
  const email = 'unverified@example.test';
  const password = 'Unverified123';
  const signup = await request(stack.shield.app).post('/shield/api/signup').send({
    name: 'Unverified User', email, password, confirmPassword: password,
  });
  assert.equal(signup.status, 201);
  const login = await request(stack.shield.app).post('/shield/api/login').send({ email, password });
  assert.equal(login.status, 403);
  assert.equal(login.body.error, 'email_unverified');
  assert.equal(login.headers['set-cookie'], undefined);
});

test('section 7: invalid request bodies return VALIDATION_ERROR', async (t) => {
  const stack = await withStack(t);
  const adminToken = signJwt({ sub: 'section7-admin', scope: 'admin' });
  const missingBody = await stack.call('/api/v1/services', {
    method: 'POST',
    key: null,
    token: adminToken,
    body: {},
  });
  assert.equal(missingBody.status, 400);
  assert.equal((await missingBody.json()).error, 'VALIDATION_ERROR');

  const malformedJson = await stack.call('/api/v1/services', {
    method: 'POST',
    key: null,
    token: adminToken,
    raw: '{"name":',
  });
  assert.equal(malformedJson.status, 400);
  assert.equal((await malformedJson.json()).error, 'VALIDATION_ERROR');
});
