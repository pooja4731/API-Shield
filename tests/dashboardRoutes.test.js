'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { startStack, signJwt, createDashboardSession } = require('./helpers');

test('dashboard routes and APIs require an authenticated owner session', async (t) => {
  const stack = await startStack();
  t.after(() => stack.close());

  const loginPage = await request(stack.shield.app).get('/login');
  assert.equal(loginPage.status, 200);
  assert.equal((await request(stack.shield.app).get('/signup')).status, 200);
  const noSession = await request(stack.shield.app).get('/rules');
  assert.equal(noSession.status, 302);
  assert.equal(noSession.headers.location, '/login');
  const noScanSession = await request(stack.shield.app).get('/scans');
  assert.equal(noScanSession.status, 302);
  assert.equal(noScanSession.headers.location, '/login');
  assert.equal((await request(stack.shield.app).get('/shield/api/metrics')).status, 401);
  assert.equal((await request(stack.shield.app).get('/api/v1/services')).status, 401);

  const legacyToken = signJwt({ sub: 'legacy-admin', scope: 'admin', iss: 'api-shield' });
  assert.equal((await request(stack.shield.app).get('/rules').set('Authorization', `Bearer ${legacyToken}`)).status, 302);
  assert.equal((await request(stack.shield.app).get('/shield/api/metrics').set('Authorization', `Bearer ${legacyToken}`)).status, 401);

  const session = await createDashboardSession(stack.shield, 'owner@routes.test');
  assert.equal((await request(stack.shield.app).get('/rules').set('Cookie', session.cookie)).status, 200);
  assert.equal((await request(stack.shield.app).get('/scans').set('Cookie', session.cookie)).status, 200);
  assert.equal((await request(stack.shield.app).get('/api-request-tester').set('Cookie', session.cookie)).status, 200);
  assert.equal((await request(stack.shield.app).get('/shield/api/metrics').set('Cookie', session.cookie)).status, 200);
  assert.equal((await request(stack.shield.app).get('/api/v1/services').set('Cookie', session.cookie)).status, 200);
});
