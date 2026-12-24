'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const request = require('supertest');
const { createApp } = require('../src/app');
const { createBackend } = require('../backend-demo/server');
const { createTestEmailSender, createDashboardSession, SECRET } = require('./helpers');

function sessionCookie(response) {
  const cookie = response.headers['set-cookie']
    ?.find((value) => value.startsWith('api_shield_session='))
    ?.split(';', 1)[0];
  assert.ok(cookie, 'login should issue a dashboard session cookie');
  return cookie;
}

test('account telemetry and scan results survive logout and restart without crossing accounts', async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'api-shield-persistent-dashboard-'));
  const backend = createBackend({ jwtSecret: SECRET });
  const backendPort = await backend.listen();
  const options = {
    backendUrl: `http://127.0.0.1:${backendPort}`,
    appUrl: 'http://localhost:3000',
    jwtSecret: SECRET,
    databaseUrl: '',
    redisUrl: '',
    nodeEnv: 'test',
    auditLogFile: null,
    localDatabaseFile: path.join(directory, 'api-shield.sqlite'),
    dashboardAccountsFile: path.join(directory, 'accounts.json'),
    emailSender: createTestEmailSender(),
  };
  let first = createApp(options);
  let second;
  t.after(async () => {
    if (first) await first.close();
    if (second) await second.close();
    await backend.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });

  const firstLogin = await createDashboardSession(first, 'persistent-owner@example.test');
  for (let index = 0; index < 10; index += 1) {
    const response = await request(first.app)
      .get('/api/v1/orders')
      .set('Cookie', firstLogin.cookie);
    assert.equal(response.status, 200);
  }

  const scan = await first.scanStore.create({
    userId: firstLogin.account.id,
    targetUrl: 'https://api.example.test',
    testCases: [{ id: 'PERSIST-01', name: 'Persisted scan check' }],
  });
  assert.ok(scan.scan);
  await first.scanStore.start(scan.scan.id, firstLogin.account.id);
  await first.scanStore.saveResult(scan.scan.id, firstLogin.account.id, {
    caseId: 'PERSIST-01',
    status: 'Passed',
    summary: 'The result survived restart.',
    evidence: { statusCode: 200 },
    durationMs: 12,
  });
  await first.scanStore.finish(scan.scan.id, firstLogin.account.id, {
    status: 'completed',
    score: 100,
    findings: [],
  });
  const loggedOut = await request(first.app)
    .post('/shield/api/logout')
    .set('Cookie', firstLogin.cookie);
  assert.equal(loggedOut.status, 200);
  await first.close();
  first = null;

  second = createApp({ ...options, emailSender: createTestEmailSender() });
  const login = await request(second.app).post('/shield/api/login').send({
    email: 'persistent-owner@example.test',
    password: 'TestDashboard123',
  });
  assert.equal(login.status, 200);
  const ownerCookie = sessionCookie(login);

  const oldMetrics = await request(second.app)
    .get('/shield/api/metrics')
    .set('Cookie', ownerCookie);
  assert.equal(oldMetrics.body.total, 10);
  assert.equal(oldMetrics.body.allowed, 10);
  const oldEvents = await request(second.app)
    .get('/shield/api/events')
    .set('Cookie', ownerCookie);
  assert.equal(oldEvents.body.meta.total, 10);

  const savedScan = await request(second.app)
    .get(`/shield/api/scans/${scan.scan.id}`)
    .set('Cookie', ownerCookie);
  assert.equal(savedScan.status, 200);
  assert.equal(savedScan.body.data.testResults[0].status, 'Passed');
  const savedSummary = await request(second.app)
    .get('/shield/api/scans/summary')
    .set('Cookie', ownerCookie);
  assert.equal(savedSummary.body.data.totalScans, 1);

  const newTest = await request(second.app)
    .get('/api/v1/orders')
    .set('Cookie', ownerCookie);
  assert.equal(newTest.status, 200);
  const updatedMetrics = await request(second.app)
    .get('/shield/api/metrics')
    .set('Cookie', ownerCookie);
  assert.equal(updatedMetrics.body.total, 11);

  const otherAccount = await createDashboardSession(second, 'separate-owner@example.test');
  const isolatedMetrics = await request(second.app)
    .get('/shield/api/metrics')
    .set('Cookie', otherAccount.cookie);
  assert.equal(isolatedMetrics.body.total, 0);
  const isolatedEvents = await request(second.app)
    .get('/shield/api/events')
    .set('Cookie', otherAccount.cookie);
  assert.equal(isolatedEvents.body.meta.total, 0);
  const isolatedScans = await request(second.app)
    .get('/shield/api/scans/summary')
    .set('Cookie', otherAccount.cookie);
  assert.equal(isolatedScans.body.data.totalScans, 0);
});
