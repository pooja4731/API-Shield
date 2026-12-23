'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const request = require('supertest');
const { startStack, createDashboardSession } = require('./helpers');

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return server.address().port;
}

async function waitForScan(app, cookie, id) {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    const response = await request(app).get(`/shield/api/scans/${id}`).set('Cookie', cookie);
    assert.equal(response.status, 200);
    if (!['queued', 'running'].includes(response.body.data.status)) return response.body.data;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error('Scan did not complete within the test timeout.');
}

test('dashboard opens with empty scan state and does not create or execute a scan', async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'api-shield-scans-empty-'));
  const stack = await startStack({
    databaseUrl: '',
    redisUrl: '',
    scanDataFile: path.join(directory, 'scans.json'),
  });
  t.after(async () => {
    await stack.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });

  const session = await createDashboardSession(stack.shield, 'empty-scan@example.test');
  assert.equal((await request(stack.shield.app).get('/scans')).headers.location, '/login');
  assert.equal((await request(stack.shield.app).get('/scans').set('Cookie', session.cookie)).status, 200);
  const summary = await request(stack.shield.app).get('/shield/api/scans/summary')
    .set('Cookie', session.cookie);
  assert.equal(summary.status, 200);
  assert.deepEqual(summary.body.data, {
    totalScans: 0,
    secureApis: 0,
    threatsDetected: 0,
    securityScore: 0,
  });
  assert.equal((await stack.shield.scanStore.list(session.account.id)).meta.total, 0);
});

test('scans execute only after explicit authorized submission and are isolated by user', async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'api-shield-scans-run-'));
  const stack = await startStack({
    databaseUrl: '',
    redisUrl: '',
    scanDataFile: path.join(directory, 'scans.json'),
    allowPrivateScanTargets: true,
  });
  const upstream = http.createServer((req, res) => {
    if (req.method === 'OPTIONS') {
      res.setHeader('Allow', 'GET, POST, TRACE');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, TRACE');
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.writeHead(204);
      return res.end();
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end('{"ok":true}');
  });
  const port = await listen(upstream);
  t.after(async () => {
    await stack.close();
    await new Promise((resolve) => upstream.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  });

  const userA = await createDashboardSession(stack.shield, 'scan-a@example.test');
  const userB = await createDashboardSession(stack.shield, 'scan-b@example.test');
  const missingPermission = await request(stack.shield.app)
    .post('/shield/api/scans')
    .set('Cookie', userA.cookie)
    .send({ targetUrl: `http://127.0.0.1:${port}/api`, permissionConfirmed: false });
  assert.equal(missingPermission.status, 400);
  assert.equal((await stack.shield.scanStore.list(userA.account.id)).meta.total, 0);

  const started = await request(stack.shield.app)
    .post('/shield/api/scans')
    .set('Cookie', userB.cookie)
    .send({ targetUrl: `http://127.0.0.1:${port}/api`, permissionConfirmed: true });
  assert.equal(started.status, 202);
  const scan = await waitForScan(stack.shield.app, userB.cookie, started.body.data.id);
  assert.equal(scan.status, 'completed');
  assert.equal(scan.testResults.length, 5);
  assert.ok(scan.testResults.some((result) => result.status === 'Vulnerability Detected'));
  assert.ok(scan.testResults.every((result) => result.status !== 'Not Tested'));
  assert.ok(scan.findings.length > 0);
  assert.ok(scan.score >= 0 && scan.score <= 100);

  const userAList = await request(stack.shield.app)
    .get('/shield/api/scans')
    .set('Cookie', userA.cookie);
  assert.deepEqual(userAList.body.data, []);
  const userASummary = await request(stack.shield.app)
    .get('/shield/api/scans/summary')
    .set('Cookie', userA.cookie);
  assert.equal(userASummary.body.data.totalScans, 0);
  const crossUser = await request(stack.shield.app)
    .get(`/shield/api/scans/${scan.id}`)
    .set('Cookie', userA.cookie);
  assert.equal(crossUser.status, 404);
  const ownerDetail = await request(stack.shield.app)
    .get(`/shield/api/scans/${scan.id}`)
    .set('Cookie', userB.cookie);
  assert.equal(ownerDetail.status, 200);
  assert.equal(ownerDetail.body.data.targetUrl, `http://127.0.0.1:${port}/api`);
});

test('unexecuted scan checks remain Not Tested and per-user scan limits are enforced', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'api-shield-scan-store-'));
  const { ScanStore } = require('../src/services/scanStore');
  const { SCAN_CASES } = require('../src/services/scanEngine');
  const store = new ScanStore({ file: path.join(directory, 'scans.json') });
  const userId = 'workspace-user';
  try {
    const first = await store.create({
      userId, targetUrl: 'https://api.example',
      testCases: SCAN_CASES,
    });
    const initial = await store.getById(userId, first.scan.id);
    assert.ok(initial.testResults.every((result) => result.status === 'Not Tested'));
    assert.ok(initial.testResults.every((result) => result.status !== 'Passed'));
    assert.equal((await store.create({
      userId, targetUrl: 'https://other.example', testCases: SCAN_CASES,
    })).error, 'scan_already_running');
    await store.finish(first.scan.id, userId, { status: 'completed', score: 100, findings: [] });
    for (let count = 1; count < 5; count += 1) {
      const created = await store.create({ userId, targetUrl: `https://api-${count}.example`, testCases: [] });
      assert.ok(created.scan);
      await store.finish(created.scan.id, userId, { status: 'completed', score: 100, findings: [] });
    }
    assert.equal((await store.create({
      userId, targetUrl: 'https://limited.example', testCases: [],
    })).error, 'scan_rate_limited');
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
