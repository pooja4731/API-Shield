'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const request = require('supertest');
const { startStack, createDashboardSession } = require('./helpers');

test('dashboard event APIs filter stored requests and paginate results', async () => {
  const stack = await startStack();
  try {
    const session = await createDashboardSession(stack.shield, 'events-owner@example.test');
    const now = new Date().toISOString();
    for (const [index, ip] of ['192.0.2.8', '192.0.2.8', '198.51.100.3'].entries()) {
      stack.shield.audit.log({
        timestamp: now,
        userId: session.account.id,
        requestId: `00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`,
        ip,
        method: 'GET',
        route: index === 2 ? '/api/v1/other' : '/api/v1/orders',
        action: index === 2 ? 'ALLOW' : 'BLOCK',
        ruleId: index === 2 ? null : 'SQLI_UNION_SELECT',
        reasons: [],
        httpStatus: index === 2 ? 200 : 403,
        latencyMs: 1,
        authMethod: null,
        subject: null,
        threatScore: 0,
      });
    }

    const today = new Date().toISOString().slice(0, 10);
    const filtered = await request(stack.shield.app)
      .get(`/shield/api/events?page=1&limit=1&status=blocked&endpoint=%2Fapi%2Fv1%2Forders&from=${today}&to=${today}`)
      .set('Cookie', session.cookie);
    assert.equal(filtered.status, 200);
    assert.equal(filtered.body.data.length, 1);
    assert.equal(filtered.body.data[0].route, '/api/v1/orders');
    assert.deepEqual(filtered.body.meta, { page: 1, limit: 1, total: 2 });
    assert.deepEqual((await request(stack.shield.app)
      .get('/shield/api/metrics')
      .set('Cookie', session.cookie)).body.topBlockedIps[0], { ip: '192.0.2.8', count: 2 });

    const invalid = await request(stack.shield.app)
      .get('/shield/api/events?page=0')
      .set('Cookie', session.cookie);
    assert.equal(invalid.status, 400);
  } finally {
    await stack.close();
  }
});

test('dashboard telemetry persists across logins and remains isolated by account', async () => {
  const stack = await startStack();
  try {
    const session = await createDashboardSession(stack.shield, 'fresh-login@example.test');
    const oldRequestId = '00000000-0000-4000-8000-000000000099';
    stack.shield.audit.log({
      timestamp: new Date(Date.now() - 60_000).toISOString(),
      requestId: oldRequestId,
      ip: '198.51.100.10',
      method: 'GET',
      route: '/api/v1/old-route',
      action: 'BLOCK',
      ruleId: 'SQLI_UNION_SELECT',
      reasons: ['SQLI_UNION_SELECT'],
      httpStatus: 403,
      latencyMs: 5,
      authMethod: 'jwt',
      subject: session.account.id,
      threatScore: 85,
    });

    const existingMetrics = await request(stack.shield.app)
      .get('/shield/api/metrics')
      .set('Cookie', session.cookie);
    assert.equal(existingMetrics.status, 200);
    assert.equal(existingMetrics.body.total, 1);
    assert.equal(existingMetrics.body.blocked, 1);
    assert.deepEqual(existingMetrics.body.topBlockedIps, [{ ip: '198.51.100.10', count: 1 }]);

    const existingEvents = await request(stack.shield.app)
      .get('/shield/api/events')
      .set('Cookie', session.cookie);
    assert.equal(existingEvents.status, 200);
    assert.equal(existingEvents.body.data.length, 1);
    assert.equal(existingEvents.body.meta.total, 1);

    const visibleDetail = await request(stack.shield.app)
      .get(`/shield/api/events/${oldRequestId}`)
      .set('Cookie', session.cookie);
    assert.equal(visibleDetail.status, 200);

    const existingAudit = await request(stack.shield.app)
      .get('/api/v1/audit-logs')
      .set('Cookie', session.cookie);
    assert.equal(existingAudit.status, 200);
    assert.equal(existingAudit.body.data.length, 1);

    const otherAccount = await createDashboardSession(stack.shield, 'another-account@example.test');
    const hiddenMetrics = await request(stack.shield.app)
      .get('/shield/api/metrics')
      .set('Cookie', otherAccount.cookie);
    assert.equal(hiddenMetrics.body.total, 0);
    const hiddenEvents = await request(stack.shield.app)
      .get('/shield/api/events')
      .set('Cookie', otherAccount.cookie);
    assert.equal(hiddenEvents.body.meta.total, 0);
    const hiddenDetail = await request(stack.shield.app)
      .get(`/shield/api/events/${oldRequestId}`)
      .set('Cookie', otherAccount.cookie);
    assert.equal(hiddenDetail.status, 404);

    const newRequestId = '00000000-0000-4000-8000-000000000100';
    stack.shield.audit.log({
      timestamp: new Date(Date.now() + 5).toISOString(),
      requestId: newRequestId,
      userId: session.account.id,
      ip: '198.51.100.20',
      method: 'GET',
      route: '/api/v1/new-route',
      action: 'ALLOW',
      ruleId: null,
      reasons: [],
      httpStatus: 200,
      latencyMs: 4,
      authMethod: null,
      subject: null,
      threatScore: 0,
    });

    const newMetrics = await request(stack.shield.app)
      .get('/shield/api/metrics')
      .set('Cookie', session.cookie);
    assert.equal(newMetrics.body.total, 2);
    assert.equal(newMetrics.body.allowed, 1);
    assert.equal(newMetrics.body.blocked, 1);

    const newEvents = await request(stack.shield.app)
      .get('/shield/api/events')
      .set('Cookie', session.cookie);
    assert.equal(newEvents.body.data.length, 2);
    assert.equal(newEvents.body.data[0].requestId, newRequestId);

    const newDetail = await request(stack.shield.app)
      .get(`/shield/api/events/${newRequestId}`)
      .set('Cookie', session.cookie);
    assert.equal(newDetail.status, 200);

    const newAudit = await request(stack.shield.app)
      .get('/api/v1/audit-logs')
      .set('Cookie', session.cookie);
    assert.equal(newAudit.body.data.length, 2);
    assert.equal(newAudit.body.data[0].requestId, newRequestId);
  } finally {
    await stack.close();
  }
});
