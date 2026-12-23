'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { startStack, createDashboardSession } = require('./helpers');

test('memory dashboard metrics aggregate beyond the bounded audit event buffer', async () => {
  const stack = await startStack({
    dashboardEnabled: true,
  });
  try {
    const session = await createDashboardSession(stack.shield, 'metrics-owner@example.test');
    const timestamp = new Date().toISOString();
    for (let index = 0; index < 501; index += 1) {
      const actions = ['ALLOW', 'BLOCK', 'THROTTLE', 'MONITOR'];
      stack.shield.audit.log({
        timestamp,
        action: actions[index % actions.length],
        latencyMs: index + 1,
      });
    }
    stack.shield.audit.log({
      timestamp: new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString(),
      action: 'BLOCK',
      latencyMs: 999,
    });

    assert.equal(stack.shield.audit.recent(500).length, 500);
    const response = await stack.call('/shield/api/metrics', { key: null, headers: { Cookie: session.cookie } });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), {
      total: 501,
      allowed: 126,
      blocked: 125,
      throttled: 125,
      avgLatencyMs: 251,
      recent: 501,
      topBlockedIps: [],
      source: 'memory',
    });
  } finally {
    await stack.close();
  }
});
