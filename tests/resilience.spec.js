'use strict';

const net = require('net');
const request = require('supertest');
const { createApp } = require('../src/app');
const { createBackend } = require('../backend-demo/server');
const { sha256 } = require('../src/utils');

const TEST_SECRET = 'qa-test-secret-key-at-least-32-bytes-long!!';
const TEST_RW_KEY = 'ask_qa_test_readwrite_001';
const TEST_KEYS = [{ id: 'qa-rw', hash: sha256(TEST_RW_KEY), scopes: ['read', 'write'], active: true }];

function createTcpProxy(targetHost, targetPort) {
  const sockets = new Set();
  const server = net.createServer((client) => {
    const upstream = net.connect(targetPort, targetHost);
    sockets.add(client);
    sockets.add(upstream);
    client.pipe(upstream);
    upstream.pipe(client);
    const cleanup = () => {
      sockets.delete(client);
      sockets.delete(upstream);
      client.destroy();
      upstream.destroy();
    };
    client.on('error', cleanup);
    upstream.on('error', cleanup);
    client.on('close', cleanup);
    upstream.on('close', cleanup);
  });
  return {
    listen: () => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port))),
    stop: () => new Promise((resolve) => {
      for (const s of sockets) s.destroy();
      sockets.clear();
      server.close(resolve);
    }),
    restart: (port) => new Promise((resolve) => server.listen(port, '127.0.0.1', resolve)),
  };
}

describe('Service Outage Resilience Tests (Tests 19 & 23)', () => {
  // TEST 19: Simulate Redis/Memurai going down mid-operation via a local TCP proxy in front of 127.0.0.1:6379
  test('Test 19: Redis stopped -> observe fail-open vs fail-closed, then restore', async () => {
    const proxy = createTcpProxy('127.0.0.1', 6379);
    const proxyPort = await proxy.listen();
    const backend = createBackend({ jwtSecret: TEST_SECRET });
    const backendPort = await backend.listen();
    const shield = createApp({
      backendUrl: `http://127.0.0.1:${backendPort}`,
      jwtSecret: TEST_SECRET,
      apiKeys: TEST_KEYS,
      auditLogFile: null,
      redisUrl: `redis://127.0.0.1:${proxyPort}`,
      databaseUrl: '',
      localDatabaseFile: ':memory:',
    });

    try {
      // 1) Confirm healthy while Redis proxy is up
      const healthyRes = await request(shield.app).get('/api/v1/users').set('x-api-key', TEST_RW_KEY);
      expect(healthyRes.status).toBe(200);

      // 2) Stop Redis endpoint
      await proxy.stop();

      const t0 = Date.now();
      const validWhileDown = await request(shield.app).get('/api/v1/users').set('x-api-key', TEST_RW_KEY);
      const elapsedMs = Date.now() - t0;
      const sqliWhileDown = await request(shield.app).get("/api/v1/users?q=' OR 1=1 --").set('x-api-key', TEST_RW_KEY);
      const unauthWhileDown = await request(shield.app).get('/api/v1/users');

      console.log('[TEST 19 OBSERVED with Redis Down]', {
        validStatus: validWhileDown.status,
        elapsedMs,
        sqliStatus: sqliWhileDown.status,
        unauthStatus: unauthWhileDown.status,
      });

      // Gateway fails open on rateLimit & behaviorCheck, still enforces auth & threatDetection
      expect(validWhileDown.status).toBe(200);
      expect(sqliWhileDown.status).toBe(403);
      expect(unauthWhileDown.status).toBe(401);

      // 3) Restore Redis endpoint and verify recovery
      await proxy.restart(proxyPort);
      const recovered = await request(shield.app).get('/api/v1/users').set('x-api-key', TEST_RW_KEY);
      expect(recovered.status).toBe(200);
    } finally {
      await proxy.stop().catch(() => {});
      await backend.close();
      await shield.close();
    }
  });

  // TEST 23: PostgreSQL unreachable/stopped -> client responses must not be affected
  test('Test 23: PostgreSQL down -> client responses must not be affected', async () => {
    const backend = createBackend({ jwtSecret: TEST_SECRET });
    const backendPort = await backend.listen();
    // Point to an unused local port to simulate stopped PostgreSQL without requiring Admin service control
    const shield = createApp({
      backendUrl: `http://127.0.0.1:${backendPort}`,
      jwtSecret: TEST_SECRET,
      apiKeys: TEST_KEYS,
      auditLogFile: null,
      redisUrl: 'redis://127.0.0.1:6379',
      databaseUrl: 'postgresql://postgres:postgres@127.0.0.1:59998/api_shield',
      localDatabaseFile: ':memory:',
    });

    try {
      const okRes = await request(shield.app).get('/api/v1/users').set('x-api-key', TEST_RW_KEY);
      const blockRes = await request(shield.app).get("/api/v1/users?q=' OR 1=1 --").set('x-api-key', TEST_RW_KEY);
      const unauthRes = await request(shield.app).get('/api/v1/users');

      console.log('[TEST 23 OBSERVED with Postgres Unreachable]', {
        okStatus: okRes.status,
        blockStatus: blockRes.status,
        unauthStatus: unauthRes.status,
      });

      expect(okRes.status).toBe(200);
      expect(blockRes.status).toBe(403);
      expect(unauthRes.status).toBe(401);
    } finally {
      await backend.close();
      await shield.close();
    }
  });
});
