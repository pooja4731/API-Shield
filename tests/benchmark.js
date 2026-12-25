'use strict';

const crypto = require('crypto');
const autocannon = require('autocannon');
const { createApp } = require('../src/app');
const { sha256 } = require('../src/utils');

const TEST_SECRET = 'qa-test-secret-key-at-least-32-bytes-long!!';
const TEST_RW_KEY = 'ask_qa_bench_key';
const TEST_KEYS = [{ id: 'qa-bench', hash: sha256(TEST_RW_KEY), scopes: ['read', 'write'], active: true }];

function runBench(opts) {
  return new Promise((resolve, reject) => {
    const samples = [];
    const instance = autocannon(opts, (err, res) => {
      if (err) return reject(err);
      samples.sort((a, b) => a - b);
      const pct = (p) => samples.length ? samples[Math.min(samples.length - 1, Math.floor((p / 100) * samples.length))] : 0;
      res.exactLatency = {
        count: samples.length,
        p50: pct(50),
        p95: pct(95),
        p99: pct(99),
      };
      resolve(res);
    });
    instance.on('response', (_client, _status, _resBytes, responseTime) => {
      samples.push(responseTime);
    });
  });
}

(async () => {
  const backendUrl = 'http://127.0.0.1:4000';
  const shield = createApp({
    backendUrl,
    jwtSecret: TEST_SECRET,
    apiKeys: TEST_KEYS,
    auditLogFile: null,
    localDatabaseFile: ':memory:',
    redisUrl: process.env.REDIS_URL || 'redis://127.0.0.1:6379',
    keyPrefix: `bench:${crypto.randomUUID()}:`,
    rateLimit: { windowMs: 60000, ipMax: 1000000, keyMax: 1000000 },
    bruteForce: { maxFailures: 1000000, windowMs: 10000, banMs: 60000 },
  });

  const server = await new Promise((resolve) => {
    const s = shield.app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const gwUrl = `http://127.0.0.1:${server.address().port}`;

  const directHeaders = process.env.GATEWAY_SHARED_SECRET
    ? { 'x-shield-gateway-secret': process.env.GATEWAY_SHARED_SECRET }
    : {};

  try {
    // Warm up
    await runBench({ url: `${backendUrl}/api/v1/users`, headers: directHeaders, connections: 5, duration: 2 });
    await runBench({
      url: `${gwUrl}/api/v1/users`,
      headers: { 'x-api-key': TEST_RW_KEY },
      connections: 5,
      duration: 2,
    });

    const direct = await runBench({
      url: `${backendUrl}/api/v1/users`,
      headers: directHeaders,
      connections: 10,
      duration: 5,
    });

    const gateway = await runBench({
      url: `${gwUrl}/api/v1/users`,
      headers: { 'x-api-key': TEST_RW_KEY },
      connections: 10,
      duration: 5,
    });

    console.log(JSON.stringify({
      direct: {
        requestsTotal: direct.requests.total,
        status2xx: direct['2xx'],
        rpsAvg: direct.requests.average,
        avgMs: direct.latency.average,
        histogram: { p50: direct.latency.p50, p90: direct.latency.p90, p97_5: direct.latency.p97_5, p99: direct.latency.p99 },
        exact: direct.exactLatency,
      },
      gateway: {
        requestsTotal: gateway.requests.total,
        status2xx: gateway['2xx'],
        rpsAvg: gateway.requests.average,
        avgMs: gateway.latency.average,
        histogram: { p50: gateway.latency.p50, p90: gateway.latency.p90, p97_5: gateway.latency.p97_5, p99: gateway.latency.p99 },
        exact: gateway.exactLatency,
      },
    }, null, 2));
  } finally {
    await new Promise((r) => server.close(r));
    await shield.close();
  }
})();
