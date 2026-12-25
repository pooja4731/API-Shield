'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createApp } = require('../src/app');
const { sha256 } = require('../src/utils');

const UPSTREAM_PORT = 5000;
const API_KEY = 'proxy-integration-read-write';

function listen(server, port, host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve(server);
    });
  });
}

function close(server) {
  if (!server || !server.listening) return Promise.resolve();
  return new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
}

function startUpstream(mode, onBody, onHeaders = () => {}) {
  const server = http.createServer((req, res) => {
    const chunks = [];
    onHeaders(req.headers);
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      onBody(body);
      if (mode === 'slow') {
        setTimeout(() => {
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end('late upstream response');
        }, 31000);
        return;
      }

      res.writeHead(202, {
        'content-type': req.headers['content-type'] || 'application/json',
        'content-length': String(body.length),
      });
      res.end(body);
    });
  });
  return listen(server, UPSTREAM_PORT);
}

async function startGateway() {
  const shield = createApp({
    backendUrl: `http://127.0.0.1:${UPSTREAM_PORT}`,
    apiKeys: [{
      id: 'proxy-integration-key',
      hash: sha256(API_KEY),
      scopes: ['read', 'write'],
      active: true,
    }],
    keyPrefix: `proxy-test:${crypto.randomUUID()}:`,
    auditLogFile: null,
    databaseUrl: '',
    redisUrl: '',
    localDatabaseFile: ':memory:',
    upstreamTimeoutMs: 30000,
    rateLimit: { windowMs: 60000, ipMax: 1000, keyMax: 1000 },
  });
  const server = await new Promise((resolve, reject) => {
    const listening = shield.app.listen(0, '127.0.0.1', () => resolve(listening));
    listening.once('error', reject);
  });
  return { shield, server };
}

test('Supertest proxy behavior with a demo upstream on port 5000', async (t) => {
  let capturedBody = Buffer.alloc(0);
  let capturedCookie = null;
  let upstream = await startUpstream(
    'echo',
    (body) => { capturedBody = body; },
    (headers) => { capturedCookie = headers.cookie || null; }
  );
  const { shield, server: gateway } = await startGateway();

  t.after(async () => {
    await close(gateway);
    await close(upstream);
    await shield.close();
  });

  await t.test('forwards a normal request body and preserves upstream status', async () => {
    const body = { message: 'proxy integration', count: 3 };
    const response = await request(gateway)
      .post('/api/v1/echo')
      .set('x-api-key', API_KEY)
      .send(body);

    assert.equal(response.status, 202);
    assert.deepEqual(response.body, body);
    assert.deepEqual(JSON.parse(capturedBody.toString('utf8')), body);
  });

  await t.test('forwards the exact request body bytes', async () => {
    const rawBody = Buffer.from([0x00, 0x7b, 0x0a, 0xff, 0x20, 0x7d]);
    const response = await request(gateway)
      .post('/api/v1/echo')
      .set('x-api-key', API_KEY)
      .set('content-type', 'application/octet-stream')
      .send(rawBody);

    assert.equal(response.status, 202);
    assert.deepEqual(capturedBody, rawBody);
  });

  await t.test('does not forward the API Shield session cookie upstream', async () => {
    const response = await request(gateway)
      .get('/api/v1/cookie-check')
      .set('x-api-key', API_KEY)
      .set('Cookie', 'api_shield_session=secret-session; app_session=keep');

    assert.equal(response.status, 202);
    assert.equal(capturedCookie, 'app_session=keep');
  });

  await t.test('returns 502 when the upstream is down', async () => {
    await close(upstream);
    upstream = null;

    const response = await request(gateway)
      .get('/api/v1/users')
      .set('x-api-key', API_KEY);

    assert.equal(response.status, 502);
    assert.equal(response.body.error, 'bad_gateway');
    assert.ok(response.body.requestId);
    const event = shield.audit.find(response.body.requestId);
    assert.ok(event);
    assert.equal(event.httpStatus, 502);
    assert.equal(event.action, 'ALLOW');
    assert.equal(event.threatScore, 0);
  });

  await t.test('returns 504 when the upstream exceeds the 30-second timeout', async () => {
    upstream = await startUpstream('slow', () => {});

    const response = await request(gateway)
      .get('/api/v1/slow')
      .set('x-api-key', API_KEY);

    assert.equal(response.status, 504);
    assert.equal(response.body.error, 'bad_gateway');
    assert.equal(response.body.message, 'Backend timed out');
  });
});
