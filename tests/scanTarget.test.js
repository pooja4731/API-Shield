'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const { once } = require('node:events');
const { test } = require('node:test');
const { isBlockedAddress, validateTargetUrl } = require('../src/security/scanTarget');
const { safeRequest } = require('../src/services/scanEngine');

test('scan target validation rejects private, link-local, loopback, and unspecified addresses', async () => {
  for (const address of [
    '0.0.0.0',
    '10.1.2.3',
    '127.0.0.1',
    '169.254.169.254',
    '172.16.0.1',
    '172.31.255.254',
    '192.168.1.1',
    '::',
    '::1',
    'fc00::1',
    'fe80::1',
    '::ffff:127.0.0.1',
  ]) {
    assert.equal(isBlockedAddress(address), true, `${address} should be rejected`);
  }
  await assert.rejects(
    validateTargetUrl('http://127.0.0.1/api'),
    (error) => error.code === 'unsafe_target'
  );
});

test('scan target validation accepts only safe HTTP URLs and rejects mixed DNS answers', async () => {
  await assert.rejects(
    validateTargetUrl('file:///etc/passwd'),
    (error) => error.code === 'invalid_url'
  );
  await assert.rejects(
    validateTargetUrl('https://user:pass@example.com/api'),
    (error) => error.code === 'invalid_url'
  );
  await assert.rejects(
    validateTargetUrl('https://mixed.example/api', {
      resolveAll: async () => [
        { address: '198.51.100.5', family: 4 },
        { address: '10.0.0.4', family: 4 },
      ],
    }),
    (error) => error.code === 'unsafe_target'
  );
  const validated = await validateTargetUrl('https://api.example/check?token=secret&v=1', {
    resolveAll: async () => [{ address: '198.51.100.5', family: 4 }],
  });
  assert.equal(validated.storedUrl, 'https://api.example/check?token=%5Bredacted%5D&v=1');
});

test('every redirect is resolved and checked again before the next request', async () => {
  let requests = 0;
  await assert.rejects(
    safeRequest('https://public.example/api', 'GET', {
      resolveAll: async (hostname) => [{
        address: hostname === 'public.example' ? '203.0.113.9' : '10.2.3.4',
        family: 4,
      }],
      request: async () => {
        requests += 1;
        return { statusCode: 302, headers: { location: 'http://internal.example/private' } };
      },
    }),
    (error) => error.code === 'unsafe_target'
  );
  assert.equal(requests, 1);
});

test('scan requests stop after three redirects and enforce the response-size cap', async (t) => {
  let redirects = 0;
  await assert.rejects(
    safeRequest('https://public.example/api', 'GET', {
      resolveAll: async () => [{ address: '203.0.113.11', family: 4 }],
      request: async () => {
        redirects += 1;
        return { statusCode: 302, headers: { location: `/hop/${redirects}` } };
      },
    }),
    (error) => error.code === 'redirect_limit'
  );
  assert.equal(redirects, 4);

  const server = http.createServer((req, res) => {
    if (req.url === '/hang') {
      res.writeHead(200);
      return;
    }
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('x'.repeat(70 * 1024));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const { port } = server.address();
  await assert.rejects(
    safeRequest(`http://127.0.0.1:${port}/large`, 'GET', { allowPrivate: true }),
    /64 KiB/
  );
  await assert.rejects(
    safeRequest(`http://127.0.0.1:${port}/hang`, 'GET', { allowPrivate: true }),
    /timed out/
  );
});
