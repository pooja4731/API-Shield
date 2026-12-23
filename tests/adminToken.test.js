'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { createAdminToken } = require('../scripts/create-admin-token');

const secret = 'test-secret-with-at-least-thirty-two-bytes';

test('admin token is signed for the admin subject with admin scope and short expiry', () => {
  const token = createAdminToken(secret);
  const payload = jwt.verify(token, secret, { algorithms: ['HS256'] });
  assert.equal(payload.sub, 'admin');
  assert.equal(payload.scope, 'admin');
  assert.ok(payload.exp - payload.iat <= 15 * 60);
});

test('admin token generation rejects missing, weak, or example secrets', () => {
  for (const invalid of ['', 'short', 'change-me-to-a-long-random-string']) {
    assert.throws(() => createAdminToken(invalid), /JWT_SECRET/);
  }
});
