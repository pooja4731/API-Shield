'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { decide } = require('../src/policy/decisionEngine');

const clean = () => ({
  rateLimit: { exceeded: false },
  auth: { valid: true },
  threat: { flagged: false, matches: [] },
  behavior: { banned: false },
});

test('all clear -> ALLOW', () => assert.equal(decide(clean()).action, 'ALLOW'));
test('rate exceeded -> THROTTLE 429', () => {
  const r = clean(); r.rateLimit = { exceeded: true, retryAfterMs: 2500 };
  const d = decide(r);
  assert.deepEqual([d.action, d.status, d.retryAfterSec], ['THROTTLE', 429, 3]);
});
test('invalid auth -> BLOCK 403', () => {
  const r = clean(); r.auth = { valid: false, reason: 'MISSING_CREDENTIALS' };
  assert.equal(decide(r).ruleId, 'AUTH_MISSING_CREDENTIALS');
});
test('BLOCK outranks THROTTLE and all reasons are kept', () => {
  const r = clean();
  r.rateLimit = { exceeded: true };
  r.threat = { flagged: true, matches: [{ ruleId: 'SQLI_UNION_SELECT', target: 'url' }] };
  const d = decide(r);
  assert.equal(d.action, 'BLOCK');
  assert.deepEqual(d.reasons, ['SQLI_UNION_SELECT', 'RATE_LIMIT_EXCEEDED']);
});
test('banned IP is blocked first', () => {
  const r = clean(); r.behavior = { banned: true, reason: 'BRUTE_FORCE' };
  assert.equal(decide(r).ruleId, 'BEHAVIOR_IP_BANNED');
});
