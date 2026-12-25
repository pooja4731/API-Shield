'use strict';
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const jwt = require('jsonwebtoken');
const request = require('supertest');
const { createBackend } = require('../backend-demo/server');
const { createApp } = require('../src/app');
const { sha256 } = require('../src/utils');

const SECRET = 'test-secret-test-secret-test-secret';
const RW_KEY = 'ask_test_readwrite';
const RO_KEY = 'ask_test_readonly';
const EXPIRED_KEY = 'ask_test_expired';
const REVOKED_KEY = 'ask_test_revoked';

function createTestEmailSender() {
  const messages = [];
  return {
    messages,
    async sendOtp(message) {
      messages.push({ type: 'otp', ...message });
    },
    async sendPasswordChanged(to) {
      messages.push({ type: 'password_changed', to });
    },
  };
}

const keys = [
  { id: 'k-rw', hash: sha256(RW_KEY), scopes: ['read', 'write'], active: true },
  { id: 'k-ro', hash: sha256(RO_KEY), scopes: ['read'], active: true },
  { id: 'k-exp', hash: sha256(EXPIRED_KEY), scopes: ['read'], expiresAt: '2020-01-01T00:00:00Z' },
  { id: 'k-rev', hash: sha256(REVOKED_KEY), scopes: ['read'], active: false },
];

async function startStack(overrides = {}) {
  const accountDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'api-shield-test-accounts-'));
  const backend = createBackend({ jwtSecret: SECRET });
  const backendPort = await backend.listen();
  const emailSender = overrides.emailSender || createTestEmailSender();
  const { emailSender: _emailSender, ...appOverrides } = overrides;
  const shield = createApp({
    backendUrl: `http://127.0.0.1:${backendPort}`,
    jwtSecret: SECRET,
    apiKeys: keys,
    auditLogFile: null,
    redisUrl: process.env.REDIS_URL || '',
    databaseUrl: process.env.DATABASE_URL || '',
    localDatabaseFile: ':memory:',
    appUrl: 'http://localhost:3000',
    emailSender,
    dashboardAccountsFile: path.join(accountDirectory, 'accounts.json'),
    keyPrefix: 'test:' + crypto.randomUUID() + ':', // isolate state between stacks, also on real Redis
    ...appOverrides,
  });
  const server = await new Promise((resolve) => { const s = shield.app.listen(0, '127.0.0.1', () => resolve(s)); });
  const base = `http://127.0.0.1:${server.address().port}`;
  const call = (route, { key = RW_KEY, token, method = 'GET', body, headers = {}, raw } = {}) => {
    const h = { ...headers };
    if (key) h['x-api-key'] = key;
    if (token) h.authorization = `Bearer ${token}`;
    let payload = raw;
    if (body !== undefined) { payload = JSON.stringify(body); h['content-type'] = 'application/json'; }
    else if (raw !== undefined && !h['content-type']) h['content-type'] = 'application/json';
    return fetch(base + route, { method, headers: h, body: payload });
  };
  return {
    call, backend, shield, base, emailSender,
    async close() {
      await new Promise((r) => server.close(r));
      await backend.close();
      await shield.close();
      fs.rmSync(accountDirectory, { recursive: true, force: true });
    },
  };
}

const signJwt = (claims, opts = {}, secret = SECRET) => jwt.sign(claims, secret, { algorithm: 'HS256', ...opts });

function sessionFor(account, secret = SECRET) {
  const token = signJwt({
    sub: String(account.id),
    scope: 'admin',
    role: account.role,
    email: account.email,
    dashboardSession: true,
    sessionVersion: Number(account.sessionVersion || 0),
    iss: 'api-shield',
  }, { expiresIn: '1d' }, secret);
  return { token, cookie: `api_shield_session=${encodeURIComponent(token)}` };
}

async function createDashboardSession(shield, email, password = 'TestDashboard123', secret = SECRET) {
  const accounts = shield.dashboardAccounts;
  let account = await accounts.getByEmail(email);
  if (account?.verified && account.active) {
    return { account, ...sessionFor(account, secret) };
  }

  const owner = (await accounts.list()).find((entry) => entry.role === 'owner' && entry.verified && entry.active);
  if (account) {
    const pendingMessage = shield.dashboardEmailSender.messages
      .filter((entry) => entry.type === 'otp' && entry.to === email.toLowerCase())
      .slice(-1)[0];
    if (!pendingMessage) throw new Error('Missing test OTP for the pending dashboard account.');
  } else if (owner) {
    const ownerSession = sessionFor(owner, secret);
    const invited = await request(shield.app)
      .post('/api/v1/users')
      .set('Cookie', ownerSession.cookie)
      .send({ email });
    if (invited.status !== 201) throw new Error(`Could not invite test dashboard user: ${invited.body?.message}`);
  } else {
    const signup = await request(shield.app).post('/shield/api/signup').send({
      name: 'Test Dashboard User',
      email,
      password,
      confirmPassword: password,
    });
    if (signup.status !== 201) throw new Error(`Could not create test dashboard account: ${signup.body?.message}`);
  }

  const otp = shield.dashboardEmailSender.messages
    .filter((entry) => entry.type === 'otp' && entry.to === email.toLowerCase())
    .slice(-1)[0];
  if (!otp) throw new Error('Test dashboard account creation did not send an OTP.');
  const verifyBody = { email, code: otp.code };
  const pendingAccount = await accounts.getByEmail(email);
  if (pendingAccount && !pendingAccount.passwordHash) {
    verifyBody.name = 'Test Dashboard User';
    verifyBody.password = password;
  }
  const verified = await request(shield.app).post('/shield/api/verify-email').send(verifyBody);
  if (verified.status !== 200) throw new Error(`Could not verify test dashboard account: ${verified.body?.message}`);
  account = await accounts.getByEmail(email);
  const cookie = verified.headers['set-cookie']
    ?.find((value) => value.startsWith('api_shield_session='))
    ?.split(';', 1)[0];
  const token = cookie ? decodeURIComponent(cookie.slice('api_shield_session='.length)) : sessionFor(account, secret).token;
  return { account, token, cookie: cookie || `api_shield_session=${encodeURIComponent(token)}` };
}

const settle = () => new Promise((r) => setTimeout(r, 30));

module.exports = {
  startStack,
  signJwt,
  createDashboardSession,
  createTestEmailSender,
  sessionFor,
  settle,
  RW_KEY,
  RO_KEY,
  EXPIRED_KEY,
  REVOKED_KEY,
  SECRET,
};
