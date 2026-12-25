'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const request = require('supertest');
const { createApp } = require('../src/app');
const { validateDashboardConfig } = require('../src/middleware/dashboardAuth');
const { createTestEmailSender, SECRET } = require('./helpers');

function createTestApp(t, overrides = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'api-shield-email-auth-'));
  const emailSender = overrides.emailSender || createTestEmailSender();
  const shield = createApp({
    appUrl: 'http://localhost:3000',
    jwtSecret: SECRET,
    jwtExpiresIn: '1d',
    databaseUrl: '',
    redisUrl: '',
    auditLogFile: null,
    nodeEnv: 'test',
    localDatabaseFile: ':memory:',
    dashboardAccountsFile: path.join(directory, 'accounts.json'),
    emailSender,
    ...overrides,
  });
  t.after(async () => {
    await shield.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });
  return { shield, emailSender, directory };
}

function latestOtp(emailSender, email) {
  return emailSender.messages
    .filter((message) => message.type === 'otp' && message.to === email.toLowerCase())
    .slice(-1)[0]?.code;
}

async function signup(app, email, password = 'Dashboard123') {
  return request(app).post('/shield/api/signup').send({
    name: 'Dashboard Owner',
    email,
    password,
    confirmPassword: password,
  });
}

async function verify(app, emailSender, email, extra = {}) {
  return request(app).post('/shield/api/verify-email').send({
    email,
    code: latestOtp(emailSender, email),
    ...extra,
  });
}

function cookie(response) {
  return response.headers['set-cookie']
    ?.find((value) => value.startsWith('api_shield_session='))
    ?.split(';', 1)[0];
}

test('dashboard authentication configuration requires JWT, APP_URL, and production email settings', () => {
  assert.throws(() => validateDashboardConfig({}), /JWT_SECRET, APP_URL/);
  assert.throws(
    () => validateDashboardConfig({ jwtSecret: SECRET, appUrl: 'http://localhost:3000', nodeEnv: 'production' }),
    /GOOGLE_APPS_SCRIPT_URL, API_SHIELD_SECRET/
  );
  assert.throws(() => validateDashboardConfig({
    jwtSecret: SECRET,
    appUrl: 'http://localhost:3000',
    nodeEnv: 'development',
    googleAppsScriptUrl: 'https://script.google.com/macros/s/test/exec',
  }), /must be configured together/);
  assert.doesNotThrow(() => validateDashboardConfig({
    jwtSecret: SECRET,
    appUrl: 'http://localhost:3000',
    nodeEnv: 'production',
    googleAppsScriptUrl: 'https://script.google.com/macros/s/test/exec',
    apiShieldSecret: 'test-secret',
  }));
  assert.doesNotThrow(() => validateDashboardConfig({
    jwtSecret: SECRET,
    appUrl: 'http://localhost:3000',
    nodeEnv: 'development',
  }));
  assert.throws(() => validateDashboardConfig({
    jwtSecret: SECRET,
    appUrl: 'https://dashboard.example.test',
    nodeEnv: 'development',
    allowPrivateScanTargets: true,
  }), /loopback host/);
});

test('signup validates syntax and rejects disposable domains before sending or creating an account', async (t) => {
  const { shield, emailSender } = createTestApp(t);
  const invalid = await signup(shield.app, 'not-an-email');
  assert.equal(invalid.status, 400);
  const disposable = await signup(shield.app, 'throwaway@mailinator.com');
  assert.equal(disposable.status, 400);
  const disposableSubdomain = await signup(shield.app, 'throwaway@sub.mailinator.com');
  assert.equal(disposableSubdomain.status, 400);
  assert.equal(emailSender.messages.length, 0);
});

test('signup relies on email-code verification instead of external DNS lookups', async (t) => {
  const { shield, emailSender } = createTestApp(t);
  const email = 'user@domain-that-does-not-resolve.invalid';
  const response = await signup(shield.app, email);
  assert.equal(response.status, 201);
  assert.equal(emailSender.messages.length, 1);
  assert.equal(emailSender.messages[0].to, email);
  assert.equal((await shield.dashboardAccounts.getByEmail(email))?.verified, false);
});

test('signup rejects malformed email addresses that are not Mail IDs', async (t) => {
  const { shield, emailSender } = createTestApp(t);
  const malformed = [
    'plainaddress', 'a@b', 'a@b.c', '@example.test', 'a@@example.test',
    'a b@example.test', 'a@example', 'a@example..test', '.a@example.test',
    'a.@example.test', 'a..b@example.test', 'a@-example.test', 'a@example-.test',
    'a@example.test.', 'a@example.c0m',
  ];
  for (const email of malformed) {
    const rejected = await signup(shield.app, email);
    assert.equal(rejected.status, 400, email);
    assert.equal(rejected.body.error, 'invalid_email', email);
    assert.equal(rejected.body.message, 'Please use a valid email address');
  }
  assert.equal(emailSender.messages.length, 0);
  const accepted = await signup(shield.app, 'first.last+tag@sub.example.test');
  assert.equal(accepted.status, 201);
});

test('signup accepts letters-only names and rejects digits or symbols', async (t) => {
  const { shield, emailSender } = createTestApp(t);
  for (const [index, name] of ['John123', 'John@Smith', 'John_Smith', '   ', '-John'].entries()) {
    const rejected = await request(shield.app).post('/shield/api/signup').send({
      name, email: `bad-name-${index}@example.test`, password: 'Dashboard123', confirmPassword: 'Dashboard123',
    });
    assert.equal(rejected.status, 400, name);
    assert.equal(rejected.body.error, 'invalid_name');
  }
  assert.equal(emailSender.messages.length, 0);
  const accepted = await request(shield.app).post('/shield/api/signup').send({
    name: "Mary-Jane O'Brien", email: 'good-name@example.test', password: 'Dashboard123', confirmPassword: 'Dashboard123',
  });
  assert.equal(accepted.status, 201);
  assert.equal((await shield.dashboardAccounts.getByEmail('good-name@example.test'))?.name, "Mary-Jane O'Brien");
});

test('email delivery failure does not create an account', async (t) => {
  const emailSender = {
    async sendOtp() { throw new Error('test SMTP error'); },
    async sendPasswordChanged() {},
  };
  const { shield } = createTestApp(t, { emailSender });
  const response = await signup(shield.app, 'failure@example.test');
  assert.equal(response.status, 503);
  assert.match(response.body.message, /No account was created/);
  assert.equal(await shield.dashboardAccounts.getByEmail('failure@example.test'), null);
});

test('verification resend enforces cooldown and a five-resend hourly cap', async (t) => {
  const { shield, emailSender } = createTestApp(t);
  const email = 'resend@example.test';
  await signup(shield.app, email);
  const immediate = await request(shield.app).post('/shield/api/resend-verification').send({ email });
  assert.equal(immediate.status, 429);

  for (let resend = 0; resend < 5; resend += 1) {
    const persisted = JSON.parse(fs.readFileSync(shield.config.dashboardAccountsFile, 'utf8'));
    const latest = persisted.otps.filter((entry) => entry.purpose === 'verify')
      .sort((left, right) => Date.parse(right.createdAt) - Date.parse(left.createdAt))[0];
    latest.createdAt = new Date(Date.now() - 61_000).toISOString();
    fs.writeFileSync(shield.config.dashboardAccountsFile, JSON.stringify(persisted));
    const response = await request(shield.app).post('/shield/api/resend-verification').send({ email });
    assert.equal(response.status, 200);
  }
  const persisted = JSON.parse(fs.readFileSync(shield.config.dashboardAccountsFile, 'utf8'));
  const latest = persisted.otps.filter((entry) => entry.purpose === 'verify')
    .sort((left, right) => Date.parse(right.createdAt) - Date.parse(left.createdAt))[0];
  latest.createdAt = new Date(Date.now() - 61_000).toISOString();
  fs.writeFileSync(shield.config.dashboardAccountsFile, JSON.stringify(persisted));
  const limited = await request(shield.app).post('/shield/api/resend-verification').send({ email });
  assert.equal(limited.status, 429);
  assert.equal(limited.body.error, 'resend_limit');
  assert.equal(emailSender.messages.filter((entry) => entry.type === 'otp').length, 6);
});

test('unverified accounts cannot log in; incorrect, expired, and consumed OTPs fail', async (t) => {
  const { shield, emailSender } = createTestApp(t);
  const email = 'verify@example.test';
  assert.equal((await signup(shield.app, email)).status, 201);
  const login = await request(shield.app).post('/shield/api/login').send({ email, password: 'Dashboard123' });
  assert.equal(login.status, 403);
  assert.equal(login.body.message, 'Please verify your email');
  assert.equal(login.body.resendOtp, true);

  const code = latestOtp(emailSender, email);
  const wrongCode = code === '000000' ? '000001' : '000000';
  const wrong = await request(shield.app).post('/shield/api/verify-email').send({ email, code: wrongCode });
  assert.equal(wrong.status, 400);

  const accountFile = shield.config.dashboardAccountsFile;
  const persisted = JSON.parse(fs.readFileSync(accountFile, 'utf8'));
  persisted.otps[0].expiresAt = new Date(Date.now() - 1000).toISOString();
  fs.writeFileSync(accountFile, JSON.stringify(persisted));
  const expired = await request(shield.app).post('/shield/api/verify-email').send({ email, code });
  assert.equal(expired.status, 400);
  assert.equal(expired.body.error, 'otp_expired');

  const secondEmail = 'attempts@example.test';
  await signup(shield.app, secondEmail);
  const secondCode = latestOtp(emailSender, secondEmail);
  const secondWrongCode = secondCode === '000000' ? '000001' : '000000';
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const response = await request(shield.app).post('/shield/api/verify-email').send({ email: secondEmail, code: secondWrongCode });
    assert.ok([400, 429].includes(response.status));
  }
  const exhausted = await request(shield.app).post('/shield/api/verify-email').send({ email: secondEmail, code: secondCode });
  assert.equal(exhausted.status, 400);
});

test('each verified signup becomes an independent workspace owner and OTP is single-use', async (t) => {
  const { shield, emailSender } = createTestApp(t);
  const email = 'owner@example.test';
  assert.equal((await signup(shield.app, email)).status, 201);
  const verified = await verify(shield.app, emailSender, email);
  assert.equal(verified.status, 200);
  assert.equal(verified.body.user.role, 'owner');
  assert.equal(verified.body.user.verified, true);
  assert.ok(cookie(verified));
  const owner = await shield.dashboardAccounts.getByEmail(email);
  assert.equal(owner.role, 'owner');
  const replay = await request(shield.app).post('/shield/api/verify-email').send({
    email, code: latestOtp(emailSender, email),
  });
  assert.equal(replay.status, 400);

  const secondEmail = 'second-owner@example.test';
  assert.equal((await signup(shield.app, secondEmail)).status, 201);
  const secondVerified = await verify(shield.app, emailSender, secondEmail);
  assert.equal(secondVerified.status, 200);
  assert.equal(secondVerified.body.user.role, 'owner');
  assert.notEqual(secondVerified.body.user.id, verified.body.user.id);
});

test('resubmitting a pending signup sends a fresh OTP and opens verification', async (t) => {
  let nextCode = 246810;
  const { shield, emailSender } = createTestApp(t, {
    otpGenerator: () => String(nextCode++).padStart(6, '0'),
  });
  const email = 'pending-retry@example.test';
  assert.equal((await signup(shield.app, email)).status, 201);
  const oldCode = latestOtp(emailSender, email);
  const retried = await signup(shield.app, email, 'ChangedPassword123');
  assert.equal(retried.status, 200);
  assert.equal(retried.body.pending, true);
  assert.equal(retried.body.email, email);
  const newCode = latestOtp(emailSender, email);
  assert.notEqual(newCode, oldCode);
  assert.equal((await request(shield.app).post('/shield/api/verify-email').send({
    email, code: oldCode,
  })).status, 400);
  assert.equal((await request(shield.app).post('/shield/api/verify-email').send({
    email, code: newCode,
  })).status, 200);
  assert.equal((await request(shield.app).post('/shield/api/login').send({
    email, password: 'ChangedPassword123',
  })).status, 200);
});

test('login rate limiting applies per IP and email', async (t) => {
  const { shield } = createTestApp(t);
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const failed = await request(shield.app).post('/shield/api/login').send({
      email: 'unknown@example.test', password: 'WrongPassword1',
    });
    assert.equal(failed.status, 404);
    assert.equal(failed.body.error, 'account_not_found');
  }
  const limited = await request(shield.app).post('/shield/api/login').send({
    email: 'unknown@example.test', password: 'WrongPassword1',
  });
  assert.equal(limited.status, 429);
});

test('login validates email syntax and distinguishes unknown accounts from wrong passwords', async (t) => {
  const { shield, emailSender } = createTestApp(t);
  assert.equal((await request(shield.app).post('/shield/api/login').send({
    email: 'invalid-email', password: 'Whatever123',
  })).status, 400);
  const unknown = await request(shield.app).post('/shield/api/login').send({
    email: 'missing@example.test', password: 'Whatever123',
  });
  assert.equal(unknown.status, 404);
  assert.equal(unknown.body.message, 'No account was found for this email address.');

  const email = 'wrong-password@example.test';
  await signup(shield.app, email);
  await verify(shield.app, emailSender, email);
  const wrong = await request(shield.app).post('/shield/api/login').send({
    email, password: 'IncorrectPassword123',
  });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.body.message, 'Invalid email or password');
});

test('password reset OTP is single-use and invalidates old dashboard sessions', async (t) => {
  const { shield, emailSender } = createTestApp(t);
  const email = 'reset@example.test';
  await signup(shield.app, email);
  const verified = await verify(shield.app, emailSender, email);
  const oldCookie = cookie(verified);
  const unknown = await request(shield.app).post('/shield/api/forgot-password').send({ email: 'unknown@example.test' });
  const forgot = await request(shield.app).post('/shield/api/forgot-password').send({ email });
  assert.equal(forgot.status, 200);
  assert.equal(forgot.body.message, unknown.body.message);
  assert.match(forgot.body.message, /If an active account uses that email/);
  const code = latestOtp(emailSender, email);
  const badCode = code === '000000' ? '000001' : '000000';
  assert.equal((await request(shield.app).post('/shield/api/reset-password').send({
    email, code: badCode, password: 'ResetPassword123',
  })).status, 400);

  const reset = await request(shield.app).post('/shield/api/reset-password').send({
    email, code, password: 'ResetPassword123', confirmPassword: 'ResetPassword123',
  });
  assert.equal(reset.status, 200);
  assert.equal((await request(shield.app).get('/shield/api/me').set('Cookie', oldCookie)).status, 401);
  assert.equal((await request(shield.app).post('/shield/api/reset-password').send({
    email, code, password: 'AnotherPassword123',
  })).status, 400);
  assert.ok(emailSender.messages.some((message) => message.type === 'password_changed' && message.to === email));
  assert.equal((await request(shield.app).post('/shield/api/login').send({
    email, password: 'Dashboard123',
  })).status, 401);
  assert.equal((await request(shield.app).post('/shield/api/login').send({
    email, password: 'ResetPassword123',
  })).status, 200);
});

test('invited accounts verify into independent workspace owners', async (t) => {
  const { shield, emailSender } = createTestApp(t);
  const invitedEmail = 'invitee@example.test';
  await signup(shield.app, invitedEmail);
  const ownerEmail = 'team-owner@example.test';
  await signup(shield.app, ownerEmail);
  const ownerVerified = await verify(shield.app, emailSender, ownerEmail);
  const ownerCookie = cookie(ownerVerified);
  const invitation = await request(shield.app)
    .post('/api/v1/users')
    .set('Cookie', ownerCookie)
    .send({ email: invitedEmail });
  assert.equal(invitation.status, 201);
  assert.equal(invitation.body.data.role, 'owner');
  assert.equal(invitation.body.data.verified, false);

  const inviteLogin = await request(shield.app).post('/shield/api/login').send({
    email: invitedEmail, password: 'InvitePassword123',
  });
  assert.equal(inviteLogin.status, 403);
  assert.equal(inviteLogin.body.message, 'Please verify your email');
  const code = latestOtp(emailSender, invitedEmail);
  const badName = await request(shield.app).post('/shield/api/verify-email').send({
    email: invitedEmail, code, name: 'Invited Admin 42', password: 'InvitePassword123',
  });
  assert.equal(badName.status, 400);
  assert.equal(badName.body.error, 'invalid_name');
  const accepted = await request(shield.app).post('/shield/api/verify-email').send({
    email: invitedEmail, code, name: 'Invited Admin', password: 'InvitePassword123',
  });
  assert.equal(accepted.status, 200);
  assert.equal(accepted.body.user.role, 'owner');
  assert.equal((await shield.dashboardAccounts.getByEmail(invitedEmail)).verified, true);
  const userList = await request(shield.app).get('/api/v1/users').set('Cookie', ownerCookie);
  assert.equal(userList.status, 200);
  assert.equal(Object.hasOwn(userList.body.data[0], 'passwordHash'), false);
  assert.ok(userList.body.data.every((entry) => entry.email === ownerEmail));

  const inviteeCookie = cookie(accepted);
  const inviteeList = await request(shield.app).get('/api/v1/users').set('Cookie', inviteeCookie);
  assert.equal(inviteeList.status, 200);
  assert.deepEqual(inviteeList.body.data.map((entry) => entry.email), [invitedEmail]);
});

test('password changes invalidate other sessions and retain the current session', async (t) => {
  const { shield, emailSender } = createTestApp(t);
  const email = 'change-password@example.test';
  await signup(shield.app, email);
  await verify(shield.app, emailSender, email);
  const firstLogin = await request(shield.app).post('/shield/api/login').send({
    email, password: 'Dashboard123',
  });
  const secondLogin = await request(shield.app).post('/shield/api/login').send({
    email, password: 'Dashboard123',
  });
  const currentCookie = cookie(firstLogin);
  const otherCookie = cookie(secondLogin);
  const changed = await request(shield.app).post('/shield/api/change-password')
    .set('Cookie', currentCookie)
    .send({
      currentPassword: 'Dashboard123',
      password: 'ChangedPassword123',
      confirmPassword: 'ChangedPassword123',
    });
  assert.equal(changed.status, 200);
  assert.equal((await request(shield.app).get('/shield/api/me').set('Cookie', otherCookie)).status, 401);
  const refreshedCookie = cookie(changed);
  assert.equal((await request(shield.app).get('/shield/api/me').set('Cookie', refreshedCookie)).status, 200);
});

test('dashboard pages and data APIs require a verified login', async (t) => {
  const { shield } = createTestApp(t);
  assert.equal((await request(shield.app).get('/login')).status, 200);
  assert.equal((await request(shield.app).get('/signup')).status, 200);
  assert.equal((await request(shield.app).get('/rules')).headers.location, '/login');
  assert.equal((await request(shield.app).get('/shield/api/metrics')).status, 401);
  assert.equal((await request(shield.app).get('/shield/api/events')).status, 401);
});

test('production dashboard session cookies include Secure', async (t) => {
  const { shield, emailSender } = createTestApp(t, { nodeEnv: 'production' });
  const email = 'secure-cookie@example.test';
  await signup(shield.app, email);
  const verified = await verify(shield.app, emailSender, email);
  assert.ok(cookie(verified));
  assert.ok(verified.headers['set-cookie'].some((value) => /;\s*secure(?:;|$)/i.test(value)));
  assert.ok(verified.headers['set-cookie'].some((value) => /;\s*httponly(?:;|$)/i.test(value)));
});

test('fallback account records survive application restart', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'api-shield-auth-restart-'));
  const accountFile = path.join(directory, 'accounts.json');
  const firstMailer = createTestEmailSender();
  const localDatabaseFile = path.join(directory, 'local.sqlite');
  const first = createApp({
    appUrl: 'http://localhost:3000', jwtSecret: SECRET, databaseUrl: '', redisUrl: '',
    auditLogFile: null, nodeEnv: 'test', dashboardAccountsFile: accountFile,
    localDatabaseFile,
    emailSender: firstMailer,
  });
  const email = 'persistent@example.test';
  await signup(first.app, email);
  await verify(first.app, firstMailer, email);
  await first.close();

  const second = createApp({
    appUrl: 'http://localhost:3000', jwtSecret: SECRET, databaseUrl: '', redisUrl: '',
    auditLogFile: null, nodeEnv: 'test', dashboardAccountsFile: accountFile,
    localDatabaseFile,
    emailSender: createTestEmailSender(),
  });
  try {
    const login = await request(second.app).post('/shield/api/login').send({
      email, password: 'Dashboard123',
    });
    assert.equal(login.status, 200);
  } finally {
    await second.close();
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
