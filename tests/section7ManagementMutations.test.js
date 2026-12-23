'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { startStack, signJwt, createDashboardSession, SECRET, RW_KEY } = require('./helpers');
const { KeyStore } = require('../src/services/keyStore');
const { ManagementStore } = require('../src/services/managementStore');
const { sha256 } = require('../src/utils');

const adminToken = signJwt({ sub: 'section7-admin', scope: 'admin' });
const analystToken = signJwt({ sub: 'section7-analyst', role: 'analyst', scope: 'read' });
const credentials = (email) => ({ email, password: 'section7-management-password' });

async function withStack(t, overrides = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'api-shield-management-'));
  const stack = await startStack({
    adminUsersFile: path.join(directory, 'admin-users.json'),
    managementDataFile: path.join(directory, 'management-data.json'),
    auditLogFile: null,
    databaseUrl: '',
    redisUrl: '',
    ...overrides,
  });
  t.after(async () => {
    await stack.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });
  return { stack, directory };
}

async function createAdminAndLogin(stack, email) {
  const account = credentials(email);
  const session = await createDashboardSession(stack.shield, account.email, account.password);
  return {
    token: session.token,
    cookie: session.cookie,
    account: { ...account, id: session.account.id, role: session.account.role },
  };
}

async function getUserId(stack, email) {
  const response = await stack.call('/api/v1/users', { key: null, token: adminToken });
  assert.equal(response.status, 200);
  const body = await response.json();
  return body.data.find((user) => user.email === email).id;
}

test('management DELETE: admin can delete a service and the deleted state survives reload', async (t) => {
  const { stack } = await withStack(t);
  const response = await stack.call('/api/v1/services/default', {
    method: 'DELETE',
    key: null,
    token: adminToken,
  });
  assert.equal(response.status, 200);
  assert.equal((await response.json()).success, true);
  assert.deepEqual(await stack.shield.management.listServices(), []);
  assert.equal((await stack.call('/api/v1/services/default/keys', { key: null, token: adminToken })).status, 404);
  assert.equal((await stack.call('/api/v1/services/default/policy', { key: null, token: adminToken })).status, 404);
  const upstreamHits = stack.backend.hits.total;
  assert.equal((await stack.call('/api/v1/orders', { method: 'POST', body: { item: 'blocked by service removal' } })).status, 404);
  assert.equal(stack.backend.hits.total, upstreamHits);

  const reloaded = new ManagementStore({
    file: stack.shield.config.managementDataFile,
    defaultService: stack.shield.management.defaultService,
  });
  assert.deepEqual(await reloaded.listServices(), []);
  const audit = stack.shield.adminAudit.recent(1)[0];
  assert.equal(audit.adminId, 'section7-admin');
  assert.equal(audit.action, 'SERVICE_DELETED');
  assert.equal(audit.entityId, 'default');
  assert.equal(audit.before.active, true);
  assert.equal(audit.after.active, false);
});

test('management DELETE: invalid IDs return 400, missing records 404, analysts 403, and no token 401', async (t) => {
  const { stack } = await withStack(t);
  assert.equal((await stack.call('/api/v1/services/not%20valid', { method: 'DELETE', key: null, token: adminToken })).status, 400);
  assert.equal((await stack.call('/api/v1/services/missing', { method: 'DELETE', key: null, token: adminToken })).status, 404);
  assert.equal((await stack.call('/api/v1/services/default', { method: 'DELETE', key: null, token: analystToken })).status, 403);
  assert.equal((await stack.call('/api/v1/services/default', { method: 'DELETE', key: null })).status, 401);
});

test('management DELETE: custom rules and IP lists are removed; built-in rules return 409', async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'api-shield-management-data-'));
  const managementDataFile = path.join(directory, 'management-data.json');
  fs.writeFileSync(managementDataFile, JSON.stringify({
    services: [{
      id: 'default',
      name: 'Default upstream',
      slug: 'default',
      upstream_url: 'http://127.0.0.1:4000',
      mode: 'enforce',
      active: true,
    }],
    rules: [{
      id: 'custom-rule-1',
      name: 'Custom rule',
      category: 'custom',
      pattern: 'sample',
      target: 'url',
      severity: 'Low',
      points: 10,
      is_enabled: true,
    }],
    ipLists: [{
      id: 'ip-entry-1',
      ip_or_cidr: '192.0.2.1',
      list_type: 'block',
      reason: 'test entry',
    }],
  }));
  const stack = await startStack({
    adminUsersFile: path.join(directory, 'admin-users.json'),
    managementDataFile,
    auditLogFile: null,
    databaseUrl: '',
    redisUrl: '',
  });
  t.after(async () => {
    await stack.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });

  const customRule = await stack.call('/api/v1/rules/custom-rule-1', {
    method: 'DELETE',
    key: null,
    token: adminToken,
  });
  assert.equal(customRule.status, 200);
  assert.deepEqual(await stack.shield.management.listCustomRules(), []);
  assert.equal((await stack.call('/api/v1/rules/SQLI_UNION_SELECT', {
    method: 'DELETE',
    key: null,
    token: adminToken,
  })).status, 409);

  const ipEntry = await stack.call('/api/v1/ip-lists/ip-entry-1', {
    method: 'DELETE',
    key: null,
    token: adminToken,
  });
  assert.equal(ipEntry.status, 200);
  assert.deepEqual(await stack.shield.management.listIpLists(), []);
  const reloaded = new ManagementStore({
    file: managementDataFile,
    defaultService: stack.shield.management.defaultService,
  });
  assert.deepEqual(await reloaded.listCustomRules(), []);
  assert.deepEqual(await reloaded.listIpLists(), []);
  assert.equal((await stack.call('/api/v1/ip-lists/missing', {
    method: 'DELETE',
    key: null,
    token: adminToken,
  })).status, 404);
  const entries = stack.shield.adminAudit.recent(2);
  assert.deepEqual(entries.map((entry) => entry.action), ['CUSTOM_RULE_DELETED', 'IP_LIST_DELETED']);
  assert.equal(entries[0].before.id, 'custom-rule-1');
  assert.equal(entries[0].after, null);
  assert.equal(entries[1].before.id, 'ip-entry-1');
  assert.equal(entries[1].after, null);
});

test('management API key revoke/unblock is immediate, audited, and persistent after reload', async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'api-shield-key-revoke-'));
  const apiKeysFile = path.join(directory, 'api-keys.json');
  fs.writeFileSync(apiKeysFile, JSON.stringify([{
    id: 'key-revoke-test',
    name: 'key fixture',
    hash: sha256(RW_KEY),
    scopes: ['read', 'write'],
    active: true,
  }]));
  const stack = await startStack({
    apiKeys: null,
    apiKeysFile,
    adminUsersFile: path.join(directory, 'admin-users.json'),
    managementDataFile: path.join(directory, 'management-data.json'),
    auditLogFile: null,
    databaseUrl: '',
    redisUrl: '',
  });
  t.after(async () => {
    await stack.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });

  assert.equal((await stack.call('/api/v1/users', { key: RW_KEY })).status, 200);
  const revoked = await stack.call('/api/v1/keys/key-revoke-test', {
    method: 'DELETE',
    key: null,
    token: adminToken,
  });
  assert.equal(revoked.status, 200);
  assert.equal((await stack.call('/api/v1/users', { key: RW_KEY })).status, 403);
  assert.ok(JSON.parse(fs.readFileSync(apiKeysFile, 'utf8'))[0].revoked_at);

  const reloadedKeyStore = new KeyStore({ file: apiKeysFile });
  await reloadedKeyStore.ready;
  assert.equal(reloadedKeyStore.verify(RW_KEY).valid, false);

  const unblocked = await stack.call('/api/v1/keys/key-revoke-test', {
    method: 'PATCH',
    key: null,
    token: adminToken,
    body: { active: true },
  });
  assert.equal(unblocked.status, 200);
  assert.equal((await stack.call('/api/v1/users', { key: RW_KEY })).status, 200);
  assert.equal(JSON.parse(fs.readFileSync(apiKeysFile, 'utf8'))[0].revoked_at, null);
  assert.equal((await new KeyStore({ file: apiKeysFile }).verify(RW_KEY)).valid, true);

  assert.equal((await stack.call('/api/v1/keys/key-revoke-test', {
    method: 'PATCH',
    key: null,
    token: adminToken,
    body: { active: true },
  })).status, 400);
  const entries = stack.shield.adminAudit.recent(2);
  assert.deepEqual(entries.map((entry) => entry.action), ['API_KEY_REVOKED', 'API_KEY_UNBLOCKED']);
  assert.equal(entries[0].before.active, true);
  assert.equal(entries[0].after.active, false);
  assert.equal(entries[1].before.active, false);
  assert.equal(entries[1].after.active, true);
  assert.ok(entries.every((entry) => !JSON.stringify(entry).includes(RW_KEY)));
  assert.ok(entries.every((entry) => !JSON.stringify(entry).includes(adminToken)));
});

test('a workspace owner cannot disable another workspace owner', async (t) => {
  const { stack } = await withStack(t, { jwtSecret: SECRET });
  const owner = await createAdminAndLogin(stack, 'owner-one@example.test');
  const invited = await createAdminAndLogin(stack, 'member-one@example.test');
  const id = await getUserId(stack, invited.account.email);
  const blocked = await stack.call(`/api/v1/users/${id}`, {
    method: 'PATCH',
    key: null,
    headers: { Cookie: owner.cookie },
    body: { active: false },
  });
  assert.equal(blocked.status, 400);
  assert.equal((await blocked.json()).error, 'OWNER_PROTECTED');
  assert.equal((await stack.shield.dashboardAccounts.getById(id)).active, true);
});

test('workspace owners cannot disable or delete their own or another owner account', async (t) => {
  const { stack } = await withStack(t, { jwtSecret: SECRET });
  const owner = await createAdminAndLogin(stack, 'owner-two@example.test');
  const invited = await createAdminAndLogin(stack, 'member-two@example.test');
  const ownerId = owner.account.id;

  const ownerBlock = await stack.call(`/api/v1/users/${ownerId}`, {
    method: 'PATCH',
    key: null,
    headers: { Cookie: owner.cookie },
    body: { active: false },
  });
  assert.equal(ownerBlock.status, 400);
  const ownerDelete = await stack.call(`/api/v1/users/${ownerId}`, {
    method: 'DELETE',
    key: null,
    headers: { Cookie: owner.cookie },
  });
  assert.equal(ownerDelete.status, 400);

  const crossOwnerDelete = await stack.call(`/api/v1/users/${ownerId}`, {
    method: 'DELETE',
    key: null,
    headers: { Cookie: invited.cookie },
  });
  assert.equal(crossOwnerDelete.status, 400);
  assert.equal((await crossOwnerDelete.json()).error, 'OWNER_PROTECTED');
});
