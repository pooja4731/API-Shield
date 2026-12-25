'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { createEmailSender } = require('../src/services/mailer');

test('email sender reports actionable codes for Apps Script delivery failures', async (t) => {
  const originalFetch = global.fetch;
  t.after(() => {
    global.fetch = originalFetch;
  });

  const sender = createEmailSender({
    googleAppsScriptUrl: 'https://script.google.com/macros/s/test/exec',
    apiShieldSecret: 'test-secret',
    appUrl: 'https://api-shield.example.test',
    nodeEnv: 'production',
  });

  global.fetch = async () => new Response('', { status: 503 });
  await assert.rejects(sender.sendOtp({ to: 'user@example.test', code: '123456' }), {
    code: 'EMAIL_SERVICE_HTTP_503',
  });

  global.fetch = async () => new Response('<html>Unavailable</html>', { status: 200 });
  await assert.rejects(sender.sendOtp({ to: 'user@example.test', code: '123456' }), {
    code: 'EMAIL_SERVICE_INVALID_RESPONSE',
  });

  global.fetch = async () => new Response(JSON.stringify({ success: false }), { status: 200 });
  await assert.rejects(sender.sendOtp({ to: 'user@example.test', code: '123456' }), {
    code: 'EMAIL_SERVICE_REJECTED',
  });
});
