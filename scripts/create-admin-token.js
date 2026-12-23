'use strict';

const jwt = require('jsonwebtoken');

const EXAMPLE_SECRET = 'change-me-to-a-long-random-string';

function createAdminToken(secret) {
  if (typeof secret !== 'string' || Buffer.byteLength(secret, 'utf8') < 32 || secret === EXAMPLE_SECRET) {
    throw new Error('Set JWT_SECRET to a private, randomly generated secret of at least 32 bytes.');
  }
  return jwt.sign(
    { scope: 'admin' },
    secret,
    { algorithm: 'HS256', subject: 'admin', expiresIn: '15m' }
  );
}

if (require.main === module) {
  try {
    console.log(createAdminToken(process.env.JWT_SECRET));
  } catch (e) {
    console.error(`[admin-token] ${e.message}`);
    process.exitCode = 1;
  }
}

module.exports = { createAdminToken };
