
'use strict';

/**
 * Demo protected backend.
 * Binds to 127.0.0.1 only: clients must go through API Shield.
 * Replace with your real Node.js / FastAPI service.
 */

const express = require('express');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

function createBackend({
  jwtSecret = process.env.JWT_SECRET || 'dev-secret',
  demoPassword = process.env.DEMO_PASSWORD || 's3cret',
  gatewaySecret = process.env.GATEWAY_SHARED_SECRET || '',
} = {}) {
  const app = express();
  const hits = { total: 0, login: 0 };
  const orders = [];
  let nextOrderId = 101;

  if (gatewaySecret) {
    const expected = Buffer.from(gatewaySecret, 'utf8');

    app.use((req, res, next) => {
      const raw = req.headers['x-shield-gateway-secret'];
      const got = Buffer.from(
        typeof raw === 'string' ? raw : '',
        'utf8'
      );

      if (
        got.length !== expected.length ||
        !crypto.timingSafeEqual(got, expected)
      ) {
        return res.status(403).json({
          error: 'direct_access_forbidden',
        });
      }

      next();
    });
  }

  app.use(express.json());

  app.use((req, res, next) => {
    hits.total += 1;

    if (req.path === '/api/v1/auth/login') {
      hits.login += 1;
    }

    next();
  });

  app.get('/health', (req, res) => {
    res.json({ status: 'ok' });
  });

  app.get('/api/v1/users', (req, res) => {
    res.json([
      { id: 1, name: 'Asha' },
      { id: 2, name: 'Ravi' },
    ]);
  });

  app.get('/api/v1/orders', (req, res) => {
    res.json(orders);
  });

  app.post('/api/v1/orders', (req, res) => {
    const order = {
      received: req.body,
      id: nextOrderId++,
    };
    orders.push(order);
    res.status(201).json(order);
  });

  app.post('/api/v1/auth/login', (req, res) => {
    const { username, password } = req.body || {};

    if (username === 'admin' && password === demoPassword) {
      const token = jwt.sign(
        { sub: 'admin', scope: 'read write' },
        jwtSecret,
        { expiresIn: '15m' }
      );

      return res.json({ token });
    }

    res.status(401).json({
      error: 'invalid_credentials',
    });
  });

  let server;

  return {
    app,
    hits,

    listen: (port = 0, host = '127.0.0.1') =>
      new Promise((resolve, reject) => {
        server = app.listen(port, host);

        server.once('error', (error) => {
          reject(error);
        });

        server.once('listening', () => {
          const address = server.address();

          if (!address || typeof address === 'string') {
            return reject(
              new Error('Backend failed to obtain listening port')
            );
          }

          resolve(address.port);
        });
      }),

    close: () =>
      new Promise((resolve, reject) => {
        if (!server || !server.listening) {
          return resolve();
        }

        server.close((error) => {
          if (error) return reject(error);
          resolve();
        });
      }),
  };
}

module.exports = { createBackend };

if (require.main === module) {
  const port = Number.parseInt(
    process.env.BACKEND_PORT || '4000',
    10
  );
  const host = process.env.BACKEND_HOST || '127.0.0.1';

  const backend = createBackend();

  backend.listen(port, host)
    .then((actualPort) => {
      console.log(
        `[backend] demo backend listening on ${host}:${actualPort}`
      );
    })
    .catch((error) => {
      console.error('[backend] startup failed:', error.message);
      process.exitCode = 1;
    });
}
