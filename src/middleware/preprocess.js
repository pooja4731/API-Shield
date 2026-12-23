'use strict';
const crypto = require('crypto');
const { clientIp, readCookie } = require('../utils');

/** Request Pre-Processing: extract IP, method, path, headers, credentials, query and body. */
module.exports = function preprocess(config, serviceId = 'default') {
  return (req, res, next) => {
    const url = new URL(req.originalUrl, 'http://shield.local');
    const query = {};
    for (const key of new Set(url.searchParams.keys())) {
      const all = url.searchParams.getAll(key);
      query[key] = all.length > 1 ? all : all[0];
    }
    const bearer = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
    const cookieToken = readCookie(req, 'api_shield_session');
    const apiKey = req.headers['x-api-key'];

    const shield = {
      requestId: crypto.randomUUID(),
      startedAt: process.hrtime.bigint(),
      timestamp: new Date().toISOString(),
      ip: clientIp(req, config),
      serviceId,
      method: req.method,
      path: url.pathname,
      rawUrl: req.originalUrl,
      query,
      headers: req.headers,
      apiKey: typeof apiKey === 'string' && apiKey ? apiKey : null,
      bearerToken: bearer ? bearer[1].trim() : cookieToken,
      rawBody: Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0),
      body: null,
      bodyError: null,
      results: {},
      decision: null,
    };

    if (shield.rawBody.length && /json/i.test(req.headers['content-type'] || '')) {
      try { shield.body = JSON.parse(shield.rawBody.toString('utf8')); }
      catch (e) { shield.bodyError = e.message; }
    }
    req.shield = shield;
    res.setHeader('x-shield-request-id', shield.requestId);
    next();
  };
};
