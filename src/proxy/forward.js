'use strict';
const http = require('http');
const https = require('https');

const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade']);

function cleanHeaders(headers, extra = {}) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) if (!HOP_BY_HOP.has(k.toLowerCase())) out[k] = v;
  return Object.assign(out, extra);
}

/** Forward an approved request to the protected backend using the already-buffered body. */
function forward(config, req, res, onStatus) {
  const target = new URL(config.backendUrl);
  const s = req.shield;
  const headers = cleanHeaders(req.headers, {
    host: target.host,
    'content-length': String(s.rawBody.length),
    'x-forwarded-for': s.ip,
    'x-shield-request-id': s.requestId,
  });
  if (typeof headers.cookie === 'string') {
    const forwardedCookies = headers.cookie
      .split(';')
      .map((cookie) => cookie.trim())
      .filter((cookie) => {
        const separator = cookie.indexOf('=');
        return separator > 0 && cookie.slice(0, separator).trim() !== 'api_shield_session';
      });
    if (forwardedCookies.length) headers.cookie = forwardedCookies.join('; ');
    else delete headers.cookie;
  }
  delete headers['x-api-key']; // gateway credential, not meant for the backend
  delete headers['x-shield-gateway-secret']; // strip any client-supplied gateway secret
  if (config.gatewaySecret) headers['x-shield-gateway-secret'] = config.gatewaySecret;

  const lib = target.protocol === 'https:' ? https : http;
  const upstream = lib.request(
    { hostname: target.hostname, port: target.port, path: req.originalUrl, method: req.method, headers, timeout: config.upstreamTimeoutMs },
    (up) => {
      onStatus(up.statusCode);
      res.writeHead(up.statusCode, cleanHeaders(up.headers, { 'x-shield-request-id': s.requestId }));
      up.pipe(res);
    }
  );
  const fail = (status, msg) => {
    if (res.headersSent) return res.destroy();
    res.status(status).json({ error: 'bad_gateway', message: msg, requestId: s.requestId });
  };
  upstream.on('timeout', () => { upstream.destroy(); fail(504, 'Backend timed out'); });
  upstream.on('error', () => fail(502, 'Backend unavailable'));
  upstream.end(s.rawBody);
}

module.exports = { forward };
