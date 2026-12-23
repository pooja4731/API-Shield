'use strict';

const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const { TargetValidationError, validateTargetUrl } = require('../security/scanTarget');

const MAX_REDIRECTS = 3;
const REQUEST_TIMEOUT_MS = 8000;
const MAX_RESPONSE_BYTES = 64 * 1024;
const UNTRUSTED_ORIGIN = 'https://api-shield.invalid';

const SCAN_CASES = [
  { id: 'transport-security', name: 'HTTPS transport' },
  { id: 'target-availability', name: 'Target availability' },
  { id: 'security-headers', name: 'HTTP security headers' },
  { id: 'cors-policy', name: 'CORS origin policy' },
  { id: 'http-methods', name: 'Advertised HTTP methods' },
];

function requestOnce(url, addresses, method) {
  const transport = url.protocol === 'https:' ? https : http;
  const pinnedAddresses = addresses.map((entry) => ({
    address: entry.address,
    family: entry.family || net.isIP(entry.address),
  }));
  return new Promise((resolve, reject) => {
    let responseBytes = 0;
    let settled = false;
    const request = transport.request({
      protocol: url.protocol,
      hostname: url.hostname.replace(/^\[|\]$/g, ''),
      port: url.port || undefined,
      method,
      path: `${url.pathname}${url.search}`,
      headers: {
        Accept: 'application/json, text/plain;q=0.8, */*;q=0.5',
        'Cache-Control': 'no-store',
        'User-Agent': 'API-Shield-Authorized-Assessment/1.0',
        ...(method === 'GET' ? { Range: 'bytes=0-65535' } : {}),
        ...(method === 'OPTIONS' ? {
          Origin: UNTRUSTED_ORIGIN,
          'Access-Control-Request-Method': 'GET',
          'Access-Control-Request-Headers': 'authorization,content-type',
        } : {}),
      },
      lookup(hostname, options, callback) {
        const lookupOptions = typeof options === 'object' && options !== null ? options : {};
        const done = typeof options === 'function' ? options : callback;
        if (lookupOptions.all) {
          return done(null, pinnedAddresses);
        }
        const address = pinnedAddresses.find((entry) =>
          !lookupOptions.family || entry.family === lookupOptions.family) || pinnedAddresses[0];
        return done(null, address.address, address.family);
      },
    }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => {
        responseBytes += chunk.length;
        if (responseBytes > MAX_RESPONSE_BYTES) {
          request.destroy(new Error('The target response exceeded the 64 KiB scan limit.'));
          return;
        }
        chunks.push(chunk);
      });
      response.on('error', (error) => {
        if (settled) return;
        settled = true;
        reject(error);
      });
      response.on('end', () => {
        if (settled) return;
        settled = true;
        resolve({
          statusCode: Number(response.statusCode || 0),
          headers: response.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });
    request.setTimeout(REQUEST_TIMEOUT_MS, () => {
      request.destroy(new Error('The target request timed out.'));
    });
    request.on('error', (error) => {
      if (settled) return;
      settled = true;
      reject(error);
    });
    request.end();
  });
}

async function safeRequest(targetUrl, method, {
  allowPrivate = false,
  resolveAll,
  request = requestOnce,
} = {}) {
  let current = targetUrl instanceof URL ? new URL(targetUrl.href) : new URL(targetUrl);
  for (let redirects = 0; ; redirects += 1) {
    const validation = await validateTargetUrl(current.href, { allowPrivate, resolveAll });
    const response = await request(validation.url, validation.addresses, method);
    const location = response.headers.location;
    const redirectStatus = [301, 302, 303, 307, 308].includes(response.statusCode);
    if (!redirectStatus || typeof location !== 'string') {
      response.finalUrl = validation.url.href;
      return response;
    }
    if (redirects >= MAX_REDIRECTS) {
      throw new TargetValidationError('redirect_limit', 'The target exceeded the three-redirect limit.');
    }
    let next;
    try {
      next = new URL(location, validation.url);
    } catch {
      throw new TargetValidationError('invalid_redirect', 'The target returned an invalid redirect URL.');
    }
    if (next.username || next.password || !['http:', 'https:'].includes(next.protocol)) {
      throw new TargetValidationError('unsafe_redirect', 'The target redirected to an unsupported URL.');
    }
    current = next;
  }
}

function makeResult(caseId, status, summary, {
  severity = null,
  evidence = {},
  durationMs = null,
} = {}) {
  return { caseId, status, summary, severity, evidence, durationMs };
}

function errorResult(caseId, startedAt, error) {
  return makeResult(caseId, 'Error', 'The check could not complete against the target.', {
    evidence: {
      error: error instanceof TargetValidationError ? error.code : 'request_failed',
    },
    durationMs: Date.now() - startedAt,
  });
}

function runHeaderCheck(response, startedAt) {
  const headers = response.headers;
  const missing = [];
  if (!headers['content-security-policy']) missing.push({ header: 'Content-Security-Policy', severity: 'Medium' });
  if (String(headers['x-content-type-options'] || '').toLowerCase() !== 'nosniff') {
    missing.push({ header: 'X-Content-Type-Options', severity: 'Low' });
  }
  if (!headers['x-frame-options'] && !headers['content-security-policy']?.toLowerCase().includes('frame-ancestors')) {
    missing.push({ header: 'X-Frame-Options or CSP frame-ancestors', severity: 'Low' });
  }
  if (response.finalUrl?.startsWith('https:') && !headers['strict-transport-security']) {
    missing.push({ header: 'Strict-Transport-Security', severity: 'Low' });
  }
  if (missing.length) {
    const severity = missing.some((item) => item.severity === 'Medium') ? 'Medium' : 'Low';
    return makeResult('security-headers', 'Vulnerability Detected',
      `Missing recommended response headers: ${missing.map((item) => item.header).join(', ')}.`,
      { severity, evidence: { missingHeaders: missing.map((item) => item.header), statusCode: response.statusCode }, durationMs: Date.now() - startedAt });
  }
  return makeResult('security-headers', 'Passed', 'The observed response includes the configured security headers.', {
    evidence: { statusCode: response.statusCode }, durationMs: Date.now() - startedAt,
  });
}

function runCorsCheck(response, startedAt) {
  const allowOrigin = String(response.headers['access-control-allow-origin'] || '').trim();
  const allowCredentials = String(response.headers['access-control-allow-credentials'] || '').toLowerCase() === 'true';
  const exposed = allowOrigin === '*' || allowOrigin === UNTRUSTED_ORIGIN;
  if (exposed) {
    const severity = allowOrigin === '*' && allowCredentials ? 'High' : 'Medium';
    return makeResult('cors-policy', 'Vulnerability Detected',
      allowOrigin === '*'
        ? 'The target allows any origin in its CORS response.'
        : 'The target allowed the untrusted assessment origin.',
      {
        severity,
        evidence: { allowOrigin, allowCredentials, statusCode: response.statusCode },
        durationMs: Date.now() - startedAt,
      });
  }
  return makeResult('cors-policy', 'Passed', 'The target did not allow the untrusted assessment origin.', {
    evidence: { allowOrigin: allowOrigin || null, statusCode: response.statusCode },
    durationMs: Date.now() - startedAt,
  });
}

function runMethodsCheck(response, startedAt) {
  const allow = String(response.headers.allow || response.headers['access-control-allow-methods'] || '');
  const methods = allow.split(',').map((method) => method.trim().toUpperCase()).filter(Boolean);
  const risky = methods.filter((method) => ['TRACE', 'CONNECT'].includes(method));
  if (risky.length) {
    return makeResult('http-methods', 'Vulnerability Detected',
      `The target advertises potentially unsafe methods: ${risky.join(', ')}.`,
      {
        severity: 'Medium',
        evidence: { advertisedMethods: methods, riskyMethods: risky, statusCode: response.statusCode },
        durationMs: Date.now() - startedAt,
      });
  }
  return makeResult('http-methods', 'Passed', 'No TRACE or CONNECT method was advertised in the response.', {
    evidence: { advertisedMethods: methods, statusCode: response.statusCode },
    durationMs: Date.now() - startedAt,
  });
}

function securityScore(testResults) {
  const weights = { Critical: 40, High: 30, Medium: 15, Low: 5 };
  const deduction = testResults
    .filter((result) => result.status === 'Vulnerability Detected')
    .reduce((total, result) => total + (weights[result.severity] || 0), 0);
  return Math.max(0, 100 - deduction);
}

function findingsFromResults(testResults) {
  return testResults
    .filter((result) => result.status === 'Vulnerability Detected')
    .map((result) => ({
      caseId: result.caseId,
      name: SCAN_CASES.find((testCase) => testCase.id === result.caseId)?.name || result.caseId,
      severity: result.severity,
      summary: result.summary,
    }));
}

async function runScan(validatedTarget, {
  allowPrivate = false,
  resolveAll,
  onResult = async () => {},
} = {}) {
  const results = [];
  const report = async (result) => {
    results.push(result);
    await onResult(result);
  };
  const transportStarted = Date.now();
  if (validatedTarget.url.protocol === 'https:') {
    await report(makeResult('transport-security', 'Passed', 'The submitted target uses HTTPS.', {
      evidence: { protocol: 'https:' },
      durationMs: Date.now() - transportStarted,
    }));
  } else {
    await report(makeResult('transport-security', 'Vulnerability Detected',
      'The submitted target uses unencrypted HTTP instead of HTTPS.',
      { severity: 'High', evidence: { protocol: 'http:' }, durationMs: Date.now() - transportStarted }));
  }

  let response;
  const requestStarted = Date.now();
  try {
    response = await safeRequest(validatedTarget.url, 'GET', { allowPrivate, resolveAll });
    await report(makeResult(
      'target-availability',
      response.statusCode >= 500 ? 'Failed' : 'Passed',
      response.statusCode >= 500
        ? `The target returned HTTP ${response.statusCode}.`
        : `The target responded with HTTP ${response.statusCode}.`,
      { evidence: { statusCode: response.statusCode }, durationMs: Date.now() - requestStarted }
    ));
    await report(runHeaderCheck(response, requestStarted));
  } catch (error) {
    await report(errorResult('target-availability', requestStarted, error));
    await report(errorResult('security-headers', requestStarted, error));
  }

  const corsStarted = Date.now();
  try {
    const optionsResponse = await safeRequest(validatedTarget.url, 'OPTIONS', { allowPrivate, resolveAll });
    await report(runCorsCheck(optionsResponse, corsStarted));
    await report(runMethodsCheck(optionsResponse, corsStarted));
  } catch (error) {
    await report(errorResult('cors-policy', corsStarted, error));
    await report(errorResult('http-methods', corsStarted, error));
  }

  for (const testCase of SCAN_CASES) {
    if (!results.some((result) => result.caseId === testCase.id)) {
      await report(makeResult(testCase.id, 'Not Tested', 'This check was not executed.'));
    }
  }
  return {
    testResults: results,
    findings: findingsFromResults(results),
    securityScore: securityScore(results),
  };
}

module.exports = {
  MAX_REDIRECTS,
  MAX_RESPONSE_BYTES,
  REQUEST_TIMEOUT_MS,
  SCAN_CASES,
  findingsFromResults,
  runScan,
  safeRequest,
  securityScore,
};
