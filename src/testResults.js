'use strict';

const fs = require('fs');
const path = require('path');

const RESULTS_FILE = path.join(__dirname, '..', 'tests', 'security', 'results.json');
const RUNTIME_META_FILE = path.join(__dirname, '..', 'tests', 'security', 'runtime-meta.json');

/**
 * Catalog of the 25 automated security tests in tests/security/suite.spec.js.
 * Statuses and actual results are NEVER hardcoded here — they are read strictly
 * from Jest's JSON output (results.json) and runtime-meta.json.
 */
const TEST_CATALOG = [
  { id: 'T01', name: 'Valid API Key Accepted', description: 'Send request with a valid read/write API key.', expectedResult: '200 OK; request forwarded to backend' },
  { id: 'T02', name: 'Invalid API Key Rejected', description: 'Send request with an unknown API key.', expectedResult: '401 Unauthorized (error: unauthorized)' },
  { id: 'T03', name: 'Expired API Key Rejected', description: 'Send request with an expired API key (expiresAt in past).', expectedResult: '401 Unauthorized (error: unauthorized)' },
  { id: 'T04', name: 'Revoked API Key Rejected', description: 'Send request with an inactive/revoked API key (active=false).', expectedResult: '401 Unauthorized (error: unauthorized)' },
  { id: 'T05', name: 'Valid JWT Accepted', description: 'Send GET request with a valid HS256 JWT (read scope).', expectedResult: '200 OK; backend returns data' },
  { id: 'T06', name: 'Invalid JWT Rejected', description: 'Send request with a JWT signed by a wrong secret.', expectedResult: '401 Unauthorized (error: unauthorized)' },
  { id: 'T07', name: 'Tampered & alg:none JWT Rejected', description: 'Send modified-payload JWT and alg:none JWT.', expectedResult: '401 Unauthorized on both tokens' },
  { id: 'T08', name: 'Non-Admin JWT Denied Admin API', description: 'Access /shield/api/metrics using a JWT without admin scope.', expectedResult: '403 Forbidden (error: forbidden)' },
  { id: 'T09', name: 'Unauthenticated Request Rejected', description: 'Send request to protected route with no credentials.', expectedResult: '401 Unauthorized (error: unauthorized)' },
  { id: 'T10', name: 'SQL Injection Blocked & Logged', description: 'Send SQLi payloads in query, JSON body, headers, and encoded/comment variants.', expectedResult: '403 Forbidden; logged as BLOCK event' },
  { id: 'T11', name: 'XSS Payloads Blocked & Logged', description: 'Send <script> and onerror XSS payloads in query and body.', expectedResult: '403 Forbidden; logged as BLOCK event' },
  { id: 'T12', name: 'Malformed JSON Rejected Safely', description: 'Send broken JSON body to POST endpoint.', expectedResult: '400 Bad Request; no stack trace leaked' },
  { id: 'T13', name: 'Oversized 10 MB Body Rejected', description: 'Send 10 MB request payload to gateway.', expectedResult: '413 Payload Too Large; gateway stays healthy' },
  { id: 'T14', name: 'Rate Limit Enforced (429)', description: 'Exceed configured requests-per-window threshold.', expectedResult: '429 Too Many Requests with Retry-After header' },
  { id: 'T15', name: 'Brute-Force IP Ban', description: 'Send 5 consecutive invalid credential attempts.', expectedResult: 'Subsequent attempt flagged/banned (401/403)' },
  { id: 'T16', name: 'Per-IP Rate Limit Isolation', description: 'Exhaust limit from IP A while sending from IP B.', expectedResult: 'IP A throttled (429); IP B allowed (200)' },
  { id: 'T17', name: 'X-Forwarded-For Spoofing Blocked', description: 'Rotate fake X-Forwarded-For headers with trustProxy=false.', expectedResult: 'Real socket IP counted; 5th request returns 429' },
  { id: 'T18', name: 'Rate Counter Resets After Window', description: 'Wait for sliding window TTL to expire after 429.', expectedResult: 'Subsequent request succeeds with 200 OK' },
  { id: 'T19', name: 'Redis Outage Fail-Open', description: 'Simulate Redis going offline mid-operation via TCP proxy.', expectedResult: 'Gateway fails-open (200 OK) and recovers' },
  { id: 'T20', name: 'Direct Backend Bypass Blocked', description: 'Send direct HTTP request to backend :4000 without gateway secret.', expectedResult: '403 direct_access_forbidden (or SKIPPED if :4000 offline)' },
  { id: 'T21', name: '1000 Parallel Requests Load Test', description: 'Send 1000 concurrent GET requests through gateway.', expectedResult: '>=99% 200 OK and p95 latency < 2000 ms' },
  { id: 'T22', name: 'Audit Log Secret Redaction', description: 'Inspect memory & file audit logs after login, SQLi, and XSS.', expectedResult: 'Blocked events logged; passwords, API keys, JWTs redacted' },
  { id: 'T23', name: 'PostgreSQL Outage Graceful Degradation', description: 'Configure unreachable PostgreSQL URL and send traffic.', expectedResult: 'Gateway does not crash; serves 200 OK' },
  { id: 'T24', name: 'Dashboard Admin Auth Enforcement', description: 'Test /shield/api/metrics with valid, invalid, and missing admin key.', expectedResult: 'Valid -> 200 OK; invalid/missing -> 403 Forbidden' },
  { id: 'T25', name: 'Live Dashboard Unauthenticated Access Denied', description: 'Query live :3000 /shield/api/{metrics,events,stream} without auth.', expectedResult: '403 Forbidden on APIs (or SKIPPED if :3000 offline)' },
];

function stripAnsi(str) {
  return String(str || '').replace(/\x1B\[[0-9;]*[A-Za-z]/g, '');
}

function readJsonSafe(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function loadSecurityTestResults() {
  const report = readJsonSafe(RESULTS_FILE);
  const meta = readJsonSafe(RUNTIME_META_FILE);
  const skippedMap = (meta && meta.skipped) || {};

  // Index assertion results by test ID prefix (e.g. "T01:", "T21:")
  const byId = new Map();
  if (report && Array.isArray(report.testResults)) {
    for (const suite of report.testResults) {
      for (const assertion of suite.assertionResults || []) {
        const title = String(assertion.title || '');
        const match = /^(T\d{2})\b/.exec(title);
        if (match) byId.set(match[1], assertion);
      }
    }
  }

  let passed = 0;
  let failed = 0;
  let skipped = 0;
  let notRun = 0;

  const tests = TEST_CATALOG.map((def) => {
    const assertion = byId.get(def.id);
    if (!report || !assertion) {
      notRun += 1;
      return {
        ...def,
        status: 'NOT RUN',
        actualResult: 'Results Unavailable',
        errorMessage: null,
        durationMs: null,
      };
    }

    if (skippedMap[def.id]) {
      skipped += 1;
      return {
        ...def,
        status: 'SKIPPED',
        actualResult: `SKIPPED: ${skippedMap[def.id]}`,
        errorMessage: null,
        durationMs: assertion.duration ?? null,
      };
    }

    if (assertion.status === 'passed') {
      passed += 1;
      return {
        ...def,
        status: 'PASSED',
        actualResult: assertion.duration != null
          ? `Passed (${assertion.duration} ms)`
          : 'Passed',
        errorMessage: null,
        durationMs: assertion.duration ?? null,
      };
    }

    if (assertion.status === 'pending' || assertion.status === 'skipped' || assertion.status === 'todo') {
      skipped += 1;
      return {
        ...def,
        status: 'SKIPPED',
        actualResult: 'Skipped by test runner',
        errorMessage: null,
        durationMs: assertion.duration ?? null,
      };
    }

    failed += 1;
    const rawErr = stripAnsi((assertion.failureMessages || []).join('\n')).trim();
    const firstLine = rawErr.split(/\r?\n/).find((l) => l.trim()) || 'Test assertion failed';
    return {
      ...def,
      status: 'FAILED',
      actualResult: firstLine.slice(0, 140),
      errorMessage: rawErr.slice(0, 1500) || 'Test failed without error message.',
      durationMs: assertion.duration ?? null,
    };
  });

  const total = TEST_CATALOG.length;
  const totalNotRun = notRun + skipped;
  const passPercentage = total > 0 ? Math.round((passed / total) * 1000) / 10 : 0;

  return {
    available: Boolean(report),
    executionTimestamp: report && report.startTime ? new Date(report.startTime).toISOString() : null,
    summary: {
      total,
      passed,
      failed,
      skipped,
      notRun: totalNotRun,
      passPercentage,
    },
    tests,
  };
}

module.exports = { loadSecurityTestResults, TEST_CATALOG };
