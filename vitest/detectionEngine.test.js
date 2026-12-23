import { afterEach, describe, expect, it } from 'vitest';
import configModule from '../src/config.js';
import threatEngine from '../src/threat/engine.js';
import decisionEngine from '../src/policy/decisionEngine.js';
import monitorModule from '../src/services/behaviorMonitor.js';
import storeModule from '../src/services/store.js';

const { loadConfig } = configModule;
const { inspect } = threatEngine;
const { decide } = decisionEngine;
const { BehaviorMonitor } = monitorModule;
const { MemoryStore } = storeModule;

const config = loadConfig();
let activeStore;

afterEach(async () => {
  if (activeStore) await activeStore.close();
  activeStore = null;
});

function request({
  rawUrl = '/api/v1/users',
  method = 'GET',
  headers = {},
  rawBody = '',
  body = null,
} = {}) {
  const url = new URL(rawUrl, 'http://shield.local');
  return {
    method,
    path: url.pathname,
    rawUrl,
    query: Object.fromEntries(url.searchParams.entries()),
    headers: { 'content-type': 'application/json', ...headers },
    rawBody: Buffer.from(rawBody),
    body,
    bodyError: null,
  };
}

function analyze(shield, behaviorScore = 0) {
  const threat = inspect(shield, config);
  const decision = decide({
    rateLimit: { exceeded: false },
    auth: { required: false, valid: true },
    threat,
    behavior: { banned: false, score: behaviorScore },
    riskScore: threat.riskScore,
  });
  return { riskScore: threat.riskScore, action: decision.action };
}

describe('reference risk scoring and actions', () => {
  it('Critical severity raises the weighted risk score to the BLOCK floor', () => {
    expect(analyze(request({ rawUrl: '/api/v1/users?q=1%20UNION%20SELECT%20password' })))
      .toEqual({ riskScore: 85, action: 'BLOCK' });
  });

  it('one High rule scores 36 and MONITORs', () => {
    expect(analyze(request({ rawUrl: '/api/v1/files?path=../../etc/passwd' })))
      .toEqual({ riskScore: 36, action: 'MONITOR' });
  });

  it('a High rule with B=100 scores 76 and THROTTLEs', () => {
    expect(analyze(request({ rawUrl: '/api/v1/files?path=../../etc/passwd' }), 100))
      .toEqual({ riskScore: 76, action: 'THROTTLE' });
  });

  it('scores diagnostic modes using the standard risk policy', () => {
    expect(analyze(request({
      rawUrl: '/api/v1/orders?debug=true&trace=true&verbose=true',
      headers: { 'user-agent': 'SuspiciousBot/1.0' },
    }))).toEqual({ riskScore: 85, action: 'BLOCK' });
  });

  it('still detects diagnostic query flags when the browser omits its custom User-Agent', () => {
    expect(analyze(request({
      rawUrl: '/api/v1/orders?debug=true&trace=true&verbose=true',
    }))).toEqual({ riskScore: 85, action: 'BLOCK' });
  });

  it('allows an ordinary orders request without diagnostic query flags', () => {
    expect(analyze(request({ rawUrl: '/api/v1/orders' })))
      .toEqual({ riskScore: 0, action: 'ALLOW' });
  });

  it('behaviour alone contributes no more than 40 risk points', () => {
    expect(analyze(request(), 100).riskScore).toBeLessThanOrEqual(40);
  });

  it.each([
    [29, 'ALLOW'],
    [30, 'MONITOR'],
    [59, 'MONITOR'],
    [60, 'THROTTLE'],
    [79, 'THROTTLE'],
    [80, 'BLOCK'],
  ])('risk %i maps to %s', (riskScore, action) => {
    const decision = decide({
      rateLimit: { exceeded: false },
      auth: { required: false, valid: true },
      threat: { flagged: false, matches: [] },
      behavior: { banned: false, score: 0 },
      riskScore,
    });
    expect(decision.action).toBe(action);
  });
});

describe('the eight starter detection rules', () => {
  const samples = [
    {
      name: 'SQL injection',
      expectedRule: 'SQLI_TAUTOLOGY',
      positive: { rawUrl: "/api/v1/users?q=' OR 1=1" },
      negative: { rawUrl: '/api/v1/users?note=select%20delivery%20or%20pickup' },
    },
    {
      name: 'command injection',
      expectedRule: 'COMMAND_INJECTION',
      positive: { rawUrl: '/api/v1/run?cmd=whoami&exec=id' },
      negative: { rawUrl: '/api/v1/run?note=run%20the%20command%20later' },
    },
    {
      name: 'path traversal',
      expectedRule: 'PATH_TRAVERSAL',
      positive: { rawUrl: '/api/v1/files?path=../../etc/passwd' },
      negative: { rawUrl: '/api/v1/files/report.txt' },
    },
    {
      name: 'cross-site scripting',
      expectedRule: 'XSS_SCRIPT_TAG',
      positive: { rawUrl: '/api/v1/search?q=%3Cscript%3Ealert(1)%3C/script%3E' },
      negative: { rawUrl: '/api/v1/search?q=script%20examples' },
    },
    {
      name: 'NoSQL injection',
      expectedRule: 'NOSQL_OPERATOR',
      positive: { rawBody: '{"$ne":null}', body: { $ne: null }, method: 'POST' },
      negative: { rawBody: '{"neighborhood":"north"}', body: { neighborhood: 'north' }, method: 'POST' },
    },
    {
      name: 'brute force',
      expectedRule: 'BRUTE_FORCE',
      positive: {
        rawUrl: '/api/v1/auth/login',
        method: 'POST',
        rawBody: '{"failedAttempts":5,"statuses":[401,401,403,401,403]}',
        body: { failedAttempts: 5, statuses: [401, 401, 403, 401, 403] },
      },
      negative: {
        rawUrl: '/api/v1/auth/login',
        method: 'POST',
        rawBody: '{"failedAttempts":1,"status":200}',
        body: { failedAttempts: 1, status: 200 },
      },
    },
    {
      name: 'scanner signature',
      expectedRule: 'SCANNER_SIGNATURE',
      positive: { headers: { 'user-agent': 'sqlmap/1.7' } },
      negative: { headers: { 'user-agent': 'Mozilla/5.0 Chrome/120.0' } },
    },
    {
      name: 'protocol anomaly',
      expectedRule: 'PROTOCOL_ANOMALY',
      positive: { method: 'TRACE', headers: { 'content-type': 'text/plain' } },
      negative: { method: 'GET', headers: { 'content-type': 'application/json' } },
    },
  ];

  it.each(samples)('$name detects its positive sample', ({ expectedRule, positive }) => {
    const positiveMatches = inspect(request(positive), config).matches;
    expect(positiveMatches.some((match) => match.ruleId === expectedRule)).toBe(true);
  });

  it.each(samples)('$name ignores its negative sample', ({ expectedRule, negative }) => {
    const negativeMatches = inspect(request(negative), config).matches;
    expect(negativeMatches.some((match) => match.ruleId === expectedRule)).toBe(false);
  });
});

it('detects a tautology in a URL-encoded payload', () => {
  const result = inspect(request({ rawUrl: '/api/v1/users?q=%27%20OR%201%3D1' }), config);
  expect(result.matches.some((match) => match.ruleId === 'SQLI_TAUTOLOGY')).toBe(true);
});

it('keeps behaviour score at zero for the first 10 windows', async () => {
  activeStore = new MemoryStore();
  const windowMs = 1000;
  const monitor = new BehaviorMonitor(loadConfig({
    behaviorBaseline: { windowMs, minWindows: 10, alpha: 0.3 },
  }), activeStore);
  const client = { ip: '192.0.2.31', apiKey: null, method: 'GET', path: '/steady' };

  for (let window = 0; window < 10; window++) {
    const now = window * windowMs + 10;
    expect(monitor.assess(client, now).score).toBe(0);
    monitor.recordOutcome(client, 'ALLOW', 200, now);
  }
});
