import { describe, expect, it } from 'vitest';
import {
  buildGatewayRequest,
  findRequestEvent,
  getEventAction,
  getRequestOutcome,
  getThreatCategory,
} from '../dashboard/src/requestTester.mjs';

describe('API request tester request construction', () => {
  it('builds a same-origin gateway request with encoded query parameters', () => {
    const request = buildGatewayRequest({
      method: 'GET',
      endpoint: '/api/v1/orders',
      query: "q=' OR 1=1 --",
      headersText: '{}',
      bodyText: '',
      includeDashboardSession: true,
      origin: 'http://localhost:3000',
    });

    expect(new URL(request.url).origin).toBe('http://localhost:3000');
    expect(new URL(request.url).searchParams.get('q')).toBe("' OR 1=1 --");
    expect(request.options.credentials).toBe('same-origin');
  });

  it('rejects external, dashboard, and unsupported-method targets', () => {
    const build = (overrides = {}) => buildGatewayRequest({
      method: 'GET',
      endpoint: '/api/v1/orders',
      query: '',
      headersText: '{}',
      bodyText: '',
      includeDashboardSession: false,
      origin: 'http://localhost:3000',
      ...overrides,
    });

    expect(() => build({ endpoint: 'https://example.com/api/v1/users' })).toThrow(/same-origin/);
    expect(() => build({ endpoint: '/shield/api/logout' })).toThrow(/same-origin/);
    expect(() => build({ endpoint: '/api/v1/services/service-1' })).toThrow(/management endpoints/);
    expect(() => build({ method: 'TRACE' })).toThrow(/supported HTTP method/);
  });

  it('validates JSON input and can omit the dashboard cookie when testing authentication', () => {
    expect(() => buildGatewayRequest({
      method: 'POST',
      endpoint: '/api/v1/orders',
      query: '',
      headersText: '{',
      bodyText: '',
      includeDashboardSession: false,
      origin: 'http://localhost:3000',
    })).toThrow(/Headers must be valid JSON/);

    const request = buildGatewayRequest({
      method: 'GET',
      endpoint: '/api/v1/orders',
      query: '',
      headersText: '{}',
      bodyText: '',
      includeDashboardSession: false,
      origin: 'http://localhost:3000',
    });
    expect(request.options.credentials).toBe('omit');
    expect(request.options.headers).not.toHaveProperty('authorization');
  });

  it('requires valid JSON for body content', () => {
    expect(() => buildGatewayRequest({
      method: 'POST',
      endpoint: '/api/v1/orders',
      query: '',
      headersText: '{}',
      bodyText: '{',
      includeDashboardSession: true,
      origin: 'http://localhost:3000',
    })).toThrow(/Request body must be valid JSON/);
  });
});

describe('API request tester event interpretation', () => {
  it('uses returned event rules instead of treating every 403 as a threat', () => {
    expect(getRequestOutcome(403, null)).toBe('Detection Evidence Unavailable');
    expect(getRequestOutcome(403, {
      ruleId: 'AUTH_MISSING_CREDENTIALS',
      reasons: ['AUTH_MISSING_CREDENTIALS'],
    })).toBe('Authentication Failed');
  });

  it('identifies detections from event rule evidence and event action', () => {
    const event = {
      requestId: 'request-1',
      ruleId: null,
      reasons: ['PROTOCOL_ANOMALY'],
      action: 'MONITOR',
      threatScore: 12,
    };

    expect(findRequestEvent([event], 'request-1')).toBe(event);
    expect(getRequestOutcome(201, event)).toBe('Threat Detected');
    expect(getThreatCategory(event)).toBe('Protocol Anomaly');
    expect(getEventAction(event)).toBe('Monitored');
  });

  it('maps supported threat and authentication rule IDs to categories', () => {
    expect(getThreatCategory({ reasons: ['SQLI_UNION_SELECT', 'XSS_SCRIPT_TAG'] }))
      .toBe('SQL Injection, Cross-Site Scripting');
    expect(getThreatCategory({ reasons: ['COMMAND_INJECTION'] })).toBe('Command Injection');
    expect(getThreatCategory({ reasons: ['PATH_TRAVERSAL'] })).toBe('Path Traversal');
    expect(getThreatCategory({ reasons: ['AUTH_MISSING_CREDENTIALS'] })).toBe('Unauthorized Access');
    expect(getThreatCategory({ reasons: ['SCANNER_SIGNATURE'] })).toBe('Suspicious Request Patterns');
    expect(getThreatCategory({ reasons: ['SUSPICIOUS_REQUEST_PATTERN'] }))
      .toBe('Suspicious Request Patterns');
    expect(getThreatCategory({ reasons: ['NOSQL_OPERATOR'] })).toBe('NoSQL Injection');
  });

  it('distinguishes no detection evidence, missing events, not-found, and gateway errors', () => {
    expect(getRequestOutcome(200, {
      ruleId: null,
      reasons: [],
      action: 'ALLOW',
      threatScore: 0,
    })).toBe('Threat Not Detected');
    expect(getRequestOutcome(404, null)).toBe('Endpoint Not Found');
    expect(getRequestOutcome(502, null)).toBe('Gateway Error');
    expect(getRequestOutcome(200, null)).toBe('Detection Evidence Unavailable');
    expect(getThreatCategory({ ruleId: null, reasons: [] })).toBeNull();
    expect(getEventAction(null)).toBe('Unavailable');
  });
});
