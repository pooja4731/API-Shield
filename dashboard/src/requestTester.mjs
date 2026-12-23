const METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const NON_DETECTION_RULE = /^(?:AUTH_|BEHAVIOR_|RISK_SCORE_|RATE_LIMIT_EXCEEDED$)/;
const MANAGEMENT_PATH = /^\/api\/v1\/(?:users|services|rules|keys|ip-lists|audit-logs)(?:\/|$)/;

const RULE_CATEGORIES = [
  [/^SQLI_/, 'SQL Injection'],
  [/^XSS_/, 'Cross-Site Scripting'],
  [/^PATH_TRAVERSAL$|^NULL_BYTE$/, 'Path Traversal'],
  [/^NOSQL_/, 'NoSQL Injection'],
  [/^COMMAND_INJECTION$/, 'Command Injection'],
  [/^BRUTE_FORCE$/, 'Brute Force'],
  [/^SUSPICIOUS_REQUEST_PATTERN$/, 'Suspicious Request Patterns'],
  [/^SCANNER_SIGNATURE$/, 'Suspicious Request Patterns'],
  [/^PROTOCOL_ANOMALY$/, 'Protocol Anomaly'],
];

export function buildGatewayRequest({
  method,
  endpoint,
  query,
  headersText,
  bodyText,
  includeDashboardSession,
  origin,
}) {
  const normalizedMethod = String(method || '').toUpperCase();
  if (!METHODS.has(normalizedMethod)) {
    throw new Error('Choose a supported HTTP method.');
  }

  let url;
  try {
    url = new URL(endpoint, origin);
  } catch {
    throw new Error('Enter a valid request endpoint.');
  }
  if (
    url.origin !== origin
    || url.username
    || url.password
    || url.hash
    || !/^\/api\/v1(?:\/|$)/.test(url.pathname)
  ) {
    throw new Error('Requests must target a same-origin /api/v1 endpoint.');
  }
  if (MANAGEMENT_PATH.test(url.pathname)) {
    throw new Error('Dashboard management endpoints cannot be tested here.');
  }

  const parameters = new URLSearchParams(query || '');
  for (const [key, value] of parameters) url.searchParams.append(key, value);

  let headers;
  try {
    headers = JSON.parse(headersText || '{}');
  } catch {
    throw new Error('Headers must be valid JSON.');
  }
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) {
    throw new Error('Headers must be a JSON object.');
  }
  for (const [name, value] of Object.entries(headers)) {
    if (!name.trim() || typeof value !== 'string') {
      throw new Error('Header names and values must be non-empty strings.');
    }
  }
  headers = Object.fromEntries(new Headers(headers));

  let body;
  if (bodyText.trim()) {
    if (normalizedMethod === 'GET') {
      throw new Error('GET requests cannot include a request body.');
    }
    let parsedBody;
    try {
      parsedBody = JSON.parse(bodyText);
    } catch {
      throw new Error('Request body must be valid JSON.');
    }
    body = JSON.stringify(parsedBody);
    if (!new Headers(headers).has('content-type')) {
      headers['content-type'] = 'application/json';
    }
  }

  return {
    url: url.toString(),
    options: {
      method: normalizedMethod,
      headers,
      credentials: includeDashboardSession ? 'same-origin' : 'omit',
      ...(body === undefined ? {} : { body }),
    },
  };
}

export function findRequestEvent(events, requestId) {
  if (!requestId || !Array.isArray(events)) return null;
  return events.find((event) => event?.requestId === requestId) || null;
}

export function getRequestOutcome(status, event) {
  const httpStatus = Number(status);
  if (httpStatus >= 500) return 'Gateway Error';
  if (httpStatus === 404) return 'Endpoint Not Found';

  const ruleIds = [...new Set([
    event?.ruleId,
    ...(Array.isArray(event?.reasons) ? event.reasons : []),
  ].filter((ruleId) => typeof ruleId === 'string' && ruleId))];
  const detectionRules = ruleIds.filter((ruleId) => !NON_DETECTION_RULE.test(ruleId));
  if (detectionRules.length) return 'Threat Detected';
  if (httpStatus === 401 || ruleIds.some((ruleId) => ruleId.startsWith('AUTH_'))) {
    return 'Authentication Failed';
  }
  if (event) return 'Threat Not Detected';
  return 'Detection Evidence Unavailable';
}

export function getThreatCategory(event) {
  const ruleIds = [...new Set([
    event?.ruleId,
    ...(Array.isArray(event?.reasons) ? event.reasons : []),
  ].filter((ruleId) => typeof ruleId === 'string' && ruleId))];
  const categories = [...new Set(ruleIds.map((ruleId) => {
    if (ruleId.startsWith('AUTH_')) return 'Unauthorized Access';
    if (ruleId.startsWith('BEHAVIOR_')) return 'Behavioral Threat';
    if (ruleId === 'RATE_LIMIT_EXCEEDED') return 'Rate Limiting';
    if (NON_DETECTION_RULE.test(ruleId)) return null;
    const category = RULE_CATEGORIES.find(([pattern]) => pattern.test(ruleId));
    return category ? category[1] : ruleId.replace(/_/g, ' ');
  }).filter(Boolean))];
  return categories.length ? categories.join(', ') : null;
}

export function getEventAction(event) {
  const action = String(event?.action || '').toUpperCase();
  if (action === 'ALLOW') return 'Allowed';
  if (action === 'BLOCK') return 'Blocked';
  if (action === 'MONITOR') return 'Monitored';
  if (action === 'THROTTLE') return 'Throttled';
  return 'Unavailable';
}
