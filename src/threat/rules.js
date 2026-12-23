'use strict';

function hasRepeatedLoginFailures(shield) {
  if (String(shield.method).toUpperCase() !== 'POST' || !/\/(?:auth\/)?(?:login|signin)(?:\/|$)/i.test(shield.path || '')) {
    return false;
  }

  const body = shield.body;
  if (!body || typeof body !== 'object') return false;

  const failures = Number(body.failedAttempts ?? body.failed_attempts);
  const failedStatuses = Array.isArray(body.statuses)
    ? body.statuses.filter((status) => Number(status) === 401 || Number(status) === 403).length
    : 0;
  return failures >= 5 || failedStatuses >= 5;
}

const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

function hasProtocolAnomaly(shield, config) {
  const method = String(shield.method || '').toUpperCase();
  if (!ALLOWED_METHODS.has(method)) return true;
  if (Buffer.isBuffer(shield.rawBody) && shield.rawBody.length > config.maxBodyBytes) return true;

  const bodyLength = shield.rawBody && shield.rawBody.length || 0;
  if (bodyLength && ['POST', 'PUT', 'PATCH'].includes(method)) {
    const contentType = String(shield.headers['content-type'] || '').split(';', 1)[0].trim().toLowerCase();
    return contentType !== 'application/json';
  }
  return false;
}

function hasSuspiciousRequestPattern(shield) {
  const enabledFlags = new Set(
    Object.entries(shield.query || {})
      .filter(([name, value]) => (
        ['debug', 'trace', 'verbose'].includes(name.toLowerCase())
        && (Array.isArray(value) ? value : [value]).some((item) => String(item).toLowerCase() === 'true')
      ))
      .map(([name]) => name.toLowerCase())
  );
  return ['debug', 'trace', 'verbose'].every((name) => enabledFlags.has(name));
}

/**
 * Rules retain a small signature weight for legacy telemetry, and carry the
 * reference severity points used by the risk scorer.
 */
const RULES = [
  // SQL injection
  { id: 'SQLI_UNION_SELECT', weight: 10, severity: 'Critical', points: 90, re: /\bunion\b(\s+all)?\s+select\b/ },
  { id: 'SQLI_TAUTOLOGY', weight: 10, severity: 'Critical', points: 90, re: /\b(?:or|and)\s+(['"]?)(\w+)\1\s*=\s*['"]?\2\b/ },
  { id: 'SQLI_STACKED_QUERY', weight: 10, severity: 'Critical', points: 90, re: /;\s*(?:drop\s+(?:table|database)|delete\s+from|insert\s+into|update\s+\w+\s+set|alter\s+table|truncate\s+table|create\s+(?:table|user)|exec(?:ute)?\b)/ },
  { id: 'SQLI_TIME_BASED', weight: 10, severity: 'Critical', points: 90, re: /\b(sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b/ },
  { id: 'SQLI_SCHEMA_PROBE', weight: 10, severity: 'Critical', points: 90, re: /\binformation_schema\b|\bpg_catalog\b|\bsqlite_master\b/ },
  { id: 'SQLI_FILE_OR_EXEC', weight: 10, severity: 'Critical', points: 90, re: /\bload_file\b|\binto\s+(out|dump)file\b|\bxp_cmdshell\b/ },
  { id: 'SQLI_QUOTE_BREAKOUT', weight: 5, severity: 'Critical', points: 90, re: /['"]\s*(?:or|and)\s+['"]?\w+['"]?\s*(?:=|like)\s*['"]?\w+/ },
  { id: 'SQLI_COMMENT_TAIL', weight: 5, severity: 'Critical', points: 90, re: /['"]\s*(?:--|#|\/\*)/ },
  // Command injection
  { id: 'COMMAND_INJECTION', weight: 10, severity: 'Critical', points: 90, re: /(?:;|&&?|\|\|?)\s*(?:bash|sh|zsh|cmd|powershell|whoami|id|uname|cat|curl|wget|nc|netcat|python|perl|ruby)\b|(?:^|[?&;\s])(?:cmd|command|exec|execute|shell|program)\s*=\s*(?:[^&;\s]*?)(?:bash|sh|zsh|cmd|powershell|whoami|id|uname|cat|curl|wget|nc|netcat|python|perl|ruby)\b/ },
  // Cross-site scripting
  { id: 'XSS_SCRIPT_TAG', weight: 10, severity: 'High', points: 60, re: /<\s*script\b/ },
  { id: 'XSS_EVENT_HANDLER_TAG', weight: 10, severity: 'High', points: 60, re: /<[a-z][^>]*\son\w+\s*=/ },
  { id: 'XSS_JAVASCRIPT_URI', weight: 5, severity: 'High', points: 60, re: /javascript\s*:/ },
  // Path traversal / null byte
  { id: 'PATH_TRAVERSAL', weight: 10, severity: 'High', points: 60, re: /\.\.[\/\\]/ },
  { id: 'NULL_BYTE', weight: 10, severity: 'High', points: 60, re: /\x00/ },
  // NoSQL injection
  { id: 'NOSQL_OPERATOR', weight: 10, severity: 'High', points: 60, re: /(?:^|[\s{,"])\$(?:ne|where)\b"?\s*:|(?:^|[?&])[^&=]*\[\$(?:ne|where)\](?:=|&|$)/ },
  // Repeated failed authentication evidence on login routes
  { id: 'BRUTE_FORCE', weight: 10, severity: 'High', points: 60, target: 'request', detect: hasRepeatedLoginFailures },
  // Known scanning tool user agents
  { id: 'SCANNER_SIGNATURE', weight: 10, severity: 'Medium', points: 35, target: 'userAgent', re: /\b(?:sqlmap|nikto|nmap|masscan|nessus|acunetix|wpscan|zgrab|gobuster|ffuf|dirbuster|hydra)\b/ },
  // Combined diagnostic modes are high-risk even when a client cannot override User-Agent.
  { id: 'SUSPICIOUS_REQUEST_PATTERN', weight: 10, severity: 'Critical', points: 90, target: 'request', detect: hasSuspiciousRequestPattern },
  // Disallowed methods, oversized bodies and unexpected JSON API content types
  { id: 'PROTOCOL_ANOMALY', weight: 10, severity: 'Low', points: 20, target: 'protocol', detect: hasProtocolAnomaly },
];

module.exports = { RULES };
