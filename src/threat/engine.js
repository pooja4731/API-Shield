'use strict';
const { RULES } = require('./rules');
const { calculateRiskScore } = require('../policy/riskScore');

function decodeAndLower(input) {
  let s = String(input);
  for (let i = 0; i < 2; i++) {
    try {
      const d = decodeURIComponent(s.replace(/\+/g, ' '));
      if (d === s) break;
      s = d;
    } catch { break; }
  }
  return s.toLowerCase();
}

function normalize(input) {
  return decodeAndLower(input)
    .replace(/(?<=\w)\/\*[\s\S]*?\*\/(?=\w)/g, '')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\s+/g, ' ');
}

function normalizeWithSpacedComments(input) {
  return decodeAndLower(input).replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\s+/g, ' ');
}

function collectStrings(value, out = [], depth = 0) {
  if (out.length > 1000 || depth > 10) return out;
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => collectStrings(v, out, depth + 1));
  else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) { out.push(k); collectStrings(v, out, depth + 1); }
  }
  return out;
}

const BINARY_TYPES = /(multipart\/|octet-stream|image\/|audio\/|video\/|application\/pdf)/i;

function bodyText(shield) {
  const ct = String(shield.headers['content-type'] || '');
  if (!shield.rawBody.length || BINARY_TYPES.test(ct)) return '';
  let text = shield.rawBody.toString('utf8');
  // Also scan decoded JSON strings so \u0027-style escapes cannot hide a payload.
  if (shield.body && typeof shield.body === 'object') text += '\n' + collectStrings(shield.body).join('\n');
  return text;
}

const SKIP_HEADERS = new Set([
  'authorization',
  'x-api-key',
  'host',
  'content-length',
  'content-type',
  'accept',
  'accept-encoding',
  'connection',
  'cookie',
  'referer',
]);

function headerText(shield) {
  return Object.entries(shield.headers || {})
    .filter(([k]) => !SKIP_HEADERS.has(k.toLowerCase()))
    .map(([, v]) => (Array.isArray(v) ? v.join(' ') : String(v)))
    .join('\n');
}

/** Inspect URL, headers and body. Returns { score, flagged, matches:[{ruleId,target,weight}] }. */
function inspect(shield, config) {
  const targets = {
    url: shield.rawUrl + '\n' + shield.path,
    headers: headerText(shield),
    body: bodyText(shield),
    userAgent: String(shield.headers['user-agent'] || ''),
  };
  const matches = [];
  for (const rule of RULES) {
    if (rule.detect) {
      if (rule.detect(shield, config)) {
        matches.push({
          ruleId: rule.id,
          target: rule.target,
          weight: rule.weight,
          severity: rule.severity,
          points: rule.points,
        });
      }
      continue;
    }

    const ruleTargets = rule.target
      ? [[rule.target, targets[rule.target]]]
      : Object.entries(targets).filter(([target]) => target !== 'userAgent');
    for (const [target, raw] of ruleTargets) {
      if (!raw) continue;
      const primary = normalize(raw);
      const spaced = normalizeWithSpacedComments(raw);
      const variants = spaced === primary ? [primary] : [primary, spaced];
      if (variants.some((text) => rule.re.test(text))) {
        matches.push({
          ruleId: rule.id,
          target,
          weight: rule.weight,
          severity: rule.severity,
          points: rule.points,
        });
      }
    }
  }
  if (shield.bodyError) {
    matches.push({
      ruleId: 'MALFORMED_JSON',
      target: 'body',
      weight: 10,
      severity: 'Critical',
      points: 90,
    });
  }
  const score = matches.reduce((sum, m) => sum + m.weight, 0);
  const pointsByRule = new Map(matches.map((match) => [match.ruleId, match.points]));
  const rulePoints = Math.min(100, [...pointsByRule.values()].reduce((sum, points) => sum + points, 0));
  const riskScore = calculateRiskScore(rulePoints, 0);
  return {
    score,
    rulePoints,
    riskScore,
    flagged: score >= config.threat.blockScore,
    matches,
  };
}

module.exports = { inspect, normalize };
