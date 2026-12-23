'use strict';
const { actionForRiskScore, calculateRiskScore, clampScore } = require('./riskScore');

/**
 * Policy / Decision Engine: aggregates rate-limit, authentication, threat and behavior
 * results into one deterministic outcome. Precedence: BLOCK > THROTTLE > ALLOW.
 *
 * Returns { action, status, ruleId, reasons[], retryAfterSec }.
 */
function decide(results) {
  const { rateLimit, auth, threat, behavior } = results;
  const matches = threat && Array.isArray(threat.matches) ? threat.matches : [];
  const hasRulePoints = Number.isFinite(threat && threat.rulePoints)
    || matches.some((match) => Number.isFinite(match.points));
  const rulePoints = Number.isFinite(threat && threat.rulePoints)
    ? threat.rulePoints
    : Math.min(100, matches.reduce((sum, match) => sum + (Number(match.points) || 0), 0));
  const calculatedRiskScore = hasRulePoints
    ? calculateRiskScore(rulePoints, behavior && behavior.score)
    : Number.isFinite(results.riskScore)
      ? clampScore(results.riskScore)
      : calculateRiskScore(0, behavior && behavior.score);
  const hasCriticalRule = matches.some((match) => match.severity === 'Critical');
  const riskScore = hasCriticalRule ? Math.max(85, calculatedRiskScore) : calculatedRiskScore;
  if (threat && typeof threat === 'object') threat.riskScore = riskScore;

  const legacyThreatFlagged = Boolean(threat && threat.flagged)
    && !hasRulePoints
    && !Number.isFinite(results.riskScore);
  let scoreAction = legacyThreatFlagged ? 'BLOCK' : actionForRiskScore(riskScore);
  const reasons = [];

  if (behavior && behavior.banned) reasons.push({ action: 'BLOCK', status: 403, ruleId: 'BEHAVIOR_IP_BANNED', detail: behavior.reason });
  if (scoreAction !== 'ALLOW') {
    const status = scoreAction === 'BLOCK' ? 403 : scoreAction === 'THROTTLE' ? 429 : 200;
    if (matches.length) {
      for (const match of matches) {
        reasons.push({ action: scoreAction, status, ruleId: match.ruleId, detail: match.target });
      }
    } else {
      reasons.push({ action: scoreAction, status, ruleId: `RISK_SCORE_${scoreAction}` });
    }
  }
  if (auth && auth.required !== false && !auth.valid) {
    const status = 403;
    reasons.push({ action: 'BLOCK', status, ruleId: `AUTH_${auth.reason}` });
  }
  if (rateLimit && rateLimit.exceeded) reasons.push({ action: 'THROTTLE', status: 429, ruleId: 'RATE_LIMIT_EXCEEDED' });

  const block = reasons.find((reason) => reason.action === 'BLOCK');
  const throttle = reasons.find((reason) => reason.action === 'THROTTLE');
  const monitor = reasons.find((reason) => reason.action === 'MONITOR');
  const primary = block || throttle || monitor;
  if (!primary) return { action: 'ALLOW', status: 200, ruleId: null, reasons: [], retryAfterSec: 0, riskScore };

  return {
    action: primary.action,
    status: primary.status,
    ruleId: primary.ruleId,
    reasons: reasons.map((r) => r.ruleId),
    retryAfterSec: primary.action === 'THROTTLE'
      ? rateLimit && rateLimit.exceeded
        ? Math.max(1, Math.ceil((rateLimit.retryAfterMs || 1000) / 1000))
        : 60
      : 0,
    riskScore,
  };
}

module.exports = { decide };
