'use strict';

function clampScore(value) {
  const score = Number(value);
  return Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : 0;
}

function calculateRiskScore(rulePoints, behaviorScore) {
  return Math.round(0.6 * clampScore(rulePoints) + 0.4 * clampScore(behaviorScore));
}

function actionForRiskScore(score) {
  if (score >= 80) return 'BLOCK';
  if (score >= 60) return 'THROTTLE';
  if (score >= 30) return 'MONITOR';
  return 'ALLOW';
}

module.exports = { actionForRiskScore, calculateRiskScore, clampScore };
