'use strict';
const { fingerprint } = require('../utils');

/**
 * IP / Behavior Monitor. Tracks repeated failures per IP in the shared store and flips
 * an IP into a high-risk (banned) state when thresholds are crossed.
 *   - credential failures: rejected credentials at the gateway, or backend 401/403 on login paths
 *   - endpoint scanning:   many 404 responses from one IP
 */
class BehaviorMonitor {
  constructor(config, store) {
    this.config = config;
    this.store = store;
    this.baselines = new Map();
  }

  isStoreAvailable() {
    return !this.store.redis || this.store.redis.status === 'ready';
  }

  clientKey(shield) {
    const client = shield.apiKey
      ? `key:${fingerprint(shield.apiKey)}`
      : `ip:${shield.ip || 'unknown'}`;
    return `${fingerprint(this.config.backendUrl)}:${client}`;
  }

  assess(shield, now = Date.now()) {
    if (!this.isStoreAvailable()) return { score: 0, historyWindows: 0, skipped: true };

    const { windowMs, minWindows, alpha } = this.config.behaviorBaseline;
    const clientId = this.clientKey(shield);
    let state = this.baselines.get(clientId);
    if (!state) {
      state = { windows: [], baseline: null, current: null, pending: new Map(), lastSeen: now };
      this.baselines.set(clientId, state);
    }
    state.lastSeen = now;

    const windowStart = Math.floor(now / windowMs) * windowMs;
    if (state.current && state.current.start !== windowStart) {
      state.current.closed = true;
      this.completeWindow(state, state.current.start, alpha);
      state.current = null;
    }
    if (!state.current) {
      state.current = {
        start: windowStart,
        requests: 0,
        errors: 0,
        endpoints: new Set(),
        endpointCounts: new Map(),
        excluded: false,
        active: 0,
        closed: false,
      };
      state.pending.set(windowStart, state.current);
    }

    state.current.requests += 1;
    state.current.active += 1;
    state.current.endpoints.add(shield.path || '/');
    const endpoint = shield.path || '/';
    state.current.endpointCounts.set(endpoint, (state.current.endpointCounts.get(endpoint) || 0) + 1);
    shield.behaviorContext = { clientId, windowStart };

    const historyWindows = state.windows.length;
    const score = historyWindows < minWindows || !state.baseline
      ? 0
      : this.behaviorScore(state.current, state.baseline, windowMs);
    return { score, historyWindows };
  }

  recordOutcome(shield, action, status) {
    if (!this.isStoreAvailable()) return;

    const context = shield.behaviorContext;
    if (!context) return;
    const state = this.baselines.get(context.clientId);
    const window = state && state.pending.get(context.windowStart);
    if (!window) return;

    if (action === 'BLOCK' || action === 'THROTTLE') {
      window.requests = Math.max(0, window.requests - 1);
      const endpoint = shield.path || '/';
      const endpointCount = Math.max(0, (window.endpointCounts.get(endpoint) || 0) - 1);
      if (endpointCount === 0) {
        window.endpointCounts.delete(endpoint);
        window.endpoints.delete(endpoint);
      } else {
        window.endpointCounts.set(endpoint, endpointCount);
      }
    } else if (status >= 400) {
      window.errors += 1;
    }
    window.active = Math.max(0, window.active - 1);
    if (window.closed) this.completeWindow(state, window.start, this.config.behaviorBaseline.alpha);
  }

  completeWindow(state, windowStart, alpha) {
    const window = state.pending.get(windowStart);
    if (!window || !window.closed || window.active > 0) return;
    state.pending.delete(windowStart);
    if (window.excluded || window.requests === 0) return;

    const { windowMs } = this.config.behaviorBaseline;
    const sample = {
      requestsPerMinute: window.requests * 60000 / windowMs,
      errorRatio: window.errors / window.requests,
      distinctEndpoints: window.endpoints.size,
    };
    state.windows.push(sample);
    if (state.windows.length > 60) state.windows.shift();
    state.baseline = Object.fromEntries(Object.keys(sample).map((metric) => {
      const previous = state.baseline && state.baseline[metric];
      if (!previous) return [metric, { mean: sample[metric], variance: 0 }];
      const delta = sample[metric] - previous.mean;
      return [metric, {
        mean: alpha * sample[metric] + (1 - alpha) * previous.mean,
        variance: (1 - alpha) * (previous.variance + alpha * delta * delta),
      }];
    }));
  }

  behaviorScore(window, baseline, windowMs) {
    const current = {
      requestsPerMinute: window.requests * 60000 / windowMs,
      errorRatio: window.errors / Math.max(1, window.requests),
      distinctEndpoints: window.endpoints.size,
    };
    const highestZ = Math.max(...Object.keys(current).map((metric) => {
      const minimumDeviation = metric === 'errorRatio' ? 0.05 : 1;
      const deviation = Math.max(Math.sqrt(baseline[metric].variance), minimumDeviation);
      return (current[metric] - baseline[metric].mean) / deviation;
    }));
    return Math.max(0, Math.min(100, Math.round(100 * (highestZ - 2) / 4)));
  }

  async check(ip, serviceId = 'default') {
    const ban = await this.store.getFlag(`ban:${ip}`);
    return ban ? { banned: true, reason: ban.value, ttlMs: ban.ttlMs } : { banned: false };
  }

  async recordAuthFailure(ip) {
    const { maxFailures, windowMs, banMs } = this.config.bruteForce;
    const count = await this.store.incr(`fail:auth:${ip}`, windowMs);
    if (count >= maxFailures) await this.store.setFlag(`ban:${ip}`, banMs, 'BRUTE_FORCE');
    return count;
  }

  async recordNotFound(ip) {
    const { maxHits, windowMs } = this.config.scan;
    const banMs = this.config.bruteForce.banMs;
    const count = await this.store.incr(`scan:404:${ip}`, windowMs);
    if (count >= maxHits) await this.store.setFlag(`ban:${ip}`, banMs, 'ENDPOINT_SCANNING');
    return count;
  }

  /** Called with the backend's status code once a forwarded request completes. */
  async observeResponse(shield, status) {
    if ((status === 401 || status === 403) && this.config.authFailurePaths.includes(shield.path)) {
      return this.recordAuthFailure(shield.ip);
    }
    if (status === 404) return this.recordNotFound(shield.ip);
    return null;
  }
}

module.exports = { BehaviorMonitor };
