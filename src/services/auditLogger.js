'use strict';
const fs = require('fs');
const path = require('path');
const { EventEmitter } = require('events');

const METRICS_WINDOW_MS = 24 * 60 * 60 * 1000;
const RECENT_WINDOW_MS = 5 * 60 * 1000;
const METRICS_BUCKET_MS = 1000;

function auditProjection(event) {
  const subject = typeof event.subject === 'string'
    && !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(event.subject)
    ? event.subject
    : null;
  return {
    timestamp: event.timestamp,
    requestId: event.requestId,
    ip: event.ip,
    method: event.method,
    route: typeof event.route === 'string' ? event.route.split('?', 1)[0].slice(0, 512) : null,
    action: event.action,
    ruleId: event.ruleId,
    reasons: Array.isArray(event.reasons) ? event.reasons.filter((reason) => typeof reason === 'string') : [],
    httpStatus: event.httpStatus,
    latencyMs: event.latencyMs,
    authMethod: event.authMethod,
    subject,
    threatScore: event.threatScore,
  };
}

/**
 * Non-blocking audit trail: one JSON line per request decision, plus a small in-memory
 * ring buffer. Writes never delay the client response. PostgreSQL persistence is added
 * in a later phase behind this same log() interface.
 */
class AuditLogger extends EventEmitter {
  constructor(file, bufferSize = 500, pool = null, ready = Promise.resolve()) {
    super();
    this.file = file || null;
    this.bufferSize = Math.max(1, bufferSize);
    this.buffer = [];
    this.pendingWrites = [];
    this.flushing = false;
    this.flushPromise = null;
    this.droppedWrites = 0;
    this.overflowReported = false;
    this.metricBuckets = new Map();
    this.stream = null;
    this.pool = pool;
    this.ready = Promise.resolve(ready);
    this.retryTimer = this.pool ? setInterval(() => this.flushPending(), 1000) : null;
    this.retryTimer?.unref();
    if (file) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      this.stream = fs.createWriteStream(file, { flags: 'a' });
      this.stream.on('error', (e) => console.error('[audit] write failed:', e.message));
    }
  }
  log(event) {
    const safeEvent = auditProjection(event);
    const parsedTimestamp = Date.parse(safeEvent.timestamp);
    const timestamp = Number.isFinite(parsedTimestamp) ? parsedTimestamp : Date.now();
    const bucketKey = Math.floor(timestamp / METRICS_BUCKET_MS);
    let bucket = this.metricBuckets.get(bucketKey);
    if (!bucket) {
      bucket = { total: 0, allowed: 0, blocked: 0, throttled: 0, latencyTotal: 0, latencyCount: 0 };
      this.metricBuckets.set(bucketKey, bucket);
    }
    bucket.total += 1;
    if (safeEvent.action === 'ALLOW') bucket.allowed += 1;
    if (safeEvent.action === 'BLOCK') bucket.blocked += 1;
    if (safeEvent.action === 'THROTTLE') bucket.throttled += 1;
    const latency = Number(safeEvent.latencyMs);
    if (safeEvent.latencyMs != null && Number.isFinite(latency)) {
      bucket.latencyTotal += latency;
      bucket.latencyCount += 1;
    }
    this.pruneMetricBuckets(timestamp - METRICS_WINDOW_MS);
    this.buffer.push(safeEvent);
    if (this.buffer.length > this.bufferSize) this.buffer.shift();
    if (this.stream) this.stream.write(JSON.stringify(safeEvent) + '\n');
    if (this.pool) {
      let queueEvent = true;
      if (this.pendingWrites.length >= this.bufferSize) {
        this.droppedWrites += 1;
        if (!this.overflowReported) {
          console.error('[audit] PostgreSQL buffer full; event dropped.');
          this.overflowReported = true;
        }
        if (this.flushing && this.pendingWrites.length === 1) {
          queueEvent = false;
        } else {
          this.pendingWrites.splice(this.flushing ? 1 : 0, 1);
        }
      }
      if (queueEvent) this.pendingWrites.push(safeEvent);
      this.flushPending();
    }
    this.emit('event', safeEvent);
  }
  flushPending() {
    if (!this.pool || this.flushing || !this.pendingWrites.length) return this.flushPromise;
    this.flushing = true;
    this.flushPromise = (async () => {
      await this.ready;
      while (this.pendingWrites.length) {
        const event = this.pendingWrites[0];
        await this.pool.query(
          `INSERT INTO security_events
           (timestamp, request_id, client_ip, method, route, action, rule_id, reasons,
            http_status, latency_ms, auth_method, subject, threat_score)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
          [event.timestamp, event.requestId, event.ip, event.method, event.route, event.action,
            event.ruleId, JSON.stringify(event.reasons), event.httpStatus, event.latencyMs,
            event.authMethod, event.subject, event.threatScore]
        );
        this.pendingWrites.shift();
        if (this.pendingWrites.length < this.bufferSize) this.overflowReported = false;
      }
    })()
      .catch((error) => console.error('[audit] PostgreSQL write failed; event buffered:', error.message))
      .finally(() => {
        this.flushing = false;
        this.flushPromise = null;
      });
    return this.flushPromise;
  }
  pruneMetricBuckets(windowStart) {
    const firstRetainedBucket = Math.floor(windowStart / METRICS_BUCKET_MS);
    for (const bucketKey of this.metricBuckets.keys()) {
      if (bucketKey >= firstRetainedBucket) break;
      this.metricBuckets.delete(bucketKey);
    }
  }
  metrics(now = Date.now(), sinceMs = null) {
    const windowStart = sinceMs != null
      ? Math.max(now - METRICS_WINDOW_MS, Number(sinceMs))
      : now - METRICS_WINDOW_MS;
    const recentStart = sinceMs != null
      ? Math.max(now - RECENT_WINDOW_MS, Number(sinceMs))
      : now - RECENT_WINDOW_MS;
    const boundaryBucketStart = Math.floor(windowStart / METRICS_BUCKET_MS) * METRICS_BUCKET_MS;
    const recentBoundaryStart = Math.floor(recentStart / METRICS_BUCKET_MS) * METRICS_BUCKET_MS;
    const result = {
      total: 0,
      allowed: 0,
      blocked: 0,
      throttled: 0,
      latencyTotal: 0,
      latencyCount: 0,
      recent: 0,
    };
    for (const [bucketKey, bucket] of this.metricBuckets) {
      const bucketStart = bucketKey * METRICS_BUCKET_MS;
      if (bucketStart < now - METRICS_WINDOW_MS - METRICS_BUCKET_MS) {
        this.metricBuckets.delete(bucketKey);
        continue;
      }
      if (bucketStart < boundaryBucketStart) continue;
      result.total += bucket.total;
      result.allowed += bucket.allowed;
      result.blocked += bucket.blocked;
      result.throttled += bucket.throttled;
      result.latencyTotal += bucket.latencyTotal;
      result.latencyCount += bucket.latencyCount;
      if (bucketStart >= recentBoundaryStart) result.recent += bucket.total;
    }
    if (sinceMs != null) {
      for (const event of this.recent(10_000)) {
        const ts = Date.parse(event.timestamp);
        if (!Number.isFinite(ts)) continue;
        if (ts >= boundaryBucketStart && ts < windowStart) {
          result.total = Math.max(0, result.total - 1);
          if (event.action === 'ALLOW') result.allowed = Math.max(0, result.allowed - 1);
          if (event.action === 'BLOCK') result.blocked = Math.max(0, result.blocked - 1);
          if (event.action === 'THROTTLE') result.throttled = Math.max(0, result.throttled - 1);
          const latency = Number(event.latencyMs);
          if (event.latencyMs != null && Number.isFinite(latency)) {
            result.latencyTotal = Math.max(0, result.latencyTotal - latency);
            result.latencyCount = Math.max(0, result.latencyCount - 1);
          }
        }
        if (ts >= recentBoundaryStart && ts < recentStart) {
          result.recent = Math.max(0, result.recent - 1);
        }
      }
    }
    return {
      total: result.total,
      allowed: result.allowed,
      blocked: result.blocked,
      throttled: result.throttled,
      avgLatencyMs: result.latencyCount ? result.latencyTotal / result.latencyCount : 0,
      recent: result.recent,
    };
  }
  find(requestId) {
    for (let index = this.buffer.length - 1; index >= 0; index--) {
      if (this.buffer[index].requestId === requestId) return this.buffer[index];
    }
    return null;
  }
  recent(n = 50) {
    if (this.file && fs.existsSync(this.file)) {
      try {
        const stat = fs.statSync(this.file);
        const maxBytes = 256 * 1024;
        let text = '';
        if (stat.size <= maxBytes) {
          text = fs.readFileSync(this.file, 'utf8');
        } else {
          const fd = fs.openSync(this.file, 'r');
          try {
            const buf = Buffer.allocUnsafe(maxBytes);
            fs.readSync(fd, buf, 0, maxBytes, stat.size - maxBytes);
            text = buf.toString('utf8');
            const nl = text.indexOf('\n');
            if (nl !== -1) text = text.slice(nl + 1);
          } finally {
            fs.closeSync(fd);
          }
        }
        const parsed = [];
        for (const line of text.split(/\r?\n/)) {
          if (!line.trim()) continue;
          try { parsed.push(JSON.parse(line)); } catch { /* ignore partial line */ }
        }
        if (parsed.length > 0) return parsed.slice(-n);
      } catch { /* fallback to in-memory buffer */ }
    }
    return this.buffer.slice(-n);
  }
  async close() {
    if (this.retryTimer) clearInterval(this.retryTimer);
    if (this.pool && this.pendingWrites.length && !this.flushing) this.flushPending();
    if (this.flushPromise) await this.flushPromise;
    if (this.stream) await new Promise((resolve) => this.stream.end(resolve));
  }
}

module.exports = { AuditLogger };
