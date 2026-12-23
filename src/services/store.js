'use strict';
const crypto = require('crypto');

/**
 * State store used for rate-limit counters and transient IP flags.
 * Two interchangeable backends: Redis/Memurai (production) and in-memory (dev/tests).
 *
 *   slidingHit(key, windowMs, limit) -> { allowed, count, retryAfterMs }
 *   incr(key, ttlMs)                 -> count   (TTL starts on first increment)
 *   setFlag(key, ttlMs, value)
 *   getFlag(key)                     -> { value, ttlMs } | null
 */
class MemoryStore {
  constructor(prefix = '') {
    this.prefix = prefix;
    this.windows = new Map();
    this.counters = new Map();
    this.flags = new Map();
    this.timer = setInterval(() => this.prune(), 30000);
    this.timer.unref();
  }
  prune() {
    const now = Date.now();
    for (const [k, v] of this.counters) if (v.expires <= now) this.counters.delete(k);
    for (const [k, v] of this.flags) if (v.expires <= now) this.flags.delete(k);
    for (const [k, v] of this.windows) if (!v.hits.length || v.hits[v.hits.length - 1] <= now - v.windowMs) this.windows.delete(k);
  }
  async slidingHit(key, windowMs, limit) {
    const now = Date.now();
    const k = this.prefix + key;
    const w = this.windows.get(k) || { hits: [], windowMs };
    w.windowMs = windowMs;
    while (w.hits.length && w.hits[0] <= now - windowMs) w.hits.shift();
    this.windows.set(k, w);
    if (w.hits.length < limit) {
      w.hits.push(now);
      return { allowed: true, count: w.hits.length, retryAfterMs: 0 };
    }
    return { allowed: false, count: w.hits.length, retryAfterMs: Math.max(0, windowMs - (now - w.hits[0])) };
  }
  async incr(key, ttlMs) {
    const now = Date.now();
    const k = this.prefix + key;
    let c = this.counters.get(k);
    if (!c || c.expires <= now) c = { count: 0, expires: now + ttlMs };
    c.count += 1;
    this.counters.set(k, c);
    return c.count;
  }
  async del(key) {
    const k = this.prefix + key;
    const counterDeleted = this.counters.delete(k);
    const windowDeleted = this.windows.delete(k);
    const flagDeleted = this.flags.delete(k);
    return counterDeleted || windowDeleted || flagDeleted;
  }
  async setFlag(key, ttlMs, value = '1') {
    this.flags.set(this.prefix + key, { value, expires: Date.now() + ttlMs });
  }
  async getFlag(key) {
    const k = this.prefix + key;
    const f = this.flags.get(k);
    if (!f) return null;
    const ttlMs = f.expires - Date.now();
    if (ttlMs <= 0) { this.flags.delete(k); return null; }
    return { value: f.value, ttlMs };
  }
  async close() { clearInterval(this.timer); }
}

const SLIDING_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
local count = redis.call('ZCARD', key)
if count < limit then
  redis.call('ZADD', key, now, ARGV[4])
  redis.call('PEXPIRE', key, window)
  return {1, count + 1, 0}
end
local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
return {0, count, window - (now - tonumber(oldest[2]))}
`;
const INCR_LUA = `
local c = redis.call('INCR', KEYS[1])
if c == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
return c
`;

class RedisStore {
  constructor(url, prefix = '') {
    const Redis = require('ioredis');
    this.prefix = prefix;
    this.redis = new Redis(url, { maxRetriesPerRequest: 1, commandTimeout: 500 });
    this.redis.on('error', () => {}); // errors surface per command; callers fail open
    this.redis.defineCommand('slidingHit', { numberOfKeys: 1, lua: SLIDING_LUA });
    this.redis.defineCommand('incrTtl', { numberOfKeys: 1, lua: INCR_LUA });
  }
  async slidingHit(key, windowMs, limit) {
    const [ok, count, retry] = await this.redis.slidingHit(this.prefix + key, Date.now(), windowMs, limit, crypto.randomUUID());
    return { allowed: ok === 1, count, retryAfterMs: Math.max(0, retry) };
  }
  async incr(key, ttlMs) { return this.redis.incrTtl(this.prefix + key, ttlMs); }
  async del(key) { return this.redis.del(this.prefix + key); }
  async setFlag(key, ttlMs, value = '1') { await this.redis.set(this.prefix + key, value, 'PX', ttlMs); }
  async getFlag(key) {
    const [value, ttl] = await this.redis.multi().get(this.prefix + key).pttl(this.prefix + key).exec().then((r) => r.map((x) => x[1]));
    return value === null ? null : { value, ttlMs: ttl };
  }
  async close() { try { await this.redis.quit(); } catch { this.redis.disconnect(); } }
}

function createStore(redisUrl, prefix) {
  return redisUrl ? new RedisStore(redisUrl, prefix) : new MemoryStore(prefix);
}

module.exports = { createStore, MemoryStore, RedisStore };
