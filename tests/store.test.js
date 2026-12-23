'use strict';
// Runs against the in-memory store always, and against real Redis/Memurai when REDIS_URL is set.
const { test, describe, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { MemoryStore, RedisStore } = require('../src/services/store');

const backends = [['memory', () => new MemoryStore('t:')]];
if (process.env.REDIS_URL) backends.push(['redis', () => new RedisStore(process.env.REDIS_URL, 'test:' + crypto.randomUUID() + ':')]);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

for (const [name, make] of backends) {
  describe(`store: ${name}`, () => {
    const store = make();
    after(() => store.close());

    test('sliding window allows up to the limit then rejects with retryAfter', async () => {
      for (let i = 1; i <= 3; i++) assert.deepEqual((await store.slidingHit('w', 1000, 3)).allowed, true);
      const r = await store.slidingHit('w', 1000, 3);
      assert.equal(r.allowed, false);
      assert.ok(r.retryAfterMs > 0 && r.retryAfterMs <= 1000);
    });

    test('sliding window recovers after the window passes', async () => {
      await store.slidingHit('w2', 150, 1);
      assert.equal((await store.slidingHit('w2', 150, 1)).allowed, false);
      await sleep(200);
      assert.equal((await store.slidingHit('w2', 150, 1)).allowed, true);
    });

    test('incr counts and the TTL resets the counter', async () => {
      assert.equal(await store.incr('c', 150), 1);
      assert.equal(await store.incr('c', 150), 2);
      await sleep(200);
      assert.equal(await store.incr('c', 150), 1);
    });

    test('flags expire', async () => {
      await store.setFlag('f', 150, 'BRUTE_FORCE');
      const f = await store.getFlag('f');
      assert.equal(f.value, 'BRUTE_FORCE');
      assert.ok(f.ttlMs > 0 && f.ttlMs <= 150);
      await sleep(200);
      assert.equal(await store.getFlag('f'), null);
    });
  });
}
