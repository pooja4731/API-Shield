import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import Redis from 'ioredis';
import testHelpers from '../tests/helpers.js';

const { startStack } = testHelpers;
const redisUrl = process.env.REDIS_URL || 'redis://127.0.0.1:6380';

beforeAll(async () => {
  const client = new Redis(redisUrl, { maxRetriesPerRequest: 1, commandTimeout: 1000 });
  let connectionError;
  client.on('error', (error) => { connectionError = error; });
  try {
    expect(await client.ping()).toBe('PONG');
    if (connectionError) throw connectionError;
  } catch (error) {
    throw new Error(`Redis at ${redisUrl} is unavailable: ${error.message}`, { cause: error });
  } finally {
    client.disconnect();
  }
});

async function withRedisStack(overrides, run) {
  const stack = await startStack({ redisUrl, ...overrides });
  try {
    await run(stack);
  } finally {
    await stack.close();
  }
}

describe('Redis Lua sliding-window rate limiter', () => {
  it('allows 100 requests in a minute and throttles request 101 with Retry-After', async () => {
    await withRedisStack({}, async (stack) => {
      for (let index = 0; index < 100; index++) {
        const response = await stack.call('/api/v1/users');
        expect(response.status, `request ${index + 1}`).toBe(200);
      }

      const response = await stack.call('/api/v1/users');
      expect(response.status).toBe(429);
      expect(Number(response.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
    });
  });

  it('allows exactly 100 of 150 parallel requests', async () => {
    await withRedisStack({}, async (stack) => {
      const responses = await Promise.all(
        Array.from({ length: 150 }, () => stack.call('/api/v1/users'))
      );
      const allowed = responses.filter((response) => response.status === 200);
      const throttled = responses.filter((response) => response.status === 429);

      expect(allowed).toHaveLength(100);
      expect(throttled).toHaveLength(50);
      expect(responses.every((response) => response.status === 200 || response.status === 429)).toBe(true);
    });
  });

  it('limits a Redis-throttled client to 10 requests per minute', async () => {
    await withRedisStack({}, async (stack) => {
      const redis = new Redis(redisUrl, { maxRetriesPerRequest: 1, commandTimeout: 1000 });
      const throttleKey = `${stack.shield.config.keyPrefix}throttle:default:127.0.0.1`;
      try {
        await redis.set(throttleKey, '1', 'PX', 300000);
        for (let index = 0; index < 10; index++) {
          const response = await stack.call('/api/v1/users');
          expect(response.status, `request ${index + 1}`).toBe(200);
        }

        const response = await stack.call('/api/v1/users');
        expect(response.status).toBe(429);
        expect(Number(response.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
      } finally {
        await redis.del(throttleKey);
        await redis.quit();
      }
    });
  });
});
