import type { IdempotencyStore } from "./types.js";

export interface MemoryIdempotencyOptions {
  /** Maximum number of entries retained in memory before evicting oldest keys. Default: 10,000. */
  readonly maxSize?: number;
  /** Default time-to-live for stored keys in seconds. Default: 86,400 (24 hours). */
  readonly defaultTtlSeconds?: number;
}

const DEFAULT_MAX_SIZE = 10_000;
const DEFAULT_TTL_SECONDS = 86_400;

/**
 * Bounded, TTL-aware in-memory idempotency store.
 * Suitable for single-instance servers, tests, and local development.
 */
export function memoryIdempotency(
  options: MemoryIdempotencyOptions = {},
): IdempotencyStore {
  const maxSize = options.maxSize ?? DEFAULT_MAX_SIZE;
  const defaultTtlSeconds = options.defaultTtlSeconds ?? DEFAULT_TTL_SECONDS;
  const entries = new Map<string, number>();

  const pruneExpired = (now: number): void => {
    for (const [key, expiresAt] of entries) {
      if (now >= expiresAt) {
        entries.delete(key);
      }
    }
  };

  return {
    has(key: string): boolean {
      const expiresAt = entries.get(key);
      if (expiresAt === undefined) return false;
      if (Date.now() >= expiresAt) {
        entries.delete(key);
        return false;
      }
      return true;
    },

    set(key: string, ttlSeconds: number = defaultTtlSeconds): void {
      if (maxSize <= 0) return;
      if (ttlSeconds <= 0) {
        entries.delete(key);
        return;
      }

      const now = Date.now();
      entries.delete(key);

      if (entries.size >= maxSize) {
        pruneExpired(now);
      }

      while (entries.size >= maxSize) {
        const oldestKey = entries.keys().next().value;
        if (oldestKey === undefined) break;
        entries.delete(oldestKey);
      }

      entries.set(key, now + ttlSeconds * 1000);
    },
  };
}
