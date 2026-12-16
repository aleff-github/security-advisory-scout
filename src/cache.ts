/**
 * Small per-isolate TTL cache with LRU eviction and in-flight de-duplication.
 *
 * Workers isolates are reused across requests, so this avoids re-downloading
 * slow-changing public data (the ~2 MB CISA KEV catalog, daily EPSS scores,
 * NVD/OSV records) on every tool call. Nothing is persisted: entries live
 * only in memory, are bounded in number, and expire after `ttlMs`.
 * Failed loads are never cached.
 */
export class TtlCache<V> {
  private readonly entries = new Map<string, { value: V; expiresAt: number }>();
  private readonly inFlight = new Map<string, Promise<V>>();

  constructor(
    private readonly ttlMs: number,
    private readonly maxEntries: number
  ) {}

  get(key: string): V | undefined {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= Date.now()) {
      this.entries.delete(key);
      return undefined;
    }
    // Refresh recency for LRU eviction.
    this.entries.delete(key);
    this.entries.set(key, entry);
    return entry.value;
  }

  set(key: string, value: V): void {
    this.entries.delete(key);
    this.entries.set(key, { value, expiresAt: Date.now() + this.ttlMs });
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest === undefined) break;
      this.entries.delete(oldest);
    }
  }

  async getOrLoad(key: string, load: () => Promise<V>): Promise<V> {
    const entry = this.entries.get(key);
    if (entry && entry.expiresAt > Date.now()) {
      this.entries.delete(key);
      this.entries.set(key, entry);
      return entry.value;
    }

    const pending = this.inFlight.get(key);
    if (pending) return pending;

    const promise = load().then(
      (value) => {
        this.set(key, value);
        return value;
      }
    ).finally(() => {
      this.inFlight.delete(key);
    });
    this.inFlight.set(key, promise);
    return promise;
  }

  clear(): void {
    this.entries.clear();
    this.inFlight.clear();
  }
}

const registry: Array<TtlCache<unknown>> = [];

export function createCache<V>(ttlMs: number, maxEntries: number): TtlCache<V> {
  const cache = new TtlCache<V>(ttlMs, maxEntries);
  registry.push(cache as TtlCache<unknown>);
  return cache;
}

/** Drops every cached upstream response (used by tests). */
export function clearAllCaches(): void {
  for (const cache of registry) cache.clear();
}
