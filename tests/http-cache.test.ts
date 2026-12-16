import { describe, expect, it, vi } from "vitest";
import { TtlCache } from "../src/cache";
import { fetchJson, mapSettled } from "../src/http";
import { jsonResponse } from "./fixtures";

describe("fetchJson", () => {
  it("retries a transient 503 once and then succeeds", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(null, { status: 503 }))
      .mockResolvedValueOnce(jsonResponse({ ok: true }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(fetchJson("https://example.test/a", { label: "Demo" })).resolves.toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("does not retry non-transient client errors", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 400 }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(fetchJson("https://example.test/a", { label: "Demo" })).rejects.toThrow(
      "Demo failed with HTTP 400."
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("returns null on 404 only when allowed", async () => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async () => new Response(null, { status: 404 })));

    await expect(
      fetchJson("https://example.test/a", { label: "Demo", allowNotFound: true })
    ).resolves.toBeNull();
    await expect(fetchJson("https://example.test/a", { label: "Demo" })).rejects.toThrow("HTTP 404");
  });

  it("rejects responses larger than the configured bound", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("x".repeat(2048))));

    await expect(
      fetchJson("https://example.test/a", { label: "Demo", maxBytes: 1024 })
    ).rejects.toThrow("Demo response exceeded 1024 bytes.");
  });

  it("rejects an oversized declared content-length without reading the body", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response("{}", { headers: { "content-length": "999999" } }))
    );

    await expect(
      fetchJson("https://example.test/a", { label: "Demo", maxBytes: 1024 })
    ).rejects.toThrow("exceeded");
  });

  it("reports timeouts with a clear message", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(
        (_url: string, init: RequestInit) =>
          new Promise((_resolve, reject) => {
            init.signal?.addEventListener("abort", () => reject(init.signal?.reason));
          })
      )
    );

    await expect(
      fetchJson("https://example.test/a", { label: "Demo", timeoutMs: 20, retries: 0 })
    ).rejects.toThrow("Demo timed out after 0.02 s.");
  });

  it("reports invalid JSON as an upstream failure", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("<html>")));

    await expect(fetchJson("https://example.test/a", { label: "Demo" })).rejects.toThrow(
      "Demo returned invalid JSON."
    );
  });
});

describe("TtlCache", () => {
  it("de-duplicates concurrent loads and caches the value", async () => {
    const cache = new TtlCache<number>(60_000, 10);
    const load = vi.fn(async () => 42);

    const [a, b] = await Promise.all([cache.getOrLoad("k", load), cache.getOrLoad("k", load)]);
    await cache.getOrLoad("k", load);

    expect([a, b]).toEqual([42, 42]);
    expect(load).toHaveBeenCalledTimes(1);
  });

  it("does not cache failures", async () => {
    const cache = new TtlCache<number>(60_000, 10);
    const load = vi.fn().mockRejectedValueOnce(new Error("boom")).mockResolvedValueOnce(7);

    await expect(cache.getOrLoad("k", load)).rejects.toThrow("boom");
    await expect(cache.getOrLoad("k", load)).resolves.toBe(7);
  });

  it("expires entries after the TTL", () => {
    vi.useFakeTimers();
    const cache = new TtlCache<string>(1_000, 10);
    cache.set("k", "v");
    vi.advanceTimersByTime(999);
    expect(cache.get("k")).toBe("v");
    vi.advanceTimersByTime(2);
    expect(cache.get("k")).toBeUndefined();
  });

  it("evicts the least recently used entry when full", () => {
    const cache = new TtlCache<number>(60_000, 2);
    cache.set("a", 1);
    cache.set("b", 2);
    cache.get("a");
    cache.set("c", 3);

    expect(cache.get("a")).toBe(1);
    expect(cache.get("b")).toBeUndefined();
    expect(cache.get("c")).toBe(3);
  });
});

describe("mapSettled", () => {
  it("bounds concurrency and preserves order", async () => {
    let inFlight = 0;
    let peak = 0;
    const results = await mapSettled([1, 2, 3, 4, 5], 2, async (value) => {
      inFlight += 1;
      peak = Math.max(peak, inFlight);
      await new Promise((resolve) => setTimeout(resolve, 5));
      inFlight -= 1;
      if (value === 3) throw new Error("three");
      return value * 10;
    });

    expect(peak).toBe(2);
    expect(results.map((result) => result.status)).toEqual([
      "fulfilled", "fulfilled", "rejected", "fulfilled", "fulfilled"
    ]);
    expect(results[4]).toEqual({ status: "fulfilled", value: 50 });
  });
});
