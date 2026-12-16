import { describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { searchAdvisories } from "../src/triage";

// This fixture tests the real MCP transport and tool routing without making
// any live NVD request. Upstream client behavior is tested separately.
vi.mock("../src/triage", () => ({
  searchAdvisories: vi.fn(async (query: string) => ({
    query,
    source: "mock-nvd",
    results: [{ id: "CVE-2026-9999", description: "test fixture only" }]
  })),
  triageAdvisory: vi.fn(async () => {
    throw new Error("OSV: upstream exploded");
  }),
  checkPackageVersion: vi.fn(),
  checkPackages: vi.fn(),
  comparePackageVersions: vi.fn()
}));

function mcpRequest(body: unknown, headers: Record<string, string> = {}) {
  return new Request("https://scout.example.test/mcp", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "mcp-protocol-version": "2025-11-25",
      ...headers
    },
    body: typeof body === "string" ? body : JSON.stringify(body)
  });
}

/** Streamable HTTP may answer with JSON or a single SSE event. */
async function readJsonRpc(response: Response): Promise<any> {
  const text = await response.text();
  const data = text.includes("data:")
    ? text.split("\n").filter((line) => line.startsWith("data:")).map((line) => line.slice(5)).join("")
    : text;
  return JSON.parse(data);
}

describe("standalone stateless MCP transport", () => {
  it("returns a successful tools/call response with stubbed upstream evidence", async () => {
    const response = await worker.fetch(
      new Request("https://scout.example.test/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          "mcp-protocol-version": "2025-11-25"
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "search_advisories",
            arguments: { query: "Apache Log4j2", limit: 3 }
          }
        })
      })
    );

    expect(response.status).toBe(200);
    const payload = await response.text();

    // The Streamable HTTP handler may return JSON or an SSE envelope.
    expect(payload).toContain("CVE-2026-9999");
    expect(payload).not.toContain('"isError":true');
    expect(searchAdvisories).toHaveBeenCalledWith("Apache Log4j2", {
      limit: 3,
      hasKev: false,
      cvssV3Severity: undefined,
      noRejected: true
    });
  });

  it("keeps the HTTP route restricted to /mcp", async () => {
    const response = await worker.fetch(
      new Request("https://scout.example.test/")
    );

    expect(response.status).toBe(404);
  });

  it("returns one compact JSON text block", async () => {
    const response = await worker.fetch(mcpRequest({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "search_advisories", arguments: { query: "demo" } }
    }));
    const payload = await readJsonRpc(response);

    expect(payload.result.content).toHaveLength(1);
    expect(JSON.parse(payload.result.content[0].text)).toMatchObject({ query: "demo" });
    expect(payload.result.content[0].text).not.toContain("\n");
  });

  it("reports tool failures as isError results with the upstream message", async () => {
    const response = await worker.fetch(mcpRequest({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "triage_advisory", arguments: { advisoryId: "CVE-2021-44228" } }
    }));
    const payload = await readJsonRpc(response);

    expect(payload.result.isError).toBe(true);
    expect(JSON.parse(payload.result.content[0].text)).toEqual({ error: "OSV: upstream exploded" });
  });

  it("rejects advisory IDs with unexpected characters before any upstream call", async () => {
    const response = await worker.fetch(mcpRequest({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "triage_advisory", arguments: { advisoryId: "../../v1/query" } }
    }));
    const payload = await readJsonRpc(response);

    expect(JSON.stringify(payload)).toMatch(/isError|invalid|error/i);
    expect(JSON.stringify(payload)).not.toContain("upstream exploded");
  });

  it("lists every tool as read-only and idempotent", async () => {
    const response = await worker.fetch(mcpRequest({ jsonrpc: "2.0", id: 5, method: "tools/list", params: {} }));
    const payload = await readJsonRpc(response);
    const tools = payload.result.tools as Array<{ name: string; annotations: Record<string, boolean> }>;

    expect(tools.map((tool) => tool.name).sort()).toEqual([
      "check_package_version",
      "check_packages",
      "compare_package_versions",
      "search_advisories",
      "triage_advisory"
    ]);
    for (const tool of tools) {
      expect(tool.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false, idempotentHint: true });
    }
  });

  it("refuses oversized request bodies", async () => {
    const response = await worker.fetch(mcpRequest({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "search_advisories", arguments: { query: "x".repeat(70 * 1024) } }
    }));

    expect(response.status).toBe(413);
  });

  it("applies the optional per-IP rate limiter", async () => {
    const limit = vi.fn(async ({ key }: { key: string }) => ({ success: key !== "203.0.113.9" }));
    const env = { MCP_RATE_LIMITER: { limit } };

    const blocked = await worker.fetch(
      mcpRequest({ jsonrpc: "2.0", id: 7, method: "tools/list", params: {} }, { "cf-connecting-ip": "203.0.113.9" }),
      env
    );
    const allowed = await worker.fetch(
      mcpRequest({ jsonrpc: "2.0", id: 8, method: "tools/list", params: {} }, { "cf-connecting-ip": "198.51.100.1" }),
      env
    );

    expect(blocked.status).toBe(429);
    expect(blocked.headers.get("retry-after")).toBe("60");
    expect(allowed.status).toBe(200);
  });

  it("serves the configured OpenAI domain-verification token over GET only", async () => {
    const url = "https://scout.example.test/.well-known/openai-apps-challenge";
    const env = { OPENAI_APPS_CHALLENGE_TOKEN: "test-challenge-token" };

    const ok = await worker.fetch(new Request(url), env);
    const post = await worker.fetch(new Request(url, { method: "POST" }), env);
    const unconfigured = await worker.fetch(new Request(url));

    expect(ok.status).toBe(200);
    expect(await ok.text()).toBe("test-challenge-token");
    expect(ok.headers.get("cache-control")).toBe("no-store");
    expect(post.status).toBe(405);
    expect(unconfigured.status).toBe(404);
  });

  it("answers ChatGPT's empty connection probe with 204", async () => {
    const response = await worker.fetch(
      new Request("https://scout.example.test/mcp", {
        method: "POST",
        headers: { "content-type": "application/octet-stream", "content-length": "0", accept: "*/*" }
      })
    );

    expect(response.status).toBe(204);
  });

  it("rejects untrusted browser origins and mismatched Host headers", async () => {
    const body = { jsonrpc: "2.0", id: 9, method: "tools/list", params: {} };

    const evilOrigin = await worker.fetch(mcpRequest(body, { origin: "https://evil.example" }));
    const chatgpt = await worker.fetch(mcpRequest(body, { origin: "https://chatgpt.com" }));
    const rebound = await worker.fetch(mcpRequest(body, { host: "attacker.example" }));

    expect(evilOrigin.status).toBe(403);
    expect(chatgpt.status).toBe(200);
    expect(rebound.status).toBe(403);
  });

  it("publishes only portable regex patterns in tool input schemas", async () => {
    const response = await worker.fetch(mcpRequest({ jsonrpc: "2.0", id: 10, method: "tools/list", params: {} }));
    const payload = await readJsonRpc(response);
    const patterns: string[] = [];
    const collect = (node: unknown): void => {
      if (Array.isArray(node)) node.forEach(collect);
      else if (node && typeof node === "object") {
        for (const [key, value] of Object.entries(node)) {
          if (key === "pattern" && typeof value === "string") patterns.push(value);
          else collect(value);
        }
      }
    };
    collect(payload.result.tools);

    expect(patterns.length).toBeGreaterThan(0);
    for (const pattern of patterns) {
      // Unicode property escapes, lookbehind and named groups need ES2018+/u-flag
      // support that JSON Schema validators (e.g. OpenAI's, Python's re) lack.
      expect(pattern).not.toMatch(/\\[pPk]|\(\?<|\(\?P/);
      expect(() => new RegExp(pattern)).not.toThrow();
    }
  });

  it("still rejects control characters in text inputs", async () => {
    const response = await worker.fetch(mcpRequest({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "search_advisories", arguments: { query: "log4j\u0000\u001b[31m" } }
    }));
    const payload = await readJsonRpc(response);

    expect(JSON.stringify(payload)).toMatch(/Control characters are not allowed|isError/);
    expect(searchAdvisories).not.toHaveBeenCalledWith(expect.stringContaining("\u0000"), expect.anything());
  });
});
