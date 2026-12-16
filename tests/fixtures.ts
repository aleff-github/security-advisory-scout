import type { AdvisoryRecord } from "../src/types";

export function advisory(
  id: string,
  aliases: string[] = [],
  overrides: Partial<AdvisoryRecord> = {}
): AdvisoryRecord {
  return {
    id,
    aliases,
    summary: null,
    details: null,
    published: null,
    modified: null,
    withdrawn: null,
    related: [],
    upstream: [],
    databaseSeverity: null,
    cweIds: [],
    severity: [],
    references: [],
    affected: [],
    ...overrides
  };
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" }
  });
}

/** Routes stubbed fetch calls by URL; unmatched URLs fail the test loudly. */
export function routeFetch(
  routes: Array<[RegExp, (url: string, init?: RequestInit) => Response | Promise<Response>]>
) {
  return async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    for (const [pattern, handler] of routes) {
      if (pattern.test(url)) return handler(url, init);
    }
    throw new Error("Unexpected fetch in test: " + url);
  };
}
