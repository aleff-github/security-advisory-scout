import { SERVER_VERSION } from "./version";

const USER_AGENT =
  "security-advisory-scout-mcp/" +
  SERVER_VERSION +
  " (+https://github.com/aleff-github/security-advisory-scout)";

const DEFAULT_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_BYTES = 2 * 1024 * 1024;
const RETRYABLE_STATUSES = new Set([429, 502, 503, 504]);
const RETRY_BASE_DELAY_MS = 250;
const MAX_RETRY_AFTER_MS = 2_000;

export interface FetchJsonOptions {
  /** Prefix of error messages, e.g. "NVD request" → "NVD request failed with HTTP 503." */
  label: string;
  method?: "GET" | "POST";
  body?: unknown;
  headers?: Record<string, string>;
  timeoutMs?: number;
  /** Upper bound on the response body; larger bodies are rejected without being parsed. */
  maxBytes?: number;
  /** Extra attempts for transient failures (HTTP 429/502/503/504, network errors, timeouts). */
  retries?: number;
  /** Resolve with null instead of throwing on HTTP 404. */
  allowNotFound?: boolean;
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function retryDelayMs(response: Response | null, attempt: number): number {
  const header = response?.headers.get("retry-after");
  const seconds = header ? Number(header) : Number.NaN;
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.min(seconds * 1000, MAX_RETRY_AFTER_MS);
  }
  return RETRY_BASE_DELAY_MS * (attempt + 1);
}

async function discardBody(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // The body may already be consumed or locked; nothing else to release.
  }
}

/** Reads at most `maxBytes` from the body so an upstream cannot exhaust Worker memory. */
async function readBoundedText(
  response: Response,
  maxBytes: number,
  label: string
): Promise<string> {
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await discardBody(response);
    throw new Error(label + " response exceeded " + maxBytes + " bytes.");
  }
  if (!response.body) return "";

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new Error(label + " response exceeded " + maxBytes + " bytes.");
    }
    chunks.push(value);
  }

  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

function isTimeout(error: unknown): boolean {
  return (
    error instanceof Error &&
    (error.name === "TimeoutError" || error.name === "AbortError")
  );
}

/**
 * JSON fetch with a hard timeout, a response-size bound and bounded retries
 * for transient upstream failures. Only fixed upstream hosts are called by
 * this project, so the URL is never user-controlled beyond encoded parameters.
 */
export async function fetchJson<T>(
  url: string,
  options: FetchJsonOptions & { allowNotFound: true }
): Promise<T | null>;
export async function fetchJson<T>(url: string, options: FetchJsonOptions): Promise<T>;
export async function fetchJson<T>(
  url: string,
  options: FetchJsonOptions
): Promise<T | null> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const retries = Math.max(0, options.retries ?? 1);
  const headers: Record<string, string> = {
    accept: "application/json",
    "user-agent": USER_AGENT,
    ...options.headers
  };
  if (options.body !== undefined) headers["content-type"] = "application/json";

  for (let attempt = 0; ; attempt += 1) {
    let response: Response;
    try {
      response = await fetch(url, {
        method: options.method ?? "GET",
        headers,
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
        signal: AbortSignal.timeout(timeoutMs)
      });
    } catch (error) {
      if (attempt < retries) {
        await sleep(retryDelayMs(null, attempt));
        continue;
      }
      if (isTimeout(error)) {
        throw new Error(
          options.label + " timed out after " + timeoutMs / 1000 + " s."
        );
      }
      throw new Error(options.label + " failed: network error.");
    }

    if (response.status === 404 && options.allowNotFound) {
      await discardBody(response);
      return null;
    }

    if (!response.ok) {
      await discardBody(response);
      if (attempt < retries && RETRYABLE_STATUSES.has(response.status)) {
        await sleep(retryDelayMs(response, attempt));
        continue;
      }
      throw new Error(
        options.label + " failed with HTTP " + response.status + "."
      );
    }

    const text = await readBoundedText(response, maxBytes, options.label);
    try {
      return JSON.parse(text) as T;
    } catch {
      throw new Error(options.label + " returned invalid JSON.");
    }
  }
}

/**
 * Runs `task` over `items` with at most `limit` in flight, preserving order.
 * Keeps upstream fan-out (and Worker subrequest usage) bounded.
 */
export async function mapSettled<T, R>(
  items: readonly T[],
  limit: number,
  task: (item: T) => Promise<R>
): Promise<PromiseSettledResult<R>[]> {
  const results: PromiseSettledResult<R>[] = new Array(items.length);
  let next = 0;

  const worker = async () => {
    while (next < items.length) {
      const index = next;
      next += 1;
      try {
        results[index] = { status: "fulfilled", value: await task(items[index]) };
      } catch (reason) {
        results[index] = { status: "rejected", reason };
      }
    }
  };

  await Promise.all(
    Array.from({ length: Math.min(Math.max(limit, 1), items.length) }, worker)
  );
  return results;
}
