import { McpServer, createMcpHandler } from "@modelcontextprotocol/server";
import { z } from "zod";
import { configureUpstreams } from "./config";
import { errorMessage } from "./http";
import { NVD_SEVERITIES } from "./nvd";
import { MAX_BATCH_QUERIES } from "./osv";
import {
  checkPackageVersion,
  checkPackages,
  comparePackageVersions,
  searchAdvisories,
  triageAdvisory
} from "./triage";
import { SUPPORTED_ECOSYSTEMS } from "./types";
import { SERVER_VERSION } from "./version";

interface RateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  /** Optional NVD API key (wrangler secret put NVD_API_KEY): 50 instead of 5 requests per 30 s. */
  NVD_API_KEY?: string;
  /** Optional Workers Rate Limiting binding, keyed by client IP. */
  MCP_RATE_LIMITER?: RateLimiter;
  /** OpenAI Apps domain-verification token (wrangler secret put OPENAI_APPS_CHALLENGE_TOKEN). */
  OPENAI_APPS_CHALLENGE_TOKEN?: string;
}

/** Tool arguments are a few hundred bytes; anything larger is refused before parsing. */
const MAX_REQUEST_BODY_BYTES = 64 * 1024;
const MAX_PACKAGES_PER_BATCH = Math.min(25, MAX_BATCH_QUERIES);

const SERVER_INSTRUCTIONS = [
  "Security Advisory Scout returns read-only public advisory evidence from NVD, OSV, FIRST EPSS and CISA KEV.",
  "Keep the signals separate: CVSS is severity, EPSS is a 30-day exploitation probability, KEV presence is evidence of known exploitation; absence from KEV or EPSS is not proof of safety.",
  "OSV package/version results use OSV's own (sometimes fuzzy) version matching; NVD keyword results are candidates only.",
  "Entries in evidenceErrors mean an upstream source failed: report the missing evidence, never treat it as a negative result.",
  "These tools cannot scan hosts, read local files, confirm compromise, patch code or modify repositories."
].join(" ");

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true
} as const;

function result(value: Record<string, unknown>) {
  // Compact JSON in a single text block. structuredContent is deliberately not
  // duplicated alongside it: clients such as ChatGPT pass both to the model,
  // which would double every response's token cost.
  return { content: [{ type: "text" as const, text: JSON.stringify(value) }] };
}

function errorResult(error: unknown) {
  return { ...result({ error: errorMessage(error) }), isError: true };
}

async function run(task: () => Promise<Record<string, unknown>>) {
  try {
    return result(await task());
  } catch (error) {
    return errorResult(error);
  }
}

/**
 * Text without control characters (C0, DEL and C1: newlines, NUL, escape
 * sequences, …). The pattern is published in the tools' JSON Schema, so it
 * must stay within the portable regex subset (no `u`-flag syntax such as
 * \p{…}): client-side validators such as OpenAI's reject it otherwise.
 */
const CONTROL_FREE = /^[^\u0000-\u001F\u007F-\u009F]+$/;
const plainText = (min: number, max: number) =>
  z.string().trim().min(min).max(max).regex(CONTROL_FREE, "Control characters are not allowed.");

const ecosystemSchema = z.enum(SUPPORTED_ECOSYSTEMS);
const packageNameSchema = plainText(1, 300).describe("Package name as used by the ecosystem's registry.");
const versionSchema = plainText(1, 200);

function createServer() {
  const server = new McpServer(
    { name: "security-advisory-scout", version: SERVER_VERSION },
    { instructions: SERVER_INSTRUCTIONS }
  );

  server.registerTool(
    "search_advisories",
    {
      title: "Search NVD advisories",
      description:
        "Search NVD by free-text product, vendor, or vulnerability terms, most recently published first. Results are discovery candidates only and do not prove version applicability.",
      annotations: READ_ONLY_ANNOTATIONS,
      inputSchema: z.object({
        query: plainText(2, 300),
        limit: z.number().int().min(1).max(20).default(10),
        kevOnly: z.boolean().default(false)
          .describe("Only return CVEs listed in the CISA KEV catalog."),
        cvssV3Severity: z.enum(NVD_SEVERITIES).optional()
          .describe("Only return CVEs with this CVSS v3 base severity."),
        includeRejected: z.boolean().default(false)
          .describe("Include CVEs that NVD marks as Rejected.")
      })
    },
    ({ query, limit, kevOnly, cvssV3Severity, includeRejected }) =>
      run(() =>
        searchAdvisories(query, {
          limit,
          hasKev: kevOnly,
          cvssV3Severity,
          noRejected: !includeRejected
        })
      )
  );

  server.registerTool(
    "triage_advisory",
    {
      title: "Triage an advisory",
      description:
        "Triage one CVE or OSV-family advisory identifier such as GHSA. Combines OSV/NVD advisory evidence with FIRST EPSS probability and CISA KEV known-exploitation evidence when a CVE identifier is available.",
      annotations: READ_ONLY_ANNOTATIONS,
      inputSchema: z.object({
        advisoryId: z
          .string()
          .trim()
          .min(5)
          .max(100)
          .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]+$/, "Not a valid advisory identifier.")
          .describe("CVE, GHSA, or OSV-family advisory identifier.")
      })
    },
    ({ advisoryId }) => run(() => triageAdvisory(advisoryId))
  );

  server.registerTool(
    "check_package_version",
    {
      title: "Check a package version",
      description:
        "Query OSV for one supplied package version, then enrich returned CVEs with EPSS and CISA KEV evidence. OSV may normalize or fuzzily match upstream version strings, so results are version-specific source evidence rather than an independent exact-version proof.",
      annotations: READ_ONLY_ANNOTATIONS,
      inputSchema: z.object({
        ecosystem: ecosystemSchema,
        name: packageNameSchema,
        version: versionSchema,
        maxAdvisories: z.number().int().min(1).max(20).default(20)
      })
    },
    ({ ecosystem, name, version, maxAdvisories }) =>
      run(() => checkPackageVersion({ ecosystem, name, version, maxAdvisories }))
  );

  server.registerTool(
    "check_packages",
    {
      title: "Check several package versions",
      description:
        "Query OSV for up to " + MAX_PACKAGES_PER_BATCH +
        " supplied package versions at once and return the matching advisory IDs per package (no enrichment). Use check_package_version or triage_advisory for details.",
      annotations: READ_ONLY_ANNOTATIONS,
      inputSchema: z.object({
        packages: z
          .array(z.object({ ecosystem: ecosystemSchema, name: packageNameSchema, version: versionSchema }))
          .min(1)
          .max(MAX_PACKAGES_PER_BATCH)
      })
    },
    ({ packages }) => run(() => checkPackages(packages))
  );

  server.registerTool(
    "compare_package_versions",
    {
      title: "Compare two package versions",
      description:
        "Compare OSV advisory results for two supplied versions of the same supported package. Separates resolved, persisting, and introduced OSV records using complete ID sets, without treating the source's version matching as an independent exact-version guarantee.",
      annotations: READ_ONLY_ANNOTATIONS,
      inputSchema: z.object({
        ecosystem: ecosystemSchema,
        name: packageNameSchema,
        currentVersion: versionSchema,
        targetVersion: versionSchema
      })
    },
    ({ ecosystem, name, currentVersion, targetVersion }) =>
      run(() => comparePackageVersions({ ecosystem, name, currentVersion, targetVersion }))
  );

  return server;
}

/**
 * OpenAI Apps domain verification: OpenAI fetches the token from this path to
 * confirm control of the domain. The token is configured per deployment
 * (OPENAI_APPS_CHALLENGE_TOKEN) rather than committed.
 */
const OPENAI_CHALLENGE_PATH = "/.well-known/openai-apps-challenge";

/** Browser origins allowed to call /mcp (requests without Origin, e.g. server-side clients, are allowed). */
const TRUSTED_ORIGINS = new Set(["https://chatgpt.com", "https://chat.openai.com"]);

// Official MCP SDK stateless Fetch handler: no Agents SDK client/OAuth peers.
const mcpHandler = createMcpHandler(createServer, {
  maxRequestBodySize: MAX_REQUEST_BODY_BYTES
});

function rateLimitedResponse(): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32000, message: "Rate limit exceeded. Retry in a minute." }
    }),
    {
      status: 429,
      headers: { "content-type": "application/json", "retry-after": "60" }
    }
  );
}

async function isRateLimited(request: Request, env: Env | undefined): Promise<boolean> {
  if (!env?.MCP_RATE_LIMITER) return false;
  // Set by Cloudflare's edge; clients cannot override it.
  const key = request.headers.get("cf-connecting-ip") ?? "unknown";
  try {
    const { success } = await env.MCP_RATE_LIMITER.limit({ key });
    return !success;
  } catch {
    // Fail open: a limiter outage should not take the service down.
    return false;
  }
}

/** Host header must name the same host as the request URL (DNS-rebinding defence). */
function hasMatchingHost(request: Request): boolean {
  const host = request.headers.get("host");
  if (!host) return true;
  try {
    const requestUrl = new URL(request.url);
    const hostUrl = new URL(requestUrl.protocol + "//" + host);
    return requestUrl.hostname === hostUrl.hostname && requestUrl.port === hostUrl.port;
  } catch {
    return false;
  }
}

/** MCP Streamable HTTP servers must validate Origin to block cross-site browser calls. */
function hasTrustedOrigin(request: Request): boolean {
  const origin = request.headers.get("origin");
  return origin === null || TRUSTED_ORIGINS.has(origin);
}

/** ChatGPT checks reachability with an empty octet-stream POST before speaking MCP. */
function isEmptyConnectionProbe(request: Request): boolean {
  return (
    request.method === "POST" &&
    request.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase() ===
      "application/octet-stream" &&
    request.headers.get("content-length") === "0" &&
    request.headers.get("accept") === "*/*"
  );
}

function openAiChallengeResponse(request: Request, env: Env | undefined): Response {
  const token = env?.OPENAI_APPS_CHALLENGE_TOKEN?.trim();
  if (!token) {
    return new Response("Not Found", { status: 404 });
  }
  if (!hasMatchingHost(request)) {
    return new Response("Forbidden", { status: 403 });
  }
  if (request.method !== "GET") {
    return new Response("Method Not Allowed", { status: 405, headers: { allow: "GET" } });
  }
  return new Response(token, {
    status: 200,
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "cache-control": "no-store"
    }
  });
}

export default {
  async fetch(request: Request, env?: Env): Promise<Response> {
    const pathname = new URL(request.url).pathname;
    if (pathname === OPENAI_CHALLENGE_PATH) {
      return openAiChallengeResponse(request, env);
    }
    if (pathname !== "/mcp") {
      return new Response("Not Found", { status: 404 });
    }
    if (!hasMatchingHost(request) || !hasTrustedOrigin(request)) {
      return new Response("Forbidden", { status: 403 });
    }
    if (await isRateLimited(request, env)) {
      return rateLimitedResponse();
    }
    if (isEmptyConnectionProbe(request)) {
      return new Response(null, { status: 204 });
    }
    configureUpstreams(env);
    return mcpHandler.fetch(request);
  }
};
