import { createCache } from "./cache";
import { getNvdApiKey } from "./config";
import { fetchJson } from "./http";
import type {
  NvdCpeMatch,
  NvdCveRecord,
  NvdCvss
} from "./types";

interface RawNvdResponse {
  totalResults?: number;
  vulnerabilities?: Array<{
    cve?: RawNvdCve;
  }>;
}

interface RawNvdCve {
  id?: string;
  sourceIdentifier?: string;
  published?: string;
  lastModified?: string;
  vulnStatus?: string;
  descriptions?: Array<{ lang?: string; value?: string }>;
  metrics?: Record<string, Array<{
    source?: string;
    type?: string;
    cvssData?: {
      version?: string;
      vectorString?: string;
      baseScore?: number;
      baseSeverity?: string;
    };
    baseSeverity?: string;
  }>>;
  weaknesses?: Array<{
    description?: Array<{ lang?: string; value?: string }>;
  }>;
  references?: Array<{
    url?: string;
    source?: string;
    tags?: string[];
  }>;
  configurations?: Array<{
    nodes?: RawNvdNode[];
  }>;
}

interface RawNvdNode {
  cpeMatch?: Array<{
    vulnerable?: boolean;
    criteria?: string;
    versionStartIncluding?: string;
    versionStartExcluding?: string;
    versionEndIncluding?: string;
    versionEndExcluding?: string;
  }>;
  nodes?: RawNvdNode[];
}

interface NormalizeNvdOptions {
  includeCpeMatches?: boolean;
  referenceLimit?: number;
}

const MAX_DESCRIPTION_LENGTH = 4000;

function englishDescription(cve: RawNvdCve): string | null {
  const value = cve.descriptions?.find((entry) => entry.lang === "en")?.value ??
    cve.descriptions?.[0]?.value;
  if (typeof value !== "string" || value.length === 0) return null;
  return value.length <= MAX_DESCRIPTION_LENGTH
    ? value
    : value.slice(0, MAX_DESCRIPTION_LENGTH) + "…";
}

function cvssMetrics(cve: RawNvdCve): NvdCvss[] {
  const output: NvdCvss[] = [];

  for (const entries of Object.values(cve.metrics ?? {})) {
    for (const entry of entries ?? []) {
      output.push({
        version: entry.cvssData?.version ?? null,
        baseScore: entry.cvssData?.baseScore ?? null,
        baseSeverity:
          entry.cvssData?.baseSeverity ?? entry.baseSeverity ?? null,
        vectorString: entry.cvssData?.vectorString ?? null,
        source: entry.source ?? null,
        type: entry.type ?? null
      });
    }
  }

  return output
    .sort((a, b) => {
      const aPrimary = a.type === "Primary" ? 1 : 0;
      const bPrimary = b.type === "Primary" ? 1 : 0;
      return bPrimary - aPrimary;
    })
    .slice(0, 8);
}

function collectCpeMatches(nodes: RawNvdNode[] | undefined): NvdCpeMatch[] {
  const output: NvdCpeMatch[] = [];

  const visit = (node: RawNvdNode) => {
    for (const match of node.cpeMatch ?? []) {
      output.push({
        criteria: match.criteria ?? null,
        vulnerable:
          typeof match.vulnerable === "boolean" ? match.vulnerable : null,
        versionStartIncluding: match.versionStartIncluding ?? null,
        versionStartExcluding: match.versionStartExcluding ?? null,
        versionEndIncluding: match.versionEndIncluding ?? null,
        versionEndExcluding: match.versionEndExcluding ?? null
      });
    }
    for (const child of node.nodes ?? []) visit(child);
  };

  for (const node of nodes ?? []) visit(node);
  return output.slice(0, 100);
}

function normalizeNvdCve(
  cve: RawNvdCve,
  options: NormalizeNvdOptions = {}
): NvdCveRecord | null {
  if (!cve.id) return null;

  const referenceLimit = Math.min(
    Math.max(options.referenceLimit ?? 20, 0),
    20
  );

  const weaknesses = (cve.weaknesses ?? [])
    .flatMap((weakness) => weakness.description ?? [])
    .filter((entry) => entry.lang === "en" && typeof entry.value === "string")
    .map((entry) => entry.value as string);

  return {
    id: cve.id,
    sourceIdentifier: cve.sourceIdentifier ?? null,
    published: cve.published ?? null,
    lastModified: cve.lastModified ?? null,
    vulnStatus: cve.vulnStatus ?? null,
    description: englishDescription(cve),
    cvss: cvssMetrics(cve),
    weaknesses: [...new Set(weaknesses)].slice(0, 20),
    references: (cve.references ?? [])
      .filter((entry): entry is { url: string; source?: string; tags?: string[] } =>
        typeof entry.url === "string" && entry.url.length > 0
      )
      .slice(0, referenceLimit)
      .map((entry) => ({
        url: entry.url,
        source: entry.source ?? null,
        tags: entry.tags ?? []
      })),
    cpeMatches: options.includeCpeMatches === false
      ? []
      : (cve.configurations ?? [])
          .flatMap((configuration) => collectCpeMatches(configuration.nodes))
          .slice(0, 100)
  };
}

const NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const MAX_SEARCH_RESULTS = 20;

const cveCache = createCache<NvdCveRecord | null>(60 * 60 * 1000, 1_000);
const searchCache = createCache<RawNvdResponse>(30 * 60 * 1000, 200);

export const NVD_SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"] as const;
export type NvdSeverity = (typeof NVD_SEVERITIES)[number];

function nvdRequest(query: string): Promise<RawNvdResponse> {
  const apiKey = getNvdApiKey();
  return fetchJson<RawNvdResponse>(NVD_BASE + "?" + query, {
    label: "NVD request",
    timeoutMs: 10_000,
    maxBytes: 8 * 1024 * 1024,
    // NVD rate limits per IP; Cloudflare egress IPs are shared, so retry once.
    retries: 1,
    headers: apiKey ? { apiKey } : undefined
  });
}

export async function fetchNvdCve(
  cveId: string
): Promise<NvdCveRecord | null> {
  const id = cveId.toUpperCase();
  return cveCache.getOrLoad(id, async () => {
    const data = await nvdRequest("cveId=" + encodeURIComponent(id));
    const cve = data.vulnerabilities?.[0]?.cve;
    return cve ? normalizeNvdCve(cve) : null;
  });
}

export interface NvdSearchOptions {
  limit?: number;
  /** Exclude CVEs NVD marks as Rejected (default true). */
  noRejected?: boolean;
  /** Only CVEs listed in CISA KEV. */
  hasKev?: boolean;
  /** Filter on CVSS v3 base severity. */
  cvssV3Severity?: NvdSeverity;
}

export interface NvdSearchResult {
  totalResults: number;
  results: NvdCveRecord[];
}

function searchQuery(
  query: string,
  options: NvdSearchOptions,
  resultsPerPage: number,
  startIndex: number
): string {
  const params = [
    "keywordSearch=" + encodeURIComponent(query),
    "resultsPerPage=" + resultsPerPage,
    "startIndex=" + startIndex
  ];
  if (options.noRejected !== false) params.push("noRejected");
  if (options.hasKev) params.push("hasKev");
  if (options.cvssV3Severity) {
    params.push("cvssV3Severity=" + options.cvssV3Severity);
  }
  return params.join("&");
}

function cachedSearch(queryString: string): Promise<RawNvdResponse> {
  return searchCache.getOrLoad(queryString, () => nvdRequest(queryString));
}

/**
 * Keyword search returning the most recently published matches first.
 * NVD orders results by publication date ascending and has no sort
 * parameter, so when there are more matches than `limit` a second request
 * reads the last page of the result window.
 */
export async function searchNvd(
  query: string,
  options: NvdSearchOptions = {}
): Promise<NvdSearchResult> {
  const limit = Math.min(Math.max(Math.trunc(options.limit ?? 10), 1), MAX_SEARCH_RESULTS);

  let data = await cachedSearch(searchQuery(query, options, limit, 0));
  const reportedTotal = data.totalResults;
  const totalResults =
    typeof reportedTotal === "number" && Number.isFinite(reportedTotal) && reportedTotal >= 0
      ? Math.trunc(reportedTotal)
      : (data.vulnerabilities ?? []).length;

  if (totalResults > limit) {
    data = await cachedSearch(searchQuery(query, options, limit, totalResults - limit));
  }

  const results = (data.vulnerabilities ?? [])
    .map((item) =>
      item.cve
        ? normalizeNvdCve(item.cve, { includeCpeMatches: false, referenceLimit: 8 })
        : null
    )
    .filter((item): item is NvdCveRecord => item !== null)
    .sort((a, b) => (b.published ?? "").localeCompare(a.published ?? ""))
    .slice(0, limit);

  return { totalResults, results };
}
