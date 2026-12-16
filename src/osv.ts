import { createCache } from "./cache";
import { scoreCvss3Vector } from "./cvss";
import { fetchJson } from "./http";
import type {
  AdvisoryAffectedPackage,
  AdvisoryRange,
  AdvisoryRecord,
  SupportedEcosystem
} from "./types";

interface RawOsvVulnerability {
  id?: string;
  aliases?: string[];
  related?: string[];
  upstream?: string[];
  summary?: string;
  details?: string;
  published?: string;
  modified?: string;
  withdrawn?: string;
  severity?: Array<{ type?: string; score?: string }>;
  references?: Array<{ type?: string; url?: string }>;
  database_specific?: unknown;
  affected?: Array<{
    package?: {
      ecosystem?: string;
      name?: string;
      purl?: string;
    };
    ranges?: Array<{
      type?: string;
      repo?: string;
      events?: Array<{
        introduced?: string;
        fixed?: string;
        last_affected?: string;
        limit?: string;
      }>;
    }>;
    versions?: string[];
  }>;
}

interface RawOsvQueryResponse {
  vulns?: RawOsvVulnerability[];
  next_page_token?: string;
}

interface RawOsvBatchResponse {
  results?: Array<{
    vulns?: Array<{ id?: string }>;
    next_page_token?: string;
  }>;
}

export interface PackageQuery {
  ecosystem: SupportedEcosystem;
  name: string;
  version: string;
}

export interface PackageIdResult {
  /** Every OSV record ID returned for the query, up to MAX_IDS_PER_QUERY. */
  ids: string[];
  /** False when pagination or the ID cap stopped before OSV's last page. */
  complete: boolean;
}

const OSV_BASE = "https://api.osv.dev/v1";
const MAX_ADVISORIES = 20;
const MAX_ALIASES = 20;
const MAX_RELATED = 20;
const MAX_CWES = 10;
const MAX_AFFECTED_PACKAGES = 5;
const MAX_RANGES_PER_PACKAGE = 3;
const MAX_RANGE_EVENTS = 10;
const MAX_VERSIONS_PER_PACKAGE = 50;
const MAX_SEVERITY_ENTRIES = 5;
const MAX_REFERENCES = 10;
const MAX_QUERY_PAGES = 10;
const MAX_BATCH_ROUNDS = 10;
export const MAX_BATCH_QUERIES = 50;
export const MAX_IDS_PER_QUERY = 5_000;

const OSV_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;

const advisoryCache = createCache<AdvisoryRecord>(60 * 60 * 1000, 500);
const queryCache = createCache<{ advisories: AdvisoryRecord[]; truncated: boolean }>(
  30 * 60 * 1000,
  100
);
const idCache = createCache<PackageIdResult>(30 * 60 * 1000, 500);

function compactText(
  value: unknown,
  limit: number
): string | null {
  if (typeof value !== "string" || value.length === 0) return null;
  return value.length <= limit ? value : value.slice(0, limit) + "…";
}

function compactList(values: unknown, maxItems: number, maxLength = 200): string[] {
  if (!Array.isArray(values)) return [];
  const output = new Set<string>();
  for (const value of values) {
    const text = compactText(value, maxLength);
    if (text) output.add(text);
    if (output.size >= maxItems) break;
  }
  return [...output];
}

function normalizeRange(
  raw: NonNullable<NonNullable<RawOsvVulnerability["affected"]>[number]["ranges"]>[number]
): AdvisoryRange {
  return {
    type: compactText(raw.type, 100) ?? "UNKNOWN",
    repo: compactText(raw.repo, 500),
    events: (raw.events ?? []).slice(0, MAX_RANGE_EVENTS).map((event) => ({
      introduced: compactText(event.introduced, 200) ?? undefined,
      fixed: compactText(event.fixed, 200) ?? undefined,
      lastAffected: compactText(event.last_affected, 200) ?? undefined,
      limit: compactText(event.limit, 200) ?? undefined
    }))
  };
}

function normalizeAffected(
  raw: NonNullable<RawOsvVulnerability["affected"]>[number]
): AdvisoryAffectedPackage {
  return {
    ecosystem: compactText(raw.package?.ecosystem, 100),
    name: compactText(raw.package?.name, 300),
    purl: compactText(raw.package?.purl, 500),
    ranges: (raw.ranges ?? []).slice(0, MAX_RANGES_PER_PACKAGE).map(normalizeRange),
    versions: compactList(raw.versions, MAX_VERSIONS_PER_PACKAGE)
  };
}

function databaseSpecific(raw: unknown): { severity: string | null; cweIds: string[] } {
  if (!raw || typeof raw !== "object") return { severity: null, cweIds: [] };
  const record = raw as Record<string, unknown>;
  return {
    severity: compactText(record.severity, 50),
    cweIds: compactList(record.cwe_ids, MAX_CWES, 50).filter((id) => /^CWE-\d{1,6}$/.test(id))
  };
}

export function normalizeOsvAdvisory(
  raw: RawOsvVulnerability
): AdvisoryRecord | null {
  const id = compactText(raw.id, 100);
  if (!id) return null;
  const dbSpecific = databaseSpecific(raw.database_specific);

  return {
    id,
    aliases: compactList(raw.aliases, MAX_ALIASES),
    summary: compactText(raw.summary, 500),
    details: compactText(raw.details, 3000),
    published: compactText(raw.published, 50),
    modified: compactText(raw.modified, 50),
    withdrawn: compactText(raw.withdrawn, 50),
    related: compactList(raw.related, MAX_RELATED),
    upstream: compactList(raw.upstream, MAX_RELATED),
    databaseSeverity: dbSpecific.severity,
    cweIds: dbSpecific.cweIds,
    severity: (raw.severity ?? []).slice(0, MAX_SEVERITY_ENTRIES).map((entry) => {
      const score = compactText(entry.score, 500);
      const computed =
        score && /^CVSS:3\.[01]\//.test(score) ? scoreCvss3Vector(score) : null;
      return {
        type: compactText(entry.type, 100),
        score,
        baseScore: computed?.baseScore ?? null,
        baseSeverity: computed?.baseSeverity ?? null
      };
    }),
    references: (raw.references ?? [])
      .filter((entry): entry is { type?: string; url: string } =>
        typeof entry.url === "string" && entry.url.length > 0
      )
      .slice(0, MAX_REFERENCES)
      .map((entry) => ({
        type: compactText(entry.type, 100),
        url: compactText(entry.url, 1000) ?? ""
      })),
    affected: (raw.affected ?? [])
      .slice(0, MAX_AFFECTED_PACKAGES)
      .map(normalizeAffected)
  };
}

export async function fetchOsvAdvisory(
  advisoryId: string
): Promise<AdvisoryRecord | null> {
  const cached = advisoryCache.get(advisoryId);
  if (cached) return cached;

  const raw = await fetchJson<RawOsvVulnerability>(
    OSV_BASE + "/vulns/" + encodeURIComponent(advisoryId),
    { label: "OSV advisory request", allowNotFound: true, maxBytes: 4 * 1024 * 1024 }
  );
  const advisory = raw ? normalizeOsvAdvisory(raw) : null;
  // Not-found is not cached: a newly published record should appear promptly.
  if (advisory) advisoryCache.set(advisoryId, advisory);
  return advisory;
}

function queryKey(query: PackageQuery): string {
  return JSON.stringify([query.ecosystem, query.name, query.version]);
}

async function runPackageQuery(
  input: PackageQuery,
  maxAdvisories: number
): Promise<{ advisories: AdvisoryRecord[]; truncated: boolean }> {
  const advisories: AdvisoryRecord[] = [];
  let pageToken: string | undefined;

  for (let page = 0; page < MAX_QUERY_PAGES; page += 1) {
    const data = await fetchJson<RawOsvQueryResponse>(OSV_BASE + "/query", {
      label: "OSV package query",
      method: "POST",
      maxBytes: 16 * 1024 * 1024,
      timeoutMs: 15_000,
      body: {
        version: input.version,
        package: { name: input.name, ecosystem: input.ecosystem },
        ...(pageToken ? { page_token: pageToken } : {})
      }
    });
    const pageVulnerabilities = data.vulns ?? [];

    for (let index = 0; index < pageVulnerabilities.length; index += 1) {
      const advisory = normalizeOsvAdvisory(pageVulnerabilities[index]);
      if (!advisory) continue;

      advisories.push(advisory);

      if (advisories.length >= maxAdvisories) {
        return {
          advisories,
          truncated:
            index < pageVulnerabilities.length - 1 ||
            Boolean(data.next_page_token)
        };
      }
    }

    pageToken = typeof data.next_page_token === "string" ? data.next_page_token : undefined;
    if (!pageToken) return { advisories, truncated: false };
  }

  return { advisories, truncated: true };
}

/** Full OSV records for one package version, capped at `maxAdvisories` (≤ 20). */
export async function queryPackageVersion(input: PackageQuery & {
  maxAdvisories?: number;
}): Promise<{ advisories: AdvisoryRecord[]; truncated: boolean }> {
  const maxAdvisories = Math.min(
    Math.max(Math.trunc(input.maxAdvisories ?? MAX_ADVISORIES), 1),
    MAX_ADVISORIES
  );
  return queryCache.getOrLoad(queryKey(input) + "#" + maxAdvisories, () =>
    runPackageQuery(input, maxAdvisories)
  );
}

/**
 * Complete OSV record ID sets for up to MAX_BATCH_QUERIES package versions
 * through /v1/querybatch, which returns IDs only and therefore lets a whole
 * result set be read cheaply (needed for exact version comparisons).
 */
export async function queryPackageIds(
  queries: PackageQuery[]
): Promise<PackageIdResult[]> {
  if (queries.length > MAX_BATCH_QUERIES) {
    throw new Error("At most " + MAX_BATCH_QUERIES + " package queries are supported per call.");
  }

  const keys = queries.map(queryKey);
  const results: Array<PackageIdResult | undefined> = keys.map((key) => idCache.get(key));
  const state = new Map<number, { ids: Set<string>; token?: string }>();
  results.forEach((cached, index) => {
    if (!cached) state.set(index, { ids: new Set() });
  });

  let pending = [...state.keys()];
  for (let round = 0; round < MAX_BATCH_ROUNDS && pending.length > 0; round += 1) {
    const data = await fetchJson<RawOsvBatchResponse>(OSV_BASE + "/querybatch", {
      label: "OSV batch query",
      method: "POST",
      maxBytes: 8 * 1024 * 1024,
      timeoutMs: 15_000,
      body: {
        queries: pending.map((index) => {
          const query = queries[index];
          const token = state.get(index)?.token;
          return {
            version: query.version,
            package: { name: query.name, ecosystem: query.ecosystem },
            ...(token ? { page_token: token } : {})
          };
        })
      }
    });

    const batch = data.results ?? [];
    if (batch.length !== pending.length) {
      throw new Error("OSV batch query returned an unexpected number of results.");
    }

    const nextPending: number[] = [];
    pending.forEach((queryIndex, position) => {
      const entry = state.get(queryIndex)!;
      const result = batch[position];
      for (const vuln of result.vulns ?? []) {
        if (typeof vuln.id === "string" && OSV_ID_PATTERN.test(vuln.id)) {
          entry.ids.add(vuln.id);
        }
      }
      entry.token =
        typeof result.next_page_token === "string" ? result.next_page_token : undefined;
      if (entry.token && entry.ids.size < MAX_IDS_PER_QUERY) nextPending.push(queryIndex);
    });
    pending = nextPending;
  }

  for (const [index, entry] of state) {
    const ids = [...entry.ids].sort().slice(0, MAX_IDS_PER_QUERY);
    const result: PackageIdResult = {
      ids,
      complete: !entry.token && entry.ids.size <= MAX_IDS_PER_QUERY
    };
    results[index] = result;
    // Only complete results are cached, so a partial read is retried next time.
    if (result.complete) idCache.set(keys[index], result);
  }

  return results as PackageIdResult[];
}

function ecosystemBase(ecosystem: string): string {
  return ecosystem.split(":")[0].trim().toLowerCase();
}

/**
 * Registry-specific package-name canonicalization so that records returned by
 * OSV (which normalizes names server-side) are matched to the user's input.
 */
export function packageNameKey(ecosystem: string, name: string): string {
  const trimmed = name.trim();
  switch (ecosystemBase(ecosystem)) {
    case "pypi":
      // PEP 503 normalization.
      return trimmed.toLowerCase().replace(/[-_.]+/g, "-");
    case "crates.io":
      return trimmed.toLowerCase().replace(/_/g, "-");
    case "go":
      // Go module paths are case-sensitive.
      return trimmed;
    default:
      return trimmed.toLowerCase();
  }
}

function matchingRanges(
  advisory: AdvisoryRecord,
  ecosystem?: string,
  packageName?: string,
  includePackageless = false
): AdvisoryRange[] {
  const wantedEcosystem = ecosystem ? ecosystemBase(ecosystem) : undefined;
  const wantedName =
    ecosystem && packageName ? packageNameKey(ecosystem, packageName) : undefined;

  return advisory.affected.flatMap((affected) => {
    // Repository-level (GIT) entries often carry no package at all.
    if (includePackageless && !affected.ecosystem && !affected.name) {
      return affected.ranges;
    }
    if (wantedEcosystem && ecosystemBase(affected.ecosystem ?? "") !== wantedEcosystem) {
      return [];
    }
    if (wantedName && packageNameKey(affected.ecosystem ?? "", affected.name ?? "") !== wantedName) {
      return [];
    }
    return affected.ranges;
  });
}

/** Fixed package versions (ECOSYSTEM/SEMVER ranges) for the selected package. */
export function fixedVersions(
  advisory: AdvisoryRecord,
  ecosystem?: string,
  packageName?: string
): string[] {
  const values = matchingRanges(advisory, ecosystem, packageName)
    .filter((range) => range.type === "ECOSYSTEM" || range.type === "SEMVER")
    .flatMap((range) => range.events.map((event) => event.fixed))
    .filter((value): value is string => typeof value === "string");
  return [...new Set(values)];
}

/** Fixing commits from GIT ranges; these are commit hashes, not package versions. */
export function fixedCommits(
  advisory: AdvisoryRecord,
  ecosystem?: string,
  packageName?: string
): Array<{ repo: string | null; commit: string }> {
  const seen = new Set<string>();
  const output: Array<{ repo: string | null; commit: string }> = [];
  for (const range of matchingRanges(advisory, ecosystem, packageName, true)) {
    if (range.type !== "GIT") continue;
    for (const event of range.events) {
      if (!event.fixed) continue;
      const key = (range.repo ?? "") + "@" + event.fixed;
      if (seen.has(key)) continue;
      seen.add(key);
      output.push({ repo: range.repo, commit: event.fixed });
    }
  }
  return output;
}
