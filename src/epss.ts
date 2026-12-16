import { createCache } from "./cache";
import { fetchJson } from "./http";
import type { EpssRecord } from "./types";

interface RawEpssResponse {
  data?: Array<{
    cve?: string;
    epss?: string;
    percentile?: string;
    date?: string;
  }>;
}

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/;
const CHUNK_SIZE = 100;
/** Bounds upstream fan-out per tool call; anything beyond is reported as omitted. */
export const MAX_EPSS_CVES = 300;

// EPSS scores are published once a day.
const epssCache = createCache<EpssRecord | null>(6 * 60 * 60 * 1000, 5_000);

export interface EpssLookup {
  records: Record<string, EpssRecord>;
  /** Valid CVE IDs that were not queried because of MAX_EPSS_CVES. */
  omitted: string[];
}

function parseProbability(value: string | undefined): number | null {
  if (value === undefined) return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 && parsed <= 1 ? parsed : null;
}

async function fetchChunk(cveIds: string[]): Promise<void> {
  const data = await fetchJson<RawEpssResponse>(
    "https://api.first.org/data/v1/epss?limit=" +
      CHUNK_SIZE +
      "&cve=" +
      encodeURIComponent(cveIds.join(",")),
    { label: "FIRST EPSS request" }
  );

  const found = new Map<string, EpssRecord>();
  for (const item of data.data ?? []) {
    const cve = item.cve?.toUpperCase();
    if (!cve || !CVE_PATTERN.test(cve)) continue;
    const probability = parseProbability(item.epss);
    const percentile = parseProbability(item.percentile);
    if (probability === null || percentile === null) continue;
    found.set(cve, {
      cve,
      probability,
      percentile,
      date: typeof item.date === "string" ? item.date.slice(0, 32) : null
    });
  }

  // CVEs absent from the response have no EPSS score; cache that too.
  for (const cve of cveIds) epssCache.set(cve, found.get(cve) ?? null);
}

export async function fetchEpss(cveIds: string[]): Promise<EpssLookup> {
  const unique = [...new Set(cveIds.map((value) => value.toUpperCase()))].filter(
    (value) => CVE_PATTERN.test(value)
  );
  const queried = unique.slice(0, MAX_EPSS_CVES);
  const omitted = unique.slice(MAX_EPSS_CVES);

  const missing = queried.filter((cve) => epssCache.get(cve) === undefined);
  const chunks: string[][] = [];
  for (let index = 0; index < missing.length; index += CHUNK_SIZE) {
    chunks.push(missing.slice(index, index + CHUNK_SIZE));
  }
  await Promise.all(chunks.map(fetchChunk));

  const records: Record<string, EpssRecord> = {};
  for (const cve of queried) {
    const record = epssCache.get(cve);
    if (record) records[cve] = record;
  }
  return { records, omitted };
}
