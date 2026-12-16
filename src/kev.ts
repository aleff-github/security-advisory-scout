import { createCache } from "./cache";
import { errorMessage, fetchJson } from "./http";
import type { KevRecord } from "./types";

interface RawKevCatalog {
  catalogVersion?: string;
  dateReleased?: string;
  vulnerabilities?: Array<{
    cveID?: string;
    vendorProject?: string;
    product?: string;
    vulnerabilityName?: string;
    dateAdded?: string;
    shortDescription?: string;
    requiredAction?: string;
    dueDate?: string;
    knownRansomwareCampaignUse?: string;
    notes?: string;
  }>;
}

interface KevIndex {
  source: string;
  catalogVersion: string | null;
  dateReleased: string | null;
  entries: Map<string, KevRecord>;
}

export interface KevLookup {
  source: string;
  catalogVersion: string | null;
  dateReleased: string | null;
  entries: Record<string, KevRecord>;
}

const KEV_SOURCES = [
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
  "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
];

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/;
// The catalog is ~2 MB and changes a few times a week: keep one parsed copy per isolate.
const KEV_TTL_MS = 3 * 60 * 60 * 1000;
const KEV_MAX_BYTES = 16 * 1024 * 1024;
const kevCache = createCache<KevIndex>(KEV_TTL_MS, 1);

function text(value: unknown, limit: number): string | null {
  if (typeof value !== "string" || value.length === 0) return null;
  return value.length <= limit ? value : value.slice(0, limit) + "…";
}

function buildIndex(source: string, catalog: RawKevCatalog): KevIndex {
  if (!Array.isArray(catalog.vulnerabilities)) {
    throw new Error("unexpected catalog format");
  }

  const entries = new Map<string, KevRecord>();
  for (const item of catalog.vulnerabilities) {
    const id = typeof item.cveID === "string" ? item.cveID.trim().toUpperCase() : "";
    if (!CVE_PATTERN.test(id)) continue;
    entries.set(id, {
      cveId: id,
      vendorProject: text(item.vendorProject, 200),
      product: text(item.product, 200),
      vulnerabilityName: text(item.vulnerabilityName, 300),
      dateAdded: text(item.dateAdded, 32),
      shortDescription: text(item.shortDescription, 1000),
      requiredAction: text(item.requiredAction, 1000),
      dueDate: text(item.dueDate, 32),
      knownRansomwareCampaignUse: text(item.knownRansomwareCampaignUse, 50),
      notes: text(item.notes, 1000)
    });
  }

  return {
    source,
    catalogVersion: text(catalog.catalogVersion, 50),
    dateReleased: text(catalog.dateReleased, 50),
    entries
  };
}

async function loadKevIndex(): Promise<KevIndex> {
  const failures: string[] = [];

  for (const source of KEV_SOURCES) {
    try {
      // No retries: the second source is the fallback.
      const catalog = await fetchJson<RawKevCatalog>(source, {
        label: "CISA KEV",
        timeoutMs: 15_000,
        maxBytes: KEV_MAX_BYTES,
        retries: 0
      });
      return buildIndex(source, catalog);
    } catch (error) {
      failures.push(
        errorMessage(error).replace(/^CISA KEV failed with /, "").replace(/\.$/, "") +
          " (" + new URL(source).host + ")"
      );
    }
  }

  throw new Error("CISA KEV sources were unavailable: " + failures.join("; "));
}

export async function lookupKevEntries(cveIds: string[]): Promise<KevLookup> {
  const wanted = new Set(
    cveIds.map((value) => value.toUpperCase()).filter((value) => CVE_PATTERN.test(value))
  );

  if (wanted.size === 0) {
    return { source: KEV_SOURCES[0], catalogVersion: null, dateReleased: null, entries: {} };
  }

  const index = await kevCache.getOrLoad("catalog", loadKevIndex);
  const entries: Record<string, KevRecord> = {};
  for (const id of wanted) {
    const entry = index.entries.get(id);
    if (entry) entries[id] = entry;
  }

  return {
    source: index.source,
    catalogVersion: index.catalogVersion,
    dateReleased: index.dateReleased,
    entries
  };
}
