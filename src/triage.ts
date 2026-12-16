import { fetchEpss } from "./epss";
import { errorMessage, mapSettled } from "./http";
import { lookupKevEntries } from "./kev";
import { fetchNvdCve, searchNvd, type NvdSearchOptions } from "./nvd";
import {
  fetchOsvAdvisory,
  fixedCommits,
  fixedVersions,
  queryPackageIds,
  queryPackageVersion,
  type PackageQuery
} from "./osv";
import type {
  AdvisoryRecord,
  CveEvidence,
  EnrichedAdvisory,
  NvdCveRecord,
  SupportedEcosystem
} from "./types";

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/;
/** NVD is the most rate-limited upstream: bound per-call lookups. */
const MAX_NVD_LOOKUPS = 3;
/** Full OSV records fetched per comparison (Workers subrequest budget). */
const COMPARISON_DETAIL_BUDGET = 12;
const MAX_LISTED_IDS = 500;
const MAX_BATCH_LISTED_IDS = 100;
const MAX_ADDITIONAL_IDS = 200;
const OSV_DETAIL_CONCURRENCY = 6;

export function normalizeAdvisoryId(advisoryId: string): string {
  const trimmed = advisoryId.trim();

  if (/^cve-\d{4}-\d{4,}$/i.test(trimmed)) {
    return trimmed.toUpperCase();
  }

  const ghsaMatch = /^ghsa-(.+)$/i.exec(trimmed);
  if (ghsaMatch) {
    return "GHSA-" + ghsaMatch[1].toLowerCase();
  }

  const osvMatch = /^osv-(.+)$/i.exec(trimmed);
  if (osvMatch) {
    return "OSV-" + osvMatch[1];
  }

  return trimmed;
}

export function extractCveIds(advisory: AdvisoryRecord): string[] {
  return [...new Set([advisory.id, ...advisory.aliases]
    .map((value) => value.toUpperCase())
    .filter((value) => CVE_PATTERN.test(value)))];
}

export function advisoryRecordKey(advisory: AdvisoryRecord): string {
  return advisory.id;
}

function dedupeAdvisoriesById(
  advisories: AdvisoryRecord[]
): AdvisoryRecord[] {
  const seen = new Set<string>();
  const output: AdvisoryRecord[] = [];

  for (const advisory of advisories) {
    const key = advisoryRecordKey(advisory);
    if (seen.has(key)) continue;
    seen.add(key);
    output.push(advisory);
  }

  return output;
}

export interface IdSetComparison {
  resolved: string[];
  persisting: string[];
  introduced: string[];
}

export function compareIdSets(
  currentIds: Iterable<string>,
  targetIds: Iterable<string>
): IdSetComparison {
  const currentKeys = new Set(currentIds);
  const targetKeys = new Set(targetIds);

  return {
    resolved: [...currentKeys].filter((key) => !targetKeys.has(key)).sort(),
    persisting: [...currentKeys].filter((key) => targetKeys.has(key)).sort(),
    introduced: [...targetKeys].filter((key) => !currentKeys.has(key)).sort()
  };
}

export function compareAdvisorySets(
  current: AdvisoryRecord[],
  target: AdvisoryRecord[]
): IdSetComparison {
  return compareIdSets(current.map(advisoryRecordKey), target.map(advisoryRecordKey));
}

interface KevCatalogInfo {
  source: string;
  catalogVersion: string | null;
  dateReleased: string | null;
}

interface CveEnrichment {
  evidence: (cveId: string) => CveEvidence;
  kevCatalog: KevCatalogInfo | null;
  evidenceErrors: string[];
  evidenceNotes: string[];
}

/** EPSS and KEV lookups for a CVE set; upstream failures become evidenceErrors, never negatives. */
async function enrichCves(cveIds: string[]): Promise<CveEnrichment> {
  const unique = [...new Set(cveIds)];
  if (unique.length === 0) {
    return {
      evidence: (cveId) => ({ cveId, epss: null, kev: null }),
      kevCatalog: null,
      evidenceErrors: [],
      evidenceNotes: []
    };
  }

  const [epssResult, kevResult] = await Promise.allSettled([
    fetchEpss(unique),
    lookupKevEntries(unique)
  ]);

  const evidenceErrors: string[] = [];
  const evidenceNotes: string[] = [];
  const epss = epssResult.status === "fulfilled" ? epssResult.value.records : {};
  const kev = kevResult.status === "fulfilled" ? kevResult.value : null;

  if (epssResult.status === "rejected") {
    evidenceErrors.push("FIRST EPSS: " + errorMessage(epssResult.reason));
  } else if (epssResult.value.omitted.length > 0) {
    evidenceNotes.push(
      "FIRST EPSS: " + epssResult.value.omitted.length +
        " CVE identifiers were not queried because of the per-call limit; their EPSS value is unknown, not absent."
    );
  }
  if (kevResult.status === "rejected") {
    evidenceErrors.push("CISA KEV: " + errorMessage(kevResult.reason));
  }

  return {
    evidence: (cveId) => ({
      cveId,
      epss: epss[cveId] ?? null,
      kev: kev?.entries[cveId] ?? null
    }),
    kevCatalog: kev
      ? { source: kev.source, catalogVersion: kev.catalogVersion, dateReleased: kev.dateReleased }
      : null,
    evidenceErrors,
    evidenceNotes
  };
}

function attachEvidence(
  advisories: AdvisoryRecord[],
  enrichment: CveEnrichment
): EnrichedAdvisory[] {
  return advisories.map((advisory) => ({
    ...advisory,
    cveEvidence: extractCveIds(advisory).map(enrichment.evidence)
  }));
}

export async function searchAdvisories(
  query: string,
  limitOrOptions: number | NvdSearchOptions = {}
) {
  const options: NvdSearchOptions =
    typeof limitOrOptions === "number" ? { limit: limitOrOptions } : limitOrOptions;
  const search = await searchNvd(query, options);

  return {
    query,
    source: "NVD CVE API 2.0",
    filters: {
      excludeRejected: options.noRejected !== false,
      kevOnly: Boolean(options.hasKev),
      cvssV3Severity: options.cvssV3Severity ?? null
    },
    order: "most recently published first",
    totalResults: search.totalResults,
    returned: search.results.length,
    interpretation:
      "Keyword matches are advisory candidates only and do not prove applicability to a supplied product version." +
      (search.totalResults > search.results.length
        ? " Only the most recently published matches are returned; refine the query or filters to see others."
        : ""),
    results: search.results
  };
}

export async function triageAdvisory(advisoryId: string) {
  const normalized = normalizeAdvisoryId(advisoryId);
  const isCve = CVE_PATTERN.test(normalized);
  const evidenceErrors: string[] = [];
  const evidenceNotes: string[] = [];

  // For a CVE query the NVD lookup does not depend on OSV: start it now.
  const nvdPrefetch = isCve ? fetchNvdCve(normalized) : undefined;
  nvdPrefetch?.catch(() => undefined);

  let osv: AdvisoryRecord | null = null;
  let osvFailed = false;
  try {
    osv = await fetchOsvAdvisory(normalized);
  } catch (error) {
    osvFailed = true;
    evidenceErrors.push("OSV: " + errorMessage(error));
  }

  const cveIds = [...new Set([
    ...(isCve ? [normalized] : []),
    ...(osv ? extractCveIds(osv) : [])
  ])];
  const nvdIds = cveIds.slice(0, MAX_NVD_LOOKUPS);
  if (cveIds.length > nvdIds.length) {
    evidenceNotes.push(
      "NVD: looked up " + nvdIds.length + " of " + cveIds.length +
        " CVE aliases (" + cveIds.slice(nvdIds.length).join(", ") +
        " not queried); triage those individually if needed."
    );
  }

  const [enrichment, nvdResults] = await Promise.all([
    enrichCves(cveIds),
    mapSettled(nvdIds, MAX_NVD_LOOKUPS, (cveId) =>
      cveId === normalized && nvdPrefetch ? nvdPrefetch : fetchNvdCve(cveId)
    )
  ]);

  const nvd: Array<{ cveId: string; record: NvdCveRecord | null }> = [];
  nvdResults.forEach((result, index) => {
    if (result.status === "fulfilled") {
      nvd.push({ cveId: nvdIds[index], record: result.value });
    } else {
      evidenceErrors.push("NVD " + nvdIds[index] + ": " + errorMessage(result.reason));
    }
  });
  evidenceErrors.push(...enrichment.evidenceErrors);
  evidenceNotes.push(...enrichment.evidenceNotes);

  return {
    queryId: normalized,
    foundInOsv: Boolean(osv),
    osvRecordStatus: osvFailed
      ? "unavailable"
      : !osv
        ? "not-found"
        : osv.withdrawn
          ? "withdrawn"
          : "active-or-not-marked-withdrawn",
    osv: osv ? attachEvidence([osv], enrichment)[0] : null,
    nvd,
    cveEvidence: osv ? [] : cveIds.map(enrichment.evidence),
    kevCatalog: enrichment.kevCatalog,
    evidenceErrors,
    evidenceNotes,
    interpretation: {
      kev:
        "CISA KEV presence is evidence of known exploitation for the listed CVE. Absence from KEV is not proof that exploitation has never occurred.",
      epss:
        "EPSS is exploitation-probability context, not a severity score or proof of exploitation.",
      cvss:
        "CVSS describes severity characteristics and should not be treated as exploitation likelihood.",
      osvWithdrawal:
        "OSV direct lookups can return withdrawn records. A withdrawn timestamp must be surfaced and the record must not be presented as a current advisory without qualification.",
      osvUnavailable:
        "osvRecordStatus 'unavailable' means the OSV lookup failed; it is not evidence that the record does not exist."
    }
  };
}

function withRemediation(
  advisories: EnrichedAdvisory[],
  ecosystem: string,
  name: string
) {
  return advisories.map((advisory) => ({
    ...advisory,
    fixedVersions: fixedVersions(advisory, ecosystem, name),
    fixedCommits: fixedCommits(advisory, ecosystem, name)
  }));
}

export async function checkPackageVersion(input: {
  ecosystem: SupportedEcosystem;
  name: string;
  version: string;
  maxAdvisories: number;
}) {
  const result = await queryPackageVersion(input);
  const unique = dedupeAdvisoriesById(result.advisories);
  const query: PackageQuery = { ecosystem: input.ecosystem, name: input.name, version: input.version };

  // When the detailed list is capped, read the complete ID set (IDs only) so
  // the true number of matching records is still reported.
  const [enrichment, idResult] = await Promise.all([
    enrichCves(unique.flatMap(extractCveIds)),
    result.truncated
      ? queryPackageIds([query]).then(
          ([ids]) => ({ ok: true as const, ids }),
          (error: unknown) => ({ ok: false as const, error })
        )
      : null
  ]);

  const evidenceErrors = [...enrichment.evidenceErrors];
  let totalAdvisoryCount: number | null = unique.length;
  let totalCountComplete = !result.truncated;
  let additionalAdvisoryIds: string[] = [];
  let additionalAdvisoryIdsTruncated = false;

  if (idResult?.ok) {
    const detailed = new Set(unique.map(advisoryRecordKey));
    const additional = idResult.ids.ids.filter((id) => !detailed.has(id));
    totalAdvisoryCount = detailed.size + additional.length;
    totalCountComplete = idResult.ids.complete;
    additionalAdvisoryIds = additional.slice(0, MAX_ADDITIONAL_IDS);
    additionalAdvisoryIdsTruncated = additional.length > MAX_ADDITIONAL_IDS;
  } else if (idResult && !idResult.ok) {
    totalAdvisoryCount = null;
    evidenceErrors.push("OSV (complete ID list): " + errorMessage(idResult.error));
  }

  return {
    package: query,
    matchingSemantics:
      "OSV package/version query. The supplied version is explicit, but OSV documents fuzzy matching against upstream versions.",
    status:
      unique.length > 0
        ? "known-advisories-returned"
        : "no-known-advisories-returned",
    advisoryCount: unique.length,
    truncated: result.truncated,
    totalAdvisoryCount,
    totalCountComplete,
    additionalAdvisoryIds,
    additionalAdvisoryIdsTruncated,
    advisories: withRemediation(
      attachEvidence(unique, enrichment),
      input.ecosystem,
      input.name
    ),
    kevCatalog: enrichment.kevCatalog,
    evidenceErrors,
    evidenceNotes: enrichment.evidenceNotes,
    limitation:
      "No returned advisory does not prove that the package version is secure. OSV version matching is source-defined and may normalize or fuzzily match upstream version strings. fixedVersions lists versions named as fixes for this package; fixedCommits are repository commits, not release versions."
  };
}

function pickDetailIds(comparison: IdSetComparison, budget: number): string[] {
  // Upgrade decisions hinge on what the target version still (or newly) has.
  const picked: string[] = [];
  for (const group of [comparison.introduced, comparison.persisting, comparison.resolved]) {
    for (const id of group) {
      if (picked.length >= budget) return picked;
      picked.push(id);
    }
  }
  return picked;
}

export async function comparePackageVersions(input: {
  ecosystem: SupportedEcosystem;
  name: string;
  currentVersion: string;
  targetVersion: string;
}) {
  const [current, target] = await queryPackageIds([
    { ecosystem: input.ecosystem, name: input.name, version: input.currentVersion },
    { ecosystem: input.ecosystem, name: input.name, version: input.targetVersion }
  ]);
  const comparison = compareIdSets(current.ids, target.ids);
  const comparisonComplete = current.complete && target.complete;

  const detailIds = pickDetailIds(comparison, COMPARISON_DETAIL_BUDGET);
  const detailResults = await mapSettled(detailIds, OSV_DETAIL_CONCURRENCY, fetchOsvAdvisory);
  const evidenceErrors: string[] = [];
  const details: AdvisoryRecord[] = [];
  detailResults.forEach((result, index) => {
    if (result.status === "rejected") {
      evidenceErrors.push("OSV " + detailIds[index] + ": " + errorMessage(result.reason));
    } else if (result.value) {
      details.push(result.value);
    }
  });

  const enrichment = await enrichCves(details.flatMap(extractCveIds));
  evidenceErrors.push(...enrichment.evidenceErrors);
  const byId = new Map(
    withRemediation(attachEvidence(details, enrichment), input.ecosystem, input.name)
      .map((advisory) => [advisory.id, advisory])
  );

  const category = (ids: string[]) => ({
    count: ids.length,
    ids: ids.slice(0, MAX_LISTED_IDS),
    idsTruncated: ids.length > MAX_LISTED_IDS,
    details: ids.flatMap((id) => {
      const advisory = byId.get(id);
      return advisory ? [advisory] : [];
    })
  });

  return {
    package: {
      ecosystem: input.ecosystem,
      name: input.name
    },
    currentVersion: input.currentVersion,
    targetVersion: input.targetVersion,
    matchingSemantics:
      "Each supplied version is queried independently through OSV. OSV documents fuzzy matching against upstream versions.",
    comparisonBasis:
      "Exact OSV record IDs returned for each queried package version (complete ID sets via the OSV batch API). Alias overlap is retained as evidence but is not used to collapse records with potentially different affected ranges.",
    comparisonComplete,
    counts: {
      current: current.ids.length,
      target: target.ids.length,
      resolved: comparison.resolved.length,
      persisting: comparison.persisting.length,
      introduced: comparison.introduced.length
    },
    resolved: category(comparison.resolved),
    persisting: category(comparison.persisting),
    introduced: category(comparison.introduced),
    detailPolicy:
      "Full records are included for at most " + COMPARISON_DETAIL_BUDGET +
      " IDs, prioritizing introduced, then persisting, then resolved. Use triage_advisory for any other listed ID.",
    kevCatalog: enrichment.kevCatalog,
    evidenceErrors,
    evidenceNotes: [
      ...(comparisonComplete
        ? []
        : ["OSV returned more records than this service reads per version; counts and categories are incomplete and must not be treated as final."]),
      ...enrichment.evidenceNotes
    ],
    limitation:
      "This comparison covers OSV records returned for the two supplied package-version queries. Alias relationships can overlap across records, and OSV's source-defined version matching is not an independent exact-version guarantee. The result is not a general security guarantee."
  };
}

export async function checkPackages(packages: PackageQuery[]) {
  const results = await queryPackageIds(packages);

  const rows = packages.map((pkg, index) => {
    const { ids, complete } = results[index];
    return {
      ...pkg,
      status: ids.length > 0 ? "known-advisories-returned" : "no-known-advisories-returned",
      advisoryCount: ids.length,
      countComplete: complete,
      advisoryIds: ids.slice(0, MAX_BATCH_LISTED_IDS),
      advisoryIdsTruncated: ids.length > MAX_BATCH_LISTED_IDS
    };
  });

  return {
    matchingSemantics:
      "One OSV package/version query per entry through the OSV batch API, which returns record IDs only. OSV documents fuzzy matching against upstream versions.",
    summary: {
      packagesQueried: rows.length,
      packagesWithAdvisories: rows.filter((row) => row.advisoryCount > 0).length,
      totalAdvisoryIds: rows.reduce((sum, row) => sum + row.advisoryCount, 0)
    },
    packages: rows,
    nextStep:
      "Use check_package_version for fixed versions, severity, EPSS and KEV evidence of a specific package, or triage_advisory for one ID.",
    limitation:
      "No returned advisory does not prove that a package version is secure. This lists only the supplied package versions, not their transitive dependencies."
  };
}
