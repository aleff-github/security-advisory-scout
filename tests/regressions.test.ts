import { describe, expect, it, vi } from "vitest";
import { configureUpstreams } from "../src/config";
import { fetchEpss } from "../src/epss";
import { lookupKevEntries } from "../src/kev";
import { searchNvd } from "../src/nvd";
import {
  fixedCommits,
  fixedVersions,
  normalizeOsvAdvisory,
  packageNameKey,
  queryPackageIds
} from "../src/osv";
import {
  checkPackageVersion,
  checkPackages,
  comparePackageVersions,
  triageAdvisory
} from "../src/triage";
import { advisory, jsonResponse, routeFetch } from "./fixtures";

type BatchBody = { queries: Array<{ version: string; page_token?: string }> };

function ids(prefix: string, from: number, to: number): string[] {
  return Array.from({ length: to - from }, (_, index) => prefix + String(from + index).padStart(4, "0"));
}

describe("compare_package_versions (complete ID sets)", () => {
  it("compares full result sets instead of the first 20 records of each version", async () => {
    // current: 0..59, target: 40..64 → resolved 40, persisting 20, introduced 5.
    const byVersion: Record<string, string[]> = {
      "1.0.0": ids("GHSA-", 0, 60),
      "2.0.0": ids("GHSA-", 40, 65)
    };
    const vulnFetch = vi.fn((url: string) =>
      jsonResponse({ id: decodeURIComponent(url.split("/vulns/")[1]), aliases: [] })
    );
    vi.stubGlobal(
      "fetch",
      vi.fn(routeFetch([
        [/\/v1\/querybatch$/, (_url, init) => {
          const body = JSON.parse(String(init?.body)) as BatchBody;
          return jsonResponse({
            results: body.queries.map((query) => {
              // Serve 25 IDs per page to exercise pagination.
              const all = byVersion[query.version];
              const start = Number(query.page_token ?? 0);
              const page = all.slice(start, start + 25);
              const next = start + 25 < all.length ? String(start + 25) : undefined;
              return { vulns: page.map((id) => ({ id })), ...(next ? { next_page_token: next } : {}) };
            })
          });
        }],
        [/\/v1\/vulns\//, vulnFetch]
      ]))
    );

    const result = await comparePackageVersions({
      ecosystem: "npm",
      name: "demo",
      currentVersion: "1.0.0",
      targetVersion: "2.0.0"
    });

    expect(result.comparisonComplete).toBe(true);
    expect(result.counts).toEqual({ current: 60, target: 25, resolved: 40, persisting: 20, introduced: 5 });
    expect(result.introduced.ids).toEqual(ids("GHSA-", 60, 65));
    // Detail budget: introduced first, then persisting.
    expect(result.introduced.details).toHaveLength(5);
    expect(result.persisting.details).toHaveLength(7);
    expect(result.resolved.details).toHaveLength(0);
    expect(vulnFetch).toHaveBeenCalledTimes(12);
    expect(result.evidenceNotes).toEqual([]);
  });

  it("flags the comparison as incomplete when pagination does not finish", async () => {
    let calls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(routeFetch([
        [/\/v1\/querybatch$/, (_url, init) => {
          const body = JSON.parse(String(init?.body)) as BatchBody;
          calls += 1;
          return jsonResponse({
            results: body.queries.map(() => ({
              vulns: [{ id: "GHSA-page-" + calls }],
              next_page_token: "more"
            }))
          });
        }],
        [/\/v1\/vulns\//, () => jsonResponse({ id: "GHSA-x" })]
      ]))
    );

    const result = await comparePackageVersions({
      ecosystem: "npm",
      name: "demo",
      currentVersion: "1.0.0",
      targetVersion: "2.0.0"
    });

    expect(calls).toBe(10);
    expect(result.comparisonComplete).toBe(false);
    expect(result.evidenceNotes.join(" ")).toMatch(/incomplete/);
  });

  it("rejects malformed upstream IDs from the batch API", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResponse({ results: [{ vulns: [{ id: "GHSA-ok" }, { id: "../../etc" }, { id: 5 }] }] })
      )
    );

    const [result] = await queryPackageIds([{ ecosystem: "npm", name: "demo", version: "1.0.0" }]);
    expect(result).toEqual({ ids: ["GHSA-ok"], complete: true });
  });
});

describe("package-name canonicalization", () => {
  it.each([
    ["PyPI", "Django", "django"],
    ["PyPI", "zope.interface", "zope-interface"],
    ["PyPI", "Foo__Bar", "foo-bar"],
    ["crates.io", "Serde_JSON", "serde-json"],
    ["npm", "@Scope/Pkg", "@scope/pkg"],
    ["Go", "github.com/BurntSushi/toml", "github.com/BurntSushi/toml"]
  ])("%s %s → %s", (ecosystem, name, key) => {
    expect(packageNameKey(ecosystem, name)).toBe(key);
  });

  it("finds fixed versions when the user's package name casing differs from OSV's", () => {
    const record = advisory("GHSA-django", [], {
      affected: [{
        ecosystem: "PyPI",
        name: "django",
        purl: null,
        versions: [],
        ranges: [{ type: "ECOSYSTEM", repo: null, events: [{ introduced: "3.2" }, { fixed: "3.2.4" }] }]
      }]
    });

    expect(fixedVersions(record, "PyPI", "Django")).toEqual(["3.2.4"]);
  });

  it("keeps GIT commit hashes out of fixedVersions", () => {
    const record = advisory("OSV-git", [], {
      affected: [
        {
          ecosystem: "npm",
          name: "demo",
          purl: null,
          versions: [],
          ranges: [{ type: "SEMVER", repo: null, events: [{ introduced: "0" }, { fixed: "1.2.3" }] }]
        },
        {
          ecosystem: null,
          name: null,
          purl: null,
          versions: [],
          ranges: [{ type: "GIT", repo: "https://github.com/x/demo", events: [{ introduced: "0" }, { fixed: "abc123" }] }]
        }
      ]
    });

    expect(fixedVersions(record, "npm", "demo")).toEqual(["1.2.3"]);
    expect(fixedCommits(record, "npm", "demo")).toEqual([
      { repo: "https://github.com/x/demo", commit: "abc123" }
    ]);
  });
});

describe("OSV normalization extras", () => {
  it("keeps database severity, CWE IDs, related records and computed CVSS scores", () => {
    const record = normalizeOsvAdvisory({
      id: "GHSA-extra",
      related: ["CVE-2026-1"],
      upstream: ["CVE-2026-2"],
      database_specific: { severity: "HIGH", cwe_ids: ["CWE-79", "not-a-cwe"] },
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }]
    });

    expect(record).toMatchObject({
      related: ["CVE-2026-1"],
      upstream: ["CVE-2026-2"],
      databaseSeverity: "HIGH",
      cweIds: ["CWE-79"],
      severity: [{ type: "CVSS_V3", baseScore: 9.8, baseSeverity: "CRITICAL" }]
    });
  });
});

describe("triage_advisory", () => {
  it("reports an OSV outage as 'unavailable', not 'not-found'", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(routeFetch([
        [/api\.osv\.dev/, () => new Response(null, { status: 500 })],
        [/services\.nvd\.nist\.gov/, () => jsonResponse({ vulnerabilities: [] })],
        [/api\.first\.org/, () => jsonResponse({ data: [] })],
        [/known_exploited_vulnerabilities/, () => jsonResponse({ vulnerabilities: [] })]
      ]))
    );

    const result = await triageAdvisory("CVE-2026-10000");

    expect(result.osvRecordStatus).toBe("unavailable");
    expect(result.evidenceErrors.join(" ")).toMatch(/^OSV: /);
  });

  it("reports CVE aliases that were not looked up in NVD", async () => {
    const aliases = ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"];
    const nvd = vi.fn(() => jsonResponse({ vulnerabilities: [] }));
    vi.stubGlobal(
      "fetch",
      vi.fn(routeFetch([
        [/api\.osv\.dev/, () => jsonResponse({ id: "GHSA-many", aliases })],
        [/services\.nvd\.nist\.gov/, nvd],
        [/api\.first\.org/, () => jsonResponse({ data: [] })],
        [/known_exploited_vulnerabilities/, () => jsonResponse({ vulnerabilities: [] })]
      ]))
    );

    const result = await triageAdvisory("GHSA-many");

    expect(nvd).toHaveBeenCalledTimes(3);
    expect(result.evidenceNotes.join(" ")).toContain("CVE-2026-0004");
  });
});

describe("check_package_version", () => {
  it("reports the complete advisory count when the detailed list is capped", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(routeFetch([
        [/\/v1\/query$/, () => jsonResponse({ vulns: ids("GHSA-", 0, 20).map((id) => ({ id })), next_page_token: "p2" })],
        [/\/v1\/querybatch$/, () => jsonResponse({ results: [{ vulns: ids("GHSA-", 0, 30).map((id) => ({ id })) }] })]
      ]))
    );

    const result = await checkPackageVersion({ ecosystem: "npm", name: "demo", version: "1.0.0", maxAdvisories: 20 });

    expect(result.truncated).toBe(true);
    expect(result.advisoryCount).toBe(20);
    expect(result.totalAdvisoryCount).toBe(30);
    expect(result.totalCountComplete).toBe(true);
    expect(result.additionalAdvisoryIds).toEqual(ids("GHSA-", 20, 30));
  });
});

describe("check_packages", () => {
  it("returns advisory IDs per package from one batch request", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse({ results: [{ vulns: [{ id: "GHSA-a" }] }, {}] })
    );
    vi.stubGlobal("fetch", fetchMock);

    const result = await checkPackages([
      { ecosystem: "npm", name: "a", version: "1.0.0" },
      { ecosystem: "PyPI", name: "b", version: "2.0.0" }
    ]);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(result.summary).toEqual({ packagesQueried: 2, packagesWithAdvisories: 1, totalAdvisoryIds: 1 });
    expect(result.packages[1]).toMatchObject({ status: "no-known-advisories-returned", advisoryIds: [] });
  });
});

describe("NVD search", () => {
  it("returns the newest matches and the total count", async () => {
    const urls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        urls.push(url);
        const start = Number(new URL(url).searchParams.get("startIndex"));
        const published = (n: number) => "2020-01-" + String(n + 1).padStart(2, "0") + "T00:00:00";
        return jsonResponse({
          totalResults: 25,
          vulnerabilities: [0, 1].map((offset) => ({
            cve: { id: "CVE-2020-" + (1000 + start + offset), published: published(start + offset) }
          }))
        });
      })
    );

    const result = await searchNvd("demo", { limit: 2 });

    expect(urls).toHaveLength(2);
    expect(urls[1]).toContain("startIndex=23");
    expect(urls[0]).toContain("noRejected");
    expect(result.totalResults).toBe(25);
    expect(result.results.map((item) => item.id)).toEqual(["CVE-2020-1024", "CVE-2020-1023"]);
  });

  it("sends the configured NVD API key and never a malformed one", async () => {
    const headers: Array<Headers> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init: RequestInit) => {
        headers.push(new Headers(init.headers));
        return jsonResponse({ totalResults: 0, vulnerabilities: [] });
      })
    );

    configureUpstreams({ NVD_API_KEY: "0123abcd-0000-1111-2222-333344445555" });
    await searchNvd("first", { limit: 1 });
    configureUpstreams({ NVD_API_KEY: "bad key\r\nX-Injected: 1" });
    await searchNvd("second", { limit: 1 });

    expect(headers[0].get("apikey")).toBe("0123abcd-0000-1111-2222-333344445555");
    expect(headers[1].get("apikey")).toBeNull();
  });
});

describe("upstream caching", () => {
  it("downloads the KEV catalog once for repeated lookups", async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse({ catalogVersion: "1", vulnerabilities: [{ cveID: "CVE-2026-10000" }] })
    );
    vi.stubGlobal("fetch", fetchMock);

    await lookupKevEntries(["CVE-2026-10000"]);
    const second = await lookupKevEntries(["CVE-2026-10000", "CVE-2026-20000"]);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(Object.keys(second.entries)).toEqual(["CVE-2026-10000"]);
  });

  it("chunks EPSS requests, caches scores and reports omitted CVEs", async () => {
    const requested: number[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const cves = decodeURIComponent(new URL(url).searchParams.get("cve") ?? "").split(",");
        requested.push(cves.length);
        return jsonResponse({ data: cves.map((cve) => ({ cve, epss: "0.5", percentile: "0.9" })) });
      })
    );
    const cves = Array.from({ length: 350 }, (_, index) => "CVE-2026-" + (10000 + index));

    const first = await fetchEpss(cves);
    await fetchEpss(cves.slice(0, 50));

    expect(requested).toEqual([100, 100, 100]);
    expect(Object.keys(first.records)).toHaveLength(300);
    expect(first.omitted).toHaveLength(50);
  });

  it("ignores out-of-range EPSS values", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResponse({ data: [{ cve: "CVE-2026-10000", epss: "7", percentile: "0.9" }] })
      )
    );

    await expect(fetchEpss(["CVE-2026-10000"])).resolves.toEqual({ records: {}, omitted: [] });
  });
});
