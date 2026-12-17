# Changelog

## 0.2.2

- Replaced the plugin icon (`plugin/assets/icon.png`): the file was truncated (no `IEND` chunk, incomplete image data) and rendered blank in the OpenAI plugin review. It is now a 512×512 PNG rendered from `icon.svg`, and a test checks that both icon files are complete and valid.

## 0.2.1

- Fixed the published tool input schemas: the control-character check used a Unicode property escape (`\p{Cc}`), which is not portable JSON Schema regex syntax. OpenAI's MCP scanner rejected it ("Use a valid regular expression") and could not read the 0.2.0 tool metadata. The check now uses explicit code-point ranges; a test rejects non-portable patterns.

## 0.2.0

**Fixes**

- `compare_package_versions` now compares complete OSV result sets through the OSV batch API. Previously each version was capped at 20 records, so packages with many advisories got wrong resolved/introduced categories (e.g. PyPI tensorflow 2.4.0 → 2.5.0: 5/15/5 instead of 274/486/1). Adds `comparisonComplete`; each category is now `{ count, ids, idsTruncated, details }`, with full records for up to 12 IDs.
- `fixedVersions` matches package names using registry rules (PEP 503 for PyPI, case-insensitive elsewhere), so e.g. `Django` no longer loses all fixed versions. Git commit hashes are now returned separately as `fixedCommits`.
- `triage_advisory` reports `osvRecordStatus: "unavailable"` when OSV fails instead of `"not-found"`.
- NVD lookups and EPSS batches that are skipped because of per-call limits are reported in `evidenceNotes` instead of being dropped silently.
- `search_advisories` returns the most recently published matches (NVD orders oldest first) and reports `totalResults`; rejected CVEs are excluded by default.

**Security and reliability**

- Upgraded `@modelcontextprotocol/server` 2.0.0 → 2.5.0 (GHSA-jm63-cq47-j5jp, GHSA-46jr-4wx8-v453, GHSA-rvq5-wwqv-78pq, GHSA-f897-62hf-6gxq) and dev dependencies; `npm audit` reports no vulnerabilities.
- Request bodies are limited to 64 KiB; per-IP flood protection via a Workers Rate Limiting binding (600 requests/min, generous because hosted clients share egress IPs).
- Every upstream request has a timeout, a response-size limit and one retry for transient failures (HTTP 429/5xx).
- Bounded in-memory caching of the CISA KEV catalog (~2 MB, previously downloaded on every call), EPSS, NVD and OSV responses.
- Optional `NVD_API_KEY` secret.
- Tool inputs reject control characters; advisory IDs are validated.

**Features**

- New `check_packages` tool for up to 25 package versions per call.
- OSV records include `databaseSeverity`, `cweIds`, `related` and `upstream`; CVSS v3.x vectors include a computed `baseScore`/`baseSeverity`.
- Added Hex, Pub, Hackage, CRAN, SwiftURL and GitHub Actions ecosystems.
- Tool results use compact JSON (no pretty-printing); tools declare `title` and `idempotentHint`; the server publishes usage `instructions`.
- `check_package_version` reports `totalAdvisoryCount` and the remaining IDs when the detailed list is capped.

- Brought into the repository the edge handling that was only deployed so far: OpenAI Apps domain-verification endpoint (`/.well-known/openai-apps-challenge`, token from the `OPENAI_APPS_CHALLENGE_TOKEN` secret), `Host`/`Origin` validation for `/mcp` (DNS-rebinding defence, ChatGPT origins only), and the 204 response to ChatGPT's empty connection probe.

**Maintenance**

- GitHub Actions CI (audit, typecheck, tests, Worker build), weekly live upstream checks and Dependabot.
- Server, package and plugin versions are checked for consistency by tests.

## 0.1.1 — Initial public-release candidate

- Added evidence-first triage for CVE and OSV-family advisory identifiers.
- Added bounded NVD keyword discovery and OSV package-version checks and comparisons.
- Separately reports CVSS severity, FIRST EPSS probability and CISA KEV exploitation indicators.
- Preserves OSV matching uncertainty, withdrawn/rejected records, and upstream evidence failures.
- Added explicit MCP tool annotations for read-only, externally connected behavior.
- Updated documentation, safety boundaries, privacy policy and reviewer test cases.

**Release status:** Published as the initial public release.

