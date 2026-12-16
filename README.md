# Security Advisory Scout

**Evidence-first security advisory intelligence for ChatGPT and MCP.**

Security Advisory Scout is a free, read-only tool for investigating CVEs, GitHub Security Advisories (GHSA), and other OSV-family advisories. It separates **severity**, **probability of exploitation**, **known exploitation**, and **version-specific vulnerability evidence** instead of treating them as interchangeable conclusions.

## Use in ChatGPT

**[Open Security Advisory Scout on ChatGPT](https://chatgpt.com/plugins/plugin_asdk_app_6ace40136f7881918ab2bd8ce3a62faf)**

Open the plugin page and follow the ChatGPT instructions to install or enable it. Then ask a question about a CVE, an advisory, or a specific open-source package version. No separate account or payment is required by the MCP service.

## What it does

- Searches NVD for candidate CVEs by product, vendor, or vulnerability terms.
- Triages a supplied CVE, GHSA, or supported OSV advisory identifier.
- Provides CVSS severity context from source advisories and NVD.
- Uses FIRST EPSS for CVE-level exploitation probability and percentile.
- Checks CISA Known Exploited Vulnerabilities (KEV) for cataloged exploitation.
- Checks OSV advisories for a supplied package name and version, or for up to 25 package versions at once.
- Compares two versions, separating resolved, persisting, and introduced OSV records across complete result sets.
- Computes CVSS v3.x base scores from vectors and surfaces CWE IDs and related advisories.

## Available MCP tools

| Tool | Purpose |
| --- | --- |
| `search_advisories` | Find NVD keyword candidates, not guaranteed applicability |
| `triage_advisory` | Investigate a CVE or OSV-family advisory with exploitation evidence |
| `check_package_version` | Query OSV for known advisory records involving one package/version |
| `check_packages` | Query OSV for up to 25 package versions at once (advisory IDs only) |
| `compare_package_versions` | Compare exact returned OSV record IDs for two package versions |

Supported OSV package ecosystems: npm, PyPI, Maven, Go, crates.io, RubyGems, NuGet, Packagist, Hex, Pub, Hackage, CRAN, SwiftURL, and GitHub Actions.

## Example prompts

> Triage CVE-2021-44228. Separate CVSS severity, FIRST EPSS probability, CISA KEV exploitation evidence, affected products, and remediation.

> Check published advisories for npm lodash 4.17.21. Explain how OSV matches the supplied version.

> Compare OSV advisories for npm lodash 4.17.21 and 4.18.1. Separate resolved, persisting, and newly returned records.

## Evidence limits

Advisory matching does **not** establish that a particular device is compromised, vulnerable, or secure. An empty advisory result is not proof of safety. EPSS is a predictive probability signal, CVSS describes severity, and KEV catalogs known exploited CVEs. Product keyword matches are discovery candidates, while OSV package/version results use the source's matching rules and may require vendor configuration checks.

This plugin cannot scan a computer, enumerate network ports, patch source code, modify GitHub repositories, or deploy changes. Data comes from third-party services and can be incomplete, rate-limited, or unavailable. Results are informational and require independent verification before operational decisions.

## Data sources

- [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities)
- [OSV](https://osv.dev/)
- [FIRST EPSS](https://www.first.org/epss/)
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

## Development

Requirements: Node.js 22+ and npm 10+.

```sh
npm ci
npm run check   # TypeScript
npm test        # offline unit tests (upstreams are stubbed)
RUN_LIVE_ADVISORY_TESTS=1 npx vitest run tests/live-upstreams.test.ts   # opt-in live checks
npm run dev     # local Worker at http://localhost:8787/mcp
```

Deployment runs on Cloudflare Workers (`npm run deploy`). Optional configuration:

- `NVD_API_KEY` secret (`npx wrangler secret put NVD_API_KEY`): raises the NVD rate limit from 5 to 50 requests per 30 seconds. [Request a key](https://nvd.nist.gov/developers/request-an-api-key).
- `OPENAI_APPS_CHALLENGE_TOKEN` secret: served at `/.well-known/openai-apps-challenge` for OpenAI Apps domain verification (404 when unset).
- `MCP_RATE_LIMITER` binding (in `wrangler.jsonc`): per-client-IP flood protection (600 requests/min). Hosted clients such as ChatGPT share egress IPs, so keep it generous.

Upstream responses are cached in Worker memory for a bounded time (KEV 3 h, EPSS 6 h, NVD/OSV records 30–60 min); nothing is persisted.

## Support and security reporting

- Non-sensitive questions and bug reports: [GitHub Issues](https://github.com/aleff-github/security-advisory-scout/issues).
- Suspected security vulnerabilities: follow the private-reporting procedure in [Security Policy](SECURITY.md). Do not post sensitive reports in public issues.
- [Privacy Policy](PRIVACY.md)
- [Terms of Service](TERMS.md)

## License

GPL-3.0-only. See [LICENSE](LICENSE).
