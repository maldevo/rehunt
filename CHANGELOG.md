# Changelog

All notable changes to ReHunt are documented here. Versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

_No unreleased changes._

## [1.0.0] — 2026-12-13

First public release of ReHunt as a dedicated, standalone reconnaissance
framework. This release removes unrelated coding-agent components and fixes
OPSEC, accuracy, and storage defects surfaced during independent audit.

### Breaking Changes

- **Removed AskAI / Harness workspace:** Deleted `harness/`, `askai`,
  `agents/{askai,console,analysis}.py`, `core/{llm,skills,conversation,analyzer,detector,pipeline}.py`,
  `roles/analysis/*`, `prompts/`, `tools/web/git.py`, `tools/web/crawler/`,
  `tools/recon/amass.py`, `core/utils.py`, `tools/web/websocket.py`, and
  the broken `rehunt agents` subcommand. Optional dependencies
  (`ollama`, `cryptography`, `pydantic`, `tqdm`, `colorama`, `termcolor`,
  `uritemplate`, `graphql-core`, `websockets`) were removed.
- **Renamed `potential` -> `hunt`:** Renamed the active-testing phase, agent
  (`agents/hunt.py`), role (`roles/recon/hunt.py`), tool (`tools/recon/hunt.py`),
  CLI command (`rehunt hunt <scope>`), output directory (`targets/<scope>/hunt/`),
  store collection (`hunt_vulns`), and config/profile keys (`run_hunt`,
  `REHUNT_HUNT_*`). Legacy `POTENTIAL_*`/`RUN_POTENTIAL` env vars and
  `potential_vulns` store/memory collections migrate automatically on read.
  Finding status labels (`POTENTIAL`, `CONFIRMED`, `DISCOVERED`, `NEEDS_REVIEW`)
  remain unchanged.
- **Removed automatic updater (`core/updater/`):** No outbound release check
  or network call runs during CLI startup (`rehunt --help`, `rehunt --version`).
  Automatic self-updates are deferred until signed release infrastructure is live.

### Added & Fixed

- **CLI simplification:** Promoted `rehunt doctor [scope]` and
  `rehunt diff <scope>` to top-level commands while retaining
  `rehunt recon <scope> --doctor` and `--diff` aliases; standardized exit codes
  (`0` ok, `1` error/preflight failure, `2` partial/interrupted, `130` SIGINT).
- **OPSEC & proxy enforcement:**
  - Eliminated raw `urllib.request.urlopen()` bypasses in browser tools, `crt.sh`,
    `robots.txt`, `sitemap.xml`, favicon clustering, `api_sources.py`,
    `scripts/run_subdomains.py`, Cloud proxy probes, and proxied notifications.
  - Enforced global `core.rate` across `core.http_client.request()` and `OriginIP`.
  - Blocked local UDP DNS leaks in `OriginIP` and `ASNLookup` when routing over
    `socks5h://` (opt-out via `REHUNT_ALLOW_DIRECT_DNS=1`); `ASNRole` now prefers
    cached `dns/dnsx.txt` IPs first.
  - Appended `--proxy-ca` (`--cacert`) to Cloud `curl` probes when `verify_ssl`
    is enabled, and implemented IPv4/IPv6 CIDR exclusion support in `ScopeConfig`.
- **Reconnaissance accuracy:**
  - `SubdomainTakeover` now requires BOTH a CNAME provider fingerprint AND a
    provider-specific unclaimed HTTP signature (eliminates generic 404/410 FPs).
  - `GraphQLTool` probes via POST `{"query":"query{__typename}"}` and requires
    verifiable GraphQL JSON/IDE evidence (eliminates arbitrary 400/405 FPs).
  - `resolve_httpx_binary()` skips Python's `httpx` CLI and prefers the newest
    ProjectDiscovery `httpx`/`httpx-toolkit`; `core/doctor` strips ANSI/ASCII
    banner lines from version output.
  - `CommonCrawl` queries `collinfo.json` dynamically with `&fl=url&output=text`
    and strict domain filtering; `CRTSH` enforces apex label boundaries.
  - Added DNS wildcard canary detection and filtering (`REHUNT_DNS_WILDCARD_FILTER=1`).
  - Removed redundant overlapping crawlers/archives by default (`HistoryRole`,
    `PassiveRole`, `ActiveRole`), removed hard 20-host caps in browser tools,
    added thread-safe single-pass page caching in `BrowserRole`, switched `CloudAssetRole`
    to referenced cloud URL discovery by default (`REHUNT_CLOUD_BRUTEFORCE=1` for
    brute-force), and enriched `PrioritizeRole` with OriginIP, Takeover, Cloud,
    and Hunt findings.
- **Storage & packaging:**
  - Replaced per-stage full-file JSON rewrites with an incremental SQLite WAL
    backend (`assets.db`) + atomic compact `assets.json` sync on `finish_run()`,
    and atomic `Memory.save()` writes plus per-stage `fingerprints.json` flush.
  - Bundled `tools/recon/vuln/skill_data/` and OriginIP MIT license/attribution
    inside wheel packaging (`pyproject.toml`).
