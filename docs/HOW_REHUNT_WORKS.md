# How ReHunt Works: Architecture & Operational Manual

## Executive Summary

**ReHunt** is an incremental reconnaissance and vulnerability hunting framework
written in Python. It organizes reconnaissance into reproducible, additive
stages that feed normalized intelligence into a SQLite WAL + JSON asset store,
keeping collection strictly separate from active vulnerability probing.

---

## 1. Layered Hierarchy

```mermaid
graph TD
    CLI["1. CLI (rehunt.py: recon | hunt | doctor | diff)"] --> Agents["2. Agents (agents/: ReconAgent, HuntAgent)"]
    Agents --> Roles["3. Roles (roles/recon/)"]
    Roles --> Tools["4. Tools (tools/)"]
    Tools --> Binaries["5. External Binaries & Python Engines"]
    Binaries --> Workspace["6. Target Workspace (targets/<scope>/)"]
    Workspace --> Store["7. SQLite WAL + JSON Store (assets.db / assets.json)"]
    Workspace --> Memory["8. Cross-Stage Memory (memory/<scope>.json)"]
```

1. **CLI (`rehunt.py`)** — parses `recon`, `hunt`, `doctor`, and `diff` subcommands,
   configures global proxy/Tor/TLS flags in any argument position, and validates
   exit codes (`0` ok, `1` error/preflight failure, `2` partial/interrupted).
2. **Agents (`agents/`)** — `ReconAgent` orchestrates 21 collection stages;
   `HuntAgent` runs 2 active-testing stages against prior recon output. Both share
   `StagePipeline` checkpointing, incremental fingerprinting, network recovery,
   and clean `KeyboardInterrupt` shutdown.
3. **Roles (`roles/recon/`)** — validate inputs, execute tools, normalize records,
   enforce `scope.yaml` (domains, wildcards, regex path exclusions, IPv4/IPv6 CIDR
   blocks), save deduplicated stage files, and enqueue SQLite upserts.
4. **Tools (`tools/`)** — wrap compiled binaries (`subfinder`, `dnsx`, `naabu`,
   ProjectDiscovery `httpx`, `katana`, `gau`, `gowitness`, …) and native Python
   modules (OriginIP 2.0, single-pass browser tools, offline JS/AST/sourcemap
   analyzer, target wordlist builder, hunt engine, signature-verified takeover).
5. **Storage & Memory (`core/store.py`, `core/memory.py`)** — writes stage upserts
   incrementally into `targets/<scope>/store/assets.db` (SQLite WAL), atomically
   exports compact `assets.json` + per-run diff snapshots on run completion, and
   maintains atomic `memory/<scope>.json` state.

---

## 2. Reconnaissance Pipeline (`rehunt recon <scope>`)

`ReconAgent` runs 21 additive stages. Collection stages **never send exploit
payloads** or claim active takeover proof:

| Stage | Role | Sources / Tools | Primary Objective |
| ---: | :--- | :--- | :--- |
| 1 | **Asset Discovery** | `subfinder`, `assetfinder`, `crtsh`, `findomain`, `chaos` | Passive subdomain enumeration with apex-boundary validation. |
| 2 | **DNS Resolution** | `dnsx` | Resolves hosts and filters wildcard DNS noise via canary probing. |
| 3 | **Port Scanning** | `naabu` (TCP fallback) | Finds open TCP ports on resolved hosts (direct TCP; warns if proxied). |
| 4 | **Live Host Detection** | ProjectDiscovery `httpx` | Resolves newest PD binary and probes live HTTP/HTTPS services. |
| 5 | **Historical URL Collection** | `gau` (or `waybackurls`), `waymore` (`deep`/opt-in) | Collects historical URLs without redundant default multi-archive overlap. |
| 6 | **Passive URL Discovery** | `github`, `commoncrawl`, `alienvault` | Queries Common Crawl dynamically (`collinfo.json` + `&fl=url`); skips OTX when `gau` already ran. |
| 7 | **Active Crawling** | `robots`, `sitemap`, `katana` (`deep`: `hakrawler`/`gospider`) | Spiders live hosts without triple-crawling by default. |
| 8 | **Browser Runtime** | Playwright + `core.http_client` single-pass extractors | Extracts network calls, forms, cookies, storage, GraphQL JSON/IDE endpoints, WebSockets cleanly via one cached HTTP pass per host. |
| 9 | **JavaScript Discovery** | Pure Python | Separates `.js`/`.mjs` bundles, sourcemaps, and embedded URLs. |
| 10 | **JavaScript Downloader** | `core.http_client` | Fetches scripts, `sourceMappingURL`, and depth-1 chunks cleanly via proxy/TLS/rate controls. |
| 11 | **JavaScript Analysis** | `jsbeautifier`, offline AST/regex + optional AI | Recovers sourcemaps (`files/sourcemaps/`), endpoints, routes, frameworks, security indicators. |
| 12 | **Secret Scanning** | Provider-aware rules + optional `gitleaks` | Masks secrets in `secrets.json`; keeps raw evidence `0600` locally. |
| 13 | **API Discovery** | Pure Python | Classifies REST/GraphQL endpoints from collected URLs and JS artifacts. |
| 14 | **Target Wordlist** | `tools/recon/intel/` | Builds a ranked per-target wordlist from HTML, JS, specs, and URLs. |
| 15 | **ASN Discovery** | `ipinfo.io` + `bgpview.io` | Reads `dnsx.txt` IPs first; blocks local UDP DNS leaks when `socks5h://` is active. |
| 16 | **Origin Exposure Discovery** | Vendored OriginIP 2.0 (passive) | Correlates DNS, CT, split-DNS, SPF/MX/TXT, passive-DNS while enforcing scope/CIDR/rate/proxy/DNS policy. See `docs/ORIGIN_DISCOVERY.md`. |
| 17 | **Cloud Asset Discovery** | Referenced artifact scan + opt-in bucket probe | Extracts cloud storage references from discovered URLs/JS by default (`REHUNT_CLOUD_BRUTEFORCE=1` / `deep` enables permutation checks). |
| 18 | **Technology Inventory** | Live-host metadata | Consolidates technologies observed across live HTTP responses. |
| 19 | **Host Clustering** | `core.http_client` favicon hash | Groups hosts sharing identical favicon MMH3 hashes. |
| 20 | **Screenshots** | `gowitness` | Captures visual screenshots of live URLs. |
| 21 | **Attack Surface Prioritization** | Scoring/correlation engine | Ranks secrets, APIs, GraphQL, non-standard ports, OriginIP correlations, takeovers, cloud storage, hunt findings, and high-value hostnames. |

---

## 3. Hunt Phase (`rehunt hunt <scope>`)

Active vulnerability testing lives exclusively in `rehunt hunt <scope>`
(`HuntAgent`). It refuses to run unless prior recon data exists for the scope.

| Stage | Role | Sources / Tools | Primary Objective |
| ---: | :--- | :--- | :--- |
| 1 | **Vulnerability Hunt** | `tools/recon/hunt.py`, `BrowserHuntTester`, `tools/recon/vuln/` | Flags and optionally tests SSRF, open redirect, HTML injection, and reflected/DOM/blind XSS using operator-configured OOB callbacks and deterministic triage (plus optional opt-in AI). |
| 2 | **Subdomain Takeover** | `dnsx` CNAME + `core.http_client` signature check | Checks dangling CNAMEs and requires an explicit provider unclaimed HTTP signature (never generic 404/410 status codes). |

Artifacts are saved to `targets/<scope>/hunt/` (`findings.json`, `findings.md`,
`hunt-tests.txt`, `hunt-tests.json`, `hunt-static.txt`, `hunt-dynamic.txt`),
`targets/<scope>/takeover/`, and `targets/<scope>/hunt-summary.json`. Legacy
`potential_vulns` collections migrate automatically to `hunt_vulns` on read.

---

## 4. OPSEC, Proxy / Tor & Reliability Controls

- **Zero raw `urllib.request.urlopen()` bypasses in HTTP collection**: Browser
  extractors, `crt.sh`, `robots.txt`, `sitemap.xml`, `favicon`, `asn`, `takeover`,
  `commoncrawl`, `OriginIP`, and proxied notifications route through `core.http_client`
  and `NetworkConfig`.
- **SOCKS5h / Tor DNS leak prevention**: Under `socks5h://`, `OriginIP` and `ASNLookup`
  disable local UDP `socket.getaddrinfo()` / DNS queries unless `REHUNT_ALLOW_DIRECT_DNS=1`.
  Direct-socket tools (`dnsx`, `naabu`) log explicit warnings when proxy flags are active.
- **Per-host coherent browser identities (`core/identity.py`)**: Matches `User-Agent`,
  Client Hints, `Accept-*`, `Sec-Fetch-*`, and optional `curl_cffi` TLS ClientHello
  profiles consistently per host, while stripping all `Rehunt` branding tokens from
  target-facing requests.
- **No startup network calls**: `rehunt --help`, `rehunt --version`, and `rehunt doctor`
  never contact GitHub or external endpoints automatically at startup.
- **Incremental checkpointing & resume**: Per-stage `fingerprints.json` is flushed
  after each completed stage, `KeyboardInterrupt` cleanly commits completed stages
  as `partial`, and transient network outages defer failing stages without losing data.
