# ReHunt Architecture

Technical reference for how the ReHunt CLI, pipeline agents, recon roles, tools,
network layer, and SQLite/JSON storage work together.

## 1. Overall architecture

```text
CLI (rehunt.py) -> Agent (agents/) -> Role (roles/recon/) -> Tool (tools/)
                                                                 │
                                                                 ▼
                               targets/<scope>/ + assets.db + assets.json + memory/<scope>.json
```

1. **CLI (`rehunt.py`)** — extracts global proxy/OPSEC/AI flags from any argv
   position, configures `NetworkConfig`, and dispatches to `recon`, `hunt`,
   `doctor`, or `diff`. Zero network calls happen at startup (`--version`, `--help`).
2. **Agents (`agents/`)** — `StagePipeline` handles run IDs, structured logs,
   resume fingerprints, network-outage deferral, clean `KeyboardInterrupt` flushes,
   and final store synchronization. `ReconAgent` orchestrates the 21 collection
   stages; `HuntAgent` orchestrates the 2 active-testing stages (`HuntVulnsRole`,
   `TakeoverRole`) over prior recon output.
3. **Roles (`roles/recon/`)** — stage controllers that check inputs, run tools,
   normalize/deduplicate values, enforce `scope.yaml` domain and CIDR exclusions,
   write stage artifacts under `targets/<scope>/<stage>/`, and queue incremental
   asset upserts.
4. **Tools (`tools/`)** — Python wrappers around external binaries (`subfinder`,
   `dnsx`, `naabu`, ProjectDiscovery `httpx`, `katana`, `gau`, `gowitness`, …) and
   native Python engines (OriginIP 2.0, JS analyzer, browser extractors, ASN, cloud,
   takeover, target wordlist, hunt validator).
5. **Storage & Memory (`core/store.py`, `core/memory.py`)** — incremental SQLite WAL
   store (`targets/<scope>/store/assets.db`) updated per dirty key per stage and
   atomically synced to compact `assets.json` + per-run `snapshots/<run>.json` at
   run completion, paired with atomic `memory/<scope>.json` cross-stage state.

## 2. Directory layout

```text
rehunt.py                  CLI entry point (`recon`, `hunt`, `doctor`, `diff`)
agents/
  pipeline.py              Shared run/resume/deferral/checkpoint pipeline
  recon.py                 21-stage passive/active collection pipeline
  hunt.py                  2-stage active-testing pipeline (`hunt` + `takeover`)
  javascript.py            JS phase helpers used inside recon
roles/
  base.py
  recon/                   One role module per recon/hunt stage + `diff.py`
tools/
  base.py                  Subprocess wrapper, atomic line writer, ANSI cleanup
  network/                 `dnsx`, `naabu`, `asn`, signature-verified `takeover`
  recon/                   Subdomain tools, `originip.py` + vendored `originip_engine/`,
                           `hunt.py`, `browser_test.py`, `vuln/` (+ bundled `skill_data/`),
                           `intel/`, `wordlist.py`
  web/                     `httpx` wrapper, active/passive crawlers, `browser/` single-pass tools,
                           `javascript/` downloader + offline AST/secret/sourcemap analyzer
  cloud/                   Referenced + opt-in object-storage probes (`buckets.py`)
  vision/                  `gowitness` screenshot wrapper
core/
  store.py                 SQLite WAL + compact JSON asset store & diff engine
  memory.py                Atomic JSON cross-stage state
  http_client.py           Centralized rate-limited `curl_cffi`/urllib HTTP client
  identity.py              Per-host coherent browser header/TLS profiles
  fingerprint.py           Per-stage incremental skip fingerprints
  connectivity.py          Transient outage detection & stage deferral
  doctor.py                Preflight environment, binary & TLS/proxy inspector
  rate.py, rotate.py       Global token bucket + opt-in AWS API Gateway egress rotation
  ai/                      Optional triage enrichment (`REHUNT_AI_ENABLED=0` default)
config/
  config.py                Paths, env resolution (`REHUNT_*`), ProjectDiscovery `httpx` selector
  network.py               Single proxy/Tor/TLS CA/timeout/urllib opener source of truth
  scope.py                 Domain, wildcard, path regex, and IP/CIDR scope rules
  apis.py, vulns.py        API provider keys and OOB callback config
```

## 3. Collection pipeline (`rehunt recon`)

`ReconAgent` executes 21 collection stages in order:

| # | Stage | Key Sources / Tools | Notes |
|---:|---|---|---|
| 1 | Asset Discovery | `subfinder`, `assetfinder`, `findomain`, `chaos`, `crtsh` | Deduplicated apex-validated subdomains |
| 2 | DNS Resolution | `dnsx` | Wildcard canary probing + noise pruning |
| 3 | Port Scanning | `naabu` (TCP fallback) | Direct TCP scan; warns when proxy enabled |
| 4 | Live Host Detection | ProjectDiscovery `httpx` | Resolves newest PD binary; captures tech metadata |
| 5 | Historical URL Collection | `gau` (or `waybackurls`), opt `waymore` | Deduplicated default (`REHUNT_ALL_HISTORY=1` for all) |
| 6 | Passive URL Discovery | `github`, `commoncrawl` (+ `alienvault`) | Dynamic CDX `collinfo.json` + `&fl=url`; skips redundant OTX if `gau` ran |
| 7 | Active Crawling | `robots`, `sitemap`, `katana` | Uses `katana` by default (`REHUNT_ALL_CRAWLERS=1` / `deep` runs all) |
| 8 | Browser Runtime | Playwright, Network, Forms, Cookies, Storage, GraphQL, Websocket | Thread-safe single-pass HTTP cache; strict GraphQL JSON/IDE matching |
| 9 | JavaScript Discovery | Pure Python | Separates JS bundles and lazy chunks |
| 10 | JavaScript Downloader | `core.http_client` | Depth-1 source maps, `import()`, Worker chunks |
| 11 | JavaScript Analysis | `jsbeautifier`, offline AST/regex + source-map recovery | Opt-in LLM review (`REHUNT_JS_AI=1`) |
| 12 | Secret Scanning | Provider rules + optional `gitleaks` | Masked `secrets.json`; raw `0600` `secrets-raw.json` |
| 13 | API Discovery | Pure Python | Extracts REST/GraphQL candidates |
| 14 | Target Wordlist | `tools/recon/intel/` | Target-corpus ranked routes + compounds |
| 15 | ASN Discovery | `ipinfo.io` + `bgpview.io` | Reads `dnsx.txt` first; blocks UDP DNS under `socks5h://` |
| 16 | Origin Exposure Discovery | Vendored OriginIP 2.0 (passive) | Scope/CIDR/rate/proxy/DNS enforced; never validates directly |
| 17 | Cloud Asset Discovery | Artifact reference scan + opt-in bucket probes | Referenced storage default (`REHUNT_CLOUD_BRUTEFORCE=1` / `deep` probes names) |
| 18 | Technology Inventory | Live-host metadata | Consolidated fingerprint list |
| 19 | Host Clustering | `core.http_client` favicon hash | Groups hosts sharing application favicons |
| 20 | Screenshots | `gowitness` | Visual triage capture of live URLs |
| 21 | Attack Surface Prioritization | Correlation/scoring engine | Correlates secrets, GraphQL/API, OriginIP, takeovers, cloud, hunt, hosts |

## 4. Hunt pipeline (`rehunt hunt`)

`HuntAgent` runs only after prior recon data exists for the scope:

1. **Vulnerability Hunt (`HuntVulnsRole` / `tools/recon/hunt.py`)** — tests collected
   URLs, parameters, and JS sinks for SSRF, open redirect, HTML injection, and
   reflected/DOM/blind XSS using OOB callbacks and optional headless Chromium
   confirmation (`BrowserHuntTester`). Outputs `CONFIRMED`, `POTENTIAL`, `DISCOVERED`,
   and `NEEDS_REVIEW` records to `targets/<scope>/hunt/` and `hunt_vulns`.
2. **Subdomain Takeover (`TakeoverRole` / `tools/network/takeover.py`)** — queries
   CNAMEs via `dnsx` and verifies HTTP responses via `core.http_client`. Requires
   both a known dangling CNAME suffix and an explicit provider unclaimed signature.
