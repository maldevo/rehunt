<h1 align="center">
  <img src="assets/rehunt-logo.png" alt="ReHunt" width="260">
</h1>

**ReHunt** is an incremental reconnaissance and vulnerability hunting framework
for authorized security assessments and bug bounty programs. It turns a target
domain into a deduplicated, diffable attack-surface inventory across 21 collection
stages while keeping active vulnerability testing cleanly separated in `rehunt hunt`.

Recon is additive by design: prior discoveries are preserved, unchanged stages
are skipped via fingerprints, and incremental state is written to a SQLite WAL
asset store (`assets.db`) synced to compact `assets.json` and run snapshots.

> **Authorized testing only.** Run ReHunt strictly against systems you own or
> have explicit written authorization to test. See [SECURITY.md](SECURITY.md).

---

## Core Capabilities

- **21-stage collection pipeline (`rehunt recon`)** — subdomain discovery
  (`subfinder`, `assetfinder`, `findomain`, `chaos`, `crt.sh`), wildcard-filtered
  DNS (`dnsx`), TCP port scanning (`naabu`), HTTP probing (ProjectDiscovery
  `httpx`), historical/passive archives (`gau`, `commoncrawl`, `github`), crawling
  (`katana`, `robots.txt`, `sitemap.xml`), single-pass browser extraction
  (Playwright, forms, cookies, storage, GraphQL, WebSocket detection), JavaScript
  bundle/sourcemap recovery and secret scanning, API discovery, target wordlists,
  ASN lookup, passive OriginIP correlation, referenced cloud storage discovery,
  technology inventory, favicon clustering, screenshots (`gowitness`), and
  correlated attack-surface prioritization.
- **Separate active-testing phase (`rehunt hunt`)** — consumes existing recon
  output (refuses to run without prior recon data) to test SSRF, open redirect,
  HTML injection, XSS sinks, and CNAME+HTTP-signature verified subdomain takeovers.
- **Integrated OriginIP 2.0 engine (MIT)** — passive origin-IP correlation for
  CDN/WAF-fronted targets behind ReHunt's scope/CIDR filter, global rate limiter,
  proxy/Tor policy, and SOCKS5h DNS-leak guard ([docs/ORIGIN_DISCOVERY.md](docs/ORIGIN_DISCOVERY.md)).
- **Centralized proxy / Tor OPSEC** — global `--proxy`, `--tor`, `--socks5-hostname`,
  `--proxy-ca`, and `--proxy-insecure` flags apply across ReHunt's Python HTTP
  layer, Playwright, `OriginIP`, and supported subprocess binaries.
- **Target-derived endpoint intelligence** — builds ranked per-target wordlists
  and endpoint corpora directly from observed HTML, JavaScript, source maps,
  OpenAPI/GraphQL schemas, and `robots.txt`/`sitemap.xml`.
- **Resumable SQLite WAL storage & run diffs** — incremental `assets.db` writes
  per stage, compact `assets.json` sync at completion, per-run snapshots, and
  `rehunt diff <scope>`.

---

## Installation

### Requirements

- **Python 3.10+** (Linux tested on Debian / Ubuntu / Kali)
- Optional external binaries: `subfinder`, `assetfinder`, `findomain`, `chaos`,
  `dnsx`, `naabu`, ProjectDiscovery `httpx`, `katana`, `gospider`, `hakrawler`,
  `gau`, `waybackurls`, `waymore`, `gowitness`, `gitleaks`
- Optional Playwright Chromium (`python -m playwright install chromium`)

### Quick Install

```bash
# 1. Full environment bootstrap (APT + Go binaries + virtualenv + Playwright)
./install.sh

# 2. Or Python package install inside a virtualenv
python3 -m venv .venv
source .venv/bin/activate
pip install .
# Optional extras: tls (curl_cffi JA3/JA4), browser (playwright), rotate (boto3), full
pip install ".[full]"
python3 -m playwright install chromium
```

Verify your environment at any time with zero target scans:

```bash
rehunt doctor
rehunt doctor example.com --json
```

---

## CLI Quick Start

```bash
# Run incremental reconnaissance (default profile: standard)
rehunt recon example.com

# Fast triage or deep collection
rehunt recon example.com --profile fast
rehunt recon example.com --profile deep

# Force re-run of every stage (still merges additively into the store)
rehunt recon example.com --force

# Run active vulnerability & takeover testing on collected recon data
rehunt hunt example.com

# Compare discoveries between two recon runs
rehunt diff example.com

# Run preflight diagnostics (binaries, proxy/TLS, scope rules, API keys, disk)
rehunt doctor example.com
```

Legacy flag forms `rehunt recon <scope> --doctor` and `rehunt recon <scope> --diff`
remain supported as aliases.

**Exit codes:** `0` = completed (`ok`), `1` = error / preflight failed / missing
recon data for `hunt` / missing required binaries in `doctor`, `2` = `partial`
(interrupted or deferred stages saved), `130` = aborted via `SIGINT`.

### Batch Runs

```bash
python3 scripts/run_targets.py --targets-file targets.txt --profile standard
python3 scripts/run_targets.py --targets-file targets.txt --hunt --json-summary logs/batch.json --resume
```

See [docs/VPS_BATCH_RUNBOOK.md](docs/VPS_BATCH_RUNBOOK.md) for unattended batch operation.

---

## Proxy, Tor & OPSEC

Global network flags work in any position:

```bash
# Route through Burp / mitmproxy / Protri
rehunt recon example.com --proxy http://127.0.0.1:8080 --proxy-ca /path/to/ca.pem

# Route HTTP-layer traffic through Tor with remote DNS (socks5h://127.0.0.1:9050)
rehunt recon example.com --tor

# Intercepting proxy + Tor upstream chaining
rehunt recon example.com --tor --proxy http://127.0.0.1:8080 --proxy-insecure
```

**Important OPSEC boundaries:**

- **Direct-socket stages**: `dnsx` (DNS resolution) and `naabu` (raw TCP port
  scanning) cannot route UDP DNS or raw SYN/TCP scans over an HTTP/SOCKS proxy.
  ReHunt logs an explicit warning when a proxy is active; set `REHUNT_RUN_PORTS=0`
  or disable DNS/ports if proxy-only egress is mandatory.
- **SOCKS5h DNS-leak guard**: Under `socks5h://`, ReHunt disables direct UDP
  `socket.getaddrinfo()` resolution inside `ASNLookup` and `OriginIP` by default
  (override only if intentional with `REHUNT_ALLOW_DIRECT_DNS=1`).
- **Fail-closed Tor preflight**: If Tor/SOCKS preflight fails, the scan aborts
  instead of switching to direct egress (`REHUNT_PROXY_ALLOW_DIRECT=1` overrides).
- **Proxy strict mode**: Set `REHUNT_PROXY_STRICT=1` to abort HTTP-proxy scans
  if HTTPS `CONNECT` preflight fails.
- **No startup network calls**: Running `rehunt --help`, `rehunt --version`, or
  `rehunt doctor` never makes automatic update or release network requests.
- **Egress rotation (`--rotate`)**: Opt-in AWS API Gateway rotation (`auto` or
  `always`) for blocked HTTP hosts; off by default ([docs/VPS_BATCH_RUNBOOK.md](docs/VPS_BATCH_RUNBOOK.md)).

---

## Scope & Configuration

### Target Scope (`targets/<scope>/scope.yaml`)

```yaml
in_scope:
  - example.com
  - "*.example.com"
out_of_scope:
  - status.example.com
  - 198.51.100.0/24
exclude_paths:
  - "^/logout"
  - "/admin/delete"
max_rps: 5
workers: 4
```

Both domain patterns and IPv4/IPv6 CIDR exclusions are enforced across recon roles
and the integrated `OriginIP` stage.

### Environment Configuration (`.env`)

```bash
cp .env.example .env
chmod 600 .env
```

Load precedence is: **shell environment -> `.env` -> `config/*.conf` -> defaults**.
See [`.env.example`](.env.example) for all supported profile, proxy, API key,
OOB callback (`REHUNT_SSRF_URL`, `REHUNT_BXSS_URL`, `REHUNT_OPENREDIRECT_URL`),
wildcard filtering (`REHUNT_DNS_WILDCARD_FILTER`), cloud probing
(`REHUNT_CLOUD_BRUTEFORCE`), and optional AI triage (`REHUNT_AI_ENABLED=0` default) keys.

### Profiles

| Profile | Workers | Rate | Wordlist cap | `hunt` mode | Notes |
|---|---:|---:|---:|---|---|
| `fast` | 8 | 25 req/s | 5,000 | on | Browser runtime skipped; JS stages run |
| `standard` | 4 | 10 req/s | 25,000 | on | Default balanced collection |
| `deep` | 8 | 25 req/s | 50,000 | on | Enables multi-crawler, `waymore`, cloud probes |
| `stealth` | 1 | 2 req/s | 500 | probes off | Passive/low-rate only; takeover HTTP check opt-outable |

---

## OriginIP Attribution & License

Passive Origin Exposure Discovery bundles [OriginIP 2.0](https://github.com/maldevo/originip)
under [`tools/recon/originip_engine/`](tools/recon/originip_engine/) (MIT License,
see [`tools/recon/originip_engine/LICENSE`](tools/recon/originip_engine/LICENSE) and
[`tools/recon/originip_engine/README.md`](tools/recon/originip_engine/README.md)),
integrated via [`tools/recon/originip.py`](tools/recon/originip.py) and
[`roles/recon/origin.py`](roles/recon/origin.py).

---

## Hunt & JavaScript Intelligence

- **JavaScript phase (`recon` stages 10–12)**: downloads scripts, source maps
  (`sourcesContent`), and depth-1 chunk imports, then performs offline AST/regex
  route/API/framework extraction and provider-aware secret detection. Masked results
  are saved to `secrets.json`; raw matches stay local in `secrets-raw.json` (`0600`).
- **Vulnerability hunting (`rehunt hunt <scope>`)**: analyzes collected endpoints,
  parameters, redirects, and JS sinks for SSRF, open redirect, HTML injection, and
  XSS, optionally verifying redirect/DOM execution in headless Chromium (`BrowserHuntTester`)
  and checking CNAME records for unclaimed cloud services (`SubdomainTakeover`,
  requiring both a CNAME fingerprint and provider-specific unclaimed response marker).
- **Optional AI triage**: deterministic rules and verification always run first;
  optional model triage is off by default (`REHUNT_AI_ENABLED=0`).

### Migration Note (`potential` -> `hunt`)

The active-testing phase previously named `potential` has been renamed to `hunt`:

- CLI: `rehunt hunt <scope>` (replaces `rehunt potential <scope>`)
- Output directory: `targets/<scope>/hunt/` and `targets/<scope>/hunt-summary.json`
- Env keys: `REHUNT_RUN_HUNT`, `REHUNT_HUNT_*` (legacy `REHUNT_RUN_POTENTIAL` and
  `REHUNT_POTENTIAL_*` remain accepted as fallback aliases)
- Store / Memory: `hunt_vulns` (legacy `potential_vulns` records migrate automatically on load)

---

## Workspace & Output Layout

| Path | Contents |
|---|---|
| `targets/<scope>/<stage>/` | Normalized per-stage outputs (`assets/`, `dns/`, `live/`, `active/`, …) |
| `targets/<scope>/javascript/` | Downloaded bundles, recovered sourcemaps, `secrets.json`, `endpoints.json` |
| `targets/<scope>/origin/` | Passive OriginIP outputs (`origins.txt`, `origins-evidence.txt`, `origin-report.md`) |
| `targets/<scope>/hunt/` | Vulnerability findings (`findings.json`, `findings.md`, `hunt-tests.txt`, `hunt-tests.json`) |
| `targets/<scope>/store/assets.db` | Incremental SQLite WAL asset store |
| `targets/<scope>/store/assets.json` | Compact JSON store snapshot synced at run completion |
| `targets/<scope>/store/snapshots/` | Per-run snapshots compared by `rehunt diff` |
| `targets/<scope>/store/fingerprints.json` | Stage input checkpoints written incrementally |
| `targets/<scope>/recon-summary.json` | Recon run manifest (statuses, counts, timings, network summary) |
| `targets/<scope>/hunt-summary.json` | Hunt-phase run manifest |
| `logs/recon-<scope>-<run>.{log,jsonl}` | Human and structured JSONL run logs |
| `memory/<scope>.json` | Cross-stage atomic JSON state |

Generate a standalone HTML + Chromium PDF summary report (offline-capable):

```bash
python3 scripts/make_recon_pdf.py example.com --no-exit-check
```

---

## Documentation

- [`architecture.md`](architecture.md) — module architecture and data flow
- [`docs/HOW_REHUNT_WORKS.md`](docs/HOW_REHUNT_WORKS.md) — stage-by-stage walkthrough
- [`docs/ORIGIN_DISCOVERY.md`](docs/ORIGIN_DISCOVERY.md) — passive OriginIP stage & OPSEC controls
- [`docs/VPS_BATCH_RUNBOOK.md`](docs/VPS_BATCH_RUNBOOK.md) — batch scanning and output hygiene
- [`CHANGELOG.md`](CHANGELOG.md) — release history and breaking changes

## Development & License

```bash
python3 -m pytest tests/ -q -rs
```

MIT License — see [`LICENSE`](LICENSE). Third-party notices: [`tools/recon/originip_engine/LICENSE`](tools/recon/originip_engine/LICENSE).
