# Passive origin-IP discovery (recon stage)

Rehunt includes the [OriginIP 2.0](https://github.com/maldevo/originip)
discovery engine as a recon stage. It collects evidence-backed origin-IP
candidates for targets that may sit behind a CDN or WAF.

> **Passive by design.** The stage runs OriginIP in `passive` mode. It makes
> no request to the target for favicon/WAF detection and never connects to a
> discovered candidate address. It does not validate, bypass, scan, or exploit
> anything. A candidate is a hypothesis supported by observations — not proof
> that an origin was found.

## Where it runs

`Origin Exposure Discovery` runs after `ASN Discovery` in every profile
(`fast`, `standard`, `deep`, `stealth`). Disable it for one run with:

Run:

```bash
REHUNT_RUN_ORIGIN=0 rehunt recon example.com
```

## Output

Everything is written under `targets/<scope>/origin/`:

| File | Contents |
|---|---|
| `origins.txt` | Candidate IPs only (merged incrementally, never wiped) |
| `origins-evidence.txt` | Human-readable line per candidate: state, confidence, CDN verdict, evidence sources |
| `origin-candidates.json` | Short candidate document (state, confidence, CDN verdict, source list) |
| `origin-run.json` | Full run record: every observation, provider result, error and configuration |
| `origin-report.md` | Markdown research report generated from the run record |
| `http_cache/` | TTL cache of provider HTTP responses (safe to delete) |

Candidates are also stored in the asset store under the `origins` collection,
with metadata (`state`, `confidence`, `evidence_classes`, `evidence_sources`,
`cdn_verdict`, `hostnames`, …). They appear in `recon-summary.json` counts and
in `--diff` snapshots.

## Evidence sources

Default keyless providers:

- current DNS (A/AAAA/CNAME);
- curated subdomain labels (`origin`, `direct`, `backend`, …);
- split-DNS siblings next to a CDN-fronted `www` or apex;
- SPF, MX and non-SPF TXT address literals;
- crt.sh and Cert Spotter certificate hostnames;
- URLScan, AlienVault/OTX and DNS-history sources.

When a key is configured, the matching provider is enabled automatically:
Shodan, ViewDNS, SecurityTrails, VirusTotal, Chaos, FullHunt, ZoomEye and
GreyNoise. Rehunt reads its own key store (`SHODAN_API_KEY`,
`SECURITYTRAILS_API_KEY`, …) and `ORIGINIP_*` environment variables; the
OriginIP-specific variables (and an optional `ORIGINIP_CONFIG` file) take
precedence.

## Reading the result

OriginIP assigns a lifecycle state:

- `DISCOVERED` — one source returned the address.
- `CORRELATED` — at least two independent evidence groups support it.
- `INCONCLUSIVE` — evidence is insufficient or contradictory.
- `NOT_SUPPORTED` — strong CDN/WAF evidence (or negative validation) rejects
  the origin claim. These are kept in `origin-candidates.json` for auditing
  and excluded from `origins.txt`.
- `VALIDATED` — never produced during recon, because recon does not validate.

Confidence is a documented heuristic over evidence *classes*, not a
probability. Two passive-DNS vendors count as one class, so they cannot
manufacture confidence. Treat `CORRELATED` addresses as the best next step for
manual review, not as confirmed origins.

## Tuning

Profile values can also be overridden with environment variables:

| Variable | Default (standard) | Meaning |
|---|---|---|
| `REHUNT_ORIGIN_LIMIT` | `500` | Maximum unique candidates |
| `REHUNT_ORIGIN_HOSTNAMES` | `200` | Maximum CT/passive hostnames resolved |
| `REHUNT_ORIGIN_CACHE_TTL` | `3600` | Provider HTTP cache TTL (seconds) |
| `REHUNT_WORKERS` | `4` | Provider concurrency |
| `REHUNT_RATE` | `10.0` | Request rate (capped at 10/s for this stage) |

## Policy, OPSEC, and scope guarantees

- **Scope & CIDR enforcement (`scope.yaml`)** — targets matching `out_of_scope`
  (including IPv4/IPv6 CIDR blocks such as `198.51.100.0/24`) are rejected
  before execution, and returned candidate observations/IPs are filtered against
  both domain and CIDR exclusions.
- **Tor / SOCKS5h DNS guard** — when `NetworkConfig.proxy` uses `socks5h://`,
  local UDP DNS resolution inside OriginIP's host resolver is disabled unless
  `REHUNT_ALLOW_DIRECT_DNS=1` (or `REHUNT_ORIGIN_ALLOW_DIRECT_DNS=1`) is set.
- **HTTP transport parity** — provider sessions honor ReHunt's global
  `core.rate` token bucket, `NetworkConfig` proxy, TLS verification / proxy CA,
  timeout, and browser identity headers.

## Upstream and license

The engine is vendored under `tools/recon/originip_engine/` from
<https://github.com/maldevo/originip> (MIT; see
[`tools/recon/originip_engine/LICENSE`](../tools/reconip_notice) -> [`tools/recon/originip_engine/LICENSE`](../tools/recon/originip_engine/LICENSE) and [`tools/recon/originip_engine/README.md`](../tools/recon/originip_engine/README.md)).
The ReHunt integration boundary lives in `tools/recon/originip.py` and
`roles/recon/origin.py`; upstream MIT attribution and third-party notices are
preserved verbatim.
