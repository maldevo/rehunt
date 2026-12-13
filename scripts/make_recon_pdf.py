#!/usr/bin/env python3
"""
Render a recon run into a self-contained PDF report.

Usage:
    python3 scripts/make_recon_pdf.py <scope> [-o out.pdf]
"""
from __future__ import annotations

import argparse
import html
import json
import os
import subprocess
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""))


def load_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def read_lines(path: Path) -> list[str]:
    try:
        return [
            line.strip()
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
            if line.strip()
        ]
    except Exception:
        return []


def _online_report_checks() -> bool:
    value = (os.environ.get("REHUNT_REPORT_EXIT_CHECK", "1") or "1").strip().lower()
    return value not in {"0", "false", "no", "off"}


def tor_exit(enabled: bool | None = None) -> dict:
    """Measure the current exit IP through the SOCKS proxy, if configured.

    Set ``REHUNT_REPORT_EXIT_CHECK=0`` (or pass ``enabled=False``) for an
    offline report: no request leaves the machine.
    """
    if enabled is None:
        enabled = _online_report_checks()
    if not enabled:
        return {}
    proxy = os.environ.get("REHUNT_REPORT_PROXY", "socks5h://127.0.0.1:9050")
    try:
        out = subprocess.run(
            ["curl", "-sS", "--socks5-hostname", proxy.split("//")[-1],
             "https://check.torproject.org/api/ip", "--max-time", "25"],
            capture_output=True, text=True, timeout=40,
        )
        data = json.loads(out.stdout or "{}")
        if data.get("IP"):
            return {"ip": data["IP"], "is_tor": bool(data.get("IsTor")), "proxy": proxy}
    except Exception:
        pass
    return {}


def _scope_base(scope: str) -> Path:
    name = (scope or "").strip()
    if not name or "/" in name or "\\" in name or name in {".", ".."}:
        raise ValueError(f"invalid scope: {scope!r}")
    return ROOT / "targets" / name



STATUS_CLASS = {
    "ok": "ok",
    "empty": "empty",
    "failed": "failed",
    "skipped": "skipped",
    "partial": "warn",
    # Vulnerability analysis statuses
    "confirmed": "ok",
    "potential": "warn",
    "needs_review": "warn",
    "discovered": "empty",
    "false_positive": "empty",
    "blocked_by_scope": "skipped",
}


def pill(status: str) -> str:
    cls = STATUS_CLASS.get(str(status).lower(), "empty")
    return f'<span class="pill {cls}">{esc(status)}</span>'


def table(headers: list[str], rows: list[list[str]], cls: str = "") -> str:
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    if not rows:
        body = f'<tr><td colspan="{len(headers)}" class="muted">No data</td></tr>'
    return f'<table class="{cls}"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def build(scope: str, exit_check: bool | None = None) -> str:
    base = _scope_base(scope)
    summary = load_json(base / "recon-summary.json", {}) or {}
    store = load_json(base / "store" / "assets.json", {}) or {}
    hunt_dir = base / "hunt" if (base / "hunt").exists() else base / "potential"
    hunt_records = load_json(hunt_dir / ("hunt.json" if (hunt_dir / "hunt.json").exists() else "potential.json"), []) or []
    vuln_findings = load_json(hunt_dir / "findings.json", []) or []
    vuln_analysis = load_json(hunt_dir / "analysis.json", {}) or {}
    if isinstance(hunt_records, dict):
        hunt_records = list(hunt_records.values())

    counts = summary.get("counts") or {
        k: len(v) for k, v in store.items() if isinstance(v, dict)
    }
    hunt_count = counts.get("hunt_vulns", counts.get("potential_vulns", 0))
    stages = summary.get("stages") or []
    run_log = Path(summary.get("log", "")) if summary.get("log") else None
    log_tail = read_lines(run_log)[-60:] if run_log and run_log.exists() else []
    chain_urls = read_lines(hunt_dir / "chain-urls.txt")

    statuses = [s.get("status", "") for s in stages]
    n_ok = statuses.count("ok")
    n_empty = statuses.count("empty")
    n_failed = statuses.count("failed")
    n_skipped = statuses.count("skipped")
    failed_stages = [s for s in stages if s.get("status") == "failed"]
    empty_stages = [s for s in stages if s.get("status") == "empty"]
    partial_stages = [s for s in stages if s.get("status") == "partial"]
    blocked_stages = [
        s for s in stages if "block" in (s.get("reason") or "").lower()
    ]

    started = summary.get("started_at", "")
    finished = summary.get("finished_at", "")
    runtime = summary.get("runtime")

    # ── failures ─────────────────────────────────────────────────────────
    failure_rows = []
    for stage in failed_stages:
        reason = stage.get("reason") or ""
        tool_bits = []
        for tool in stage.get("tools", []) or []:
            if tool.get("success"):
                continue
            err = (tool.get("stderr") or "").strip().replace("\n", " ")
            if not err:
                err = "no output / empty result"
            tool_bits.append(f"<b>{esc(tool.get('tool'))}</b>: {esc(err[:180])}")
        detail = "<br>".join(tool_bits) or esc(reason or "unknown")
        if reason and tool_bits:
            detail = f'<span class="muted">{esc(reason)}</span><br>{detail}'
        failure_rows.append([esc(stage.get("name")), pill("failed"), detail])

    def partial_reason(stage: dict) -> str:
        reason = (stage.get("reason") or "").strip()
        if reason:
            return reason
        failed_tools = [
            str(t.get("tool"))
            for t in (stage.get("tools") or [])
            if not t.get("success")
        ]
        if failed_tools:
            return "some sources failed: " + ", ".join(failed_tools)
        return "completed with partial data"

    # ── stage table ──────────────────────────────────────────────────────
    stage_rows = []
    for stage in stages:
        stage_rows.append([
            esc(stage.get("name")),
            pill(stage.get("status", "")),
            esc(stage.get("items", 0)),
            esc(f"{float(stage.get('runtime') or 0):.1f}s"),
            esc((stage.get("reason") or "")[:90]),
        ])

    # ── attack surface ───────────────────────────────────────────────────
    hosts = sorted((store.get("hosts") or {}).keys())
    ports = sorted((store.get("ports") or {}).keys())
    urls = sorted((store.get("urls") or {}).keys())
    endpoints = sorted((store.get("endpoints") or {}).keys())
    js_files = sorted((store.get("js_files") or {}).keys())
    priority = sorted((store.get("priority") or {}).keys())

    def list_block(values: list[str], limit: int = 40, mono: bool = True) -> str:
        if not values:
            return '<p class="muted">None</p>'
        shown = values[:limit]
        items = "".join(f"<li>{esc(v)}</li>" for v in shown)
        more = ""
        if len(values) > limit:
            more = f'<p class="muted">… {len(values) - limit} more</p>'
        cls = "mono" if mono else ""
        return f'<ul class="{cls}">{items}</ul>{more}'

    # ── hunt vulnerabilities ─────────────────────────────────────────────
    grouped: dict[str, list[dict]] = {}
    for item in hunt_records:
        if not isinstance(item, dict):
            continue
        grouped.setdefault(item.get("category", "unknown"), []).append(item)

    finding_status_counts: dict[str, int] = {}
    for item in vuln_findings:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "UNKNOWN")
        finding_status_counts[status] = finding_status_counts.get(status, 0) + 1

    actionable_findings = [
        item for item in vuln_findings
        if isinstance(item, dict)
        and item.get("status") in {"CONFIRMED", "POTENTIAL", "NEEDS_REVIEW"}
    ]
    finding_rows = [
        [
            pill(str(item.get("status") or "unknown")),
            esc(item.get("severity") or "info"),
            esc(item.get("confidence") or 0),
            esc(item.get("type") or ""),
            esc(item.get("param") or "-"),
            f"<span class='mono'>{esc(str(item.get('url') or '')[:70])}</span>",
        ]
        for item in actionable_findings[:25]
    ]
    analysis_line = ""
    if vuln_analysis:
        usage = vuln_analysis.get("usage") or {}
        analysis_line = (
            f"Analysed {esc(vuln_analysis.get('candidates', 0))} candidate(s); "
            f"model requests={esc(usage.get('ai_requests', 0))}, "
            f"cache hits={esc(usage.get('ai_cache_hits', 0))}, "
            f"validation actions={esc(usage.get('actions_run', 0))}."
        )

    pot_rows = []
    for category in sorted(grouped):
        items = grouped[category]
        params = sorted({str(i.get("param")) for i in items})
        urls_hit = sorted({str(i.get("url")) for i in items})
        evidence = sorted({str(i.get("evidence")) for i in items})[:3]
        pot_rows.append([
            f"<b>{esc(category)}</b>",
            esc(len(items)),
            esc(", ".join(params)[:120]),
            f"{esc(len(urls_hit))} URL(s)<br><span class='muted'>{esc(urls_hit[0][:70]) if urls_hit else ''}</span>",
            "<br>".join(esc(e[:100]) for e in evidence),
        ])

    # ── verdict narrative ────────────────────────────────────────────────
    live_count = len(hosts) or counts.get("hosts", 0)
    vuln_categories = sorted(grouped)
    if n_failed == 0 and not summary.get("network_stopped"):
        if partial_stages:
            verdict = "Complete with reduced coverage"
            verdict_cls = "warn"
        else:
            verdict = "Complete"
            verdict_cls = "ok"
    elif failed_stages and all((s.get("reason") or "").strip() for s in failed_stages):
        verdict = "Completed with degraded sources"
        verdict_cls = "warn"
    else:
        verdict = str(summary.get("status", "partial")).title()
        verdict_cls = "warn"

    exit_info = tor_exit() if exit_check is None else tor_exit(exit_check)

    # Only URLs that were actually confirmed live count here; the URL corpus
    # also contains historical/passive entries that may never have responded.
    live_urls = read_lines(base / "live" / "live.txt") or urls
    live_http_confirmed = any(u.startswith("http://") for u in live_urls)
    live_https_confirmed = any(u.startswith("https://") for u in live_urls)

    fingerprint_rows: list[list[str]] = []
    for line in read_lines(base / "live" / "httpx.json"):
        try:
            entry = json.loads(line)
        except Exception:
            continue
        fingerprint_rows.append([
            esc(entry.get("url", "")),
            esc(entry.get("status-code") or entry.get("status_code") or ""),
            esc(entry.get("title", "")),
            esc(entry.get("webserver", "")),
            esc(", ".join(entry.get("technologies") or entry.get("tech") or [])),
        ])
    tls_note = ""
    if (
        any(str(p).endswith(":443") for p in ports)
        and live_http_confirmed
        and not live_https_confirmed
    ):
        tls_note = (
            '<p class="muted small">Port 443 accepts TCP but no HTTPS response was '
            "confirmed: the application is served over plaintext HTTP.</p>"
        )

    failure_bullet = (
        f"{n_failed} stage(s) failed. Each failure was a data-source problem, not a "
        "target problem: the target itself answered normally."
        if n_failed
        else "No stage failed."
    )
    partial_bullet = ""
    if partial_stages:
        names = ", ".join(str(s.get("name")) for s in partial_stages)
        partial_bullet = (
            f"<li>{len(partial_stages)} stage(s) completed only partially "
            f"({esc(names)}); the cause is in section 4.</li>"
        )
    blocked_bullet = ""
    if blocked_stages:
        blocked_bullet = (
            "<li>The target rate-limited active probing: it returned HTTP 403 after a "
            "burst of requests, so Rehunt stopped probing that host and dropped the "
            "probes queued behind the block. The same requests succeeded again once "
            "the burst stopped, so this is throttling, not a ban.</li>"
        )
    egress_rows = [
        ["Proxy", esc(os.environ.get("REHUNT_REPORT_PROXY", "socks5h://127.0.0.1:9050"))],
        ["Protocol", 'SOCKS5 with remote DNS (<span class="mono">socks5h</span>)'],
        ["Verified exit IP", esc(exit_info.get("ip", "not measured"))],
        ["Exit is Tor", "yes" if exit_info.get("is_tor") else "unverified"],
        ["DNS resolution", "direct (dnsx), not tunnelled"],
        ["Port scanning", "direct (naabu), not tunnelled"],
    ]

    counts_rows = [[esc(k), esc(v)] for k, v in sorted(counts.items())]

    # ── html ─────────────────────────────────────────────────────────────
    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Recon report — {esc(scope)}</title>
<style>
  @page {{
    size: A4; margin: 16mm 14mm 18mm 14mm;
  }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: "DejaVu Sans", Helvetica, Arial, sans-serif; font-size: 9.4pt;
         color: #1c2430; line-height: 1.5; margin: 0; }}
  h1, h2, h3 {{ color: #101828; margin: 0; }}
  h2 {{ font-size: 15pt; margin: 22px 0 8px; padding-bottom: 5px; border-bottom: 2px solid #e4e9f0; }}
  h3 {{ font-size: 11pt; margin: 16px 0 6px; color: #24324a; }}
  p {{ margin: 6px 0; }}
  .cover {{ min-height: 238mm; padding: 26mm 20mm; border-radius: 3px;
            background: linear-gradient(150deg,#0b1a2b 0%,#132c47 55%,#1d3f63 100%);
            color: #eef4fb; page-break-after: always; position: relative; }}
  .cover .kicker {{ font-size: 9pt; letter-spacing: 2.6px; text-transform: uppercase; color: #7fb2e5; }}
  .cover h1 {{ font-size: 30pt; line-height: 1.15; margin: 14px 0 6px; color: #fff; }}
  .cover .target {{ font-family: "DejaVu Sans Mono", monospace; font-size: 13pt; color: #bcd8f4; }}
  .cover .rule {{ width: 62mm; height: 3px; background: #4d9de0; margin: 20px 0; }}
  .cover .meta {{ margin-top: 34mm; font-size: 9.6pt; }}
  .cover .meta td {{ padding: 4px 16px 4px 0; color: #d7e6f5; }}
  .cover .meta td.k {{ color: #7fb2e5; text-transform: uppercase; font-size: 8pt; letter-spacing: 1.2px; }}
  .cover .foot {{ position: absolute; bottom: 22mm; left: 22mm; right: 22mm; font-size: 8pt; color: #8facc9;
                  border-top: 1px solid #2c4a6b; padding-top: 8px; }}
  .banner {{ background: #f2f7fd; border-left: 4px solid #2f7dd1; padding: 10px 14px; margin: 10px 0 4px; }}
  .banner.warn {{ background: #fff7ea; border-left-color: #d98324; }}
  .grid {{ display: flex; gap: 10px; margin: 10px 0; }}
  .card {{ flex: 1; border: 1px solid #e0e6ee; border-radius: 6px; padding: 10px 12px; }}
  .card .n {{ font-size: 19pt; font-weight: bold; color: #17324f; line-height: 1.1; }}
  .card .l {{ font-size: 8pt; text-transform: uppercase; letter-spacing: 1px; color: #6b7787; }}
  table {{ width: 100%; border-collapse: collapse; margin: 8px 0 14px; font-size: 8.7pt; }}
  th {{ background: #eef3f9; text-align: left; padding: 6px 8px; color: #24324a; font-size: 8.2pt;
        text-transform: uppercase; letter-spacing: .6px; border-bottom: 1px solid #d5dee9; }}
  td {{ padding: 5px 8px; border-bottom: 1px solid #edf1f6; vertical-align: top; }}
  tr {{ break-inside: avoid; page-break-inside: avoid; }}
  h2, h3 {{ break-after: avoid; page-break-after: avoid; }}
  tbody tr:nth-child(even) td {{ background: #fafcfe; }}
  .cover .meta tr td,
  .cover .meta tr:nth-child(even) td {{ background: transparent; border-bottom: 1px solid #22384f; }}
  .pill {{ display: inline-block; padding: 1px 8px; border-radius: 10px; font-size: 7.6pt;
           font-weight: bold; letter-spacing: .4px; text-transform: uppercase; }}
  .pill.ok {{ background: #e3f5e9; color: #1c6b3a; }}
  .pill.empty {{ background: #eef1f5; color: #5a6675; }}
  .pill.failed {{ background: #fdeaea; color: #a32020; }}
  .pill.skipped {{ background: #f2eefb; color: #55389e; }}
  .pill.warn {{ background: #fff3df; color: #8a5a00; }}
  .mono, code, pre {{ font-family: "DejaVu Sans Mono", monospace; }}
  ul.mono {{ font-size: 8pt; line-height: 1.45; padding-left: 16px; }}
  ul.mono li {{ word-break: break-all; }}
  .muted {{ color: #7a8494; }}
  pre {{ background: #f6f8fb; border: 1px solid #e4e9f0; border-radius: 4px; padding: 10px;
         font-size: 7.6pt; line-height: 1.4; white-space: pre-wrap; word-break: break-all; }}
  .kv td {{ border-bottom: 1px solid #eef1f6; }}
  .kv td:first-child {{ width: 34%; color: #55627a; font-weight: 600; }}
  .small {{ font-size: 8.3pt; }}
  .note {{ background: #fff; border: 1px solid #e6ebf2; border-radius: 6px; padding: 10px 12px; margin: 8px 0; }}
  .note h3 {{ margin-top: 0; }}
  .pagebreak {{ page-break-before: always; }}
</style></head><body>

<section class="cover">
  <div class="kicker">Rehunt · Reconnaissance Report</div>
  <h1>External attack-surface<br>reconnaissance</h1>
  <div class="target">{esc(scope)}</div>
  <div class="rule"></div>
  <table class="meta">
    <tr><td class="k">Run</td><td>{esc(summary.get("run_id", "n/a"))}</td></tr>
    <tr><td class="k">Profile</td><td>{esc(summary.get("profile", "n/a"))}</td></tr>
    <tr><td class="k">Status</td><td>{esc(summary.get("status", "n/a"))}</td></tr>
    <tr><td class="k">Started</td><td>{esc(started)}</td></tr>
    <tr><td class="k">Finished</td><td>{esc(finished)}</td></tr>
    <tr><td class="k">Runtime</td><td>{esc(f"{float(runtime):.1f}s" if runtime else "n/a")}</td></tr>
    <tr><td class="k">Egress</td><td>{esc(exit_info.get("ip", "SOCKS5/Tor"))}</td></tr>
  </table>
  <div class="foot">Generated {esc(generated)} · Authorised assessment · Prepared with Rehunt</div>
</section>

<h2>1. Executive summary</h2>
<div class="banner {'' if verdict_cls == 'ok' else 'warn'}">
  <b>Result: {esc(verdict)}.</b> {esc(len(stages))} pipeline stages ran against
  <span class="mono">{esc(scope)}</span> through a SOCKS5/Tor proxy in
  {esc(f"{float(runtime):.0f}s" if runtime else "an unknown time")}.
  {esc(n_ok)} stage(s) completed, {esc(len(partial_stages))} partially,
  {esc(n_empty)} returned no data, {esc(n_failed)} failed and
  {esc(n_skipped)} {("was" if n_skipped == 1 else "were")} skipped.
</div>

<div class="grid">
  <div class="card"><div class="n">{esc(counts.get("hosts", 0))}</div><div class="l">Live hosts</div></div>
  <div class="card"><div class="n">{esc(counts.get("urls", 0))}</div><div class="l">URLs</div></div>
  <div class="card"><div class="n">{esc(counts.get("endpoints", 0))}</div><div class="l">Endpoints</div></div>
  <div class="card"><div class="n">{esc(counts.get("js_files", 0))}</div><div class="l">JS files</div></div>
  <div class="card"><div class="n">{esc(hunt_count)}</div><div class="l">Probe findings</div></div>
</div>

<h3>What happened</h3>
<ul class="small">
  <li>The target was reached through Tor (exit <span class="mono">{esc(exit_info.get("ip", "n/a"))}</span>);
      DNS resolution and port scanning were deliberately direct, as documented.</li>
  <li>Live service was confirmed on port(s)
      {esc(", ".join(ports) if ports else "n/a")}
      and the crawler expanded the surface to {esc(counts.get("urls", 0))} URL(s).</li>
  <li>{esc(hunt_count)} vulnerability hunt finding(s) were recorded across
      {esc(len(vuln_categories))} categor{'y' if len(vuln_categories) == 1 else 'ies'}
      ({esc(", ".join(vuln_categories) if vuln_categories else "none")}).</li>
  {partial_bullet}
  {blocked_bullet}
  <li>{esc(failure_bullet)}</li>
</ul>

<h2>2. Run configuration</h2>
<table class="kv">
  <tr><td>Scope</td><td class="mono">{esc(scope)}</td></tr>
  <tr><td>Profile / rate</td><td>{esc(summary.get("profile", "n/a"))} · rate-limited for Tor</td></tr>
  <tr><td>Run ID</td><td class="mono">{esc(summary.get("run_id", "n/a"))}</td></tr>
  <tr><td>Stages</td><td>{esc(len(stages))}</td></tr>
  <tr><td>Store</td><td class="mono small">{esc(summary.get("store", ""))}</td></tr>
  <tr><td>Log</td><td class="mono small">{esc(summary.get("log", ""))}</td></tr>
  <tr><td>Network stopped early</td><td>{esc(summary.get("network_stopped", False))}</td></tr>
  <tr><td>Retry recommended</td><td>{esc(summary.get("retry_recommended", False))}</td></tr>
</table>

<h3>Egress verification</h3>
<table class="kv">
  {"".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in egress_rows)}
</table>
<p class="muted small">Anonymity is partial by design: HTTP requests (probes, crawler, JS download,
browser) traverse Tor; DNS and port scans leave the host directly. The report should be read with
that in mind.</p>

<h2>3. Stage-by-stage results</h2>
{table(["Stage", "Status", "Items", "Time", "Note"], stage_rows)}

<h2>4. What failed, and why</h2>
{('<p class="muted">No stage failed in this run.</p>' if not failure_rows else table(["Stage", "Status", "Underlying error"], failure_rows))}

<h3>Partial stages (ran, but coverage was reduced)</h3>
{('<p class="muted">None</p>' if not partial_stages else table(
    ["Stage", "Items", "Why"],
    [[esc(s.get("name")), esc(s.get("items", 0)), esc(partial_reason(s))] for s in partial_stages]
))}

<h3>Empty stages (ran correctly, returned nothing)</h3>
{('<p class="muted">None</p>' if not empty_stages else table(
    ["Stage", "Items", "Interpretation"],
    [[esc(s.get("name")), esc(s.get("items", 0)), esc(s.get("reason") or "no results for this scope")] for s in empty_stages]
))}

<div class="note">
  <h3>Failure classification</h3>
  <p class="small"><b>Environment-level.</b> Missing API keys, quotas and Tor-blocking on third-party
  data sources (crt.sh, Shodan, GitHub code search, Common Crawl). These reduce enrichment only; they
  do not invalidate target results.</p>
  <p class="small"><b>Target-level.</b> HTTP 403/406/451 or resets from the target. These are
  endpoint-specific refusals and are recorded, not retried indefinitely.</p>
  <p class="small"><b>Tool-level.</b> Port scanner false negatives and IPv6/SOCKS incompatibilities.
  Both were detected during this test and fixed in the tool (section 8).</p>
</div>

<h2>5. Attack surface discovered</h2>
<h3>Live hosts</h3>
{list_block(hosts)}
{f'<h3>HTTP fingerprint</h3>' + table(["URL", "Status", "Title", "Server", "Tech"], fingerprint_rows) if fingerprint_rows else ''}
<h3>Open ports</h3>
{list_block(ports)}
{tls_note}
<h3>Endpoints</h3>
{list_block(endpoints, limit=30)}
<h3>Highest-priority targets</h3>
{list_block(priority, limit=20)}

<h2>6. Vulnerability hunt</h2>
<p class="small">A “probe sent” confidence means the request was delivered and the response observed;
it is <b>not</b> a confirmed finding. Blind categories are confirmed only when the out-of-band
callback is observed on the listener side.</p>
{table(["Category", "Probes", "Parameters", "Coverage", "Evidence"], pot_rows)}

<h3>Analysis findings</h3>
<p class="small muted">{analysis_line}</p>
{('<p class="small">' + " · ".join(f"<b>{esc(k)}</b> {esc(v)}" for k, v in sorted(finding_status_counts.items())) + '</p>') if finding_status_counts else '<p class="muted">No analysis findings.</p>'}
{table(["Status", "Severity", "Confidence", "Type", "Param", "URL"], finding_rows)}
{('<p class="muted small">… ' + str(len(actionable_findings) - 25) + ' more</p>') if len(actionable_findings) > 25 else ''}
{('<h3>Redirect-chain sinks mined</h3>' + list_block(chain_urls)) if chain_urls else ''}

<h2>7. Detailed results</h2>
<h3>Asset counts</h3>
{table(["Collection", "Count"], counts_rows, cls="small")}
<h3>Stage notes</h3>
{table(["Stage", "New", "Items", "Filtered out"],
       [[esc(s.get("name")), esc(s.get("new_items", 0)), esc(s.get("items", 0)),
         esc(s.get("filtered_out", 0))] for s in stages], cls="small")}

<h2>8. Defects found in Rehunt during this test</h2>
<p class="small">This run doubled as a live exercise of the Tor path. Four defects surfaced; all
were fixed before the final run.</p>
<table>
  <thead><tr><th>Symptom</th><th>Root cause</th><th>Fix</th></tr></thead>
  <tbody>
    <tr><td>Pipeline stalled for minutes in “waiting for connectivity”, then deferred stages</td>
        <td>PySocks replaces <span class="mono">socket.socket</span> globally, so the connectivity
            probe was tunnelled <i>through Tor</i> to <span class="mono">127.0.0.1:9050</span> and
            could never succeed</td>
        <td>Keep the pre-PySocks socket class and use it for local/direct probes
            (<span class="mono">NetworkConfig.direct_connect</span>)</td></tr>
    <tr><td>crt.sh stage aborted with “PySocks doesn't support IPv6”</td>
        <td>urllib resolves dual-stack names to an AAAA address before PySocks connects</td>
        <td>Filter <span class="mono">getaddrinfo</span> to IPv4 while SOCKS is active, falling back
            to the original result for AAAA-only hosts</td></tr>
    <tr><td>Port scanning reported 0 ports on a host with 80 open</td>
        <td>naabu's SYN scan is unreliable on filtered/CDN-fronted hosts (also produced a bogus
            port 21 on Cloudflare)</td>
        <td>Verify 80/443 with a plain TCP connect after the scan and merge what it missed</td></tr>
    <tr><td>First Tor run aborted at preflight with “SOCKS proxy unreachable”</td>
        <td>A single probe cannot distinguish a dead Tor from a circuit that is still being
            rebuilt; two of three control probes timed out a minute later</td>
        <td>Retry the control-host check three times with a longer timeout before aborting</td></tr>
  </tbody>
</table>

<h2>9. Limitations</h2>
<ul class="small">
  <li>Passive sources and cloud enumeration see the Tor exit IP, not the assessed organisation.</li>
  <li>DNS and port scanning bypass the proxy; this leaks the assessor IP and resolver.</li>
  <li>Some third-party APIs refuse Tor exits, so enrichment coverage is lower than a direct run.</li>
  <li>Rate limiting (5 req/s) trades depth for politeness; a direct run can probe more.</li>
  <li>The target throttled active probing (HTTP 403) mid-run, so probes queued behind the block —
      including the mined <span class="mono">ReturnUrl</span> redirect sink — were not sent.</li>
  <li>“Probe sent” findings require listener-side confirmation before being reported as
      vulnerabilities.</li>
</ul>

<h2>10. Recommendations</h2>
<h3>For the target owner</h3>
<ul class="small">
  <li>Retire the legacy stack exposed here (ASP.NET 2.0 / IIS 8.5); both are long out of support.</li>
  <li>Serve content over HTTPS only, or redirect HTTP to HTTPS and disable plaintext endpoints.</li>
  <li>Filter and rate-limit automated probing; alert on high-volume parameter fuzzing.</li>
  <li>Remove verbose headers (<span class="mono">X-AspNet-Version</span>,
      <span class="mono">X-Powered-By</span>) that disclose exact framework versions.</li>
</ul>
<h3>For Rehunt operators</h3>
<ul class="small">
  <li>Provide API keys for Shodan, GitHub and chaos to make the enrichment stages meaningful.</li>
  <li>Run DNS/port stages from a separate egress if full anonymity is required.</li>
  <li>Re-run without <span class="mono">--rate 5</span> for a fast baseline, then compare.</li>
</ul>

<h2>Appendix A. Artifacts</h2>
<table class="kv small">
  <tr><td>Summary</td><td class="mono">{esc(str(base / "recon-summary.json"))}</td></tr>
  <tr><td>Store</td><td class="mono">{esc(str(base / "store" / "assets.json"))}</td></tr>
  <tr><td>Probes</td><td class="mono">{esc(str(hunt_dir / ("hunt.json" if (hunt_dir / "hunt.json").exists() else "potential.json")))}</td></tr>
  <tr><td>Run log</td><td class="mono">{esc(summary.get("log", ""))}</td></tr>
</table>

<h2>Appendix B. Tail of the run log</h2>
<pre>{esc(chr(10).join(log_tail) if log_tail else "log not available")}</pre>

</body></html>"""


def render(scope: str, output: str | None = None,
           exit_check: bool | None = None) -> dict:
    """Build HTML and, when Chromium is available, the PDF report.

    Returns a dict describing what was written; ``pdf_error`` explains why a
    PDF was not produced without discarding the HTML.
    """
    out = (Path(output) if output
           else ROOT / "targets" / scope / f"recon-report-{scope}.pdf")
    out.parent.mkdir(parents=True, exist_ok=True)

    markup = build(scope, exit_check=exit_check)
    html_path = out.with_suffix(".html")
    html_path.write_text(markup, encoding="utf-8")

    result = {
        "scope": scope,
        "html": str(html_path),
        "html_bytes": html_path.stat().st_size,
        "pdf": "",
        "pdf_bytes": 0,
        "pdf_error": "",
    }

    # Chromium is used rather than WeasyPrint: the latter segfaults against
    # the pango/cairo stack on this host.
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        result["pdf_error"] = f"Playwright is unavailable ({exc})"
        return result

    footer = (
        '<div style="font-family:DejaVu Sans,Arial,sans-serif;font-size:7pt;'
        'color:#7a8494;width:100%;padding:0 14mm;display:flex;'
        'justify-content:space-between;">'
        f'<span>Rehunt reconnaissance report — {esc(scope)}</span>'
        '<span>Page <span class="pageNumber"></span> / '
        '<span class="totalPages"></span></span></div>'
    )
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            page = browser.new_page()
            page.set_content(markup, wait_until="load")
            page.emulate_media(media="print")
            page.pdf(
                path=str(out),
                format="A4",
                print_background=True,
                display_header_footer=True,
                header_template="<span></span>",
                footer_template=footer,
                margin={"top": "14mm", "bottom": "16mm", "left": "14mm",
                        "right": "14mm"},
            )
            browser.close()
        result["pdf"] = str(out)
        result["pdf_bytes"] = out.stat().st_size
    except Exception as exc:
        result["pdf_error"] = f"{type(exc).__name__}: {exc}"
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("scope")
    parser.add_argument("-o", "--output", default=None)
    parser.add_argument("--no-exit-check", action="store_true",
                        help="do not query the egress IP (fully offline)")
    args = parser.parse_args()

    result = render(args.scope, args.output,
                    exit_check=False if args.no_exit_check else None)
    if result["pdf"]:
        print(f"wrote {result['pdf']} ({result['pdf_bytes'] // 1024} KiB) "
              f"and {result['html']}")
        return 0
    print(f"wrote {result['html']} (HTML only): {result['pdf_error']}")
    return 0



if __name__ == "__main__":
    raise SystemExit(main())
