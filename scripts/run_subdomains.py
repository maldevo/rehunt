#!/usr/bin/env python3
"""
Expand a program's recon from root domains to every in-scope subdomain.

The root-domain batch writes ``targets/<domain>/assets/subdomains.txt``.  This
runner turns the union of those files into a scoped host list, sweeps it for
live hosts, then runs the full Rehunt pipeline on each live host.

Two phases, both resumable:

  1. sweep  — dnsx → httpx → naabu (top-100, 100 pps) in 500-host chunks with
              a pause between chunks.  Conservative rates, CDN-aware naabu.
  2. recon  — ``scripts/run_targets.py`` on the live hosts, one at a time,
              with the standard profile, reduced workers and a low rate.

Scope handling: ``scope/inscope.txt`` defines what may be touched and
``scope/outofscope.txt`` always wins.  Both can be refreshed from a scope
source you configure (``REHUNT_SCOPE_IN_URL`` / ``REHUNT_SCOPE_OUT_URL``) at
start-up.  Nothing outside the in-scope list is ever handed to a tool.

Run it under a memory-capped systemd scope so one bad target cannot take the
whole VPS down::

    systemd-run --unit=rehunt-subdomains --collect \
      -p MemoryMax=6G -p MemorySwapMax=1G -p Nice=10 \
      --working-directory=/root/rehunt \
      /root/rehunt/.venv/bin/python scripts/run_subdomains.py

Stop a running expansion with::

    systemctl stop rehunt-subdomains          # hard stop
    touch state/subdomains/STOP               # graceful stop after this step

``--stop-after-sweep`` builds the live-host inventory and exits without running
the per-host pipeline.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATE = ROOT / "state" / "subdomains"
LOG_DIR = ROOT / "logs"

# Scope lists are supplied by the operator (e.g. a program's published
# in-scope/out-of-scope files). Point these at your own authorized source.
IN_URL = os.environ.get("REHUNT_SCOPE_IN_URL", "")
OUT_URL = os.environ.get("REHUNT_SCOPE_OUT_URL", "")

LOG_PATH: Path | None = None


# ── small helpers ────────────────────────────────────────────────────────────
def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log(message: str) -> None:
    line = f"[{now()}] {message}"
    print(line, flush=True)
    if LOG_PATH is not None:
        with LOG_PATH.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


def write_lines(path: Path, lines) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        for line in lines:
            handle.write(str(line) + "\n")
    tmp.replace(path)


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip()
    ]


def stop_requested() -> bool:
    return (STATE / "STOP").exists()


def status(payload: dict) -> None:
    STATE.mkdir(parents=True, exist_ok=True)
    payload = dict(payload)
    payload["updated_at"] = now()
    tmp = STATE / ".status.json.tmp"
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    tmp.replace(STATE / "status.json")


# ── scope ────────────────────────────────────────────────────────────────────
def refresh_scope(url: str, path: Path) -> None:
    try:
        from config.network import NetworkConfig

        request = urllib.request.Request(
            url, headers={"User-Agent": "rehunt-subdomain-expansion/1.0"}
        )
        if NetworkConfig.is_proxy_enabled():
            opener = NetworkConfig.get_urllib_opener(retry=False)
            ctx_mgr = opener.open(request, timeout=20)
        else:
            ctx_mgr = urllib.request.urlopen(request, timeout=20)
        with ctx_mgr as response:
            text = response.read().decode("utf-8", errors="ignore")
        if text.lstrip().startswith("#") and "*." in text:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            log(f"scope refreshed: {path.name} ({len(text.splitlines())} lines)")
        else:
            log(f"scope refresh for {path.name} returned unexpected content; keeping cache")
    except Exception as exc:  # noqa: BLE001 - offline is not fatal
        log(f"scope refresh for {path.name} failed ({exc}); keeping cache")


def load_patterns(path: Path):
    wild: list[str] = []
    exact: set[str] = set()
    cidrs = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        value = line.lower().rstrip(".")
        if value.startswith("*."):
            value = value[2:]
            if value:
                wild.append(value)
        elif "/" in value:
            try:
                cidrs.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                pass
        elif re.fullmatch(r"[a-z0-9._-]+", value):
            exact.add(value)
    return wild, exact, cidrs


def normalize_host(line: str) -> str:
    value = line.strip().lower()
    if not value:
        return ""
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value)
    value = value.split("/", 1)[0]
    value = value.split("@", 1)[-1]
    value = value.split(":", 1)[0]
    value = value.rstrip(".")
    if not value or " " in value or "*" in value or "?" in value:
        return ""
    if "." not in value or len(value) > 253:
        return ""
    return value


def matches(host: str, wild: list[str], exact: set[str]) -> bool:
    if host in exact:
        return True
    return any(host == suffix or host.endswith("." + suffix) for suffix in wild)


def in_cidr(host: str, cidrs) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in network for network in cidrs)


def collect_candidates(targets_dir: Path) -> dict[str, str]:
    """host -> first root domain whose assets file contained it."""
    found: dict[str, str] = {}
    files = sorted(targets_dir.glob("*/assets/subdomains.txt"))
    for path in files:
        root = path.parent.parent.name
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            host = normalize_host(line)
            if host and host not in found:
                found[host] = root
    log(f"read {len(files)} assets/subdomains.txt files → {len(found)} unique hostnames")
    return found


def split_scope(candidates: dict[str, str], in_wild, in_exact, out_wild, out_exact, out_cidrs):
    allowed: list[str] = []
    blocked: list[tuple[str, str]] = []
    unlisted: list[str] = []
    for host in sorted(candidates):
        if in_cidr(host, out_cidrs) or matches(host, out_wild, out_exact):
            blocked.append((host, "outofscope"))
        elif matches(host, in_wild, in_exact):
            allowed.append(host)
        else:
            unlisted.append(host)
    return allowed, blocked, unlisted


# ── shell execution ──────────────────────────────────────────────────────────
def run_cmd(command: list[str], timeout: int, label: str) -> subprocess.CompletedProcess:
    log(f"  $ {' '.join(command)}")
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        log(f"  ! {label} timed out after {timeout}s (chunk will be retried)")
        return subprocess.CompletedProcess(command, 124, "", "timeout")
    except FileNotFoundError as exc:
        log(f"  ! {label} binary missing: {exc}")
        return subprocess.CompletedProcess(command, 127, "", str(exc))


# ── wait for the root-domain batch ───────────────────────────────────────────
def busy_processes() -> list[str]:
    try:
        output = subprocess.run(
            ["ps", "-eo", "pid=,args="], capture_output=True, text=True, check=False
        ).stdout
    except Exception:  # noqa: BLE001
        return []
    hits: list[str] = []
    for line in output.splitlines():
        pid, _, command = line.strip().partition(" ")
        if not command or not pid.isdigit() or int(pid) == os.getpid():
            continue
        if "run_subdomains.py" in command:
            continue
        if "run_targets.py" in command or re.search(r"rehunt\.py\s+recon\b", command):
            hits.append(command)
    return hits


def wait_for_idle(poll: int) -> None:
    while True:
        if stop_requested():
            log("STOP file present before sweep; exiting")
            sys.exit(0)
        hits = busy_processes()
        if not hits:
            log("no root-domain recon process is running; starting expansion")
            return
        log(f"waiting for {len(hits)} running recon process(es); next check in {poll}s")
        for command in hits[:3]:
            log(f"  busy: {command[:160]}")
        time.sleep(poll)


# ── phase 1: sweep ───────────────────────────────────────────────────────────
def read_web_hosts(web_jsonl: Path) -> dict[str, dict]:
    rows: dict[str, dict] = {}
    for line in read_lines(web_jsonl):
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = (item.get("host") or item.get("input") or "").lower()
        if not host:
            continue
        status_code = item.get("status_code")
        current = rows.get(host)
        if current is None or _web_rank(status_code) < _web_rank(current.get("status_code")):
            rows[host] = item
    return rows


def _web_rank(status_code) -> int:
    if status_code in (200, 201, 204, 301, 302, 307, 308, 401, 403):
        return 0
    if isinstance(status_code, int) and 200 <= status_code < 500:
        return 1
    return 2


def read_ports(ports_jsonl: Path) -> dict[str, set[int]]:
    rows: dict[str, set[int]] = {}
    for line in read_lines(ports_jsonl):
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = (item.get("host") or item.get("ip") or "").lower()
        port = item.get("port")
        if host and isinstance(port, int):
            rows.setdefault(host, set()).add(port)
    return rows


def sweep(hosts: list[str], args) -> dict:
    work = STATE / "sweep"
    chunks_dir = work / "chunks"
    done_dir = work / "done"
    partial = work / "partial"
    for path in (chunks_dir, done_dir, partial):
        path.mkdir(parents=True, exist_ok=True)

    resolved_partial = partial / "resolved.txt"
    web_partial = partial / "web.jsonl"
    ports_partial = partial / "ports.jsonl"
    for path in (resolved_partial, web_partial, ports_partial):
        path.touch(exist_ok=True)

    chunk_size = max(50, args.chunk_size)
    chunks = [hosts[i : i + chunk_size] for i in range(0, len(hosts), chunk_size)]
    if args.force:
        for marker in done_dir.glob("*.done"):
            marker.unlink()
        (work / "DONE").unlink(missing_ok=True)
        log("force: cleared sweep chunk markers")
    web_all = read_web_hosts(web_partial)
    log(
        f"sweep: {len(hosts)} in-scope hosts, {len(chunks)} chunks of {chunk_size}, "
        f"dns {args.dns_rate}/s, http {args.http_rate}/s, naabu {args.naabu_rate} pps "
        f"top-{args.naabu_top_ports}"
    )

    for index, chunk in enumerate(chunks, 1):
        marker = done_dir / f"{index:05d}.done"
        if marker.exists():
            continue
        if stop_requested():
            log("STOP file present; sweep paused (resume by re-running)")
            break

        chunk_file = chunks_dir / f"{index:05d}.txt"
        write_lines(chunk_file, chunk)
        log(f"sweep chunk {index}/{len(chunks)} ({len(chunk)} hosts)")

        # 1) DNS
        result = run_cmd(
            ["dnsx", "-silent", "-a", "-rl", str(args.dns_rate), "-l", str(chunk_file)],
            timeout=900,
            label="dnsx",
        )
        hard_fail = result.returncode in (124, 127)
        resolved = sorted(
            {
                normalize_host(line)
                for line in (result.stdout or "").splitlines()
                if normalize_host(line)
            }
        )
        if resolved:
            with resolved_partial.open("a", encoding="utf-8") as handle:
                handle.write("\n".join(resolved) + "\n")

        # 2) HTTP — only the resolved hosts.
        web_this: list[str] = []
        if resolved:
            resolved_file = partial / f"{index:05d}-resolved.txt"
            write_lines(resolved_file, resolved)
            result = run_cmd(
                [
                    "httpx",
                    "-silent",
                    "-json",
                    "-l",
                    str(resolved_file),
                    "-rl",
                    str(args.http_rate),
                    "-threads",
                    str(max(10, min(args.http_rate, 50))),
                    "-timeout",
                    "10",
                ],
                timeout=1800,
                label="httpx",
            )
            if result.returncode in (124, 127):
                hard_fail = True
            rows = []
            for line in (result.stdout or "").splitlines():
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                host = (item.get("host") or item.get("input") or "").lower()
                if host:
                    web_this.append(host)
                    rows.append(json.dumps(item))
            if rows:
                with web_partial.open("a", encoding="utf-8") as handle:
                    handle.write("\n".join(rows) + "\n")
            web_all = read_web_hosts(web_partial)
            resolved_file.unlink(missing_ok=True)

        # 3) Port scan the resolved hosts that did not answer HTTP.
        candidates = [host for host in resolved if host not in web_all]
        if candidates:
            # Small sub-batches with an explicit connection budget: a chunk of
            # 500 filtered hosts at naabu's default concurrency (25) used to
            # stall for the full hour.  rate=100 + concurrency=100 + 500 ms
            # port timeout keeps the packet rate the same but finishes in
            # minutes; a failed sub-batch only costs its own timeout.
            batch_size = max(25, args.naabu_batch_size)
            for start in range(0, len(candidates), batch_size):
                batch = candidates[start : start + batch_size]
                scan_file = partial / f"{index:05d}-scan-{start // batch_size:03d}.txt"
                write_lines(scan_file, batch)
                result = run_cmd(
                    [
                        "naabu",
                        "-silent",
                        "-json",
                        "-list",
                        str(scan_file),
                        "-top-ports",
                        str(args.naabu_top_ports),
                        "-rate",
                        str(args.naabu_rate),
                        "-s",
                        "s",
                        "-Pn",
                        "-c",
                        str(max(25, args.naabu_rate)),
                        "-timeout",
                        str(args.naabu_port_timeout),
                        "-retries",
                        "1",
                        "-exclude-cdn",
                    ],
                    timeout=args.naabu_timeout,
                    label="naabu",
                )
                if result.returncode in (124, 127):
                    hard_fail = True
                    log(
                        f"  naabu sub-batch {start // batch_size + 1} of chunk {index} failed; "
                        "leaving chunk for a later retry"
                    )
                if result.stdout:
                    with ports_partial.open("a", encoding="utf-8") as handle:
                        handle.write(result.stdout if result.stdout.endswith("\n") else result.stdout + "\n")
                scan_file.unlink(missing_ok=True)

        if hard_fail:
            log(f"  chunk {index}/{len(chunks)} had a hard tool failure; marker left unset for retry")
        else:
            marker.write_text(now(), encoding="utf-8")
        status(
            {
                "phase": "sweep",
                "chunk": index,
                "chunks": len(chunks),
                "hosts": len(hosts),
                "resolved": len(set(read_lines(resolved_partial))),
                "web_hosts": len(web_all),
            }
        )
        log(
            f"  chunk {index}/{len(chunks)} done: resolved={len(resolved)} "
            f"web_total={len(web_all)}"
        )
        if index < len(chunks) and args.batch_pause:
            time.sleep(args.batch_pause)

    # ── finalise ────────────────────────────────────────────────────────────
    missing = [
        index
        for index in range(1, len(chunks) + 1)
        if not (done_dir / f"{index:05d}.done").exists()
    ]
    resolved_all = sorted(set(read_lines(resolved_partial)))
    web_all = read_web_hosts(web_partial)
    port_all = read_ports(ports_partial)

    live = set(web_all) | set(port_all)
    live = {host for host in live if host}
    write_lines(work / "resolved.txt", resolved_all)
    write_lines(work / "live_hosts.txt", sorted(live))

    best_web = {}
    for host, item in web_all.items():
        best_web[host] = item.get("status_code")
    summary = {
        "generated_at": now(),
        "in_scope_hosts": len(hosts),
        "resolved": len(resolved_all),
        "web_hosts": len(web_all),
        "port_hosts": len(port_all),
        "live_hosts": len(live),
        "chunks_done": len(chunks) - len(missing),
        "chunks_total": len(chunks),
        "web_status": {str(k): sum(1 for v in best_web.values() if v == k) for k in sorted({v for v in best_web.values() if isinstance(v, int)})},
    }
    (work / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if missing:
        log(
            f"sweep incomplete: {len(missing)} of {len(chunks)} chunks failed or were "
            f"stopped (first: {missing[0]}); re-run to retry them"
        )
    else:
        (work / "DONE").write_text(now(), encoding="utf-8")
        log(f"sweep complete: {json.dumps(summary)}")
    return summary


# ── phase 2: full recon on live hosts ────────────────────────────────────────
def get_excluded_zones() -> tuple[str, ...]:
    """Operator-configured wildcard zones to skip (``REHUNT_EXCLUDED_ZONES``).

    Comma-separated zones, e.g. ``REHUNT_EXCLUDED_ZONES=example.com,lab.example.net``.
    Empty by default: no zone is excluded unless the operator configures one.
    """
    raw = os.environ.get("REHUNT_EXCLUDED_ZONES", "")
    return tuple(
        zone.strip().lower().lstrip(".").rstrip(".")
        for zone in raw.split(",")
        if zone.strip()
    )


EXCLUDED_ZONES = get_excluded_zones()


def excluded_host(host: str, zones: tuple[str, ...] | None = None) -> bool:
    name = host.strip().lower().rstrip(".")
    return any(name == zone or name.endswith("." + zone) for zone in (EXCLUDED_ZONES if zones is None else zones))


def priority_key(host: str, web: dict[str, dict], ports: dict[str, set[int]]):
    open_ports = ports.get(host, set())
    non_standard = any(port not in (80, 443) for port in open_ports)
    web_status = (web.get(host) or {}).get("status_code")
    if non_standard:
        rank = 0
    elif web_status in (200, 201, 204, 401, 403):
        rank = 1
    elif open_ports or host in web:
        rank = 2
    else:
        rank = 3
    return (rank, -len(open_ports), host)


def run_recon(args) -> int:
    sweep_dir = STATE / "sweep"
    zones = get_excluded_zones()
    live = read_lines(sweep_dir / "live_hosts.txt")
    skipped = [host for host in live if excluded_host(host, zones)]
    if skipped:
        live = [host for host in live if not excluded_host(host, zones)]
        log(f"recon: skipping {len(skipped)} host(s) in excluded zones ({', '.join(zones)})")
    if not live:
        log("no live hosts found; nothing to recon")
        return 0

    web = read_web_hosts(sweep_dir / "partial" / "web.jsonl")
    ports = read_ports(sweep_dir / "partial" / "ports.jsonl")
    ordered = sorted(live, key=lambda host: priority_key(host, web, ports))
    if args.recon_limit and args.recon_limit > 0:
        ordered = ordered[: args.recon_limit]

    targets_file = STATE / "targets-live.txt"
    write_lines(targets_file, ordered)
    summary_file = LOG_DIR / "batch-subdomains.json"
    log(
        f"recon: {len(ordered)} live host(s), standard profile, "
        f"rate={args.recon_rate} workers={args.recon_workers}, "
        f"naabu top-{args.naabu_top_ports} rate-{args.naabu_rate}"
    )

    env = os.environ.copy()
    env["REHUNT_NAABU_TOP_PORTS"] = str(args.naabu_top_ports)
    env["REHUNT_NAABU_RATE"] = str(args.naabu_rate)
    env["REHUNT_NAABU_CONCURRENCY"] = str(max(25, args.naabu_rate))
    env["REHUNT_NAABU_PORT_TIMEOUT"] = str(args.naabu_port_timeout)
    env["REHUNT_NAABU_SCAN_TYPE"] = "s"
    env["REHUNT_NAABU_SKIP_DISCOVERY"] = "1"
    env["REHUNT_NAABU_TIMEOUT"] = "900"
    env["PYTHONUNBUFFERED"] = "1"

    command = [
        sys.executable,
        "scripts/run_targets.py",
        "--targets-file",
        str(targets_file),
        "--profile",
        args.profile,
        "--rate",
        str(args.recon_rate),
        "--workers",
        str(args.recon_workers),
        "--json-summary",
        str(summary_file),
        "--min-free-gb",
        str(args.min_free_gb),
        "--resume",
        "--no-notify",
    ]
    if args.retry_partial:
        command.append("--retry-partial")
    log(f"  $ {' '.join(command)}")
    status({"phase": "recon", "live": len(ordered), "targets_file": str(targets_file)})
    assert LOG_PATH is not None
    with LOG_PATH.open("a", encoding="utf-8", buffering=1) as handle:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            env=env,
            stdout=handle,
            stderr=subprocess.STDOUT,
            check=False,
        )
    log(f"recon runner exited with {completed.returncode}")
    status({"phase": "done", "live": len(ordered), "exit": completed.returncode})
    return completed.returncode


# ── entry point ──────────────────────────────────────────────────────────────
def main() -> int:
    global LOG_PATH, STATE

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--targets-dir", default=str(ROOT / "targets"))
    parser.add_argument("--state-dir", default=str(STATE))
    parser.add_argument("--profile", default="standard", choices=["fast", "standard", "deep", "stealth"])
    parser.add_argument("--chunk-size", type=int, default=500)
    parser.add_argument("--batch-pause", type=int, default=30, help="Seconds between sweep chunks")
    parser.add_argument("--dns-rate", type=int, default=100)
    parser.add_argument("--http-rate", type=int, default=25)
    parser.add_argument("--naabu-rate", type=int, default=100)
    parser.add_argument("--naabu-top-ports", type=int, default=100)
    parser.add_argument("--naabu-batch-size", type=int, default=100, help="Hosts per naabu sub-batch")
    parser.add_argument("--naabu-port-timeout", type=int, default=500, help="Per-port timeout in ms")
    parser.add_argument("--naabu-timeout", type=int, default=1200, help="Seconds allowed per naabu sub-batch")
    parser.add_argument("--recon-rate", type=float, default=8.0)
    parser.add_argument("--recon-workers", type=int, default=2)
    parser.add_argument("--recon-limit", type=int, default=0, help="Only recon the first N live hosts (0 = all)")
    parser.add_argument(
        "--retry-partial",
        action="store_true",
        help="Re-run hosts whose last recon ended partial (default: keep and skip them)",
    )
    parser.add_argument("--min-free-gb", type=float, default=10.0)
    parser.add_argument("--wait", action="store_true", help="Wait for the root-domain batch to finish first")
    parser.add_argument("--poll", type=int, default=300)
    parser.add_argument("--stop-after-sweep", action="store_true")
    parser.add_argument("--no-refresh-scope", action="store_true")
    parser.add_argument("--dry-run", action="store_true", help="Build and report the scoped host list, then exit")
    parser.add_argument("--force", action="store_true", help="Redo the sweep even if it is marked done")
    args = parser.parse_args()

    STATE = Path(args.state_dir)
    STATE.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    LOG_PATH = LOG_DIR / f"subdomains-{datetime.now().strftime('%Y%m%d-%H%M%S')}.log"
    (LOG_DIR / "subdomains-current.log").unlink(missing_ok=True)
    (LOG_DIR / "subdomains-current.log").symlink_to(LOG_PATH)

    log("subdomain expansion starting")
    log(f"state: {STATE}")
    log(f"log:   {LOG_PATH}")

    scope_dir = ROOT / "scope"
    in_file = scope_dir / "inscope.txt"
    out_file = scope_dir / "outofscope.txt"
    if not args.no_refresh_scope:
        if IN_URL and OUT_URL:
            refresh_scope(IN_URL, in_file)
            refresh_scope(OUT_URL, out_file)
        else:
            log("REHUNT_SCOPE_IN_URL / REHUNT_SCOPE_OUT_URL not set; using local scope files")
    if not in_file.exists() or not out_file.exists():
        log("scope files are missing and could not be downloaded; aborting")
        return 2

    if args.wait:
        wait_for_idle(args.poll)
    if stop_requested():
        log("STOP file present; exiting before work")
        return 0

    in_wild, in_exact, _ = load_patterns(in_file)
    out_wild, out_exact, out_cidrs = load_patterns(out_file)

    candidates = collect_candidates(Path(args.targets_dir))
    allowed, blocked, unlisted = split_scope(
        candidates, in_wild, in_exact, out_wild, out_exact, out_cidrs
    )
    write_lines(STATE / "inscope-candidates.txt", allowed)
    write_lines(STATE / "outofscope-candidates.txt", (f"{host}\t{why}" for host, why in blocked))
    write_lines(STATE / "unlisted-candidates.txt", unlisted)
    log(
        f"scope: {len(allowed)} in-scope, {len(blocked)} out-of-scope excluded, "
        f"{len(unlisted)} unlisted excluded"
    )
    if not allowed:
        log("no in-scope subdomains to process")
        return 0

    if args.dry_run:
        log("--dry-run set; stopping after the scoped host list")
        return 0

    sweep_done = (STATE / "sweep" / "DONE").exists()
    if sweep_done and not args.force:
        summary = json.loads((STATE / "sweep" / "summary.json").read_text(encoding="utf-8"))
        log(f"sweep already complete: {json.dumps(summary)}")
    else:
        summary = sweep(allowed, args)

    if args.stop_after_sweep:
        log("--stop-after-sweep set; stopping before per-host recon")
        return 0

    if not (STATE / "sweep" / "DONE").exists():
        log("sweep is incomplete; not starting per-host recon yet (re-run to retry failed chunks)")
        return 3

    return run_recon(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        sys.exit(130)
