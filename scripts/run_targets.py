#!/usr/bin/env python3
"""
Run recon, JavaScript download and JavaScript analysis for a list of targets,
with optional active testing (``--hunt``).

Run from anywhere:

    python3 scripts/run_targets.py
    python3 scripts/run_targets.py example.com example.org
    python3 scripts/run_targets.py --profile fast
    python3 scripts/run_targets.py --targets-file targets.txt
    python3 scripts/run_targets.py --hunt
    python3 scripts/run_targets.py --dry-run

Targets are processed one at a time. A failure in one target does not stop the
remaining targets unless --stop-on-error is supplied.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_TARGETS = [
    "example.com",
    "example.org",
]

CALLBACK_KEYS = (
    "REHUNT_SSRF_URL",
    "REHUNT_BXSS_URL",
    "REHUNT_REFERER_PAYLOAD",
    "REHUNT_OPENREDIRECT_URL",
)

# Only forward callbacks the operator actually configured.
CALLBACKS = {key: os.environ[key] for key in CALLBACK_KEYS if os.environ.get(key)}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _load_targets(args) -> list[str]:
    if args.targets_file:
        path = Path(args.targets_file).expanduser()
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        values = [
            line.strip()
            for line in lines
            if line.strip() and not line.lstrip().startswith("#")
        ]
    else:
        values = list(args.targets) if args.targets else list(DEFAULT_TARGETS)

    seen: set[str] = set()
    ordered: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            ordered.append(value)
    return ordered


def _run_step(
    root: Path,
    label: str,
    command: list[str],
    env: dict[str, str],
    timeout: int,
    dry_run: bool,
    ok_exit: tuple[int, ...] = (0,),
) -> tuple[bool, float, int]:
    started = time.monotonic()
    print(f"\n{'=' * 72}")
    print(f"[{label}] {' '.join(command)}")
    print("=" * 72, flush=True)

    if dry_run:
        print("(dry run)")
        return True, 0.0, 0

    try:
        completed = subprocess.run(
            command,
            cwd=root,
            env=env,
            timeout=timeout or None,
        )
        elapsed = round(time.monotonic() - started, 2)
        ok = completed.returncode in ok_exit
        print(f"[{label}] exit={completed.returncode} runtime={elapsed}s", flush=True)
        return ok, elapsed, completed.returncode
    except subprocess.TimeoutExpired:
        elapsed = round(time.monotonic() - started, 2)
        print(f"[{label}] TIMEOUT after {timeout}s", flush=True)
        return False, elapsed, 124
    except KeyboardInterrupt:
        print(f"\n[!] Interrupted during {label}.", flush=True)
        raise
    except Exception as exc:
        elapsed = round(time.monotonic() - started, 2)
        print(f"[{label}] ERROR: {exc}", flush=True)
        return False, elapsed, 1


def _reap_orphan_browsers(min_age: int = 900) -> int:
    """Kill headless Chrome processes whose parent already exited.

    gowitness/chromedp occasionally leaves a browser behind when a screenshot
    stage times out.  Over days these add up to gigabytes of RSS and push the
    box into swap.  A process with PPID 1 is by definition no longer attached
    to the recon run that spawned it, so reaping it is safe.
    """
    try:
        listing = subprocess.run(
            ["ps", "-eo", "pid=,ppid=,etimes=,comm="],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        ).stdout
    except Exception:
        return 0

    killed = 0
    for line in listing.splitlines():
        parts = line.split(None, 3)
        if len(parts) != 4:
            continue
        pid_s, ppid_s, age_s, comm = parts
        if "chrom" not in comm.lower():
            continue
        try:
            pid, ppid, age = int(pid_s), int(ppid_s), int(age_s)
        except ValueError:
            continue
        if ppid != 1 or age < min_age:
            continue
        try:
            os.kill(pid, 15)
            killed += 1
        except ProcessLookupError:
            continue
        except Exception:
            continue

    if killed:
        print(f"[*] Reaped {killed} orphaned browser process(es)", flush=True)
        time.sleep(1)
        # Anything that ignored SIGTERM gets SIGKILL.
        for line in subprocess.run(
            ["ps", "-eo", "pid=,ppid=,etimes=,comm="],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        ).stdout.splitlines():
            parts = line.split(None, 3)
            if len(parts) != 4 or "chrom" not in parts[3].lower():
                continue
            try:
                pid, ppid, age = int(parts[0]), int(parts[1]), int(parts[2])
            except ValueError:
                continue
            if ppid == 1 and age >= min_age:
                try:
                    os.kill(pid, 9)
                except Exception:
                    pass
    return killed


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Sequential Rehunt recon runner (JS phase included) "
            "(add --hunt for active testing)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Callbacks set for every target:\n"
            f"  SSRF:          {CALLBACKS.get('REHUNT_SSRF_URL', '(not set)')}\n"
            f"  blind XSS:     {CALLBACKS.get('REHUNT_BXSS_URL', '(not set)')}\n"
            f"  Referer XSS:   {CALLBACKS.get('REHUNT_REFERER_PAYLOAD', '(not set)')}\n"
            f"  open redirect: {CALLBACKS.get('REHUNT_OPENREDIRECT_URL', '(not set)')}\n"
        ),
    )
    parser.add_argument("targets", nargs="*", help="Targets to process")
    parser.add_argument("--targets-file", help="File with one target per line")
    parser.add_argument(
        "--profile",
        default="standard",
        choices=["fast", "standard", "deep", "stealth"],
        help="Recon profile (default: standard)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=0,
        help="Per-step timeout in seconds (0 = no timeout)",
    )
    parser.add_argument(
        "--llm-model",
        default=None,
        help="Override REHUNT_LLM_MODEL for this run (e.g. qwen2.5-coder:1.5b)",
    )
    parser.add_argument(
        "--stop-on-error",
        action="store_true",
        help="Stop at the first failed step or target",
    )
    parser.add_argument(
        "--no-notify",
        action="store_true",
        help="Disable REHUNT_WEBHOOK notifications for recon steps",
    )
    parser.add_argument("--skip-recon", action="store_true")
    parser.add_argument(
        "--hunt",
        action="store_true",
        help="Run active vulnerability hunt testing after recon",
    )
    parser.add_argument(
        "--rotate",
        nargs="?",
        const="auto",
        choices=["auto", "always"],
        default=None,
        metavar="MODE",
        help="Pass --rotate MODE to recon (AWS API Gateway egress rotation)",
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json-summary", help="Write the run summary to this file")
    parser.add_argument(
        "--resume",
        action="store_true",
        help=(
            "Skip targets that already have a recorded result in --json-summary. "
            "Partial runs are treated as done; use --retry-partial to redo them."
        ),
    )
    parser.add_argument(
        "--retry-partial",
        action="store_true",
        help="With --resume, re-run targets whose last status was not 'ok'",
    )
    parser.add_argument(
        "--no-reap",
        action="store_true",
        help="Do not kill orphaned headless-Chrome processes before each target",
    )
    parser.add_argument(
        "--rate",
        type=float,
        default=None,
        help="Pass --rate to recon (global requests/second limit)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=None,
        help="Pass --workers to recon (parallel tool workers)",
    )
    parser.add_argument(
        "--min-free-gb",
        type=float,
        default=5.0,
        help="Stop before a target when free disk on the project filesystem is below this (default: 5)",
    )
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    targets = _load_targets(args)
    if not targets:
        print("[-] No targets supplied.", file=sys.stderr)
        return 2

    env = os.environ.copy()
    env.update(CALLBACKS)
    env["PYTHONUNBUFFERED"] = "1"
    env.setdefault("REHUNT_PROFILE", args.profile)
    if args.llm_model:
        env["REHUNT_LLM_MODEL"] = args.llm_model
    if args.rotate:
        # Recon receives --rotate explicitly; the JS steps read the env var.
        env["REHUNT_ROTATE_MODE"] = args.rotate
    # Make venv-installed helper binaries (waymore, etc.) visible to subprocesses.
    # Append, do not prepend: the venv contains a Python `httpx` CLI that would
    # shadow the Go httpx binary used by the recon stage.
    env["PATH"] = f"{env.get('PATH', '')}:{Path(sys.executable).parent}"

    started_at = _now()
    print(f"[*] Rehunt sequential runner")
    print(f"[*] Project: {root}")
    print(f"[*] Targets: {len(targets)}")
    print(f"[*] Profile: {args.profile}")
    if args.rate:
        print(f"[*] Rate: {args.rate} req/s")
    if args.workers:
        print(f"[*] Workers: {args.workers}")
    print(f"[*] Started: {started_at}")
    for name, url in CALLBACKS.items():
        print(f"[*] {name} = {url}")

    # One record per target, keyed by name: a re-run replaces the previous
    # record instead of appending, so the summary does not grow on restarts.
    records: dict[str, dict] = {}
    attempted: list[dict] = []

    output = Path(args.json_summary) if args.json_summary else (
        root / "logs" / f"run-targets-{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    )
    output.parent.mkdir(parents=True, exist_ok=True)

    done: set[str] = set()
    if args.resume and output.exists():
        try:
            previous = json.loads(output.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"[!] Could not read resume summary {output}: {exc}")
            previous = {}
        for row in previous.get("results", []) if isinstance(previous, dict) else []:
            if isinstance(row, dict) and row.get("target"):
                records[row["target"]] = row
        # Every recorded status except a hard interruption is considered final.
        # Re-running partial targets on each restart reprocessed ~1,800 hosts
        # in November and cost days of scanning for data that was already
        # captured (a timed-out stage is flagged, not lost).
        retry_states = {"interrupted", "error"}
        if args.retry_partial:
            done = {name for name, row in records.items() if row.get("status") == "ok"}
        else:
            done = {
                name for name, row in records.items() if row.get("status") not in retry_states
            }
        if done:
            print(f"[*] Resume: {len(done)} target(s) already recorded; skipping them")
        if args.retry_partial:
            print("[*] --retry-partial: non-ok targets will be re-run")

    def snapshot() -> None:
        payload = {
            "started_at": started_at,
            "updated_at": _now(),
            "profile": args.profile,
            "callbacks": CALLBACKS,
            "targets": targets,
            "results": list(records.values()),
        }
        tmp = output.with_name(f".{output.name}.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(output)

    for index, target in enumerate(targets, 1):
        print(f"\n\n########  [{index}/{len(targets)}] {target}  ########", flush=True)
        if target in done:
            print("[*] Already recorded (resume); skipping", flush=True)
            continue
        if not args.no_reap and not args.dry_run:
            _reap_orphan_browsers()
        try:
            free_gb = shutil.disk_usage(root).free / (1024 ** 3)
        except OSError:
            free_gb = args.min_free_gb
        if free_gb < args.min_free_gb:
            print(
                f"[!] Only {free_gb:.1f} GB free (< {args.min_free_gb} GB); stopping before {target}.",
                flush=True,
            )
            break
        previous_record = records.get(target, {})
        record = {
            "target": target,
            "started_at": _now(),
            "attempts": int(previous_record.get("attempts", 0)) + 1,
            "steps": [],
        }

        steps: list[tuple[str, list[str]]] = []
        if not args.skip_recon:
            steps.append(
                (
                    "recon",
                    [
                        sys.executable,
                        "rehunt.py",
                        "recon",
                        target,
                        "--profile",
                        args.profile,
                    ]
                    + (["--no-notify"] if args.no_notify else [])
                    + (["--rotate", args.rotate] if args.rotate else [])
                    + (["--workers", str(args.workers)] if args.workers else [])
                    + (["--rate", str(args.rate)] if args.rate else []),
                )
            )
        if args.hunt and not args.skip_recon:
            steps.append(
                (
                    "hunt",
                    [
                        sys.executable,
                        "rehunt.py",
                        "hunt",
                        target,
                        "--profile",
                        args.profile,
                    ],
                )
            )

        try:
            for label, command in steps:
                ok, elapsed, code = _run_step(
                    root,
                    label,
                    command,
                    env,
                    args.timeout,
                    args.dry_run,
                    ok_exit=(0, 2) if label == "hunt" else (0,),
                )
                record["steps"].append(
                    {
                        "step": label,
                        "ok": ok,
                        "exit": code,
                        "runtime": elapsed,
                        "command": command,
                    }
                )
                if not ok and args.stop_on_error:
                    record["status"] = "stopped"
                    record["finished_at"] = _now()
                    records[target] = record
                    attempted.append(record)
                    break
            else:
                record["status"] = "ok" if all(s["ok"] for s in record["steps"]) else "partial"
                record["finished_at"] = _now()
        except KeyboardInterrupt:
            record["status"] = "interrupted"
            record["finished_at"] = _now()
            records[target] = record
            attempted.append(record)
            snapshot()
            break
        except Exception as exc:
            record["status"] = "error"
            record["error"] = str(exc)
            record["finished_at"] = _now()
            records[target] = record
            attempted.append(record)

        if record.get("status") == "stopped":
            snapshot()
            break
        records[target] = record
        if record not in attempted:
            attempted.append(record)
        snapshot()

    finished_at = _now()
    print(f"\n\n{'=' * 72}")
    print("SUMMARY")
    print("=" * 72)
    for record in attempted:
        steps = " ".join(
            f"{s['step']}={'ok' if s['ok'] else 'FAIL'}" for s in record.get("steps", [])
        )
        print(f"  {record['target']:<28} {record.get('status', '?'):<12} {steps}")

    skipped = sum(1 for target in targets if target in done)
    print(f"\n[*] This session: {len(attempted)} run, {skipped} skipped, {len(records)} recorded")

    summary = {
        "started_at": started_at,
        "finished_at": finished_at,
        "profile": args.profile,
        "callbacks": CALLBACKS,
        "targets": targets,
        "results": list(records.values()),
    }
    output.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\n[+] Summary: {output}")

    return 0 if not attempted or all(r.get("status") == "ok" for r in attempted) else 1


if __name__ == "__main__":
    raise SystemExit(main())
