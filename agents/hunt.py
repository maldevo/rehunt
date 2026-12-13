"""
agents/hunt.py
──────────────
Active-testing phase (vulnerability hunt + subdomain takeover).

This phase deliberately runs *after* recon and consumes recon output only: it
never discovers assets.  Keeping it separate means ``recon`` stays a pure
collection phase and can be pointed at a target programmatically without
sending any probe or exploit request.

Usage::

    ./rehunt.py hunt <scope>
    ./rehunt.py hunt <scope> --force
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path

from agents.pipeline import StagePipeline
from config.config import CACHE_DIR, clean_scope, logger
from roles.recon.hunt import HuntVulnsRole
from roles.recon.takeover import TakeoverRole

#: Active-testing stages, in execution order.
STAGE_DEFINITIONS = (
    (HuntVulnsRole, "run_hunt"),
    (TakeoverRole, "run_takeover"),
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class HuntAgent(StagePipeline):
    name = "Hunt Agent"
    phase_label = "Hunt"
    log_kind = "hunt"
    STAGES = STAGE_DEFINITIONS

    # ── recon-data gate ──────────────────────────────────────────────────
    @classmethod
    def input_files(cls, scope: str) -> list[Path]:
        """Files this phase consumes, as declared by its roles."""
        base = CACHE_DIR / clean_scope(scope)
        paths: list[Path] = []
        for role_cls, _ in cls.STAGES:
            for rel in getattr(role_cls, "input_paths", ()):
                paths.append(base / rel)
        return paths

    @classmethod
    def has_recon_data(cls, scope: str) -> bool:
        for path in cls.input_files(scope):
            try:
                if path.is_file() and path.stat().st_size > 0:
                    return True
            except OSError:
                continue
        return False

    # ── run ──────────────────────────────────────────────────────────────
    def run(self) -> dict:
        started_at = _now()
        start_time = time.time()

        if not self.has_recon_data(self.scope):
            message = (
                f"No recon data for {self.scope}. Collection must run first:\n"
                f"    ./rehunt.py recon {self.scope}"
            )
            print(f"[-] {message}")
            logger.error(f"[-] {message}")
            self.run_log.close(status="no-recon-data")
            return {
                "scope": self.scope,
                "phase": "hunt",
                "status": "no-recon-data",
                "message": message,
                "stages": [],
            }

        logger.info(
            f"[*] Starting Rehunt Hunt phase for scope: {self.scope} "
            f"(profile={self.profile.get('name')}, run={self.run_id})"
        )
        options = {
            "phase": "hunt",
            "profile": self.profile.get("name"),
            "workers": self.profile.get("workers"),
            "rate": self.profile.get("rate"),
            "force": self.force,
            "resume": self.resume,
        }
        self.open_run(options)

        interrupted = False
        try:
            self.run_stages()
        except KeyboardInterrupt:
            interrupted = True
            logger.warning("[!] Hunt interrupted; flushing completed stages cleanly.")

        total_runtime = round(time.time() - start_time, 2)
        status = "partial" if interrupted else self._run_status()

        # No snapshot: snapshots are a recon-diff feature and this phase must
        # not shift the recon baseline.
        try:
            self.store.export_text()
            self.store.write_summary()
        except Exception as exc:
            logger.warning(f"[-] Could not write store exports: {exc}")

        self.store.finish_run(self.run_id, status=status)
        self.run_log.event("run_summary", status=status, runtime=total_runtime)
        self.run_log.close(status=status)

        if interrupted:
            raise KeyboardInterrupt

        summary = {
            "scope": self.scope,
            "run_id": self.run_id,
            "phase": "hunt",
            "profile": self.profile.get("name"),
            "status": status,
            "started_at": started_at,
            "finished_at": _now(),
            "runtime": total_runtime,
            "counts": self.store.counts(),
            "stages": self.stages,
            "network_stopped": self.network_stopped,
            "retry_recommended": self._retry_recommended(status),
            "cache_dir": str(self.cache_dir),
            "store": str(self.store.path),
            "log": str(self.run_log.text_path),
        }

        summary_path = self.write_summary(summary, "hunt-summary.json")

        print(f"\n[+] Hunt phase finished for {self.scope} in {total_runtime}s ({status}).")
        if summary["retry_recommended"]:
            print(
                "[!] Network interruption detected. Completed stages are saved; "
                "rerun the same command to resume where it stopped."
            )
        print(f"[+] Summary: {summary_path}")

        counts = summary["counts"]
        print(
            "[+] Findings: "
            f"hunt_vulns={counts.get('hunt_vulns', 0)}, "
            f"takeovers={counts.get('takeovers', 0)}"
        )
        return summary
