"""
agents/pipeline.py
──────────────────
Shared incremental stage machinery.

A phase (recon, hunt, …) is a list of ``BaseReconRole`` classes plus an
optional profile flag.  This module owns everything the phases have in common:

* the run id, per-run log and asset-store run manifest,
* fingerprint-based resume (skip a stage whose declared inputs did not change),
* network-deferral handling,
* stage recording and run status.

Subclasses only decide *which* stages run and what to do with the summary.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from config.config import CACHE_DIR, SCOPES_DIR, clean_scope, logger
from core import connectivity
from core.fingerprint import stage_fingerprint
from core.memory import Memory
from core.profile import get_profile
from core.runlog import RunLog, new_run_id
from core.store import AssetStore


class StagePipeline:
    """Run a fixed list of recon roles as one incremental phase."""

    #: Human-readable phase name (used in the start banner).
    phase_label: str = "Stage"
    #: ``recon`` / ``hunt`` — also names the run log files.
    log_kind: str = "recon"

    #: ``((RoleClass, profile_flag_or_None), …)`` in execution order.
    STAGES: tuple = ()

    def __init__(
        self,
        scope: str,
        profile: str | None = None,
        force: bool = False,
        resume: bool = True,
        workers: int | None = None,
        rate: float | None = None,
    ):
        self.scope = clean_scope(scope)
        self.memory = Memory(self.scope)
        self.cache_dir = CACHE_DIR / self.scope
        self.force = bool(force)
        self.resume = bool(resume) and not self.force

        self.profile = get_profile(profile)
        if workers is not None:
            self.profile["workers"] = max(1, int(workers))
        if rate is not None:
            self.profile["rate"] = max(0.0, float(rate))

        try:
            from core import rate as rate_limit

            rate_limit.configure(self.profile.get("rate"))
        except Exception:
            pass

        scope_path = SCOPES_DIR / self.scope
        scope_path.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        self.run_id = new_run_id(self.scope)
        self.store = AssetStore(self.scope)
        self.run_log = RunLog(self.scope, self.run_id, kind=self.log_kind)
        self.fingerprint_path = self.store.dir / "fingerprints.json"
        self.fingerprints = self._load_fingerprints()
        self.stages: list[dict] = []
        #: True when the run deferred network stages after an outage.
        self.network_stopped = False

        self.pipeline = [
            (role_cls(), flag) for role_cls, flag in self.STAGES
        ]

    # ── fingerprints ─────────────────────────────────────────────────────
    def _load_fingerprints(self) -> dict:
        if not self.fingerprint_path.exists():
            return {}
        try:
            data = json.loads(self.fingerprint_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception as exc:
            logger.warning(f"[-] Could not read stage fingerprints: {exc}")
            return {}

    def _save_fingerprints(self) -> None:
        self.fingerprint_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.fingerprint_path.with_name(f".{self.fingerprint_path.name}.tmp")
        try:
            tmp.write_text(json.dumps(self.fingerprints, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self.fingerprint_path)
        except Exception as exc:
            logger.warning(f"[-] Could not save stage fingerprints: {exc}")

    # ── stage helpers ────────────────────────────────────────────────────
    @staticmethod
    def _has_output(role, scope: str) -> bool:
        if not getattr(role, "cache_subdir", ""):
            return False
        base = CACHE_DIR / scope / role.cache_subdir
        if not base.exists():
            return False
        for item in base.rglob("*"):
            if (
                item.is_file()
                and not item.name.startswith(".")
                and item.stat().st_size > 0
            ):
                return True
        return False

    def _record_skipped(self, role, reason: str) -> dict:
        stage = {
            "name": role.name,
            "role": role.__class__.__name__,
            "cache_subdir": role.cache_subdir,
            "memory_key": role.memory_key,
            "status": "skipped",
            "reason": reason,
            "items": 0,
            "new_items": 0,
            "filtered_out": 0,
            "runtime": 0,
            "output": None,
            "tools": [],
        }
        self.store.record_stage(self.run_id, stage)
        self.stages.append(stage)
        self.run_log.event("stage_skipped", stage=role.name, reason=reason)
        return stage

    def _record_failed(self, role, error: Exception) -> dict:
        stage = {
            "name": role.name,
            "role": role.__class__.__name__,
            "cache_subdir": role.cache_subdir,
            "memory_key": role.memory_key,
            "status": "failed",
            "reason": str(error)[:500],
            "items": 0,
            "new_items": 0,
            "filtered_out": 0,
            "runtime": 0,
            "output": None,
            "tools": [],
        }
        self.store.record_stage(self.run_id, stage)
        self.stages.append(stage)
        self.run_log.event("stage_failed", stage=role.name, error=str(error)[:500])
        return stage

    def _should_skip(self, role) -> bool:
        if not self.resume:
            return False
        if not getattr(role, "resume_skip", False):
            return False
        if not self._has_output(role, self.scope):
            return False
        try:
            fingerprint = stage_fingerprint(role, self.scope, self.profile)
        except Exception:
            return False
        return self.fingerprints.get(role.name) == fingerprint

    def _stage_fingerprint(self, role) -> str | None:
        try:
            return stage_fingerprint(role, self.scope, self.profile)
        except Exception as exc:
            logger.debug(f"[-] Could not fingerprint {role.name}: {exc}")
            return None

    # ── execution ────────────────────────────────────────────────────────
    def open_run(self, options: dict | None = None) -> None:
        """Register the run in the asset store and the event log."""
        self.store.start_run(self.run_id, options=options or {})
        self.run_log.event(
            "run_started",
            phase=self.log_kind,
            profile=(options or {}).get("profile"),
        )

    def run_stages(self) -> None:
        total_stages = len(self.pipeline)
        for idx, (role, flag) in enumerate(self.pipeline, 1):
            display = role.name
            print(f"\n[{idx}/{total_stages}] {display}")
            print("=" * 50)

            if flag and not self.profile.get(flag, True):
                self._record_skipped(role, f"disabled by profile '{self.profile.get('name')}'")
                print(f"[=] Skipped: disabled by profile '{self.profile.get('name')}'")
                print("=" * 50)
                continue

            if self._should_skip(role):
                self._record_skipped(role, "unchanged (fingerprint match)")
                print("[=] Skipped: inputs unchanged since last run")
                print("=" * 50)
                continue

            # A previous stage may have exhausted its outage budget.  Check
            # again before every stage so the run resumes as soon as the link
            # is back, and defer only network-dependent stages.
            if self.network_stopped and connectivity.probe(force=True):
                self.network_stopped = False
                connectivity.mark_online("probe reachable")
                self.run_log.event("network_restored", stage=role.name)
                logger.info("[+] Network is back; resuming deferred stages.")

            if role.requires_network:
                if connectivity.is_offline() and not connectivity.wait_until_ready(
                    connectivity.max_wait()
                ):
                    self.network_stopped = True
                if self.network_stopped:
                    self._record_skipped(role, "network unavailable (deferred to the next run)")
                    self.run_log.event("stage_deferred", stage=role.name, reason="network unavailable")
                    print("[=] Deferred: network unavailable; rerun to resume")
                    print("=" * 50)
                    continue
            elif connectivity.is_offline():
                logger.info(f"[*] {display}: running from cache while the network is down.")

            role.profile = dict(self.profile)
            try:
                role.run(self.scope, self.memory, self.cache_dir)
                stage = role.finalize_stage(self.store, self.run_id)
                self.stages.append(stage)
                fingerprint = self._stage_fingerprint(role)
                if (
                    fingerprint
                    and stage.get("status") in {"ok", "partial"}
                    and int(stage.get("items") or 0) > 0
                ):
                    self.fingerprints[role.name] = fingerprint
                    self._save_fingerprints()
                self.run_log.event(
                    "stage_finished",
                    stage=role.name,
                    status=stage.get("status"),
                    items=stage.get("items"),
                    new_items=stage.get("new_items"),
                    runtime=stage.get("runtime"),
                )
            except Exception as exc:
                logger.error(f"[-] Stage {display} failed: {exc}", exc_info=True)
                self._record_failed(role, exc)

            print("=" * 50)

        self._save_fingerprints()

    def _run_status(self) -> str:
        statuses = [stage.get("status") for stage in self.stages]
        failed = statuses.count("failed")
        failed_stages = [s for s in self.stages if s.get("status") == "failed"]
        # A network outage is not a dead run: everything completed is kept and
        # the next invocation resumes from the first unfinished stage.
        if failed and failed_stages and all(
            connectivity.is_transient_text(stage.get("reason", ""))
            for stage in failed_stages
        ):
            return "partial"
        if failed == 0:
            if self.network_stopped:
                return "partial"
            return "ok"
        attempted = [s for s in statuses if s != "skipped"]
        if attempted and failed >= len(attempted):
            return "failed"
        return "partial"

    def _retry_recommended(self, status: str) -> bool:
        if self.network_stopped:
            return True
        if status != "partial":
            return False
        return any(
            stage.get("status") == "failed"
            and connectivity.is_transient_text(stage.get("reason", ""))
            for stage in self.stages
        )

    def write_summary(self, summary: dict, name: str) -> Path:
        """Persist a phase summary under ``targets/<scope>/<name>``."""
        path = self.cache_dir / name
        tmp = path.with_name(f".{path.name}.tmp")
        try:
            tmp.write_text(
                json.dumps(summary, indent=2, sort_keys=True, default=str),
                encoding="utf-8",
            )
            os.replace(tmp, path)
        except Exception as exc:
            logger.warning(f"[-] Could not write {name}: {exc}")
        return path
