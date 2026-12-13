"""
agents/recon.py
───────────────
Incremental recon pipeline (collection only).

Design
──────
* Recon never sends exploit/probe requests; it only collects data.  Active
  testing lives in the separate ``hunt`` phase (``agents/hunt.py``).
* Every run has a run id and a per-run log (``logs/recon-<scope>-<run>.log``).
* Results are merged incrementally: previous files and the JSON asset store are
  kept and only new assets are added.  There is no destructive default mode.
* ``--force`` re-runs every stage.  Without it, expensive stages whose declared
  inputs did not change are skipped (fingerprint resume).
* Every stage is recorded in the run manifest, and a snapshot is written at the
  end of the run so two runs can be diffed.
* The pipeline never aborts on a single stage failure; failures are recorded and
  the run finishes with ``partial``/``failed`` status.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

from config.config import logger
from core.notify import notify_diff, webhook_url
from agents.pipeline import StagePipeline
from roles.recon.active import ActiveRole
from roles.recon.api import APIDiscoveryRole
from roles.recon.asn import ASNRole
from roles.recon.assets import AssetDiscoveryRole
from roles.recon.browser import BrowserRole
from roles.recon.clusters import HostClusteringRole
from roles.recon.cloud import CloudAssetRole
from roles.recon.dns import DNSRole
from roles.recon.history import HistoryRole
from roles.recon.javascript import JavaScriptRole
from roles.recon.javascript_download import JavascriptDownloadRole
from roles.recon.secrets import SecretScanRole
from roles.recon.javascript_analysis import JavascriptAnalysisRole
from roles.recon.live import LiveHostsRole
from roles.recon.origin import OriginExposureRole
from roles.recon.passive import PassiveRole
from roles.recon.ports import PortScanRole
from roles.recon.prioritize import PrioritizeRole
from roles.recon.screenshots import ScreenshotRole
from roles.recon.tech import TechnologyRole
from roles.recon.wordlists import TargetWordlistRole

# role factory, profile flag that enables the stage (None = always enabled)
#
# Collection only: Vulnerability Hunt and Subdomain Takeover are active
# testing and run in the separate ``hunt`` phase, never during recon.
def _network_summary() -> dict:
    """Egress facts for the run summary (proxy, CA, any direct fallback)."""
    try:
        from config.network import NetworkConfig

        return NetworkConfig.summary()
    except Exception as exc:  # pragma: no cover - defensive
        return {"error": str(exc)}


STAGE_DEFINITIONS = (
    (AssetDiscoveryRole, None),
    (DNSRole, None),
    (PortScanRole, None),
    (LiveHostsRole, None),
    (HistoryRole, None),
    (PassiveRole, None),
    (ActiveRole, None),
    (BrowserRole, "run_browser"),
    (JavaScriptRole, None),
    # The JS phase is part of recon: download → analyse → secret scan, before
    # API discovery and the endpoint wordlist consume its output.
    (JavascriptDownloadRole, "run_js_download"),
    (JavascriptAnalysisRole, "run_js_analysis"),
    (SecretScanRole, "run_secret_scan"),
    (APIDiscoveryRole, None),
    (TargetWordlistRole, "run_wordlist"),
    (ASNRole, "run_asn"),
    (OriginExposureRole, "run_origin"),
    (CloudAssetRole, "run_cloud"),
    (TechnologyRole, "run_tech"),
    (HostClusteringRole, "run_clustering"),
    (ScreenshotRole, None),
    (PrioritizeRole, None),
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ReconAgent(StagePipeline):
    name = "Recon Agent"
    phase_label = "Recon"
    log_kind = "recon"
    STAGES = STAGE_DEFINITIONS

    def __init__(
        self,
        scope: str,
        profile: str | None = None,
        force: bool = False,
        resume: bool = True,
        workers: int | None = None,
        rate: float | None = None,
        notify: bool = True,
    ):
        super().__init__(
            scope,
            profile=profile,
            force=force,
            resume=resume,
            workers=workers,
            rate=rate,
        )
        self.notify = bool(notify)

    def run(self) -> dict:
        started_at = _now()
        start_time = time.time()

        logger.info(
            f"[*] Starting Rehunt Recon for scope: {self.scope} "
            f"(profile={self.profile.get('name')}, run={self.run_id})"
        )
        options = {
            "phase": "recon",
            "profile": self.profile.get("name"),
            "workers": self.profile.get("workers"),
            "rate": self.profile.get("rate"),
            "force": self.force,
            "resume": self.resume,
        }
        self.open_run(options)
        if self.notify and webhook_url():
            logger.info("[+] Webhook notifications enabled (REHUNT_WEBHOOK)")

        interrupted = False
        try:
            self.run_stages()
        except KeyboardInterrupt:
            interrupted = True
            logger.warning("[!] Recon interrupted; flushing completed stages cleanly.")

        total_runtime = round(time.time() - start_time, 2)
        status = "partial" if interrupted else self._run_status()

        # Snapshot + diff against the previous snapshot.
        try:
            self.store.snapshot(self.run_id)
            diff = self.store.diff()
        except Exception as exc:
            logger.warning(f"[-] Could not snapshot/diff the asset store: {exc}")
            diff = {"error": str(exc), "collections": {}}

        if self.notify and diff.get("collections"):
            try:
                notify_diff(self.scope, diff)
            except Exception as exc:
                logger.debug(f"[-] Notification failed: {exc}")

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
            "phase": "recon",
            "profile": self.profile.get("name"),
            "status": status,
            "started_at": started_at,
            "finished_at": _now(),
            "runtime": total_runtime,
            "network": _network_summary(),
            "counts": self.store.counts(),
            "stages": self.stages,
            "diff": diff,
            "network_stopped": self.network_stopped,
            "retry_recommended": self._retry_recommended(status),
            "cache_dir": str(self.cache_dir),
            "store": str(self.store.path),
            "log": str(self.run_log.text_path),
        }

        summary_path = self.write_summary(summary, "recon-summary.json")

        print(f"\n[+] Pipeline finished for {self.scope} in {total_runtime}s ({status}).")
        if summary["retry_recommended"]:
            print(
                "[!] Network interruption detected. Completed stages are saved; "
                "rerun the same command to resume where it stopped."
            )
        print(f"[+] Summary: {summary_path}")
        print(
            f"[+] Next phase: ./rehunt.py hunt {self.scope} "
            "(vulnerability probing + takeover)"
        )

        counts = summary["counts"]
        interesting = ("hosts", "urls", "endpoints", "ports", "js_files", "secrets", "cloud", "clusters", "origins")
        print("[+] Assets: " + ", ".join(f"{name}={counts.get(name, 0)}" for name in interesting))

        return summary
