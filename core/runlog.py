"""
core/runlog.py
──────────────
Per-run structured logging.

Every recon run gets a run id.  Two artefacts are written under ``logs/``:

    logs/recon-<scope>-<run_id>.log     human-readable log with the run id
    logs/recon-<scope>-<run_id>.jsonl   one JSON object per stage event

The module never raises into the pipeline: a logging failure is swallowed.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

from config.config import LOGS_DIR, clean_scope, logger


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class RunLog:
    def __init__(self, scope: str, run_id: str, kind: str = "recon"):
        self.scope = clean_scope(scope)
        self.run_id = run_id
        self.kind = kind
        self.text_path = LOGS_DIR / f"{kind}-{self.scope}-{run_id}.log"
        self.jsonl_path = LOGS_DIR / f"{kind}-{self.scope}-{run_id}.jsonl"
        self._lock = threading.Lock()
        self._handler: logging.Handler | None = None

        try:
            self.text_path.parent.mkdir(parents=True, exist_ok=True)
            self._handler = logging.FileHandler(self.text_path, encoding="utf-8")
            self._handler.setFormatter(
                logging.Formatter(
                    f"[%(asctime)s] [%(levelname)s] [run={run_id}] %(message)s",
                    datefmt="%H:%M:%S",
                )
            )
            logger.addHandler(self._handler)
        except Exception:
            self._handler = None

    def event(self, event: str, **fields) -> None:
        record = {
            "ts": _now(),
            "run_id": self.run_id,
            "scope": self.scope,
            "event": event,
        }
        record.update(fields)
        try:
            with self._lock:
                self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.jsonl_path, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, default=str, sort_keys=True) + "\n")
        except Exception:
            pass

    def close(self, status: str = "ok") -> None:
        self.event("run_finished", status=status)
        if self._handler is not None:
            try:
                logger.removeHandler(self._handler)
                self._handler.close()
            except Exception:
                pass
            self._handler = None


def new_run_id(scope: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{os.getpid()}"
