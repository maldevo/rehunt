"""
core/ai/cache.py
────────────────
Small on-disk cache for AI decisions.

Keyed by a hash of ``provider + model + skill_version + category + context`` so
an unchanged candidate is never sent to the model twice.  The cache lives with
the target's hunt artifacts and is pruned to a bounded size.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path

from config.config import env_get, logger


def cache_key(*parts: object) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(str(part).encode("utf-8", errors="ignore"))
        digest.update(b"\x00")
    return digest.hexdigest()


class AICache:
    version = 1

    def __init__(self, path: Path, max_entries: int | None = None) -> None:
        self.path = Path(path)
        try:
            self.max_entries = max(
                0, int(max_entries if max_entries is not None
                       else env_get("AI_CACHE_MAX", "4000"))
            )
        except (TypeError, ValueError):
            self.max_entries = 4000
        self._lock = threading.Lock()
        self._entries: dict[str, dict] = {}
        self._dirty = False
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.debug(f"[-] Could not read AI cache {self.path}: {exc}")
            return
        if not isinstance(payload, dict) or payload.get("version") != self.version:
            return
        entries = payload.get("entries")
        if isinstance(entries, dict):
            self._entries = {
                str(key): value
                for key, value in entries.items()
                if isinstance(value, dict)
            }

    def get(self, key: str) -> dict | None:
        with self._lock:
            entry = self._entries.get(key)
            if not entry:
                return None
            entry["hits"] = int(entry.get("hits", 0)) + 1
            entry["last_used"] = int(time.time())
            self._dirty = True
            return dict(entry.get("value") or {})

    def put(self, key: str, value: dict, *, meta: dict | None = None) -> None:
        with self._lock:
            self._entries[key] = {
                "value": value,
                "meta": meta or {},
                "created": int(time.time()),
                "last_used": int(time.time()),
                "hits": 0,
            }
            self._prune()
            self._dirty = True

    def _prune(self) -> None:
        limit = self.max_entries
        if limit <= 0:
            self._entries = {}
            return
        if len(self._entries) <= limit:
            return
        ordered = sorted(
            self._entries.items(),
            key=lambda item: int(item[1].get("last_used", 0)),
        )
        for key, _ in ordered[: len(self._entries) - limit]:
            self._entries.pop(key, None)

    def save(self, force: bool = False) -> None:
        with self._lock:
            if not self._dirty and not force:
                return
            payload = {"version": self.version, "entries": self._entries}
            self._dirty = False
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{self.path.name}.tmp")
        try:
            tmp.write_text(
                json.dumps(payload, separators=(",", ":"), default=str),
                encoding="utf-8",
            )
            os.replace(tmp, self.path)
        except OSError as exc:
            logger.debug(f"[-] Could not write AI cache {self.path}: {exc}")
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass

    def __len__(self) -> int:
        return len(self._entries)
