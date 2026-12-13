"""
core/store.py
─────────────
SQLite WAL + JSON asset store for a recon scope.

Layout
──────
    targets/<scope>/store/assets.db            incremental WAL-backed collection store
    targets/<scope>/store/assets.json          compact JSON export synced at run completion
    targets/<scope>/store/snapshots/<run>.json per-run snapshots used for diffing
    targets/<scope>/store/export/*.txt         human-readable exports
    targets/<scope>/store/assets.json.lock     advisory inter-process lock

Design
──────
* Incremental stage writes (``save()``) touch ONLY dirty keys inside an indexed
  SQLite WAL transaction, avoiding O(total_assets) JSON re-serialization on
  every stage.
* ``finish_run()`` (and ``flush_json()``) sync compact ``assets.json`` once
  atomically so downstream inspection and report tools keep working seamlessly.
* Legacy ``assets.json`` files (including ``potential_vulns`` -> ``hunt_vulns``)
  are imported cleanly on open.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from config.config import CACHE_DIR, clean_scope, logger
from core.normalize import (
    normalize_host,
    normalize_host_port,
    normalize_url,
    normalize_value,
)

try:
    import fcntl  # POSIX advisory locking
except Exception:  # pragma: no cover
    fcntl = None

STORE_VERSION = 2

COLLECTIONS = (
    "assets",
    "hosts",
    "urls",
    "ports",
    "endpoints",
    "js_files",
    "secrets",
    "technologies",
    "screenshots",
    "findings",
    "hunt_vulns",
    "parameters",
    "cloud",
    "takeovers",
    "asn",
    "clusters",
    "origins",
    "priority",
)

_VOLATILE_KEYS = {"first_seen", "last_seen", "sources"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()


def _record_key(collection: str, value) -> str | None:
    if value is None:
        return None
    if isinstance(value, dict):
        value = value.get("value") or value.get("url") or value.get("host")
    if value is None:
        return None

    text = str(value).strip()
    if not text:
        return None

    if collection in {"assets", "hosts"}:
        return normalize_host(text) or normalize_value(text)
    if collection == "origins":
        return normalize_host(text) or normalize_value(text)
    if collection == "ports":
        return normalize_host_port(text) or normalize_value(text)
    if collection in {"urls", "endpoints", "screenshots"}:
        return normalize_url(text) or normalize_value(text)
    if collection == "js_files":
        return normalize_url(text) or normalize_value(text)
    if collection == "technologies":
        return text.lower()
    if collection == "secrets":
        return _sha(text)
    return normalize_value(text) or text


def _merge_record(old: dict, new: dict) -> dict:
    """Merge two versions of the same asset record."""
    merged = dict(old)

    for key, value in new.items():
        if key in {"first_seen", "last_seen"}:
            continue
        if key == "sources":
            merged["sources"] = sorted(set(merged.get("sources", [])) | set(value or []))
            continue
        if key == "tags":
            merged["tags"] = sorted(set(merged.get("tags", [])) | set(value or []))
            continue
        if isinstance(value, list):
            merged[key] = sorted(
                set(str(v) for v in (merged.get(key) or []))
                | set(str(v) for v in value)
            )
            continue
        if isinstance(value, dict):
            existing = merged.get(key)
            if isinstance(existing, dict):
                copy = dict(existing)
                copy.update(value)
                merged[key] = copy
            else:
                merged[key] = dict(value)
            continue
        if value is not None:
            merged[key] = value

    firsts = [v for v in (old.get("first_seen"), new.get("first_seen")) if v]
    lasts = [v for v in (old.get("last_seen"), new.get("last_seen")) if v]
    merged["first_seen"] = min(firsts) if firsts else _now()
    merged["last_seen"] = max(lasts) if lasts else merged["first_seen"]
    return merged


def _merge_data(base: dict, incoming: dict) -> dict:
    """Non-destructive merge of two whole store payloads."""
    merged = dict(base)
    merged["version"] = STORE_VERSION
    merged["scope"] = base.get("scope") or incoming.get("scope")
    merged["created_at"] = min(
        v for v in (base.get("created_at"), incoming.get("created_at"), _now()) if v
    )
    merged["updated_at"] = _now()

    for collection in COLLECTIONS:
        combined: dict[str, dict] = {}
        for source in (base.get(collection) or {}, incoming.get(collection) or {}):
            if not isinstance(source, dict):
                continue
            for key, record in source.items():
                if not isinstance(record, dict):
                    continue
                if key in combined:
                    combined[key] = _merge_record(combined[key], record)
                else:
                    combined[key] = dict(record)
        merged[collection] = combined

    runs: dict[str, dict] = {}
    for run in (base.get("runs") or []) + (incoming.get("runs") or []):
        if not isinstance(run, dict):
            continue
        run_id = run.get("run_id")
        if not run_id:
            continue
        if run_id in runs:
            existing = runs[run_id]
            stages = {
                s.get("name"): s for s in existing.get("stages", []) if isinstance(s, dict)
            }
            for stage in run.get("stages", []) or []:
                if isinstance(stage, dict):
                    stages[stage.get("name")] = stage
            existing["stages"] = list(stages.values())
            if run.get("finished_at"):
                existing["finished_at"] = run["finished_at"]
            if run.get("status"):
                existing["status"] = run["status"]
        else:
            runs[run_id] = dict(run)
    merged["runs"] = list(runs.values())

    return merged


def _diff_view(record: dict) -> dict:
    """Stable view of a record for change detection."""
    view = {}
    for key, value in record.items():
        if key in _VOLATILE_KEYS:
            continue
        if isinstance(value, list):
            view[key] = sorted(str(v) for v in value)
        elif isinstance(value, dict):
            view[key] = {k: value[k] for k in sorted(value)}
        else:
            view[key] = value
    return view


def _signature(record: dict) -> str:
    return _sha(json.dumps(_diff_view(record), sort_keys=True, default=str))


class AssetStore:
    def __init__(self, scope: str):
        self.scope = clean_scope(scope)
        self.dir = CACHE_DIR / self.scope / "store"
        self.path = self.dir / "assets.json"
        self.db_path = self.dir / "assets.db"
        self.snapshot_dir = self.dir / "snapshots"
        self.export_dir = self.dir / "export"
        self.lock_path = self.dir / "assets.json.lock"
        self.dir.mkdir(parents=True, exist_ok=True)
        self._dirty_assets: set[tuple[str, str]] = set()
        self._dirty_runs: set[str] = set()
        self.data = self._read()

    # ── SQLite helpers ────────────────────────────────────────────────────
    def _connect(self) -> sqlite3.Connection:
        self.dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS assets (
                collection TEXT NOT NULL,
                key TEXT NOT NULL,
                value_json TEXT NOT NULL,
                PRIMARY KEY (collection, key)
            );
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                status TEXT NOT NULL,
                options_json TEXT NOT NULL,
                stages_json TEXT NOT NULL
            );
            """
        )
        return conn

    # ── persistence ──────────────────────────────────────────────────────
    def _default_data(self) -> dict:
        data: dict = {
            "version": STORE_VERSION,
            "scope": self.scope,
            "created_at": _now(),
            "updated_at": _now(),
            "runs": [],
        }
        for collection in COLLECTIONS:
            data[collection] = {}
        return data

    def _migrate_legacy_collections(self, data: dict) -> dict:
        base = self._default_data()
        base.update(data)
        legacy_potential = data.get("potential_vulns")
        if isinstance(legacy_potential, dict) and legacy_potential:
            target = base.get("hunt_vulns")
            if not isinstance(target, dict):
                target = {}
            for key, record in legacy_potential.items():
                if (
                    key in target
                    and isinstance(target[key], dict)
                    and isinstance(record, dict)
                ):
                    target[key] = _merge_record(record, target[key])
                else:
                    target[key] = record
            base["hunt_vulns"] = target
            base.pop("potential_vulns", None)
        for collection in COLLECTIONS:
            if not isinstance(base.get(collection), dict):
                base[collection] = {}
        if not isinstance(base.get("runs"), list):
            base["runs"] = []
        return base

    def _read_json_file(self) -> dict | None:
        if not self.path.exists():
            return None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("store root is not an object")
            return self._migrate_legacy_collections(raw)
        except Exception as exc:
            logger.warning(f"[-] Could not read asset store {self.path}: {exc}")
            return None

    def _read_sqlite(self) -> dict | None:
        if not self.db_path.exists():
            return None
        try:
            conn = self._connect()
            try:
                base = self._default_data()
                meta_rows = conn.execute("SELECT key, value FROM meta").fetchall()
                meta_map = dict(meta_rows)
                if meta_map.get("created_at"):
                    base["created_at"] = meta_map["created_at"]
                if meta_map.get("updated_at"):
                    base["updated_at"] = meta_map["updated_at"]

                for col, key, val_json in conn.execute(
                    "SELECT collection, key, value_json FROM assets"
                ):
                    col_name = "hunt_vulns" if col == "potential_vulns" else col
                    if col_name not in COLLECTIONS:
                        continue
                    try:
                        rec = json.loads(val_json)
                    except Exception:
                        continue
                    if isinstance(rec, dict):
                        bucket = base[col_name]
                        if key in bucket:
                            bucket[key] = _merge_record(bucket[key], rec)
                        else:
                            bucket[key] = rec

                runs: list[dict] = []
                for run_id, scope, started_at, finished_at, status, opt_json, stages_json in conn.execute(
                    "SELECT run_id, scope, started_at, finished_at, status, options_json, stages_json "
                    "FROM runs ORDER BY started_at ASC"
                ):
                    try:
                        options = json.loads(opt_json or "{}")
                    except Exception:
                        options = {}
                    try:
                        stages = json.loads(stages_json or "[]")
                    except Exception:
                        stages = []
                    runs.append(
                        {
                            "run_id": run_id,
                            "scope": scope,
                            "started_at": started_at,
                            "finished_at": finished_at,
                            "status": status,
                            "options": options if isinstance(options, dict) else {},
                            "stages": stages if isinstance(stages, list) else [],
                        }
                    )
                base["runs"] = runs
                return base
            finally:
                conn.close()
        except Exception as exc:
            logger.warning(f"[-] Could not read SQLite asset store {self.db_path}: {exc}")
            return None

    def _read(self) -> dict:
        db_exists = self.db_path.exists()
        json_exists = self.path.exists()
        db_data = self._read_sqlite() if db_exists else None

        # Import legacy JSON when DB doesn't exist yet OR external scripts edited assets.json.
        if json_exists and (
            db_data is None
            or self.path.stat().st_mtime_ns > self.db_path.stat().st_mtime_ns + 10_000_000
        ):
            json_data = self._read_json_file()
            if json_data is not None:
                merged = _merge_data(db_data, json_data) if db_data else json_data
                for col in COLLECTIONS:
                    for key in merged.get(col, {}):
                        self._dirty_assets.add((col, key))
                for run in merged.get("runs", []):
                    if run.get("run_id"):
                        self._dirty_runs.add(run["run_id"])
                return merged

        if db_data is not None:
            return db_data

        return self._default_data()

    def _lock(self):
        if fcntl is None:
            return _NullLock()
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(self.lock_path, "a+")
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        return _FileLock(handle)

    def _write_json(self, data: dict) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".assets.", suffix=".json", dir=str(self.dir))
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, separators=(",", ":"), sort_keys=True, default=str)
            os.replace(tmp, self.path)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass

    def flush_json(self) -> Path:
        """Write compact assets.json from the current store state."""
        with self._lock():
            self.data["updated_at"] = _now()
            self._write_json(self.data)
            return self.path

    def save(self, write_json: bool = False) -> None:
        """Persist only dirty keys/runs to SQLite WAL (and compact JSON if requested)."""
        with self._lock():
            now = _now()
            self.data["updated_at"] = now
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        "INSERT OR IGNORE INTO meta (key, value) VALUES ('created_at', ?)",
                        (str(self.data.get("created_at") or now),),
                    )
                    conn.execute(
                        "INSERT INTO meta (key, value) VALUES ('updated_at', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (now,),
                    )

                    if self._dirty_assets:
                        rows_to_upsert: list[tuple[str, str, str]] = []
                        for col, key in sorted(self._dirty_assets):
                            rec = (self.data.get(col) or {}).get(key)
                            if not isinstance(rec, dict):
                                continue
                            existing_row = conn.execute(
                                "SELECT value_json FROM assets WHERE collection=? AND key=?",
                                (col, key),
                            ).fetchone()
                            if existing_row:
                                try:
                                    existing_rec = json.loads(existing_row[0])
                                    if isinstance(existing_rec, dict):
                                        rec = _merge_record(existing_rec, rec)
                                        self.data[col][key] = rec
                                except Exception:
                                    pass
                            rows_to_upsert.append(
                                (
                                    col,
                                    key,
                                    json.dumps(rec, separators=(",", ":"), sort_keys=True, default=str),
                                )
                            )
                        conn.executemany(
                            "INSERT INTO assets (collection, key, value_json) VALUES (?, ?, ?) "
                            "ON CONFLICT(collection, key) DO UPDATE SET value_json=excluded.value_json",
                            rows_to_upsert,
                        )
                        self._dirty_assets.clear()

                    if self._dirty_runs:
                        for run in self.data.get("runs", []):
                            run_id = run.get("run_id")
                            if not run_id or run_id not in self._dirty_runs:
                                continue
                            conn.execute(
                                """
                                INSERT INTO runs
                                    (run_id, scope, started_at, finished_at, status, options_json, stages_json)
                                VALUES (?, ?, ?, ?, ?, ?, ?)
                                ON CONFLICT(run_id) DO UPDATE SET
                                    finished_at=excluded.finished_at,
                                    status=excluded.status,
                                    options_json=excluded.options_json,
                                    stages_json=excluded.stages_json
                                """,
                                (
                                    run_id,
                                    str(run.get("scope") or self.scope),
                                    str(run.get("started_at") or now),
                                    run.get("finished_at"),
                                    str(run.get("status") or "running"),
                                    json.dumps(run.get("options") or {}, separators=(",", ":"), default=str),
                                    json.dumps(run.get("stages") or [], separators=(",", ":"), default=str),
                                ),
                            )
                        self._dirty_runs.clear()
            finally:
                conn.close()

            if write_json:
                self._write_json(self.data)

    # ── writes ───────────────────────────────────────────────────────────
    def upsert(self, collection: str, value, source: str | None = None, **meta) -> str | None:
        if collection not in COLLECTIONS:
            raise ValueError(f"Unknown collection '{collection}'")
        key = _record_key(collection, value)
        if not key:
            return None

        now = _now()
        records = self.data.setdefault(collection, {})
        record = records.get(key)
        if record is None:
            record = {
                "value": key,
                "first_seen": now,
                "last_seen": now,
                "sources": [],
                "tags": [],
            }
        record["last_seen"] = now
        record.setdefault("first_seen", now)
        if source:
            record["sources"] = sorted(set(record.get("sources", [])) | {source})

        for name, val in meta.items():
            if val is None:
                continue
            if isinstance(val, list):
                record[name] = sorted(
                    set(record.get(name, []) or []) | {str(v) for v in val if str(v)}
                )
            elif isinstance(val, dict):
                existing = record.get(name) if isinstance(record.get(name), dict) else {}
                existing = dict(existing)
                existing.update(val)
                record[name] = existing
            else:
                record[name] = val

        records[key] = record
        self._dirty_assets.add((collection, key))
        return key

    def upsert_secret(self, secret: dict, source: str | None = None) -> str | None:
        rule = str(secret.get("rule", "secret"))
        match = str(secret.get("match", ""))
        file = str(secret.get("file", ""))
        line = str(secret.get("line", ""))
        key = _sha(f"{rule}|{file}|{line}|{match}")
        now = _now()
        records = self.data.setdefault("secrets", {})
        record = records.get(key)
        if record is None:
            record = {
                "value": match or key,
                "id": key,
                "rule": rule,
                "match": match,
                "file": file,
                "line": line,
                "first_seen": now,
                "last_seen": now,
                "sources": [],
                "tags": [],
            }
        record["last_seen"] = now
        if source:
            record["sources"] = sorted(set(record.get("sources", [])) | {source})
        if secret.get("entropy") is not None:
            record["entropy"] = secret["entropy"]
        records[key] = record
        self._dirty_assets.add(("secrets", key))
        return key

    # ── reads ────────────────────────────────────────────────────────────
    def get(self, collection: str) -> dict:
        return self.data.get(collection, {}) or {}

    def values(self, collection: str) -> list[str]:
        return sorted(self.get(collection).keys())

    def records(self, collection: str) -> list[dict]:
        return [self.get(collection)[k] for k in sorted(self.get(collection))]

    def counts(self) -> dict[str, int]:
        return {name: len(self.get(name)) for name in COLLECTIONS}

    def get_record(self, collection: str, value) -> dict | None:
        key = _record_key(collection, value)
        return self.get(collection).get(key) if key else None

    # ── runs / manifests ─────────────────────────────────────────────────
    def start_run(self, run_id: str, options: dict | None = None) -> None:
        runs = self.data.setdefault("runs", [])
        runs.append(
            {
                "run_id": run_id,
                "scope": self.scope,
                "started_at": _now(),
                "finished_at": None,
                "status": "running",
                "options": options or {},
                "stages": [],
            }
        )
        self._dirty_runs.add(run_id)
        self.save()

    def _find_run(self, run_id: str) -> dict | None:
        for run in self.data.get("runs", []):
            if run.get("run_id") == run_id:
                return run
        return None

    def record_stage(self, run_id: str, stage: dict, *, flush: bool = True) -> None:
        run = self._find_run(run_id)
        if run is None:
            run = {
                "run_id": run_id,
                "scope": self.scope,
                "started_at": _now(),
                "finished_at": None,
                "status": "running",
                "options": {},
                "stages": [],
            }
            self.data.setdefault("runs", []).append(run)
        stages = run.setdefault("stages", [])
        stages.append(stage)
        self._dirty_runs.add(run_id)
        if flush:
            self.save()

    def finish_run(self, run_id: str, status: str = "ok") -> None:
        run = self._find_run(run_id)
        if run is not None:
            run["finished_at"] = _now()
            run["status"] = status
            self._dirty_runs.add(run_id)
        self.save(write_json=True)

    # ── snapshots / diff ─────────────────────────────────────────────────
    def snapshot(self, run_id: str) -> Path:
        self.snapshot_dir.mkdir(parents=True, exist_ok=True)
        path = self.snapshot_dir / f"{run_id}.json"
        payload = {
            "run_id": run_id,
            "created_at": _now(),
            "collections": {
                name: {
                    key: _diff_view(record)
                    for key, record in self.get(name).items()
                }
                for name in COLLECTIONS
            },
        }
        fd, tmp_name = tempfile.mkstemp(prefix=".snapshot.", suffix=".json", dir=str(self.snapshot_dir))
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, separators=(",", ":"), sort_keys=True, default=str)
            os.replace(tmp, path)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
        return path

    def list_snapshots(self) -> list[str]:
        if not self.snapshot_dir.exists():
            return []
        return sorted(p.stem for p in self.snapshot_dir.glob("*.json"))

    def _load_snapshot(self, run_id: str) -> dict | None:
        path = self.snapshot_dir / f"{run_id}.json"
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning(f"[-] Could not read snapshot {path}: {exc}")
            return None

    def diff(self, from_run: str | None = None, to_run: str | None = None) -> dict:
        snapshots = self.list_snapshots()
        if to_run is None:
            to_run = snapshots[-1] if snapshots else None
        if from_run is None:
            if len(snapshots) >= 2:
                from_run = snapshots[-2]
            else:
                from_run = None

        if not to_run:
            return {"from": None, "to": None, "error": "no snapshots yet", "collections": {}}

        to_data = self._load_snapshot(to_run)
        from_data = self._load_snapshot(from_run) if from_run else None
        if to_data is None:
            return {"from": from_run, "to": to_run, "error": "snapshot missing", "collections": {}}

        result = {"from": from_run, "to": to_run, "collections": {}}
        for collection in COLLECTIONS:
            before = (from_data or {}).get("collections", {}).get(collection, {}) or {}
            after = to_data.get("collections", {}).get(collection, {}) or {}
            before_keys = set(before)
            after_keys = set(after)
            added = sorted(after_keys - before_keys)
            removed = sorted(before_keys - after_keys)
            changed = sorted(
                key
                for key in before_keys & after_keys
                if _signature(before[key]) != _signature(after[key])
            )
            if added or removed or changed:
                result["collections"][collection] = {
                    "added": added,
                    "removed": removed,
                    "changed": changed,
                }
        return result

    # ── exports ──────────────────────────────────────────────────────────
    def export_text(self) -> dict[str, Path]:
        self.export_dir.mkdir(parents=True, exist_ok=True)
        paths = {}
        for collection in COLLECTIONS:
            records = self.get(collection)
            if not records:
                continue
            path = self.export_dir / f"{collection}.txt"
            lines = sorted(records.keys())
            fd, tmp_name = tempfile.mkstemp(prefix=f".{collection}.", suffix=".txt", dir=str(self.export_dir))
            tmp = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write("\n".join(lines))
                os.replace(tmp, path)
                paths[collection] = path
            finally:
                if tmp.exists():
                    try:
                        tmp.unlink()
                    except OSError:
                        pass
        return paths

    def summary_path(self) -> Path:
        return self.dir / "summary.json"

    def write_summary(self) -> Path:
        summary = {
            "scope": self.scope,
            "updated_at": _now(),
            "counts": self.counts(),
            "latest_run": (self.data.get("runs") or [{}])[-1].get("run_id"),
        }
        path = self.summary_path()
        fd, tmp_name = tempfile.mkstemp(prefix=".summary.", suffix=".json", dir=str(self.dir))
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(summary, handle, indent=2, sort_keys=True)
            os.replace(tmp, path)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
        return path


class _FileLock:
    def __init__(self, handle):
        self.handle = handle

    def __enter__(self):
        return self

    def __exit__(self, *args):
        try:
            fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
        finally:
            self.handle.close()


class _NullLock:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False
