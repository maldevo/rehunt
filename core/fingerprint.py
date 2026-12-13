"""core/fingerprint.py — stage fingerprints for resumable recon."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from config.config import CACHE_DIR, clean_scope


def _hash_file(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _hash_dir(path: Path) -> str:
    digest = hashlib.sha256()
    if not path.exists():
        return digest.hexdigest()
    entries = []
    for item in sorted(path.rglob("*")):
        if not item.is_file():
            continue
        try:
            stat = item.stat()
        except OSError:
            continue
        entries.append(f"{item.relative_to(path)}:{stat.st_size}:{stat.st_mtime_ns}")
    digest.update("\n".join(entries).encode("utf-8", errors="ignore"))
    return digest.hexdigest()


def stage_fingerprint(role, scope: str, profile: dict | None = None) -> str:
    """
    Fingerprint a stage from its declared inputs, scope config, tool set and
    profile.  A matching fingerprint means the stage output would be unchanged.
    """
    clean = clean_scope(scope)
    base = CACHE_DIR / clean

    digest = hashlib.sha256()
    digest.update(role.__class__.__name__.encode())
    digest.update(clean.encode())

    if profile:
        digest.update(json.dumps(profile, sort_keys=True).encode())

    # Declared input files/directories relative to targets/<scope>.
    for rel in getattr(role, "input_paths", []) or []:
        path = base / rel
        if rel == "store/assets.json" and not path.is_file():
            db_alt = base / "store" / "assets.db"
            if db_alt.is_file():
                path = db_alt
        if path.is_dir():
            digest.update(f"dir:{rel}:{_hash_dir(path)}".encode())
        elif path.is_file():
            digest.update(f"file:{rel}:{_hash_file(path)}".encode())
        else:
            digest.update(f"missing:{rel}".encode())

    # Scope configuration (in/out of scope, limits).
    try:
        from config.scope import describe

        digest.update(json.dumps(describe(clean), sort_keys=True).encode())
    except Exception:
        pass

    # Tool identities (name only; binaries are not hashed for speed).
    tools = getattr(role, "tools", None) or []
    digest.update(",".join(sorted(t.name for t in tools)).encode())

    # Optional stage-specific state (for example callback configuration).
    extra = getattr(role, "fingerprint_extra", None)
    if callable(extra):
        try:
            digest.update(str(extra(clean)).encode())
        except Exception:
            pass

    return digest.hexdigest()
