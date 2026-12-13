"""
tools/web/javascript/secret_engine.py
─────────────────────────────────────
Filesystem-level secret discovery for the JavaScript phase.

``secret_rules`` knows *what* a credential looks like; this module walks the
downloaded JavaScript (including recovered source-map sources), runs the rules,
merges duplicate hits while keeping every source location, optionally merges
``gitleaks`` output, and writes the artifact set:

    secrets.json        masked, safe to share and to feed to an LLM
    secrets.txt         masked, one line per finding
    secrets-raw.json    unmasked evidence, chmod 0600, local use only
    ai_api_keys.json    AI-provider subset (masked)
    api_keys.json       cloud/payment/comms/… subset (masked)

The raw file is the only place a full credential is persisted.  Everything
else carries ``masked_value`` so a report, screenshot or AI prompt cannot leak
a live key by accident.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from config.config import env_get, logger
from tools.web.javascript.secret_rules import (
    CATEGORY_AI,
    RULES,
    TEXT_SUFFIXES,
    mask,
    public_view,
    scan_text,
    severity_rank,
    shannon_entropy,
)
from tools.web.javascript.sources import ARTIFACT_NAMES as _SOURCE_ARTIFACTS
from tools.web.javascript.sources import SKIP_DIRS

#: Output artifacts are never scanned back in.
ARTIFACT_NAMES = frozenset(_SOURCE_ARTIFACTS) | frozenset({
    "secrets.json", "secrets.txt", "secrets-raw.json",
    "ai_api_keys.json", "api_keys.json", "endpoints.json",
    "routes.json", "metadata.json", "analysis.json", "summary.json",
    "js_summary.json", "security_indicators.json", "sourcemap_sources.json",
    "manifest.json", "download.log", "parser.json", "dom_sinks.json",
    "technologies.json", "graphql.json", "websocket.json",
    "parameters.json", "imports.txt", "strings.txt", "javascript.txt",
})


_AI_CATEGORY = CATEGORY_AI

_KEY_TYPES = frozenset({
    "API Key", "Access Token", "Secret Key", "Secret", "Token",
    "Connection String", "Private Key", "Auth Token", "Restricted Key",
    "Service Role Key", "Client Secret", "Webhook Secret", "App Password",
    "Server Token", "SAS Token", "Personal Access Token", "Session Token",
    "Bot Token", "Authtoken", "Credentials", "OAuth Client Secret",
    "OAuth Access Token", "Bearer Token", "DSN", "Subscription Key",
})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.name in ARTIFACT_NAMES:
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        suffix = path.suffix.lower()
        if suffix and suffix not in TEXT_SUFFIXES:
            continue
        yield path


def _read_text(path: Path, max_bytes: int) -> str | None:
    try:
        if path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _scan_file(path: Path, max_bytes: int, label_root: Path | None = None) -> list[dict]:
    text = _read_text(path, max_bytes)
    if text is None:
        return []
    label = str(path)
    if label_root is not None:
        try:
            label = str(path.relative_to(label_root))
        except ValueError:
            pass
    return scan_text(text, label)


def _gitleaks_scan(root: Path) -> list[dict]:
    """Merge gitleaks findings into the canonical shape, when available."""
    binary = shutil.which("gitleaks")
    if not binary:
        return []

    findings: list[dict] = []
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".gitleaks.", suffix=".json")
        tmp_path = Path(tmp_name)
        tmp_path.unlink(missing_ok=True)
        subprocess.run(
            [
                binary, "detect", "--source", str(root), "--no-git",
                "--report-format", "json", "--report-path", str(tmp_path),
                "--redact", "--exit-code", "0",
            ],
            capture_output=True, text=True, timeout=180,
        )
        if not tmp_path.exists():
            return []
        data = json.loads(tmp_path.read_text(encoding="utf-8", errors="ignore") or "[]")
        if not isinstance(data, list):
            return []
        for item in data:
            if not isinstance(item, dict):
                continue
            value = item.get("Secret") or item.get("Match") or ""
            if not value:
                continue
            findings.append({
                "rule": item.get("RuleID") or "gitleaks",
                "provider": "gitleaks",
                "type": "Secret",
                "category": "other",
                "severity": "high",
                "confidence": "medium",
                "publishable": False,
                "file": item.get("File") or "",
                "line": int(item.get("StartLine") or 0),
                "column": 0,
                "masked_value": mask(value),
                "length": len(value),
                "entropy": round(
                    item.get("Entropy") or shannon_entropy(value), 2
                ),
                "description": "gitleaks rule match",
                "aliases": [],
                "value": value,
                "engine": "gitleaks",
            })
    except Exception as exc:
        logger.debug(f"[-] gitleaks scan skipped: {exc}")
    finally:
        if tmp_path and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return findings


def _merge(findings: list[dict]) -> list[dict]:
    """
    Merge duplicate credentials while preserving every source location.

    Two copies of the same key in three bundles become one finding with three
    ``sources`` entries.  The highest severity/confidence wins.
    """
    merged: dict[tuple[str, str], dict] = {}
    for item in findings:
        key = (str(item.get("rule")), str(item.get("value")))
        primary = merged.get(key)
        source = {
            "file": item.get("file", ""),
            "line": item.get("line", 0),
            "column": item.get("column", 0),
        }
        if primary is None:
            record = dict(item)
            record["sources"] = [source]
            record["engine"] = item.get("engine", "builtin")
            merged[key] = record
            continue
        primary["sources"].append(source)
        if severity_rank(item) > severity_rank(primary):
            # Keep the better classification but retain all locations.
            sources = primary["sources"]
            merged[key] = {**item, "sources": sources,
                           "engine": primary.get("engine", "builtin")}

    records = list(merged.values())
    for record in records:
        # Stable, useful ordering: file, line, column.
        record["sources"].sort(
            key=lambda s: (s.get("file", ""), s.get("line", 0), s.get("column", 0))
        )
        first = record["sources"][0]
        record["file"] = first["file"]
        record["line"] = first["line"]
        record["column"] = first["column"]
    records.sort(
        key=lambda r: (
            -severity_rank(r),
            str(r.get("provider", "")),
            str(r.get("file", "")),
            int(r.get("line") or 0),
        )
    )
    return records


def scan_paths(
    root: Path | str,
    *,
    max_bytes: int | None = None,
    workers: int | None = None,
    gitleaks: bool = True,
) -> list[dict]:
    """Scan *root* recursively and return merged findings (raw values included)."""
    root_path = Path(root)
    if not root_path.exists():
        return []

    if max_bytes is None:
        try:
            max_bytes = int(env_get("JS_MAX_FILE_MB", "8") or 8) * 1024 * 1024
        except ValueError:
            max_bytes = 8 * 1024 * 1024
    if workers is None:
        try:
            workers = max(1, int(env_get("JS_ANALYSIS_WORKERS", "4") or 4))
        except ValueError:
            workers = 4

    files = list(_iter_files(root_path))
    findings: list[dict] = []
    if files:
        label_root = root_path.parent
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for chunk in pool.map(
                lambda p: _scan_file(p, max_bytes, label_root), files
            ):
                findings.extend(chunk)
    if gitleaks:
        findings.extend(_gitleaks_scan(root_path))
    return _merge(findings)


def _summary(records: list[dict]) -> dict:
    by_category: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_provider: dict[str, int] = {}
    for record in records:
        by_category[record["category"]] = by_category.get(record["category"], 0) + 1
        by_severity[record["severity"]] = by_severity.get(record["severity"], 0) + 1
        by_provider[record["provider"]] = by_provider.get(record["provider"], 0) + 1
    return {
        "by_category": dict(sorted(by_category.items())),
        "by_severity": dict(sorted(by_severity.items())),
        "by_provider": dict(sorted(by_provider.items())),
    }


def _write_json(path: Path, payload, *, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, path)
        if private:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _write_text(path: Path, payload: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _text_lines(records: list[dict]) -> list[str]:
    lines = []
    for record in records:
        sources = ", ".join(
            f"{s['file']}:{s['line']}" for s in record.get("sources", [])[:4]
        )
        lines.append(
            f"[{record['severity']}] {record['provider']} {record['type']} "
            f":: {record['masked_value']} :: {sources}"
        )
    return lines


def write_artifacts(
    out_dir: Path,
    scope: str,
    records: list[dict],
    *,
    files_scanned: int = 0,
    signature: dict | None = None,
) -> dict:
    """Write the masked and owner-only artifacts and return paths."""
    masked = [public_view(record) for record in records]
    wrapper = {
        "scope": scope,
        "generated_at": _now(),
        "total": len(masked),
        "files_scanned": files_scanned,
        "summary": _summary(masked),
        "findings": masked,
    }
    if signature is not None:
        wrapper["signature"] = signature

    out_dir = Path(out_dir)
    _write_json(out_dir / "secrets.json", wrapper)
    _write_json(
        out_dir / "secrets-raw.json",
        {
            "scope": scope,
            "generated_at": wrapper["generated_at"],
            "warning": "Unmasked credentials. Local use only; do not share.",
            "total": len(records),
            "findings": records,
        },
        private=True,
    )
    _write_text(
        out_dir / "secrets.txt",
        "\n".join(_text_lines(masked)) + ("\n" if masked else ""),
    )

    ai = [item for item in masked if item["category"] == _AI_CATEGORY]
    _write_json(
        out_dir / "ai_api_keys.json",
        {
            "scope": scope,
            "generated_at": wrapper["generated_at"],
            "total": len(ai),
            "providers": sorted({item["provider"] for item in ai}),
            "findings": ai,
        },
    )

    keys = [
        item for item in masked
        if item["category"] != _AI_CATEGORY and item["type"] in _KEY_TYPES
    ]
    _write_json(
        out_dir / "api_keys.json",
        {
            "scope": scope,
            "generated_at": wrapper["generated_at"],
            "total": len(keys),
            "findings": keys,
        },
    )
    return {
        "secrets": out_dir / "secrets.json",
        "text": out_dir / "secrets.txt",
        "raw": out_dir / "secrets-raw.json",
        "ai": out_dir / "ai_api_keys.json",
        "keys": out_dir / "api_keys.json",
    }


def rules_fingerprint() -> str:
    """Fingerprint the rule table so an upgraded rule set invalidates caches."""
    payload = json.dumps(
        [
            (
                rule.name, rule.provider, rule.regex.pattern, rule.group,
                rule.min_length, rule.entropy, rule.severity,
                rule.confidence, rule.publishable,
            )
            for rule in RULES
        ],
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def scan_signature(root: Path | str) -> dict:
    """Cheap fingerprint of the scanned tree, used for cache reuse."""
    root_path = Path(root)
    files = list(_iter_files(root_path)) if root_path.exists() else []
    newest = 0
    total = 0
    for path in files:
        try:
            stat = path.stat()
        except OSError:
            continue
        newest = max(newest, stat.st_mtime_ns)
        total += stat.st_size
    return {
        "files": len(files),
        "newest_ns": newest,
        "bytes": total,
        "rules": rules_fingerprint(),
    }


def load_records(out_dir: Path | str) -> list[dict] | None:
    """Load the owner-only raw artifact, or ``None`` when unavailable."""
    path = Path(out_dir) / "secrets-raw.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None
    findings = data.get("findings") if isinstance(data, dict) else data
    if not isinstance(findings, list):
        return None
    return [item for item in findings if isinstance(item, dict)]


def cached_artifacts(
    out_dir: Path | str,
    root: Path | str,
    signature: dict,
) -> dict | None:
    """
    Return a previously written wrapper when the sources have not changed.

    Reuse keeps the JavaScript analysis stage from
    scanning the same workspace twice.  A missing raw artifact or a changed
    signature forces a rescan.
    """
    out_path = Path(out_dir)
    json_path = out_path / "secrets.json"
    if not json_path.exists() or load_records(out_path) is None:
        return None
    try:
        wrapper = json.loads(json_path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None
    if not isinstance(wrapper, dict):
        return None
    if wrapper.get("signature") != signature:
        return None
    return wrapper


def compat_view(records: list[dict]) -> dict[str, list[dict]]:
    """
    ``file -> [{type, preview, …}]`` mapping consumed by the AI analysis stage.

    The canonical schema is a flat ``findings`` list; this view keeps the older
    consumer working without exposing raw values.
    """
    view: dict[str, list[dict]] = {}
    for record in records:
        location = str(record.get("file") or "unknown")
        view.setdefault(location, []).append({
            "type": f"{record.get('provider', 'Unknown')} {record.get('type', 'Secret')}",
            "preview": record.get("masked_value", ""),
            "provider": record.get("provider"),
            "severity": record.get("severity"),
            "confidence": record.get("confidence"),
            "publishable": record.get("publishable", False),
            "line": record.get("line", 0),
        })
    return view
