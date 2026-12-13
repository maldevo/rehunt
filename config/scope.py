"""
config/scope.py
───────────────
Per-target scope and rules-of-engagement.

A scope is authoritative: anything discovered outside it is discarded before
it reaches a result file.  When no scope file exists the target itself is the
only in-scope entry, which preserves the previous behaviour while still
blocking unrelated domains returned by public data sources.

File: ``targets/<scope>/scope.yaml`` (or ``scope.yml`` / ``scope.json``)

    in_scope:
      - example.com
      - "*.example.com"
    out_of_scope:
      - status.example.com
      - legacy.example.com
    exclude_paths:
      - "^/logout"
      - "/admin/delete"
    max_rps: 5
    workers: 4
    notes: "Bug bounty programme #1234"

All entries may be hosts, wildcards or URLs; they are normalised on load.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from config.config import SCOPES_DIR, clean_scope, logger
from core.normalize import host_of, is_ip, normalize_host, normalize_values, path_of

try:  # PyYAML is optional; JSON works without it.
    import yaml  # type: ignore
except Exception:  # pragma: no cover - environment without PyYAML
    yaml = None


@dataclass
class ScopeConfig:
    name: str
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    exclude_paths: list[str] = field(default_factory=list)
    max_rps: float | None = None
    workers: int | None = None
    notes: str = ""
    source: str = "default"

    # Compiled lazily by _path_excluded().
    _compiled_paths: list[re.Pattern] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self._compiled_paths = []
        for pattern in self.exclude_paths:
            try:
                self._compiled_paths.append(re.compile(pattern))
            except re.error:
                # Treat invalid regexes as literal substrings.
                self._compiled_paths.append(re.compile(re.escape(pattern)))


_cache: dict[tuple[str, int, int], ScopeConfig] = {}


def scope_file(scope: str) -> Path | None:
    base = SCOPES_DIR / clean_scope(scope)
    for name in ("scope.yaml", "scope.yml", "scope.json"):
        path = base / name
        if path.exists():
            return path
    return None


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value if str(v).strip()]
    return []


def _normalise_entries(values: list[str]) -> list[str]:
    out: list[str] = []
    for value in values:
        text = str(value).strip()
        if "/" in text and "://" not in text:
            try:
                cidr = str(ipaddress.ip_network(text, strict=False))
                if cidr not in out:
                    out.append(cidr)
                continue
            except ValueError:
                pass
        host = normalize_host(value) or host_of(value)
        if host and host not in out:
            out.append(host)
    return out


def _load_file(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        logger.warning(f"[-] Could not read scope file {path}: {exc}")
        return {}

    if path.suffix.lower() in {".yaml", ".yml"}:
        if yaml is None:
            logger.warning(
                f"[-] {path} is YAML but PyYAML is unavailable; install pyyaml. "
                "Falling back to default scope."
            )
            return {}
        try:
            data = yaml.safe_load(text) or {}
            return data if isinstance(data, dict) else {}
        except Exception as exc:
            logger.warning(f"[-] Invalid YAML in {path}: {exc}")
            return {}

    try:
        data = json.loads(text or "{}")
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        logger.warning(f"[-] Invalid JSON in {path}: {exc}")
        return {}


def load_scope(scope: str) -> ScopeConfig:
    """Load (and cache) the scope configuration for *scope*."""
    clean = clean_scope(scope)
    path = scope_file(clean)

    if path is None:
        return ScopeConfig(
            name=clean,
            in_scope=[normalize_host(clean) or clean],
            source="default",
        )

    try:
        stat = path.stat()
    except OSError:
        stat = None
    cache_key = (clean, stat.st_mtime_ns if stat else 0, stat.st_size if stat else 0)
    if cache_key in _cache:
        return _cache[cache_key]

    data = _load_file(path)

    in_scope = _normalise_entries(
        _as_list(
            data.get("in_scope")
            or data.get("in-scope")
            or data.get("targets")
            or data.get("domains")
        )
    )
    out_of_scope = _normalise_entries(
        _as_list(data.get("out_of_scope") or data.get("out-of-scope") or data.get("exclude"))
    )
    exclude_paths = _as_list(data.get("exclude_paths") or data.get("exclude-paths"))

    max_rps = data.get("max_rps", data.get("rate_limit", data.get("rate-limit")))
    try:
        max_rps = float(max_rps) if max_rps is not None else None
    except (TypeError, ValueError):
        max_rps = None

    workers = data.get("workers", data.get("concurrency"))
    try:
        workers = int(workers) if workers is not None else None
    except (TypeError, ValueError):
        workers = None

    if not in_scope:
        in_scope = [normalize_host(clean) or clean]

    cfg = ScopeConfig(
        name=clean,
        in_scope=in_scope,
        out_of_scope=out_of_scope,
        exclude_paths=exclude_paths,
        max_rps=max_rps,
        workers=workers,
        notes=str(data.get("notes", "") or ""),
        source=str(path),
    )
    _cache[cache_key] = cfg
    return cfg


def _host_matches(host: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        if "/" in pattern:
            try:
                if ipaddress.ip_address(host) in ipaddress.ip_network(pattern, strict=False):
                    return True
            except ValueError:
                continue
            continue
        if host == pattern:
            return True
        # IPs are exact only; domains also match their subdomains.
        if not is_ip(pattern) and host.endswith("." + pattern):
            return True
    return False


def _path_excluded(value: str, cfg: ScopeConfig) -> bool:
    if not cfg._compiled_paths or "://" not in str(value):
        return False
    path = path_of(value)
    if not path:
        return False
    return any(regex.search(path) for regex in cfg._compiled_paths)


def is_in_scope(value, scope: str | ScopeConfig) -> bool:
    """True when *value* belongs to the target scope."""
    cfg = scope if isinstance(scope, ScopeConfig) else load_scope(scope)

    host = host_of(value)
    if host is None:
        # Not a host/URL — callers decide whether unknown values are allowed.
        return True

    if cfg.out_of_scope and _host_matches(host, cfg.out_of_scope):
        return False
    if cfg.in_scope and not _host_matches(host, cfg.in_scope):
        return False
    if _path_excluded(str(value), cfg):
        return False
    return True


def filter_in_scope(
    values,
    scope: str | ScopeConfig,
    drop_unknown: bool = False,
) -> list[str]:
    """
    Normalise *values* and keep only in-scope hosts/URLs.

    ``drop_unknown=False`` keeps lines that are not host/URL shaped (priority
    labels, findings) so this can be applied to every result file safely.
    """
    cfg = scope if isinstance(scope, ScopeConfig) else load_scope(scope)

    kept: set[str] = set()
    for value in normalize_values(values):
        host = host_of(value)
        if host is None:
            if not drop_unknown:
                kept.add(value)
            continue
        if is_in_scope(value, cfg):
            kept.add(value)
    return sorted(kept)


def describe(scope: str) -> dict:
    """Serialisable summary used by doctor/report output."""
    cfg = load_scope(scope)
    return {
        "scope": cfg.name,
        "in_scope": cfg.in_scope,
        "out_of_scope": cfg.out_of_scope,
        "exclude_paths": cfg.exclude_paths,
        "max_rps": cfg.max_rps,
        "workers": cfg.workers,
        "notes": cfg.notes,
        "source": cfg.source,
    }
