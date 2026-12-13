"""
config/vulns.py
───────────────
Optional callback links for the Vulnerability Hunt stage.

Design rules
────────────
* Everything here is **optional**.  With no configuration the stage still runs
  static analysis (regex candidates) and never sends a probe.
* **Environment variables take precedence** over the file.
* Callback values must be plain ``http(s)`` links.  ``referer_payload`` is a
  link too — it is sent as the ``Referer`` value, not as HTML.
* Callback URLs are printed in redacted form (host only) so credentials or
  query tokens never reach the logs.

Configuration keys
──────────────────
    ssrf             base URL for SSRF out-of-band probes
    bxss             base URL for blind-XSS (Referer) probes
    referer_payload  Referer link; overrides ``bxss`` when both are set
    openredirect     base URL used as the redirect target for open-redirect probes

Search order (first value wins)
───────────────────────────────
    1. $REHUNT_VULNS_FILE
    2. targets/<scope>/vulns.conf
    3. ./vulns.conf
    4. config/vulns.conf
    5. ~/.config/rehunt/vulns.conf
    6. ~/.config/huntergpt/vulns.conf   (legacy)

Environment variables (first match wins)
────────────────────────────────────────
    REHUNT_SSRF_URL             or REHUNT_SSRF
    REHUNT_BXSS_URL             or REHUNT_BXSS
    REHUNT_REFERER_PAYLOAD      or REHUNT_REFERER_LINK
    REHUNT_OPENREDIRECT_URL     or REHUNT_OPENREDIRECT / REHUNT_REDIRECT_URL

Legacy ``HUNTERGPT_*`` names are still honoured through ``env_get``.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from config.config import PROJECT_ROOT, SCOPES_DIR, clean_scope, env_get, logger

KEYS = ("ssrf", "bxss", "referer_payload", "openredirect")

_ENV_KEYS: dict[str, tuple[str, ...]] = {
    "ssrf": ("SSRF_URL", "SSRF"),
    "bxss": ("BXSS_URL", "BXSS"),
    "referer_payload": ("REFERER_PAYLOAD", "REFERER_LINK"),
    "openredirect": ("OPENREDIRECT_URL", "OPENREDIRECT", "REDIRECT_URL", "REDIRECT"),
}

_file_cache: dict[tuple[str, int, int], dict[str, str]] = {}
_warned: set[tuple[str, str]] = set()


@dataclass(frozen=True)
class VulnConfig:
    """Resolved callback configuration for one scope."""

    ssrf: str | None = None
    bxss: str | None = None
    referer_payload: str | None = None
    openredirect: str | None = None
    source: str | None = None

    @property
    def referer(self) -> str | None:
        """Referer link to use; ``referer_payload`` wins over ``bxss``."""
        return self.referer_payload or self.bxss

    @property
    def active(self) -> bool:
        return bool(self.ssrf or self.referer or self.openredirect)


def _candidate_files(scope: str | None = None) -> list[Path]:
    paths: list[Path] = []

    env_file = (env_get("VULNS_FILE") or "").strip()
    if env_file:
        paths.append(Path(env_file).expanduser())

    if scope:
        clean = clean_scope(scope)
        paths.append(SCOPES_DIR / clean / "vulns.conf")
        paths.append(SCOPES_DIR / clean / "vulns.env")

    paths.append(PROJECT_ROOT / "vulns.conf")
    paths.append(PROJECT_ROOT / "config" / "vulns.conf")
    paths.append(Path.home() / ".config" / "rehunt" / "vulns.conf")
    paths.append(Path.home() / ".config" / "huntergpt" / "vulns.conf")

    seen = set()
    unique: list[Path] = []
    for path in paths:
        key = str(path.resolve()) if path.exists() else str(path)
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def _parse_file(path: Path) -> dict[str, str]:
    """Parse a simple ``key=value`` file. Comments and blanks are ignored."""
    try:
        stat = path.stat()
    except OSError:
        return {}

    cache_key = (str(path), stat.st_mtime_ns, stat.st_size)
    cached = _file_cache.get(cache_key)
    if cached is not None:
        return cached

    values: dict[str, str] = {}
    try:
        for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip().lower()
            value = value.strip().strip("'\"")
            if key and value:
                values[key] = value
    except Exception as exc:
        logger.warning(f"[-] Could not read vulnerability config {path}: {exc}")

    if len(_file_cache) > 32:
        _file_cache.clear()
    _file_cache[cache_key] = values
    return values


def _clean_link(key: str, value: str | None) -> str | None:
    """Accept only a plain http(s) link; everything else is ignored."""
    text = (value or "").strip().strip("'\"")
    if not text:
        return None
    try:
        parts = urlsplit(text)
    except ValueError:
        parts = None
    if parts is None or parts.scheme not in {"http", "https"} or not parts.hostname:
        marker = (key, text)
        if marker not in _warned:
            _warned.add(marker)
            logger.warning(
                f"[-] Ignoring {key}: expected a plain http(s) link, "
                "active probing stays disabled for it"
            )
        return None
    return text.rstrip("/")


def load_vuln_config(scope: str | None = None) -> VulnConfig:
    """Resolve callback links for *scope*. Missing values disable probes."""
    resolved: dict[str, str] = {}
    origin: str | None = None

    for key, env_names in _ENV_KEYS.items():
        for name in env_names:
            raw = env_get(name)
            link = _clean_link(key, raw)
            if link:
                resolved[key] = link
                origin = "env"
                break

    for path in _candidate_files(scope):
        if not path.exists():
            continue
        values = _parse_file(path)
        for key in KEYS:
            if key in resolved:
                continue
            link = _clean_link(key, values.get(key))
            if link:
                resolved[key] = link
                origin = origin or f"file:{path}"

    return VulnConfig(
        ssrf=resolved.get("ssrf"),
        bxss=resolved.get("bxss"),
        referer_payload=resolved.get("referer_payload"),
        openredirect=resolved.get("openredirect"),
        source=origin,
    )


def callback_url(base: str) -> str:
    """
    Return the configured callback link exactly as provided.

    No token or path suffix is appended. Operators correlate hits in their own
    OAST listener by timing, source and the target request they sent.
    """
    return (base or "").strip().rstrip("/")


def redact_callback(url: str | None) -> str:
    """Keep scheme/host/port only, hiding credentials and query tokens."""
    if not url:
        return "(disabled)"
    try:
        parts = urlsplit(url)
    except ValueError:
        return "(invalid)"
    if not parts.hostname:
        return "(invalid)"
    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}"
