"""
config/apis.py
──────────────
Optional third-party API keys for subdomain enumeration providers.

Design rules
────────────
* Keys are **optional**.  A missing key disables that provider; it is never an
  error and never stops the pipeline.
* **Environment variables take precedence** over the key file.
* Keys are picked up automatically when present — there is no ``--apis`` flag.
* Secrets are never written to logs or to the run manifest (see ``redact``).

Supported environment variables (first match wins)
──────────────────────────────────────────────────
    SHODAN_API_KEY          or SHODAN_KEY
    VIEWDNS_API_KEY         or VIEWDNS_KEY
    SECURITYTRAILS_API_KEY  or SECURITYTRAILS_KEY
    ALIENVAULT_API_KEY      or OTX_API_KEY
    VIRUSTOTAL_API_KEY      or VT_API_KEY
    WHOISFREAKS_API_KEY     or WHOISFREAKS_KEY
    CHAOS_API_KEY           or CHAOS_KEY
    FULLHUNT_API_KEY        or FULLHUNT_KEY
    ZOOMEYE_API_KEY         or ZOOMEYE_KEY
    GREYNOISE_API_KEY       or GREYNOISE_KEY
    CENSYS_API_KEY          or CENSYS_API_TOKEN (``id:secret`` supported)
    CERTSPOTTER_API_KEY     or CERTSPOTTER_KEY

Key file search order (first value wins)
────────────────────────────────────────
    1. $REHUNT_APIS_FILE
    2. targets/<scope>/apis.conf
    3. ./apis.conf
    4. config/apis.conf
    5. ~/.config/rehunt/apis.conf
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from config.config import PROJECT_ROOT, SCOPES_DIR, clean_scope, env_get, logger


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    env: tuple[str, ...]
    file_keys: tuple[str, ...]
    kind: str = "subdomain"          # subdomain | context | unsupported
    note: str = ""
    tool_env: tuple[str, ...] = ()   # extra env names to export for binaries


PROVIDERS: dict[str, ProviderSpec] = {
    "shodan": ProviderSpec(
        "shodan",
        ("SHODAN_API_KEY", "SHODAN_KEY"),
        ("shodan",),
        tool_env=("SHODAN_API_KEY",),
        note="DNS domain -> subdomains",
    ),
    "viewdns": ProviderSpec(
        "viewdns",
        ("VIEWDNS_API_KEY", "VIEWDNS_KEY"),
        ("viewdns",),
        kind="unsupported",
        note="No public subdomain endpoint; key registered only",
    ),
    "securitytrails": ProviderSpec(
        "securitytrails",
        ("SECURITYTRAILS_API_KEY", "SECURITYTRAILS_KEY"),
        ("securitytrails",),
        tool_env=("SECURITYTRAILS_API_KEY",),
        note="Subdomains API",
    ),
    "alienvault": ProviderSpec(
        "alienvault",
        ("ALIENVAULT_API_KEY", "OTX_API_KEY"),
        ("alienvault",),
        tool_env=("ALIENVAULT_API_KEY", "OTX_API_KEY"),
        note="OTX passive DNS",
    ),
    "virustotal": ProviderSpec(
        "virustotal",
        ("VIRUSTOTAL_API_KEY", "VT_API_KEY"),
        ("virustotal",),
        tool_env=("VIRUSTOTAL_API_KEY", "VT_API_KEY"),
        note="Subdomains API",
    ),
    "whoisfreaks": ProviderSpec(
        "whoisfreaks",
        ("WHOISFREAKS_API_KEY", "WHOISFREAKS_KEY"),
        ("whoisfreaks",),
        kind="unsupported",
        note="WHOIS/registration data; no subdomain endpoint",
    ),
    "chaos": ProviderSpec(
        "chaos",
        ("CHAOS_API_KEY", "CHAOS_KEY"),
        ("chaos",),
        tool_env=("PDCP_API_KEY", "CHAOS_KEY", "CHAOS_API_KEY"),
        note="ProjectDiscovery Chaos dataset",
    ),
    "fullhunt": ProviderSpec(
        "fullhunt",
        ("FULLHUNT_API_KEY", "FULLHUNT_KEY"),
        ("fullhunt",),
        tool_env=("FULLHUNT_API_KEY",),
        note="Subdomains API",
    ),
    "zoomeye": ProviderSpec(
        "zoomeye",
        ("ZOOMEYE_API_KEY", "ZOOMEYE_KEY"),
        ("zoomeye",),
        tool_env=("ZOOMEYE_API_KEY",),
        note="Domain search",
    ),
    "greynoise": ProviderSpec(
        "greynoise",
        ("GREYNOISE_API_KEY", "GREYNOISE_KEY"),
        ("greynoise",),
        kind="context",
        tool_env=("GREYNOISE_API_KEY",),
        note="IP context (not subdomain discovery)",
    ),
    "censys": ProviderSpec(
        "censys",
        ("CENSYS_API_KEY", "CENSYS_API_TOKEN"),
        ("censys",),
        kind="context",
        tool_env=("CENSYS_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET"),
        note="Search API (single token or id:secret); not a subdomain endpoint",
    ),
    "certspotter": ProviderSpec(
        "certspotter",
        ("CERTSPOTTER_API_KEY", "CERTSPOTTER_KEY"),
        ("certspotter",),
        tool_env=("CERTSPOTTER_API_KEY",),
        note="Certificate transparency issuances",
    ),
}

PROVIDER_ORDER = list(PROVIDERS)


# ──────────────────────────────────────────────────────────────────────────────
# Key-file parsing
# ──────────────────────────────────────────────────────────────────────────────
_file_cache: dict[tuple[str, int, int], dict[str, str]] = {}


def _candidate_files(scope: str | None = None) -> list[Path]:
    paths: list[Path] = []

    env_file = (env_get("APIS_FILE") or "").strip()
    if env_file:
        paths.append(Path(env_file).expanduser())

    if scope:
        clean = clean_scope(scope)
        paths.append(SCOPES_DIR / clean / "apis.conf")
        paths.append(SCOPES_DIR / clean / "apis.env")

    paths.append(PROJECT_ROOT / "apis.conf")
    paths.append(PROJECT_ROOT / "config" / "apis.conf")
    paths.append(Path.home() / ".config" / "rehunt" / "apis.conf")
    # Legacy location from before the rename; still honoured.
    paths.append(Path.home() / ".config" / "huntergpt" / "apis.conf")

    seen = set()
    unique = []
    for p in paths:
        key = str(p.resolve()) if p.exists() else str(p)
        if key not in seen:
            seen.add(key)
            unique.append(p)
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
        logger.warning(f"[-] Could not read API key file {path}: {exc}")

    # Keep the cache bounded (a handful of files at most).
    if len(_file_cache) > 32:
        _file_cache.clear()
    _file_cache[cache_key] = values
    return values


def _file_value(provider: str, scope: str | None) -> tuple[str | None, str | None]:
    spec = PROVIDERS[provider]
    for path in _candidate_files(scope):
        if not path.exists():
            continue
        values = _parse_file(path)
        for key in spec.file_keys:
            value = values.get(key)
            if value:
                return value, f"file:{path}"
    return None, None


# ──────────────────────────────────────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────────────────────────────────────
def resolve_key(provider: str, scope: str | None = None) -> tuple[str | None, str | None]:
    """
    Return ``(key, source)`` for *provider*.

    Environment variables are checked first; the key file is the fallback.
    Returns ``(None, None)`` when the provider is not configured.
    """
    spec = PROVIDERS.get(provider)
    if spec is None:
        return None, None

    for name in spec.env:
        value = os.environ.get(name, "").strip()
        if value:
            return value, f"env:{name}"

    return _file_value(provider, scope)


def get_key(provider: str, scope: str | None = None) -> str | None:
    value, _ = resolve_key(provider, scope)
    return value


def has_key(provider: str, scope: str | None = None) -> bool:
    return get_key(provider, scope) is not None


def enabled_providers(scope: str | None = None, kind: str | None = None) -> list[str]:
    """Providers that currently have a usable key (optionally filtered by kind)."""
    enabled = []
    for name in PROVIDER_ORDER:
        spec = PROVIDERS[name]
        if kind and spec.kind != kind:
            continue
        if get_key(name, scope):
            enabled.append(name)
    return enabled


def status(scope: str | None = None) -> list[dict]:
    """Human/JSON friendly status for every registered provider."""
    rows = []
    for name in PROVIDER_ORDER:
        spec = PROVIDERS[name]
        key, source = resolve_key(name, scope)
        rows.append(
            {
                "provider": name,
                "enabled": key is not None,
                "source": source or "",
                "kind": spec.kind,
                "note": spec.note,
                "env": spec.env[0],
            }
        )
    return rows


def export_env(scope: str | None = None) -> dict[str, str]:
    """
    Build environment variables so external binaries (chaos, subfinder, …)
    can use the same keys.  Only configured providers are exported.
    """
    env: dict[str, str] = {}
    for name in PROVIDER_ORDER:
        key, _ = resolve_key(name, scope)
        if not key:
            continue
        spec = PROVIDERS[name]

        # Canonical service-name key and tool-specific aliases.
        env[spec.env[0]] = key
        for alias in spec.tool_env:
            env[alias] = key

        # Censys accepts ``id:secret`` in a single value.
        if name == "censys" and ":" in key:
            api_id, secret = key.split(":", 1)
            env["CENSYS_API_ID"] = api_id
            env["CENSYS_API_SECRET"] = secret

    return env


def redact(value: str | None) -> str:
    """Redact a secret for logging."""
    if not value:
        return ""
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}…{value[-4:]}"


def summary(scope: str | None = None) -> str:
    """One-line summary used by the doctor/summary output."""
    enabled = enabled_providers(scope)
    total = len(PROVIDER_ORDER)
    if not enabled:
        return f"0/{total} API providers enabled (keyless sources only)"
    return f"{len(enabled)}/{total} API providers enabled: {', '.join(enabled)}"
