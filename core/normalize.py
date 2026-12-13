"""
core/normalize.py
─────────────────
Canonicalisation for every host/URL that enters the recon pipeline.

Why this exists
───────────────
Without a single canonical form, the same asset arrives as
``http://x.ch``, ``https://x.ch/``, ``X.CH``, ``*.x.ch`` and ``x.ch:443``
and is counted four or five times.  Every downstream stage (DNS, ports,
live, crawl, screenshots, diffing) then works on polluted data.

The helpers here are intentionally dependency-free so they can be used by
config, tools, roles and the store without import cycles.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# A hostname with at least one dot (labels 1-63 chars, no leading/trailing -).
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?!-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_HOST_PORT_RE = re.compile(
    r"^(?P<host>\[[0-9a-fA-F:.]+\]|[^:/\s]+):(?P<port>\d{1,5})$"
)
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")

DEFAULT_PORTS = {
    "http": 80,
    "https": 443,
    "ws": 80,
    "wss": 443,
    "ftp": 21,
}

SUPPORTED_SCHEMES = tuple(DEFAULT_PORTS)

# Characters that commonly wrap values copied from tool output / chat.
_TRIM_CHARS = " \t\r\n'\"`<>[](){}"


def _strip_wildcard(value: str) -> str:
    """``*.example.com`` and ``.example.com`` both mean ``example.com``."""
    v = value
    while v.startswith("*."):
        v = v[2:]
    return v.lstrip(".")


def normalize_host(value: object) -> str | None:
    """
    Return the canonical hostname/IP for *value*, or ``None`` if it is not a
    host.  Accepts bare hosts, URLs, ``host:port``, wildcards and bracketed
    IPv6 literals.  Never returns a port.
    """
    if value is None:
        return None

    v = str(value).strip().lower()
    if not v:
        return None
    v = v.strip(_TRIM_CHARS)
    if not v:
        return None

    # URL -> hostname
    if "://" in v:
        try:
            v = urlsplit(v).hostname or ""
        except ValueError:
            return None

    # host:port -> host (keep IPv6 intact)
    if v.count(":") == 1 and " " not in v and not v.startswith("["):
        m = _HOST_PORT_RE.match(v)
        if m:
            v = m.group("host")

    v = _strip_wildcard(v)
    if v.startswith("[") and v.endswith("]"):
        v = v[1:-1]
    v = v.rstrip(".")
    if not v:
        return None

    # IP addresses (v4/v6)
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        pass

    if _HOST_RE.match(v):
        return v
    return None


def normalize_url(value: object) -> str | None:
    """
    Return a canonical absolute URL, or ``None`` if *value* is not a URL.

    Canonical form:
      * lower-case scheme/host, IDN-friendly host handling left to the caller
      * default ports removed (``:80`` for http, ``:443`` for https, …)
      * empty path becomes ``/``
      * query parameters sorted (stable dedup), fragments dropped
    """
    if value is None:
        return None

    raw = str(value).strip()
    if not raw:
        return None
    raw = raw.strip("'\"`<>")
    if not _SCHEME_RE.match(raw):
        return None

    try:
        parts = urlsplit(raw)
    except ValueError:
        return None

    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        return None

    try:
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None

    host_norm = normalize_host(host)
    if not host_norm:
        return None

    if ":" in host_norm and not host_norm.startswith("["):
        netloc = f"[{host_norm}]"
    else:
        netloc = host_norm

    if port is not None and DEFAULT_PORTS.get(scheme) != port:
        netloc = f"{netloc}:{port}"

    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path

    query = ""
    if parts.query:
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        query = urlencode(sorted(pairs))

    return urlunsplit((scheme, netloc, path, query, ""))


def normalize_host_port(value: object) -> str | None:
    """Return canonical ``host:port`` for a ``host:port`` string."""
    if value is None:
        return None
    v = str(value).strip().strip(_TRIM_CHARS)
    if not v:
        return None
    m = _HOST_PORT_RE.match(v)
    if not m:
        return None
    host = normalize_host(m.group("host"))
    try:
        port = int(m.group("port"))
    except ValueError:
        return None
    if not host or not 0 < port < 65536:
        return None
    return f"{host}:{port}"


def normalize_value(value: object) -> str | None:
    """
    Canonicalise *value* when it is a host, URL or ``host:port``.

    Anything else (a priority label, a finding sentence, an unknown line) is
    returned stripped but unchanged, so this is safe to apply to every stage
    output including ``priority.txt``.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)

    v = value.strip()
    if not v:
        return None

    if _SCHEME_RE.match(v):
        return normalize_url(v)

    if " " not in v and v.count(":") == 1:
        hp = normalize_host_port(v)
        if hp:
            return hp

    if (
        " " not in v
        and "/" not in v
        and "?" not in v
        and "=" not in v
        and "@" not in v
    ):
        host = normalize_host(v)
        if host:
            return host

    return v


def normalize_values(values) -> list[str]:
    """Normalise an iterable, dropping empties and duplicates. Sorted."""
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    result = set()
    for item in values:
        normalised = normalize_value(item)
        if normalised:
            result.add(normalised)
    return sorted(result)


def host_of(value: object) -> str | None:
    """Extract the canonical host from a URL, ``host:port`` or bare host."""
    if value is None:
        return None
    v = str(value).strip()
    if not v:
        return None
    if "://" in v:
        try:
            return normalize_host(urlsplit(v).hostname)
        except ValueError:
            return None
    if " " not in v and v.count(":") == 1:
        hp = normalize_host_port(v)
        if hp:
            return hp.rsplit(":", 1)[0]
    return normalize_host(v)


def is_ip(value: object) -> bool:
    host = host_of(value)
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def path_of(value: object) -> str:
    """Return the path+query of a URL, or ``""`` when not a URL."""
    if value is None:
        return ""
    v = str(value).strip()
    if "://" not in v:
        return ""
    try:
        parts = urlsplit(v)
    except ValueError:
        return ""
    path = parts.path or "/"
    return f"{path}?{parts.query}" if parts.query else path


def dedupe_preserve_order(values) -> list[str]:
    """Normalise while keeping first-seen order (useful for reports)."""
    seen = set()
    out = []
    for item in values or []:
        normalised = normalize_value(item)
        if normalised and normalised not in seen:
            seen.add(normalised)
            out.append(normalised)
    return out


def looks_like_host_token(value: object) -> bool:
    """True when *value* is plausibly a bare host/IP (used for filtering)."""
    return normalize_host(value) is not None
