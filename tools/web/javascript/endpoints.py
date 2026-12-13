"""
tools/web/javascript/endpoints.py
─────────────────────────────────
Method-aware endpoint and URL extraction from JavaScript.

The previous extractor returned a flat list of strings with no HTTP method and
no provenance.  This version attributes every endpoint to the call site that
produced it (``fetch``, ``axios.post``, ``XMLHttpRequest.open``, ``$.ajax``,
``sendBeacon``, ``EventSource``, ``WebSocket``, GraphQL, …), records the source
file and line, and classifies the endpoint as internal, external or
third-party.

Rules that keep the output trustworthy:

* **A method is only reported when it is visible in the source.**  When a call
  passes the method through a variable the field is ``UNKNOWN``; no method is
  guessed from the endpoint name.  ``fetch(url)`` is the one documented
  exception: the Fetch specification defaults it to ``GET``.
* **Evidence is preserved.**  Each record keeps a short snippet and every
  ``(file, line)`` where the endpoint appeared.
* **Noise is classified, not silently dropped.**  Analytics and tracking hosts
  are marked ``third_party``/``noise`` and excluded from ``endpoints.txt``,
  while staying visible in ``endpoints.json``.
* **Backward compatibility.**  ``endpoints.txt`` keeps its old format — bare
  URLs/paths, one per line — because the later recon stages parse it.
"""

from __future__ import annotations

import json
import re
import time
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlsplit, urlunsplit

from config.config import env_get, get_scope_cache_dir, logger
from tools.base import BaseTool, ToolResult
from tools.recon.intel.model import (
    clean_path,
    host_in_scope,
    is_useful_path,
    normalise_path,
)
from tools.web.javascript.sources import (
    analysis_workers,
    build_source_index,
    is_reserved_host,
    iter_sources,
    load_manifest,
    normalise_url_light,
    origin_of,
    read_text,
    resolve_reference,
    source_url,
)

_QUOTED = re.compile(r"([\"'`])([^\"'`\\\r\n]{2,300})\1")
_TEMPLATE_EXPR = re.compile(r"\$\{[^}\r\n]{0,100}\}")

# Adjacent string literals: "/api/" + "users".
_CONCAT_LITERALS = re.compile(
    r"([\"'])([^\"'\r\n]{0,220})\1\s*\+\s*\1([^\"'\r\n]{0,220})\1"
)
# "/api/" + userId + "/orders" -> "/api/{var}/orders".
_CONCAT_VARIABLE = re.compile(
    r"([\"'])(/[^\"'\r\n]{0,160})\1\s*\+\s*[A-Za-z_$][\w$.\[\]'\"]{0,48}"
    r"\s*\+\s*([\"'])([^\"'\r\n]{0,160})\3"
)

# ── explicit request calls ────────────────────────────────────────────────
_METHOD_CALL = re.compile(
    r"\b(?:axios|ky|got|superagent|http|client)\s*\.\s*"
    r"(get|post|put|patch|delete|head|options)\s*\(\s*([\"'`])([^\"'`\r\n]{1,300})\2",
    re.IGNORECASE,
)
_JQUERY_CALL = re.compile(
    r"\$\s*\.\s*(get|post)\s*\(\s*([\"'`])([^\"'`\r\n]{1,300})\2",
    re.IGNORECASE,
)
_FETCH_CALL = re.compile(
    r"\bfetch\s*\(\s*([\"'`])([^\"'`\r\n]{1,300})\1", re.IGNORECASE
)
_AXIOS_OBJECT = re.compile(
    r"\baxios\s*(?:\.\s*request)?\s*\(\s*\{([^{}]{0,600})\}", re.IGNORECASE
)
_AJAX_OBJECT = re.compile(
    r"\$\s*\.\s*ajax\s*\(\s*\{([^{}]{0,600})\}", re.IGNORECASE
)
_XHR_OPEN = re.compile(
    r"\.open\s*\(\s*([\"'])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*"
    r"([\"'`])([^\"'`\r\n]{1,300})\3",
    re.IGNORECASE,
)
_BEACON = re.compile(
    r"(?:sendBeacon|navigator\s*\.\s*sendBeacon)\s*\(\s*([\"'`])([^\"'`\r\n]{1,300})\1",
    re.IGNORECASE,
)
_EVENTSOURCE = re.compile(
    r"new\s+EventSource\s*\(\s*([\"'`])([^\"'`\r\n]{1,300})\1", re.IGNORECASE
)
_WEBSOCKET = re.compile(
    r"new\s+WebSocket\s*\(\s*([\"'`])([^\"'`\r\n]{1,300})\1", re.IGNORECASE
)
_OBJECT_URL = re.compile(
    r"[\"']?url[\"']?\s*:\s*([\"'`])([^\"'`\r\n]{1,300})\1", re.IGNORECASE
)
_OBJECT_METHOD = re.compile(
    r"[\"']?(?:method|type)[\"']?\s*:\s*([\"'`])([A-Za-z]{3,8})\1", re.IGNORECASE
)
# fetch(url, { method: SOME_CONST }) — method visible but not a literal.
_OBJECT_METHOD_DYNAMIC = re.compile(
    r"[\"']?(?:method|type)[\"']?\s*:\s*[A-Za-z_$]", re.IGNORECASE
)

_BASE_URL = re.compile(
    r"\b(?:baseURL|baseUrl|base_url|apiBase|apiBaseUrl|api_base|"
    r"API_URL|API_BASE|API_BASE_URL|SERVER_URL|BACKEND_URL|"
    r"REACT_APP_API_URL|VITE_API_URL|NEXT_PUBLIC_API_URL|PUBLIC_API_URL)\b"
    r"\s*[:=]\s*([\"'`])([^\"'`\r\n]{1,220})\1",
    re.IGNORECASE,
)

_HEADERS_BLOCK = re.compile(r"headers\s*:\s*\{([^{}]{0,500})\}", re.IGNORECASE)
_HEADER_KEY = re.compile(r"[\"']([A-Za-z][A-Za-z0-9-]{1,40})[\"']\s*:")
_CONTENT_TYPE = re.compile(
    r"[\"']content-type[\"']\s*:\s*[\"']([^\"'\r\n]{1,120})", re.IGNORECASE
)
_AUTH_HINT = re.compile(
    r"(authorization|\bbearer\s+[A-Za-z0-9._~+/=-]{8,}|withCredentials|"
    r"credentials\s*:\s*[\"']include|x-api-key|x-auth-token)",
    re.IGNORECASE,
)
_BODY_KEY = re.compile(r"([A-Za-z_$][\w$]{1,40})\s*:")

_ABSOLUTE_URL = re.compile(r"https?://[^\s\"'`<>\\]{4,300}", re.IGNORECASE)

# Request option keys that are never request parameters.
_OPTION_KEYS = frozenset({
    "method", "headers", "body", "mode", "credentials", "cache", "signal",
    "redirect", "referrer", "referrerpolicy", "integrity", "keepalive",
    "window", "duplex", "url", "params", "data", "timeout", "responseType",
    "withCredentials", "onUploadProgress", "validateStatus", "baseURL",
    "content-type", "accept", "authorization", "processData", "contentType",
    "dataType", "success", "error", "complete", "beforeSend", "jsonp",
})

_LOW_VALUE_SEGMENTS = frozenset({
    "static", "assets", "asset", "media", "images", "img", "fonts", "css",
    "js", "scripts", "_next", "build", "dist", "public", "favicon.ico",
})

_ANALYTICS = re.compile(
    r"(?:google-analytics|googletagmanager|doubleclick|googlesyndication|"
    r"adservice|adsystem|facebook\.(?:net|com/tr)|connect\.facebook|"
    r"hotjar|segment\.(?:io|com)|mixpanel|amplitude|fullstory|clarity\.ms|"
    r"sentry\.io|newrelic|datadoghq|bugsnag|rollbar|optimizely|hubspot|"
    r"intercom|drift\.com|zendesk|braze|iterable|heap\.io|plausible|matomo|"
    r"statcounter|quantserve|scorecardresearch|chartbeat|nr-data|"
    r"cdn\.segment|analytics\.|tracking\.|pixel\.)",
    re.IGNORECASE,
)
_SOCIAL = re.compile(
    r"(?:accounts\.google|login\.microsoftonline|github\.com/login|"
    r"facebook\.com/(?:dialog|oauth)|api\.twitter|linkedin\.com/oauth|"
    r"appleid\.apple\.com|auth0\.com|okta\.com|keycloak)",
    re.IGNORECASE,
)
# Namespace / specification URIs: they are XML identifiers, never requests.
_DOCUMENTATION = re.compile(
    r"(?:^|\.)(?:w3\.org|xmlns\.com|purl\.org|schema\.org|json-schema\.org|"
    r"ns\.adobe\.com|xmlsoap\.org|ietf\.org|rfc-editor\.org)$",
    re.IGNORECASE,
)
# Social/profile destinations embedded as data (share links, author profiles).
_SOCIAL_LINKS = re.compile(
    r"(?:^|\.)(?:facebook\.com|fb\.com|twitter\.com|x\.com|instagram\.com|"
    r"linkedin\.com|youtube\.com|youtu\.be|tiktok\.com|pinterest\.com|"
    r"reddit\.com|threads\.net|bsky\.app|mastodon\.social)$",
    re.IGNORECASE,
)

_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_CONFIDENCE_ORDER = {"high": 3, "medium": 2, "low": 1}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class _LineIndex:
    """Fast ``position -> line number`` lookup for one body."""

    __slots__ = ("_starts",)

    def __init__(self, text: str):
        starts = [0]
        position = 0
        while True:
            position = text.find("\n", position)
            if position < 0:
                break
            position += 1
            starts.append(position)
        self._starts = starts

    def line(self, position: int) -> int:
        return bisect_right(self._starts, position)


def _fold(text: str, limit: int = 20) -> str:
    """Fold statically resolvable concatenations without changing line count."""
    current = _TEMPLATE_EXPR.sub("{var}", text)
    for _ in range(limit):
        updated = _CONCAT_LITERALS.sub(
            lambda m: f'"{m.group(2)}{m.group(3)}"', current
        )
        if updated == current:
            break
        current = updated
    current = _CONCAT_VARIABLE.sub(
        lambda m: f'"{m.group(2)}{{var}}{m.group(4)}"', current
    )
    return current


def _route_like(value: str) -> bool:
    """True when a bare string is plausibly a route rather than prose."""
    if not value or len(value) > 300:
        return False
    low = value.lower()
    if low in {
        "use strict", "function", "return", "true", "false", "null",
        "undefined", "object", "string", "number", "boolean", "utf-8",
        "content-type", "accept", "authorization", "application/json",
    }:
        return False
    if low.startswith(("data:", "blob:", "mailto:", "tel:", "javascript:", "#")):
        return False
    if any(ch in value for ch in (" ", "\t", "\n", "\r", "<", ">")):
        return False
    if value.startswith(("http://", "https://", "//", "/")):
        return True
    if value.startswith(("./", "../")):
        return False
    if "/" not in value:
        return False
    head = value.split("/", 1)[0].lower()
    return head in {
        "api", "rest", "graphql", "gql", "oauth", "auth", "openapi",
        "v1", "v2", "v3", "v4", "v5", "v6", "admin", "internal",
        "socket.io", "_next", "static", "assets", "cdn",
    }


def _is_static_asset(value: str) -> bool:
    path = clean_path(value).lower()
    if not path:
        return False
    last = path.rsplit("/", 1)[-1]
    return last.endswith((
        ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif",
        ".webp", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot",
        ".mp3", ".mp4", ".webm", ".ogg", ".wav", ".pdf", ".zip", ".gz",
    ))


def _accept(value: str) -> bool:
    if not value or len(value) > 300 or _is_static_asset(value):
        return False
    if value.startswith(("http://", "https://")):
        try:
            parts = urlsplit(value)
        except ValueError:
            return False
        if not parts.netloc:
            return False
        path = parts.path or "/"
        if path == "/" and not parts.query:
            return True  # base URL / API origin
        return is_useful_path(clean_path(path))
    if value.startswith("//"):
        return False
    return _route_like(value) and is_useful_path(clean_path(value))


def _normalise_endpoint(value: str) -> str:
    text = (value or "").strip().strip("\"'`<>")
    text = text.rstrip(".,;:\"'`)]}")
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        return normalise_url_light(text).rstrip("/") or text
    text = re.sub(r"/{2,}", "/", text)
    if not text.startswith("/"):
        text = "/" + text
    if len(text) > 1:
        text = text.rstrip("/")
    return text


def _resolve_endpoint(
    raw: str,
    source: str,
    base_urls: list[str],
) -> str:
    """Resolve a raw target to an absolute endpoint when possible."""
    if raw.startswith(("http://", "https://")):
        return _normalise_endpoint(raw)
    if raw.startswith("//"):
        scheme = urlsplit(source).scheme or "https"
        return _normalise_endpoint(f"{scheme}:{raw}")

    base = ""
    if raw.startswith("/"):
        base = origin_of(source)
    else:
        for candidate in base_urls:
            if candidate.startswith(("http://", "https://")):
                base = candidate if candidate.endswith("/") else candidate + "/"
                break
        if not base:
            base = source
    if base:
        try:
            resolved = urljoin(base, raw)
        except ValueError:
            resolved = ""
        if resolved.startswith(("http://", "https://")):
            return _normalise_endpoint(resolved)
    return _normalise_endpoint(raw)


def _redact_userinfo(url: str) -> tuple[str, bool]:
    """Strip ``user:pass@`` from an endpoint before it reaches an artifact."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url, False
    if "@" not in parts.netloc:
        return url, False
    host = parts.netloc.rsplit("@", 1)[1]
    redacted = urlunsplit((parts.scheme, f"***@{host}", parts.path, parts.query, parts.fragment))
    return redacted, True


def _redact_text(text: str) -> str:
    """Redact inline ``scheme://user:pass@host`` fragments in evidence text."""
    return re.sub(
        r"(https?://)[^/\s:@\"'<>]+:[^/\s@\"'<>]+@",
        r"\1***@",
        text or "",
    )


def _call_tail(text: str, position: int, limit: int = 600) -> str:
    """
    Return the rest of a call expression starting inside its argument list.

    A fixed lookahead window is wrong: ``fetch("/a")`` followed by
    ``fetch("/b", {method: verb})`` on the next line would see ``method:`` and
    demote the first call to ``UNKNOWN``.  Balancing brackets keeps the window
    inside the call that produced the endpoint.
    """
    depth = 1
    end = min(len(text), position + limit)
    cursor = position
    while cursor < end:
        char = text[cursor]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                return text[position:cursor]
        cursor += 1
    return text[position:end]


def _window_parameters(window: str) -> list[str]:
    keys: list[str] = []
    for match in _BODY_KEY.finditer(window):
        key = match.group(1)
        if key in _OPTION_KEYS or key.lower() in _OPTION_KEYS:
            continue
        if len(key) < 2 or key.startswith("_"):
            continue
        if key not in keys:
            keys.append(key)
        if len(keys) >= 30:
            break
    return keys


def _headers(window: str) -> list[str]:
    names: list[str] = []
    block = _HEADERS_BLOCK.search(window)
    if block:
        for match in _HEADER_KEY.finditer(block.group(1)):
            name = match.group(1)
            if name.lower() in {"content-type", "accept"}:
                continue
            names.append(name)
    for hint in ("Authorization", "X-API-Key", "X-Auth-Token", "Cookie"):
        if re.search(rf"[\"']?{hint}[\"']?\s*:", window, re.IGNORECASE) and hint not in names:
            names.append(hint)
    return names[:12]


def _content_type(window: str) -> str | None:
    match = _CONTENT_TYPE.search(window)
    if match:
        return match.group(1).strip() or None
    if re.search(r"JSON\.stringify\s*\(", window):
        return "application/json"
    if re.search(r"\bFormData\b", window):
        return "multipart/form-data"
    return None


def _classify(
    endpoint: str,
    raw: str,
    scope: str,
    source: str,
    known_hosts: set[str],
) -> tuple[str, bool]:
    """Return ``(scope_class, noise)`` for an endpoint."""
    if not endpoint.startswith(("http://", "https://")):
        return "internal", False
    try:
        host = (urlsplit(endpoint).hostname or "").lower()
    except ValueError:
        return "external", False
    if _ANALYTICS.search(endpoint) or _ANALYTICS.search(host):
        return "third_party", True
    if is_reserved_host(host):
        return "external", True
    if _DOCUMENTATION.search(host):
        return "external", True
    if _SOCIAL_LINKS.search(host):
        return "third_party", True
    if known_hosts and host_in_scope(host, scope, known_hosts):
        return "internal", False
    if host_in_scope(host, scope):
        return "internal", False
    if _SOCIAL.search(endpoint):
        return "third_party", True
    if source:
        try:
            if host == (urlsplit(source).hostname or "").lower():
                return "internal", False
        except ValueError:
            pass
    return "external", False


def _extract_from_text(
    text: str,
    source: str,
    scope: str,
    known_hosts: set[str],
) -> tuple[list[dict], set[str], list[str]]:
    """Extract endpoint records and absolute URLs from one JavaScript body."""
    records: list[dict] = []
    absolute_urls: set[str] = set()
    base_urls: list[str] = []

    for match in _BASE_URL.finditer(text):
        value = match.group(2).strip()
        if value.startswith(("/", "http://", "https://", "//")):
            resolved = resolve_reference(value, source)
            if resolved:
                base_urls.append(resolved)

    body = _fold(text)
    index = _LineIndex(body)

    def add(
        raw: str,
        method: str,
        *,
        confidence: str,
        kind: str,
        evidence: str,
        window: str = "",
        position: int = 0,
        websocket: bool = False,
        graphql: bool = False,
    ) -> None:
        raw = (raw or "").strip()
        if not _accept(raw):
            return
        endpoint = _resolve_endpoint(raw, source, base_urls)
        if not endpoint:
            return
        endpoint, had_userinfo = _redact_userinfo(endpoint)
        if had_userinfo:
            raw, _ = _redact_userinfo(raw)
        scope_class, noise = _classify(endpoint, raw, scope, source, known_hosts)
        path, changed = normalise_path(clean_path(raw))
        parameters: list[str] = []
        if "?" in raw:
            try:
                parameters = sorted(parse_qs(urlsplit(raw).query, keep_blank_values=True))
            except ValueError:
                parameters = []
        for key in _window_parameters(window):
            if key not in parameters:
                parameters.append(key)
        headers = _headers(window)
        content_type = _content_type(window)
        auth = bool(_AUTH_HINT.search(window)) or "Authorization" in headers or had_userinfo
        if not graphql:
            graphql = bool(re.search(r"graphql|/gql\b", endpoint, re.IGNORECASE))

        records.append({
            "endpoint": endpoint,
            "raw": raw,
            "path": "/" + path if path else "/",
            "method": method,
            "source": source,
            "line": index.line(position),
            "confidence": confidence,
            "kind": kind,
            "content_type": content_type,
            "parameters": sorted(parameters)[:40],
            "headers": headers,
            "auth": auth,
            "dynamic": changed or "{var}" in raw,
            "scope": scope_class,
            "internal": scope_class == "internal",
            "third_party": scope_class == "third_party",
            "noise": noise,
            "graphql": graphql,
            "websocket": websocket,
            "evidence": _redact_text(" ".join(evidence.split()))[:200],
        })
        if endpoint.startswith(("http://", "https://")):
            absolute_urls.add(endpoint)

    # ── axios.get("…") / ky.post("…") / got.delete("…") ─────────────────
    for match in _METHOD_CALL.finditer(body):
        add(
            match.group(3), match.group(1).upper(),
            confidence="high", kind="api",
            evidence=match.group(0), position=match.start(),
        )

    # ── $.get("…") / $.post("…") ────────────────────────────────────────
    for match in _JQUERY_CALL.finditer(body):
        add(
            match.group(3), match.group(1).upper(),
            confidence="high", kind="api",
            evidence=match.group(0), position=match.start(),
        )

    # ── fetch("…", options) ─────────────────────────────────────────────
    for match in _FETCH_CALL.finditer(body):
        window = _call_tail(body, match.end())
        method_match = _OBJECT_METHOD.search(window)
        if method_match:
            method = method_match.group(2).upper()
            if method not in _METHODS:
                method = "UNKNOWN"
        elif _OBJECT_METHOD_DYNAMIC.search(window):
            method = "UNKNOWN"
        else:
            # The Fetch specification defaults a missing method to GET.
            method = "GET"
        add(
            match.group(2), method,
            confidence="high" if method != "UNKNOWN" else "medium",
            kind="api", evidence=match.group(0), window=window,
            position=match.start(),
        )

    # ── axios({url, method}) / axios.request({url, method}) ─────────────
    for match in _AXIOS_OBJECT.finditer(body):
        window = match.group(1)
        url_match = _OBJECT_URL.search(window)
        if not url_match:
            continue
        method_match = _OBJECT_METHOD.search(window)
        method = method_match.group(2).upper() if method_match else "UNKNOWN"
        if method not in _METHODS:
            method = "UNKNOWN"
        add(
            url_match.group(2), method,
            confidence="high" if method != "UNKNOWN" else "medium",
            kind="api", evidence=match.group(0), window=window,
            position=match.start(),
        )

    # ── $.ajax({url, method}) ───────────────────────────────────────────
    for match in _AJAX_OBJECT.finditer(body):
        window = match.group(1)
        url_match = _OBJECT_URL.search(window)
        if not url_match:
            continue
        method_match = _OBJECT_METHOD.search(window)
        method = method_match.group(2).upper() if method_match else "UNKNOWN"
        if method not in _METHODS:
            method = "UNKNOWN"
        add(
            url_match.group(2), method,
            confidence="high" if method != "UNKNOWN" else "medium",
            kind="api", evidence=match.group(0), window=window,
            position=match.start(),
        )

    # ── XMLHttpRequest.open("POST", "…") ────────────────────────────────
    for match in _XHR_OPEN.finditer(body):
        add(
            match.group(4), match.group(2).upper(),
            confidence="high", kind="api",
            evidence=match.group(0), position=match.start(),
        )

    # ── navigator.sendBeacon("…") ───────────────────────────────────────
    for match in _BEACON.finditer(body):
        add(
            match.group(2), "POST",
            confidence="high", kind="beacon",
            evidence=match.group(0), position=match.start(),
        )

    # ── EventSource / WebSocket ─────────────────────────────────────────
    for match in _EVENTSOURCE.finditer(body):
        add(
            match.group(2), "GET",
            confidence="high", kind="sse",
            evidence=match.group(0), position=match.start(),
        )
    for match in _WEBSOCKET.finditer(body):
        add(
            match.group(2), "GET",
            confidence="high", kind="websocket", websocket=True,
            evidence=match.group(0), position=match.start(),
        )

    # ── every remaining quoted literal ──────────────────────────────────
    for match in _QUOTED.finditer(body):
        value = match.group(2).strip()
        if not _route_like(value):
            continue
        if value.startswith(("http://", "https://", "//")) or _accept(value):
            add(
                value, "UNKNOWN",
                confidence="medium" if value.startswith(("http://", "https://")) else "low",
                kind="literal", evidence=value[:120],
                position=match.start(),
            )

    # ── absolute URLs anywhere (feeds urls.txt, not endpoints.txt) ─────
    for match in _ABSOLUTE_URL.finditer(body):
        value = match.group(0).rstrip(".,;:\"'`)]}")
        if len(value) >= 10:
            value, _ = _redact_userinfo(value)
            absolute_urls.add(value)

    return records, absolute_urls, base_urls


def _merge(records: list[dict]) -> list[dict]:
    """Merge duplicates by ``(method, endpoint)``, keeping all locations."""
    merged: dict[tuple[str, str], dict] = {}
    for record in records:
        key = (record["method"], record["endpoint"].lower())
        primary = merged.get(key)
        source = {
            "file": record["source"],
            "line": record["line"],
        }
        if primary is None:
            item = dict(record)
            item["sources"] = [source]
            merged[key] = item
            continue

        if _CONFIDENCE_ORDER.get(record["confidence"], 0) > _CONFIDENCE_ORDER.get(
            primary["confidence"], 0
        ):
            sources = primary["sources"]
            replacement = dict(record)
            replacement["sources"] = sources
            primary = replacement
            merged[key] = primary

        if source not in primary["sources"]:
            primary["sources"].append(source)
        primary["parameters"] = sorted(
            set(primary.get("parameters", [])) | set(record.get("parameters", []))
        )[:40]
        primary["headers"] = sorted(
            set(primary.get("headers", [])) | set(record.get("headers", []))
        )[:12]
        primary["auth"] = primary.get("auth") or record.get("auth")
        primary["graphql"] = primary.get("graphql") or record.get("graphql")
        primary["websocket"] = primary.get("websocket") or record.get("websocket")
        primary["dynamic"] = primary.get("dynamic") or record.get("dynamic")
        primary["noise"] = primary.get("noise") and record.get("noise")
        if record.get("content_type") and not primary.get("content_type"):
            primary["content_type"] = record["content_type"]

    output = list(merged.values())
    for item in output:
        item["sources"].sort(key=lambda s: (s["file"], s["line"]))
        item["source"] = item["sources"][0]["file"]
        item["line"] = item["sources"][0]["line"]
    output.sort(
        key=lambda item: (
            item.get("noise", False),
            item.get("third_party", False),
            -_CONFIDENCE_ORDER.get(item.get("confidence", ""), 0),
            item["endpoint"],
            item["method"],
        )
    )
    return output


def _write_lines(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        payload = "\n".join(lines)
        if payload:
            payload += "\n"
        tmp.write_text(payload, encoding="utf-8")
        import os

        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        import os

        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


class JavascriptEndpoints(BaseTool):
    """
    Extract method-aware API endpoints, URLs, GraphQL and WebSocket targets
    from downloaded JavaScript and recovered source-map sources.
    """

    name = "js_endpoints"
    network = False

    def run(self, scope: str, files: list[Path] | None = None) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        sources = iter_sources(base_dir, files)
        index = build_source_index(base_dir)

        known_hosts: set[str] = set()
        for entry in load_manifest(base_dir):
            try:
                host = (urlsplit(str(entry.get("url") or "")).hostname or "").lower()
            except ValueError:
                continue
            if host:
                known_hosts.add(host)

        records: list[dict] = []
        absolute_urls: set[str] = set()
        processed = 0

        def _process(path: Path):
            text = read_text(path)
            if text is None:
                # Oversized or unreadable: not counted as scanned.
                return None
            label = source_url(path, index)
            found, urls, _base_urls = _extract_from_text(
                text, label, scope, known_hosts
            )
            return found, urls

        workers = analysis_workers()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_process, path) for path in sources]
            for position, future in enumerate(futures, 1):
                try:
                    extracted = future.result()
                except KeyboardInterrupt:
                    raise
                except Exception as exc:
                    logger.debug(f"[-] Endpoint extraction failed: {exc}")
                    continue
                if extracted is None:
                    continue
                found, urls = extracted
                records.extend(found)
                absolute_urls.update(urls)
                processed += 1
                if position % 50 == 0:
                    logger.info(
                        f"    [js_endpoints] {position}/{len(sources)} files processed"
                    )

        merged = _merge(records)

        try:
            limit = int(env_get("JS_MAX_ENDPOINTS", "20000") or 20000)
        except (TypeError, ValueError):
            limit = 20000
        if limit and len(merged) > limit:
            logger.warning(
                f"[-] {len(merged)} endpoints found; keeping the first {limit} "
                f"(raise REHUNT_JS_MAX_ENDPOINTS to change the cap)."
            )
            merged = merged[:limit]

        # ── artifacts ───────────────────────────────────────────────────
        endpoint_file = base_dir / "endpoints.txt"
        detailed_file = base_dir / "endpoints-detailed.txt"
        urls_file = base_dir / "urls.txt"
        gql_file = base_dir / "graphql_endpoints.txt"
        ws_file = base_dir / "websocket_endpoints.txt"

        usable = [
            item for item in merged
            if not item["noise"] and item["scope"] in {"internal", "external"}
        ]
        bare = sorted({item["endpoint"] for item in usable})
        detailed = [
            f"{item['method']:<7} {item['endpoint']}  "
            f"[{item['confidence']}] {item['source']}:{item['line']}"
            for item in usable
        ]
        graphql = sorted(
            {item["endpoint"] for item in merged if item["graphql"] and not item["noise"]}
        )
        websocket = sorted(
            {item["endpoint"] for item in merged if item["websocket"] and not item["noise"]}
        )

        _write_lines(endpoint_file, bare)
        _write_lines(detailed_file, detailed)
        _write_lines(urls_file, sorted(absolute_urls))
        _write_lines(gql_file, graphql)
        _write_lines(ws_file, websocket)

        methods: dict[str, int] = {}
        for item in merged:
            methods[item["method"]] = methods.get(item["method"], 0) + 1

        payload = {
            "scope": scope,
            "generated_at": _now(),
            "total": len(merged),
            "summary": {
                "methods": dict(sorted(methods.items())),
                "internal": sum(1 for i in merged if i["scope"] == "internal"),
                "external": sum(1 for i in merged if i["scope"] == "external"),
                "third_party": sum(1 for i in merged if i["scope"] == "third_party"),
                "noise": sum(1 for i in merged if i["noise"]),
                "graphql": len(graphql),
                "websocket": len(websocket),
                "files_scanned": processed,
            },
            "endpoints": merged,
        }
        _write_json(base_dir / "endpoints.json", payload)

        runtime = round(time.time() - start_time, 2)
        logger.info(
            f"[+] JS Endpoints finished in {runtime}s: "
            f"{len(merged)} endpoints from {processed} files "
            f"({len(graphql)} GraphQL, {len(websocket)} WebSocket)."
        )

        return ToolResult(
            tool=self.name,
            success=True,
            command="endpoint_extraction",
            runtime=runtime,
            output_file=str(endpoint_file),
            data=bare,
        )
