"""
tools/recon/intel/javascript.py
────────────────────────────────
JavaScript intelligence.

Front-end bundles are usually the richest source of real endpoints: they
contain the exact strings the application uses to call its own API.  This
module extracts them with method and parameter attribution instead of pulling
random words out of minified code.

Supported signals:

  * quoted strings and template literals that are paths or URLs,
  * ``fetch`` / ``axios`` / ``XMLHttpRequest`` / ``$.ajax`` / ``sendBeacon``
    calls, with HTTP method and body keys where visible,
  * route definitions (``path: "/x"``, ``<Route path=...>``),
  * ``baseURL`` prefixes and concatenated literals (constant folding),
  * dynamic segments in templates and string concatenation,
  * Next.js / webpack / Vite bundle conventions,
  * GraphQL and WebSocket endpoints.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urljoin, urlsplit

from tools.recon.intel.model import (
    Candidate,
    clean_path,
    host_in_scope,
    is_useful_path,
    normalise_path,
    split_tokens,
)

# A quoted string that could carry a route.  Bounded to keep minified bundles
# from making the regex expensive.
QUOTED = re.compile(r"([\"'`])([^\"'`\\\r\n]{2,240})\1")
TEMPLATE_EXPR = re.compile(r"\$\{[^}]{0,80}\}")

# Constant folding: "a" + "b".
CONCAT_LITERALS = re.compile(r"([\"'])([^\"'\r\n]{0,160})\1\s*\+\s*\1([^\"'\r\n]{0,160})\1")
# "/api/" + variable + "/users"
CONCAT_VARIABLE = re.compile(
    r"([\"'])(/[^\"'\r\n]{0,120})\1\s*\+\s*[A-Za-z_$][\w$.\[\]'\"]{0,40}\s*\+\s*([\"'])([^\"'\r\n]{0,120})\3"
)

METHOD_CALLS = re.compile(
    r"\b(?:axios\.)?(get|post|put|patch|delete|head|options)\s*\(\s*([\"'`])([^\"'`\r\n]{1,240})\2",
    re.IGNORECASE,
)
FETCH_CALLS = re.compile(r"\bfetch\s*\(\s*([\"'`])([^\"'`\r\n]{1,240})\1", re.IGNORECASE)
AJAX_URL = re.compile(
    r"\burl\s*:\s*([\"'`])([^\"'`\r\n]{1,240})\1", re.IGNORECASE
)
AJAX_METHOD = re.compile(r"\b(?:method|type)\s*:\s*([\"'])([A-Za-z]{3,7})\1", re.IGNORECASE)
XHR_OPEN = re.compile(
    r"\.open\s*\(\s*([\"'])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*([\"'`])([^\"'`\r\n]{1,240})\3",
    re.IGNORECASE,
)
BEACON = re.compile(r"sendBeacon\s*\(\s*([\"'`])([^\"'`\r\n]{1,240})\1", re.IGNORECASE)
WEBSOCKET = re.compile(r"new\s+WebSocket\s*\(\s*([\"'`])([^\"'`\r\n]{1,240})\1")

ROUTE_DEF = re.compile(
    r"\bpath\s*:\s*([\"'`])([^\"'`\r\n]{1,200})\1", re.IGNORECASE
)
JSX_ROUTE = re.compile(r"<Route\b[^>]*\bpath\s*=\s*[\"']([^\"']{1,200})[\"']", re.IGNORECASE)
BASE_URL = re.compile(
    r"\b(?:baseURL|baseUrl|base_url|apiBase|apiUrl|API_URL|API_BASE)\s*[:=]\s*"
    r"([\"'`])([^\"'`\r\n]{1,200})\1",
    re.IGNORECASE,
)
WEBPACK_PUBLIC = re.compile(r"__webpack_require__\.p\s*=\s*([\"'])([^\"'\r\n]{1,120})\1")

# Body/query parameter keys visible next to a call.
BODY_KEY = re.compile(r"([A-Za-z_$][\w$]{1,40})\s*:")

MIME_NOISE = re.compile(
    r"^(?:application|text|image|font|audio|video|multipart)/", re.IGNORECASE
)
JS_NOISE = frozenset({
    "use strict", "function", "return", "true", "false", "null", "undefined",
    "object", "string", "number", "boolean", "utf-8", "content-type", "accept",
    "authorization", "get", "post", "put", "delete", "patch", "text/html",
})

_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


@dataclass
class JsIntel:
    candidates: list[Candidate] = field(default_factory=list)
    urls: set[str] = field(default_factory=set)
    endpoints: set[str] = field(default_factory=set)
    graphql: set[str] = field(default_factory=set)
    frameworks: set[str] = field(default_factory=set)


def _looks_like_route(value: str) -> bool:
    if not value or len(value) > 240:
        return False
    low = value.lower()
    if low in JS_NOISE or MIME_NOISE.match(low):
        return False
    if low.startswith(("data:", "blob:", "mailto:", "tel:", "javascript:", "#")):
        return False
    if any(ch in value for ch in (" ", "\t", "\n", "\r", "<", ">", '"')):
        return False
    if value.startswith(("http://", "https://", "//")):
        return True
    if value.startswith("/"):
        return True
    # Relative route without a leading slash: "api/v1/users", "v2/orders".
    if "/" in value and not value.startswith(("./", "../")):
        head = value.split("/", 1)[0].lower()
        if head in {"api", "v1", "v2", "v3", "v4", "graphql", "gql", "rest", "oauth", "auth"}:
            return True
        if "." not in head and len(head) >= 2:
            return True
    return False


def _params_from_url(url: str) -> set[str]:
    try:
        query = urlsplit(url).query
    except ValueError:
        return set()
    if not query:
        return set()
    return {key for key in parse_qs(query, keep_blank_values=True) if key}


def _body_params(window: str) -> set[str]:
    """Plausible JSON body keys in a short call window."""
    keys = set()
    for match in BODY_KEY.finditer(window):
        key = match.group(1)
        if key in {"method", "headers", "body", "mode", "credentials", "cache", "signal"}:
            continue
        if len(key) < 2:
            continue
        keys.add(key)
    return keys


def _needs_prefix(path: str, prefix: str) -> bool:
    pp = (prefix or "").strip("/")
    if not pp:
        return False
    if path == pp or path.startswith(pp + "/"):
        return False
    first = path.split("/", 1)[0].lower()
    if first in {"api", "rest", "graphql", "gql", "oauth", "auth", "openapi",
                 "v1", "v2", "v3", "v4", "v5", "v6"}:
        return False
    if path.startswith(("_next/", "static/", "assets/", "media/", "__nextjs")):
        return False
    return True


def _to_candidates(
    value: str,
    base_url: str,
    scope: str,
    hosts: set[str],
    *,
    source: str,
    kind: str,
    methods: set[str] | None = None,
    parameters: set[str] | None = None,
    evidence: str | None = None,
    prefixes: tuple[str, ...] = (),
) -> list[Candidate]:
    text = (value or "").strip()
    if not text:
        return []

    # ── absolute URL ─────────────────────────────────────────────────────
    prefixed_set: set[str] = set()
    candidate_hosts = {
        urlsplit(base_url).hostname or ""
    } if base_url else set()
    if text.startswith(("http://", "https://")):
        try:
            parts = urlsplit(text)
        except ValueError:
            return []
        if not host_in_scope(parts.hostname or "", scope, hosts):
            return []
        candidate_hosts = {parts.hostname or ""}
        paths = [clean_path(parts.path or "/")]
    elif text.startswith("//"):
        return []
    else:
        paths = [clean_path(text)]
        prefixed_variants: list[str] = []
        # A declared API baseURL applies to relative endpoints.
        if paths and prefixes:
            prefixed_variants = [
                f"{clean_path(p)}/{paths[0]}"
                for p in prefixes
                if _needs_prefix(paths[0], clean_path(p))
            ]
            if prefixed_variants:
                # Keep the relative form too: it may be a real route.
                paths = prefixed_variants + paths
        prefixed_set = set(prefixed_variants)

    out: list[Candidate] = []
    for path in dict.fromkeys(p for p in paths if p):
        normalised, changed = normalise_path(path)
        if not is_useful_path(normalised):
            continue
        params = set(parameters or set()) | _params_from_url(text)
        candidate_kind = "api" if path in prefixed_set else kind
        candidate = Candidate(
            path=normalised,
            kind="parameterized" if changed else candidate_kind,
            sources={source},
            methods=set(methods or set()),
            parameters=params,
            dynamic=changed,
            hosts={h for h in candidate_hosts if h},
        )
        if evidence:
            candidate.evidence.add(evidence[:180])
        out.append(candidate)
    return out


def _fold(text: str, limit: int = 50) -> str:
    """Fold adjacent string literals so ``"/a/" + "b"`` becomes ``/a/b``."""
    current = text
    for _ in range(limit):
        new = CONCAT_LITERALS.sub(lambda m: f'"{m.group(2)}{m.group(3)}"', current)
        if new == current:
            break
        current = new
    # "/api/" + user + "/orders" -> /api/{var}/orders
    current = CONCAT_VARIABLE.sub(
        lambda m: f'"{m.group(2)}{{var}}{m.group(4)}"', current
    )
    return current


def extract_javascript(
    text: str,
    base_url: str,
    scope: str,
    hosts: set[str] | None = None,
    *,
    source: str = "js",
    inline: bool = False,
) -> JsIntel:
    """Extract endpoints, routes and URLs from one JavaScript body."""
    intel = JsIntel()
    if not text:
        return intel
    hosts = hosts or set()
    if inline:
        source = "js:inline"

    body = _fold(TEMPLATE_EXPR.sub("{var}", text))

    # ── framework markers ────────────────────────────────────────────────
    if "__NEXT_DATA__" in text or "/_next/" in text:
        intel.frameworks.add("nextjs")
    if "__webpack_require__" in text:
        intel.frameworks.add("webpack")
    if "vite" in text.lower() and "/assets/" in text:
        intel.frameworks.add("vite")
    if "ng-version" in text or "angular" in text.lower():
        intel.frameworks.add("angular")

    prefixes: list[str] = []
    for match in BASE_URL.finditer(text):
        value = match.group(2).strip()
        if value.startswith(("/", "http://", "https://")):
            prefixes.append(value)
    for match in WEBPACK_PUBLIC.finditer(text):
        value = match.group(2).strip()
        if value.startswith("/"):
            prefixes.append(value)
    prefixes = list(dict.fromkeys(prefixes))

    # ── explicit calls with method attribution ───────────────────────────
    def _add(value, method, params, kind, evidence):
        source_evidence = (
            f"{base_url} :: {evidence}" if evidence else str(base_url)
        )
        for candidate in _to_candidates(
            value, base_url, scope, hosts,
            source=source, kind=kind,
            methods={method} if method else set(),
            parameters=params, evidence=source_evidence, prefixes=tuple(prefixes),
        ):
            intel.candidates.append(candidate)
            if "graphql" in candidate.path or "gql" in candidate.path.split("/"):
                intel.graphql.add(candidate.path)

    for match in METHOD_CALLS.finditer(body):
        method = match.group(1).upper()
        value = match.group(3)
        if not _looks_like_route(value):
            continue
        window = body[match.end(): match.end() + 400]
        _add(value, method, _body_params(window), "api", match.group(0)[:160])

    for match in FETCH_CALLS.finditer(body):
        value = match.group(2)
        if not _looks_like_route(value):
            continue
        window = body[match.end(): match.end() + 500]
        method_match = AJAX_METHOD.search(window)
        method = method_match.group(2).upper() if method_match else "GET"
        _add(value, method, _body_params(window), "api", match.group(0)[:160])

    for match in XHR_OPEN.finditer(body):
        _add(match.group(4), match.group(2).upper(), set(), "api", match.group(0)[:160])

    for match in AJAX_URL.finditer(body):
        value = match.group(2)
        if not _looks_like_route(value):
            continue
        window = body[match.end(): match.end() + 400]
        method_match = AJAX_METHOD.search(body[max(0, match.start() - 200): match.end() + 400])
        method = method_match.group(2).upper() if method_match else "GET"
        _add(value, method, _body_params(window), "api", match.group(0)[:160])

    for match in BEACON.finditer(body):
        _add(match.group(2), "POST", set(), "api", match.group(0)[:160])

    for match in WEBSOCKET.finditer(body):
        value = match.group(2)
        if value.startswith(("ws://", "wss://")):
            try:
                parts = urlsplit(value)
            except ValueError:
                continue
            if host_in_scope(parts.hostname or "", scope, hosts):
                intel.endpoints.add(value)
            continue
        _add(value, "GET", set(), "api", match.group(0)[:160])

    # ── route definitions ────────────────────────────────────────────────
    for pattern in (ROUTE_DEF, JSX_ROUTE):
        for match in pattern.finditer(body):
            value = match.group(2) if pattern is ROUTE_DEF else match.group(1)
            if not _looks_like_route(value):
                continue
            _add(value, None, set(), "route", match.group(0)[:160])

    # ── every quoted literal ─────────────────────────────────────────────
    for match in QUOTED.finditer(body):
        value = match.group(2).strip()
        if not _looks_like_route(value):
            continue
        kind = "api" if _looks_like_api(value) else "observed"
        _add(value, None, set(), kind, value[:120])

    # GraphQL endpoints are worth surfacing even when only the literal exists.
    if "graphql" in body.lower():
        for path in ("graphql", "api/graphql", "gql", "api/gql", "v1/graphql"):
            intel.graphql.add(path)

    # Collapse duplicates inside one document so method/param evidence from an
    # explicit call is not lost to a later bare literal of the same path.
    merged: dict[str, Candidate] = {}
    for candidate in intel.candidates:
        key = candidate.path.lower()
        existing = merged.get(key)
        if existing is None:
            merged[key] = candidate
        else:
            existing.merge(candidate)
    intel.candidates = list(merged.values())

    return intel


def _looks_like_api(value: str) -> bool:
    low = value.lower()
    if "graphql" in low or "/gql" in low:
        return True
    segments = [s for s in low.split("?")[0].split("/") if s]
    return bool(segments) and (
        segments[0] in {"api", "rest", "v1", "v2", "v3", "v4", "oauth", "auth", "openapi"}
        or "api" in segments
    )


def extract_paths_from_text(
    text: str,
    base_url: str,
    scope: str,
    hosts: set[str] | None = None,
    *,
    source: str = "text",
) -> list[Candidate]:
    """Fallback extraction for JSON/YAML/text artifacts."""
    candidates: list[Candidate] = []
    if not text:
        return candidates
    for match in QUOTED.finditer(TEMPLATE_EXPR.sub("{var}", text)):
        value = match.group(2).strip()
        if not _looks_like_route(value):
            continue
        candidates.extend(
            _to_candidates(
                value, base_url, scope, hosts or set(),
                source=source, kind="observed", evidence=value[:120],
            )
        )
    return candidates


def tokens_for_compounding(paths: list[str]) -> dict[str, dict[str, int]]:
    """
    Build namespace/resource statistics used by the compound module.

    ``namespaces`` counts first segments, ``resources`` counts leaf segments,
    ``actions`` counts leaf segments that are verbs.
    """
    namespaces: dict[str, int] = {}
    resources: dict[str, int] = {}
    actions: dict[str, int] = {}
    action_words = {
        "add", "create", "edit", "update", "delete", "remove", "list", "view",
        "show", "save", "export", "import", "upload", "download", "search",
        "approve", "reject", "cancel", "assign", "invite", "reset", "verify",
        "confirm", "activate", "deactivate", "publish", "archive", "restore",
        "duplicate", "clone", "send", "print", "preview", "submit", "process",
    }
    for path in paths:
        segments = [s for s in path.split("/") if s]
        if not segments:
            continue
        if len(segments) > 1:
            namespaces[segments[0]] = namespaces.get(segments[0], 0) + 1
            leaf = segments[-1]
        else:
            leaf = segments[0]
        if any(token in action_words for token in split_tokens(leaf)):
            actions[leaf] = actions.get(leaf, 0) + 1
        else:
            resources[leaf] = resources.get(leaf, 0) + 1
    return {"namespaces": namespaces, "resources": resources, "actions": actions}
