"""
tools/web/javascript/routes.py
──────────────────────────────
Front-end route extraction and classification.

The previous version returned a flat ``routes.txt`` of every ``path:`` value.
This version keeps that file for compatibility and adds:

* ``routes.json`` — route, category, confidence, source file and line,
* ``hidden_routes.txt`` — admin / debug / internal / legacy candidates worth
  manual testing,
* classification of authentication, registration, reset, profile, upload,
  payment, webhook, API-version and debug routes.

A route is a *discovery indicator*, not a vulnerability.  No request is made
and no endpoint is tested.
"""

from __future__ import annotations

import json
import re
import time
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from config.config import get_scope_cache_dir, logger
from tools.base import BaseTool, ToolResult
from tools.recon.intel.model import clean_path, is_useful_path, split_tokens
from tools.web.javascript.sources import (
    analysis_workers,
    build_source_index,
    iter_sources,
    read_text,
    source_url,
)

# React Router / Vue Router / Angular Router object definitions.
_PATH_KEY = re.compile(
    r"\bpath\s*:\s*([\"'`])([^\"'`\r\n]{1,240})\1", re.IGNORECASE
)
# <Route path="/admin" />
_JSX_ROUTE = re.compile(
    r"<Route\b[^>]*?\bpath\s*=\s*[\"']([^\"']{1,240})[\"']", re.IGNORECASE
)
# router.push("/x") / navigate("/x") / history.pushState({}, "", "/x")
_NAVIGATION = re.compile(
    r"\b(?:router\s*\.\s*(?:push|replace|prefetch)|navigate|"
    r"history\s*\.\s*(?:pushState|replaceState))\s*\(\s*"
    r"(?:[^,()]{0,120},\s*)?[\"']([^\"']{1,240})[\"']",
    re.IGNORECASE,
)
# redirectTo / redirect_uri / returnUrl / callbackUrl / next
_REDIRECT = re.compile(
    r"\b(?:redirectTo|redirect_uri|redirectUri|redirect_url|returnUrl|"
    r"return_url|callbackUrl|callback_url|continueUrl|successUrl|"
    r"failureUrl|cancelUrl|next|returnTo)\s*[:=]\s*[\"']([^\"']{1,240})[\"']",
    re.IGNORECASE,
)
# Next.js config rewrites / redirects.
_NEXT_SOURCE = re.compile(
    r"\b(?:source|destination)\s*:\s*[\"']([^\"']{1,240})[\"']", re.IGNORECASE
)
# Next.js page paths embedded in the build manifest.
_NEXT_PAGE = re.compile(r"[\"'](/(?:pages|app)/[^\"']{1,200})[\"']")
# __NEXT_DATA__ page value.
_NEXT_DATA_PAGE = re.compile(r"[\"']page[\"']\s*:\s*[\"']([^\"']{1,200})[\"']")
# Angular/Vue component route objects with path already covered above.
# React lazy route loaders sometimes use a route id.
_ROUTE_ID = re.compile(r"\bid\s*:\s*[\"']([a-z0-9_-]*(?:admin|debug|internal)[a-z0-9_-]*)[\"']", re.I)

_ADMIN = re.compile(
    r"(?:^|/)(?:admin|administrator|superadmin|root|manage|manager|console|"
    r"backoffice|back-office|staff|internal|private)(?:/|$)", re.IGNORECASE
)
_AUTH = re.compile(
    r"(?:^|/)(?:login|signin|sign-in|logout|signout|sign-out|auth|sso|saml|"
    r"oauth|authorize|token|session)(?:/|$)", re.IGNORECASE
)
_REGISTER = re.compile(
    r"(?:^|/)(?:register|signup|sign-up|create-account|join|onboard)(?:/|$)",
    re.IGNORECASE,
)
_RESET = re.compile(
    r"(?:^|/)(?:reset|forgot|password-reset|reset-password|recover|"
    r"forgot-password|verify|verification)(?:/|$)", re.IGNORECASE
)
_PROFILE = re.compile(
    r"(?:^|/)(?:profile|account|settings|preferences|me|user|users|members|"
    r"tenant|organization|organisation)(?:/|$)", re.IGNORECASE
)
_UPLOAD = re.compile(
    r"(?:^|/)(?:upload|uploads|file|files|attachment|attachments|import|media)(?:/|$)",
    re.IGNORECASE,
)
_DOWNLOAD = re.compile(
    r"(?:^|/)(?:download|downloads|export|exports|backup|backups|archive)(?:/|$)",
    re.IGNORECASE,
)
_PAYMENT = re.compile(
    r"(?:^|/)(?:payment|payments|billing|invoice|invoices|checkout|cart|"
    r"basket|subscription|subscriptions|wallet|order|orders|pricing)(?:/|$)",
    re.IGNORECASE,
)
_WEBHOOK = re.compile(r"(?:^|/)(?:webhook|webhooks|callback|callbacks|hook|hooks)(?:/|$)", re.I)
_DEBUG = re.compile(
    r"(?:^|/)(?:debug|dev|development|test|testing|staging|stage|sandbox|"
    r"actuator|swagger|openapi|docs|graphiql|playground|metrics|health|"
    r"status|_next|__nextjs|phpinfo)(?:/|$)", re.IGNORECASE
)
_API = re.compile(
    r"(?:^|/)(?:api|rest|graphql|gql|grpc|v\d+(?:\.\d+)?)(?:/|$)", re.IGNORECASE
)
_LEGACY = re.compile(
    r"(?:\.php|\.asp|\.aspx|\.jsp|\.do|\.action|\.cgi|"
    r"(?:^|/)(?:old|legacy|v\d+[a-z]?|deprecated)(?:/|$))", re.IGNORECASE
)
_HIDDEN = re.compile(
    r"(?:^|/)(?:admin|internal|private|hidden|debug|dev|staging|test|"
    r"backup|legacy|old|_next|__nextjs|\.git|\.env|actuator)(?:/|$)",
    re.IGNORECASE,
)

_NOISE = re.compile(
    r"^(?:/|/index(?:\.html)?|/app|/main|/home|/404|/500|/error|"
    r"/favicon\.ico|/\*|/:(?:id|slug)|/undefined|null)$",
    re.IGNORECASE,
)

#: Generic placeholder paths used by libraries in examples and configs.
_GENERIC_ROUTES = frozenset({
    "/path", "/url", "/uri", "/href", "/link", "/src", "/foo", "/bar",
    "/baz", "/example", "/your-path", "/your-url", "/undefined", "/null",
})

_ASSET_SUFFIXES = (
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".pdf",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _classify(route: str) -> str:
    if _WEBHOOK.search(route):
        return "webhook"
    if _DEBUG.search(route):
        return "debug"
    if _ADMIN.search(route):
        return "admin"
    if _RESET.search(route):
        return "password_reset"
    if _REGISTER.search(route):
        return "registration"
    if _AUTH.search(route):
        return "auth"
    if _UPLOAD.search(route):
        return "upload"
    if _DOWNLOAD.search(route):
        return "download"
    if _PAYMENT.search(route):
        return "payment"
    if _PROFILE.search(route):
        return "profile"
    if _LEGACY.search(route):
        return "legacy"
    if _API.search(route):
        return "api"
    return "other"


def _normalise(route: str) -> str:
    text = (route or "").strip().strip("\"'`<>")
    text = text.split("#", 1)[0]
    if not text or text.startswith(("http://", "https://", "//")):
        # Only the path component of an absolute route is comparable.
        text = clean_path(text)
    text = re.sub(r"/{2,}", "/", text)
    if not text.startswith("/"):
        text = "/" + text
    if len(text) > 1:
        text = text.rstrip("/")
    return text


def _accept(route: str) -> bool:
    if not route or len(route) > 240:
        return False
    if _NOISE.match(route):
        return False
    if any(ch in route for ch in (" ", "\t", "\n", "\r", "<", ">", "\\")):
        return False
    low = route.lower()
    if low.endswith(_ASSET_SUFFIXES):
        return False
    if low.startswith(("/:", "/*", "/{var}")):
        return False
    if not is_useful_path(clean_path(route), allow_dynamic=True):
        return False
    return True


class _LineIndex:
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


def _same_origin(url: str, source: str) -> bool:
    """True when an absolute route target shares the bundle's origin."""
    if not source.startswith(("http://", "https://")):
        return False
    try:
        target = urlsplit(url if not url.startswith("//") else f"https:{url}")
        origin = urlsplit(source)
    except ValueError:
        return False
    return (target.netloc or "").lower() == (origin.netloc or "").lower()


def _extract(text: str, source: str) -> list[dict]:
    index = _LineIndex(text)
    found: list[dict] = []

    def add(raw: str, confidence: str, kind: str, position: int) -> None:
        cleaned = (raw or "").strip()
        # Absolute URLs are only routes when they point at the same origin as
        # the bundle that mentions them; a GitHub or documentation link is not.
        if cleaned.startswith(("http://", "https://", "//")):
            if not _same_origin(cleaned, source):
                return
        # A route must look like a path.  Bare identifier values such as
        # ``next: "end"`` or ``source: "keyboard"`` are library internals, not
        # navigation targets; only explicit path definitions survive that test.
        if "/" not in cleaned and not cleaned.startswith(("#", "?", "./", "../")):
            if kind not in {"route_definition", "jsx_route"}:
                return
            if _classify("/" + cleaned.strip("/")) == "other":
                return
        route = _normalise(raw)
        if route.lower() in _GENERIC_ROUTES:
            return
        if not _accept(route):
            return
        category = _classify(route)
        found.append({
            "route": route,
            "category": category,
            "hidden": category in {"admin", "debug", "legacy"} or bool(_HIDDEN.search(route)),
            "confidence": confidence,
            "kind": kind,
            "source": source,
            "line": index.line(position),
            "tokens": sorted(set(split_tokens(route)))[:12],
        })

    for pattern, confidence, kind in (
        (_PATH_KEY, "high", "route_definition"),
        (_JSX_ROUTE, "high", "jsx_route"),
        (_NAVIGATION, "medium", "navigation"),
        (_REDIRECT, "medium", "redirect"),
        (_NEXT_SOURCE, "medium", "next_config"),
        (_NEXT_PAGE, "medium", "next_page"),
        (_NEXT_DATA_PAGE, "high", "next_data"),
        (_ROUTE_ID, "low", "route_id"),
    ):
        for match in pattern.finditer(text):
            value = match.group(2) if pattern is _PATH_KEY else match.group(1)
            add(value, confidence, kind, match.start())

    return found


def _merge(records: list[dict]) -> list[dict]:
    merged: dict[str, dict] = {}
    for record in records:
        key = record["route"].lower()
        primary = merged.get(key)
        source = {"file": record["source"], "line": record["line"]}
        if primary is None:
            item = dict(record)
            item["sources"] = [source]
            merged[key] = item
            continue
        if source not in primary["sources"]:
            primary["sources"].append(source)
        # A concrete definition beats a navigation reference.
        ranks = {"high": 3, "medium": 2, "low": 1}
        if ranks.get(record["confidence"], 0) > ranks.get(primary["confidence"], 0):
            primary["confidence"] = record["confidence"]
            primary["kind"] = record["kind"]
        primary["hidden"] = primary["hidden"] or record["hidden"]
        if primary["category"] == "other" and record["category"] != "other":
            primary["category"] = record["category"]

    output = list(merged.values())
    for item in output:
        item["sources"].sort(key=lambda s: (s["file"], s["line"]))
        item["source"] = item["sources"][0]["file"]
        item["line"] = item["sources"][0]["line"]
    output.sort(key=lambda item: (item["category"], item["route"]))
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


class JavascriptRoutes(BaseTool):
    """
    Extract and classify front-end routes from JavaScript bundles.
    """

    name = "js_routes"
    network = False

    def run(self, scope: str, files: list[Path] | None = None) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        sources = iter_sources(base_dir, files)
        index = build_source_index(base_dir)

        records: list[dict] = []

        def _process(path: Path):
            text = read_text(path)
            if text is None:
                return []
            return _extract(text, source_url(path, index))

        workers = analysis_workers()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_process, path) for path in sources]
            for future in futures:
                try:
                    records.extend(future.result())
                except KeyboardInterrupt:
                    raise
                except Exception as exc:
                    logger.debug(f"[-] Route extraction failed: {exc}")

        merged = _merge(records)

        routes_file = base_dir / "routes.txt"
        hidden_file = base_dir / "hidden_routes.txt"
        _write_lines(routes_file, sorted({item["route"] for item in merged}))
        _write_lines(
            hidden_file,
            sorted({item["route"] for item in merged if item["hidden"]}),
        )

        categories: dict[str, int] = {}
        for item in merged:
            categories[item["category"]] = categories.get(item["category"], 0) + 1

        payload = {
            "scope": scope,
            "generated_at": _now(),
            "total": len(merged),
            "summary": {
                "categories": dict(sorted(categories.items())),
                "hidden": sum(1 for item in merged if item["hidden"]),
            },
            "routes": merged,
        }
        _write_json(base_dir / "routes.json", payload)

        runtime = round(time.time() - start_time, 2)
        logger.info(
            f"[+] JS Routes finished in {runtime}s: {len(merged)} routes "
            f"({payload['summary']['hidden']} hidden candidates)."
        )

        return ToolResult(
            tool=self.name,
            success=True,
            command="route_extraction",
            runtime=runtime,
            output_file=str(routes_file),
            data=sorted({item["route"] for item in merged}),
        )
