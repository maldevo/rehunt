"""
tools/web/javascript/indicators.py
──────────────────────────────────
Security intelligence indicators extracted from JavaScript.

These are *discovery signals*, not vulnerabilities.  The output answers the
question a bug hunter asks after reading a bundle: "where should I spend my
manual testing time?" — IDOR-shaped routes, admin surfaces, password-reset and
upload flows, SSRF/open-redirect parameters, permissive CORS configuration,
GraphQL introspection, debug hooks, client-side authorization checks and
hardcoded privileged flags.

Every indicator keeps the exact source file, line and evidence.  No request is
sent and nothing is exploited.
"""

from __future__ import annotations

import json
import re
import time
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from config.config import get_scope_cache_dir, logger
from tools.base import BaseTool, ToolResult
from tools.web.javascript.sources import (
    analysis_workers,
    build_source_index,
    iter_sources,
    read_text,
    source_url,
)

_SSRF_PARAMS = frozenset({
    "url", "uri", "src", "source", "dest", "destination", "target", "host",
    "webhook", "callback", "image", "imageurl", "image_url", "fetch",
    "proxy", "feed", "site", "domain", "link", "href", "path", "file",
    "remote", "endpoint",
})
_REDIRECT_PARAMS = frozenset({
    "redirect", "redirect_uri", "redirecturl", "redirect_url", "return",
    "returnurl", "return_url", "returnto", "next", "continue", "continueurl",
    "dest", "destination", "rurl", "target", "succesurl", "success_url",
    "failureurl", "callback", "callbackurl", "callback_url",
})
_ID_SEGMENT = re.compile(
    r"(?:^|/)(?:\{[a-z_]*id\}|:id|\$id|[0-9]{2,}|[0-9a-f]{8}-[0-9a-f-]{20,})(?:/|$)",
    re.IGNORECASE,
)
_SENSITIVE_OBJECT = re.compile(
    r"(?:users?|accounts?|profiles?|customers?|members?|orders?|invoices?|"
    r"payments?|transactions?|tenants?|organizations?|documents?|files?|"
    r"bookings?|bookings?|messages?|reports?|tickets?|cards?)",
    re.IGNORECASE,
)

TEXT_RULES: tuple[dict, ...] = (
    {
        "id": "client_side_authz",
        "category": "authorization",
        "severity": "medium",
        "title": "Client-side authorization logic",
        "description": "Access decisions appear to be made in the browser, which "
                       "suggests the server may rely on the same logic. Verify "
                       "authorization server-side.",
        "regex": re.compile(
            r"(?:\bisAdmin\b|\bisSuperUser\b|\bis_superuser\b|\bhasPermission\b|"
            r"\bhasRole\b|\bcanAccess\b|\bpermissions?\s*\.\s*includes\s*\(|"
            r"\brole\s*===?\s*[\"']admin[\"']|\brole\s*!==?\s*[\"']admin[\"'])",
            re.IGNORECASE,
        ),
        "confidence": "high",
    },
    {
        "id": "privileged_flag",
        "category": "authorization",
        "severity": "medium",
        "title": "Hardcoded privileged flag",
        "description": "A privileged flag or role is hardcoded in client code. "
                       "Check whether the server honours a tampered value.",
        "regex": re.compile(
            r"(?:\bisAdmin\b|\bis_superuser\b|\bisSuperUser\b|\badmin\b|"
            r"\brole\b)\s*[:=]\s*(?:true|\"admin\"|'admin'|\"superuser\")",
            re.IGNORECASE,
        ),
        "confidence": "medium",
    },
    {
        "id": "insecure_token_storage",
        "category": "authentication",
        "severity": "medium",
        "title": "Authentication token stored in web storage",
        "description": "Tokens in localStorage/sessionStorage are readable by "
                       "any XSS on the origin. Confirm the storage location and "
                       "whether HttpOnly cookies would be safer.",
        "regex": re.compile(
            r"(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*"
            r"[\"'][^\"']*(?:token|jwt|auth|access|refresh|id_token)[^\"']*[\"']",
            re.IGNORECASE,
        ),
        "confidence": "high",
    },
    {
        "id": "cookie_assignment",
        "category": "authentication",
        "severity": "low",
        "title": "Client-side cookie assignment",
        "description": "A cookie is written from JavaScript. Check flags "
                       "(Secure, HttpOnly, SameSite) and the data it carries.",
        "regex": re.compile(r"document\s*\.\s*cookie\s*=", re.IGNORECASE),
        "confidence": "medium",
    },
    {
        "id": "cors_configuration",
        "category": "cors",
        "severity": "medium",
        "title": "CORS configuration in client code",
        "description": "Permissive CORS configuration (wildcard or reflected "
                       "origin) may be reachable from a cross-origin request. "
                       "Verify the server response headers.",
        "regex": re.compile(
            r"(?:Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*[\"']|"
            r"origin\s*:\s*true\b|allowedOrigins\s*:\s*\[[^\]]*[\"']\*[\"']|"
            r"cors\s*\(\s*\{[^}]{0,120}origin\s*:\s*[\"']\*[\"'])",
            re.IGNORECASE,
        ),
        "confidence": "medium",
    },
    {
        "id": "graphql_introspection",
        "category": "graphql",
        "severity": "medium",
        "title": "GraphQL introspection indicator",
        "description": "The bundle references GraphQL introspection or schema "
                       "types. Try an introspection query and inspect field-level "
                       "authorization.",
        "regex": re.compile(
            r"(?:\b__schema\b|\b__type\b|introspectionQuery|getIntrospectionQuery)",
            re.IGNORECASE,
        ),
        "confidence": "high",
    },
    {
        "id": "debug_hook",
        "category": "debug",
        "severity": "low",
        "title": "Debug artefact in production bundle",
        "description": "A debugger statement, devtools hook or development "
                       "source-map reference shipped to production.",
        "regex": re.compile(
            r"(?:\bdebugger\s*;|\b__REACT_DEVTOOLS_GLOBAL_HOOK__\b|"
            r"\bdevtools\b|sourceMappingURL=)",
            re.IGNORECASE,
        ),
        "confidence": "medium",
    },
    {
        "id": "dynamic_code_execution",
        "category": "client_injection",
        "severity": "medium",
        "title": "Dynamic code execution sink",
        "description": "eval/new Function/atob-decoded code can turn a data "
                       "injection into script execution. Trace whether user input "
                       "reaches this sink.",
        "regex": re.compile(
            r"(?:\beval\s*\(|\bnew\s+Function\s*\(|\batob\s*\()",
            re.IGNORECASE,
        ),
        "confidence": "medium",
    },
    {
        "id": "postmessage_listener",
        "category": "client_injection",
        "severity": "low",
        "title": "postMessage listener",
        "description": "A message listener is registered. Check the origin "
                       "validation and whether the payload reaches a DOM sink.",
        "regex": re.compile(
            r"addEventListener\s*\(\s*[\"']message[\"']", re.IGNORECASE
        ),
        "confidence": "medium",
    },
    {
        "id": "file_upload",
        "category": "file_upload",
        "severity": "medium",
        "title": "File upload functionality",
        "description": "Client code builds a FormData upload or accepts files. "
                       "Review type/extension validation, storage location and "
                       "access control on the uploaded object.",
        "regex": re.compile(
            r"(?:new\s+FormData\s*\(|type\s*=\s*[\"']file[\"']|"
            r"\bFormData\b[^;\r\n]{0,80}\bappend\s*\()",
            re.IGNORECASE,
        ),
        "confidence": "medium",
    },
    {
        "id": "websocket_auth",
        "category": "authentication",
        "severity": "low",
        "title": "WebSocket connection with token in URL",
        "description": "A WebSocket URL carries a token or user identifier in "
                       "the query string; these often leak through logs and "
                       "proxies and may be replayable.",
        "regex": re.compile(
            r"new\s+WebSocket\s*\(\s*[^)\r\n]{0,200}"
            r"(?:token|auth|jwt|key|session)=",
            re.IGNORECASE,
        ),
        "confidence": "medium",
    },
)

_ENDPOINT_RULES: tuple[tuple[str, re.Pattern], ...] = (
    ("admin_surface", re.compile(
        r"(?:^|/)(?:admin|administrator|superadmin|backoffice|internal|"
        r"private|manage|manager|console)(?:/|$)", re.IGNORECASE)),
    ("authentication", re.compile(
        r"(?:^|/)(?:login|signin|sign-in|logout|auth|sso|saml|oauth|token|"
        r"session|refresh)(?:/|$)", re.IGNORECASE)),
    ("password_reset", re.compile(
        r"(?:^|/)(?:reset|forgot|recover|verify|verification|password)(?:/|$)",
        re.IGNORECASE)),
    ("account_management", re.compile(
        r"(?:^|/)(?:profile|account|settings|preferences|me|members|invite|"
        r"tenant|organization|users?)(?:/|$)", re.IGNORECASE)),
    ("file_upload", re.compile(
        r"(?:^|/)(?:upload|uploads|file|files|attachment|import|media)(?:/|$)",
        re.IGNORECASE)),
    ("file_download", re.compile(
        r"(?:^|/)(?:download|export|backup|archive|attachment)(?:/|$)",
        re.IGNORECASE)),
    ("payment", re.compile(
        r"(?:^|/)(?:payment|billing|invoice|checkout|cart|subscription|"
        r"wallet|order|pricing)(?:/|$)", re.IGNORECASE)),
    ("debug", re.compile(
        r"(?:^|/)(?:debug|dev|staging|test|actuator|swagger|openapi|docs|"
        r"graphiql|playground|metrics|health|status|phpinfo)(?:/|$)",
        re.IGNORECASE)),
    ("graphql", re.compile(r"(?:graphql|/gql\b|graphiql)", re.IGNORECASE)),
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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


def _dedupe(records: list[dict]) -> list[dict]:
    merged: dict[tuple[str, str], dict] = {}
    for record in records:
        key = (record["id"], record["evidence"].lower()[:160])
        primary = merged.get(key)
        source = {"file": record["source"], "line": record["line"]}
        if primary is None:
            item = dict(record)
            item["sources"] = [source]
            merged[key] = item
        else:
            if source not in primary["sources"]:
                primary["sources"].append(source)

    output = list(merged.values())
    for item in output:
        item["sources"].sort(key=lambda s: (s["file"], s["line"]))
        item["source"] = item["sources"][0]["file"]
        item["line"] = item["sources"][0]["line"]
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    output.sort(key=lambda item: (-severity_order.get(item["severity"], 0),
                                  item["category"], item["title"]))
    return output


class JavascriptIndicators(BaseTool):
    """Extract security-relevant indicators from JS sources and endpoints."""

    name = "js_indicators"
    network = False

    def _text_indicators(self, base_dir: Path, files: list[Path] | None) -> list[dict]:
        sources = iter_sources(base_dir, files)
        index = build_source_index(base_dir)
        records: list[dict] = []

        def _scan(path: Path):
            text = read_text(path)
            if not text:
                return []
            label = source_url(path, index)
            line_index = _LineIndex(text)
            found = []
            for rule in TEXT_RULES:
                for match in rule["regex"].finditer(text):
                    evidence = " ".join(match.group(0).split())[:200]
                    found.append({
                        "id": rule["id"],
                        "category": rule["category"],
                        "severity": rule["severity"],
                        "title": rule["title"],
                        "description": rule["description"],
                        "confidence": rule["confidence"],
                        "evidence": evidence,
                        "source": label,
                        "line": line_index.line(match.start()),
                    })
            return found

        workers = analysis_workers()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for chunk in pool.map(_scan, sources):
                records.extend(chunk)
        return records

    def _endpoint_indicators(self, base_dir: Path) -> list[dict]:
        path = base_dir / "endpoints.json"
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            return []
        endpoints = data.get("endpoints") if isinstance(data, dict) else data
        if not isinstance(endpoints, list):
            return []

        records: list[dict] = []
        for endpoint in endpoints:
            if not isinstance(endpoint, dict) or endpoint.get("noise"):
                continue
            url = str(endpoint.get("endpoint") or "")
            if not url:
                continue
            method = str(endpoint.get("method") or "UNKNOWN")
            parameters = {str(p).lower() for p in endpoint.get("parameters") or []}

            for indicator_id, pattern in _ENDPOINT_RULES:
                if not pattern.search(url):
                    continue
                records.append({
                    "id": indicator_id,
                    "category": indicator_id,
                    "severity": "medium" if indicator_id not in {"debug", "graphql"} else "low",
                    "title": f"{indicator_id.replace('_', ' ').title()} endpoint",
                    "description": "Route discovered in JavaScript. Treat as a "
                                   "testing target, not a confirmed issue.",
                    "confidence": endpoint.get("confidence") or "medium",
                    "evidence": f"{method} {url}",
                    "source": endpoint.get("source") or "",
                    "line": endpoint.get("line") or 0,
                })

            if _ID_SEGMENT.search(url) and _SENSITIVE_OBJECT.search(url):
                records.append({
                    "id": "idor_candidate",
                    "category": "idor",
                    "severity": "medium",
                    "title": "Object-reference route (IDOR candidate)",
                    "description": "The route exposes an object identifier. Test "
                                   "whether another tenant/user identifier is "
                                   "accepted without an ownership check.",
                    "confidence": "medium",
                    "evidence": f"{method} {url}",
                    "source": endpoint.get("source") or "",
                    "line": endpoint.get("line") or 0,
                })

            if parameters & _SSRF_PARAMS:
                records.append({
                    "id": "ssrf_parameter",
                    "category": "ssrf",
                    "severity": "medium",
                    "title": "URL-like request parameter (SSRF candidate)",
                    "description": "The endpoint takes a URL/path parameter. Test "
                                   "with an out-of-band callback before assuming "
                                   "SSRF.",
                    "confidence": "low",
                    "evidence": f"{method} {url} params={','.join(sorted(parameters & _SSRF_PARAMS))}",
                    "source": endpoint.get("source") or "",
                    "line": endpoint.get("line") or 0,
                })

            if parameters & _REDIRECT_PARAMS:
                records.append({
                    "id": "open_redirect_parameter",
                    "category": "open_redirect",
                    "severity": "low",
                    "title": "Redirect-like request parameter",
                    "description": "The endpoint takes a redirect target. Test "
                                   "external destinations and scheme changes.",
                    "confidence": "low",
                    "evidence": f"{method} {url} params={','.join(sorted(parameters & _REDIRECT_PARAMS))}",
                    "source": endpoint.get("source") or "",
                    "line": endpoint.get("line") or 0,
                })

            if endpoint.get("auth"):
                records.append({
                    "id": "authenticated_endpoint",
                    "category": "authentication",
                    "severity": "info",
                    "title": "Endpoint sends authentication material",
                    "description": "The call site attaches an Authorization "
                                   "header or API key. Compare authorised and "
                                   "unauthorised responses for data exposure.",
                    "confidence": "high",
                    "evidence": f"{method} {url}",
                    "source": endpoint.get("source") or "",
                    "line": endpoint.get("line") or 0,
                })
        return records

    def _route_indicators(self, base_dir: Path) -> list[dict]:
        path = base_dir / "routes.json"
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            return []
        routes = data.get("routes") if isinstance(data, dict) else data
        if not isinstance(routes, list):
            return []

        records: list[dict] = []
        for route in routes:
            if not isinstance(route, dict):
                continue
            category = str(route.get("category") or "other")
            if category not in {"admin", "debug", "password_reset", "upload", "webhook"}:
                continue
            records.append({
                "id": f"route_{category}",
                "category": category,
                "severity": "medium" if category in {"admin", "password_reset", "upload"} else "low",
                "title": f"{category.replace('_', ' ').title()} route",
                "description": "Front-end route discovered in JavaScript. "
                               "Check whether the corresponding server route "
                               "enforces authorization.",
                "confidence": route.get("confidence") or "medium",
                "evidence": str(route.get("route") or ""),
                "source": route.get("source") or "",
                "line": route.get("line") or 0,
            })
        return records

    def run(
        self,
        scope: str,
        files: list[Path] | None = None,
    ) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")

        records = self._text_indicators(base_dir, files)
        records.extend(self._endpoint_indicators(base_dir))
        records.extend(self._route_indicators(base_dir))
        merged = _dedupe(records)

        categories: dict[str, int] = {}
        severities: dict[str, int] = {}
        for item in merged:
            categories[item["category"]] = categories.get(item["category"], 0) + 1
            severities[item["severity"]] = severities.get(item["severity"], 0) + 1

        payload = {
            "scope": scope,
            "generated_at": _now(),
            "total": len(merged),
            "summary": {
                "by_category": dict(sorted(categories.items())),
                "by_severity": dict(sorted(severities.items())),
            },
            "indicators": merged,
        }

        out_file = base_dir / "security_indicators.json"
        tmp = out_file.with_name(f".{out_file.name}.tmp")
        try:
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            import os

            os.replace(tmp, out_file)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass

        runtime = round(time.time() - start_time, 2)
        logger.info(
            f"[+] JS Indicators finished in {runtime}s: {len(merged)} indicators."
        )

        return ToolResult(
            tool=self.name,
            success=True,
            command="security_indicators",
            runtime=runtime,
            output_file=str(out_file),
            data=payload,
        )
