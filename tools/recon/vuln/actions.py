"""
tools/recon/vuln/actions.py
───────────────────────────
Allowlisted tool interface for the vulnerability analysis engine.

The model can only request the operations defined here.  Every call is
schema-validated, scope-checked, rate-limited, time-bounded and written to an
audit log.  There is no shell, no file write, no arbitrary URL fetch and no way
to change the proxy or disable scope enforcement.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from config.config import logger
from config.vulns import VulnConfig, callback_url
from core.ai.client import validate_schema
from tools.recon.hunt import query_pairs
from tools.recon.vuln import validator
from tools.recon.vuln.candidate import value_shape


class ActionError(RuntimeError):
    """A tool call was rejected or failed."""


@dataclass
class ActionContext:
    scope: str
    config: VulnConfig
    timeout: int = 10
    proxy: str | None = None
    out_dir: Path | None = None
    cached_bodies: list[tuple[str, str]] = field(default_factory=list)
    browser_enabled: bool = False
    per_host_limit: int = 6
    _counts: dict = field(default_factory=dict, init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)

    def take(self, host: str, name: str) -> bool:
        multiplier = 1 if name.startswith("validate_") else 4
        key = (host, name)
        with self._lock:
            used = self._counts.get(key, 0)
            if used >= self.per_host_limit * multiplier:
                return False
            self._counts[key] = used + 1
            return True


@dataclass(frozen=True)
class ActionSpec:
    name: str
    description: str
    input_schema: dict
    output_schema: dict
    handler: Callable[[ActionContext, dict], dict]
    categories: tuple[str, ...] = ("open_redirect", "ssrf", "xss")
    mutating: bool = False


_URL_PROP = {"url": {"type": "string"}}
_URL_PARAM_PROP = {
    "url": {"type": "string"},
    "param": {"type": "string"},
}
_URL_PARAM_SCHEMA = {
    "type": "object",
    "required": ["url", "param"],
    "properties": _URL_PARAM_PROP,
    "additionalProperties": False,
}
_URL_SCHEMA = {
    "type": "object",
    "required": ["url"],
    "properties": _URL_PROP,
    "additionalProperties": False,
}


def _in_scope(url: str, scope: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    scope = (scope or "").lower()
    if not host:
        return False
    if not scope:
        return True
    return host == scope or host.endswith("." + scope)


def _check_url(ctx: ActionContext, url: str, field_name: str = "url") -> None:
    if not url.startswith(("http://", "https://")):
        raise ActionError(f"{field_name}: only http(s) URLs are allowed")
    if len(url) > 2048:
        raise ActionError(f"{field_name}: URL too long")
    lowered = url.lower()
    if any(token in lowered for token in ("169.254.169.254", "metadata.google", "file://")):
        raise ActionError(f"{field_name}: internal/metadata destinations are blocked")
    if not _in_scope(url, ctx.scope):
        raise ActionError(f"{field_name}: host is outside scope '{ctx.scope}'")


def _redact(ctx: ActionContext, value: str) -> str:
    text = str(value)
    for configured in (ctx.config.ssrf, ctx.config.openredirect, ctx.config.referer):
        if not configured:
            continue
        try:
            marker = callback_url(configured)
        except Exception:
            marker = configured
        if marker:
            text = text.replace(marker, "[CALLBACK]")
    return text[:300]


# ──────────────────────────────────────────────────────────────────────────
# Handlers
# ──────────────────────────────────────────────────────────────────────────

def _analyze_endpoint(ctx: ActionContext, args: dict) -> dict:
    url = args["url"]
    evidence = validator.inspect_http(url, timeout=ctx.timeout, proxy=ctx.proxy)
    params = [
        {
            "name": name,
            "shape": value_shape(value),
            "length": len(value or ""),
            "value_preview": _redact(ctx, (value or "")[:80]),
        }
        for name, value in query_pairs(url)
    ]
    detail = evidence.detail
    return {
        "url": url,
        "reachable": detail.get("reachable", False),
        "status": evidence.status,
        "location": detail.get("location", ""),
        "length": detail.get("length", 0),
        "snippet": detail.get("snippet", ""),
        "params": params,
    }


def _analyze_parameters(ctx: ActionContext, args: dict) -> dict:
    url = args["url"]
    return {
        "url": url,
        "params": [
            {"name": name, "shape": value_shape(value), "length": len(value or "")}
            for name, value in query_pairs(url)
        ],
    }


def _analyze_javascript(ctx: ActionContext, args: dict) -> dict:
    return validator.analyze_dom(ctx.cached_bodies, args.get("param", ""))


def _inspect_http_response(ctx: ActionContext, args: dict) -> dict:
    evidence = validator.inspect_http(args["url"], timeout=ctx.timeout, proxy=ctx.proxy)
    return evidence.to_dict()


def _inspect_redirect(ctx: ActionContext, args: dict) -> dict:
    evidence = validator.inspect_redirect_behavior(
        args["url"], timeout=ctx.timeout, proxy=ctx.proxy
    )
    return evidence.to_dict()


def _validate_redirect(ctx: ActionContext, args: dict) -> dict:
    evidence = validator.validate_redirect(
        args["url"], args["param"], ctx.config,
        timeout=ctx.timeout, proxy=ctx.proxy,
        bypass=bool(args.get("bypass", True)),
    )
    return evidence.to_dict()


def _validate_ssrf(ctx: ActionContext, args: dict) -> dict:
    evidence = validator.validate_ssrf(
        args["url"], args["param"], ctx.config,
        timeout=ctx.timeout, proxy=ctx.proxy,
    )
    return evidence.to_dict()


def _analyze_xss_context(ctx: ActionContext, args: dict) -> dict:
    evidence = validator.analyze_reflection(
        args["url"], args["param"], timeout=ctx.timeout, proxy=ctx.proxy
    )
    result = evidence.to_dict()
    result["dom"] = validator.analyze_dom(ctx.cached_bodies, args["param"])
    return result


def _validate_xss(ctx: ActionContext, args: dict) -> dict:
    if ctx.browser_enabled:
        browser = validator.validate_xss_browser(
            args["url"], args["param"], timeout=max(10, ctx.timeout)
        )
        if browser.performed:
            return browser.to_dict()
    evidence = validator.analyze_reflection(
        args["url"], args["param"], timeout=ctx.timeout, proxy=ctx.proxy
    )
    return evidence.to_dict()


def _collect_browser_evidence(ctx: ActionContext, args: dict) -> dict:
    if not ctx.browser_enabled:
        return {"performed": False, "error": "browser validation is disabled"}
    evidence = validator.validate_xss_browser(
        args["url"], args["param"], timeout=max(10, ctx.timeout)
    )
    return evidence.to_dict()


def _save_finding(ctx: ActionContext, args: dict) -> dict:
    # Persistence is performed by the engine so a model cannot invent an ID or
    # overwrite evidence. The action acknowledges the request.
    finding = args.get("finding") or {}
    if not isinstance(finding, dict):
        raise ActionError("finding must be an object")
    return {"accepted": True, "category": finding.get("category", "")}


ACTIONS: dict[str, ActionSpec] = {
    "analyze_endpoint": ActionSpec(
        name="analyze_endpoint",
        description="Read-only baseline request: status, headers-derived fields and parameters.",
        input_schema=_URL_SCHEMA,
        output_schema={"type": "object"},
        handler=_analyze_endpoint,
    ),
    "analyze_parameters": ActionSpec(
        name="analyze_parameters",
        description="List parameters and their value shapes for a URL.",
        input_schema=_URL_SCHEMA,
        output_schema={"type": "object"},
        handler=_analyze_parameters,
    ),
    "analyze_javascript": ActionSpec(
        name="analyze_javascript",
        description="Find DOM sources, sinks and snippets in cached JavaScript.",
        input_schema={
            "type": "object",
            "properties": {"param": {"type": "string"}},
            "additionalProperties": False,
        },
        output_schema={"type": "object"},
        handler=_analyze_javascript,
        categories=("xss",),
    ),
    "inspect_http_response": ActionSpec(
        name="inspect_http_response",
        description="Fetch a URL and return status, location and a short body snippet.",
        input_schema=_URL_SCHEMA,
        output_schema={"type": "object"},
        handler=_inspect_http_response,
    ),
    "inspect_redirect_behavior": ActionSpec(
        name="inspect_redirect_behavior",
        description="Follow an endpoint's current redirect chain without injecting anything.",
        input_schema=_URL_SCHEMA,
        output_schema={"type": "object"},
        handler=_inspect_redirect,
        categories=("open_redirect",),
    ),
    "validate_redirect_candidate": ActionSpec(
        name="validate_redirect_candidate",
        description="Inject the configured callback into a redirect parameter and record every hop.",
        input_schema={
            "type": "object",
            "required": ["url", "param"],
            "properties": {**_URL_PARAM_PROP, "bypass": {"type": "boolean"}},
            "additionalProperties": False,
        },
        output_schema={"type": "object"},
        handler=_validate_redirect,
        categories=("open_redirect",),
        mutating=True,
    ),
    "inspect_ssrf_candidate": ActionSpec(
        name="inspect_ssrf_candidate",
        description="Send the configured callback through a URL parameter and record the response.",
        input_schema=_URL_PARAM_SCHEMA,
        output_schema={"type": "object"},
        handler=_validate_ssrf,
        categories=("ssrf",),
        mutating=True,
    ),
    "validate_ssrf_candidate": ActionSpec(
        name="validate_ssrf_candidate",
        description="Same as inspect_ssrf_candidate, with evidence suitable for a finding.",
        input_schema=_URL_PARAM_SCHEMA,
        output_schema={"type": "object"},
        handler=_validate_ssrf,
        categories=("ssrf",),
        mutating=True,
    ),
    "analyze_xss_context": ActionSpec(
        name="analyze_xss_context",
        description="Send a harmless canary and classify the reflection context.",
        input_schema=_URL_PARAM_SCHEMA,
        output_schema={"type": "object"},
        handler=_analyze_xss_context,
        categories=("xss",),
        mutating=True,
    ),
    "validate_xss_candidate": ActionSpec(
        name="validate_xss_candidate",
        description="Browser execution check when available, otherwise context analysis.",
        input_schema=_URL_PARAM_SCHEMA,
        output_schema={"type": "object"},
        handler=_validate_xss,
        categories=("xss",),
        mutating=True,
    ),
    "collect_browser_evidence": ActionSpec(
        name="collect_browser_evidence",
        description="Open the payload in headless Chromium and record execution/navigation.",
        input_schema=_URL_PARAM_SCHEMA,
        output_schema={"type": "object"},
        handler=_collect_browser_evidence,
        categories=("xss", "open_redirect"),
        mutating=True,
    ),
    "save_finding": ActionSpec(
        name="save_finding",
        description="Acknowledge a finding; persistence is handled by the engine.",
        input_schema={
            "type": "object",
            "required": ["finding"],
            "properties": {"finding": {"type": "object"}},
            "additionalProperties": False,
        },
        output_schema={"type": "object"},
        handler=_save_finding,
    ),
}


def tool_manifest(category: str | None = None) -> list[dict]:
    """Descriptions for the model prompt (optionally one category only)."""
    items = []
    for spec in ACTIONS.values():
        if category and category not in spec.categories:
            continue
        items.append(
            {
                "name": spec.name,
                "description": spec.description,
                "input_schema": spec.input_schema,
            }
        )
    return items


class ActionRegistry:
    """Validated dispatcher used by the engine (never by the model directly)."""

    def __init__(self, ctx: ActionContext) -> None:
        self.ctx = ctx
        self.audit_path = None
        if ctx.out_dir:
            self.audit_path = Path(ctx.out_dir) / "analysis-audit.jsonl"
        self._lock = threading.Lock()

    def run(self, name: str, args: dict, category: str = "") -> dict:
        spec = ACTIONS.get(name)
        if spec is None:
            raise ActionError(f"unknown tool '{name}'")
        if category and category not in spec.categories:
            raise ActionError(f"tool '{name}' is not available for category '{category}'")
        if not isinstance(args, dict):
            raise ActionError("tool arguments must be an object")

        errors = validate_schema(args, spec.input_schema)
        if errors:
            raise ActionError("invalid arguments: " + "; ".join(errors[:4]))

        urls = [value for key, value in args.items() if key == "url" and isinstance(value, str)]
        for url in urls:
            _check_url(self.ctx, url)
        host = ""
        if urls:
            host = (urlsplit(urls[0]).hostname or "").lower()
        if host and not self.ctx.take(host, name):
            raise ActionError(f"rate limit reached for {host}:{name}")

        started = time.time()
        error = ""
        output: dict = {}
        try:
            output = spec.handler(self.ctx, args)
            if not isinstance(output, dict):
                output = {"result": output}
            return output
        except ActionError:
            raise
        except Exception as exc:  # network/probe failures are tool failures
            error = str(exc)[:240]
            raise ActionError(f"{name} failed: {error}") from exc
        finally:
            self._audit(name, args, bool(output), error, int((time.time() - started) * 1000))

    def _audit(self, name: str, args: dict, ok: bool, error: str, duration_ms: int) -> None:
        if not self.audit_path:
            return
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tool": name,
            "args": {
                key: (_redact(self.ctx, value) if isinstance(value, str) else value)
                for key, value in args.items()
            },
            "ok": ok,
            "error": error,
            "duration_ms": duration_ms,
        }
        with self._lock:
            try:
                self.audit_path.parent.mkdir(parents=True, exist_ok=True)
                with self.audit_path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, default=str) + "\n")
            except OSError as exc:
                logger.debug(f"[-] Could not write action audit: {exc}")
