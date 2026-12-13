"""
tools/recon/vuln/validator.py
─────────────────────────────
Deterministic validation primitives.

The AI never touches the network directly: these functions do, through the
same HTTP client, proxy settings and probe helpers the existing stage uses.
Every function returns plain evidence; none of them decides a status.
"""

from __future__ import annotations

import html
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit

from config.vulns import VulnConfig
from tools.recon.hunt import (
    fetch_chain,
    fetch_once,
    inject_param,
    probe_open_redirect,
    probe_ssrf,
)

URL_ATTRS = frozenset({
    "href", "src", "action", "formaction", "poster", "data", "cite", "background",
})


@dataclass
class Evidence:
    kind: str
    performed: bool = False
    confirmed: bool = False
    status: int | None = None
    detail: dict = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "performed": self.performed,
            "confirmed": self.confirmed,
            "status": self.status,
            "detail": self.detail,
            "error": self.error,
        }


# ──────────────────────────────────────────────────────────────────────────
# HTTP inspection
# ──────────────────────────────────────────────────────────────────────────

def inspect_http(url: str, timeout: int = 10, proxy: str | None = None) -> Evidence:
    status, location, body = fetch_once(url, timeout=timeout, proxy=proxy)
    return Evidence(
        kind="http",
        performed=True,
        status=status,
        detail={
            "url": url,
            "location": (location or "")[:500],
            "length": len(body or ""),
            "snippet": _snippet(body or "", 0, 300),
            "reachable": status is not None,
        },
        error="" if status is not None else "unreachable",
    )


def inspect_redirect_behavior(url: str, timeout: int = 10, proxy: str | None = None) -> Evidence:
    status, final_url, hops, _body = fetch_chain(url, timeout=timeout, proxy=proxy)
    return Evidence(
        kind="redirect",
        performed=True,
        status=status,
        detail={
            "url": url,
            "final_url": (final_url or "")[:500],
            "hops": hops,
            "redirected": any(hop.get("location") for hop in hops),
        },
        error="" if status is not None else "unreachable",
    )


# ──────────────────────────────────────────────────────────────────────────
# Open redirect
# ──────────────────────────────────────────────────────────────────────────

def validate_redirect(
    url: str,
    param: str,
    config: VulnConfig,
    timeout: int = 10,
    proxy: str | None = None,
    bypass: bool = True,
) -> Evidence:
    if not config.openredirect:
        return Evidence(kind="redirect", error="no callback configured")
    finding, reason = probe_open_redirect(
        url, param, config, timeout=timeout, proxy=proxy, bypass=bypass
    )
    if finding is None:
        return Evidence(
            kind="redirect",
            performed=reason not in {"unreachable"} and not (reason or "").startswith("blocked"),
            status=None,
            detail={"reason": reason or "no callback redirect"},
            error=reason or "",
        )
    probe = finding.get("probe") or {}
    hit = bool(probe.get("callback_hit"))
    location = str(probe.get("location") or "")
    return Evidence(
        kind="redirect",
        performed=True,
        confirmed=bool(location),
        detail={
            "callback": probe.get("callback"),
            "payload": probe.get("payload"),
            "request_url": probe.get("request_url"),
            "callback_hit": hit,
            "location": location[:500],
            "final_url": str(probe.get("final_url") or "")[:500],
            "hops": probe.get("redirects") or [],
            "evidence": finding.get("evidence"),
        },
    )


# ──────────────────────────────────────────────────────────────────────────
# SSRF
# ──────────────────────────────────────────────────────────────────────────

def validate_ssrf(
    url: str,
    param: str,
    config: VulnConfig,
    timeout: int = 10,
    proxy: str | None = None,
) -> Evidence:
    if not config.ssrf:
        return Evidence(kind="ssrf", error="no callback configured")
    finding, reason = probe_ssrf(url, param, config, timeout=timeout, proxy=proxy)
    if finding is None:
        return Evidence(
            kind="ssrf",
            performed=not (reason or "").startswith(("blocked", "unreachable")),
            detail={"reason": reason or "no callback evidence"},
            error=reason or "",
        )
    probe = finding.get("probe") or {}
    hops = probe.get("redirects") or []
    callback_host = (urlsplit(str(probe.get("callback") or "")).hostname or "").lower()
    reached = any(
        (urlsplit(str(hop.get("url") or "")).hostname or "").lower() == callback_host
        for hop in hops
        if hop.get("status") is not None
    )
    return Evidence(
        kind="ssrf",
        performed=True,
        # A single in-band request cannot prove the server fetched the
        # callback; the listener must confirm. Mark "reached" as strong
        # potential evidence, never as automatic confirmation.
        confirmed=False,
        detail={
            "callback": probe.get("callback"),
            "request_url": probe.get("request_url"),
            "final_url": str(probe.get("final_url") or "")[:500],
            "hops": hops,
            "callback_reached_in_chain": reached,
            "evidence": finding.get("evidence"),
        },
    )


# ──────────────────────────────────────────────────────────────────────────
# XSS context analysis
# ──────────────────────────────────────────────────────────────────────────

def _snippet(body: str, index: int, radius: int = 90) -> str:
    start = max(0, index - radius)
    end = min(len(body), index + radius)
    text = body[start:end]
    text = re.sub(r"\s+", " ", text)
    return text.strip()[:300]


def classify_reflection(body: str, payload: str) -> dict:
    """Locate a reflected canary and describe its execution context."""
    if not body or not payload:
        return {"reflected": False}

    index = body.find(payload)
    if index < 0:
        encoded_forms = (
            html.escape(payload),
            quote(payload),
            quote(payload, safe=""),
        )
        encoded = next((form for form in encoded_forms if form and form in body), "")
        return {
            "reflected": False,
            "encoded": bool(encoded),
            "encoded_form": encoded[:60],
        }

    before = body[:index]
    low_before = before.lower()
    in_comment = before.rfind("<!--") > before.rfind("-->")
    in_script = low_before.rfind("<script") > low_before.rfind("</script>")

    tag_start = before.rfind("<")
    tag_prefix = before[tag_start:] if tag_start >= 0 else ""
    in_tag = tag_start > before.rfind(">")

    context = "html_text"
    attribute = ""
    executable = True

    if in_comment:
        context, executable = "html_comment", False
    elif in_script:
        context = "script"
    elif in_tag:
        tag_text = before[tag_start:]
        if tag_text.rstrip().endswith("/"):
            context, executable = "tag_body", False
        else:
            match = re.search(
                r"([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(\"[^\"]*|'[^']*|[^\s>]*)$",
                tag_text,
            )
            if match:
                attribute = match.group(1).lower()
                raw_value = match.group(2)
                if raw_value.startswith("\""):
                    open_quote = raw_value.count("\"") % 2 == 1
                elif raw_value.startswith("'"):
                    open_quote = raw_value.count("'") % 2 == 1
                else:
                    open_quote = False
                context = "attribute_quoted" if open_quote else "attribute_closed_or_unquoted"
                executable = bool(open_quote or not raw_value.startswith(("\"", "'")))
                if attribute in URL_ATTRS:
                    context = f"url_attribute:{attribute}"
                elif attribute.startswith("on"):
                    context = f"event_handler:{attribute}"
                    executable = True
            else:
                context, executable = "tag_body", False

    return {
        "reflected": True,
        "encoded": False,
        "context": context,
        "attribute": attribute,
        "executable": executable,
        "status": None,
        "snippet": _snippet(body, index),
    }


def analyze_reflection(
    url: str,
    param: str,
    timeout: int = 10,
    proxy: str | None = None,
) -> Evidence:
    """Send one harmless canary and classify where it lands."""
    canary = "rhc" + secrets.token_hex(5)
    request_url = inject_param(url, param, canary)
    status, _location, body = fetch_once(request_url, timeout=timeout, proxy=proxy)
    if status is None:
        return Evidence(kind="xss", error="unreachable")
    classification = classify_reflection(body or "", canary)
    classification.update({"status": status, "request_url": request_url, "canary": canary})
    confirmed = bool(
        classification.get("reflected")
        and classification.get("executable")
        and classification.get("context") in {"html_text", "script", "attribute_unquoted"}
    )
    return Evidence(
        kind="xss",
        performed=True,
        # Reflection proves the input reaches the response; execution is still
        # unproven without a browser. Never auto-confirm here.
        confirmed=False,
        status=status,
        detail=classification | {"reflection_confirmed": confirmed},
    )


def analyze_dom(bodies: list[tuple[str, str]], param: str = "") -> dict:
    """Source→sink evidence from already-downloaded JavaScript."""
    from tools.recon.vuln.candidate import DOM_SINKS, DOM_SOURCES

    sources: set[str] = set()
    sinks: set[str] = set()
    snippets: list[str] = []
    files: list[str] = []
    needle = (param or "").lower()
    for label, body in bodies:
        low = (body or "").lower()
        if not low:
            continue
        found_sources = [source for source in DOM_SOURCES if source in low]
        found_sinks = [sink for sink in DOM_SINKS if sink in low]
        if not found_sinks:
            continue
        if needle and needle not in low and not found_sources:
            continue
        sources.update(found_sources)
        sinks.update(found_sinks)
        if found_sources:
            files.append(label[:160])
        if len(snippets) < 3:
            anchor = low.find(needle) if needle and needle in low else low.find("innerhtml")
            if anchor < 0:
                anchor = 0
            snippets.append(_snippet(body, anchor, 70))
    return {
        "sources": sorted(sources),
        "sinks": sorted(sinks),
        "snippets": snippets,
        "files": files[:5],
        "has_flow": bool(sources and sinks),
    }


def validate_xss_browser(url: str, param: str, timeout: int = 15) -> Evidence:
    """Optional real-browser confirmation (Playwright/Chromium)."""
    try:
        from tools.recon.browser_test import BrowserHuntTester
    except Exception as exc:
        return Evidence(kind="xss_browser", error=f"browser unavailable: {exc}")

    tester = BrowserHuntTester(timeout=timeout, budget=1)
    if not tester.start():
        return Evidence(kind="xss_browser", error=tester.error or "browser unavailable")
    try:
        finding = tester.test_xss(url, param)
    finally:
        tester.close()
    if not finding:
        return Evidence(kind="xss_browser", performed=True, detail={"executed": False})
    probe = finding.get("probe") or {}
    return Evidence(
        kind="xss_browser",
        performed=True,
        confirmed=True,
        detail={
            "executed": "executed" in str(finding.get("evidence", "")).lower(),
            "evidence": finding.get("evidence"),
            "payload": probe.get("payload"),
            "request_url": probe.get("request_url"),
        },
    )
