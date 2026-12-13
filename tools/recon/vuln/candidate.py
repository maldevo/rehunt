"""
tools/recon/vuln/candidate.py
─────────────────────────────
Build analyzable vulnerability candidates from Rehunt's own artifacts.

A candidate is a deduplicated ``(category, host, path, parameter set)`` unit.
It merges evidence from existing findings, URL parameters and JavaScript, so
the analyzer does not test the same endpoint twice or spray every technique at
every URL.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from tools.recon.hunt import (
    REDIRECT_PARAMS,
    SSRF_PARAMS,
    param_name_matches,
    query_pairs,
    record_key,
)

#: Existing finding category → analysis category.
RECORD_CATEGORY = {
    "open_redirect": "open_redirect",
    "ssrf": "ssrf",
    "xss_reflected": "xss",
    "xss_blind": "xss",
    "html_injection": "xss",
}

#: Existing finding category → XSS/redirect subtype.
RECORD_SUBTYPE = {
    "open_redirect": "parameter",
    "ssrf": "unknown",
    "xss_reflected": "reflected",
    "xss_blind": "blind",
    "html_injection": "html_injection",
}

ANALYTICS_PARAMS = frozenset({
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "msclkid", "mc_cid", "mc_eid", "_ga", "ref_src",
})

DOM_SOURCES = (
    "location.search", "location.hash", "location.pathname", "location.href",
    "document.url", "document.referrer", "window.name",
)
DOM_SINKS = (
    "innerhtml", "outerhtml", "insertadjacenthtml", "document.write",
    "eval(", "function(", "settimeout(", "setinterval(", ".html(",
    "dangerouslysetinnerhtml", "v-html",
)

VALUE_SHAPES = (
    ("absolute_url", re.compile(r"^(?:https?:)?//", re.I)),
    ("path", re.compile(r"^/")),
    ("email", re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", re.I)),
    ("uuid", re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)),
    ("numeric", re.compile(r"^\d{1,20}$")),
    ("date", re.compile(r"^(19|20)\d{2}-\d{2}(-\d{2})?$")),
    ("token", re.compile(r"^[A-Za-z0-9_\-\.]{20,}$")),
)

HIGH_VALUE_SEGMENTS = frozenset({
    "admin", "auth", "account", "login", "logout", "signin", "register",
    "user", "users", "profile", "search", "upload", "download", "export",
    "import", "settings", "billing", "payment", "invoice", "order", "orders",
    "api", "graphql", "redirect", "callback", "webhook", "preview", "render",
})


def value_shape(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return "empty"
    for name, pattern in VALUE_SHAPES:
        if pattern.match(text):
            return name
    if "://" in text:
        return "url_like"
    if len(text) > 60:
        return "long_text"
    return "text"


def _candidate_id(category: str, host: str, path: str, params: list[str]) -> str:
    digest = hashlib.sha1(
        "|".join((category, host.lower(), path.lower(), ",".join(sorted(params)))).encode()
    )
    return digest.hexdigest()[:12]


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _path(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return "/"


def _dom_signals(body: str) -> tuple[list[str], list[str]]:
    low = (body or "").lower()
    sources = [source for source in DOM_SOURCES if source in low]
    sinks = [sink for sink in DOM_SINKS if sink in low]
    return sources, sinks


@dataclass
class Candidate:
    category: str
    url: str
    params: list[str] = field(default_factory=list)
    subtype: str = "unknown"
    method: str = "GET"
    sources: list[str] = field(default_factory=list)
    signals: dict = field(default_factory=dict)
    priority: float = 0.0
    records: list[tuple] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def host(self) -> str:
        return _host(self.url)

    @property
    def path(self) -> str:
        return _path(self.url)

    @property
    def id(self) -> str:
        return _candidate_id(self.category, self.host, self.path, self.params)

    @property
    def param(self) -> str:
        return self.params[0] if self.params else ""


def _priority(candidate: Candidate) -> float:
    score = 30.0
    values = {name: value for name, value in query_pairs(candidate.url)}
    shapes = {value_shape(values.get(name, "")) for name in candidate.params}

    if candidate.category == "open_redirect":
        if any(param_name_matches(name, REDIRECT_PARAMS) for name in candidate.params):
            score += 25
    elif candidate.category == "ssrf":
        if any(param_name_matches(name, SSRF_PARAMS) for name in candidate.params):
            score += 25
        if shapes & {"absolute_url", "url_like"}:
            score += 15
    else:
        if shapes & {"absolute_url", "url_like"}:
            score += 8

    if "finding" in candidate.sources:
        score += 15
    if candidate.signals.get("probe_sent"):
        score += 10
    if candidate.signals.get("dom"):
        score += 12
    if candidate.signals.get("executable"):
        score += 12
    if candidate.signals.get("js_reference"):
        score += 6

    segments = {segment.lower() for segment in candidate.path.split("/") if segment}
    if segments & HIGH_VALUE_SEGMENTS:
        score += 8
    if any(name.lower() in ANALYTICS_PARAMS for name in candidate.params):
        score -= 15
    if shapes == {"numeric"}:
        score -= 12
    if shapes == {"empty"}:
        score -= 12
    if len(candidate.params) > 3:
        score -= 5
    return max(1.0, min(100.0, round(score, 2)))


def build_candidates(
    scope: str,
    urls: list[str],
    findings: list[dict],
    js_bodies: list[tuple[str, str]] | None = None,
    *,
    limit: int = 200,
    include_untested_xss: bool = True,
) -> list[Candidate]:
    """
    Build the candidate set.

    ``findings`` are the records produced by the existing stage; ``js_bodies``
    are ``(label, body)`` pairs already cached for the target.
    """
    bucket: dict[tuple, Candidate] = {}

    def add(candidate: Candidate) -> None:
        key = (candidate.category, candidate.host, candidate.path.lower(), tuple(sorted(candidate.params)))
        existing = bucket.get(key)
        if existing is None:
            bucket[key] = candidate
            return
        existing.sources = list(dict.fromkeys(existing.sources + candidate.sources))
        existing.records = list(dict.fromkeys(existing.records + candidate.records))
        existing.notes = list(dict.fromkeys(existing.notes + candidate.notes))
        existing.signals.update(candidate.signals)
        if existing.subtype == "unknown" and candidate.subtype != "unknown":
            existing.subtype = candidate.subtype
        if candidate.priority > existing.priority:
            existing.priority = candidate.priority

    # ── 1. existing findings (strongest provenance) ──────────────────────
    for record in findings:
        if not isinstance(record, dict):
            continue
        category = RECORD_CATEGORY.get(str(record.get("category") or ""))
        url = str(record.get("url") or "")
        if not category or not url.startswith(("http://", "https://")):
            continue
        param = str(record.get("param") or "")
        candidate = Candidate(
            category=category,
            subtype=RECORD_SUBTYPE.get(str(record.get("category")), "unknown"),
            url=url,
            params=[param] if param else [],
            sources=["finding"],
            signals={
                "probe_sent": record.get("confidence") == "probe_sent",
                "record_evidence": str(record.get("evidence") or "")[:200],
                "test_type": record.get("test_type") or "static",
            },
            records=[record_key(record)],
            priority=60.0,
        )
        add(candidate)

    # ── 2. URL parameters not covered by a finding ───────────────────────
    for url in urls:
        if not url.startswith(("http://", "https://")):
            continue
        pairs = query_pairs(url)
        names = list(dict.fromkeys(name for name, _ in pairs))
        if not names:
            continue
        values = dict(pairs)
        host = _host(url)
        if not host or not _in_scope(host, scope):
            continue

        redirect_params = [name for name in names if param_name_matches(name, REDIRECT_PARAMS)]
        ssrf_params = [name for name in names if param_name_matches(name, SSRF_PARAMS)]

        if redirect_params:
            add(Candidate(
                category="open_redirect", subtype="parameter", url=url,
                params=redirect_params, sources=["urls"], priority=50.0,
            ))
        if ssrf_params:
            add(Candidate(
                category="ssrf", subtype="unknown", url=url,
                params=ssrf_params, sources=["urls"], priority=50.0,
            ))
        if include_untested_xss:
            xss_params = [
                name for name in names
                if values.get(name, "").strip() and name.lower() not in ANALYTICS_PARAMS
            ]
            if xss_params:
                add(Candidate(
                    category="xss", subtype="reflected", url=url,
                    params=xss_params, sources=["urls"], priority=40.0,
                ))

    # ── 3. DOM candidates from cached JavaScript ─────────────────────────
    for label, body in js_bodies or []:
        sources, sinks = _dom_signals(body)
        if not (sources and sinks):
            continue
        base = label if label.startswith(("http://", "https://")) else f"https://{scope}/"
        add(Candidate(
            category="xss", subtype="dom", url=base, params=[],
            sources=["javascript"], priority=45.0,
            signals={"dom": True, "dom_sources": sources[:6], "dom_sinks": sinks[:6],
                     "js_label": label[:200]},
        ))

    candidates = list(bucket.values())
    for candidate in candidates:
        candidate.priority = _priority(candidate)
    candidates.sort(key=lambda c: (-c.priority, c.category, c.host, c.path))
    return candidates[: max(0, int(limit))]


def _in_scope(host: str, scope: str) -> bool:
    host = (host or "").lower()
    scope = (scope or "").lower()
    if not scope:
        return True
    return host == scope or host.endswith("." + scope)


def candidate_dict(candidate: Candidate) -> dict:
    return {
        "id": candidate.id,
        "category": candidate.category,
        "subtype": candidate.subtype,
        "url": candidate.url,
        "method": candidate.method,
        "params": list(candidate.params),
        "priority": candidate.priority,
        "sources": list(candidate.sources),
        "signals": dict(candidate.signals),
        "host": candidate.host,
        "path": candidate.path,
    }
