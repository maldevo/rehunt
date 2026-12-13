"""
tools/recon/vuln/context.py
───────────────────────────
Build the smallest useful context for one candidate.

Only the data needed to decide about this endpoint is sent to the model:
the endpoint, its parameters, prior evidence, and JavaScript snippets that
mention the parameter or a DOM sink.  The context is size-bounded and
redacted before it leaves the process.
"""

from __future__ import annotations

import hashlib
import json

from config.vulns import callback_url
from tools.recon.hunt import query_pairs
from tools.recon.vuln.candidate import Candidate, value_shape
from tools.recon.vuln.validator import analyze_dom

MAX_VALUE_PREVIEW = 120


def _redact(text: str, callbacks: list[str]) -> str:
    value = str(text)
    for callback in callbacks:
        if callback:
            value = value.replace(callback, "[CALLBACK]")
    return value[:MAX_VALUE_PREVIEW]


def _prior_evidence(records: list[dict], limit: int = 4) -> list[dict]:
    items: list[dict] = []
    seen: set[tuple] = set()
    for record in records:
        if not isinstance(record, dict):
            continue
        key = (
            str(record.get("category")),
            str(record.get("confidence")),
            str(record.get("evidence"))[:80],
        )
        if key in seen:
            continue
        seen.add(key)
        probe = record.get("probe") if isinstance(record.get("probe"), dict) else {}
        items.append(
            {
                "category": str(record.get("category") or ""),
                "confidence": str(record.get("confidence") or ""),
                "evidence": str(record.get("evidence") or "")[:200],
                "test_type": str(record.get("test_type") or ""),
                "probe_location": str(probe.get("location") or "")[:200],
                "callback_hit": bool(probe.get("callback_hit")),
                "payload": str(probe.get("payload") or "")[:80],
            }
        )
        if len(items) >= limit:
            break
    return items


def build_context(
    candidate: Candidate,
    scope: str,
    js_bodies: list[tuple[str, str]] | None = None,
    prior_records: list[dict] | None = None,
    *,
    max_chars: int = 6000,
    callbacks: list[str] | None = None,
) -> dict:
    callbacks = [value for value in (callbacks or []) if value]
    params = []
    for name, value in query_pairs(candidate.url):
        if candidate.params and name not in candidate.params:
            continue
        params.append(
            {
                "name": name,
                "shape": value_shape(value),
                "length": len(value or ""),
                "preview": _redact(value, callbacks),
            }
        )

    dom = analyze_dom(js_bodies or [], candidate.param)
    js_snippets = dom.get("snippets", [])[:2]

    context = {
        "scope": scope,
        "endpoint": {
            "url": candidate.url,
            "method": candidate.method,
            "host": candidate.host,
            "path": candidate.path,
        },
        "candidate": {
            "category": candidate.category,
            "subtype": candidate.subtype,
            "priority": candidate.priority,
            "sources": candidate.sources,
        },
        "parameters": params,
        "signals": {
            key: value
            for key, value in candidate.signals.items()
            if key not in {"record_evidence"}
        },
        "prior_evidence": _prior_evidence(prior_records or []),
        "javascript": {
            "sources": dom.get("sources", []),
            "sinks": dom.get("sinks", []),
            "has_flow": dom.get("has_flow", False),
            "snippets": js_snippets,
            "files": dom.get("files", [])[:3],
        },
        "constraints": [
            "Only request the configured callback, never internal/metadata hosts.",
            "Do not confirm a finding from opinion; confirmation needs technical evidence.",
            "Return JSON only, matching the output schema.",
        ],
    }

    # Trim until the serialised context fits the configured budget.
    while len(json.dumps(context, separators=(",", ":"))) > max_chars:
        if context["javascript"]["snippets"]:
            context["javascript"]["snippets"].pop()
        elif len(context["prior_evidence"]) > 1:
            context["prior_evidence"].pop()
        elif context["javascript"]["snippets"] == [] and context["javascript"]["files"]:
            context["javascript"]["files"].pop()
        elif "parameters" in context and len(context["parameters"]) > 1:
            context["parameters"].pop()
        else:
            break
    return context


def context_fingerprint(context: dict) -> str:
    payload = json.dumps(context, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def callback_list(config) -> list[str]:
    values = []
    for item in (getattr(config, "ssrf", None), getattr(config, "openredirect", None),
                 getattr(config, "referer", None)):
        if not item:
            continue
        try:
            values.append(callback_url(item))
        except Exception:
            values.append(str(item))
    return values
