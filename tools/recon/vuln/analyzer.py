"""
tools/recon/vuln/analyzer.py
────────────────────────────
Decision layer: deterministic rules, optional model analysis, and the final
evidence-based status/confidence evaluation.

The model may suggest actions and an assessment.  It can never mark a finding
CONFIRMED, and it is always paired with a deterministic decision so the stage
keeps working when no model is configured.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from core.ai.client import (
    AIInvalidResponse,
    AIProvider,
    AIResult,
    validate_schema,
)
from tools.recon.vuln.candidate import Candidate

STATUS_RANK = {
    "DISCOVERED": 0,
    "BLOCKED_BY_SCOPE": 1,
    "FALSE_POSITIVE": 2,
    "NEEDS_REVIEW": 3,
    "POTENTIAL": 4,
    "VALIDATING": 5,
    "CONFIRMED": 6,
}

DECISION_SCHEMA = {
    "type": "object",
    "required": [
        "category", "subtype", "assessment", "reasoning",
        "signals_used", "next_actions", "false_positive_notes",
        "suggested_confidence",
    ],
    "properties": {
        "category": {"enum": ["open_redirect", "ssrf", "xss"]},
        "subtype": {"type": "string"},
        "assessment": {"enum": ["likely", "unlikely", "unknown"]},
        "reasoning": {"type": "string"},
        "signals_used": {"type": "array", "items": {"type": "string"}},
        "next_actions": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["tool", "args"],
                "properties": {
                    "tool": {"type": "string"},
                    "args": {"type": "object"},
                },
                "additionalProperties": False,
            },
        },
        "false_positive_notes": {"type": "string"},
        "suggested_confidence": {"type": "integer", "minimum": 0, "maximum": 100},
    },
    "additionalProperties": False,
}

_SAFETY = """Rules:
- Use only the evidence in the JSON context. Never invent requests or results.
- You may request at most three tools from the allowed list.
- Never suggest internal, localhost, link-local or cloud-metadata destinations.
- Never claim CONFIRMED. The engine decides status from technical evidence.
- If the evidence is insufficient, say "unknown" rather than guessing.
- Return one JSON object and nothing else."""


@dataclass
class Decision:
    data: dict
    source: str = "deterministic"
    meta: dict | None = None


def system_prompt(category: str, skill_text: str, tools: list[dict]) -> str:
    return (
        "You are a senior application-security analyst reviewing one "
        f"vulnerability candidate of type {category}.\n\n"
        f"{skill_text}\n\n"
        "Allowed tools (JSON):\n"
        f"{json.dumps(tools, separators=(',', ':'))}\n\n"
        "Output schema (JSON):\n"
        f"{json.dumps(DECISION_SCHEMA, separators=(',', ':'))}\n\n"
        f"{_SAFETY}"
    )


def _ask_once(provider: AIProvider, system: str, user: str, timeout: float | None) -> AIResult:
    return provider.complete_json(system, user, schema=DECISION_SCHEMA, timeout=timeout)


def ask_decision(
    provider: AIProvider,
    category: str,
    skill_text: str,
    context: dict,
    tools: list[dict],
    timeout: float | None = None,
) -> tuple[dict, dict]:
    """Ask the model and validate its decision. One repair attempt."""
    system = system_prompt(category, skill_text, tools)
    user = json.dumps(context, separators=(",", ":"))
    result = _ask_once(provider, system, user, timeout)

    errors = validate_schema(result.data, DECISION_SCHEMA)
    if errors:
        repair = (
            f"{user}\n\nYour previous answer was invalid: "
            f"{'; '.join(errors[:5])}. Return a corrected JSON object only."
        )
        retry = _ask_once(provider, system, repair, timeout)
        errors = validate_schema(retry.data, DECISION_SCHEMA)
        if errors:
            raise AIInvalidResponse(
                "model returned an invalid decision: " + "; ".join(errors[:5])
            )
        result = retry

    data = dict(result.data)
    if data.get("category") != category:
        data["category"] = category
    meta = {
        "provider": result.provider,
        "model": result.model,
        "attempts": result.attempts,
        "duration_ms": result.duration_ms,
    }
    return data, meta


# ──────────────────────────────────────────────────────────────────────────
# Deterministic decision
# ──────────────────────────────────────────────────────────────────────────

def deterministic_decision(candidate: Candidate, has_callback: bool = True) -> dict:
    """Rule-based decision used when AI is disabled or unavailable."""
    signals = candidate.signals
    probe_sent = bool(signals.get("probe_sent"))
    evidence_text = str(signals.get("record_evidence") or "").lower()

    next_actions: list[dict] = []
    assessment = "unknown"

    if candidate.category == "open_redirect":
        if any(word in evidence_text for word in ("callback", "redirected to")):
            assessment = "likely"
        elif probe_sent:
            assessment = "unlikely"
        elif has_callback and candidate.params and candidate.priority >= 50:
            assessment = "likely" if "url" in candidate.sources or signals.get("semantic") else "unknown"
            next_actions.append(
                {"tool": "validate_redirect_candidate",
                 "args": {"url": candidate.url, "param": candidate.param}}
            )
    elif candidate.category == "ssrf":
        if probe_sent:
            assessment = "unknown"  # listener confirms
        elif has_callback and candidate.params and candidate.priority >= 50:
            assessment = "likely" if "url" in candidate.sources else "unknown"
            next_actions.append(
                {"tool": "validate_ssrf_candidate",
                 "args": {"url": candidate.url, "param": candidate.param}}
            )
    else:
        subtype = candidate.subtype
        if "executed" in evidence_text:
            assessment = "likely"
        elif probe_sent or subtype in {"html_injection", "blind"}:
            assessment = "unknown"
        elif subtype == "dom":
            assessment = "unknown"
        elif candidate.params and candidate.priority >= 50:
            assessment = "unknown"
            next_actions.append(
                {"tool": "analyze_xss_context",
                 "args": {"url": candidate.url, "param": candidate.param}}
            )

    return {
        "category": candidate.category,
        "subtype": candidate.subtype,
        "assessment": assessment,
        "reasoning": "Deterministic rule evaluation over recorded evidence.",
        "signals_used": [key for key, value in signals.items() if value][:6],
        "next_actions": next_actions[:3],
        "false_positive_notes": "",
        "suggested_confidence": 40 if assessment == "likely" else 20,
    }


def merge_decisions(primary: dict, fallback: dict) -> dict:
    """Prefer technical (deterministic) signals over model optimism."""
    rank = {"unlikely": 0, "unknown": 1, "likely": 2}
    p_assess = str(primary.get("assessment") or "unknown")
    f_assess = str(fallback.get("assessment") or "unknown")
    assessment = p_assess if rank.get(p_assess, 1) >= rank.get(f_assess, 1) else f_assess

    actions: list[dict] = []
    seen: set[tuple] = set()
    for action in list(fallback.get("next_actions") or []) + list(primary.get("next_actions") or []):
        if not isinstance(action, dict):
            continue
        key = (str(action.get("tool")), json.dumps(action.get("args") or {}, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        actions.append(action)
        if len(actions) >= 3:
            break

    merged = dict(fallback)
    merged.update(
        {
            "assessment": assessment,
            "reasoning": str(primary.get("reasoning") or fallback.get("reasoning") or "")[:600],
            "signals_used": list(
                dict.fromkeys(
                    list(fallback.get("signals_used") or [])
                    + list(primary.get("signals_used") or [])
                )
            )[:10],
            "next_actions": actions,
            "false_positive_notes": str(
                primary.get("false_positive_notes")
                or fallback.get("false_positive_notes")
                or ""
            )[:400],
            "suggested_confidence": int(primary.get("suggested_confidence") or 0),
        }
    )
    return merged


# ──────────────────────────────────────────────────────────────────────────
# Evidence evaluation
# ──────────────────────────────────────────────────────────────────────────

def record_evidence(record: dict) -> dict | None:
    """Convert an existing stage record into a normalised evidence item."""
    if not isinstance(record, dict):
        return None
    category = str(record.get("category") or "")
    evidence = str(record.get("evidence") or "")
    low = evidence.lower()
    probe = record.get("probe") if isinstance(record.get("probe"), dict) else {}
    confidence = str(record.get("confidence") or "")

    confirmed = False
    potential = False
    if category == "open_redirect":
        location = str(probe.get("location") or "")
        confirmed = bool(location) and bool(probe.get("callback_hit") or location)
        potential = confidence == "probe_sent" or confirmed
    elif category == "ssrf":
        potential = confidence == "probe_sent"
    elif category == "xss_reflected":
        potential = confidence == "probe_sent"
        confirmed = "executed" in low
        potential = potential or "dom_reflection" in low
    elif category == "html_injection":
        potential = confidence in {"probe_sent", "medium", "high"}
        confirmed = "followed the meta-refresh" in low or "navigated to the callback" in low
    elif category == "xss_blind":
        potential = confidence == "probe_sent"

    if not (confirmed or potential):
        return None
    return {
        "kind": "record",
        "performed": True,
        "confirmed": confirmed,
        "status": None,
        "detail": {
            "record_category": category,
            "confidence": confidence,
            "evidence": evidence[:200],
            "probe_location": str(probe.get("location") or "")[:300],
            "callback_hit": bool(probe.get("callback_hit")),
            "request_url": str(probe.get("request_url") or "")[:500],
        },
        "error": "",
    }


def _detail_has(evidence: list[dict], key: str) -> bool:
    for item in evidence:
        detail = item.get("detail") or {}
        if detail.get(key):
            return True
        if isinstance(detail.get("detail"), dict) and detail["detail"].get(key):
            return True
    return False


def evaluate(
    candidate: Candidate,
    decision: dict,
    evidence: list[dict],
    *,
    ai_used: bool = False,
) -> dict:
    """Compute status, confidence and severity from technical evidence."""
    performed = any(item.get("performed") for item in evidence)
    confirmed_evidence = [item for item in evidence if item.get("confirmed")]

    # An explicit redirect location reached the callback.
    redirect_confirmed = False
    for item in evidence:
        if not item.get("confirmed"):
            continue
        detail = item.get("detail") or {}
        if item.get("kind") == "redirect":
            redirect_confirmed = True
        elif (
            item.get("kind") == "record"
            and str(detail.get("record_category") or "") == "open_redirect"
            and (detail.get("callback_hit") or detail.get("probe_location"))
        ):
            redirect_confirmed = True
    xss_executed = any(
        item.get("kind") in {"xss_browser", "record"}
        and item.get("confirmed")
        and "execut" in json.dumps(item.get("detail") or {}).lower()
        for item in evidence
    )
    html_confirmed = any(
        item.get("kind") == "record"
        and item.get("confirmed")
        and (
            "followed the meta-refresh" in json.dumps(item.get("detail") or {}).lower()
            or "navigated to the callback" in json.dumps(item.get("detail") or {}).lower()
        )
        for item in evidence
    )

    reflection = _detail_has(evidence, "reflection_confirmed")
    dom_flow = _detail_has(evidence, "has_flow")
    callback_reached = _detail_has(evidence, "callback_reached_in_chain")
    probe_sent = any(
        (item.get("detail") or {}).get("record_category")
        for item in evidence
    )

    confirmed = bool(confirmed_evidence and (redirect_confirmed or xss_executed or html_confirmed))
    potential = bool(reflection or dom_flow or callback_reached or probe_sent)

    if candidate.category == "ssrf":
        # Never auto-confirm SSRF: the listener must see the hit.
        confirmed = False

    if candidate.subtype in {"stored", "blind"} and not confirmed:
        status = "NEEDS_REVIEW" if potential else "DISCOVERED"
    elif confirmed:
        status = "CONFIRMED"
    elif potential:
        status = "POTENTIAL"
    elif performed:
        status = "FALSE_POSITIVE"
    else:
        status = "DISCOVERED"

    if candidate.category == "ssrf" and status == "CONFIRMED":
        status = "POTENTIAL"

    # ── confidence ───────────────────────────────────────────────────────
    base = {
        "CONFIRMED": 88,
        "POTENTIAL": 55,
        "NEEDS_REVIEW": 42,
        "FALSE_POSITIVE": 12,
        "DISCOVERED": 22,
    }[status]
    if confirmed:
        base += 4
    if reflection:
        base += 6
    if dom_flow:
        base += 4
    if callback_reached:
        base += 6
    if candidate.signals.get("js_reference"):
        base += 3
    if len(candidate.sources) > 1:
        base += 2

    suggested = int(decision.get("suggested_confidence") or 0)
    if not performed and status == "DISCOVERED":
        base = min(base, 30)
    if ai_used and not performed:
        base = min(base, 45)
    if status == "POTENTIAL":
        base = min(base, 70)
    if status == "NEEDS_REVIEW":
        base = min(base, 60)
    if status == "FALSE_POSITIVE":
        base = min(base, 20)
    if status == "CONFIRMED":
        base = max(80, min(100, base))
    if suggested and not performed:
        base = min(base, max(20, suggested))

    confidence = max(0, min(100, int(round(base))))
    return {
        "status": status,
        "confidence": confidence,
        "severity": severity(candidate, status),
        "confirmed": status == "CONFIRMED",
    }


def severity(candidate: Candidate, status: str) -> str:
    if status in {"DISCOVERED", "FALSE_POSITIVE", "BLOCKED_BY_SCOPE"}:
        return "info"
    if status == "NEEDS_REVIEW":
        return "low"
    if status == "POTENTIAL":
        return "medium" if candidate.category in {"ssrf", "open_redirect"} else "low"
    # confirmed
    if candidate.category == "ssrf":
        return "high"
    if candidate.category == "open_redirect":
        return "medium"
    subtype = candidate.subtype
    if subtype in {"stored", "blind"}:
        return "high"
    if subtype in {"reflected", "dom", "javascript", "attribute"}:
        return "medium"
    return "low"
