"""
tools/recon/vuln/findings.py
────────────────────────────
Finding lifecycle, identifiers, narration and persistence.

Findings are merged by a stable ID.  A previously CONFIRMED finding is never
downgraded by a later run, and every record keeps its chronological history
through ``first_seen`` / ``last_seen``.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from tools.recon.vuln.analyzer import STATUS_RANK
from tools.recon.vuln.candidate import Candidate

ENGINE_VERSION = "1.0"

_TITLES = {
    "open_redirect": "Open redirect",
    "ssrf": "Server-side request forgery",
    "xss": "Cross-site scripting",
}

_SUBTYPE_TITLES = {
    "html_injection": "HTML injection",
    "attribute": "Attribute-based cross-site scripting",
    "javascript": "JavaScript-context cross-site scripting",
    "dom": "DOM-based cross-site scripting",
    "stored": "Stored cross-site scripting",
    "blind": "Blind cross-site scripting",
    "url": "URL-based cross-site scripting",
    "csti": "Client-side template injection",
}

_REMEDIATION = {
    "open_redirect": (
        "Do not accept absolute or scheme-relative destinations. Resolve the "
        "target against a server-side allowlist of paths/hosts and ignore "
        "user-supplied hosts entirely."
    ),
    "ssrf": (
        "Allowlist outbound destinations, block link-local and metadata "
        "addresses at the resolver and egress layer, and require explicit "
        "confirmation before fetching user-supplied URLs."
    ),
    "xss": (
        "Encode output for the exact context (HTML, attribute, URL, script) "
        "and sanitise rich text with a maintained allowlist. Prefer safe DOM "
        "APIs (textContent) over innerHTML/document.write."
    ),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def finding_id(candidate: Candidate) -> str:
    digest = hashlib.sha1(
        "|".join(
            (
                candidate.category,
                candidate.host.lower(),
                candidate.path.lower(),
                candidate.param,
                candidate.subtype,
            )
        ).encode()
    )
    return digest.hexdigest()[:12]


def _title(candidate: Candidate) -> str:
    base = _SUBTYPE_TITLES.get(candidate.subtype) or _TITLES.get(
        candidate.category, "Finding"
    )
    param = candidate.param or "input"
    return f"{base} in '{param}' on {candidate.path}"


def _description(candidate: Candidate, status: str) -> str:
    param = candidate.param or "an input"
    confirmed = status == "CONFIRMED"
    rejected = status == "FALSE_POSITIVE"
    if candidate.category == "open_redirect":
        if confirmed:
            return (
                f"The '{param}' parameter redirects users to a destination "
                f"controlled by the request."
            )
        if rejected:
            return (
                f"The '{param}' parameter was tested and did not redirect to a "
                f"controlled destination."
            )
        return (
            f"The '{param}' parameter may allow redirecting users to a "
            f"destination controlled by the request."
        )
    if candidate.category == "ssrf":
        if rejected:
            return (
                f"The '{param}' parameter was tested and produced no evidence of "
                f"a server-side request."
            )
        return (
            f"The application may issue a server-side request to a URL supplied "
            f"through the '{param}' parameter."
        )
    if rejected:
        return (
            f"User input from '{param}' was tested and did not reach an "
            f"executable browser context."
        )
    return (
        f"User input from '{param}' may reach an executable browser context "
        f"without adequate encoding."
    )


def _technical(candidate: Candidate, decision: dict, evidence: list[dict]) -> str:
    parts = [str(decision.get("reasoning") or "").strip()]
    for item in evidence:
        detail = item.get("detail") or {}
        if item.get("kind") == "redirect" and detail.get("location"):
            parts.append(
                f"Redirect chain reached {detail.get('location')} "
                f"({len(detail.get('hops') or [])} hop(s))."
            )
        if item.get("kind") == "xss" and detail.get("context"):
            parts.append(
                f"Reflection context: {detail.get('context')}"
                + (" (executable)" if detail.get("executable") else " (not executable)")
                + "."
            )
        if item.get("kind") == "xss_browser":
            parts.append("Chromium execution evidence was collected.")
        if item.get("kind") == "ssrf" and detail.get("callback"):
            parts.append("Callback was sent through the parameter.")
    return " ".join(part for part in parts if part)[:1200]


def _reproduction(candidate: Candidate, evidence: list[dict]) -> list[str]:
    steps = []
    request = ""
    for item in evidence:
        detail = item.get("detail") or {}
        request = str(detail.get("request_url") or detail.get("url") or "")
        if request:
            break
    steps.append(f"Send a request to {candidate.url} with the '{candidate.param or 'input'}' value controlled by the tester.")
    if request:
        steps.append(f"Observed request: {request[:500]}")
    steps.append("Record the response status, Location header and reflected context.")
    if candidate.category == "open_redirect":
        steps.append("Confirm the redirect chain ends at the configured callback host.")
    elif candidate.category == "ssrf":
        steps.append("Confirm the callback listener received a request from the target's egress.")
    else:
        steps.append("Open the same request in a browser and confirm script execution.")
    return steps


def build_finding(
    candidate: Candidate,
    result: dict,
    decision: dict,
    evidence: list[dict],
    *,
    skill_version: str,
    model_meta: dict | None = None,
) -> dict:
    status = result["status"]
    now = _now()
    return {
        "id": finding_id(candidate),
        "type": candidate.category,
        "subtype": candidate.subtype,
        "title": _title(candidate),
        "url": candidate.url,
        "method": candidate.method,
        "param": candidate.param,
        "host": candidate.host,
        "status": status,
        "confidence": result["confidence"],
        "severity": result["severity"],
        "description": _description(candidate, status),
        "technical": _technical(candidate, decision, evidence),
        "detection": {
            "sources": candidate.sources,
            "signals": candidate.signals,
            "priority": candidate.priority,
        },
        "validation": {
            "performed": any(item.get("performed") for item in evidence),
            "confirmed": result["confirmed"],
            "evidence": evidence,
        },
        "evidence": [
            {
                "kind": item.get("kind"),
                "status": item.get("status"),
                "detail": item.get("detail") or {},
            }
            for item in evidence
        ],
        "reproduction": _reproduction(candidate, evidence),
        "false_positive_notes": str(decision.get("false_positive_notes") or ""),
        "remediation": _REMEDIATION.get(candidate.category, "Review the input handling."),
        "candidate_id": candidate.id,
        "skill_version": skill_version,
        "engine_version": ENGINE_VERSION,
        "model": model_meta or {"provider": "none", "model": "", "source": decision.get("_source", "deterministic")},
        "first_seen": now,
        "last_seen": now,
    }


def merge_findings(previous: list[dict], current: list[dict]) -> list[dict]:
    """Merge by ID; confirmed findings are never downgraded."""
    merged: dict[str, dict] = {}
    for item in previous or []:
        if isinstance(item, dict) and item.get("id"):
            merged[str(item["id"])] = item

    for item in current:
        key = str(item["id"])
        old = merged.get(key)
        if not old:
            merged[key] = item
            continue
        first_seen = old.get("first_seen") or item.get("first_seen")
        old_rank = STATUS_RANK.get(str(old.get("status")), 0)
        new_rank = STATUS_RANK.get(str(item.get("status")), 0)
        if str(old.get("status")) == "CONFIRMED" and str(item.get("status")) != "CONFIRMED":
            # Keep the stronger historical result, refresh the timestamp.
            old = dict(old)
            old["last_seen"] = item.get("last_seen", _now())
            old["first_seen"] = first_seen
            merged[key] = old
            continue
        if new_rank >= old_rank:
            item["first_seen"] = first_seen
            merged[key] = item
        else:
            old = dict(old)
            old["last_seen"] = item.get("last_seen", _now())
            merged[key] = old

    ordered = sorted(
        merged.values(),
        key=lambda f: (
            -STATUS_RANK.get(str(f.get("status")), 0),
            -int(f.get("confidence") or 0),
            str(f.get("url") or ""),
        ),
    )
    return ordered


def write_outputs(out_dir: Path, findings: list[dict], analysis: dict) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    findings_path = out_dir / "findings.json"
    markdown_path = out_dir / "findings.md"
    analysis_path = out_dir / "analysis.json"

    findings_path.write_text(
        json.dumps(findings, indent=2, sort_keys=True, default=str),
        encoding="utf-8",
    )
    analysis_path.write_text(
        json.dumps(analysis, indent=2, sort_keys=True, default=str),
        encoding="utf-8",
    )
    markdown_path.write_text(render_markdown(findings, analysis), encoding="utf-8")
    return {
        "findings": findings_path,
        "markdown": markdown_path,
        "analysis": analysis_path,
    }


def render_markdown(findings: list[dict], analysis: dict) -> str:
    lines = ["# Vulnerability analysis", ""]
    counts = analysis.get("counts") or {}
    if counts:
        summary = ", ".join(f"{key}={value}" for key, value in sorted(counts.items()))
        lines.append(f"**Findings:** {summary}")
        lines.append("")
    actionable = [
        f for f in findings
        if f.get("status") not in {"DISCOVERED", "FALSE_POSITIVE"}
    ]
    if not actionable:
        lines.append("No validated or potentially exploitable findings.")
        lines.append("")
    for finding in actionable:
        lines.append(f"## {finding.get('title')}")
        lines.append("")
        lines.append(
            f"- **Status:** {finding.get('status')}  "
            f"**Confidence:** {finding.get('confidence')}  "
            f"**Severity:** {finding.get('severity')}"
        )
        lines.append(f"- **URL:** {finding.get('url')} ({finding.get('method')})")
        lines.append(f"- **Parameter:** {finding.get('param') or '-'}")
        lines.append("")
        lines.append(str(finding.get("description") or ""))
        lines.append("")
        if finding.get("technical"):
            lines.append(f"**Technical:** {finding.get('technical')}")
            lines.append("")
        reproduction = finding.get("reproduction") or []
        if reproduction:
            lines.append("**Reproduction:**")
            lines.extend(f"{index}. {step}" for index, step in enumerate(reproduction, 1))
            lines.append("")
        if finding.get("false_positive_notes"):
            lines.append(f"**False-positive notes:** {finding.get('false_positive_notes')}")
            lines.append("")
        lines.append(f"**Remediation:** {finding.get('remediation')}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
