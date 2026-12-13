"""Deterministic decisions, evidence evaluation and confidence."""

from tools.recon.vuln.analyzer import (
    deterministic_decision,
    evaluate,
    merge_decisions,
    record_evidence,
    severity,
)
from tools.recon.vuln.candidate import Candidate


def _candidate(category="xss", subtype="reflected", param="q", priority=60):
    return Candidate(
        category=category,
        subtype=subtype,
        url=f"https://app.example.com/search?{param}=1",
        params=[param],
        sources=["finding"],
        priority=priority,
        signals={"probe_sent": True},
    )


def _redirect_evidence():
    return {
        "kind": "redirect",
        "performed": True,
        "confirmed": True,
        "status": 302,
        "detail": {
            "location": "https://callback.example/hit",
            "callback_hit": True,
            "hops": [{"status": 302, "location": "https://callback.example/hit"}],
        },
        "error": "",
    }


def test_record_evidence_maps_redirect_confirmation():
    record = {
        "category": "open_redirect",
        "confidence": "probe_sent",
        "evidence": "redirected to callback after 2 hop(s)",
        "probe": {"location": "https://cb.example/", "callback_hit": True},
    }
    item = record_evidence(record)
    assert item["confirmed"] is True
    assert item["detail"]["record_category"] == "open_redirect"


def test_record_evidence_ignores_static_noise():
    record = {
        "category": "xss_reflected",
        "confidence": "low",
        "evidence": "parameter name looks reflective",
        "probe": None,
    }
    assert record_evidence(record) is None


def test_confirmed_redirect_from_record():
    candidate = _candidate(category="open_redirect", subtype="parameter", param="next")
    evidence = [record_evidence({
        "category": "open_redirect",
        "confidence": "probe_sent",
        "evidence": "redirected to callback",
        "probe": {"location": "https://cb.example/", "callback_hit": True},
    })]
    result = evaluate(candidate, {"assessment": "likely"}, evidence)

    assert result["status"] == "CONFIRMED"
    assert result["confidence"] >= 80
    assert result["severity"] == "medium"


def test_ssrf_is_never_auto_confirmed():
    candidate = _candidate(category="ssrf", subtype="unknown", param="url")
    evidence = [{
        "kind": "ssrf",
        "performed": True,
        "confirmed": True,  # even if a tool claims it
        "status": 200,
        "detail": {"callback": "https://cb.example", "callback_reached_in_chain": True},
    }]
    result = evaluate(candidate, {"assessment": "likely"}, evidence)

    assert result["status"] == "POTENTIAL"
    assert result["severity"] == "medium"


def test_reflection_without_execution_is_potential():
    candidate = _candidate()
    evidence = [{
        "kind": "xss",
        "performed": True,
        "confirmed": False,
        "status": 200,
        "detail": {"reflection_confirmed": True, "context": "html_text"},
    }]
    result = evaluate(candidate, {"assessment": "likely"}, evidence)

    assert result["status"] == "POTENTIAL"
    assert 50 <= result["confidence"] <= 70


def test_no_evidence_is_discovered_with_capped_confidence():
    candidate = _candidate()
    result = evaluate(candidate, {"assessment": "unknown"}, [])

    assert result["status"] == "DISCOVERED"
    assert result["confidence"] <= 30
    assert result["severity"] == "info"


def test_tested_without_evidence_is_false_positive():
    candidate = _candidate()
    evidence = [{
        "kind": "xss",
        "performed": True,
        "confirmed": False,
        "status": 200,
        "detail": {"reflected": False},
    }]
    result = evaluate(candidate, {"assessment": "unlikely"}, evidence)

    assert result["status"] == "FALSE_POSITIVE"
    assert result["confidence"] <= 20


def test_blind_xss_requires_review():
    candidate = _candidate(subtype="blind", param="Referer")
    evidence = [{
        "kind": "record",
        "performed": True,
        "confirmed": False,
        "detail": {"record_category": "xss_blind"},
    }]
    result = evaluate(candidate, {"assessment": "unknown"}, evidence)

    assert result["status"] == "NEEDS_REVIEW"
    assert result["severity"] == "low"


def test_browser_execution_confirms_xss():
    candidate = _candidate()
    evidence = [{
        "kind": "xss_browser",
        "performed": True,
        "confirmed": True,
        "detail": {"executed": True, "evidence": "browser executed the payload"},
    }]
    result = evaluate(candidate, {"assessment": "likely"}, evidence)

    assert result["status"] == "CONFIRMED"
    assert result["severity"] == "medium"


def test_ai_only_evidence_is_capped():
    candidate = _candidate(priority=30)
    result = evaluate(
        candidate, {"assessment": "likely", "suggested_confidence": 99}, [], ai_used=True
    )
    assert result["confidence"] <= 45
    assert result["status"] == "DISCOVERED"


def test_deterministic_decision_suggests_safe_action():
    candidate = Candidate(
        category="open_redirect",
        url="https://app.example.com/login?next=/home",
        params=["next"],
        sources=["urls"],
        priority=60,
    )
    decision = deterministic_decision(candidate, has_callback=True)

    assert decision["assessment"] in {"likely", "unknown"}
    assert decision["next_actions"][0]["tool"] == "validate_redirect_candidate"


def test_deterministic_decision_respects_low_priority():
    candidate = Candidate(
        category="xss", url="https://app.example.com/s?q=1", params=["q"],
        sources=["urls"], priority=20,
    )
    decision = deterministic_decision(candidate, has_callback=True)
    assert decision["next_actions"] == []


def test_merge_prefers_stronger_assessment_and_keeps_actions():
    primary = {"assessment": "unlikely", "next_actions": [], "reasoning": "model"}
    fallback = {
        "assessment": "likely",
        "next_actions": [{"tool": "analyze_xss_context", "args": {}}],
        "reasoning": "rules",
        "signals_used": ["probe_sent"],
    }
    merged = merge_decisions(primary, fallback)

    assert merged["assessment"] == "likely"
    assert merged["next_actions"]
    assert "probe_sent" in merged["signals_used"]


def test_severity_is_independent_of_confidence():
    candidate = _candidate()
    assert severity(candidate, "CONFIRMED") == "medium"
    assert severity(candidate, "DISCOVERED") == "info"
    assert severity(candidate, "FALSE_POSITIVE") == "info"
