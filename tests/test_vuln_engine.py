"""End-to-end engine tests with a fake AI provider (no network)."""

import json

import pytest

from config.vulns import VulnConfig
from core.ai.client import AIDisabled, AIInvalidResponse, AIResult
from tools.recon.vuln import engine as engine_mod
from tools.recon.vuln import validator
from tools.recon.vuln.findings import merge_findings
from tools.recon.vuln.validator import Evidence


class FakeProvider:
    name = "fake"

    def __init__(self, decision=None, error=None):
        self.decision = decision
        self.error = error
        self.calls = 0

    def complete_json(self, system, user, *, schema, timeout=None):
        self.calls += 1
        if self.error:
            raise self.error
        data = dict(self.decision or {})
        return AIResult(
            data=data,
            raw=json.dumps(data),
            provider="fake",
            model="fake-model",
            attempts=1,
            duration_ms=1,
        )


DECISION = {
    "category": "xss",
    "subtype": "reflected",
    "assessment": "likely",
    "reasoning": "The parameter is reflected without encoding.",
    "signals_used": ["raw_reflection"],
    "next_actions": [],
    "false_positive_notes": "",
    "suggested_confidence": 90,
}


@pytest.fixture(autouse=True)
def _ai_env(monkeypatch):
    monkeypatch.setenv("REHUNT_AI_PROVIDER", "ollama")
    monkeypatch.setenv("REHUNT_AI_MODEL", "fake-model")
    monkeypatch.setenv("REHUNT_AI_CACHE", "1")
    monkeypatch.setenv("REHUNT_VULN_CANDIDATE_LIMIT", "50")


def _findings():
    return [{
        "category": "xss_reflected",
        "url": "https://app.example.com/search?q=1",
        "param": "q",
        "confidence": "probe_sent",
        "evidence": "parameter reflected unencoded (HTTP 200)",
        "test_type": "dynamic",
        "probe": {"request_url": "https://app.example.com/search?q=%3Cb%3E"},
    }]


def test_ai_decision_enriches_but_never_confirms(tmp_path, monkeypatch):
    provider = FakeProvider(DECISION)
    monkeypatch.setattr(engine_mod, "build_provider", lambda _config: provider)

    result = engine_mod.analyze(
        "example.com",
        ["https://app.example.com/search?q=1"],
        _findings(),
        VulnConfig(),
        timeout=2,
        out_dir=tmp_path,
    )

    assert provider.calls == 1
    finding = result.findings[0]
    assert finding["status"] == "POTENTIAL"
    assert finding["confidence"] <= 70
    assert finding["model"]["source"] == "model"
    assert "reflected" in finding["technical"].lower()


def test_cache_prevents_duplicate_model_calls(tmp_path, monkeypatch):
    provider = FakeProvider(DECISION)
    monkeypatch.setattr(engine_mod, "build_provider", lambda _config: provider)

    first = engine_mod.analyze(
        "example.com", ["https://app.example.com/search?q=1"], _findings(),
        VulnConfig(), timeout=2, out_dir=tmp_path,
    )
    second = engine_mod.analyze(
        "example.com", ["https://app.example.com/search?q=1"], _findings(),
        VulnConfig(), timeout=2, out_dir=tmp_path,
    )

    assert first.summary["usage"]["ai_requests"] == 1
    assert second.summary["usage"]["ai_requests"] == 0
    assert second.summary["usage"]["ai_cache_hits"] >= 1
    assert provider.calls == 1


def test_model_unavailable_falls_back(tmp_path, monkeypatch):
    provider = FakeProvider(error=AIDisabled("no model"))
    monkeypatch.setattr(engine_mod, "build_provider", lambda _config: provider)

    result = engine_mod.analyze(
        "example.com", ["https://app.example.com/search?q=1"], _findings(),
        VulnConfig(), timeout=2, out_dir=tmp_path,
    )

    assert result.summary["usage"]["ai_fallbacks"] == 1
    assert result.findings[0]["model"]["source"] == "deterministic"
    assert result.findings[0]["status"] == "POTENTIAL"


def test_invalid_model_response_falls_back(tmp_path, monkeypatch):
    provider = FakeProvider(error=AIInvalidResponse("bad json"))
    monkeypatch.setattr(engine_mod, "build_provider", lambda _config: provider)

    result = engine_mod.analyze(
        "example.com", ["https://app.example.com/search?q=1"], _findings(),
        VulnConfig(), timeout=2, out_dir=tmp_path,
    )

    assert result.summary["usage"]["ai_errors"] == 1
    assert result.findings


def test_ai_actions_are_executed_through_the_registry(tmp_path, monkeypatch):
    decision = dict(DECISION)
    decision["next_actions"] = [
        {"tool": "analyze_xss_context",
         "args": {"url": "https://app.example.com/search?q=1", "param": "q"}}
    ]
    provider = FakeProvider(decision)
    monkeypatch.setattr(engine_mod, "build_provider", lambda _config: provider)

    captured = {}

    def fake_reflection(url, param, timeout=10, proxy=None):
        captured["param"] = param
        return Evidence(
            kind="xss",
            performed=True,
            status=200,
            detail={"reflection_confirmed": True, "context": "html_text"},
        )

    monkeypatch.setattr(validator, "analyze_reflection", fake_reflection)

    result = engine_mod.analyze(
        "example.com", ["https://app.example.com/search?q=1"], _findings(),
        VulnConfig(), timeout=2, out_dir=tmp_path,
    )

    assert result.summary["usage"]["actions_run"] == 1
    assert captured["param"] == "q"
    assert result.findings[0]["status"] == "POTENTIAL"


def test_malformed_action_args_do_not_break_the_run(tmp_path, monkeypatch):
    decision = dict(DECISION)
    decision["next_actions"] = [
        {"tool": "validate_redirect_candidate",
         "args": {"url": "https://app.example.com/search?q=1"}}
    ]
    provider = FakeProvider(decision)
    monkeypatch.setattr(engine_mod, "build_provider", lambda _config: provider)

    result = engine_mod.analyze(
        "example.com", ["https://app.example.com/search?q=1"], _findings(),
        VulnConfig(), timeout=2, out_dir=tmp_path,
    )

    assert result.summary["usage"]["actions_failed"] == 1
    assert result.findings


def test_disabled_analysis_is_a_noop(tmp_path):
    result = engine_mod.analyze(
        "example.com", ["https://app.example.com/s?q=1"], [], VulnConfig(),
        timeout=2, out_dir=tmp_path, enabled=False,
    )
    assert result.summary == {"enabled": False}
    assert result.findings == []


def test_findings_are_merged_and_confirmed_is_never_downgraded():
    previous = [{
        "id": "abc123",
        "status": "CONFIRMED",
        "confidence": 90,
        "first_seen": "2026-01-01T00:00:00+00:00",
        "url": "https://app.example.com/",
    }]
    current = [{
        "id": "abc123",
        "status": "DISCOVERED",
        "confidence": 20,
        "first_seen": "2026-02-01T00:00:00+00:00",
        "last_seen": "2026-02-01T00:00:00+00:00",
        "url": "https://app.example.com/",
    }]

    merged = merge_findings(previous, current)

    assert merged[0]["status"] == "CONFIRMED"
    assert merged[0]["first_seen"] == "2026-01-01T00:00:00+00:00"


def test_repeated_runs_keep_first_seen(tmp_path, monkeypatch):
    provider = FakeProvider(DECISION)
    monkeypatch.setattr(engine_mod, "build_provider", lambda _config: provider)

    first = engine_mod.analyze(
        "example.com", ["https://app.example.com/search?q=1"], _findings(),
        VulnConfig(), timeout=2, out_dir=tmp_path,
    )
    first_seen = first.findings[0]["first_seen"]
    second = engine_mod.analyze(
        "example.com", ["https://app.example.com/search?q=1"], _findings(),
        VulnConfig(), timeout=2, out_dir=tmp_path,
    )

    assert second.findings[0]["first_seen"] == first_seen
    assert len(second.findings) == len(first.findings)


def test_artifacts_are_written(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_mod, "build_provider", lambda _c: FakeProvider(DECISION))
    engine_mod.analyze(
        "example.com", ["https://app.example.com/search?q=1"], _findings(),
        VulnConfig(), timeout=2, out_dir=tmp_path,
    )

    assert (tmp_path / "findings.json").exists()
    assert (tmp_path / "findings.md").exists()
    assert (tmp_path / "analysis.json").exists()
    payload = json.loads((tmp_path / "findings.json").read_text())
    assert payload[0]["status"] in {"POTENTIAL", "CONFIRMED", "NEEDS_REVIEW"}


def test_stored_xss_is_not_auto_confirmed(tmp_path):
    findings = [{
        "category": "xss_reflected",
        "url": "https://app.example.com/posts",
        "param": "comment",
        "confidence": "probe_sent",
        "evidence": "parameter reflected unencoded",
        "test_type": "dynamic",
    }]
    result = engine_mod.analyze(
        "example.com", ["https://app.example.com/posts?comment=1"], findings,
        VulnConfig(), timeout=2, out_dir=tmp_path,
    )
    assert all(f["status"] != "CONFIRMED" for f in result.findings)


def test_category_toggle_limits_analysis(monkeypatch, tmp_path):
    monkeypatch.setenv("REHUNT_VULN_CATEGORIES", "ssrf")
    findings = [
        {"category": "open_redirect", "url": "https://app.example.com/go?next=x",
         "param": "next", "confidence": "probe_sent", "evidence": "redirected",
         "test_type": "dynamic", "probe": {"location": "https://cb.example/"}},
        {"category": "ssrf", "url": "https://app.example.com/f?url=x",
         "param": "url", "confidence": "probe_sent", "evidence": "probe sent",
         "test_type": "dynamic", "probe": {}},
        {"category": "xss_reflected", "url": "https://app.example.com/s?q=1",
         "param": "q", "confidence": "probe_sent", "evidence": "reflected",
         "test_type": "dynamic", "probe": {}},
    ]
    monkeypatch.setattr(engine_mod, "build_provider", lambda _c: FakeProvider(DECISION))

    result = engine_mod.analyze(
        "example.com", [], findings, VulnConfig(), timeout=2, out_dir=tmp_path,
    )

    assert result.findings
    assert {f["type"] for f in result.findings} == {"ssrf"}


def test_validation_concurrency_is_configurable(monkeypatch, tmp_path):
    monkeypatch.setenv("REHUNT_VALIDATION_CONCURRENCY", "3")
    decision = dict(DECISION)
    decision["next_actions"] = [
        {"tool": "analyze_xss_context", "args": {}}
    ]
    monkeypatch.setattr(engine_mod, "build_provider", lambda _c: FakeProvider(decision))
    monkeypatch.setattr(
        validator, "analyze_reflection",
        lambda *a, **k: Evidence(kind="xss", performed=True,
                                 detail={"reflection_confirmed": True}),
    )
    findings = [
        {"category": "xss_reflected", "url": f"https://app.example.com/s{i}?q=1",
         "param": "q", "confidence": "probe_sent", "evidence": "reflected",
         "test_type": "dynamic", "probe": {}}
        for i in range(4)
    ]

    result = engine_mod.analyze(
        "example.com", [], findings, VulnConfig(), timeout=2, out_dir=tmp_path,
    )

    assert result.summary["usage"]["actions_run"] == 4
    assert result.summary["usage"]["actions_failed"] == 0
