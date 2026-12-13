"""Allowlisted tool registry: schemas, scope, rate limits and audit."""

import json

import pytest

from config.vulns import VulnConfig
from tools.recon.vuln.actions import (
    ACTIONS,
    ActionContext,
    ActionError,
    ActionRegistry,
    tool_manifest,
)
from tools.recon.vuln.validator import Evidence


@pytest.fixture()
def ctx(tmp_path):
    return ActionContext(
        scope="example.com",
        config=VulnConfig(openredirect="https://cb.example", ssrf="https://cb.example"),
        timeout=2,
        proxy="socks5h://127.0.0.1:9050",
        out_dir=tmp_path,
        per_host_limit=1,
    )


def test_unknown_tool_is_rejected(ctx):
    registry = ActionRegistry(ctx)
    with pytest.raises(ActionError, match="unknown tool"):
        registry.run("run_shell", {"cmd": "id"}, category="xss")


def test_tool_is_restricted_to_its_category(ctx):
    registry = ActionRegistry(ctx)
    with pytest.raises(ActionError, match="not available for category"):
        registry.run(
            "validate_redirect_candidate",
            {"url": "https://app.example.com/a?next=x", "param": "next"},
            category="xss",
        )


def test_missing_argument_is_rejected(ctx):
    registry = ActionRegistry(ctx)
    with pytest.raises(ActionError, match="invalid arguments"):
        registry.run("analyze_endpoint", {}, category="xss")


def test_extra_argument_is_rejected(ctx):
    registry = ActionRegistry(ctx)
    with pytest.raises(ActionError, match="invalid arguments"):
        registry.run(
            "analyze_endpoint",
            {"url": "https://app.example.com/", "command": "id"},
            category="xss",
        )


def test_out_of_scope_url_is_rejected(ctx):
    registry = ActionRegistry(ctx)
    with pytest.raises(ActionError, match="outside scope"):
        registry.run(
            "inspect_http_response", {"url": "https://evil.example.org/"}, category="xss"
        )


def test_internal_destination_is_rejected(ctx):
    registry = ActionRegistry(ctx)
    with pytest.raises(ActionError, match="internal/metadata"):
        registry.run(
            "inspect_http_response",
            {"url": "http://169.254.169.254/latest/meta-data/"},
            category="xss",
        )


def test_non_http_scheme_is_rejected(ctx):
    registry = ActionRegistry(ctx)
    with pytest.raises(ActionError, match="http"):
        registry.run("inspect_http_response", {"url": "file:///etc/passwd"}, category="xss")


def test_rate_limit_per_host(ctx):
    registry = ActionRegistry(ctx)
    for _ in range(4):
        registry.run(
            "inspect_http_response",
            {"url": "https://app.example.com/"},
            category="xss",
        )
    with pytest.raises(ActionError, match="rate limit"):
        registry.run(
            "inspect_http_response",
            {"url": "https://app.example.com/"},
            category="xss",
        )


def test_audit_log_redacts_callbacks(ctx, monkeypatch):
    from tools.recon.vuln import validator

    monkeypatch.setattr(
        validator, "inspect_http", lambda *a, **k: Evidence(kind="http", performed=True)
    )
    registry = ActionRegistry(ctx)
    registry.run(
        "inspect_http_response",
        {"url": "https://app.example.com/go?next=https://cb.example"},
        category="xss",
    )

    audit = (ctx.out_dir / "analysis-audit.jsonl").read_text().splitlines()
    payload = json.loads(audit[-1])
    assert payload["tool"] == "inspect_http_response"
    assert "cb.example" not in json.dumps(payload["args"])
    assert "[CALLBACK]" in json.dumps(payload["args"])


def test_proxy_is_forwarded_to_validators(ctx, monkeypatch):
    from tools.recon.vuln import validator

    captured = {}

    def fake_inspect(url, timeout=10, proxy=None):
        captured["proxy"] = proxy
        return Evidence(kind="http", performed=True)

    monkeypatch.setattr(validator, "inspect_http", fake_inspect)
    registry = ActionRegistry(ctx)
    registry.run("analyze_endpoint", {"url": "https://app.example.com/"}, category="xss")

    assert captured["proxy"] == "socks5h://127.0.0.1:9050"


def test_save_finding_does_not_persist(ctx):
    registry = ActionRegistry(ctx)
    out = registry.run(
        "save_finding",
        {"finding": {"category": "xss", "url": "https://app.example.com/"}},
        category="xss",
    )
    assert out["accepted"] is True
    assert not (ctx.out_dir / "findings.json").exists()


def test_tool_manifest_filters_by_category():
    xss = {item["name"] for item in tool_manifest("xss")}
    redirect = {item["name"] for item in tool_manifest("open_redirect")}

    assert "analyze_xss_context" in xss
    assert "validate_redirect_candidate" in redirect
    assert "validate_redirect_candidate" not in xss


def test_every_action_has_a_schema_and_description():
    for name, spec in ACTIONS.items():
        assert spec.description
        assert spec.input_schema.get("type") == "object"
        assert spec.output_schema.get("type") == "object"
        assert name == spec.name
