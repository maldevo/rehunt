"""Security indicators derived from JS text, endpoints and routes."""

import json

import pytest

import tools.web.javascript.indicators as indicators_mod


BUNDLE = r"""
if (user.isAdmin) { showPanel(); }
localStorage.setItem("access_token", token);
document.cookie = "session=" + value;
const body = new FormData();
const decoded = atob(payload);
window.addEventListener("message", handler);
const q = "{ __schema { types { name } } }";
const client = { "Access-Control-Allow-Origin": "*" };
"""


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    base = tmp_path / "example.com" / "javascript"
    files = base / "files"
    files.mkdir(parents=True)
    (files / "app.js").write_text(BUNDLE, encoding="utf-8")

    (base / "endpoints.json").write_text(
        json.dumps({
            "endpoints": [
                {
                    "endpoint": "https://example.com/api/users/{id}",
                    "method": "GET",
                    "auth": True,
                    "noise": False,
                    "parameters": [],
                    "source": "https://example.com/app.js",
                    "line": 10,
                    "confidence": "high",
                },
                {
                    "endpoint": "https://example.com/api/fetch",
                    "method": "POST",
                    "auth": False,
                    "noise": False,
                    "parameters": ["url"],
                    "source": "https://example.com/app.js",
                    "line": 11,
                    "confidence": "high",
                },
                {
                    "endpoint": "https://example.com/api/login",
                    "method": "GET",
                    "auth": False,
                    "noise": False,
                    "parameters": ["next"],
                    "source": "https://example.com/app.js",
                    "line": 12,
                    "confidence": "high",
                },
                {
                    "endpoint": "https://www.google-analytics.com/collect?url=x",
                    "method": "GET",
                    "auth": False,
                    "noise": True,
                    "parameters": ["url"],
                    "source": "https://example.com/app.js",
                    "line": 13,
                    "confidence": "low",
                },
            ]
        }),
        encoding="utf-8",
    )
    (base / "routes.json").write_text(
        json.dumps({
            "routes": [
                {"route": "/admin/panel", "category": "admin", "confidence": "high",
                 "source": "https://example.com/app.js", "line": 2},
                {"route": "/upload", "category": "upload", "confidence": "medium",
                 "source": "https://example.com/app.js", "line": 3},
                {"route": "/about", "category": "other", "confidence": "high",
                 "source": "https://example.com/app.js", "line": 4},
            ]
        }),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        indicators_mod,
        "get_scope_cache_dir",
        lambda scope, subdir=None: base,
    )
    return base


def _ids(base):
    payload = json.loads((base / "security_indicators.json").read_text(encoding="utf-8"))
    return payload, {item["id"] for item in payload["indicators"]}


def test_text_rules_fire(workspace):
    result = indicators_mod.JavascriptIndicators().run("example.com")
    assert result.success is True

    payload, ids = _ids(workspace)

    assert "client_side_authz" in ids
    assert "insecure_token_storage" in ids
    assert "cookie_assignment" in ids
    assert "file_upload" in ids
    assert "dynamic_code_execution" in ids
    assert "postmessage_listener" in ids
    assert "graphql_introspection" in ids
    assert "cors_configuration" in ids
    assert payload["summary"]["by_severity"]


def test_endpoint_rules_cover_idor_ssrf_and_redirects(workspace):
    indicators_mod.JavascriptIndicators().run("example.com")
    _, ids = _ids(workspace)

    assert "idor_candidate" in ids
    assert "ssrf_parameter" in ids
    assert "open_redirect_parameter" in ids
    assert "authenticated_endpoint" in ids


def test_noise_endpoints_are_ignored(workspace):
    indicators_mod.JavascriptIndicators().run("example.com")
    payload, _ = _ids(workspace)

    evidence = [item["evidence"] for item in payload["indicators"]]
    assert not any("google-analytics" in line for line in evidence)


def test_route_rules_only_flag_sensitive_categories(workspace):
    indicators_mod.JavascriptIndicators().run("example.com")
    _, ids = _ids(workspace)

    assert "route_admin" in ids
    assert "route_upload" in ids
    assert "route_other" not in ids


def test_indicators_keep_source_and_line(workspace):
    indicators_mod.JavascriptIndicators().run("example.com")
    payload, _ = _ids(workspace)

    item = next(i for i in payload["indicators"] if i["id"] == "client_side_authz")
    assert item["source"].endswith("app.js")
    assert item["line"] >= 1
    assert item["evidence"]
