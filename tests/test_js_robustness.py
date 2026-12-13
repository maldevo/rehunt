"""Robustness: minified bundles, malformed JavaScript and oversized files."""

import json

import pytest

import tools.web.javascript.endpoints as endpoints_mod
import tools.web.javascript.indicators as indicators_mod
import tools.web.javascript.routes as routes_mod
import tools.web.javascript.secrets as secrets_mod


MINIFIED = (
    '!function(){"use strict";var t="/api/v1/session";'
    'fetch(t).then(function(t){return t.json()});'
    'axios.post("/api/v1/login",{user:u});'
    'var r=[{path:"/admin/settings"},{path:"/login"}];'
    'localStorage.setItem("refresh_token",n)}();'
)


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    base = tmp_path / "example.com" / "javascript"
    files = base / "files"
    files.mkdir(parents=True)
    (files / "bundle.min.js").write_text(MINIFIED, encoding="utf-8")
    # Unbalanced braces, an unterminated string and a stray regex-like token.
    (files / "broken.js").write_text(
        'function broken(){ fetch("/api/broken"; var x = "unterminated\n'
        '}}} ))) //# sourceMappingURL=\n',
        encoding="utf-8",
    )
    for module in (endpoints_mod, routes_mod, indicators_mod, secrets_mod):
        monkeypatch.setattr(
            module, "get_scope_cache_dir", lambda scope, subdir=None, b=base: b
        )
    return base


def test_minified_bundle_is_extracted(workspace):
    result = endpoints_mod.JavascriptEndpoints().run("example.com")
    assert result.success is True

    payload = json.loads((workspace / "endpoints.json").read_text())
    methods = {(item["method"], item["endpoint"]) for item in payload["endpoints"]}

    assert ("POST", "/api/v1/login") in methods
    assert ("GET", "/api/broken") in methods


def test_malformed_source_does_not_abort_any_tool(workspace):
    assert routes_mod.JavascriptRoutes().run("example.com").success is True
    assert indicators_mod.JavascriptIndicators().run("example.com").success is True
    assert secrets_mod.JavascriptSecrets().run("example.com", gitleaks=False).success is True

    routes = json.loads((workspace / "routes.json").read_text())
    assert any(item["route"] == "/admin/settings" for item in routes["routes"])


def test_oversized_files_are_skipped_not_fatal(workspace, monkeypatch):
    monkeypatch.setenv("REHUNT_JS_MAX_FILE_MB", "0")

    result = endpoints_mod.JavascriptEndpoints().run("example.com")

    assert result.success is True
    payload = json.loads((workspace / "endpoints.json").read_text())
    assert payload["summary"]["files_scanned"] == 0
    assert payload["endpoints"] == []
