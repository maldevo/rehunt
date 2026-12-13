"""Framework, bundler and runtime-configuration metadata."""

import json

import pytest

import tools.web.javascript.metadata as metadata_mod


BUNDLE = r"""
var __webpack_require__ = function(){};
__REACT_DEVTOOLS_GLOBAL_HOOK__ = {};
const NEXT_PUBLIC_API_URL = "/api";
const API_BASE_URL = "https://api.example.com/v2";
process.env.STRIPE_MODE;
const config = { NEXT_PUBLIC_ANALYTICS_ID: "abc", VITE_FEATURE_CHAT: "1" };
window.__CONFIG__ = { API_URL: "/api", SENTRY_DSN: "https://x" };
const buildId = "8f3c9d2a";
const auth = {
  authority: "https://login.example.com",
  clientId: "public-client-id",
  redirectUri: "https://app.example.com/callback",
  apiKey: "sk_live_51H8xYzAbCdEfGhIjKlMnOpQrSt"
};
const dep = "node_modules/@apollo/client/index.js";
const FEATURE_NEW_UI = true;
"""

NEXT_BUNDLE = r"""
<script id="__NEXT_DATA__" type="application/json">{"buildId":"build-123","page":"/dashboard"}</script>
"""


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    base = tmp_path / "example.com" / "javascript"
    files = base / "files"
    files.mkdir(parents=True)
    (files / "app.js").write_text(BUNDLE, encoding="utf-8")
    (files / "next.js").write_text(NEXT_BUNDLE, encoding="utf-8")
    monkeypatch.setattr(
        metadata_mod,
        "get_scope_cache_dir",
        lambda scope, subdir=None: base,
    )
    return base


def test_frameworks_and_bundlers_are_detected(workspace):
    result = metadata_mod.JavascriptMetadata().run("example.com")
    assert result.success is True

    payload = json.loads((workspace / "frameworks.json").read_text(encoding="utf-8"))
    frameworks = {item["name"] for item in payload["frameworks"]}
    bundlers = {item["name"] for item in payload["bundlers"]}

    assert "React" in frameworks
    assert "Next.js" in frameworks
    assert "Webpack" in bundlers
    assert payload["total_files"] == 2


def test_runtime_configuration_and_env_keys(workspace):
    metadata_mod.JavascriptMetadata().run("example.com")
    payload = json.loads((workspace / "frameworks.json").read_text(encoding="utf-8"))

    assert "https://api.example.com/v2" in payload["base_urls"]
    assert "STRIPE_MODE" in payload["env"]["keys"]
    assert "NEXT_PUBLIC_ANALYTICS_ID" in payload["env"]["public_keys"]
    assert "API_URL" in payload["runtime_config_keys"]


def test_build_identifiers_and_next_data(workspace):
    metadata_mod.JavascriptMetadata().run("example.com")
    payload = json.loads((workspace / "frameworks.json").read_text(encoding="utf-8"))

    assert "8f3c9d2a" in payload["build"]["identifiers"]
    assert payload["build"]["next_build_id"] == "build-123"
    assert "/dashboard" in payload["next_pages"]


def test_auth_config_skips_credential_shaped_values(workspace):
    metadata_mod.JavascriptMetadata().run("example.com")
    payload = json.loads((workspace / "frameworks.json").read_text(encoding="utf-8"))

    assert payload["auth"]["authority"] == "https://login.example.com"
    assert payload["auth"]["redirectUri"] == "https://app.example.com/callback"
    assert "apiKey" not in payload["auth"]


def test_metadata_json_keeps_per_file_view(workspace):
    metadata_mod.JavascriptMetadata().run("example.com")
    payload = json.loads((workspace / "metadata.json").read_text(encoding="utf-8"))

    assert payload["detected_frameworks"]
    assert "app.js" in payload["files"]
    assert payload["files"]["app.js"]["sourcemap"] is None
