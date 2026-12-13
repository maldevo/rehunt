"""End-to-end wiring of the JavaScript analysis role."""

import base64
import json

import pytest

import config.config as config
import roles.recon.javascript_analysis as role_mod
from tools.base import ToolResult


BUNDLE = r"""
const routes = [{ path: "/admin/users" }, { path: "/login" }];
axios.post("/api/users", { name: "x" });
fetch("/api/items");
const key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEFGH";
localStorage.setItem("access_token", token);
"""


class _Memory:
    def __init__(self):
        self.data = {}

    def set(self, section, key, value):
        self.data[(section, key)] = value


class _FakeAI:
    name = "js_ai_analysis"

    def run(self, scope, intel):
        return ToolResult(
            tool=self.name,
            success=True,
            command="ai",
            runtime=0,
            data={"risk_score": 7, "key_findings": []},
        )


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CACHE_DIR", tmp_path)
    scope = "example.com"
    files = tmp_path / scope / "javascript" / "files"
    files.mkdir(parents=True)

    source_map = {
        "version": 3,
        "sources": ["src/internal.ts"],
        "sourcesContent": [
            'export const x = "/internal/debug";\n'
            'const k = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";\n'
        ],
        "names": [],
        "mappings": "",
    }
    encoded = base64.b64encode(json.dumps(source_map).encode()).decode()
    (files / "app.js").write_text(
        BUNDLE + f"//# sourceMappingURL=data:application/json;base64,{encoded}\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(role_mod, "JavascriptAI", _FakeAI)
    monkeypatch.setattr(role_mod, "_llm_ready", lambda timeout=2.0: (True, ""))
    monkeypatch.setenv("REHUNT_JS_AI", "1")
    monkeypatch.setenv("REHUNT_LLM_MODEL", "fake-model")
    return tmp_path / scope / "javascript"


def test_analysis_role_produces_full_artifact_set(workspace):
    memory = _Memory()
    result = role_mod.JavascriptAnalysisRole().run("example.com", memory)

    assert result["summary"]["files_scanned"] == 2
    assert (workspace / "js_summary.json").exists()
    assert (workspace / "endpoints.json").exists()
    assert (workspace / "routes.json").exists()
    assert (workspace / "security_indicators.json").exists()
    assert (workspace / "sourcemap_sources.json").exists()
    assert (workspace / "secrets.json").exists()

    summary = json.loads((workspace / "js_summary.json").read_text())
    assert summary["endpoints"] >= 2
    assert summary["routes"] == 2
    assert summary["hidden_routes"] == 1
    assert summary["sourcemaps"]["sources_recovered"] == 1
    assert summary["secrets"]["total"] == 2
    assert summary["risk"] == 7

    assert ("analysis", "javascript") in memory.data


def test_recovered_sources_are_scanned_for_secrets(workspace):
    role_mod.JavascriptAnalysisRole().run("example.com", _Memory())

    records = json.loads((workspace / "secrets.json").read_text())["findings"]
    labels = {item["file"] for item in records}

    assert any(label.startswith("files/") and "internal.ts" in label for label in labels), labels
    assert not any(label.startswith("/") for label in labels)


def test_recovered_sources_feed_endpoint_and_route_extraction(workspace):
    role_mod.JavascriptAnalysisRole().run("example.com", _Memory())

    endpoints = (workspace / "endpoints.txt").read_text(encoding="utf-8")
    routes = (workspace / "routes.txt").read_text(encoding="utf-8")

    assert "/api/users" in endpoints
    assert "/admin/users" in routes


def test_summary_markdown_lists_masked_secrets_only(workspace):
    role_mod.JavascriptAnalysisRole().run("example.com", _Memory())

    markdown = (workspace / "js_summary.md").read_text(encoding="utf-8")

    assert "sk-proj-AbCd" not in markdown
    assert "ghp_abcdefghijklmnopqrstuvwxyz" not in markdown
    assert "sk-pro" in markdown
