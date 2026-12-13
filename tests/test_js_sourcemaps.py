"""Source-map discovery, bounded fetching and source recovery."""

import base64
import json

import pytest

import core.http_client
import tools.web.javascript.sourcemaps as sourcemaps_mod


def _map(sources, contents):
    return json.dumps({
        "version": 3,
        "sources": sources,
        "sourcesContent": contents,
        "names": ["internalThing", "adminOnlyFlag"],
        "mappings": "",
    })


class _Response:
    def __init__(self, body: bytes, status: int = 200):
        self.content = body
        self.status_code = status


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    base = tmp_path / "example.com" / "javascript"
    files = base / "files"
    files.mkdir(parents=True)
    monkeypatch.setattr(
        sourcemaps_mod,
        "get_scope_cache_dir",
        lambda scope, subdir=None: base,
    )
    return base


def _manifest(base):
    (base / "manifest.json").write_text(
        json.dumps([
            {"url": "https://example.com/app.js", "file": "files/app.js"}
        ]),
        encoding="utf-8",
    )
    return base


def test_inline_base64_map_is_parsed_without_network(workspace, monkeypatch):
    raw = _map(
        ["src/api.ts"],
        ['export const base = "https://api.example.com/internal";\n'],
    )
    encoded = base64.b64encode(raw.encode()).decode()
    (workspace / "files" / "app.js").write_text(
        f'console.log(1);\n//# sourceMappingURL=data:application/json;base64,{encoded}\n',
        encoding="utf-8",
    )

    calls = []
    monkeypatch.setattr(
        core.http_client, "request", lambda *a, **k: calls.append(a) or _Response(b"")
    )

    result = sourcemaps_mod.JavascriptSourceMaps().run("example.com")

    payload = json.loads((workspace / "sourcemap_sources.json").read_text())
    assert result.success is True
    assert payload["total_maps"] == 1
    assert payload["sources_recovered"] == 1
    assert payload["maps"][0]["names_count"] == 2
    assert calls == []

    recovered = list((workspace / "files" / "sourcemaps").rglob("api.ts"))
    assert recovered and "internal" in recovered[0].read_text()


def test_external_reference_is_recorded_but_not_fetched_when_disabled(workspace):
    (workspace / "files" / "app.js").write_text(
        "console.log(1);\n//# sourceMappingURL=app.abc123.js.map\n",
        encoding="utf-8",
    )
    _manifest(workspace)

    sourcemaps_mod.JavascriptSourceMaps().run("example.com", fetch=False)

    maps = (workspace / "source_maps.txt").read_text(encoding="utf-8").splitlines()
    assert maps == ["https://example.com/app.abc123.js.map"]

    payload = json.loads((workspace / "sourcemap_sources.json").read_text())
    assert payload["fetch_enabled"] is False
    assert payload["maps"][0]["status"] == "not-fetched"


def test_in_scope_map_is_downloaded_and_recovered(workspace, monkeypatch):
    (workspace / "files" / "app.js").write_text(
        "console.log(1);\n//# sourceMappingURL=app.js.map\n",
        encoding="utf-8",
    )
    _manifest(workspace)
    body = _map(["src/secret.ts"], ['const key = "sk-should-befound";\n'])

    seen = []

    def fake_request(url, **kwargs):
        seen.append(url)
        return _Response(body.encode())

    monkeypatch.setattr(core.http_client, "request", fake_request)

    sourcemaps_mod.JavascriptSourceMaps().run("example.com", fetch=True)

    assert seen == ["https://example.com/app.js.map"]
    payload = json.loads((workspace / "sourcemap_sources.json").read_text())
    assert payload["maps_downloaded"] == 1
    assert payload["sources_recovered"] == 1
    assert list((workspace / "files" / "sourcemaps").rglob("secret.ts"))


def test_out_of_scope_map_is_never_requested(workspace, monkeypatch):
    (workspace / "files" / "app.js").write_text(
        "//# sourceMappingURL=https://cdn.evil.test/app.js.map\n", encoding="utf-8"
    )
    _manifest(workspace)

    calls = []
    monkeypatch.setattr(
        core.http_client, "request", lambda *a, **k: calls.append(a) or _Response(b"")
    )

    sourcemaps_mod.JavascriptSourceMaps().run("example.com", fetch=True)

    payload = json.loads((workspace / "sourcemap_sources.json").read_text())
    assert calls == []
    assert payload["maps"][0]["status"] == "out-of-scope"


def test_already_downloaded_map_is_reused(workspace, monkeypatch):
    (workspace / "files" / "app.js").write_text(
        "//# sourceMappingURL=app.js.map\n", encoding="utf-8"
    )
    (workspace / "files" / "app.js.map").write_text(
        _map(["src/cached.ts"], ["export const cached = true;\n"]), encoding="utf-8"
    )
    (workspace / "manifest.json").write_text(
        json.dumps([
            {"url": "https://example.com/app.js", "file": "files/app.js"},
            {"url": "https://example.com/app.js.map", "file": "files/app.js.map"},
        ]),
        encoding="utf-8",
    )

    calls = []
    monkeypatch.setattr(
        core.http_client, "request", lambda *a, **k: calls.append(a) or _Response(b"")
    )

    sourcemaps_mod.JavascriptSourceMaps().run("example.com", fetch=True)

    payload = json.loads((workspace / "sourcemap_sources.json").read_text())
    assert calls == []
    assert payload["maps_downloaded"] == 0
    assert payload["sources_recovered"] == 1


def test_oversized_map_is_rejected(workspace, monkeypatch):
    (workspace / "files" / "app.js").write_text(
        "//# sourceMappingURL=big.js.map\n", encoding="utf-8"
    )
    _manifest(workspace)
    monkeypatch.setenv("REHUNT_JS_SOURCEMAP_MAX_MB", "0")

    monkeypatch.setattr(
        core.http_client, "request", lambda *a, **k: _Response(b"x" * 2048)
    )

    sourcemaps_mod.JavascriptSourceMaps().run("example.com", fetch=True)

    payload = json.loads((workspace / "sourcemap_sources.json").read_text())
    assert payload["maps"][0]["status"].startswith("too-large")
    assert payload["sources_recovered"] == 0
