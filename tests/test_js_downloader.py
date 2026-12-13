import json

import requests

import core.connectivity as connectivity
import tools.web.javascript.downloader as downloader_module
from tools.web.javascript.downloader import JavascriptDownloader


def test_dead_host_is_attempted_once_and_skipped(tmp_path, monkeypatch):
    scope_dir = tmp_path / "example.com"
    scope_dir.mkdir()
    (scope_dir / "javascript.txt").write_text(
        "http://dead.example/a.js\n"
        "http://dead.example/b.js\n"
        "http://dead.example/c.js\n"
    )

    monkeypatch.setattr(
        downloader_module,
        "get_scope_cache_dir",
        lambda scope, subdir=None: scope_dir,
    )
    monkeypatch.setattr(connectivity, "probe", lambda force=False: True)

    calls = []

    def fail(*args, **kwargs):
        calls.append(args[0])
        raise requests.exceptions.ConnectionError(
            "HTTPConnectionPool(host='dead.example', port=80): "
            "Max retries exceeded (Connection refused)"
        )

    monkeypatch.setattr(downloader_module.http_client, "request", fail)

    result = JavascriptDownloader().run(
        "example.com", thread_count=1, timeout=1, retries=2
    )

    assert result.success is True
    assert result.data == []
    # One connection attempt, then the host is remembered and skipped.
    assert calls == ["http://dead.example/a.js"]


class _Resp:
    def __init__(self, body: bytes, status: int = 200):
        self.content = body
        self.status_code = status
        self.headers = {"Content-Type": "application/javascript"}


def test_failed_urls_and_orphan_files_are_recorded(tmp_path, monkeypatch):
    scope_dir = tmp_path / "example.com"
    (scope_dir / "files").mkdir(parents=True)
    (scope_dir / "javascript.txt").write_text(
        "https://example.com/app.js\n"
        "https://example.com/missing.js\n"
    )
    # A file on disk that no manifest entry claims (renamed chunk / interrupted run).
    (scope_dir / "files" / "stale.chunk.js").write_text("var stale=1;", encoding="utf-8")

    monkeypatch.setattr(
        downloader_module,
        "get_scope_cache_dir",
        lambda scope, subdir=None: scope_dir,
    )
    monkeypatch.setenv("REHUNT_JS_FOLLOW_IMPORTS", "0")

    def fake_request(url, **kwargs):
        if url.endswith("missing.js"):
            return _Resp(b"not found", status=404)
        return _Resp(b"var ok = 1;", status=200)

    monkeypatch.setattr(downloader_module.http_client, "request", fake_request)

    result = JavascriptDownloader().run(
        "example.com", thread_count=1, timeout=1, retries=0
    )

    assert result.success is True
    errors = json.loads((scope_dir / "download-errors.json").read_text(encoding="utf-8"))
    assert errors["total"] == 1
    assert errors["errors"][0]["url"] == "https://example.com/missing.js"
    assert errors["errors"][0]["status"] == 404

    orphans = (scope_dir / "orphaned_files.txt").read_text(encoding="utf-8").splitlines()
    assert orphans == ["files/stale.chunk.js"]


def test_final_4xx_is_not_retried_but_5xx_is(tmp_path, monkeypatch):
    scope_dir = tmp_path / "example.com"
    scope_dir.mkdir()
    (scope_dir / "javascript.txt").write_text(
        "https://example.com/gone.js\n"
        "https://example.com/busy.js\n"
    )

    monkeypatch.setattr(
        downloader_module,
        "get_scope_cache_dir",
        lambda scope, subdir=None: scope_dir,
    )
    monkeypatch.setenv("REHUNT_JS_FOLLOW_IMPORTS", "0")

    calls: list[str] = []

    def fake_request(url, **kwargs):
        calls.append(url)
        if url.endswith("gone.js"):
            return _Resp(b"gone", status=404)
        return _Resp(b"busy", status=503)

    monkeypatch.setattr(downloader_module.http_client, "request", fake_request)

    JavascriptDownloader().run(
        "example.com", thread_count=1, timeout=1, retries=2
    )

    assert calls.count("https://example.com/gone.js") == 1
    assert calls.count("https://example.com/busy.js") == 3
