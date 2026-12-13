import json
from pathlib import Path

import pytest

from roles.recon.wordlists import TargetWordlistRole
from tools.recon.wordlist import (
    _looks_like_path,
    corpus_urls,
    extract_from_text,
    extract_from_urls,
    extract_script_urls,
    split_tokens,
)

HTML = """
<html><body>
  <a href="/admin/login">Login</a>
  <script src="/static/app.js?v=3"></script>
  <form action="/api/v2/users" method="post"></form>
  <div id="dashboard-panel" class="search-form results"></div>
  <a href="https://outside.example.org/evil">x</a>
  <a href="mailto:test@example.com">mail</a>
</body></html>
"""


def test_extract_from_text_finds_paths_and_urls():
    words, urls = extract_from_text(HTML, "https://example.com/", "example.com")

    assert "admin" in words
    assert "admin/login" in words
    assert "api/v2/users" in words
    # Static asset: keep the directory, not the filename.
    assert "static" in words
    assert "static/app.js" not in words
    # Site vocabulary from ids/classes is intentionally not harvested: it is
    # mostly CSS framework noise rather than routes.
    assert "dashboard-panel" not in words
    assert "search-form" not in words

    assert "https://example.com/admin/login" in urls
    assert "https://example.com/api/v2/users" in urls
    # Off-site and non-HTTP schemes are ignored.
    assert not any("outside.example.org" in url for url in urls)
    assert not any("mailto" in url for url in urls)


def test_extract_from_text_survives_malformed_bracket_host():
    """A bad IPv6/IPvFuture literal must not abort the wordlist stage."""
    html = """
    <a href="http://[v1.invalid]/x">bad</a>
    <a href="/safe/path">ok</a>
    """
    words, urls = extract_from_text(html, "https://example.com/", "example.com")

    assert "safe/path" in words
    assert any(url.endswith("/safe/path") for url in urls)


def test_extract_from_urls_respects_scope():
    words = extract_from_urls(
        [
            "https://example.com/app/billing?x=1",
            "https://api.example.com/v1/health",
            "https://evil.example.org/nope",
            "ftp://example.com/file",
        ],
        "example.com",
    )
    assert "app/billing" in words
    assert "v1/health" in words
    assert "nope" not in words


def test_looks_like_path_rejects_prose_and_js_noise():
    assert _looks_like_path("admin/login")
    assert _looks_like_path("login")
    assert _looks_like_path("forgot_password")
    assert not _looks_like_path("this is a sentence")
    assert not _looks_like_path("<div>")
    assert not _looks_like_path("use strict")
    assert not _looks_like_path("null")
    assert not _looks_like_path("mailto:x@y.z")
    assert not _looks_like_path("AB")
    assert not _looks_like_path("sha384-qTYlQcqFIyHX2MO9ch1HanU8itlqOXM")
    assert not _looks_like_path("application/x-shockwave-flash")
    assert not _looks_like_path("string/number")
    assert not _looks_like_path("mm/dd/yy")
    assert not _looks_like_path("..")


def test_corpus_urls_deduplicates_origins():
    urls = corpus_urls(
        [
            "https://example.com/",
            "https://example.com/path",
            "https://api.example.com/",
        ]
    )
    assert urls == [
        "https://example.com/",
        "https://example.com/robots.txt",
        "https://example.com/sitemap.xml",
        "https://api.example.com/",
        "https://api.example.com/robots.txt",
        "https://api.example.com/sitemap.xml",
    ]


def test_target_wordlist_role_builds_outputs(tmp_path, monkeypatch):
    cache = tmp_path / "cache"

    def fake_cache_dir(scope, subdir=None):
        path = cache / scope / (subdir or "")
        path.mkdir(parents=True, exist_ok=True)
        return path

    monkeypatch.setattr("roles.base.get_scope_cache_dir", fake_cache_dir)
    monkeypatch.setattr("roles.recon.wordlists.get_scope_cache_dir", fake_cache_dir)

    live_dir = fake_cache_dir("example.com", "live")
    (live_dir / "live.txt").write_text("https://example.com/\n")

    def fake_fetch(url, timeout=15, limit_bytes=2_000_000):
        if url.endswith("robots.txt"):
            return "User-agent: *\nDisallow: /private-admin\n"
        if url.endswith("sitemap.xml"):
            return "<urlset><url><loc>https://example.com/shop/item</loc></url></urlset>"
        if url.endswith("/"):
            return '<a href="/contact-us">x</a>'
        return ""

    monkeypatch.setattr("roles.recon.wordlists._fetch", fake_fetch)

    role = TargetWordlistRole()
    role.profile = {
        "workers": 2,
        "wordlist_limit": 50,
        "wordlist_fetch": 5,
        "wordlist_timeout": 5,
    }
    role.update_recon_memory = lambda *args, **kwargs: None

    words = role.run("example.com", memory=None)

    wordlist = fake_cache_dir("example.com", "wordlists") / "target.txt"
    paths = fake_cache_dir("example.com", "wordlists") / "paths.txt"
    summary = fake_cache_dir("example.com", "wordlists") / "words.json"

    assert wordlist.exists()
    lines = wordlist.read_text().splitlines()
    assert set(words) == set(lines)
    assert "contact-us" in lines
    assert "private-admin" in lines
    assert "shop/item" in lines
    assert "example.com" not in lines

    stored_paths = set(paths.read_text().splitlines())
    assert "https://example.com/contact-us" in stored_paths
    assert "https://example.com/shop/item" in stored_paths
    assert all("example.com" in url for url in stored_paths)
    assert summary.exists()
    assert role.effective_status() == "ok"


def test_extract_script_urls_stays_in_scope():
    html = """
    <script src="/static/app.js"></script>
    <script src="https://cdn.example.org/lib.js"></script>
    <script src="https://api.example.com/v2/bundle.js"></script>
    <script src="data:text/javascript,void(0)"></script>
    """
    scripts = extract_script_urls(html, "https://example.com/", "example.com")
    assert scripts == [
        "https://example.com/static/app.js",
        "https://api.example.com/v2/bundle.js",
    ]


def test_template_literals_become_route_patterns():
    js = 'fetch(`/api/${userId}/orders`)'
    words, _urls = extract_from_text(js, "https://example.com/", "example.com")
    assert "api/var/orders" in words


def test_split_tokens_handles_camel_snake_kebab():
    assert split_tokens("userProfile") == ["user", "profile"]
    assert split_tokens("forgot_password") == ["forgot", "password"]
    assert split_tokens("billing-history") == ["billing", "history"]



def test_corpus_urls_limits_origins():
    urls = corpus_urls(
        [
            "https://one.example.com/",
            "https://two.example.com/",
            "https://three.example.com/",
        ],
        limit_origins=2,
    )
    assert [url for url in urls if url.endswith("/")] == [
        "https://one.example.com/",
        "https://two.example.com/",
    ]




def _role_fixture(tmp_path, monkeypatch, live_lines, files=None):
    cache = tmp_path / "cache"

    def fake_cache_dir(scope, subdir=None):
        path = cache / scope / (subdir or "")
        path.mkdir(parents=True, exist_ok=True)
        return path

    monkeypatch.setattr("roles.base.get_scope_cache_dir", fake_cache_dir)
    monkeypatch.setattr("roles.recon.wordlists.get_scope_cache_dir", fake_cache_dir)

    (fake_cache_dir("example.com", "live") / "live.txt").write_text(
        "\n".join(live_lines) + "\n"
    )
    for relative, content in (files or {}).items():
        target = fake_cache_dir("example.com", relative.split("/", 1)[0]) / relative.split("/", 1)[1]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    def fake_fetch(url, timeout=15, limit_bytes=2_000_000):
        if url.endswith("robots.txt"):
            return "User-agent: *\nDisallow: /private-admin\n"
        if url.endswith("sitemap.xml"):
            return "<urlset><url><loc>https://example.com/shop/item</loc></url></urlset>"
        if url.rstrip("/").endswith("example.com"):
            return '<a href="/contact-us">x</a>'
        return ""

    monkeypatch.setattr("roles.recon.wordlists._fetch", fake_fetch)
    return fake_cache_dir


def test_role_writes_ranked_intel_outputs(tmp_path, monkeypatch):
    cache_dir = _role_fixture(
        tmp_path, monkeypatch, ["https://example.com/"],
        files={"javascript/files/abc123_example.com_app.js": 'fetch("/api/v1/orders")'},
    )

    role = TargetWordlistRole()
    role.profile = {
        "workers": 2,
        "wordlist_intel_limit": 500,
        "wordlist_fetch": 5,
        "wordlist_timeout": 5,
        "wordlist_request_budget": 20,
    }
    role.update_recon_memory = lambda *args, **kwargs: None

    words = role.run("example.com", memory=None)
    out = cache_dir("example.com", "wordlists")

    assert "api/v1/orders" in words
    assert "contact-us" in words
    assert "private-admin" in words
    # Ranked output is deterministic and starts with the strongest evidence.
    lines = (out / "target.txt").read_text().splitlines()
    assert lines == words
    assert lines[0] == "contact-us"
    assert "api/v1/orders" in lines[:3]
    assert (out / "priority.txt").exists()
    assert (out / "intel.json").exists()

    intel = json.loads((out / "intel.json").read_text())
    assert intel["stats"]["by_kind"]["observed"] >= 1
    assert any(c["path"] == "api/v1/orders" for c in intel["candidates"])
    assert intel["candidates"][0]["score"] >= intel["candidates"][-1]["score"]


def test_role_marks_partial_when_candidate_cap_is_hit(tmp_path, monkeypatch):
    urls = "\n".join(f"https://example.com/app/section-{index}/detail" for index in range(40))
    cache_dir = _role_fixture(
        tmp_path, monkeypatch, ["https://example.com/"],
        files={"passive/urls.txt": urls},
    )

    role = TargetWordlistRole()
    role.profile = {
        "workers": 2,
        "wordlist_intel_limit": 5,
        "wordlist_fetch": 5,
        "wordlist_timeout": 5,
        "wordlist_request_budget": 20,
    }
    role.update_recon_memory = lambda *args, **kwargs: None

    words = role.run("example.com", memory=None)

    assert len(words) == 5
    assert role.effective_status() == "partial"
    assert "capped" in role.status_reason


def test_role_recovers_js_origin_from_downloaded_filename(tmp_path, monkeypatch):
    cache_dir = _role_fixture(
        tmp_path, monkeypatch, ["https://api.example.com/"],
        files={"javascript/files/deadbeef_api.example.com_main.js": 'fetch("/internal/metrics")'},
    )

    role = TargetWordlistRole()
    role.profile = {
        "workers": 2,
        "wordlist_intel_limit": 100,
        "wordlist_fetch": 2,
        "wordlist_timeout": 5,
        "wordlist_request_budget": 10,
    }
    role.update_recon_memory = lambda *args, **kwargs: None

    words = role.run("example.com", memory=None)

    assert "internal/metrics" in words
    intel = json.loads((cache_dir("example.com", "wordlists") / "intel.json").read_text())
    entry = next(c for c in intel["candidates"] if c["path"] == "internal/metrics")
    assert any("api.example.com" in item for item in entry["evidence"])
