from __future__ import annotations

import html
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

import roles.recon.hunt as role_module
from config.vulns import VulnConfig
from core.fingerprint import stage_fingerprint
from roles.recon.hunt import HuntVulnsRole
from tools.recon.hunt import (
    URL_RE,
    analyze_url,
    begin_probe_trace,
    end_probe_trace,
    html_injection_payload,
    fetch,
    inject_param,
    is_internal_target,
    is_unsafe_path,
    record_probe,
    probe_html_injection,
    probe_open_redirect,
    probe_referer,
    probe_reflection,
)


# ══════════════════════════════════════════════════════════════════════════════
# Static pattern tests
# ══════════════════════════════════════════════════════════════════════════════

def test_url_regex_matches_absolute_url():
    match = URL_RE.match("https://www.example.com/a/b?c=d")
    assert match is not None
    assert match.group(0).startswith("https://www.example.com/a/b")


def test_url_regex_rejects_plain_slug():
    assert URL_RE.match("not-a-url/some/path") is None
    assert URL_RE.match("example.com/foo") is None


def test_auth_required_is_not_a_block():
    """CalDAV/API endpoints answer 401; that must not stop the whole host."""
    from tools.recon.hunt import BLOCKED_STATUS

    assert 401 not in BLOCKED_STATUS
    assert {403, 429} <= BLOCKED_STATUS


def test_generic_search_params_are_not_redirect_sinks():
    """``q``/``u``/``page`` are search inputs, not navigation targets."""
    from tools.recon.hunt import REDIRECT_PARAMS

    assert "redirect_uri" in REDIRECT_PARAMS
    assert "next" in REDIRECT_PARAMS
    for name in ("q", "r", "u", "l", "page", "view", "ref", "from", "to"):
        assert name not in REDIRECT_PARAMS


def test_xss_payload_matches_parameter_context():
    from tools.recon.browser_test import xss_payload

    normal = xss_payload("q", "MARKER")
    assert "svg/onload" in normal and "javascript:" not in normal

    redirect = xss_payload("redirect", "MARKER")
    assert redirect.startswith("javascript:alert(")


def test_ssrf_absolute_url_param():
    findings = analyze_url("https://app.example.com/fetch?url=https://evil.example/x")
    assert any(f["category"] == "ssrf" and f["param"] == "url" for f in findings)
    assert all(f["test_type"] == "static" for f in findings)


def test_ssrf_internal_target_param():
    findings = analyze_url("https://app.example.com/go?next=169.254.169.254")
    assert any(f["category"] == "ssrf" and f["param"] == "next" for f in findings)


def test_open_redirect_scheme_relative():
    findings = analyze_url("https://app.example.com/login?next=//evil.tld/path")
    assert any(f["category"] == "open_redirect" and f["param"] == "next" for f in findings)


def test_open_redirect_absolute_url():
    findings = analyze_url("https://app.example.com/login?return=https://evil.tld/")
    assert any(f["category"] == "open_redirect" and f["param"] == "return" for f in findings)


def test_plain_number_param_is_not_a_finding():
    assert analyze_url("https://app.example.com/list?page=2") == []


def test_html_injection_payload_uses_exact_callback():
    payload = html_injection_payload("https://oob.example/cb?a=1&b=2")
    assert payload.startswith('<meta http-equiv="refresh" content="0;url=')
    assert "https://oob.example/cb?a=1&amp;b=2" in payload


def test_internal_target_boundaries():
    assert is_internal_target("http://127.0.0.1:8080/admin")
    assert is_internal_target("file:///etc/passwd")
    assert is_internal_target("http://169.254.169.254/latest/meta-data/")
    assert not is_internal_target("http://110.1.2.3/")  # not RFC1918
    assert not is_internal_target("http://notlocalhost.example/")


def test_blank_parameter_is_ignored():
    assert analyze_url("https://app.example.com/fetch?url=") == []


def test_unsafe_paths_are_skipped():
    assert is_unsafe_path("https://app.example.com/logout?next=https://evil.tld")
    assert is_unsafe_path("https://app.example.com/account/delete?next=/x")
    assert not is_unsafe_path("https://app.example.com/search?q=x")


# ══════════════════════════════════════════════════════════════════════════════
# Local HTTP fixture for active probes
# ══════════════════════════════════════════════════════════════════════════════

class _Handler(BaseHTTPRequestHandler):
    requests: list[dict] = []

    def do_GET(self):  # noqa: N802 (stdlib naming)
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        self.__class__.requests.append(
            {
                "path": parts.path,
                "query": query,
                "headers": {k.lower(): v for k, v in self.headers.items()},
            }
        )

        body = ""
        if parts.path == "/raw":
            body = query.get("q", [""])[0]
        elif parts.path == "/escaped":
            body = html.escape(query.get("q", [""])[0])
        elif parts.path == "/ref":
            body = "ok"
        elif parts.path == "/openredir":
            self.send_response(302)
            self.send_header("Location", query.get("next", ["/"])[0])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        elif parts.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/steal")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        payload = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):  # keep pytest output clean
        pass


@pytest.fixture()
def server():
    _Handler.requests = []
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_port}"
    try:
        yield base
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_reflection_canary_raw_echo_is_flagged(server):
    finding, reason = probe_reflection(f"{server}/raw?q=test", "q", timeout=3)
    assert reason is None
    assert finding is not None
    assert finding["category"] == "xss_reflected"
    assert finding["confidence"] == "medium"


def test_reflection_canary_escaped_echo_is_not_flagged(server):
    finding, reason = probe_reflection(f"{server}/escaped?q=test", "q", timeout=3)
    assert finding is None
    assert reason is None


def test_html_injection_meta_refresh_reflection_is_medium(server):
    config = VulnConfig(openredirect="https://oob.example/cb")
    finding, reason = probe_html_injection(
        f"{server}/raw?q=test", "q", config, timeout=3
    )
    assert reason is None
    assert finding is not None
    assert finding["category"] == "html_injection"
    assert finding["confidence"] == "medium"
    assert finding["probe"]["callback"] == "https://oob.example/cb"


def test_html_injection_is_skipped_without_a_callback(server):
    finding, reason = probe_html_injection(
        f"{server}/raw?q=test", "q", VulnConfig(), timeout=3
    )
    assert finding is None
    assert reason is None


def test_referer_probe_uses_configured_link_exactly(server):
    config = VulnConfig(bxss="https://oob.example/base")
    finding, reason = probe_referer(f"{server}/ref", config, timeout=3)

    assert reason is None
    assert finding is not None
    assert finding["category"] == "xss_blind"
    assert finding["confidence"] == "probe_sent"
    assert finding["probe"]["callback"] == "https://oob.example/base"
    assert finding["probe"]["final_url"] == f"{server}/ref"
    assert finding["probe"]["redirects"][0]["status"] == 200

    request = _Handler.requests[-1]
    assert request["headers"]["referer"] == "https://oob.example/base"
    assert "cookie" not in request["headers"]


def test_referer_probe_disabled_without_config(server):
    finding, reason = probe_referer(f"{server}/ref", VulnConfig(), timeout=3)
    assert finding is None
    assert reason is None
    assert _Handler.requests == []


def test_probe_does_not_follow_redirects(server):
    status, body = fetch(f"{server}/redirect", timeout=3)
    assert status == 302
    assert body == ""
    assert [r["path"] for r in _Handler.requests] == ["/redirect"]


def test_fetch_chain_follows_to_the_end(server):
    from tools.recon.hunt import fetch_chain

    status, final_url, hops, _body = fetch_chain(f"{server}/redirect", timeout=3)
    assert status == 200
    assert final_url == f"{server}/steal"
    assert [hop["status"] for hop in hops] == [302, 200]
    assert [r["path"] for r in _Handler.requests] == ["/redirect", "/steal"]


def test_out_of_scope_parameter_value_is_never_probed(server):
    """
    The probe always targets the in-scope URL; the parameter value is data and
    is never fetched or visited.
    """
    from tools.recon.hunt import probe_ssrf

    config = VulnConfig(ssrf="https://oob.example/base")
    url = f"{server}/ref?url=https://evil.invalid/steal"
    finding, reason = probe_ssrf(url, "url", config, timeout=3)

    assert reason is None
    assert finding is not None
    assert finding["confidence"] == "probe_sent"
    # Only one request, and it went to the in-scope server.
    assert len(_Handler.requests) == 1
    assert _Handler.requests[0]["path"] == "/ref"
    assert "evil.invalid" not in _Handler.requests[0]["headers"].get("host", "")


# ══════════════════════════════════════════════════════════════════════════════
# Role merge / status behaviour (no network)
# ══════════════════════════════════════════════════════════════════════════════

def _role(tmp_path, monkeypatch) -> HuntVulnsRole:
    role = HuntVulnsRole()
    role.profile = {"hunt_targets": 10, "hunt_timeout": 2, "hunt_probe": False}
    monkeypatch.setattr(role, "create_directory", lambda scope, subdir=None: tmp_path)
    monkeypatch.setattr(
        role_module, "get_scope_cache_dir",
        lambda scope, subdir: tmp_path / "missing" / subdir,
    )
    return role


def test_merge_is_idempotent_and_keeps_probe_sent(tmp_path, monkeypatch):
    role = _role(tmp_path, monkeypatch)
    key = ("ssrf", "https://app.example.com/fetch?url=x", "url")
    existing = {
        key: {
            "category": "ssrf",
            "url": key[1],
            "param": "url",
            "confidence": "probe_sent",
            "evidence": "callback probe sent",
            "first_seen": "2026-01-01T00:00:00Z",
            "probe": {"token": "abc", "callback": "https://oob.example/abc"},
        }
    }
    new = [
        {
            "category": "ssrf",
            "url": key[1],
            "param": "url",
            "confidence": "high",
            "evidence": "parameter value is an absolute URL",
        }
    ]

    first = role._merge(existing, new)
    second = role._merge(first, new)

    assert first == second
    assert second[key]["confidence"] == "probe_sent"
    assert second[key]["probe"]["token"] == "abc"


def test_fresh_probe_replaces_token_and_keeps_first_seen(tmp_path, monkeypatch):
    role = _role(tmp_path, monkeypatch)
    key = ("ssrf", "https://app.example.com/fetch?url=x", "url")
    existing = {
        key: {
            "category": "ssrf",
            "url": key[1],
            "param": "url",
            "confidence": "probe_sent",
            "evidence": "old probe",
            "first_seen": "2026-01-01T00:00:00Z",
            "probe": {"token": "old", "callback": "https://oob.example/old"},
        }
    }
    fresh = dict(existing[key])
    fresh.update(
        {
            "confidence": "probe_sent",
            "evidence": "new probe",
            "first_seen": "2026-02-02T00:00:00Z",
            "probe": {"token": "new", "callback": "https://oob.example/new"},
        }
    )

    merged = role._merge(existing, [fresh])
    assert merged[key]["probe"]["token"] == "new"
    assert merged[key]["first_seen"] == "2026-01-01T00:00:00Z"


def test_gather_urls_strips_legacy_markers(tmp_path, monkeypatch):
    """Status suffixes in old cache files must not become candidate URLs."""
    role = HuntVulnsRole()
    browser = tmp_path / "browser"
    browser.mkdir()
    (browser / "browser.txt").write_text(
        "https://a.example.com/page?x=1 [rendered]\n"
        "https://a.example.com/page?x=1 -> status=200\n"
        "https://b.example.com/ [rendered]\n"
    )
    monkeypatch.setattr(
        role_module,
        "get_scope_cache_dir",
        lambda scope, subdir: tmp_path / subdir,
    )

    urls = role._gather_urls("example.com")

    assert sorted(urls) == ["https://a.example.com/page?x=1", "https://b.example.com/"]


def test_load_existing_drops_non_url_records(tmp_path):
    import json

    role = HuntVulnsRole()
    path = tmp_path / "hunt.json"
    path.write_text(
        json.dumps(
            [
                {
                    "category": "ssrf",
                    "url": "https://a.example.com/x [rendered]",
                    "param": "url",
                    "confidence": "high",
                },
                {
                    "category": "ssrf",
                    "url": "not a url",
                    "param": "url",
                    "confidence": "high",
                },
                {
                    "category": "xss_reflected",
                    "url": "https://a.example.com/y",
                    "param": "q",
                    "confidence": "high",
                },
            ]
        )
    )

    records = role._load_existing(path)

    assert ("ssrf", "https://a.example.com/x", "url") in records
    assert ("xss_reflected", "https://a.example.com/y", "q") in records
    assert len(records) == 2


def test_callback_config_changes_fingerprint(monkeypatch):
    role = HuntVulnsRole()
    profile = {"name": "fast", "workers": 8, "rate": 25}

    monkeypatch.setattr(
        role_module, "load_vuln_config",
        lambda scope: VulnConfig(ssrf="https://one.example/oob"),
    )
    first = stage_fingerprint(role, "example.com", profile)

    monkeypatch.setattr(
        role_module, "load_vuln_config",
        lambda scope: VulnConfig(ssrf="https://two.example/oob"),
    )
    second = stage_fingerprint(role, "example.com", profile)

    assert first != second


def test_stage_is_skipped_without_inputs(tmp_path, monkeypatch):
    role = _role(tmp_path, monkeypatch)
    monkeypatch.setattr(role, "_gather_urls", lambda scope: [])
    monkeypatch.setattr(role_module, "load_vuln_config", lambda scope: VulnConfig())

    lines = role.run("example.com", memory=_FakeMemory())
    assert lines == []
    assert role.status == "skipped"


def test_stage_is_empty_when_nothing_matches(tmp_path, monkeypatch):
    role = _role(tmp_path, monkeypatch)
    monkeypatch.setattr(
        role, "_gather_urls", lambda scope: ["https://app.example.com/list?page=2"]
    )
    monkeypatch.setattr(role_module, "load_vuln_config", lambda scope: VulnConfig())

    lines = role.run("example.com", memory=_FakeMemory())
    assert lines == []
    assert role.status == "empty"


def test_stage_reports_findings_and_unique_upserts(tmp_path, monkeypatch):
    role = _role(tmp_path, monkeypatch)
    monkeypatch.setattr(
        role, "_gather_urls",
        lambda scope: [
            "https://app.example.com/fetch?url=https://evil.example/x",
            "https://app.example.com/login?next=169.254.169.254",
        ],
    )
    monkeypatch.setattr(role_module, "load_vuln_config", lambda scope: VulnConfig())

    lines = role.run("example.com", memory=_FakeMemory())

    assert role.status == "ok"
    assert lines
    keys = [key for _, key, _ in role.extra_upserts]
    assert len(keys) == len(set(keys))
    assert any(key.startswith("ssrf|") for key in keys)
    assert (tmp_path / "hunt-static.txt").exists()
    assert (tmp_path / "hunt-dynamic.txt").exists()


class _FakeMemory:
    def add(self, section, key, values):
        return None


def test_all_matching_params_are_probed_beyond_target_cap(tmp_path, monkeypatch):
    role = _role(tmp_path, monkeypatch)
    role.profile = {
        "hunt_targets": 1,
        "hunt_timeout": 2,
        "hunt_probe": True,
    }
    urls = [
        f"https://host{i}.example.com/fetch?url=https://evil.example/{i}"
        for i in range(12)
    ]
    monkeypatch.setattr(role, "_gather_urls", lambda scope: urls)
    monkeypatch.setattr(
        role_module,
        "load_vuln_config",
        lambda scope: VulnConfig(ssrf="https://oob.example/cb"),
    )
    ssrf_calls: list[tuple[str, str]] = []

    def fake_ssrf(url, name, config, timeout=10, proxy=None):
        ssrf_calls.append((url, name))
        return None, None

    monkeypatch.setattr(role_module, "probe_ssrf", fake_ssrf)
    monkeypatch.setattr(role_module, "probe_reflection", lambda *a, **k: (None, None))
    monkeypatch.setattr(role_module, "probe_open_redirect", lambda *a, **k: (None, None))

    role.run("example.com", memory=_FakeMemory())

    assert len(ssrf_calls) == 12  # potential_targets=1 no longer caps probing


def test_per_host_probe_cap_is_enforced(tmp_path, monkeypatch):
    monkeypatch.setenv("REHUNT_HUNT_PER_HOST", "10")
    role = _role(tmp_path, monkeypatch)
    role.profile = {
        "hunt_targets": 100,
        "hunt_timeout": 2,
        "hunt_probe": True,
    }
    urls = [
        f"https://same.example.com/fetch{i}?url=https://evil.example/{i}"
        for i in range(25)
    ]
    monkeypatch.setattr(role, "_gather_urls", lambda scope: urls)
    monkeypatch.setattr(
        role_module,
        "load_vuln_config",
        lambda scope: VulnConfig(ssrf="https://oob.example/cb"),
    )
    calls = []

    def fake_ssrf(*args, **kwargs):
        calls.append(args)
        return None, None

    monkeypatch.setattr(role_module, "probe_ssrf", fake_ssrf)
    monkeypatch.setattr(role_module, "probe_reflection", lambda *a, **k: (None, None))
    monkeypatch.setattr(role_module, "probe_open_redirect", lambda *a, **k: (None, None))

    role.run("example.com", memory=_FakeMemory())

    from config.config import env_get

    cap = int(env_get("HUNT_PER_HOST", "10") or 10)
    assert len(calls) == cap


def test_open_redirect_callback_probe_detects_callback_redirect(server):
    config = VulnConfig(openredirect="https://oob.example/base")
    finding, reason = probe_open_redirect(
        f"{server}/openredir?next=/x", "next", config, timeout=3
    )

    assert reason is None
    assert finding is not None
    assert finding["category"] == "open_redirect"
    assert finding["confidence"] == "high"
    assert finding["test_type"] == "dynamic"
    assert "token" not in finding["probe"]
    assert finding["probe"]["callback"] == "https://oob.example/base"
    assert finding["probe"]["location"] == "https://oob.example/base"
    # The chain is followed through the callback (no early "stop"), so the
    # configured listener can record the hit.
    assert all(hop.get("stop") != "callback" for hop in finding["probe"]["redirects"])
    assert finding["probe"]["redirects"][-1]["url"].startswith("https://oob.example/base")
    assert "callback_hit" in finding["probe"]


def test_open_redirect_probe_ignores_internal_redirect(server):
    config = VulnConfig(openredirect="https://oob.example/base")
    finding, reason = probe_open_redirect(
        f"{server}/redirect?next=/x", "next", config, timeout=3
    )

    assert reason is None
    assert finding is None


# ══════════════════════════════════════════════════════════════════════════════
# Block recovery: IP blocks retry via proxy/AWS, everything else skips the host
# ══════════════════════════════════════════════════════════════════════════════

def test_blocked_host_retries_through_configured_proxy(tmp_path, monkeypatch):
    from config.network import NetworkConfig

    monkeypatch.setenv("REHUNT_HUNT_PER_HOST", "10")
    monkeypatch.setenv("REHUNT_HUNT_BLOCK_SLEEP", "0")
    monkeypatch.setattr(NetworkConfig, "proxy", "http://proxy.example:8080")
    monkeypatch.setattr(role_module, "fetch_once", lambda *a, **k: (200, "", ""))

    role = _role(tmp_path, monkeypatch)
    role.profile = {
        "hunt_targets": 10,
        "hunt_timeout": 2,
        "hunt_probe": True,
    }
    urls = [f"https://same.example.com/fetch{i}?url=https://evil.example" for i in range(2)]
    monkeypatch.setattr(role, "_gather_urls", lambda scope: urls)
    monkeypatch.setattr(
        role_module,
        "load_vuln_config",
        lambda scope: VulnConfig(ssrf="https://oob.example/cb"),
    )
    monkeypatch.setattr(role_module, "probe_reflection", lambda *a, **k: (None, None))
    monkeypatch.setattr(role_module, "probe_open_redirect", lambda *a, **k: (None, None))

    seen: list[str | None] = []

    def fake_ssrf(url, name, config, timeout=10, proxy=None):
        seen.append(proxy)
        return (None, "blocked (403)") if proxy is None else (None, None)

    monkeypatch.setattr(role_module, "probe_ssrf", fake_ssrf)
    role.run("example.com", memory=_FakeMemory())

    # First URL: direct attempt, then retry through the proxy.  The second URL
    # already uses the recovered egress and is never skipped.
    assert seen == [None, "http://proxy.example:8080", "http://proxy.example:8080"]


def test_blocked_host_without_egress_is_skipped(tmp_path, monkeypatch):
    from config.network import NetworkConfig
    from core import rotate

    monkeypatch.setenv("REHUNT_HUNT_PER_HOST", "10")
    monkeypatch.setenv("REHUNT_HUNT_BLOCK_SLEEP", "0")
    monkeypatch.setattr(NetworkConfig, "proxy", None)
    monkeypatch.setattr(
        rotate, "get_manager",
        lambda: type("M", (), {"mode": "off", "available": lambda self: False})(),
    )

    role = _role(tmp_path, monkeypatch)
    role.profile = {
        "hunt_targets": 10,
        "hunt_timeout": 2,
        "hunt_probe": True,
    }
    urls = [
        f"https://same.example.com/fetch{i}?url=https://evil.example"
        for i in range(role_module._ENDPOINT_BLOCK_LIMIT + 1)
    ]
    monkeypatch.setattr(role, "_gather_urls", lambda scope: urls)
    monkeypatch.setattr(
        role_module,
        "load_vuln_config",
        lambda scope: VulnConfig(ssrf="https://oob.example/cb"),
    )
    monkeypatch.setattr(role_module, "probe_reflection", lambda *a, **k: (None, None))
    monkeypatch.setattr(role_module, "probe_open_redirect", lambda *a, **k: (None, None))

    calls: list[tuple] = []

    def fake_ssrf(*args, **kwargs):
        calls.append(args)
        return None, "blocked (403)"

    monkeypatch.setattr(role_module, "probe_ssrf", fake_ssrf)
    role.run("example.com", memory=_FakeMemory())

    # 403 is path-specific: only after _ENDPOINT_BLOCK_LIMIT refusals does the
    # host get skipped, so the last URL is never probed.
    assert len(calls) == role_module._ENDPOINT_BLOCK_LIMIT


# ══════════════════════════════════════════════════════════════════════════════
# Redirect-chain mining
# ══════════════════════════════════════════════════════════════════════════════

def test_chain_urls_mines_parameterized_hops_and_final_url():
    from tools.recon.hunt import chain_urls

    mined = "https://app.example.com/login.php?success_redirect_url=%2Fcp%2F"
    up = "https://app.example.com/login_up.php?success_redirect_url=%2Fcp%2F"
    record = {
        "probe": {
            "final_url": up,
            "redirects": [
                {
                    "url": "https://app.example.com/modules/x/",
                    "status": 303,
                    "location": mined,
                },
                {"url": mined, "status": 303, "location": up},
                {"url": up, "status": 200, "location": ""},
            ],
        }
    }

    urls = chain_urls(record)

    assert mined in urls
    assert up in urls
    # Only parameterized URLs are worth mining.
    assert all("?" in url for url in urls)
    # Plain redirect targets without parameters are not added twice.
    assert len(urls) == len(set(urls))


def test_chain_urls_ignores_non_probe_records():
    from tools.recon.hunt import chain_urls

    assert chain_urls({"category": "ssrf", "url": "https://x/?url=a"}) == []
    assert chain_urls({"probe": {"callback": "https://oob.example"}}) == []


def test_open_redirect_payloads_cover_validator_bypasses():
    from tools.recon.hunt import (
        MAX_REDIRECT_PAYLOADS,
        open_redirect_payloads,
    )

    payloads = open_redirect_payloads(
        "https://rehunt-open.example.net", "https://app.example.com/login"
    )

    assert payloads[0] == "https://rehunt-open.example.net"
    assert "//rehunt-open.example.net/" in payloads
    assert "/\\rehunt-open.example.net/" in payloads  # backslash -> //
    assert "https:rehunt-open.example.net/" in payloads
    assert "%2f%2frehunt-open.example.net/" in payloads
    # Naive allowlist checks that look for the target host in the string pass,
    # while the browser resolves the callback host.
    assert any(
        payload.startswith("https://app.example.com") and "@" in payload
        for payload in payloads
    )
    assert len(payloads) <= MAX_REDIRECT_PAYLOADS


def test_redirect_chain_parameter_is_probed_in_the_same_run(tmp_path, monkeypatch):
    role = _role(tmp_path, monkeypatch)
    role.profile = {
        "hunt_targets": 10,
        "hunt_timeout": 2,
        "hunt_probe": True,
        "hunt_browser_targets": 0,
    }
    start = "https://app.example.com/modules/configurations-troubleshooter/"
    mined = (
        "https://app.example.com/login.php"
        "?success_redirect_url=%2Fmodules%2Fconfigurations-troubleshooter%2F"
    )
    monkeypatch.setattr(role, "_gather_urls", lambda scope: [start])
    monkeypatch.setattr(
        role_module,
        "load_vuln_config",
        lambda scope: VulnConfig(
            openredirect="https://oob.example/open",
            bxss="https://oob.example/xss",
        ),
    )
    monkeypatch.setattr(
        role_module, "probe_ssrf", lambda *a, **k: (None, None)
    )
    monkeypatch.setattr(
        role_module, "probe_reflection", lambda *a, **k: (None, None)
    )
    monkeypatch.setattr(
        role_module, "probe_html_injection", lambda *a, **k: (None, None)
    )

    def fake_referer(url, config, timeout=10, proxy=None):
        return {
            "category": "xss_blind",
            "url": url,
            "param": "Referer",
            "confidence": "probe_sent",
            "evidence": "Referer probe sent",
            "source": "",
            "test_type": "dynamic",
            "probe": {
                "callback": "https://oob.example/xss",
                "final_url": mined,
                "redirects": [
                    {"url": url, "status": 303, "location": mined},
                    {"url": mined, "status": 200, "location": ""},
                ],
            },
        }, None

    monkeypatch.setattr(role_module, "probe_referer", fake_referer)

    calls: list[tuple[str, str]] = []

    def fake_open_redirect(url, name, config, timeout=10, proxy=None, **kwargs):
        calls.append((url, name))
        return None, None

    monkeypatch.setattr(role_module, "probe_open_redirect", fake_open_redirect)

    role.run("app.example.com", memory=_FakeMemory())

    assert any(
        url == mined and name == "success_redirect_url"
        for url, name in calls
    ), calls


# ══════════════════════════════════════════════════════════════════════════════
# Test log: original candidate + exact request that was sent
# ══════════════════════════════════════════════════════════════════════════════

def test_open_redirect_finding_records_the_exact_mutated_request(server):
    config = VulnConfig(openredirect="https://oob.example/base")
    url = f"{server}/openredir?next=/x&keep=1"

    finding, reason = probe_open_redirect(url, "next", config, timeout=3)

    assert reason is None
    expected = inject_param(url, "next", "https://oob.example/base")
    assert finding["probe"]["request_url"] == expected
    assert "next=https%3A%2F%2Foob.example%2Fbase" in expected


def test_probe_trace_captures_attempts(server):
    config = VulnConfig(openredirect="https://oob.example/base")

    trace = begin_probe_trace()
    try:
        probe_open_redirect(
            f"{server}/openredir?next=/x", "next", config, timeout=3
        )
    finally:
        end_probe_trace()

    assert trace
    first = trace[0]
    assert first["via"] == "http"
    assert first["category"] == "open_redirect"
    assert first["request_url"].startswith(server)
    assert first["outcome"] in {"callback_reached", "callback_fetched"}


def test_role_writes_test_log_with_original_and_tested_url(tmp_path, monkeypatch):
    role = _role(tmp_path, monkeypatch)
    role.profile = {
        "hunt_targets": 10,
        "hunt_timeout": 2,
        "hunt_probe": True,
        "hunt_browser_targets": 0,
    }
    url = "https://app.example.com/login?next=https://profile.example/x"
    monkeypatch.setattr(role, "_gather_urls", lambda scope: [url])
    monkeypatch.setattr(
        role_module,
        "load_vuln_config",
        lambda scope: VulnConfig(openredirect="https://oob.example/cb"),
    )

    def fake_open_redirect(url, name, config, timeout=10, proxy=None, **kwargs):
        request_url = inject_param(url, name, "https://oob.example/cb")
        record_probe(
            "open_redirect",
            url,
            name,
            request_url,
            payload="https://oob.example/cb",
            status=302,
            outcome="callback_reached",
        )
        return {
            "category": "open_redirect",
            "url": url,
            "param": name,
            "confidence": "high",
            "evidence": "redirected to callback after 1 hop(s)",
            "source": "",
            "test_type": "dynamic",
            "probe": {
                "callback": "https://oob.example/cb",
                "payload": "https://oob.example/cb",
                "request_url": request_url,
                "location": "https://oob.example/cb",
                "redirects": [],
            },
        }, None

    monkeypatch.setattr(role_module, "probe_open_redirect", fake_open_redirect)
    monkeypatch.setattr(role_module, "probe_ssrf", lambda *a, **k: (None, None))
    monkeypatch.setattr(role_module, "probe_reflection", lambda *a, **k: (None, None))
    monkeypatch.setattr(role_module, "probe_referer", lambda *a, **k: (None, None))
    monkeypatch.setattr(role_module, "probe_html_injection", lambda *a, **k: (None, None))

    role.run("app.example.com", memory=_FakeMemory())

    text = (tmp_path / "hunt-tests.txt").read_text(encoding="utf-8")
    assert f"original: {url}" in text
    assert "tested:   https://app.example.com/login?next=https%3A%2F%2Foob.example%2Fcb" in text
    assert "PROBES SENT" in text
    assert "[http/open_redirect]" in text

    payload = json.loads((tmp_path / "hunt-tests.json").read_text(encoding="utf-8"))
    assert payload["callbacks"]["openredirect"] == "https://oob.example/cb"
    assert payload["candidates"][0]["original_url"] == url
    assert payload["candidates"][0]["tested_request"].endswith(
        "next=https%3A%2F%2Foob.example%2Fcb"
    )
    assert payload["probes"][0]["request_url"].endswith(
        "next=https%3A%2F%2Foob.example%2Fcb"
    )


def test_referer_probe_has_its_own_budget(tmp_path, monkeypatch):
    """Reflection canaries must not starve the Referer (blind-XSS) probe."""
    monkeypatch.setenv("REHUNT_HUNT_PER_HOST", "2")
    role = _role(tmp_path, monkeypatch)
    role.profile = {
        "hunt_targets": 50,
        "hunt_timeout": 2,
        "hunt_probe": True,
        "hunt_browser_targets": 0,
    }
    urls = [f"https://same.example.com/page{i}?q=hello" for i in range(5)]
    monkeypatch.setattr(role, "_gather_urls", lambda scope: urls)
    monkeypatch.setattr(
        role_module,
        "load_vuln_config",
        lambda scope: VulnConfig(referer_payload="https://oob.example/xss"),
    )
    monkeypatch.setattr(
        role_module, "probe_reflection", lambda *a, **k: (None, None)
    )

    calls: list[str] = []

    def fake_referer(url, config, timeout=10, proxy=None):
        calls.append(url)
        return None, None

    monkeypatch.setattr(role_module, "probe_referer", fake_referer)

    role.run("same.example.com", memory=_FakeMemory())

    assert calls, "Referer probe was starved by reflection canaries"
    assert len(calls) <= 2  # still bounded by the per-host cap
