"""Regression tests for Phase 5 security, accuracy, and reliability fixes."""

from __future__ import annotations

import json
import os
import socket
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from config import config as cfg
from config.network import NetworkConfig
from core import doctor, http_client, memory as mem_mod, notify, store as store_mod
from core.store import AssetStore
from roles.recon.active import ActiveRole
from roles.recon.asn import ASNRole
from roles.recon.browser import BrowserRole
from roles.recon.cloud import CloudAssetRole
from roles.recon.dns import DNSRole, detect_wildcard_ips, filter_wildcard_hosts
from roles.recon.history import HistoryRole
from roles.recon.passive import PassiveRole
from roles.recon.prioritize import PrioritizeRole
from tools.base import ToolResult
from tools.network.asn import ASNLookup
from tools.network.takeover import SubdomainTakeover, match_provider_signature
from tools.recon.crtsh import CRTSH
from tools.recon.vuln import skills as vuln_skills
from tools.web.browser.graphql import GraphQLTool, _is_graphql_response
from tools.web.passive.commoncrawl import CommonCrawl


@pytest.fixture(autouse=True)
def _isolated_network(monkeypatch):
    saved_env = os.environ.copy()
    saved_attrs = {
        k: getattr(NetworkConfig, k)
        for k in (
            "proxy",
            "proxy_user",
            "proxy_pass",
            "proxy_ca",
            "verify_ssl",
            "timeout",
            "_configured",
            "_proxy_type",
            "_preflight_done",
            "_preflight_ok",
            "_proxy_disabled_reason",
            "_tls_hint_shown",
            "_combined_ca_path",
        )
    }
    monkeypatch.setattr(NetworkConfig, "proxy", None)
    monkeypatch.setattr(NetworkConfig, "proxy_user", None)
    monkeypatch.setattr(NetworkConfig, "proxy_pass", None)
    monkeypatch.setattr(NetworkConfig, "proxy_ca", None)
    monkeypatch.setattr(NetworkConfig, "verify_ssl", True)
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "")
    monkeypatch.setattr(NetworkConfig, "_configured", False)
    monkeypatch.setattr(NetworkConfig, "_preflight_done", False)
    monkeypatch.setattr(NetworkConfig, "_preflight_ok", True)
    monkeypatch.setattr(NetworkConfig, "_proxy_disabled_reason", "")
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "PYTHONHTTPSVERIFY",
        "REHUNT_PROXY",
        "REHUNT_PROXY_STRICT",
        "REHUNT_PROXY_ALLOW_DIRECT",
        "REHUNT_ALLOW_DIRECT_DNS",
        "REHUNT_ALL_HISTORY",
        "REHUNT_ALL_PASSIVE",
        "REHUNT_ALL_CRAWLERS",
        "REHUNT_CLOUD_BRUTEFORCE",
        "REHUNT_DNS_WILDCARD_FILTER",
    ):
        monkeypatch.delenv(name, raising=False)
    http_client._SESSIONS.clear()
    try:
        yield
    finally:
        http_client._SESSIONS.clear()
        os.environ.clear()
        os.environ.update(saved_env)
        for k, v in saved_attrs.items():
            setattr(NetworkConfig, k, v)


def _start_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


# ── Subdomain takeover precision ──────────────────────────────────────────────

def test_takeover_ignores_generic_404_and_410_without_signature(tmp_path, monkeypatch):
    class Generic404Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status = 410 if "410" in self.path else 404
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>Not Found - The resource does not exist</body></html>")

        def log_message(self, *args):
            return

    server = _start_server(Generic404Handler)
    try:
        port = server.server_address[1]
        hosts = tmp_path / "hosts.txt"
        hosts.write_text("cdn.example.com\ngithub.example.com\n", encoding="utf-8")
        cname_file = hosts.with_suffix(".cname.txt")
        cname_file.write_text(
            "cdn.example.com CNAME d111111abcdef8.cloudfront.net.\n"
            "github.example.com CNAME example.github.io.\n",
            encoding="utf-8",
        )

        monkeypatch.setattr(SubdomainTakeover, "resolve_binary", lambda self, name: name)
        monkeypatch.setattr(SubdomainTakeover, "execute", lambda self, cmd, timeout=1800: None)
        monkeypatch.setattr(
            SubdomainTakeover,
            "_probe",
            staticmethod(
                lambda host: (
                    404 if "cdn" in host else 410,
                    f"not found on http://127.0.0.1:{port} - does not exist",
                )
            ),
        )

        res = SubdomainTakeover().run(hosts, tmp_path / "takeover.json")
        assert res.success is True
        assert len(res.data) == 2
        assert all(item["vulnerable"] is False for item in res.data)
    finally:
        server.shutdown()
        server.server_close()


def test_takeover_detects_real_provider_signature(tmp_path, monkeypatch):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("bucket.example.com\n", encoding="utf-8")
    hosts.with_suffix(".cname.txt").write_text(
        "bucket.example.com CNAME bucket.s3.amazonaws.com.\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(SubdomainTakeover, "resolve_binary", lambda self, name: name)
    monkeypatch.setattr(SubdomainTakeover, "execute", lambda self, cmd, timeout=1800: None)
    monkeypatch.setattr(
        SubdomainTakeover,
        "_probe",
        staticmethod(lambda host: (404, "<Error><Code>NoSuchBucket</Code></Error>".lower())),
    )

    res = SubdomainTakeover().run(hosts, tmp_path / "takeover.json")
    assert len(res.data) == 1
    assert res.data[0]["vulnerable"] is True
    assert res.data[0]["marker"] == "nosuchbucket"
    assert match_provider_signature("Fastly", "fastly error: unknown domain") == "fastly error: unknown domain"
    assert match_provider_signature("GitHub Pages", "<h1>404 page not found</h1>") == ""


# ── GraphQL detection precision & proxy enforcement ───────────────────────────

def test_graphql_ignores_arbitrary_400_405_and_detects_real_graphql_via_proxy(tmp_path, monkeypatch):
    proxy_hits: list[tuple[str, str]] = []
    target_server_port = 0

    class TargetHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or 0)
            _ = self.rfile.read(length)
            if self.path == "/graphql":
                self.send_response(400)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"Bad Request")
            elif self.path == "/api/graphql":
                self.send_response(405)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html>405 Method Not Allowed</html>")
            elif self.path == "/v1/graphql":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"data":{"__typename":"Query"}}')
            elif self.path == "/query":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><title>GraphiQL</title></html>")
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args):
            return

    target = _start_server(TargetHandler)
    target_server_port = target.server_address[1]

    class ProxyHandler(BaseHTTPRequestHandler):
        def _forward(self):
            proxy_hits.append((self.command, self.path))
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length) if length else b""
            # Direct request to origin target on localhost (bypass opener for test proxy implementation)
            conn = http.client.HTTPConnection("127.0.0.1", target_server_port, timeout=5)
            path = urllib.request.urlparse(self.path).path or "/"
            conn.request(self.command, path, body=body, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            data = resp.read()
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in {"transfer-encoding", "connection"}:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)
            conn.close()

        do_GET = _forward
        do_POST = _forward

        def log_message(self, *args):
            return

    import http.client

    proxy = _start_server(ProxyHandler)
    try:
        proxy_url = f"http://127.0.0.1:{proxy.server_address[1]}"
        NetworkConfig.configure(proxy=proxy_url)
        monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("raw urlopen bypass")))

        hosts_file = tmp_path / "live.txt"
        hosts_file.write_text(f"http://127.0.0.1:{target_server_port}\n", encoding="utf-8")
        out_file = tmp_path / "graphql.txt"

        res = GraphQLTool().run(hosts_file, out_file)
        assert res.success is True
        assert res.data == [
            f"http://127.0.0.1:{target_server_port}/query",
            f"http://127.0.0.1:{target_server_port}/v1/graphql",
        ]
        assert len(proxy_hits) >= 5
        assert proxy_hits[0][0] == "POST"
        assert sum(1 for cmd, _ in proxy_hits if cmd == "POST") >= 5
        assert all(cmd in {"POST", "GET"} for cmd, _ in proxy_hits)
        assert _is_graphql_response(400, "text/plain", "Bad Request") is False
        assert _is_graphql_response(405, "text/html", "<html>405 Not Allowed</html>") is False
        assert _is_graphql_response(200, "application/json", '{"errors":[{"message":"Cannot query field x"}]}') is True
    finally:
        proxy.shutdown()
        proxy.server_close()
        target.shutdown()
        target.server_close()


# ── httpx binary resolution & doctor banner cleaning ──────────────────────────

def test_httpx_resolution_skips_python_cli_and_prefers_newest_pd(tmp_path, monkeypatch):
    py_dir = tmp_path / "venv_bin"
    old_dir = tmp_path / "usr_bin"
    new_dir = tmp_path / "local_bin"
    for d in (py_dir, old_dir, new_dir):
        d.mkdir()

    def _mkscript(path: Path, body: str):
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(0o755)

    _mkscript(py_dir / "httpx", 'echo "Usage: httpx [OPTIONS] URL"')
    _mkscript(old_dir / "httpx-toolkit", 'echo "banner"; echo "[INF] Current Version: v1.1.5 (projectdiscovery)"')
    _mkscript(new_dir / "httpx", 'echo "__|"; echo "\\033[36m[INF] Current Version: v1.10.0 (projectdiscovery)\\033[0m"')

    monkeypatch.setenv("PATH", f"{py_dir}:{old_dir}:{new_dir}")
    resolved = cfg.resolve_httpx_binary()
    assert Path(resolved) == new_dir / "httpx"

    cleaned = doctor._clean_version(
        "  __|   __  \n / /   / /\n\x1b[36m[INF] Current Version: v1.10.0 (outdated)\x1b[0m\n"
    )
    assert cleaned == "v1.10.0"


# ── CommonCrawl, crt.sh, Wildcard DNS ─────────────────────────────────────────

def test_commoncrawl_dynamic_index_and_fl_url(tmp_path, monkeypatch):
    seen_urls: list[str] = []

    def fake_get(url: str, **kwargs):
        seen_urls.append(url)
        if "collinfo.json" in url:
            return http_client.Response(
                status=200,
                url=url,
                headers={},
                body=json.dumps([{"cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-99-index"}]).encode(),
            )
        return http_client.Response(
            status=200,
            url=url,
            headers={},
            body=(
                "https://api.example.com/v1/users\n"
                "https://evil-example.com/phish\n"
                '{"url": "https://app.example.com/login"}\n'
            ).encode(),
        )

    monkeypatch.setattr(http_client, "get", fake_get)
    res = CommonCrawl().run("example.com", tmp_path / "cc.txt")
    assert res.success is True
    assert res.data == [
        "https://api.example.com/v1/users",
        "https://app.example.com/login",
    ]
    assert any("CC-MAIN-2026-99-index" in u and "fl=url" in u for u in seen_urls)


def test_crtsh_domain_boundary_and_central_http(tmp_path, monkeypatch):
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("raw urlopen bypass")))

    def fake_get(url: str, **kwargs):
        return http_client.Response(
            status=200,
            url=url,
            headers={},
            body=json.dumps(
                [
                    {"name_value": "api.example.com\n*.dev.example.com\nevil-example.com\nexample.com"},
                ]
            ).encode(),
        )

    monkeypatch.setattr(http_client, "get", fake_get)
    res = CRTSH().run("example.com", tmp_path / "crtsh.txt")
    assert res.success is True
    assert res.data == ["api.example.com", "dev.example.com"]


def test_dns_wildcard_detection_and_filtering():
    def fake_probe(canaries):
        return [f"{host} [A] [192.0.2.99]" for host in canaries]

    wildcards = detect_wildcard_ips({"example.com"}, fake_probe)
    assert wildcards == {"example.com": {"192.0.2.99"}}

    flagged = filter_wildcard_hosts(
        host_ips={
            "example.com": {"192.0.2.99"},
            "noise1.example.com": {"192.0.2.99"},
            "noise2.example.com": {"192.0.2.99"},
            "cname-host.example.com": {"192.0.2.99"},
            "real.example.com": {"198.51.100.10"},
        },
        host_cnames={"cname-host.example.com": {"app.herokudns.com"}},
        wildcards=wildcards,
        scope_apex="example.com",
    )
    assert flagged == {"noise1.example.com", "noise2.example.com"}


# ── Redundancy defaults, Cloud reference discovery, Prioritize enrichment ──────

def test_default_tool_selection_eliminates_redundancy(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}" if name in {"gau", "katana"} else None)

    hist = HistoryRole()
    assert [t.name for t in hist._selected_tools()] == ["gau"]

    act = ActiveRole()
    assert [t.name for t in act._selected_tools()] == ["robots", "sitemap", "katana"]


def test_passive_skips_alienvault_when_gau_present(tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(cfg, "CACHE_DIR", tmp_path)
    gau_file = cfg.get_scope_cache_dir("example.com", "history") / "gau.txt"
    gau_file.write_text("https://example.com/a\n", encoding="utf-8")

    passive = PassiveRole()
    assert [t.name for t in passive._selected_tools("example.com")] == ["github", "commoncrawl"]


def test_cloud_referenced_extraction_and_no_blind_bruteforce_by_default(tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(cfg, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(cfg, "MEMORY_DIR", tmp_path / "memory")
    monkeypatch.setattr(mem_mod, "MEMORY_DIR", tmp_path / "memory")
    monkeypatch.setattr(store_mod, "CACHE_DIR", tmp_path)

    (cfg.get_scope_cache_dir("example.com", "active") / "urls.txt").write_text(
        "https://static-assets.s3.amazonaws.com/app.js\n", encoding="utf-8"
    )
    (cfg.get_scope_cache_dir("example.com", "assets") / "subdomains.txt").write_text(
        "app.example.com\n", encoding="utf-8"
    )

    role = CloudAssetRole()
    called = False

    def fail_probe(*args, **kwargs):
        nonlocal called
        called = True
        return ToolResult(tool="cloud_buckets", success=True, data=[])

    monkeypatch.setattr(role.buckets, "run", fail_probe)
    memory = mem_mod.Memory("example.com")
    out = role.run("example.com", memory)
    assert called is False
    assert any("static-assets.s3.amazonaws.com" in line for line in out)


def test_prioritize_enriches_origin_takeover_cloud_and_hunt(tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(cfg, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(cfg, "MEMORY_DIR", tmp_path / "memory")
    monkeypatch.setattr(mem_mod, "MEMORY_DIR", tmp_path / "memory")
    monkeypatch.setattr(store_mod, "CACHE_DIR", tmp_path)

    (cfg.get_scope_cache_dir("example.com", "origin") / "origins-evidence.txt").write_text(
        "CORRELATED :: api.example.com -> 198.51.100.7 [high] (crtsh)\n", encoding="utf-8"
    )
    (cfg.get_scope_cache_dir("example.com", "takeover") / "takeover.txt").write_text(
        "VULNERABLE :: stale.example.com :: bucket.s3.amazonaws.com :: AWS S3 :: HTTP 404\n",
        encoding="utf-8",
    )
    (cfg.get_scope_cache_dir("example.com", "cloud") / "cloud.txt").write_text(
        "PUBLIC :: AWS S3 :: https://leaky.s3.amazonaws.com\n", encoding="utf-8"
    )
    (cfg.get_scope_cache_dir("example.com", "hunt") / "findings.json").write_text(
        json.dumps(
            [{"type": "ssrf", "status": "POTENTIAL", "url": "https://api.example.com/fetch", "param": "url", "confidence": "high"}]
        ),
        encoding="utf-8",
    )

    role = PrioritizeRole()
    memory = mem_mod.Memory("example.com")
    out = role.run("example.com", memory)
    joined = "\n".join(out)
    assert "Origin IP Exposure" in joined
    assert "Subdomain Takeover" in joined
    assert "Public Cloud Storage" in joined
    assert "Hunt (POTENTIAL)" in joined

    # Regression: fresh recon run without hunt/findings.json must not raise on legacy potential/ lookup
    (cfg.get_scope_cache_dir("fresh.example.com", "live") / "live.txt").write_text(
        "https://admin.fresh.example.com\n", encoding="utf-8"
    )
    fresh_out = role.run("fresh.example.com", mem_mod.Memory("fresh.example.com"))
    assert any("admin.fresh.example.com" in line for line in fresh_out)

    # Legacy potential/findings.json on disk is still supported read-only
    legacy_dir = cfg.get_scope_cache_dir("legacy.example.com") / "potential"
    legacy_dir.mkdir(parents=True, exist_ok=True)
    (legacy_dir / "findings.json").write_text(
        json.dumps([{"type": "xss", "status": "CONFIRMED", "url": "https://legacy.example.com/q", "param": "s"}]),
        encoding="utf-8",
    )
    legacy_out = role.run("legacy.example.com", mem_mod.Memory("legacy.example.com"))
    assert any("Hunt (CONFIRMED)" in line for line in legacy_out)

    # Regression: JavaScriptRole & HuntVulnsRole must not crash on missing/removed 'content' cache dir
    from roles.recon.hunt import HuntVulnsRole
    from roles.recon.javascript import JavaScriptRole

    assert JavaScriptRole().run("fresh.example.com", mem_mod.Memory("fresh.example.com")) == []
    assert HuntVulnsRole()._gather_urls("fresh.example.com") == ["https://admin.fresh.example.com/"]


# ── Browser single-pass cache, limit > 20, proxy enforcement, notify proxy ───

def test_browser_single_pass_cache_limit_and_notify_proxy(tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(cfg, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(cfg, "MEMORY_DIR", tmp_path / "memory")
    monkeypatch.setattr(mem_mod, "MEMORY_DIR", tmp_path / "memory")
    monkeypatch.setattr(store_mod, "CACHE_DIR", tmp_path)

    import http.client as hc

    origin_hits: list[str] = []

    class MultiPathHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            origin_hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "sid=abc; HttpOnly")
            self.end_headers()
            self.wfile.write(
                b'<html><form action="/submit"><input name="q"/></form>'
                b'<script src="/static/app.js"></script>'
                b"<script>localStorage.setItem('k','v');</script></html>"
            )

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or 0)
            _ = self.rfile.read(length)
            if "/webhook" in self.path:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *args):
            return

    target = _start_server(MultiPathHandler)
    target_port = target.server_address[1]
    proxy_paths: list[str] = []

    class ProxyHandler(BaseHTTPRequestHandler):
        def _proxy(self):
            proxy_paths.append(self.path)
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length) if length else b""
            conn = hc.HTTPConnection("127.0.0.1", target_port, timeout=5)
            path = urllib.request.urlparse(self.path).path or "/"
            conn.request(self.command, path, body=body)
            resp = conn.getresponse()
            data = resp.read()
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in {"transfer-encoding", "connection"}:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)
            conn.close()

        do_GET = _proxy
        do_POST = _proxy

        def log_message(self, *args):
            return

    proxy = _start_server(ProxyHandler)
    try:
        proxy_url = f"http://127.0.0.1:{proxy.server_address[1]}"
        NetworkConfig.configure(proxy=proxy_url)
        monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("raw urlopen bypass")))

        live_file = cfg.get_scope_cache_dir("127.0.0.1", "live") / "live.txt"
        # 22 distinct URLs on local server to prove >20 hard slice was removed
        urls = [f"http://127.0.0.1:{target_port}/host{i}" for i in range(22)]
        live_file.write_text("\n".join(urls) + "\n", encoding="utf-8")

        role = BrowserRole()
        role.profile = {"browser_host_limit": 25}
        # Isolate non-Playwright fetch-based tools cleanly (skip Playwright & GraphQL POSTs in this pass check)
        from tools.web.browser.cookies import CookiesTool
        from tools.web.browser.forms import FormsTool
        from tools.web.browser.network import NetworkTool
        from tools.web.browser.storage import StorageTool
        from tools.web.browser.websocket import WebsocketTool

        role.tools = [NetworkTool(), FormsTool(), CookiesTool(), StorageTool(), WebsocketTool()]
        memory = mem_mod.Memory("127.0.0.1")
        role.run("127.0.0.1", memory)

        # Single-pass cache: 22 URLs across 5 tools should hit origin only 22 times total, not 110!
        assert len(origin_hits) == 22
        assert len(proxy_paths) == 22

        # notify.send under proxy must use NetworkConfig opener (going through proxy), never raw urlopen
        monkeypatch.setenv("REHUNT_WEBHOOK", f"http://127.0.0.1:{target_port}/webhook")
        assert notify.send("127.0.0.1", {"status": "ok"}) is True
        assert any("/webhook" in p for p in proxy_paths)
    finally:
        proxy.shutdown()
        proxy.server_close()
        target.shutdown()
        target.server_close()


# ── ASN SOCKS5h DNS leak guard & Startup network check ────────────────────────

def test_asn_socks5h_blocks_udp_dns_and_prefers_dnsx(tmp_path, monkeypatch):
    from tools.network import asn as asn_mod

    NetworkConfig.configure(proxy="socks5h://127.0.0.1:9050")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("UDP DNS leak!")))
    assert asn_mod._resolve("example.com") == []

    monkeypatch.setattr(cfg, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(cfg, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(cfg, "MEMORY_DIR", tmp_path / "memory")
    monkeypatch.setattr(mem_mod, "MEMORY_DIR", tmp_path / "memory")
    monkeypatch.setattr(store_mod, "CACHE_DIR", tmp_path)

    dnsx_file = cfg.get_scope_cache_dir("example.com", "dns") / "dnsx.txt"
    dnsx_file.write_text("api.example.com A 127.0.0.1\n", encoding="utf-8")

    role = ASNRole()
    seen_hosts_file = []
    monkeypatch.setattr(
        role.lookup,
        "run",
        lambda hosts_file, output_file=None, workers=6: (
            seen_hosts_file.append(Path(hosts_file)),
            ToolResult(tool="asn", success=True, data=[]),
        )[1],
    )
    role.run("example.com", mem_mod.Memory("example.com"))
    assert seen_hosts_file and seen_hosts_file[0] == dnsx_file


def test_asn_ipinfo_failure_streak_sets_blocked_without_unbound_local(monkeypatch):
    from tools.network import asn as asn_mod

    monkeypatch.setattr(asn_mod, "_ipinfo_blocked", False)
    monkeypatch.setattr(asn_mod, "_ipinfo_fail_streak", 0)
    for _ in range(asn_mod._IPINFO_FAIL_LIMIT + 2):
        asn_mod._note_ipinfo_result(False)
    assert asn_mod._ipinfo_is_blocked() is True
    asn_mod._note_ipinfo_result(True)
    assert asn_mod._ipinfo_fail_streak == 0


def test_startup_help_and_version_make_zero_network_calls(monkeypatch, capsys):
    import rehunt

    monkeypatch.setattr(socket, "create_connection", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("startup network!")))
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("startup urlopen!")))

    assert rehunt.main(["--version"]) == 0
    out = capsys.readouterr().out
    assert "Rehunt" in out


# ── SQLite AssetStore, Atomic Memory, Bundled Vuln Skills ─────────────────────

def test_sqlite_store_incremental_and_memory_atomic(tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(cfg, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(cfg, "MEMORY_DIR", tmp_path / "memory")
    monkeypatch.setattr(mem_mod, "MEMORY_DIR", tmp_path / "memory")
    monkeypatch.setattr(store_mod, "CACHE_DIR", tmp_path)

    st = AssetStore("example.com")
    for i in range(50):
        st.upsert("hosts", f"h{i}.example.com", source="subfinder")
    run_id = "run-sqlite-1"
    st.start_run(run_id, {"profile": "standard"})
    st.record_stage(run_id, {"name": "Asset Discovery", "status": "ok"}, flush=False)
    st.save(write_json=False)

    assert st.db_path.is_file()
    assert not st.path.exists()

    st.finish_run(run_id, "ok")
    assert st.path.is_file()
    reloaded = AssetStore("example.com")
    assert len(reloaded.values("hosts")) == 50

    m = mem_mod.Memory("example.com")
    m.set("recon", "assets", ["a.example.com"])
    saved = json.loads((tmp_path / "memory" / "example.com.json").read_text(encoding="utf-8"))
    assert saved["recon"]["assets"] == ["a.example.com"]


def test_bundled_vuln_skills_loaded_inside_package():
    avail = vuln_skills.available()
    assert avail == {"open_redirect": True, "ssrf": True, "xss": True}
    assert "skill_data" in str(vuln_skills.SKILLS_DIR)
