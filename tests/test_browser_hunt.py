"""Real-browser smoke tests for the Hunt stage.

Skipped automatically when Playwright or Chromium is unavailable.  The
regression this guards against: static ``Sec-Fetch-*``/``Accept`` headers in
the Playwright context make Chromium skip subresources, so DOM XSS never
executes and Referer callbacks are never observed.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


class _PageHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        query = ""
        if "?" in self.path:
            query = self.path.split("?", 1)[1]
        if self.path.startswith("/referer"):
            body = (
                b"<html><body><script>"
                b"var r=document.referrer;if(r){var i=new Image();i.src=r;}"
                b"</script></body></html>"
            )
        elif self.path.startswith("/meta"):
            from urllib.parse import parse_qs

            value = parse_qs(query).get("q", [""])[0]
            body = f"<html><body>{value}</body></html>".encode()
        else:
            body = (
                b"<html><body><script>"
                b"document.write(decodeURIComponent("
                b"new URLSearchParams(location.search).get('q')||''));"
                b"</script></body></html>"
            )
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def page_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _PageHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()


@pytest.fixture()
def tester():
    pytest.importorskip("playwright.sync_api")
    from tools.recon.browser_test import BrowserHuntTester

    instance = BrowserHuntTester(timeout=10, budget=5)
    if not instance.start():
        pytest.skip(f"Chromium unavailable: {instance.error}")
    try:
        yield instance
    finally:
        instance.close()


def test_dom_xss_executes_in_real_browser(page_server, tester):
    base = f"http://127.0.0.1:{page_server.server_port}"
    finding = tester.test_xss(f"{base}/xss?q=orig", "q")

    assert finding is not None
    assert finding["confidence"] == "high"
    assert "executed" in finding["evidence"]


def test_meta_refresh_html_injection_is_high(page_server, tester):
    base = f"http://127.0.0.1:{page_server.server_port}"
    callback = "http://127.0.0.2:9/oast/html?x=1&y=2"

    finding = tester.test_html_injection(f"{base}/meta?q=orig", "q", callback)

    assert finding is not None
    assert finding["confidence"] == "high"
    assert finding["category"] == "html_injection"
    assert finding["probe"]["callback"] == callback


def test_referer_callback_is_observed(page_server, tester):
    base = f"http://127.0.0.1:{page_server.server_port}"
    callback = "http://127.0.0.2:9/oast/ref?x=1"

    finding = tester.test_referer(f"{base}/referer", callback)

    assert finding is not None
    assert finding["confidence"] == "probe_sent"
    assert finding["probe"]["callback"] == callback


class _HookHandler(BaseHTTPRequestHandler):
    hits: list[dict] = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.__class__.hits.append(
            {
                "path": self.path,
                "referer": self.headers.get("Referer") or "",
            }
        )
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def hook_server():
    _HookHandler.hits = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _HookHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()


def test_referer_probe_reaches_the_operator_listener(page_server, hook_server, tester):
    """
    The browser pass must let the callback request through, not abort it.

    The hook sees the page's request, and that request's ``Referer`` is the
    target page (the browser's referrer policy governs it) — not the
    ``rehunt-xss`` link that Rehunt sent *to the target*.
    """
    base = f"http://127.0.0.1:{page_server.server_port}"
    callback = f"http://localhost:{hook_server.server_port}/oast/ref?x=1"

    finding = tester.test_referer(f"{base}/referer", callback)

    assert finding is not None
    assert finding["confidence"] == "probe_sent"
    assert _HookHandler.hits, "listener never received the callback request"
    hit = _HookHandler.hits[0]
    assert hit["path"].startswith("/oast/ref")
    # Cross-origin: strict-origin-when-cross-origin sends the page origin.
    assert hit["referer"].startswith(f"http://127.0.0.1:{page_server.server_port}")
    assert "rehunt" not in hit["referer"]
