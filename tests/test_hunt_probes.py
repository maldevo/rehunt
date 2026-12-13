"""End-to-end probe tests against a local HTTP listener.

These verify that each callback link is actually placed in the outgoing
request (SSRF parameter, open-redirect parameter, Referer header) without
depending on an external OOB service.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import pytest

from config.network import NetworkConfig
from config.vulns import VulnConfig
from tools.recon.hunt import (
    probe_open_redirect,
    probe_referer,
    probe_ssrf,
)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - stdlib naming
        self.server.seen.append(self.path)
        self.server.headers.append(dict(self.headers))
        parsed = urlsplit(self.path)
        if parsed.path == "/go":
            target = dict(parse_qsl(parsed.query)).get("next", "")
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if parsed.path == "/forbid-absolute":
            # 403 is the validator rejecting the absolute URL, not a host block.
            target = dict(parse_qsl(parsed.query)).get("next", "")
            if target.startswith(("http://", "https://")):
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            normalized = target.replace("\\", "/")
            if normalized.startswith("//"):
                self.send_response(302)
                self.send_header("Location", "http:" + normalized)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if parsed.path == "/no-redirect":
            body = b"plain page"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path == "/pollute":
            # Validates the first value, uses the last one.
            values = [v for k, v in parse_qsl(parsed.query) if k == "next"]
            first = values[0] if values else ""
            last = values[-1] if values else ""
            if first.startswith("//") or "://" in first or first.startswith("\\\\"):
                self.send_response(400)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(302)
            self.send_header("Location", last)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if parsed.path == "/strict-go":
            # Simulates a validator that only accepts relative-looking values.
            target = dict(parse_qsl(parsed.query)).get("next", "")
            normalized = target.replace("\\", "/")
            if normalized.startswith("//"):
                self.send_response(302)
                self.send_header("Location", "http:" + normalized)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = b"blocked"
            self.send_response(400)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # silence test output
        pass


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.seen = []
    httpd.headers = []
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture(autouse=True)
def _direct_network(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", None)
    monkeypatch.setattr(NetworkConfig, "verify_ssl", True)


def _base(server) -> str:
    return f"http://127.0.0.1:{server.server_address[1]}"


def _callback(server, path: str) -> str:
    """Callback host differs from the target host, as in real OOB use."""
    return f"http://localhost:{server.server_address[1]}{path}"


def test_ssrf_probe_sends_the_configured_callback(server):
    callback = _callback(server, "/cb-ssrf")
    finding, reason = probe_ssrf(
        f"{_base(server)}/fetch?url=internal",
        "url",
        VulnConfig(ssrf=callback),
        timeout=5,
    )

    assert reason is None
    assert finding["category"] == "ssrf"
    assert finding["confidence"] == "probe_sent"
    assert finding["probe"]["callback"] == callback
    assert any("cb-ssrf" in path for path in server.seen)


def test_open_redirect_probe_is_confirmed_when_the_callback_is_reached(server):
    callback = _callback(server, "/cb-open")
    finding, reason = probe_open_redirect(
        f"{_base(server)}/go?next=/home",
        "next",
        VulnConfig(openredirect=callback),
        timeout=5,
    )

    assert reason is None
    assert finding["category"] == "open_redirect"
    assert finding["confidence"] == "high"
    assert finding["probe"]["callback"] == callback
    # The redirect chain is followed through the callback, so the listener
    # receives a real request.
    assert finding["probe"]["callback_hit"] is True
    assert any("cb-open" in path for path in server.seen)


def test_open_redirect_probe_reports_nothing_without_a_callback_redirect(server):
    finding, reason = probe_open_redirect(
        f"{_base(server)}/fetch?next=/home",
        "next",
        VulnConfig(openredirect=_callback(server, "/cb-open")),
        timeout=5,
    )

    assert reason is None
    assert finding is None


def test_referer_probe_sends_the_configured_link(server):
    callback = _callback(server, "/cb-xss")
    finding, reason = probe_referer(
        f"{_base(server)}/",
        VulnConfig(bxss=callback),
        timeout=5,
    )

    assert reason is None
    assert finding["category"] == "xss_blind"
    assert finding["probe"]["callback"] == callback
    assert server.headers[-1].get("Referer") == callback


def test_open_redirect_probe_tries_validator_bypass_payloads(server):
    callback = _callback(server, "/cb-open")
    finding, reason = probe_open_redirect(
        f"{_base(server)}/strict-go?next=/home",
        "next",
        VulnConfig(openredirect=callback),
        timeout=5,
    )

    assert reason is None
    assert finding is not None
    assert finding["category"] == "open_redirect"
    assert finding["confidence"] == "high"
    # The absolute URL is refused; the protocol-relative variant gets through.
    assert finding["probe"]["payload"].startswith("//")
    assert finding["probe"]["attempts"] > 1


def test_open_redirect_probe_covers_parameter_pollution(server):
    callback = _callback(server, "/cb-open")
    finding, reason = probe_open_redirect(
        f"{_base(server)}/pollute?next=/home",
        "next",
        VulnConfig(openredirect=callback),
        timeout=5,
    )

    assert reason is None
    assert finding is not None
    assert finding["confidence"] == "high"
    # Absolute and bypass values are rejected on the first occurrence; the
    # appended value is what the application actually uses.
    assert "parameter pollution" in finding["evidence"]


def test_open_redirect_403_is_treated_as_validation_not_a_host_block(server):
    callback = _callback(server, "/cb-open")
    finding, reason = probe_open_redirect(
        f"{_base(server)}/forbid-absolute?next=/home",
        "next",
        VulnConfig(openredirect=callback),
        timeout=5,
    )

    assert reason is None  # not "blocked (403)"
    assert finding is not None
    assert finding["confidence"] == "high"
    assert finding["probe"]["payload"].startswith("//")


def test_open_redirect_stops_after_a_non_redirecting_200(server):
    before = len(server.seen)
    finding, reason = probe_open_redirect(
        f"{_base(server)}/no-redirect?next=/home",
        "next",
        VulnConfig(openredirect=_callback(server, "/cb-open")),
        timeout=5,
    )

    assert reason is None
    assert finding is None
    # Only the plain callback was tried; the endpoint never redirects.
    assert len(server.seen) - before == 1


def test_open_redirect_bypass_budget_sends_only_the_plain_callback(server):
    before = len(server.seen)
    finding, reason = probe_open_redirect(
        f"{_base(server)}/strict-go?next=/home",
        "next",
        VulnConfig(openredirect=_callback(server, "/cb-open")),
        timeout=5,
        bypass=False,
    )

    assert reason is None
    assert finding is None
    assert len(server.seen) - before == 1
