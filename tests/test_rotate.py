"""Tests for the opt-in AWS API Gateway egress rotation."""

from __future__ import annotations

import pytest

import core.rotate as rotate
from core.http_client import Response


class FakeAPIGateway:
    def __init__(self):
        self.created = 0
        self.deleted: list[str] = []
        self.integrations: list[dict] = []

    def create_rest_api(self, **kwargs):
        self.created += 1
        return {"id": f"api{self.created}"}

    def get_resources(self, restApiId):
        return {"items": [{"id": "root"}]}

    def create_resource(self, **kwargs):
        return {"id": "proxy"}

    def put_method(self, **kwargs):
        return {}

    def put_integration(self, **kwargs):
        self.integrations.append(kwargs)
        return {}

    def update_rest_api(self, **kwargs):
        return {}

    def create_deployment(self, **kwargs):
        return {"id": "dep"}

    def delete_rest_api(self, restApiId):
        self.deleted.append(restApiId)
        return {}


@pytest.fixture()
def manager(monkeypatch):
    monkeypatch.setenv("REHUNT_ROTATE_POOL", "1")
    monkeypatch.setenv("REHUNT_ROTATE_REGIONS", "eu-central-1")
    monkeypatch.setenv("REHUNT_ROTATE_XFF", "203.0.113.10")
    instance = rotate.RotateManager(mode="auto", scope="example.com")
    fake = FakeAPIGateway()
    instance._credentials = object()
    instance._client = lambda region: fake
    instance._cleanup_stale = lambda region, client: None
    instance._fake = fake
    return instance


def test_off_mode_does_nothing(monkeypatch):
    monkeypatch.setenv("REHUNT_ROTATE_MODE", "off")
    instance = rotate.RotateManager(mode="off", scope="example.com")
    assert instance.route_url("https://example.com/") is None
    assert instance.note_response("https://example.com/", 403) is False


def test_sanitize_headers_strips_origin_leaks(manager):
    headers = manager.sanitize_headers(
        {
            "User-Agent": "Mozilla/5.0",
            "Accept": "*/*",
            "X-Forwarded-For": "1.2.3.4",
            "X-Real-IP": "1.2.3.4",
            "Via": "1.1 proxy",
            "Connection": "keep-alive",
        }
    )
    assert headers["User-Agent"] == "Mozilla/5.0"
    assert headers["X-Forwarded-For"] == "203.0.113.10"
    for name in ("X-Real-IP", "Via", "Connection"):
        assert name not in headers


def test_enable_creates_gateway_and_maps_url(manager):
    assert manager.enable("https://app.example.com/path?q=1") is True
    routed = manager.route_url("https://app.example.com/path?q=1")

    assert routed == "https://api1.execute-api.eu-central-1.amazonaws.com/rehunt/path?q=1"
    integration = manager._fake.integrations[-1]
    assert integration["uri"] == "https://app.example.com/{proxy}"
    assert integration["requestParameters"]["integration.request.path.proxy"] == (
        "method.request.path.proxy"
    )


def test_auto_escalates_after_second_403(manager):
    assert manager.note_response("https://app.example.com/", 403) is False
    assert manager.note_response("https://app.example.com/", 403) is True
    assert manager.route_url("https://app.example.com/") is not None


def test_auto_escalates_immediately_on_429(manager):
    assert manager.note_response("https://app.example.com/", 429) is True


def test_auto_escalates_on_challenge_page(manager):
    body = "<html><title>Making sure you are not a bot!</title>"
    assert manager.note_response("https://app.example.com/", 200, body) is True


def test_does_not_escalate_on_auth_errors(manager):
    assert manager.note_response("https://app.example.com/", 401) is False
    assert manager.note_response("https://app.example.com/", 404) is False


def test_private_and_excluded_hosts_are_skipped(manager):
    assert manager.route_url("http://127.0.0.1/") is None
    assert manager.route_url("http://10.0.0.5/") is None
    assert manager.route_url("https://api.execute-api.eu-central-1.amazonaws.com/") is None


def test_callback_hosts_are_excluded(monkeypatch):
    monkeypatch.setenv("REHUNT_SSRF_URL", "https://oob.example.net/probe")
    instance = rotate.RotateManager(mode="always", scope="example.com")
    assert "oob.example.net" in instance._excluded
    assert instance.route_url("https://oob.example.net/probe") is None


def test_always_mode_creates_gateway_lazily(manager):
    manager.mode = "always"
    assert manager.route_url("https://app.example.com/") is not None
    assert manager._fake.created == 1


def test_deployment_cap_stops_new_gateways(monkeypatch, manager):
    manager.max_deploys = 1
    assert manager.enable("https://one.example.com/") is True
    assert manager.enable("https://two.example.com/") is False


def test_host_cap_limits_rotated_hosts(manager):
    manager.mode = "always"
    manager.max_hosts = 1
    assert manager.route_url("https://one.example.com/") is not None
    assert manager.route_url("https://two.example.com/") is None


def test_cleanup_deletes_gateways(manager):
    manager.enable("https://app.example.com/")
    assert manager.cleanup() == 1
    assert manager._fake.deleted == ["api1"]


def test_blocked_gateway_is_replaced(manager):
    manager.enable("https://app.example.com/")
    first = manager.route_url("https://app.example.com/")
    assert "api1" in first

    manager.marked_blocked("https://app.example.com/")
    assert manager._fake.deleted == ["api1"]

    manager.mode = "always"
    second = manager.route_url("https://app.example.com/")
    assert "api2" in second


def test_host_stops_rotating_after_repeated_gateway_blocks(manager):
    manager.max_rotations = 1
    manager.enable("https://app.example.com/")
    manager.route_url("https://app.example.com/")

    manager.marked_blocked("https://app.example.com/")
    manager.mode = "always"

    assert manager.route_url("https://app.example.com/") is None


def test_configure_reads_environment(monkeypatch):
    monkeypatch.setenv("REHUNT_ROTATE_MODE", "always")
    instance = rotate.configure(None, "example.com")
    assert instance.mode == "always"
    assert rotate.status()["mode"] == "always"


# ── http_client integration ─────────────────────────────────────────────────


class StubRotation:
    mode = "auto"

    def __init__(self):
        self.enabled = False
        self.marked = []

    def route_url(self, url):
        if not self.enabled:
            return None
        return url.replace("https://target.example", "https://gw.example/rehunt")

    def sanitize_headers(self, headers):
        return {**headers, "X-Forwarded-For": "203.0.113.10"}

    def note_response(self, url, status, body=""):
        if self.enabled:
            return False
        self.enabled = True
        return True

    def marked_blocked(self, url):
        self.marked.append(url)


def test_http_client_escalates_and_retries_once(monkeypatch):
    import core.http_client as client

    calls = []

    def fake_send(url, **kwargs):
        calls.append((url, kwargs))
        if len(calls) == 1:
            return Response(status=403, url=url, body=b"denied")
        return Response(status=200, url=url, body=b"ok")

    stub = StubRotation()
    monkeypatch.setattr(client, "_send_once", fake_send)
    monkeypatch.setattr("core.rotate.get_manager", lambda: stub)

    response = client.request("https://target.example/page")

    assert response.status == 200
    assert calls[0][0] == "https://target.example/page"
    assert calls[1][0] == "https://gw.example/rehunt/page"
    assert calls[1][1]["headers"]["X-Forwarded-For"] == "203.0.113.10"
    assert response.url == "https://target.example/page"


def test_http_client_does_not_loop_after_gateway_block(monkeypatch):
    import core.http_client as client

    calls = []

    def fake_send(url, **kwargs):
        calls.append(url)
        return Response(status=403, url=url)

    stub = StubRotation()
    stub.enabled = True
    monkeypatch.setattr(client, "_send_once", fake_send)
    monkeypatch.setattr("core.rotate.get_manager", lambda: stub)

    response = client.request("https://target.example/")
    assert response.status == 403
    assert calls == ["https://gw.example/rehunt/"]
    assert stub.marked == ["https://target.example/"]
