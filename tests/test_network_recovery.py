import errno
import socket
import urllib.error

import pytest

import core.connectivity as connectivity
import tools.base as base_module
from tools.base import BaseTool


class _Proc:
    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _DummyTool(BaseTool):
    name = "dummy"

    def run(self, *args, **kwargs):
        return self.execute(["dummy"])


@pytest.fixture(autouse=True)
def _recovery_env(monkeypatch):
    """Fast, isolated retry settings for every test."""
    monkeypatch.setattr(connectivity, "_offline", False)
    monkeypatch.setattr(connectivity, "_offline_reason", "")
    monkeypatch.setattr(connectivity, "_offline_since", 0.0)
    monkeypatch.setattr(connectivity, "_last_wait_failed_at", 0.0)
    monkeypatch.setattr(connectivity, "_probe_at", 0.0)
    monkeypatch.setattr(connectivity, "_probe_ok", True)
    monkeypatch.setenv("REHUNT_NET_BACKOFF", "0")
    monkeypatch.setenv("REHUNT_NET_RETRIES", "2")
    monkeypatch.setenv("REHUNT_NET_MAX_WAIT", "1")
    monkeypatch.setenv("REHUNT_NET_HTTP_WAIT", "1")


def test_transient_network_errors_are_detected():
    assert connectivity.is_transient_error(
        urllib.error.URLError(socket.gaierror(-2, "Name or service not known"))
    )
    assert connectivity.is_transient_error(TimeoutError("timed out"))
    assert connectivity.is_transient_error(ConnectionResetError("reset"))
    assert connectivity.is_transient_error(
        OSError(errno.ENETUNREACH, "Network is unreachable")
    )
    assert connectivity.is_transient_error(
        RuntimeError("temporary failure in name resolution")
    )


def test_http_errors_and_app_errors_are_not_retried():
    assert not connectivity.is_transient_error(
        urllib.error.HTTPError("https://x/", 403, "Forbidden", {}, None)
    )
    assert not connectivity.is_transient_text("HTTP 403 Forbidden")
    assert not connectivity.is_transient_text("unknown option: --bogus")


def test_retry_call_retries_a_short_blip(monkeypatch):
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] < 3:
            raise ConnectionResetError("reset by peer")
        return "ok"

    monkeypatch.setattr(connectivity, "probe", lambda force=False: True)
    assert connectivity.retry_call(flaky, "test request") == "ok"
    assert calls["n"] == 3


def test_retry_call_waits_for_connectivity_to_return(monkeypatch):
    calls = {"n": 0}
    probes = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise ConnectionResetError("reset by peer")
        return "ok"

    def fake_probe(force=False):
        probes["n"] += 1
        return probes["n"] >= 2  # offline once, then back

    monkeypatch.setattr(connectivity, "probe", fake_probe)
    assert connectivity.retry_call(flaky, "test request") == "ok"
    assert calls["n"] == 2
    assert connectivity.is_offline() is False


def test_retry_call_gives_up_after_the_budget(monkeypatch):
    monkeypatch.setattr(connectivity, "probe", lambda force=False: False)

    def always_offline():
        raise ConnectionResetError("reset by peer")

    with pytest.raises(ConnectionResetError):
        connectivity.retry_call(
            always_offline, "test request", max_wait_seconds=0.01
        )


def test_retrying_opener_recovers_transparently(monkeypatch):
    class _Opener:
        def __init__(self):
            self.calls = 0

        def open(self, *args, **kwargs):
            self.calls += 1
            if self.calls == 1:
                raise urllib.error.URLError(
                    socket.gaierror(-2, "Name or service not known")
                )
            return "response"

    monkeypatch.setattr(connectivity, "probe", lambda force=False: True)
    opener = _Opener()
    wrapper = connectivity.RetryingOpener(opener, max_wait_seconds=1)
    assert wrapper.open("https://example.com/") == "response"
    assert opener.calls == 2


def test_tool_retries_after_a_network_error(monkeypatch):
    responses = [
        _Proc(1, stderr="Temporary failure in name resolution"),
        _Proc(0, stdout="https://a.example.com\n"),
    ]
    monkeypatch.setattr(base_module.subprocess, "run", lambda *a, **k: responses.pop(0))
    monkeypatch.setattr(connectivity, "probe", lambda force=False: True)

    result = _DummyTool().execute(["dummy"])
    assert result.success is True
    assert result.attempts == 2
    assert result.data == ["https://a.example.com"]


def test_tool_does_not_retry_an_ordinary_failure(monkeypatch):
    monkeypatch.setattr(
        base_module.subprocess, "run",
        lambda *a, **k: _Proc(1, stderr="unknown option: --bogus"),
    )
    monkeypatch.setattr(connectivity, "probe", lambda force=False: True)

    result = _DummyTool().execute(["dummy"])
    assert result.success is False
    assert result.attempts == 1


def test_tool_does_not_retry_a_target_timeout_while_online(monkeypatch):
    def fail(*args, **kwargs):
        raise base_module.subprocess.TimeoutExpired(cmd="dummy", timeout=1)

    monkeypatch.setattr(base_module.subprocess, "run", fail)
    monkeypatch.setattr(connectivity, "probe", lambda force=False: True)

    result = _DummyTool().execute(["dummy"], timeout=1)
    assert result.success is False
    assert result.attempts == 1
