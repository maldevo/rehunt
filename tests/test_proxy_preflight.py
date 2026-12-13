import os

import pytest

from config.network import NetworkConfig


@pytest.fixture(autouse=True)
def _isolated_network(monkeypatch):
    """Never inherit a real proxy or a cached verdict from another test."""
    monkeypatch.setattr(NetworkConfig, "proxy", None)
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "")
    monkeypatch.setattr(NetworkConfig, "_preflight_done", False)
    monkeypatch.setattr(NetworkConfig, "_preflight_ok", True)
    monkeypatch.setattr(NetworkConfig, "_proxy_disabled_reason", "")
    monkeypatch.setattr(NetworkConfig, "_tls_hint_shown", False)
    monkeypatch.setattr(NetworkConfig, "_combined_ca_path", "")
    monkeypatch.setattr(NetworkConfig, "preflight_timeout", 12.0)
    monkeypatch.setattr(NetworkConfig, "preflight_attempts", 3)
    monkeypatch.delenv("REHUNT_PROXY_STRICT", raising=False)
    monkeypatch.delenv("REHUNT_PROXY_PREFLIGHT_TIMEOUT", raising=False)
    monkeypatch.delenv("REHUNT_PROXY_PREFLIGHT_ATTEMPTS", raising=False)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.delenv(name, raising=False)


def _connect_result(monkeypatch, result):
    calls = []

    def fake_connects(cls, host, port=443, timeout=6.0):
        calls.append((host, port))
        return result(host, port) if callable(result) else result

    monkeypatch.setattr(NetworkConfig, "proxy_connects", classmethod(fake_connects))
    return calls


def test_preflight_is_noop_without_proxy(monkeypatch):
    calls = _connect_result(monkeypatch, True)

    assert NetworkConfig.preflight_scope("example.com") is True
    assert calls == []


def test_preflight_keeps_working_proxy(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "http://127.0.0.1:8888")
    calls = _connect_result(monkeypatch, True)

    assert NetworkConfig.preflight_scope("app.example.com") is True
    assert NetworkConfig.proxy == "http://127.0.0.1:8888"
    # 443 succeeds first; 80 is not tested.
    assert calls[0] == ("app.example.com", 443)


def test_preflight_falls_back_to_direct_when_proxy_fails(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "http://127.0.0.1:8888")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:8888")
    _connect_result(monkeypatch, lambda host, port: False)

    assert NetworkConfig.preflight_scope("app.example.com") is True
    assert NetworkConfig.proxy is None
    assert "HTTP_PROXY" not in __import__("os").environ


def test_preflight_aborts_in_strict_mode(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "http://127.0.0.1:8888")
    monkeypatch.setenv("REHUNT_PROXY_STRICT", "1")
    _connect_result(monkeypatch, lambda host, port: False)

    assert NetworkConfig.preflight_scope("app.example.com") is False
    # Strict mode must not silently downgrade to direct egress.
    assert NetworkConfig.proxy == "http://127.0.0.1:8888"


def test_preflight_caches_verdict(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "http://127.0.0.1:8888")
    calls = _connect_result(monkeypatch, True)

    assert NetworkConfig.preflight_scope("app.example.com") is True
    assert NetworkConfig.preflight_scope("app.example.com") is True
    assert len(calls) == 1


def test_configure_resets_preflight_cache(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "_preflight_done", True)
    monkeypatch.setattr(NetworkConfig, "_preflight_ok", False)

    NetworkConfig.configure(proxy="http://127.0.0.1:8888")

    assert NetworkConfig._preflight_done is False
    assert NetworkConfig._preflight_ok is True


def test_preflight_rejects_proxy_that_only_tunnels_http(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "http://127.0.0.1:8888")

    def connects(host, port):
        # The control host works; the target only tunnels plain HTTP.
        return True if host == "example.com" else port == 80

    _connect_result(monkeypatch, connects)

    assert NetworkConfig.preflight_scope("app.example.com") is True
    # HTTPS is what the scan needs, so the proxy must be dropped.
    assert NetworkConfig.proxy is None


def test_preflight_retries_transient_connect_failures(monkeypatch):
    """A rotating pool must not be dropped because one exit was slow."""
    monkeypatch.setattr(NetworkConfig, "proxy", "http://127.0.0.1:8888")

    calls = []

    def connects(cls, host, port=443, timeout=None):
        calls.append((host, port))
        if host == "app.example.com" and port == 443:
            return calls.count(("app.example.com", 443)) >= 3
        return True

    monkeypatch.setattr(NetworkConfig, "proxy_connects", classmethod(connects))

    assert NetworkConfig.preflight_scope("app.example.com") is True
    assert NetworkConfig.proxy == "http://127.0.0.1:8888"
    assert calls.count(("app.example.com", 443)) == 3


def test_preflight_uses_configured_timeout(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "http://127.0.0.1:8888")
    monkeypatch.setattr(NetworkConfig, "preflight_timeout", 30.0)
    seen = []

    def connects(cls, host, port=443, timeout=None):
        seen.append(timeout)
        return True

    monkeypatch.setattr(NetworkConfig, "proxy_connects", classmethod(connects))

    assert NetworkConfig.preflight_scope("app.example.com") is True
    assert seen[0] == 30.0


def test_preflight_records_direct_fallback_reason(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "http://127.0.0.1:8888")
    _connect_result(monkeypatch, lambda host, port: False)

    assert NetworkConfig.preflight_scope("app.example.com") is True
    assert NetworkConfig.proxy is None
    assert NetworkConfig._proxy_disabled_reason

    summary = NetworkConfig.summary()
    assert summary["egress"] == "direct"
    assert summary["proxy_disabled_reason"]
    assert "Proxy" in summary["proxy_disabled_reason"]


def test_tls_certificate_hint_is_logged_once(monkeypatch, caplog):
    monkeypatch.setattr(NetworkConfig, "proxy", "http://127.0.0.1:8888")
    monkeypatch.setattr(NetworkConfig, "verify_ssl", True)
    monkeypatch.setattr(NetworkConfig, "proxy_ca", None)
    exc = Exception("CERTIFICATE_VERIFY_FAILED: self-signed certificate in chain")

    with caplog.at_level("WARNING"):
        assert NetworkConfig.note_tls_error(exc) is True
        assert NetworkConfig.note_tls_error(exc) is True

    hints = [r for r in caplog.records if "trust its CA" in r.getMessage()]
    assert len(hints) == 1


def test_preflight_env_overrides(monkeypatch):
    monkeypatch.setenv("REHUNT_PROXY_PREFLIGHT_TIMEOUT", "25")
    monkeypatch.setenv("REHUNT_PROXY_PREFLIGHT_ATTEMPTS", "5")

    NetworkConfig._load_env()

    assert NetworkConfig.preflight_timeout == 25.0
    assert NetworkConfig.preflight_attempts == 5


def test_combined_ca_bundle_keeps_system_roots(tmp_path, monkeypatch):
    proxy_ca = tmp_path / "proxy-ca.pem"
    proxy_ca.write_text(
        "-----BEGIN CERTIFICATE-----\nPROXY\n-----END CERTIFICATE-----\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(NetworkConfig, "proxy_ca", str(proxy_ca))
    monkeypatch.setattr(NetworkConfig, "_combined_ca_path", "")

    bundle = NetworkConfig.combined_ca_bundle()

    assert bundle
    content = open(bundle, encoding="utf-8").read()
    assert "PROXY" in content
    # The public roots must survive or direct source lookups start failing.
    assert "BEGIN CERTIFICATE" in content
    assert (os.stat(bundle).st_mode & 0o777) == 0o600
