import os
import sys

import pytest

from config.network import NetworkConfig


@pytest.fixture(autouse=True)
def _isolated_network(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", None)
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "")
    monkeypatch.setattr(NetworkConfig, "_preflight_done", False)
    monkeypatch.setattr(NetworkConfig, "_preflight_ok", True)
    for name in (
        "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
        "ALL_PROXY", "all_proxy", "REHUNT_PROXY_STRICT",
        "REHUNT_PROXY_ALLOW_DIRECT",
    ):
        monkeypatch.delenv(name, raising=False)


# ── CLI flags ────────────────────────────────────────────────────────────

def test_socks5_hostname_flag_maps_to_remote_dns():
    from rehunt import _extract_global_flags

    flags, rest = _extract_global_flags(
        ["--socks5-hostname", "127.0.0.1:9050", "recon", "example.com"]
    )

    assert flags["proxy"] == "socks5h://127.0.0.1:9050"
    assert rest == ["recon", "example.com"]


def test_socks5_flag_maps_to_local_dns():
    from rehunt import _extract_global_flags

    flags, _ = _extract_global_flags(
        ["recon", "example.com", "--socks5", "127.0.0.1:9050"]
    )

    assert flags["proxy"] == "socks5://127.0.0.1:9050"


def test_socks_flags_accept_equals_form_and_default_port():
    from rehunt import _extract_global_flags

    flags, _ = _extract_global_flags(["--socks5=127.0.0.1:1080", "x"])
    assert flags["proxy"] == "socks5://127.0.0.1:1080"

    flags, _ = _extract_global_flags(["--socks5-hostname", "127.0.0.1", "x"])
    assert flags["proxy"] == "socks5h://127.0.0.1:1080"


def test_tor_flag_uses_default_tor_port():
    from rehunt import _extract_global_flags

    flags, _ = _extract_global_flags(["--tor", "recon", "example.com"])
    assert flags["proxy"] == "socks5h://127.0.0.1:9050"


def test_explicit_proxy_wins_over_tor():
    """--tor must not silently bypass Burp/ZAP."""
    from rehunt import _extract_global_flags

    flags, rest = _extract_global_flags(
        ["recon", "example.com", "--tor", "--proxy", "http://127.0.0.1:8080"]
    )

    assert flags["proxy"] == "http://127.0.0.1:8080"
    assert flags["chain_socks"] == "socks5h://127.0.0.1:9050"
    assert rest == ["recon", "example.com"]


def test_explicit_proxy_wins_over_socks5():
    from rehunt import _extract_global_flags

    flags, _ = _extract_global_flags(
        ["--socks5", "127.0.0.1:9050", "--proxy", "http://127.0.0.1:8080", "x"]
    )

    assert flags["proxy"] == "http://127.0.0.1:8080"
    assert flags["chain_socks"] == "socks5://127.0.0.1:9050"


def test_proxy_only_has_no_chain():
    from rehunt import _extract_global_flags

    flags, _ = _extract_global_flags(["--proxy", "http://127.0.0.1:8080", "x"])

    assert flags["proxy"] == "http://127.0.0.1:8080"
    assert "chain_socks" not in flags


def test_socks_proxy_with_tor_needs_no_chain_notice():
    """Two SOCKS hops make no sense: the explicit proxy just wins."""
    from rehunt import _extract_global_flags

    flags, _ = _extract_global_flags(
        ["--proxy", "socks5://127.0.0.1:1080", "--tor", "x"]
    )

    assert flags["proxy"] == "socks5://127.0.0.1:1080"
    assert "chain_socks" not in flags


# ── tool configuration ───────────────────────────────────────────────────

def test_socks5h_is_normalised_for_each_tool(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "socks5h://127.0.0.1:9050")
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "socks5h")

    # httpx-toolkit only understands socks5://.
    assert NetworkConfig.get_httpx_args() == [
        "-proxy", "socks5://127.0.0.1:9050"
    ]
    # Chromium also speaks socks5://.
    assert NetworkConfig.get_playwright_launch_args()["proxy"]["server"] == (
        "socks5://127.0.0.1:9050"
    )
    # curl keeps socks5h for remote DNS.
    assert NetworkConfig.get_curl_args()[:2] == [
        "-x", "socks5h://127.0.0.1:9050"
    ]


def test_socks_environment_sets_go_and_curl_dialects(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "socks5h://127.0.0.1:9050")
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "socks5h")

    env = NetworkConfig.get_env()

    assert env["HTTP_PROXY"] == "socks5://127.0.0.1:9050"   # Go
    assert env["http_proxy"] == "socks5h://127.0.0.1:9050"  # curl
    assert env["ALL_PROXY"] == "socks5h://127.0.0.1:9050"


def test_disable_proxy_clears_all_proxy_variables(monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "socks5h://127.0.0.1:9050")

    NetworkConfig.disable_proxy()

    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"):
        assert name not in os.environ


# ── preflight policy ─────────────────────────────────────────────────────

def _connects(monkeypatch, control_ok, target_ok):
    def fake(cls, host, port=443, timeout=6.0):
        return control_ok if host == "example.com" else target_ok

    monkeypatch.setattr(
        NetworkConfig, "proxy_connects", classmethod(fake)
    )


def test_socks_preflight_keeps_proxy_when_only_the_target_blocks(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "socks5h://127.0.0.1:9050")
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "socks5h")
    _connects(monkeypatch, control_ok=True, target_ok=False)

    assert NetworkConfig.preflight_scope("blocked.example") is True
    # No direct-egress fallback: Tor stays on.
    assert NetworkConfig.proxy == "socks5h://127.0.0.1:9050"


def test_socks_preflight_aborts_when_tor_is_down(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "socks5h://127.0.0.1:9050")
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "socks5h")
    _connects(monkeypatch, control_ok=False, target_ok=False)

    assert NetworkConfig.preflight_scope("example.com") is False
    assert NetworkConfig.proxy == "socks5h://127.0.0.1:9050"


def test_socks_preflight_can_opt_into_direct_egress(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "socks5h://127.0.0.1:9050")
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "socks5h")
    monkeypatch.setenv("REHUNT_PROXY_ALLOW_DIRECT", "1")
    _connects(monkeypatch, control_ok=False, target_ok=False)

    assert NetworkConfig.preflight_scope("example.com") is True
    assert NetworkConfig.proxy is None


# ── SOCKS health check ───────────────────────────────────────────────────

class _FakeSock:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def set_proxy(self, *args, **kwargs):
        self.proxy = (args, kwargs)

    def settimeout(self, timeout):
        self.timeout = timeout

    def connect(self, address):
        if address[0].startswith("fail"):
            raise OSError("no route")


class _FakeSocks:
    SOCKS4 = 4
    SOCKS5 = 5

    def socksocket(self):
        return _FakeSock()


def test_proxy_connects_uses_socks_handshake(monkeypatch):
    monkeypatch.setitem(sys.modules, "socks", _FakeSocks())
    monkeypatch.setattr(NetworkConfig, "proxy", "socks5h://127.0.0.1:9050")
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "socks5h")

    assert NetworkConfig.proxy_connects("example.com", 443) is True
    assert NetworkConfig.proxy_connects("fail.example", 443) is False


# ── PySocks side effects ─────────────────────────────────────────────────

class _FakeSocketModule:
    AF_INET = 2
    AF_INET6 = 10

    def __init__(self):
        self.getaddrinfo = self._original

    def _original(self, host, port, family=0, type=0, proto=0, flags=0):
        rows = [
            (self.AF_INET6, 1, 6, "", (host, port, 0, 0)),
            (self.AF_INET, 1, 6, "", (host, port)),
        ]
        if family:
            rows = [row for row in rows if row[0] == family]
        return rows


def test_socks_patch_drops_ipv6_results(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "_socks_ipv4_patched", False)
    fake = _FakeSocketModule()

    NetworkConfig._patch_socks_ipv4(fake)

    families = [row[0] for row in fake.getaddrinfo("crt.sh", 443)]
    assert families == [fake.AF_INET]


def test_socks_patch_keeps_ipv6_literals_working(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "_socks_ipv4_patched", False)
    fake = _FakeSocketModule()

    def only_v6(host, port, family=0, type=0, proto=0, flags=0):
        if family == fake.AF_INET:
            raise OSError("no A records")
        return [(fake.AF_INET6, 1, 6, "", (host, port, 0, 0))]

    fake.getaddrinfo = only_v6
    NetworkConfig._patch_socks_ipv4(fake)

    rows = fake.getaddrinfo("ipv6-only.example", 443)
    assert rows[0][0] == fake.AF_INET6


def test_raw_socket_is_the_unpatched_class(monkeypatch):
    import socket

    original = socket.socket
    monkeypatch.setattr(socket, "_rehunt_raw_socket", original, raising=False)
    monkeypatch.setattr(socket, "socket", object)  # simulate PySocks

    assert NetworkConfig.raw_socket() is original


def test_connectivity_probe_uses_direct_connect(monkeypatch):
    import core.connectivity as connectivity

    used = {}

    class _Sock:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_direct(cls, address, timeout=3.0):
        used["address"] = address
        return _Sock()

    monkeypatch.setattr(
        NetworkConfig, "direct_connect", classmethod(fake_direct)
    )
    monkeypatch.setattr(
        connectivity, "_probe_target", lambda: ("127.0.0.1", 9050)
    )

    assert connectivity._do_probe() is True
    assert used["address"] == ("127.0.0.1", 9050)
