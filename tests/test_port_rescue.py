import pytest

from roles.recon import ports as ports_role


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setattr(ports_role, "_tcp_open", lambda h, p, t: p in {80, 443})


def test_split_host_variants():
    assert ports_role._split_host("example.com") == ("example.com", None)
    assert ports_role._split_host("example.com:8443") == ("example.com", 8443)
    assert ports_role._split_host("[::1]:443") == ("[::1]", 443)
    assert ports_role._split_host("") == ("", None)


def test_rescue_adds_both_canonical_ports_when_scan_was_empty():
    rescued = ports_role._rescue_canonical_ports(["example.com"], set())
    assert rescued == ["example.com:80", "example.com:443"]


def test_rescue_skips_ports_already_found():
    found = {"example.com:80", "example.com:443"}
    assert ports_role._rescue_canonical_ports(["example.com"], found) == []


def test_rescue_only_missing_port():
    rescued = ports_role._rescue_canonical_ports(["example.com"], {"example.com:80"})
    assert rescued == ["example.com:443"]


def test_rescue_ignores_failed_connects(monkeypatch):
    monkeypatch.setattr(ports_role, "_tcp_open", lambda h, p, t: False)
    assert ports_role._rescue_canonical_ports(["example.com"], set()) == []


def test_rescue_caps_hosts(monkeypatch):
    seen = []

    def fake_open(host, port, timeout):
        seen.append(host)
        return False

    monkeypatch.setattr(ports_role, "_tcp_open", fake_open)
    hosts = [f"h{i}.example" for i in range(ports_role._MAX_RESCUE_HOSTS + 5)]
    ports_role._rescue_canonical_ports(hosts, set())
    assert len(set(seen)) <= ports_role._MAX_RESCUE_HOSTS
