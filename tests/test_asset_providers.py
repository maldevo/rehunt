"""Subdomain API providers are enabled by their keys and exported to binaries."""

import pytest

from config.apis import enabled_providers, export_env, has_key, redact
from roles.recon.assets import AssetDiscoveryRole
from tools.recon import api_sources


@pytest.fixture(autouse=True)
def _provider_env(monkeypatch):
    for name in (
        "SHODAN_API_KEY", "SHODAN_KEY", "SECURITYTRAILS_API_KEY",
        "VIRUSTOTAL_API_KEY", "VT_API_KEY", "ALIENVAULT_API_KEY",
        "CHAOS_API_KEY", "CHAOS_KEY", "PDCP_API_KEY", "FULLHUNT_API_KEY",
        "ZOOMEYE_API_KEY", "CERTSPOTTER_API_KEY", "GREYNOISE_API_KEY",
        "CENSYS_API_KEY", "VIEWDNS_API_KEY", "WHOISFREAKS_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)


def test_provider_is_enabled_only_when_its_key_is_present(monkeypatch):
    assert "shodan" not in enabled_providers("example.com")
    monkeypatch.setenv("SHODAN_API_KEY", "shodan-key")
    assert "shodan" in enabled_providers("example.com", kind="subdomain")


def test_chaos_key_is_exported_as_pdcp_key(monkeypatch):
    monkeypatch.setenv("CHAOS_API_KEY", "chaos-key")
    env = export_env("example.com")

    assert env["PDCP_API_KEY"] == "chaos-key"
    assert env["CHAOS_API_KEY"] == "chaos-key"
    assert env["CHAOS_KEY"] == "chaos-key"


def test_shodan_key_is_exported(monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "shodan-key")
    env = export_env("example.com")
    assert env["SHODAN_API_KEY"] == "shodan-key"


def test_build_provider_tools_only_includes_subdomain_providers(monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "s")
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "st")
    monkeypatch.setenv("GREYNOISE_API_KEY", "gn")

    tools = api_sources.build_provider_tools("example.com")
    names = {tool.name for tool in tools}

    assert {"shodan", "securitytrails"} <= names
    assert "greynoise" not in names       # context-only, not subdomain


def test_provider_tool_redacts_the_key():
    assert "secret" not in redact("supersecretvalue")
    assert redact("supersecretvalue").endswith("alue")


def test_extractors_normalise_and_scope_results():
    assert api_sources._extract_shodan(
        {"subdomains": ["api", "www"]}, "example.com"
    ) == ["api.example.com", "www.example.com"]

    vt = api_sources._extract_virustotal(
        {"data": [{"id": "api.example.com"}, {"id": "evil.example.org"}]},
        "example.com",
    )
    assert vt == ["api.example.com"]

    cert = api_sources._extract_certspotter(
        [{"dns_names": ["a.example.com", "b.example.com"]}], "example.com"
    )
    assert cert == ["a.example.com", "b.example.com"]


def test_asset_discovery_uses_chaos_when_configured(monkeypatch, tmp_path):
    monkeypatch.setenv("CHAOS_KEY", "chaos-key")
    monkeypatch.setenv("SHODAN_API_KEY", "shodan-key")

    assert has_key("chaos") is True
    assert has_key("shodan") is True

    role = AssetDiscoveryRole()
    captured: dict = {}

    monkeypatch.setattr(role, "create_directory", lambda *a, **k: tmp_path)
    monkeypatch.setattr(
        role,
        "run_tools",
        lambda tools, **kwargs: captured.update(names=[t.name for t in tools]) or [],
    )
    monkeypatch.setattr(role, "merge_results", lambda results: [])
    monkeypatch.setattr(role, "print_summary", lambda *a, **k: None)

    role.run("example.com", memory=None)

    assert "chaos" in captured["names"]
    assert "shodan" in captured["names"]
    # Keys from apis.conf are exported for the binaries too.
    import os

    assert os.environ.get("PDCP_API_KEY") == "chaos-key"
