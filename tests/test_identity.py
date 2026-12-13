"""Tests for realistic browser identities (core.identity + NetworkConfig)."""

import urllib.request

from core.identity import (
    IDENTITIES,
    batch_identity,
    headers_for,
    headers_for_identity,
    host_of,
    identity_for,
    random_identity,
    supported_encodings,
)


def test_pool_has_no_tool_branding():
    for ident in IDENTITIES:
        assert "Rehunt" not in ident.user_agent
        assert "rehunt" not in ident.user_agent.lower()
        assert ident.user_agent.startswith("Mozilla/5.0")


def test_pool_has_current_variety():
    names = {ident.name for ident in IDENTITIES}
    assert any("chrome" in name for name in names)
    assert any("edge" in name for name in names)
    assert any("android" in name for name in names)
    # The pool is Chromium-only on purpose: Playwright launches Chromium, and a
    # Firefox/Safari UA would contradict Chromium's client hints.
    assert not any("firefox" in name or "safari" in name for name in names)
    # Versions must not look ancient.
    import re

    for ident in IDENTITIES:
        match = re.search(r"(?:Chrome|Firefox|rv:|Version)/(\d+)", ident.user_agent)
        assert match, ident.user_agent
        major = int(match.group(1))
        minimum = 18 if ident.is_safari else 100
        assert major >= minimum, ident.user_agent


def test_host_of_variants():
    assert host_of("https://www.example.com/path?q=1") == "www.example.com"
    assert host_of("www.example.com:8443") == "www.example.com"
    assert host_of("user:pass@example.com/x") == "example.com"
    assert host_of("") == ""


def test_identity_for_is_stable_per_host():
    assert identity_for("www.example.com") is identity_for("www.example.com")
    assert identity_for("https://www.example.com/a") is identity_for("www.example.com")


def test_identity_varies_across_hosts():
    hosts = [f"host{i}.example" for i in range(40)]
    picked = {identity_for(host).name for host in hosts}
    assert len(picked) > 1


def test_random_identity_deterministic_with_seed():
    assert random_identity("seed") is random_identity("seed")


def test_chrome_headers_are_coherent():
    ident = next(i for i in IDENTITIES if i.name.startswith("chrome-142-windows"))
    headers = headers_for_identity(ident)
    assert headers["User-Agent"] == ident.user_agent
    assert headers["sec-ch-ua"] == ident.sec_ch_ua
    assert headers["sec-ch-ua-mobile"] == "?0"
    assert headers["sec-ch-ua-platform"] == '"Windows"'
    assert headers["Sec-Fetch-Mode"] == "navigate"
    assert headers["Sec-Fetch-Dest"] == "document"
    assert headers["Upgrade-Insecure-Requests"] == "1"
    assert headers["Sec-Fetch-User"] == "?1"
    assert "de-CH" in headers["Accept-Language"]


def test_firefox_sends_no_client_hints():
    from core.identity import Identity

    ident = Identity(
        name="firefox-test",
        user_agent="Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
    )
    headers = headers_for_identity(ident)
    assert not any(name.lower().startswith("sec-ch-ua") for name in headers)


def test_safari_sends_no_client_hints_and_safari_encoding():
    from core.identity import Identity

    ident = Identity(
        name="safari-test",
        user_agent=(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) Version/26.1 Safari/605.1.15"
        ),
    )
    headers = headers_for_identity(ident)
    assert not any(name.lower().startswith("sec-ch-ua") for name in headers)
    assert "zstd" not in headers["Accept-Encoding"]


def test_accept_encoding_only_advertises_decodable_codecs():
    enc = supported_encodings("chrome")
    assert "gzip" in enc and "deflate" in enc
    try:
        import brotli  # noqa: F401

        assert "br" in enc
    except ImportError:
        assert "br" not in enc


def test_fetch_metadata_for_xhr():
    headers = headers_for("https://api.example.com/graphql", accept="xhr")
    assert headers["Sec-Fetch-Mode"] == "cors"
    assert headers["Sec-Fetch-Dest"] == "empty"
    assert headers["Accept"].startswith("application/json")
    assert "Upgrade-Insecure-Requests" not in headers


def test_referer_sets_same_origin_site():
    headers = headers_for(
        "https://example.com/a",
        accept="document",
        referer="https://example.com/",
    )
    assert headers["Referer"] == "https://example.com/"
    assert headers["Sec-Fetch-Site"] == "same-origin"


def test_extra_referer_updates_fetch_site():
    from core.identity import apply_fetch_metadata

    headers = headers_for("https://app.example.com/page?q=1")
    headers["Referer"] = "https://oob.example.net/x"
    apply_fetch_metadata("https://app.example.com/page?q=1", headers)

    assert headers["Sec-Fetch-Site"] == "cross-site"
    assert headers["Sec-Fetch-Mode"] == "navigate"
    assert headers["Sec-Fetch-User"] == "?1"


def test_extra_referer_same_site():
    from core.identity import apply_fetch_metadata

    headers = headers_for("https://api.example.com/x")
    headers["Referer"] = "https://www.example.com/"
    apply_fetch_metadata("https://api.example.com/x", headers)

    assert headers["Sec-Fetch-Site"] == "same-site"


def test_batch_identity_returns_ua_and_header_pairs():
    user_agent, pairs = batch_identity("scope.example")
    assert user_agent.startswith("Mozilla/5.0")
    assert any(pair.lower().startswith("accept:") for pair in pairs)
    assert not any(pair.lower().startswith("accept-encoding") for pair in pairs)
    assert not any("rehunt" in pair.lower() for pair in pairs)


def test_network_config_make_request_uses_identity():
    from config.network import NetworkConfig

    request = NetworkConfig.make_request("https://www.example.com/")
    assert isinstance(request, urllib.request.Request)
    header_map = {key.lower(): value for key, value in request.header_items()}
    assert "rehunt" not in header_map["user-agent"].lower()
    assert header_map["sec-fetch-mode"] == "navigate"
    assert header_map["sec-fetch-user"] == "?1"
    assert "accept-language" in header_map


def test_make_request_referer_is_coherent():
    from config.network import NetworkConfig

    request = NetworkConfig.make_request(
        "https://www.example.com/", extra_headers={"Referer": "https://oob.example/x"}
    )
    header_map = {key.lower(): value for key, value in request.header_items()}
    assert header_map["referer"] == "https://oob.example/x"
    assert header_map["sec-fetch-site"] == "cross-site"
    assert header_map["sec-fetch-mode"] == "navigate"
    assert header_map["sec-fetch-user"] == "?1"


def test_network_config_identity_can_be_disabled(monkeypatch):
    from config.network import NetworkConfig

    monkeypatch.setattr(NetworkConfig, "use_identity", False)
    monkeypatch.setattr(NetworkConfig, "user_agent", "Custom-UA/1.0")
    headers = NetworkConfig.identity_headers("https://example.com/")
    assert headers == {"User-Agent": "Custom-UA/1.0"}


def test_playwright_context_args_coherent():
    from config.network import NetworkConfig

    assert NetworkConfig.use_identity
    ctx = NetworkConfig.get_playwright_context_args("www.example.com")
    ident = identity_for("www.example.com")
    assert ctx["user_agent"] == ident.user_agent
    assert ctx["locale"] == ident.locale
    assert ctx["viewport"] == {"width": ident.viewport[0], "height": ident.viewport[1]}
    extra = ctx.get("extra_http_headers", {})
    # Per-request headers must come from Chromium, not the context: a static
    # Sec-Fetch-Dest/document breaks images and scripts.
    assert "Accept" not in extra
    assert "Accept-Language" not in extra
    assert "Upgrade-Insecure-Requests" not in extra
    assert not any(name.lower().startswith("sec-fetch") for name in extra)
    if ident.sec_ch_ua and not ident.is_firefox and not ident.is_safari:
        assert extra["sec-ch-ua"] == ident.sec_ch_ua
        assert extra["sec-ch-ua-platform"] == f'"{ident.platform}"'
    else:
        assert not extra
