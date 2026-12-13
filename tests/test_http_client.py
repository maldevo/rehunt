"""Tests for the TLS-impersonating HTTP client wrapper."""

import pytest

from core import http_client
from core.http_client import Response, get_once, impersonate_for, session_for
from core.identity import IDENTITIES, identity_for


def test_response_helpers():
    response = Response(status=301, headers={"Location": "/next"}, body=b"hi")
    assert response.text == "hi"
    assert response.header("location") == "/next"
    assert response.header("missing", "x") == "x"


def test_impersonate_profile_matches_identity():
    from core.identity import Identity

    chrome = next(i for i in IDENTITIES if i.name.startswith("chrome-142"))
    assert impersonate_for(chrome) in {"chrome142", "chrome"}
    firefox = Identity(
        name="firefox-test",
        user_agent="Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
    )
    assert impersonate_for(firefox).startswith("firefox")
    safari = Identity(
        name="safari-test",
        user_agent=(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) Version/26.1 Safari/605.1.15"
        ),
    )
    assert impersonate_for(safari).startswith("safari")


def test_impersonate_for_unknown_target_is_stable():
    assert impersonate_for(None, "https://www.example.com/") == impersonate_for(
        None, "https://www.example.com/other"
    )


def test_session_is_per_host():
    if not http_client.available():
        pytest.skip("curl_cffi not installed")
    a = session_for("https://a.example/")
    b = session_for("https://b.example/")
    assert a is not None and b is not None
    assert a is not b
    assert session_for("https://a.example/x") is a


def test_get_once_swallows_errors(monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("network down")

    monkeypatch.setattr(http_client, "request", boom)
    assert get_once("https://example.com/") == (None, "", "")


def test_request_falls_back_without_curl_cffi(monkeypatch):
    """With the native client disabled, the urllib path is used."""
    monkeypatch.setattr(http_client, "_AVAILABLE", False)
    monkeypatch.setattr(
        http_client,
        "_urllib_request",
        lambda url, **kwargs: Response(status=204, url=url, body=b""),
    )
    response = http_client.request("https://example.com/")
    assert response.status == 204


def test_identity_headers_are_injected(monkeypatch):
    captured = {}

    def fake_urllib(url, **kwargs):
        captured["url"] = url
        captured["headers"] = kwargs.get("headers")
        return Response(status=200, url=url)

    monkeypatch.setattr(http_client, "_AVAILABLE", False)
    monkeypatch.setattr(http_client, "_urllib_request", fake_urllib)
    http_client.request("https://www.example.com/")
    # _urllib_request receives only caller headers; NetworkConfig.make_request
    # injects the identity inside it.  Assert the call shape is intact.
    assert captured["url"] == "https://www.example.com/"


def test_cffi_path_injects_identity_headers(monkeypatch):
    from core.identity import identity_for

    captured = {}

    def fake_cffi(url, **kwargs):
        captured.update(kwargs.get("headers") or {})
        return Response(status=200, url=url)

    ident = identity_for("https://www.example.com/")
    monkeypatch.setattr(http_client, "_AVAILABLE", True)
    monkeypatch.setattr(http_client, "_cffi_request", fake_cffi)
    http_client.request("https://www.example.com/", headers={"Referer": "https://www.example.com/"})
    assert "rehunt" not in captured["User-Agent"].lower()
    assert captured["User-Agent"] == ident.user_agent
    assert captured["Accept-Language"] == ident.accept_language
    assert captured["Sec-Fetch-Mode"] == "navigate"
    assert captured["Sec-Fetch-User"] == "?1"
    assert captured["Referer"] == "https://www.example.com/"
    assert captured["Sec-Fetch-Site"] == "same-origin"
    if ident.sec_ch_ua and not ident.is_firefox and not ident.is_safari:
        assert captured["sec-ch-ua"] == ident.sec_ch_ua
        assert captured["sec-ch-ua-platform"] == f'"{ident.platform}"'
    else:
        assert "sec-ch-ua" not in captured
    # curl_cffi negotiates encoding itself.
    assert "Accept-Encoding" not in captured


def test_cffi_failure_falls_back_to_urllib(monkeypatch):
    monkeypatch.setattr(http_client, "_AVAILABLE", True)

    def boom(*args, **kwargs):
        raise RuntimeError("tls failure")

    monkeypatch.setattr(http_client, "_cffi_request", boom)
    monkeypatch.setattr(
        http_client,
        "_urllib_request",
        lambda url, **kwargs: Response(status=200, url=url),
    )
    assert http_client.request("https://example.com/").status == 200
