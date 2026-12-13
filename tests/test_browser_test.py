"""tests/test_browser_test.py — helpers and budget rules for browser probing."""

from tools.recon.browser_test import BrowserHuntTester, xss_payload, _host


def test_host_extracts_lowercase_hostname():
    assert _host("HTTPS://Example.COM:8443/path?q=1") == "example.com"
    assert _host("not a url") == ""


def test_xss_payload_uses_javascript_for_url_like_parameters():
    assert xss_payload("next", "m1").startswith("javascript:alert(")
    assert xss_payload("redirect_uri", "m1").startswith("javascript:alert(")
    assert xss_payload("returnTo", "m1").startswith("javascript:alert(")


def test_xss_payload_uses_attribute_breaking_markup_otherwise():
    payload = xss_payload("search", "m2")
    assert "<svg/onload=" in payload
    assert "m2" in payload


def test_tester_with_zero_budget_does_not_start(monkeypatch):
    tester = BrowserHuntTester(budget=0)
    assert tester.exhausted is True
    assert tester.start() is False
    assert tester.views == 0


def test_tester_reports_exhausted_after_budget(monkeypatch):
    tester = BrowserHuntTester(budget=2)
    tester.views = 2
    assert tester.exhausted is True
    tester.views = 1
    assert tester.exhausted is False


def test_load_returns_none_without_a_context():
    tester = BrowserHuntTester(budget=3)
    assert tester._load("http://example.com/") is None
    assert tester.views == 0


def test_close_is_idempotent_when_not_started():
    tester = BrowserHuntTester(budget=3)
    tester.close()
    tester.close()
    assert tester._pw is None
    assert tester._browser is None
    assert tester._context is None
