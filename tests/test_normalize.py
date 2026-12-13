from core.normalize import (
    host_of,
    is_ip,
    normalize_host,
    normalize_host_port,
    normalize_url,
    normalize_value,
)


def test_normalize_host_variants():
    assert normalize_host("HTTPS://Example.COM/path") == "example.com"
    assert normalize_host("*.example.com") == "example.com"
    assert normalize_host("example.com:8443") == "example.com"
    assert normalize_host("127.0.0.1") == "127.0.0.1"
    assert normalize_host("not a host") is None


def test_normalize_url_is_stable():
    assert normalize_url("https://Example.COM:443/a?b=2&a=1#frag") == "https://example.com/a?a=1&b=2"
    assert normalize_url("http://example.com:80") == "http://example.com/"
    assert normalize_url("ftp://example.com") == "ftp://example.com/"


def test_host_port_and_ip():
    assert normalize_host_port("Example.com:443") == "example.com:443"
    assert normalize_host_port("example.com:99999") is None
    assert host_of("https://a.example.com/x") == "a.example.com"
    assert is_ip("10.0.0.1")
    assert not is_ip("example.com")


def test_normalize_value_keeps_free_text():
    line = "[HIGH] API Endpoint -> https://example.com/api"
    assert normalize_value(line) == line
