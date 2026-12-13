from roles.recon.hunt import HuntVulnsRole
from roles.recon.screenshots import _screenshot_candidates


def test_hunt_candidates_skip_static_assets():
    assert not HuntVulnsRole._is_static("https://example.com/search")
    assert not HuntVulnsRole._is_static("https://example.com/api/v1/users?id=1")
    assert HuntVulnsRole._is_static("https://example.com/logo.png")
    assert HuntVulnsRole._is_static("https://example.com/app.min.js")
    assert HuntVulnsRole._is_static("https://example.com/fonts/a.woff2")


def test_screenshot_candidates_are_scheme_specific():
    assert _screenshot_candidates("http://www.example.com/")[0] == "http---www.example.com-80.png"
    assert _screenshot_candidates("https://www.example.com/")[0] == "https---www.example.com-443.png"
    assert (
        _screenshot_candidates("https://www.example.com:8443/x")[0]
        == "https---www.example.com-8443.png"
    )


def test_web_target_filter_skips_non_http_ports():
    from roles.recon.live import _is_web_target

    assert _is_web_target("example.com")
    assert _is_web_target("example.com:443")
    assert _is_web_target("example.com:8443")
    assert _is_web_target("example.com:9001")
    assert not _is_web_target("example.com:21")
    assert not _is_web_target("example.com:22")
    assert not _is_web_target("example.com:3306")


def test_canonical_ports_rescue_https_when_scan_only_found_nonstandard():
    from roles.recon.live import _with_canonical_ports

    result = _with_canonical_ports(["app.example.com:8443"])

    assert result[0] == "app.example.com:8443"
    assert "app.example.com:443" in result
    assert "app.example.com:80" in result


def test_canonical_ports_leave_standard_ports_alone():
    from roles.recon.live import _with_canonical_ports

    assert _with_canonical_ports(["example.com:443"]) == ["example.com:443"]
    assert _with_canonical_ports(["example.com:80", "example.com:8080"]) == [
        "example.com:80",
        "example.com:8080",
    ]


def test_canonical_ports_skip_https_for_bare_hostname_but_add_http():
    from roles.recon.live import _with_canonical_ports

    assert _with_canonical_ports(["example.com"]) == ["example.com", "example.com:80"]


def test_canonical_ports_handle_ipv6_and_do_not_duplicate():
    from roles.recon.live import _with_canonical_ports

    result = _with_canonical_ports(["[2001:db8::1]:8443", "[2001:db8::1]:443"])

    assert result == ["[2001:db8::1]:8443", "[2001:db8::1]:443"]
    assert len(result) == len(set(result))
