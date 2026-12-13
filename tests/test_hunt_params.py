from roles.recon.hunt import _is_host_block
from tools.recon.hunt import (
    REDIRECT_PARAMS,
    SSRF_PARAMS,
    param_name_matches,
)


def test_redirect_composed_names_are_recognised():
    for name in (
        "success_redirect_url",
        "redirectTo",
        "returnTo",
        "callbackUrl",
        "next_url",
        "continue_uri",
        "redirect_uri",
        "url",
    ):
        assert param_name_matches(name, REDIRECT_PARAMS), name


def test_search_and_filter_params_are_not_redirect_sinks():
    for name in ("q", "query", "search", "page", "id", "sort", "lang"):
        assert not param_name_matches(name, REDIRECT_PARAMS), name


def test_ssrf_composed_names_are_recognised():
    for name in (
        "callbackUrl",
        "image_url",
        "fetch_url",
        "webhook",
        "url",
        "dest",
    ):
        assert param_name_matches(name, SSRF_PARAMS), name


def test_short_fragments_do_not_overmatch_ssrf():
    assert param_name_matches("url", SSRF_PARAMS)
    assert not param_name_matches("my_uri_thing", SSRF_PARAMS)
    assert not param_name_matches("hostname", SSRF_PARAMS)
    assert not param_name_matches("apikey", SSRF_PARAMS)


def test_host_block_policy_keeps_endpoint_refusals_local():
    # A 403/406/451 can be a per-path WAF rule or a missing route.
    assert not _is_host_block("blocked (403)")
    assert not _is_host_block("blocked (406)")
    assert not _is_host_block("blocked (451)")
    # Rate limits and server-wide refusals stop the host.
    assert _is_host_block("blocked (429)")
    assert _is_host_block("blocked (503)")
