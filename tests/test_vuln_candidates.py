"""Candidate selection, deduplication and prioritisation."""

from tools.recon.vuln.candidate import (
    Candidate,
    build_candidates,
    candidate_dict,
    value_shape,
)


def test_value_shapes():
    assert value_shape("https://example.com/x") == "absolute_url"
    assert value_shape("//example.com/x") == "absolute_url"
    assert value_shape("/account/settings") == "path"
    assert value_shape("159") == "numeric"
    assert value_shape("550e8400-e29b-41d4-a716-446655440000") == "uuid"
    assert value_shape("") == "empty"
    assert value_shape("hello world") == "text"


def test_existing_findings_become_candidates():
    findings = [{
        "category": "open_redirect",
        "url": "https://app.example.com/login?next=/home",
        "param": "next",
        "confidence": "probe_sent",
        "evidence": "redirected to callback",
        "test_type": "dynamic",
    }]
    candidates = build_candidates("example.com", [], findings)

    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate.category == "open_redirect"
    assert candidate.params == ["next"]
    assert "finding" in candidate.sources
    assert candidate.priority >= 60


def test_url_parameters_are_classified_by_semantics():
    urls = [
        "https://app.example.com/redirect?next=/home",
        "https://app.example.com/fetch?url=https://example.org",
        "https://app.example.com/search?q=hello",
    ]
    candidates = build_candidates("example.com", urls, [])

    by_category = {}
    for candidate in candidates:
        by_category.setdefault(candidate.category, []).append(candidate)

    assert any(c.param == "next" for c in by_category["open_redirect"])
    assert any(c.param == "url" for c in by_category["ssrf"])
    assert any(c.param == "q" for c in by_category["xss"])


def test_analytics_parameters_are_not_xss_candidates():
    candidates = build_candidates(
        "example.com",
        ["https://app.example.com/page?utm_source=newsletter&fbclid=abc"],
        [],
    )
    assert not [c for c in candidates if c.category == "xss"]


def test_candidates_are_deduplicated_across_urls():
    urls = [
        "https://app.example.com/search?q=one",
        "https://app.example.com/search?q=two",
        "https://APP.example.com/search?q=three",
    ]
    candidates = build_candidates("example.com", urls, [])
    xss = [c for c in candidates if c.category == "xss"]

    assert len(xss) == 1
    assert xss[0].path == "/search"


def test_findings_and_urls_merge_provenance():
    findings = [{
        "category": "ssrf",
        "url": "https://app.example.com/fetch?url=https://x",
        "param": "url",
        "confidence": "probe_sent",
        "evidence": "callback probe sent",
        "test_type": "dynamic",
    }]
    urls = ["https://app.example.com/fetch?url=https://x"]
    candidates = build_candidates("example.com", urls, findings)
    ssrf = [c for c in candidates if c.category == "ssrf"]

    assert len(ssrf) == 1
    assert {"finding", "urls"} <= set(ssrf[0].sources)
    assert ssrf[0].signals.get("probe_sent") is True


def test_dom_candidate_from_javascript():
    body = (
        "var q = location.hash.substring(1);"
        "document.getElementById('x').innerHTML = q;"
    )
    candidates = build_candidates(
        "example.com", [], [], [("https://app.example.com/app.js", body)]
    )
    dom = [c for c in candidates if c.subtype == "dom"]

    assert len(dom) == 1
    assert dom[0].signals["dom"] is True
    assert "location.hash" in dom[0].signals["dom_sources"]
    assert "innerhtml" in dom[0].signals["dom_sinks"]


def test_off_scope_urls_are_ignored():
    candidates = build_candidates(
        "example.com",
        ["https://evil.example.org/search?q=x"],
        [],
    )
    assert candidates == []


def test_priority_orders_semantic_candidates_first():
    candidates = build_candidates(
        "example.com",
        [
            "https://app.example.com/search?q=hello",
            "https://app.example.com/login?next=https://example.org",
        ],
        [],
    )
    top = candidates[0]
    assert top.category == "open_redirect"


def test_candidate_dict_contains_provenance():
    candidate = Candidate(
        category="xss", url="https://app.example.com/s?q=1", params=["q"],
        sources=["urls"], signals={"dom": True},
    )
    payload = candidate_dict(candidate)

    assert payload["id"] == candidate.id
    assert payload["host"] == "app.example.com"
    assert payload["signals"]["dom"] is True
