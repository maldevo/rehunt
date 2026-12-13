"""Tests for the target-specific endpoint-intelligence engine."""

import json

import pytest

from tools.recon.intel import IntelInput, build
from tools.recon.intel.artifacts import parse_artifact
from tools.recon.intel.compound import generate_compounds
from tools.recon.intel.history import candidates_from_urls
from tools.recon.intel.html import extract_html
from tools.recon.intel.javascript import extract_javascript
from tools.recon.intel.model import Candidate, clean_path, is_useful_path, normalise_path
from tools.recon.intel.tech import (
    candidates_from_tech,
    detect_from_text,
    detect_from_tokens,
)


def _paths(candidates):
    return {candidate.path: candidate for candidate in candidates}


# ── model ────────────────────────────────────────────────────────────────

def test_clean_path_strips_host_query_and_fragment():
    assert clean_path("https://example.com/a/b?q=1#x") == "a/b"
    assert clean_path("//host/path") == "host/path"
    assert clean_path("/") == ""
    assert clean_path("../etc/passwd") == ""


def test_identifier_segments_are_normalised():
    assert normalise_path("users/12345/orders")[0] == "users/{id}/orders"
    assert normalise_path(
        "docs/550e8400-e29b-41d4-a716-446655440000"
    )[0] == "docs/{uuid}"
    assert normalise_path("reports/2024-01")[0] == "reports/{date}"
    assert normalise_path("api/v1/users")[1] is False


def test_path_quality_filter():
    assert is_useful_path("api/v1/users")
    assert is_useful_path("wp-login.php")
    assert is_useful_path("users/{id}/orders")
    assert not is_useful_path("assets/app.js")
    assert not is_useful_path("mm/dd/yy")
    assert not is_useful_path("a/b")
    assert not is_useful_path("this is a sentence")


def test_candidate_merges_sources_and_scores():
    first = Candidate("api/users", kind="history", sources={"gau"})
    second = Candidate("api/users", kind="observed", sources={"js"}, methods={"POST"})
    first.merge(second)
    first.finalize()

    assert first.kind == "observed"
    assert first.sources == {"gau", "js"}
    assert first.methods == {"POST"}
    assert first.score > 80


# ── HTML ─────────────────────────────────────────────────────────────────

HTML = """
<html><head>
  <meta name="generator" content="WordPress 6.4">
  <link rel="canonical" href="https://shop.example.com/products">
</head><body>
  <a href="/account/orders">Orders</a>
  <a href="https://evil.example.org/nope">off-site</a>
  <form action="/api/v2/checkout" method="post">
    <input name="cart_id"><input name="coupon">
  </form>
  <div data-endpoint="/dashboard/reports"></div>
  <!-- TODO: move /internal/metrics behind auth -->
  <script>fetch("/api/v1/orders")</script>
</body></html>
"""


def test_html_extracts_links_forms_comments_and_inline_js():
    intel = extract_html(HTML, "https://shop.example.com/", "example.com")
    found = _paths(intel.candidates)

    assert "account/orders" in found
    assert not any("evil.example.org" in path for path in found)
    assert "internal/metrics" in found
    assert found["internal/metrics"].kind == "route"
    assert "dashboard/reports" in found

    checkout = found["api/v2/checkout"]
    assert checkout.methods == {"POST"}
    assert {"cart_id", "coupon"} <= checkout.parameters

    assert any("api/v1/orders" in script for script in intel.inline_scripts)


# ── JavaScript ───────────────────────────────────────────────────────────

def test_js_fetch_records_method_and_body_params():
    js = 'fetch("/api/v1/orders", {method:"POST", body: JSON.stringify({orderId: 1, note: "x"})})'
    found = _paths(extract_javascript(js, "https://shop.example.com/app.js", "example.com").candidates)

    candidate = found["api/v1/orders"]
    assert candidate.methods == {"POST"}
    assert "orderId" in candidate.parameters


def test_js_axios_base_url_prefixes_relative_endpoints():
    js = 'const baseURL = "/api/v3"; axios.get(baseURL + "/customers");'
    found = _paths(extract_javascript(js, "https://shop.example.com/app.js", "example.com").candidates)

    assert "api/v3/customers" in found
    assert found["api/v3/customers"].kind == "api"
    # The relative form is kept but scores lower.
    assert "customers" in found


def test_js_template_literals_become_route_patterns():
    js = "fetch(`/api/users/${userId}/invoices`)"
    found = _paths(extract_javascript(js, "https://shop.example.com/app.js", "example.com").candidates)

    assert "api/users/{var}/invoices" in found


def test_js_constant_concatenation_is_folded():
    js = 'const p = "/api/" + "v1/" + "users";'
    found = _paths(extract_javascript(js, "https://shop.example.com/app.js", "example.com").candidates)

    assert "api/v1/users" in found


def test_js_route_definitions_and_xhr_methods():
    js = """
    const routes = [{path: "/settings/profile"}];
    <Route path="/admin/users" />
    xhr.open("DELETE", "/api/v2/items");
    """
    found = _paths(extract_javascript(js, "https://shop.example.com/app.js", "example.com").candidates)

    assert found["settings/profile"].kind in {"route", "observed"}
    assert "admin/users" in found
    assert found["api/v2/items"].methods == {"DELETE"}


def test_js_websocket_and_offsites():
    js = 'new WebSocket("wss://api.example.com/ws"); axios.get("https://evil.example.org/x");'
    intel = extract_javascript(js, "https://shop.example.com/app.js", "example.com")

    assert "wss://api.example.com/ws" in intel.endpoints
    assert not any("evil" in c.path for c in intel.candidates)


# ── artifacts ────────────────────────────────────────────────────────────

def test_robots_extraction():
    intel = parse_artifact(
        "https://example.com/robots.txt",
        "User-agent: *\nDisallow: /admin\nAllow: /public\nSitemap: https://example.com/sitemap.xml\n",
        "example.com",
    )
    paths = {c.path for c in intel.candidates}
    assert {"admin", "public"} <= paths
    assert "https://example.com/sitemap.xml" in intel.urls


def test_sitemap_extraction():
    body = (
        "<urlset><url><loc>https://example.com/blog/post-1</loc></url>"
        "<url><loc>https://example.com/products/42</loc></url></urlset>"
    )
    intel = parse_artifact("https://example.com/sitemap.xml", body, "example.com")

    paths = {c.path for c in intel.candidates}
    assert "blog/post-1" in paths
    assert "products/{id}" in paths
    assert "https://example.com/products/42" in intel.urls


def test_openapi_json_paths_methods_and_parameters():
    body = json.dumps({
        "openapi": "3.0.0",
        "servers": [{"url": "/api"}],
        "paths": {
            "/v1/users": {"get": {"parameters": [{"name": "limit"}]}},
            "/v1/orders/{orderId}": {"delete": {}},
        },
    })
    intel = parse_artifact("https://example.com/openapi.json", body, "example.com")
    found = _paths(intel.candidates)

    assert found["api/v1/users"].methods == {"GET"}
    assert "limit" in found["api/v1/users"].parameters
    assert found["api/v1/orders/{orderId}"].methods == {"DELETE"}


def test_openapi_yaml():
    pytest.importorskip("yaml")
    body = """
openapi: 3.0.0
servers:
  - url: /api
paths:
  /v2/customers:
    post: {}
"""
    intel = parse_artifact("https://example.com/openapi.yaml", body, "example.com")
    found = _paths(intel.candidates)
    assert found["api/v2/customers"].methods == {"POST"}


def test_source_map_yields_next_routes_and_embedded_endpoints():
    body = json.dumps({
        "version": 3,
        "sources": ["webpack:///./pages/admin/users.tsx"],
        "sourcesContent": ['fetch("/api/internal/health")'],
    })
    intel = parse_artifact("https://example.com/app.js.map", body, "example.com")
    found = _paths(intel.candidates)

    assert "admin/users" in found
    assert "api/internal/health" in found


def test_postman_collection():
    body = json.dumps({
        "info": {"name": "api"},
        "item": [{
            "name": "users",
            "request": {"method": "PUT", "url": {"raw": "https://example.com/api/v1/users/1"}},
        }],
    })
    intel = parse_artifact("https://example.com/collection.json", body, "example.com")
    found = _paths(intel.candidates)

    assert "api/v1/users/{id}" in found
    assert found["api/v1/users/{id}"].methods == {"PUT"}


def test_manifest_start_and_shortcuts():
    body = json.dumps({"start_url": "/app", "shortcuts": [{"url": "/app/new"}]})
    intel = parse_artifact("https://example.com/manifest.json", body, "example.com")
    paths = {c.path for c in intel.candidates}
    assert {"app", "app/new"} <= paths


# ── technology gating ────────────────────────────────────────────────────

def test_technology_paths_require_a_fingerprint():
    assert candidates_from_tech({}).candidates == []

    intel = candidates_from_tech({"wordpress": "wp-content"})
    paths = {c.path for c in intel.candidates}
    assert "wp-admin" in paths
    assert "wp-login.php" in paths
    # No unrelated framework defaults.
    assert "actuator/health" not in paths
    assert "manager/html" not in paths


def test_technology_detection_from_tokens_and_body():
    assert "wordpress" in detect_from_tokens({"WordPress 6.4", "nginx"})
    assert "spring" in detect_from_tokens({"Spring Boot"})
    assert "wordpress" in detect_from_text('<meta name="generator" content="WordPress">')
    assert "django" in detect_from_text('<input name="csrfmiddlewaretoken">')


# ── compounds ────────────────────────────────────────────────────────────

def test_compound_never_pairs_unrelated_single_occurrence_tokens():
    result = generate_compounds(
        ["dashboard/users", "dashboard/orders", "dashboard/reports", "produkte"],
        limit=500,
    )
    paths = {c.path for c in result.candidates}

    # ``produkte`` appears once and is not a real resource: no invented pairing.
    assert "dashboard/produkte" not in paths
    assert "produkte/dashboard" not in paths
    assert all(c.kind == "compound" for c in result.candidates)


def test_compound_uses_namespace_and_resource_evidence():
    result = generate_compounds(
        [
            "api/v1/users", "api/v1/orders",
            "account/users", "account/orders",
            "api/v2/items",
        ],
        limit=500,
    )
    paths = {c.path for c in result.candidates}

    # ``users`` and ``orders`` are real resources (2 routes each) and ``api``
    # is a real namespace, so the transplant is supported.
    assert "api/users" in paths or "api/orders" in paths
    # ``items`` appears once: no transplant from it.
    assert "api/items" not in paths


def test_compound_budget_is_bounded():
    observed = [f"api/{name}" for name in ("users", "orders", "items", "teams")]
    observed += [f"admin/{name}" for name in ("users", "orders", "items", "teams")]
    result = generate_compounds(observed, limit=20)

    assert len(result.candidates) <= int(20 * 0.25)


# ── engine ───────────────────────────────────────────────────────────────

def test_engine_merges_evidence_and_ranks_observed_first():
    html = '<a href="/account/orders">x</a><script>fetch("/account/orders")</script>'
    js = 'fetch("/account/orders")'
    result = build(IntelInput(
        scope="example.com",
        hosts={"example.com"},
        html_docs=[("https://example.com/", html)],
        js_docs=[("https://example.com/app.js", js)],
        tech_tokens={"WordPress"},
        limit=1000,
    ))

    ranked = result.candidates
    orders = next(c for c in ranked if c.path == "account/orders")
    assert orders.sources >= {"html", "js"}
    assert orders.score >= ranked[-1].score
    # Fingerprint paths rank below everything actually observed.
    kinds = [c.kind for c in ranked]
    assert kinds.index("observed") < kinds.index("tech")


def test_engine_caps_and_reports_provenance():
    urls = [(f"https://example.com/area{index}/detail", "gau") for index in range(50)]
    result = build(IntelInput(
        scope="example.com",
        hosts={"example.com"},
        urls=urls,
        limit=10,
    ))

    assert len(result.candidates) == 10
    assert result.stats["capped"] is True
    assert result.stats["candidates"] >= 50
    assert result.stats["kept"] == 10


def test_engine_ignores_offscope_urls():
    result = build(IntelInput(
        scope="example.com",
        hosts={"example.com"},
        urls=[
            ("https://example.com/ok", "gau"),
            ("https://evil.example.org/secret", "gau"),
        ],
        limit=100,
    ))
    assert {c.path for c in result.candidates} == {"ok"}


def test_history_keeps_source_attribution():
    intel = candidates_from_urls(
        [
            ("https://example.com/app/orders", "gau"),
            ("https://example.com/app/settings", "katana"),
        ],
        "example.com",
    )
    by_path = _paths(intel.candidates)
    assert by_path["app/orders"].sources == {"gau"}
    assert by_path["app/orders"].kind == "history"
    assert by_path["app/settings"].kind == "observed"


def test_vue_and_next_dynamic_segments_are_templated():
    assert normalise_path("users/:userId/orders")[0] == "users/{userId}/orders"
    assert normalise_path("users/[userId]/orders")[0] == "users/{userId}/orders"


def test_compounds_never_cross_host_boundaries():
    urls = [
        # host a: api/v1 is a real namespace, "projects" is a cross-namespace
        # resource, so api/v1/projects is a supported transplant.
        ("https://a.example.com/api/v1/users", "gau"),
        ("https://a.example.com/api/v1/orders", "gau"),
        ("https://a.example.com/web/users", "gau"),
        ("https://a.example.com/web/orders", "gau"),
        ("https://a.example.com/web/projects", "gau"),
        ("https://a.example.com/app/projects", "gau"),
        # host b: single-occurrence resources only.
        ("https://b.example.com/api/v1/teams", "gau"),
        ("https://b.example.com/api/v1/reports", "gau"),
    ]
    result = build(IntelInput(
        scope="example.com",
        hosts={"a.example.com", "b.example.com"},
        urls=urls,
        limit=1000,
    ))

    compounds = [c for c in result.candidates if c.kind == "compound"]
    assert {c.path for c in compounds} >= {"api/v1/projects"}
    # Resources seen only on host a must not be transplanted into host b.
    assert all("b.example.com" not in c.hosts for c in compounds)
    assert all(c.path != "api/v1/orders" or "b.example.com" not in c.hosts for c in compounds)
