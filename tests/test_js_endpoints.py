"""Method-aware endpoint extraction from JavaScript."""

import json

import pytest

import tools.web.javascript.endpoints as endpoints_mod


BUNDLE = r"""
function load() {
  axios.post("/api/users", { name: "x" });
  fetch("/api/items");
  fetch("/api/dynamic", { method: verb });
  const xhr = new XMLHttpRequest();
  xhr.open("PUT", "/api/thing/42");
  navigator.sendBeacon("/collect", payload);
  axios({ url: "/api/records", method: "patch" });
  $.get("/api/jquery");
  return `/api/users/${id}/orders`;
}
const joined = "/api/" + "v1" + "/status";
const gql = "https://api.other-service.io/graphql";
const tracker = "https://www.google-analytics.com/collect";
"""


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    scope_dir = tmp_path / "example.com"
    files = scope_dir / "javascript" / "files"
    files.mkdir(parents=True)
    (files / "app.js").write_text(BUNDLE, encoding="utf-8")
    monkeypatch.setattr(
        endpoints_mod,
        "get_scope_cache_dir",
        lambda scope, subdir=None: scope_dir / "javascript",
    )
    return scope_dir / "javascript"


def _records(base):
    payload = json.loads((base / "endpoints.json").read_text(encoding="utf-8"))
    return payload, {(item["method"], item["endpoint"]): item for item in payload["endpoints"]}


def test_methods_come_from_the_call_site(workspace):
    result = endpoints_mod.JavascriptEndpoints().run("example.com")
    assert result.success is True

    payload, records = _records(workspace)

    assert ("POST", "/api/users") in records
    assert ("GET", "/api/items") in records
    assert ("PUT", "/api/thing/42") in records
    assert ("POST", "/collect") in records
    assert ("PATCH", "/api/records") in records
    assert ("GET", "/api/jquery") in records

    # A method passed through a variable is never guessed.
    assert ("UNKNOWN", "/api/dynamic") in records
    assert records[("UNKNOWN", "/api/dynamic")]["confidence"] == "medium"

    assert payload["summary"]["methods"]["POST"] >= 2


def test_template_literals_and_concatenation_are_resolved(workspace):
    endpoints_mod.JavascriptEndpoints().run("example.com")
    _, records = _records(workspace)

    assert ("UNKNOWN", "/api/users/{var}/orders") in records
    assert records[("UNKNOWN", "/api/users/{var}/orders")]["dynamic"] is True
    assert ("UNKNOWN", "/api/v1/status") in records


def test_graphql_and_absolute_urls_are_classified(workspace):
    endpoints_mod.JavascriptEndpoints().run("example.com")
    payload, records = _records(workspace)

    graphql = records[("UNKNOWN", "https://api.other-service.io/graphql")]
    assert graphql["graphql"] is True
    assert graphql["scope"] == "external"
    assert "https://api.other-service.io/graphql" in (workspace / "graphql_endpoints.txt").read_text()


def test_third_party_noise_is_kept_in_json_but_not_in_endpoints_txt(workspace):
    endpoints_mod.JavascriptEndpoints().run("example.com")
    payload, records = _records(workspace)

    tracker = records[("UNKNOWN", "https://www.google-analytics.com/collect")]
    assert tracker["third_party"] is True
    assert tracker["noise"] is True

    bare = (workspace / "endpoints.txt").read_text(encoding="utf-8").splitlines()
    assert "https://www.google-analytics.com/collect" not in bare
    assert "/api/items" in bare
    assert payload["summary"]["noise"] >= 1


def test_detailed_view_records_method_and_location(workspace):
    endpoints_mod.JavascriptEndpoints().run("example.com")
    detailed = (workspace / "endpoints-detailed.txt").read_text(encoding="utf-8")

    assert "POST    /api/users" in detailed
    assert "app.js:3" in detailed


def test_deduplicates_same_method_and_endpoint(workspace):
    bundle = 'fetch("/api/items");\nfetch("/api/items");\n'
    (workspace / "files" / "dup.js").write_text(bundle, encoding="utf-8")

    endpoints_mod.JavascriptEndpoints().run("example.com")
    payload, records = _records(workspace)

    record = records[("GET", "/api/items")]
    assert len(record["sources"]) >= 2


PLACEHOLDER_BUNDLE = r"""
const docs = "https://example.com/path?query=value";
const ns = "http://www.w3.org/1999/xlink";
const broken = "https://a";
const profile = "https://facebook.com/zuck";
const real = "https://api.other-service.io/v2/orders";
const secretish = "http://svcuser:Str0ngPass@db.internal:5432/app";
"""


def test_documentation_and_placeholder_hosts_are_noise(workspace):
    (workspace / "files" / "placeholders.js").write_text(
        PLACEHOLDER_BUNDLE, encoding="utf-8"
    )
    endpoints_mod.JavascriptEndpoints().run("example.com")
    payload, records = _records(workspace)

    for url in (
        "https://example.com/path?query=value",
        "http://www.w3.org/1999/xlink",
        "https://a",
        "https://facebook.com/zuck",
    ):
        assert records[("UNKNOWN", url)]["noise"] is True, url
    assert records[("UNKNOWN", "https://api.other-service.io/v2/orders")]["noise"] is False

    bare = (workspace / "endpoints.txt").read_text(encoding="utf-8")
    assert "example.com" not in bare
    assert "https://a\n" not in bare


def test_basic_auth_userinfo_is_redacted_in_artifacts(workspace):
    (workspace / "files" / "creds.js").write_text(
        'fetch("http://svcuser:Str0ngPass@db.internal:5432/app");',
        encoding="utf-8",
    )
    endpoints_mod.JavascriptEndpoints().run("example.com")

    payload_text = (workspace / "endpoints.json").read_text(encoding="utf-8")
    urls_text = (workspace / "urls.txt").read_text(encoding="utf-8")
    assert "Str0ngPass" not in payload_text
    assert "svcuser" not in urls_text or "***@" in urls_text
    assert "***@db.internal" in payload_text or "***@db.internal" in urls_text
