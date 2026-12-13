"""Front-end route extraction and classification."""

import json

import pytest

import tools.web.javascript.routes as routes_mod


BUNDLE = r"""
const routes = [
  { path: "/admin/users", component: Users },
  { path: "/login", component: Login },
  { path: "/reset-password", component: Reset },
  { path: "/settings/profile", component: Profile },
];
<Route path="/debug/console" />
router.push("/dashboard/analytics");
const cfg = { redirectTo: "/auth/callback" };
const legacy = "/old/report.php";
const asset = "/static/app.8f3c.js";
"""


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    scope_dir = tmp_path / "example.com"
    files = scope_dir / "javascript" / "files"
    files.mkdir(parents=True)
    (files / "app.js").write_text(BUNDLE, encoding="utf-8")
    monkeypatch.setattr(
        routes_mod,
        "get_scope_cache_dir",
        lambda scope, subdir=None: scope_dir / "javascript",
    )
    return scope_dir / "javascript"


def _payload(base):
    return json.loads((base / "routes.json").read_text(encoding="utf-8"))


def test_routes_are_extracted_with_categories(workspace):
    result = routes_mod.JavascriptRoutes().run("example.com")
    assert result.success is True

    payload = _payload(workspace)
    categories = {item["route"]: item["category"] for item in payload["routes"]}

    assert categories["/admin/users"] == "admin"
    assert categories["/login"] == "auth"
    assert categories["/reset-password"] == "password_reset"
    assert categories["/settings/profile"] == "profile"
    assert categories["/debug/console"] == "debug"
    assert categories["/dashboard/analytics"] == "other"
    # A bare string literal is not a route definition; only structured route
    # declarations, navigation calls and redirect parameters are reported.
    assert "/old/report.php" not in categories


def test_hidden_candidates_are_separated(workspace):
    routes_mod.JavascriptRoutes().run("example.com")

    payload = _payload(workspace)
    hidden = (workspace / "hidden_routes.txt").read_text(encoding="utf-8").splitlines()

    assert "/admin/users" in hidden
    assert "/debug/console" in hidden
    assert "/login" not in hidden
    assert payload["summary"]["hidden"] >= 2


def test_assets_and_noise_are_rejected(workspace):
    routes_mod.JavascriptRoutes().run("example.com")
    routes = (workspace / "routes.txt").read_text(encoding="utf-8").splitlines()

    assert "/static/app.8f3c.js" not in routes
    assert "/" not in routes


def test_navigation_and_redirect_targets_are_medium_confidence(workspace):
    routes_mod.JavascriptRoutes().run("example.com")
    payload = _payload(workspace)
    by_route = {item["route"]: item for item in payload["routes"]}

    assert by_route["/dashboard/analytics"]["confidence"] == "medium"
    assert by_route["/dashboard/analytics"]["kind"] == "navigation"
    assert by_route["/auth/callback"]["kind"] == "redirect"
    assert by_route["/admin/users"]["confidence"] == "high"


def test_duplicate_routes_merge_sources(workspace):
    (workspace / "files" / "other.js").write_text(
        'const r = { path: "/admin/users" };', encoding="utf-8"
    )
    routes_mod.JavascriptRoutes().run("example.com")

    payload = _payload(workspace)
    route = next(item for item in payload["routes"] if item["route"] == "/admin/users")
    assert len(route["sources"]) >= 2


def test_bare_library_values_are_not_routes(workspace):
    library = r"""
    const ctx = { next: "end", source: "keyboard", destination: "legend" };
    const handler = { path: "path", redirectTo: "next", id: "wpAdminBar" };
    """
    (workspace / "files" / "vendor.js").write_text(library, encoding="utf-8")
    routes_mod.JavascriptRoutes().run("example.com")
    routes = _payload(workspace)["routes"]

    assert [item for item in routes if item["source"].endswith("vendor.js")] == []
    assert all(item["route"] not in {"/end", "/next", "/legend", "/keyboard", "/wpAdminBar"}
               for item in routes)


def test_path_definition_without_slash_is_kept_when_route_semantic(tmp_path, monkeypatch):
    scope_dir = tmp_path / "example.com"
    files = scope_dir / "javascript" / "files"
    files.mkdir(parents=True)
    (files / "router.js").write_text(
        'const routes = [{ path: "admin/panel" }, { path: "dashboard" }];',
        encoding="utf-8",
    )
    monkeypatch.setattr(
        routes_mod,
        "get_scope_cache_dir",
        lambda scope, subdir=None: scope_dir / "javascript",
    )
    routes_mod.JavascriptRoutes().run("example.com")
    routes = {item["route"] for item in _payload(scope_dir / "javascript")["routes"]}

    assert "/admin/panel" in routes
