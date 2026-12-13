"""Secret detection: provider rules, false-positive filtering and safe artifacts."""

import json
import stat

import pytest

import tools.web.javascript.secrets as secrets_mod
from tools.web.javascript.secret_engine import scan_paths, write_artifacts
from tools.web.javascript.secret_rules import is_placeholder, scan_text


@pytest.fixture
def workspace(tmp_path):
    scope_dir = tmp_path / "example.com"
    files = scope_dir / "javascript" / "files"
    files.mkdir(parents=True)
    return scope_dir, files


def _run(monkeypatch, scope_dir, files, **kwargs):
    monkeypatch.setattr(
        secrets_mod,
        "get_scope_cache_dir",
        lambda scope, subdir=None: scope_dir / "javascript",
    )
    return secrets_mod.JavascriptSecrets().run("example.com", gitleaks=False, **kwargs)


def test_rules_detect_major_providers():
    text = "\n".join([
        'const openai = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEFGH";',
        'const anthropic = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789ABCDEF";',
        'const aws = "AKIAZ7Q2XWPLMN4RT6VY";',
        'const stripe = "sk_live_51H8xYzAbCdEfGhIjKlMnOpQrSt";',
        'const github = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";',
        'const db = "postgres://user:SuperSecret123@db.internal:5432/app";',
        'const slack = "https://hooks.slack.com/services/T01ABCDEFGH/B02IJKLMNOP/aBcDeFgHiJkLmNoPqRsTuVwX";',
    ])
    found = {item["rule"]: item for item in scan_text(text, "bundle.js")}

    assert found["openai_project_key"]["severity"] == "critical"
    assert found["anthropic_api_key"]["provider"] == "Anthropic"
    assert found["aws_access_key"]["provider"] == "AWS"
    assert found["stripe_live_secret"]["category"] == "payment"
    assert found["github_token"]["category"] == "vcs"
    assert found["database_url"]["category"] == "database"
    assert found["slack_webhook"]["category"] == "webhook"


def test_placeholders_are_not_reported():
    assert is_placeholder("sk-your_api_key_here")
    assert scan_text('const key = "sk-your_api_key_here";', "a.js") == []
    assert scan_text('const key = "AKIAIOSFODNN7EXAMPLE";', "a.js") == []


def test_public_keys_are_flagged_publishable():
    found = scan_text('const pk = "pk_live_51H8xYzAbCdEfGhIjKlMnOpQrSt";', "a.js")
    assert found and found[0]["publishable"] is True
    assert found[0]["severity"] == "info"


def test_split_string_concatenation_is_folded():
    text = 'const key = "sk-" + "proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEFGH";'
    found = scan_text(text, "a.js")
    assert [item["rule"] for item in found] == ["openai_project_key"]


def test_jwt_with_service_role_is_promoted():
    import base64

    def part(payload):
        raw = json.dumps(payload).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    token = f"{part({'alg': 'HS256'})}.{part({'role': 'service_role', 'iss': 'supabase'})}.c2lnbmF0dXJl"
    found = scan_text(f'const t = "{token}";', "a.js")
    jwt = next(item for item in found if "jwt" in item["rule"])
    assert jwt["severity"] == "critical"
    assert jwt["claims"]["role"] == "service_role"
    assert "service_role" in jwt["evidence"]


def test_engine_merges_duplicates_and_keeps_sources(workspace):
    scope_dir, files = workspace
    value = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEFGH"
    (files / "a.js").write_text(f'const k = "{value}";', encoding="utf-8")
    (files / "b.js").write_text(f'var other = 1;\nconst k = "{value}";', encoding="utf-8")

    records = [r for r in scan_paths(files, gitleaks=False) if r["rule"] == "openai_project_key"]

    assert len(records) == 1
    assert {source["file"].split("/")[-1] for source in records[0]["sources"]} == {"a.js", "b.js"}


def test_artifacts_are_masked_and_raw_is_private(workspace, monkeypatch):
    scope_dir, files = workspace
    (files / "app.js").write_text(
        'const k = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEFGH";',
        encoding="utf-8",
    )

    result = _run(monkeypatch, scope_dir, files)
    assert result.success is True

    out = scope_dir / "javascript"
    masked = json.loads((out / "secrets.json").read_text(encoding="utf-8"))
    raw = json.loads((out / "secrets-raw.json").read_text(encoding="utf-8"))

    assert masked["total"] == 1
    assert masked["findings"][0]["masked_value"].startswith("sk-pro")
    assert "value" not in masked["findings"][0]
    assert raw["findings"][0]["value"].startswith("sk-proj-AbCd")
    mode = stat.S_IMODE((out / "secrets-raw.json").stat().st_mode)
    assert mode == 0o600

    # Canonical companion artifacts exist and remain masked.
    for name in ("secrets.txt", "ai_api_keys.json", "api_keys.json"):
        assert (out / name).exists(), name
    assert "sk-proj-AbCd" not in (out / "secrets.txt").read_text(encoding="utf-8")


def test_second_run_reuses_unchanged_artifacts(workspace, monkeypatch):
    scope_dir, files = workspace
    (files / "app.js").write_text(
        'const k = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEFGH";',
        encoding="utf-8",
    )

    first = _run(monkeypatch, scope_dir, files)
    second = _run(monkeypatch, scope_dir, files)

    assert first.data["cached"] is False
    assert second.data["cached"] is True
    assert second.data["total_secrets_found"] == 1


def test_secret_scanner_still_exposes_legacy_contract(tmp_path):
    from tools.web.javascript.secret_scanner import SecretScanner

    root = tmp_path / "files"
    root.mkdir()
    (root / "app.js").write_text('const k = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";', encoding="utf-8")

    output = tmp_path / "scan.json"
    result = SecretScanner().run(root, output_file=output, gitleaks=False)

    assert result.success is True
    assert isinstance(result.data, list)
    assert output.exists()
    assert "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in result.stdout


def test_documentation_basic_auth_urls_are_not_secrets():
    from tools.web.javascript.secret_rules import is_placeholder_basic_auth

    assert is_placeholder_basic_auth("http://username:password@hostname/path")
    assert is_placeholder_basic_auth("https://user:pass@api.acme.ch/v1")
    assert not is_placeholder_basic_auth("https://redis:6379@cache.internal")
    assert not is_placeholder_basic_auth("https://admin:S3cr3tP@ss@db.internal")

    placeholders = 'const u = "http://username:password@hostname/path?arg=value";'
    assert [f for f in scan_text(placeholders, "doc.js") if f["rule"] == "basic_auth_url"] == []
    real = 'const u = "https://admin:S3cr3tP@ss@db.internal:5432/app";'
    assert [f for f in scan_text(real, "app.js") if f["rule"] == "basic_auth_url"]
