import json

import config.scope as scope_module
from config.scope import ScopeConfig, filter_in_scope, is_in_scope, load_scope


def test_default_scope_is_target_only(tmp_path, monkeypatch):
    monkeypatch.setattr(scope_module, "SCOPES_DIR", tmp_path)
    cfg = load_scope("example.com")
    assert cfg.source == "default"
    assert cfg.in_scope == ["example.com"]
    assert is_in_scope("https://example.com/a", cfg)
    assert not is_in_scope("https://other.com/a", cfg)


def test_scope_file_and_wildcards(tmp_path, monkeypatch):
    monkeypatch.setattr(scope_module, "SCOPES_DIR", tmp_path)
    base = tmp_path / "example.com"
    base.mkdir()
    (base / "scope.json").write_text(
        json.dumps(
            {
                "in_scope": ["example.com"],
                "out_of_scope": ["status.example.com"],
                "exclude_paths": ["^/logout"],
            }
        )
    )
    cfg = load_scope("example.com")
    assert is_in_scope("https://api.example.com/x", cfg)
    assert not is_in_scope("https://status.example.com/x", cfg)
    assert not is_in_scope("https://example.com/logout", cfg)
    assert not is_in_scope("https://other.com/x", cfg)


def test_filter_keeps_free_text_without_strict():
    cfg = ScopeConfig(name="example.com", in_scope=["example.com"])
    values = ["https://example.com/a", "https://evil.com/a", "[HIGH] note"]
    assert filter_in_scope(values, cfg) == ["[HIGH] note", "https://example.com/a"]
    assert filter_in_scope(values, cfg, drop_unknown=True) == ["https://example.com/a"]
