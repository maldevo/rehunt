"""Scope config lives under targets/, and mouse fragments never reach the input."""
from pathlib import Path

from config import scope as scope_module
from config.config import SCOPES_DIR, TARGETS_DIR, clean_scope


def test_scopes_dir_is_the_targets_dir():
    assert SCOPES_DIR == TARGETS_DIR
    assert SCOPES_DIR.name == "targets"


def test_clean_scope_accepts_targets_paths():
    assert clean_scope("targets/example.com/") == "example.com"
    assert clean_scope("/home/user/project/targets/example.com") == "example.com"
    assert clean_scope("scopes/legacy.test") == "legacy.test"


def test_scope_file_is_read_from_targets(tmp_path, monkeypatch):
    monkeypatch.setattr(scope_module, "SCOPES_DIR", tmp_path)
    scope_dir = tmp_path / "example.com"
    scope_dir.mkdir()
    (scope_dir / "scope.yaml").write_text("in_scope:\n  - example.com\n")
    assert scope_module.scope_file("example.com") == scope_dir / "scope.yaml"
