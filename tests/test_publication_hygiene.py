"""Publication hygiene regressions: no client residue, version 1.0.0, declared deps."""
from __future__ import annotations

import importlib.util
import os
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_run_subdomains():
    spec = importlib.util.spec_from_file_location("run_subdomains", ROOT / "scripts" / "run_subdomains.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_no_client_domain_in_run_subdomains():
    text = (ROOT / "scripts" / "run_subdomains.py").read_text(encoding="utf-8")
    lowered = text.lower()
    for needle in ("swiss" + "com", "sale" + "move", "gl" + "ia"):
        assert needle not in lowered


def test_excluded_zones_default_empty(monkeypatch):
    monkeypatch.delenv("REHUNT_EXCLUDED_ZONES", raising=False)
    mod = _load_run_subdomains()
    assert mod.get_excluded_zones() == ()
    assert not mod.excluded_host("anything.example.com")


def test_excluded_zones_from_env(monkeypatch):
    monkeypatch.setenv("REHUNT_EXCLUDED_ZONES", "Example.COM, lab.example.net")
    mod = _load_run_subdomains()
    assert mod.get_excluded_zones() == ("example.com", "lab.example.net")
    assert mod.excluded_host("a.example.com")
    assert mod.excluded_host("example.com")
    assert not mod.excluded_host("notexample.com")
    assert not mod.excluded_host("example.com.evil.net")


def test_version_is_1_0_0_everywhere():
    from core.version import __version__

    assert __version__ == "1.0.0"
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["dynamic"] == ["version"]
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [1.0.0]" in changelog
    assert "## [2.0.0]" not in changelog


def test_pyopenssl_declared():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = " ".join(pyproject["project"]["dependencies"]).lower()
    assert "pyopenssl" in deps
    assert "pyopenssl" in (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
