"""JS beautifier: dependency handling must never be silent."""

import pytest

import tools.web.javascript.beautifier as mod
from tools.web.javascript.beautifier import JavascriptBeautifier


@pytest.fixture
def base(tmp_path):
    javascript = tmp_path / "javascript"
    files = javascript / "files"
    files.mkdir(parents=True)
    (files / "app.js").write_text("var x=1;function f(){return x}", encoding="utf-8")
    return javascript


@pytest.fixture(autouse=True)
def _reset_cli_warning(monkeypatch):
    monkeypatch.setattr(JavascriptBeautifier, "_cli_warned", False)


class _FakeOptions:
    pass


class _FakeBeautifier:
    @staticmethod
    def default_options():
        return _FakeOptions()

    @staticmethod
    def beautify(content, opts):
        return "BEAUTIFIED\n" + content


def test_missing_dependency_warns_and_keeps_raw_fallback(base, monkeypatch):
    monkeypatch.setattr(mod, "jsbeautifier", None)
    monkeypatch.setattr(JavascriptBeautifier, "_cli_binary", lambda self: None)

    result = JavascriptBeautifier().run(base_dir=base)

    assert result.success is False
    assert "not installed" in result.stderr
    assert result.output_file is None
    # No empty beautified/ dir: downstream stages fall back to files/ only
    # while the directory is absent.
    assert not (base / "beautified").exists()


def test_python_module_writes_beautified_files(base, monkeypatch):
    monkeypatch.setattr(mod, "jsbeautifier", _FakeBeautifier)

    result = JavascriptBeautifier().run(base_dir=base)

    assert result.success is True
    assert len(result.data) == 1
    dest = base / "beautified" / "app.js"
    assert dest.exists()
    assert dest.read_text(encoding="utf-8").startswith("BEAUTIFIED")
    assert result.output_file == str(base / "beautified")


def test_cli_fallback_is_used_without_the_module(base, monkeypatch):
    monkeypatch.setattr(mod, "jsbeautifier", None)
    monkeypatch.setattr(JavascriptBeautifier, "_cli_binary", lambda self: "/bin/echo")

    result = JavascriptBeautifier().run(base_dir=base)

    assert result.success is True
    assert (base / "beautified" / "app.js").exists()


def test_broken_cli_does_not_create_an_empty_beautified_dir(base, monkeypatch):
    monkeypatch.setattr(mod, "jsbeautifier", None)
    monkeypatch.setattr(JavascriptBeautifier, "_cli_binary", lambda self: "/bin/false")

    result = JavascriptBeautifier().run(base_dir=base)

    assert result.success is True
    assert result.data == []
    assert result.output_file is None
    assert not (base / "beautified").exists()
