"""Tests for URL output cleaning (core.urlfmt + BaseTool.url_output)."""

from pathlib import Path

from core.urlfmt import clean_urls, extract_url
from tools.base import BaseTool, ToolResult


# ── extract_url ─────────────────────────────────────────────────────────────


def test_extract_href_marker():
    assert extract_url("[href] - https://079.ch/cart") == "https://079.ch/cart"


def test_extract_form_marker():
    assert extract_url("[form] - https://079.ch/cart/") == "https://079.ch/cart/"


def test_extract_unknown_marker():
    assert extract_url("[js] - https://example.com/app.js") == "https://example.com/app.js"


def test_extract_label_prefix():
    assert extract_url("link found: https://example.com/x") == "https://example.com/x"
    assert extract_url("url = https://example.com/y") == "https://example.com/y"


def test_extract_bare_url():
    assert extract_url("https://example.com/page?a=1&b=2") == "https://example.com/page?a=1&b=2"


def test_extract_strips_trailing_punctuation():
    assert extract_url("see https://example.com/x.") == "https://example.com/x"
    assert extract_url("[href] - https://example.com/x);") == "https://example.com/x"


def test_extract_rejects_non_urls():
    assert extract_url("") is None
    assert extract_url("   ") is None
    assert extract_url("#comment") is None
    assert extract_url("not a url") is None
    assert extract_url("ftp://example.com/file") is None
    assert extract_url(None) is None


def test_extract_keeps_query_and_fragment():
    url = "https://example.com/p?q=1#frag"
    assert extract_url(url) == url


def test_extract_from_prose():
    line = '2026-01-01 [INFO] fetched <a href="https://example.com/a">ok</a>'
    assert extract_url(line) == "https://example.com/a"


# ── clean_urls ──────────────────────────────────────────────────────────────


def test_clean_urls_dedupes_and_sorts():
    values = [
        "[href] - https://b.example/2",
        "[href] - https://a.example/1",
        "https://a.example/1",
        "[form] - https://b.example/2",
    ]
    assert clean_urls(values) == ["https://a.example/1", "https://b.example/2"]


def test_clean_urls_handles_multiline_strings():
    blob = "[href] - https://a.example/\n[form] - https://b.example/\nnot a url\n"
    assert clean_urls(blob) == ["https://a.example/", "https://b.example/"]


def test_clean_urls_empty_inputs():
    assert clean_urls([]) == []
    assert clean_urls(None) == []
    assert clean_urls("") == []


def test_clean_urls_drops_marker_only_lines():
    assert clean_urls(["[href] - ", "[form]", "[] - nothing"]) == []


# ── BaseTool.url_output ─────────────────────────────────────────────────────


class _UrlTool(BaseTool):
    name = "urlfake"
    url_output = True
    network = False

    def run(self, *args, **kwargs):  # pragma: no cover - not used directly
        return ToolResult(tool=self.name, success=True, command="fake")


class _PlainTool(BaseTool):
    name = "plainfake"
    url_output = False
    network = False

    def run(self, *args, **kwargs):  # pragma: no cover - not used directly
        return ToolResult(tool=self.name, success=True, command="fake")


def test_url_output_flag_default():
    assert BaseTool  # keeps import used
    assert _UrlTool.url_output is True
    assert _PlainTool.url_output is False


def test_merge_output_cleans_urls(tmp_path: Path):
    out = tmp_path / "urls.txt"
    out.write_text("[href] - https://old.example/1\n", encoding="utf-8")

    _UrlTool().merge_output(out, ["[form] - https://new.example/2", "https://old.example/1"])

    lines = out.read_text(encoding="utf-8").splitlines()
    assert lines == ["https://new.example/2", "https://old.example/1"]
    assert not any(line.strip().startswith("[") for line in lines)


def test_merge_output_legacy_markers_rewritten(tmp_path: Path):
    """A file full of old markers is healed by a later merge."""
    out = tmp_path / "gospider.txt"
    out.write_text(
        "[form] - https://079.ch/cart\n[href] - https://079.ch/\n",
        encoding="utf-8",
    )

    _UrlTool().merge_output(out, [])

    assert out.read_text(encoding="utf-8").splitlines() == [
        "https://079.ch/",
        "https://079.ch/cart",
    ]


def test_plain_tool_does_not_clean(tmp_path: Path):
    out = tmp_path / "plain.txt"
    _PlainTool().merge_output(out, ["[href] - https://example.com/"])
    assert out.read_text(encoding="utf-8").strip() == "[href] - https://example.com/"


def test_execute_cleans_written_output(tmp_path: Path):
    out = tmp_path / "exec.txt"
    result = _UrlTool().execute(
        ["sh", "-c", "printf '[href] - https://a.example/x\\n[form] - https://b.example/y\\n'"],
        output_file=out,
    )
    assert result.success
    assert out.read_text(encoding="utf-8").splitlines() == [
        "https://a.example/x",
        "https://b.example/y",
    ]
    assert not any(line.startswith("[") for line in result.data)


def test_execute_cleans_stdout_when_no_file(tmp_path: Path):
    result = _UrlTool().execute(
        ["sh", "-c", "printf '[href] - https://a.example/x\\n'"]
    )
    assert result.success
    assert result.data == ["https://a.example/x"]
