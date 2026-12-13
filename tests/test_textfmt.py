"""Tests for ANSI/DNS text clean-up."""

from pathlib import Path

from core.textfmt import normalize_dns_line, strip_ansi
from tools.base import _atomic_write_lines, _atomic_write_text

ESC = "\x1b"


def test_strip_ansi_removes_sgr_sequences():
    assert strip_ansi(f"{ESC}[35mA{ESC}[0m") == "A"
    assert strip_ansi("plain text") == "plain text"
    assert strip_ansi("") == ""


def test_strip_ansi_keeps_normal_brackets():
    assert strip_ansi("host [A] [1.2.3.4]") == "host [A] [1.2.3.4]"


def test_normalize_dns_line_plain_record():
    raw = f"a.example.com [{ESC}[35mA{ESC}[0m] [{ESC}[32m1.2.3.4{ESC}[0m] "
    assert normalize_dns_line(raw) == "a.example.com A 1.2.3.4"


def test_normalize_dns_line_cname():
    raw = f"b.example.com [{ESC}[35mCNAME{ESC}[0m] [{ESC}[32mtarget.net{ESC}[0m]"
    assert normalize_dns_line(raw) == "b.example.com CNAME target.net"


def test_normalize_dns_line_is_idempotent():
    line = "a.example.com A 1.2.3.4"
    assert normalize_dns_line(line) == line


def test_atomic_writes_strip_ansi(tmp_path: Path):
    text_file = tmp_path / "out.txt"
    _atomic_write_text(text_file, f"{ESC}[31mline{ESC}[0m\n")
    assert text_file.read_text() == "line\n"

    lines_file = tmp_path / "lines.txt"
    _atomic_write_lines(lines_file, [f"{ESC}[32mvalue{ESC}[0m"])
    assert lines_file.read_text() == "value\n"


def test_takeover_accepts_plain_and_legacy_cname_lines():
    from tools.network.takeover import CNAME_RE

    legacy = "a.example.com [CNAME] [target.example.net]"
    plain = "a.example.com CNAME target.example.net"

    for line in (legacy, plain):
        match = CNAME_RE.search(line)
        assert match is not None
        target = match.group("legacy") or match.group("plain")
        assert target == "target.example.net"
