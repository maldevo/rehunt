"""Tests for scripts/clean_active_outputs.py."""

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "clean_active_outputs.py"
_spec = importlib.util.spec_from_file_location("clean_active_outputs", SCRIPT)
cleaner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cleaner)

ESC = "\x1b"


def test_url_file_removes_trailing_rendered_marker(tmp_path):
    path = tmp_path / "playwright.txt"
    path.write_text(
        "http://b.example/ [rendered]\n"
        "http://a.example/ [rendered]\n"
    )

    cleaner.clean_url_file(path, dry_run=False)

    assert path.read_text().splitlines() == ["http://a.example/", "http://b.example/"]


def test_dns_file_becomes_plain_text(tmp_path):
    path = tmp_path / "dnsx.txt"
    path.write_text(
        f"a.example.com [{ESC}[35mA{ESC}[0m] [{ESC}[32m1.2.3.4{ESC}[0m] \n"
    )

    cleaner.clean_dns_file(path, dry_run=False)

    assert path.read_text() == "a.example.com A 1.2.3.4\n"


def test_hunt_pipe_export_is_cleaned(tmp_path):
    path = tmp_path / "hunt_vulns.txt"
    path.write_text("xss_blind|http://a.example/ [rendered]|Referer\n")

    cleaner.clean_hunt_text(path, dry_run=False)

    assert path.read_text() == "xss_blind|http://a.example/|Referer\n"


def test_browser_markers_are_deduped(tmp_path):
    path = tmp_path / "browser.txt"
    path.write_text(
        "http://a.example/\n"
        "http://a.example/ [rendered]\n"
    )

    cleaner.clean_marker_file(path, dry_run=False)

    assert path.read_text() == "http://a.example/\n"
