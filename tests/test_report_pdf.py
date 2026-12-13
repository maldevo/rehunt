import importlib.util
import json
from pathlib import Path

import pytest


@pytest.fixture()
def report_module():
    path = Path(__file__).resolve().parent.parent / "scripts" / "make_recon_pdf.py"
    spec = importlib.util.spec_from_file_location("make_recon_pdf", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def scope_dir(report_module, tmp_path, monkeypatch):
    root = tmp_path
    base = root / "targets" / "example.test"
    (base / "store").mkdir(parents=True)
    (base / "hunt").mkdir(parents=True)

    summary = {
        "scope": "example.test",
        "run_id": "run-1",
        "profile": "deep",
        "status": "ok",
        "started_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:05:00+00:00",
        "runtime": 300.0,
        "counts": {"hosts": 1, "urls": 2, "hunt_vulns": 1},
        "stages": [
            {
                "name": "Asset Discovery",
                "status": "failed",
                "items": 0,
                "runtime": 1.5,
                "reason": "no data",
                "tools": [{"tool": "shodan", "success": False, "stderr": "quota"}],
            },
            {
                "name": "DNS Resolution",
                "status": "ok",
                "items": 1,
                "runtime": 0.4,
                "reason": "",
                "tools": [],
            },
        ],
        "network_stopped": False,
        "retry_recommended": False,
        "store": str(base / "store" / "assets.json"),
        "log": "",
    }
    (base / "recon-summary.json").write_text(json.dumps(summary))
    (base / "store" / "assets.json").write_text(
        json.dumps({"hosts": {"example.test": {}}, "urls": {"http://example.test/": {}}})
    )
    (base / "hunt" / "hunt.json").write_text(
        json.dumps([
            {
                "category": "xss_blind",
                "param": "Referer",
                "url": "http://example.test/",
                "evidence": "probe sent",
            }
        ])
    )
    monkeypatch.setattr(report_module, "ROOT", root)
    monkeypatch.setattr(report_module, "tor_exit", lambda: {"ip": "1.2.3.4", "is_tor": True})
    return base


def test_report_contains_run_facts(report_module, scope_dir):
    markup = report_module.build("example.test")

    assert "example.test" in markup
    assert "run-1" in markup
    assert "Asset Discovery" in markup
    assert "shodan" in markup
    assert "xss_blind" in markup
    assert "1.2.3.4" in markup
    # The failure reason is surfaced next to the tool error.
    assert "no data" in markup


def test_report_handles_missing_artifacts(report_module, tmp_path, monkeypatch):
    monkeypatch.setattr(report_module, "ROOT", tmp_path)
    monkeypatch.setattr(report_module, "tor_exit", lambda: {})

    markup = report_module.build("absent.test")

    assert "absent.test" in markup
    assert "No data" in markup


def test_esc_escapes_markup(report_module):
    assert report_module.esc("<script>") == "&lt;script&gt;"


def test_report_includes_vulnerability_analysis_findings(report_module, scope_dir):
    (scope_dir / "hunt").mkdir(exist_ok=True)
    (scope_dir / "hunt" / "findings.json").write_text(json.dumps([{
        "id": "f1",
        "type": "open_redirect",
        "status": "CONFIRMED",
        "severity": "medium",
        "confidence": 92,
        "param": "next",
        "url": "https://example.test/login?next=/home",
    }]))
    (scope_dir / "hunt" / "analysis.json").write_text(json.dumps({
        "enabled": True,
        "candidates": 4,
        "usage": {"ai_requests": 2, "ai_cache_hits": 1, "actions_run": 3},
    }))

    markup = report_module.build("example.test")

    assert "Analysis findings" in markup
    assert "CONFIRMED" in markup
    assert "open_redirect" in markup
    assert "model requests=2" in markup
