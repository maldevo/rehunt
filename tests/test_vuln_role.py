"""The analysis layer integrates without changing the stage contract."""

import json

import pytest

from config.vulns import VulnConfig
from roles.recon import hunt as role_module
from roles.recon.hunt import HuntVulnsRole


@pytest.fixture()
def role(tmp_path, monkeypatch):
    monkeypatch.setenv("REHUNT_AI_ENABLED", "0")
    monkeypatch.setenv("REHUNT_VULN_ANALYSIS", "1")
    monkeypatch.setenv("REHUNT_HUNT_BROWSER_TARGETS", "0")

    instance = HuntVulnsRole()
    instance.profile = {
        "hunt_targets": 10,
        "hunt_timeout": 2,
        "hunt_probe": False,
        "hunt_browser_targets": 0,
    }
    monkeypatch.setattr(instance, "create_directory", lambda scope, subdir=None: tmp_path)
    monkeypatch.setattr(instance, "_gather_urls", lambda scope: [
        "https://app.example.com/search?q=hello"
    ])
    monkeypatch.setattr(instance, "_cached_bodies", lambda scope, budget=0: [])
    monkeypatch.setattr(instance, "update_recon_memory", lambda *a, **k: None)
    monkeypatch.setattr(role_module, "load_vuln_config", lambda scope: VulnConfig())
    monkeypatch.setattr(
        role_module,
        "analyze_url",
        lambda url, source="": [{
            "category": "xss_reflected",
            "url": url,
            "param": "q",
            "confidence": "probe_sent",
            "evidence": "parameter reflected unencoded (HTTP 200)",
            "source": "active",
            "test_type": "dynamic",
            "probe": {"request_url": url},
        }],
    )
    return instance


def test_stage_writes_enriched_artifacts(role, tmp_path):
    role.run("example.com", memory=None)

    hunt_records = json.loads((tmp_path / "hunt.json").read_text())
    assert hunt_records
    record = hunt_records[0]
    # Existing keys are preserved ...
    for key in ("category", "url", "param", "confidence", "evidence"):
        assert key in record
    # ... and the analysis verdict is additive.
    assert record["status"] == "POTENTIAL"
    assert 0 <= record["confidence_score"] <= 100
    assert record["severity"] in {"info", "low", "medium", "high"}
    assert record["finding_id"]

    findings = json.loads((tmp_path / "findings.json").read_text())
    assert findings[0]["id"] == record["finding_id"]
    assert findings[0]["type"] == "xss"

    analysis = json.loads((tmp_path / "analysis.json").read_text())
    assert analysis["enabled"] is True
    assert analysis["counts"]["POTENTIAL"] >= 1

    assert (tmp_path / "hunt.txt").exists()
    assert (tmp_path / "hunt-dynamic.txt").exists()


def test_stage_works_when_analysis_is_disabled(role, monkeypatch, tmp_path):
    monkeypatch.setenv("REHUNT_VULN_ANALYSIS", "0")

    role.run("example.com", memory=None)

    hunt_records = json.loads((tmp_path / "hunt.json").read_text())
    assert hunt_records
    assert "status" not in hunt_records[0]
    assert not (tmp_path / "findings.json").exists()


def test_analysis_failure_does_not_break_the_stage(role, monkeypatch, tmp_path):
    def boom(*args, **kwargs):
        raise RuntimeError("analysis exploded")

    monkeypatch.setattr("tools.recon.vuln.engine.analyze", boom)

    role.run("example.com", memory=None)

    assert (tmp_path / "hunt.json").exists()
    hunt_records = json.loads((tmp_path / "hunt.json").read_text())
    assert hunt_records
