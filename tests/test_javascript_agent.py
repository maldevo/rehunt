import agents.javascript as js_agent
from agents.javascript import JavascriptAgent
from agents.recon import STAGE_DEFINITIONS


class _FakeMemory:
    def __init__(self, scope):
        self.scope = scope


def test_js_analyze_runs_secret_scanning_then_analysis(tmp_path, monkeypatch):
    calls = []

    class FakeSecrets:
        def run(self, scope, memory, cache_dir=None):
            calls.append("secrets")
            return [{"rule": "test", "match": "secret"}]

    class FakeAnalysis:
        def run(self, scope, memory, cache_dir=None):
            calls.append("analysis")
            return {"endpoints": ["https://example.com/api"]}

    monkeypatch.setattr(js_agent, "Memory", _FakeMemory)
    monkeypatch.setattr(js_agent, "get_scope_cache_dir", lambda scope: tmp_path)
    monkeypatch.setattr(js_agent, "SecretScanRole", FakeSecrets)
    monkeypatch.setattr(js_agent, "JavascriptAnalysisRole", FakeAnalysis)

    result = JavascriptAgent("example.com").analyze()

    assert calls == ["secrets", "analysis"]
    assert result["secrets"] == [{"rule": "test", "match": "secret"}]
    assert result["analysis"]["endpoints"] == ["https://example.com/api"]


def test_recon_pipeline_embeds_the_javascript_phase():
    names = [role.name for role, _ in STAGE_DEFINITIONS]

    assert "JavaScript Downloader" in names
    assert "JavaScript Analysis" in names
    assert "Secret Scanning" in names
    assert len(STAGE_DEFINITIONS) == 21

    # Rehunt recon target runs the JS phase in one order, before the stages
    # that consume its output.
    assert names.index("JavaScript Discovery") < names.index("JavaScript Downloader")
    assert names.index("JavaScript Downloader") < names.index("JavaScript Analysis")
    assert names.index("JavaScript Analysis") < names.index("Secret Scanning")
    assert names.index("Secret Scanning") < names.index("API Discovery")
    assert names.index("Secret Scanning") < names.index("Target Wordlist")


def test_js_stage_flags_are_configured_per_profile(monkeypatch):
    from core.profile import get_profile

    for name in ("REHUNT_RUN_JS_DOWNLOAD", "REHUNT_RUN_JS_ANALYSIS", "REHUNT_RUN_SECRET_SCAN"):
        monkeypatch.delenv(name, raising=False)

    for profile in ("fast", "standard", "deep"):
        settings = get_profile(profile)
        assert settings["run_js_download"] is True
        assert settings["run_js_analysis"] is True
        assert settings["run_secret_scan"] is True

    stealth = get_profile("stealth")
    assert stealth["run_js_download"] is False
    assert stealth["run_js_analysis"] is False
    assert stealth["run_secret_scan"] is False


def test_js_stages_can_be_disabled_by_environment(monkeypatch):
    from core.profile import get_profile

    monkeypatch.setenv("REHUNT_RUN_JS_DOWNLOAD", "0")
    monkeypatch.setenv("REHUNT_RUN_SECRET_SCAN", "0")

    settings = get_profile("standard")
    assert settings["run_js_download"] is False
    assert settings["run_js_analysis"] is True
    assert settings["run_secret_scan"] is False


def test_recon_pipeline_is_collection_only():
    """Active testing moved to the separate hunt phase."""
    names = {role.name for role, _ in STAGE_DEFINITIONS}
    assert "Vulnerability Hunt" not in names
    assert "Subdomain Takeover" not in names

    from agents.hunt import STAGE_DEFINITIONS as HUNT_STAGES

    hunt_names = {role.name for role, _ in HUNT_STAGES}
    assert hunt_names == {"Vulnerability Hunt", "Subdomain Takeover"}


def test_js_analysis_role_is_pipeline_compatible():
    from roles.recon.javascript_analysis import JavascriptAnalysisRole
    from roles.recon.base import BaseReconRole

    role = JavascriptAnalysisRole()
    assert isinstance(role, BaseReconRole)
    assert role.resume_skip is True
    assert role.requires_network is False
    assert "javascript/files" in role.input_paths

    role.start_timing()
    role.items = 3
    role.saved_count = 3
    role.mark_status("ok")
    stage = role.finalize_stage(None, "run-1")

    assert stage["name"] == "JavaScript Analysis"
    assert stage["status"] == "ok"
    assert stage["items"] == 3
