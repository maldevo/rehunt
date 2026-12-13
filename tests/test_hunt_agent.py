"""The hunt phase runs only after recon and only active-testing stages."""

import argparse
from pathlib import Path

import pytest

import agents.pipeline as pipeline_mod
import agents.hunt as hunt_mod
from agents.hunt import HuntAgent


class _FakeMemory:
    def __init__(self, scope):
        self.scope = scope


class _FakeRunLog:
    def __init__(self, scope, run_id, kind="recon"):
        self.scope = scope
        self.run_id = run_id
        self.kind = kind
        self.text_path = Path(f"/tmp/{kind}-{scope}-{run_id}.log")
        self.events = []

    def event(self, name, **fields):
        self.events.append((name, fields))

    def close(self, status="ok"):
        self.events.append(("run_finished", {"status": status}))


class _FakeStore:
    def __init__(self, scope):
        self.scope = scope
        self.path = f"store/{scope}/assets.json"
        self.dir = Path("/tmp/fake-store")
        self.runs = []
        self.stages = []

    def start_run(self, run_id, options=None):
        self.runs.append((run_id, options or {}))

    def record_stage(self, run_id, stage):
        self.stages.append(stage)

    def finish_run(self, run_id, status="ok"):
        self.status = status

    def export_text(self):
        pass

    def write_summary(self):
        pass

    def counts(self):
        return {"hunt_vulns": 3, "takeovers": 1}


class _FakeRole:
    name = "Fake Active Stage"
    cache_subdir = "fake"
    memory_key = "fake"
    requires_network = False
    resume_skip = False

    def __init__(self):
        self.profile = {}
        self.ran = False

    def run(self, scope, memory, cache_dir):
        self.ran = True

    def finalize_stage(self, store, run_id):
        return {
            "name": self.name,
            "status": "ok",
            "items": 1,
            "new_items": 1,
            "runtime": 0.1,
            "tools": [],
        }


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(hunt_mod, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(pipeline_mod, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(pipeline_mod, "SCOPES_DIR", tmp_path / "scopes")
    monkeypatch.setattr(pipeline_mod, "Memory", _FakeMemory)
    monkeypatch.setattr(pipeline_mod, "RunLog", _FakeRunLog)
    monkeypatch.setattr(pipeline_mod, "AssetStore", _FakeStore)
    return tmp_path


def test_has_recon_data_false_on_empty_scope(isolated):
    assert HuntAgent.has_recon_data("example.com") is False


def test_has_recon_data_true_when_a_collection_input_exists(isolated):
    live = isolated / "example.com" / "live" / "live.txt"
    live.parent.mkdir(parents=True)
    live.write_text("https://example.com/\n", encoding="utf-8")

    assert HuntAgent.has_recon_data("example.com") is True


def test_run_without_recon_data_is_refused(isolated):
    summary = HuntAgent("example.com").run()

    assert summary["status"] == "no-recon-data"
    assert "recon example.com" in summary["message"]


def test_run_records_a_hunt_phase(isolated, monkeypatch):
    monkeypatch.setattr(
        HuntAgent, "has_recon_data", classmethod(lambda cls, scope: True)
    )
    monkeypatch.setattr(HuntAgent, "STAGES", ((_FakeRole, None),))
    monkeypatch.setattr(
        HuntAgent, "write_summary", lambda self, summary, name: isolated / name
    )

    summary = HuntAgent("example.com").run()

    assert summary["phase"] == "hunt"
    assert summary["status"] == "ok"
    assert summary["counts"] == {"hunt_vulns": 3, "takeovers": 1}
    assert summary["stages"][0]["name"] == _FakeRole.name


def test_cmd_hunt_refuses_without_recon_data(monkeypatch):
    import rehunt

    monkeypatch.setattr(
        HuntAgent, "has_recon_data", classmethod(lambda cls, scope: False)
    )
    args = argparse.Namespace(
        scope="example.com",
        profile=None,
        force=False,
        resume=True,
        workers=None,
        rate=None,
        json=False,
    )

    assert rehunt.cmd_hunt(args) == 1


def test_legacy_potential_migration_compatibility(tmp_path, monkeypatch):
    import json
    import core.store as store_mod
    from core.store import AssetStore
    from core.profile import get_profile

    monkeypatch.setattr(store_mod, "CACHE_DIR", tmp_path)
    store_dir = tmp_path / "legacy.test" / "store"
    store_dir.mkdir(parents=True)
    (store_dir / "assets.json").write_text(
        json.dumps(
            {
                "version": 1,
                "scope": "legacy.test",
                "runs": [],
                "potential_vulns": {
                    "xss|https://legacy.test/?q=1|q": {"url": "https://legacy.test/?q=1"}
                },
            }
        ),
        encoding="utf-8",
    )
    store = AssetStore("legacy.test")
    assert "xss|https://legacy.test/?q=1|q" in store.data["hunt_vulns"]

    monkeypatch.setenv("REHUNT_POTENTIAL_TARGETS", "33")
    monkeypatch.setenv("REHUNT_RUN_POTENTIAL", "0")
    prof = get_profile("standard")
    assert prof["hunt_targets"] == 33
    assert prof["run_hunt"] is False
