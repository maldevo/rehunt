"""Recon runs the JS phase in one order and honours its profile flags."""

from pathlib import Path

import pytest

import agents.pipeline as pipeline_mod
import agents.recon as recon_mod
from agents.recon import ReconAgent


class _FakeMemory:
    def __init__(self, scope):
        self.scope = scope


class _FakeRunLog:
    def __init__(self, scope, run_id, kind="recon"):
        self.scope = scope
        self.run_id = run_id
        self.kind = kind
        self.events = []

    def event(self, name, **fields):
        self.events.append((name, fields))

    def close(self, status="ok"):
        pass


class _FakeStore:
    def __init__(self, scope):
        self.scope = scope
        self.path = f"store/{scope}/assets.json"
        self.dir = Path("/tmp/fake-recon-store")
        self.dir.mkdir(parents=True, exist_ok=True)

    def start_run(self, run_id, options=None):
        pass

    def record_stage(self, run_id, stage):
        pass

    def finish_run(self, run_id, status="ok"):
        pass

    def export_text(self):
        pass

    def write_summary(self):
        pass

    def counts(self):
        return {}


class _Stage:
    requires_network = False
    resume_skip = False
    cache_subdir = "fake"
    memory_key = "fake"

    def __init__(self):
        self.profile = {}
        self.items = 1

    def run(self, scope, memory, cache_dir):
        CALLS.append(self.name)

    def finalize_stage(self, store, run_id):
        return {
            "name": self.name,
            "status": "ok",
            "items": 1,
            "new_items": 1,
            "runtime": 0.0,
            "tools": [],
        }


CALLS: list[str] = []


def _stage(name: str):
    return type(name.replace(" ", ""), (_Stage,), {"name": name})


@pytest.fixture()
def isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline_mod, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(pipeline_mod, "SCOPES_DIR", tmp_path / "scopes")
    monkeypatch.setattr(pipeline_mod, "Memory", _FakeMemory)
    monkeypatch.setattr(pipeline_mod, "RunLog", _FakeRunLog)
    monkeypatch.setattr(pipeline_mod, "AssetStore", _FakeStore)
    monkeypatch.setattr(pipeline_mod, "connectivity", _FakeConnectivity())
    CALLS.clear()
    return tmp_path


class _FakeConnectivity:
    def probe(self, force=False):
        return False

    def is_offline(self):
        return False

    def wait_until_ready(self, _budget):
        return True

    def mark_online(self, reason=""):
        pass

    def max_wait(self):
        return 0


def test_disabled_js_stages_are_skipped(isolated, monkeypatch):
    discovery = _stage("JavaScript Discovery")
    download = _stage("JavaScript Downloader")
    analysis = _stage("JavaScript Analysis")
    secrets = _stage("Secret Scanning")
    api = _stage("API Discovery")

    monkeypatch.setattr(
        ReconAgent,
        "STAGES",
        ((discovery, None), (download, "run_js_download"),
         (analysis, "run_js_analysis"), (secrets, "run_secret_scan"),
         (api, None)),
    )
    monkeypatch.setattr(
        pipeline_mod,
        "get_profile",
        lambda name=None: {
            "name": "test",
            "run_js_download": True,
            "run_js_analysis": False,
            "run_secret_scan": False,
        },
    )

    ReconAgent("example.com").run_stages()

    assert CALLS == ["JavaScript Discovery", "JavaScript Downloader", "API Discovery"]


def test_all_js_stages_run_in_declared_order(isolated, monkeypatch):
    names = [
        "JavaScript Discovery",
        "JavaScript Downloader",
        "JavaScript Analysis",
        "Secret Scanning",
        "API Discovery",
    ]
    stages = tuple((_stage(name), f"flag_{index}") for index, name in enumerate(names))
    monkeypatch.setattr(ReconAgent, "STAGES", stages)
    monkeypatch.setattr(
        pipeline_mod,
        "get_profile",
        lambda name=None: {"name": "test", **{f"flag_{i}": True for i in range(len(names))}},
    )

    ReconAgent("example.com").run_stages()

    assert CALLS == names
