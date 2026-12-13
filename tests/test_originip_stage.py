"""Origin-exposure recon stage integration tests."""

from __future__ import annotations

import json
from pathlib import Path

import config.config as config_module
import core.store as store_module
from core.store import AssetStore
from roles.recon.origin import OriginExposureRole
from tools.base import ToolResult


class _Memory:
    def __init__(self):
        self.data: dict[str, dict] = {}

    def add(self, section, key, values):
        bucket = self.data.setdefault(section, {})
        bucket.setdefault(key, [])
        bucket[key].extend(values if isinstance(values, (list, set)) else [values])

    def section(self, section):
        return self.data.get(section, {})


class _FakeOriginTool:
    name = "originip"

    def __init__(self):
        self.calls = 0

    def run(self, domain, **kwargs):
        self.calls += 1
        candidates_file = Path(kwargs["candidates_file"])
        run_file = Path(kwargs["output_file"])
        report_file = Path(kwargs["report_file"])
        candidates_file.parent.mkdir(parents=True, exist_ok=True)

        supported = {
            "ip": "203.0.113.10",
            "state": "CORRELATED",
            "confidence": {"score": 55, "label": "medium"},
            "cdn": {"verdict": "none", "provider": ""},
            "sources": ["dns_historical", "passive_dns"],
            "evidence_classes": ["dns_historical", "passive_dns"],
            "hostnames": [domain],
            "observations": [{"ip": "203.0.113.10"}],
            "currently_resolves": False,
        }
        rejected = {
            "ip": "198.51.100.20",
            "state": "NOT_SUPPORTED",
            "confidence": {"score": None, "label": None},
            "cdn": {"verdict": "range", "provider": "cloudflare"},
            "sources": ["dns_current"],
            "evidence_classes": ["dns_current"],
            "hostnames": [domain],
            "observations": [{"ip": "198.51.100.20"}],
            "currently_resolves": True,
        }
        payload = {
            "document": "candidates",
            "target": domain,
            "run_id": "run-1",
            "summary": {"candidate_count": 2},
            "candidates": [supported, rejected],
        }
        candidates_file.write_text(json.dumps(payload), encoding="utf-8")
        run_file.write_text(json.dumps({"run_id": "run-1"}), encoding="utf-8")
        report_file.write_text("# report\n", encoding="utf-8")
        return ToolResult(
            tool=self.name,
            success=True,
            command="originip passive example.com",
            runtime=0.1,
            data=payload["candidates"],
        )


def _patch_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(config_module, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(store_module, "CACHE_DIR", tmp_path)


def test_origin_role_writes_only_supported_candidates(tmp_path, monkeypatch):
    _patch_cache(tmp_path, monkeypatch)
    role = OriginExposureRole()
    role.origin = _FakeOriginTool()

    values = role.run("example.com", _Memory())

    assert values == ["203.0.113.10"]
    out_dir = tmp_path / "example.com" / "origin"
    assert (out_dir / "origins.txt").read_text().splitlines() == ["203.0.113.10"]
    evidence = (out_dir / "origins-evidence.txt").read_text()
    assert "203.0.113.10" in evidence
    assert "198.51.100.20" not in evidence
    assert "CORRELATED" in evidence
    assert role.store_metadata["203.0.113.10"]["confidence"] == "medium"


def test_origin_role_finalizes_into_origins_collection(tmp_path, monkeypatch):
    _patch_cache(tmp_path, monkeypatch)
    role = OriginExposureRole()
    role.origin = _FakeOriginTool()
    role.run("example.com", _Memory())

    store = AssetStore("example.com")
    store.start_run("run-1")
    stage = role.finalize_stage(store, "run-1")

    assert stage["items"] == 1
    assert store.values("origins") == ["203.0.113.10"]
    record = store.get_record("origins", "203.0.113.10")
    assert record is not None
    assert record["state"] == "CORRELATED"
    assert record["sources"] == ["Origin Exposure Discovery"]
    assert record["evidence_sources"] == ["dns_historical", "passive_dns"]


def test_origin_role_failure_keeps_stage_clean(tmp_path, monkeypatch):
    _patch_cache(tmp_path, monkeypatch)
    role = OriginExposureRole()

    class _FailingTool:
        name = "originip"

        def run(self, domain, **kwargs):
            return ToolResult(
                tool="originip",
                success=False,
                command="originip passive example.com",
                runtime=0.1,
                stderr="network down",
            )

    role.origin = _FailingTool()
    values = role.run("example.com", _Memory())

    assert values == []
    assert role.status == "failed"
    assert "network down" in role.status_reason


def test_origin_tool_runs_passive_and_writes_artifacts(tmp_path, monkeypatch):
    from tools.recon import originip as originip_tool
    from tools.recon.originip_engine.engine import DiscoveryResult
    from tools.recon.originip_engine.models import Candidate, Observation

    captured = {}

    class _FakeEngine:
        def __init__(self, config, *, http, progress):
            captured["config"] = config
            self.closed = False

        def run(self):
            discovery = DiscoveryResult(
                target=captured["config"].target,
                started_at="2026-01-01T00:00:00Z",
                finished_at="2026-01-01T00:00:01Z",
                duration_ms=1000,
            )
            candidate = Candidate(ip="203.0.113.5")
            candidate.add_observation(
                Observation(
                    ip="203.0.113.5",
                    evidence_class="dns_historical",
                    source="unit-test",
                    target="example.com",
                    detail="historical A record",
                )
            )
            discovery.candidates = [candidate]
            return discovery

        def close(self):
            self.closed = True

    monkeypatch.setattr(originip_tool, "DiscoveryEngine", _FakeEngine)

    out = tmp_path / "origin"
    tool = originip_tool.OriginIPDiscovery()
    result = tool.run(
        "example.com",
        output_file=out / "run.json",
        candidates_file=out / "candidates.json",
        report_file=out / "report.md",
        providers=["dns"],
    )

    assert result.success is True
    assert captured["config"].mode == "passive"
    assert captured["config"].favicon is False
    assert (out / "run.json").exists()
    assert (out / "report.md").exists()

    payload = json.loads((out / "candidates.json").read_text())
    assert payload["candidates"][0]["ip"] == "203.0.113.5"
    assert payload["candidates"][0]["state"] == "DISCOVERED"


def test_origin_tool_originip_env_key_wins(tmp_path, monkeypatch):
    from tools.recon.originip import _provider_keys

    monkeypatch.setenv("ORIGINIP_SHODAN_KEY", "originip-key")
    monkeypatch.setenv("SHODAN_API_KEY", "rehunt-key")
    keys = _provider_keys("example.com")
    assert keys.get("shodan") == "originip-key"


def test_origin_tool_socks5h_blocks_udp_dns_and_preserves_http_policy(tmp_path, monkeypatch):
    from config.network import NetworkConfig
    from config import scope as scope_mod
    from core import rate as core_rate
    from tools.recon import originip as originip_tool
    from tools.recon.originip_engine.dnsutil import DnsError
    from tools.recon.originip_engine.engine import DiscoveryResult
    from tools.recon.originip_engine.models import Candidate, Observation

    monkeypatch.setattr(NetworkConfig, "proxy", "socks5h://127.0.0.1:9050")
    monkeypatch.setattr(NetworkConfig, "verify_ssl", False)
    monkeypatch.setattr(NetworkConfig, "timeout", 12)
    monkeypatch.setattr(scope_mod, "SCOPES_DIR", tmp_path)
    scope_mod._cache.clear()
    (tmp_path / "example.com").mkdir(parents=True)
    (tmp_path / "example.com" / "scope.yaml").write_text(
        "in_scope:\n  - example.com\nout_of_scope:\n  - secret.example.com\n  - 198.51.100.0/24\n",
        encoding="utf-8",
    )

    core_rate.configure(50.0)
    waits = []
    orig_wait = core_rate.wait
    monkeypatch.setattr(core_rate, "wait", lambda: (waits.append(1), orig_wait()))

    captured = {}

    class _CheckingEngine:
        def __init__(self, config, *, http, progress, resolver=None):
            captured["config"] = config
            captured["http"] = http
            captured["resolver"] = resolver

        def run(self):
            # Confirm resolver blocks direct UDP DNS under socks5h://
            try:
                captured["resolver"].resolve("example.com", "A")
                raise AssertionError("expected DnsError under socks5h policy")
            except DnsError as exc:
                assert exc.kind == "proxy_policy"

            discovery = DiscoveryResult(
                target=captured["config"].target,
                started_at="2026-01-01T00:00:00Z",
                finished_at="2026-01-01T00:00:01Z",
                duration_ms=10,
            )
            valid = Candidate(ip="203.0.113.44")
            valid.add_observation(
                Observation(
                    ip="203.0.113.44",
                    evidence_class="dns_historical",
                    source="passive-http",
                    target="app.example.com",
                    detail="in-scope candidate",
                )
            )
            excluded_host = Candidate(ip="203.0.113.99")
            excluded_host.add_observation(
                Observation(
                    ip="203.0.113.99",
                    evidence_class="dns_historical",
                    source="passive-http",
                    target="secret.example.com",
                    detail="out-of-scope host",
                )
            )
            excluded_cidr = Candidate(ip="198.51.100.17")
            excluded_cidr.add_observation(
                Observation(
                    ip="198.51.100.17",
                    evidence_class="dns_historical",
                    source="passive-http",
                    target="app.example.com",
                    detail="out-of-scope cidr",
                )
            )
            discovery.candidates = [valid, excluded_host, excluded_cidr]
            return discovery

        def close(self):
            pass

    monkeypatch.setattr(originip_tool, "DiscoveryEngine", _CheckingEngine)
    try:
        out = tmp_path / "origin_out"
        tool = originip_tool.OriginIPDiscovery()
        result = tool.run(
            "example.com",
            output_file=out / "run.json",
            candidates_file=out / "candidates.json",
            report_file=out / "report.md",
            scope="example.com",
        )
    finally:
        core_rate.configure(0.0)
        monkeypatch.setattr(NetworkConfig, "proxy", None)
        monkeypatch.setattr(NetworkConfig, "verify_ssl", True)
        scope_mod._cache.clear()

    assert result.success is True
    assert [c["ip"] for c in result.data] == ["203.0.113.44"]
    assert captured["resolver"] is not None
    assert captured["http"].session.proxies.get("http") == "socks5h://127.0.0.1:9050"
    assert captured["http"].session.verify is False
    assert captured["config"].timeout == 12.0


def test_origin_tool_rejects_excluded_target_by_scope(tmp_path, monkeypatch):
    from config import scope as scope_mod
    from tools.recon import originip as originip_tool

    monkeypatch.setattr(scope_mod, "SCOPES_DIR", tmp_path)
    scope_mod._cache.clear()
    (tmp_path / "example.com").mkdir(parents=True)
    (tmp_path / "example.com" / "scope.yaml").write_text(
        "in_scope:\n  - api.example.com\n",
        encoding="utf-8",
    )
    try:
        res = originip_tool.OriginIPDiscovery().run("other.example.com", scope="example.com")
    finally:
        scope_mod._cache.clear()

    assert res.success is False
    assert "out of scope" in res.stderr.lower()

