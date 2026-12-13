"""End-to-end CLI verification tests for simplified ReHunt commands."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from config import config as cfg
from config.network import NetworkConfig
from core import http_client, store as store_mod
import rehunt


@pytest.fixture(autouse=True)
def _restore_env_and_network():
    saved_env = os.environ.copy()
    saved_attrs = {
        k: getattr(NetworkConfig, k)
        for k in (
            "proxy",
            "proxy_user",
            "proxy_pass",
            "proxy_ca",
            "verify_ssl",
            "timeout",
            "_configured",
            "_proxy_type",
            "_preflight_done",
            "_preflight_ok",
            "_proxy_disabled_reason",
            "_tls_hint_shown",
            "_combined_ca_path",
        )
    }
    try:
        yield
    finally:
        http_client._SESSIONS.clear()
        os.environ.clear()
        os.environ.update(saved_env)
        for k, v in saved_attrs.items():
            setattr(NetworkConfig, k, v)


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "rehunt.py"), *args],
        cwd=str(cwd or PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=20,
    )


def test_cli_help_and_version_exclude_removed_commands():
    ver = _run_cli("--version")
    assert ver.returncode == 0
    assert "Rehunt" in ver.stdout

    help_res = _run_cli("--help")
    assert help_res.returncode == 0
    assert "recon" in help_res.stdout
    assert "hunt" in help_res.stdout
    assert "doctor" in help_res.stdout
    assert "diff" in help_res.stdout
    assert "agents" not in help_res.stdout.lower().split()

    for sub in ("recon", "hunt", "doctor", "diff"):
        sub_help = _run_cli(sub, "--help")
        assert sub_help.returncode == 0, f"{sub} --help failed: {sub_help.stderr}"

    # Dead 'agents' command must fail cleanly at argparse rather than NameError
    bad = _run_cli("agents")
    assert bad.returncode != 0
    assert "NameError" not in bad.stderr


def test_cli_doctor_and_diff_subcommands_json(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cfg, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(cfg, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(store_mod, "CACHE_DIR", tmp_path)

    rc_doc = rehunt.main(["doctor", "--json"])
    assert rc_doc in (0, 1)
    doc_payload = json.loads(capsys.readouterr().out)
    assert "binaries" in doc_payload
    assert "python" in doc_payload

    rc_doc_alias = rehunt.main(["recon", "example.com", "--doctor", "--json"])
    assert rc_doc_alias in (0, 1)
    alias_payload = json.loads(capsys.readouterr().out)
    assert alias_payload["scope"] == "example.com"

    # Populate two snapshots so diff prints valid JSON
    st = store_mod.AssetStore("example.com")
    st.start_run("run-1", {"profile": "fast"})
    st.upsert("hosts", "a.example.com", source="subfinder")
    st.finish_run("run-1", "ok")
    st.snapshot("run-1")

    st.start_run("run-2", {"profile": "fast"})
    st.upsert("hosts", "b.example.com", source="subfinder")
    st.finish_run("run-2", "ok")
    st.snapshot("run-2")

    rc_diff = rehunt.main(["diff", "example.com", "--json"])
    assert rc_diff == 0
    diff_payload = json.loads(capsys.readouterr().out)
    assert "collections" in diff_payload
    assert "b.example.com" in diff_payload["collections"]["hosts"]["added"]

    rc_diff_alias = rehunt.main(["recon", "example.com", "--diff", "--json"])
    assert rc_diff_alias == 0
    alias_diff = json.loads(capsys.readouterr().out)
    assert alias_diff["collections"] == diff_payload["collections"]
