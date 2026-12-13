import pytest

from config.network import NetworkConfig
from tools.base import ToolResult
from tools.web.passive.gau import Gau


@pytest.fixture(autouse=True)
def _isolated_network(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", None)
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "")


def test_gau_args_empty_without_proxy():
    assert NetworkConfig.get_gau_args() == []


def test_gau_args_include_http_proxy(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "http://127.0.0.1:8888")
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "http")

    assert NetworkConfig.get_gau_args() == ["--proxy", "http://127.0.0.1:8888"]


def test_gau_args_rewrite_socks5h(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "socks5h://127.0.0.1:9050")
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "socks5h")

    assert NetworkConfig.get_gau_args() == ["--proxy", "socks5://127.0.0.1:9050"]


def test_gau_command_passes_proxy(monkeypatch):
    monkeypatch.setattr(NetworkConfig, "proxy", "http://127.0.0.1:8888")
    monkeypatch.setattr(NetworkConfig, "_proxy_type", "http")

    tool = Gau()
    monkeypatch.setattr(tool, "resolve_binary", lambda *names: "gau")
    captured = {}

    def fake_execute(command, output_file=None, timeout=3600, stdin_data=None):
        captured["command"] = command
        return ToolResult(tool="gau", success=True, command=" ".join(command), runtime=0.0)

    monkeypatch.setattr(tool, "execute", fake_execute)

    tool.run("example.com")

    command = captured["command"]
    assert command[:2] == ["gau", "--subs"]
    index = command.index("--proxy")
    assert command[index + 1] == "http://127.0.0.1:8888"
    assert "--timeout" in command
    assert "--retries" in command


def test_gau_command_without_proxy(monkeypatch):
    tool = Gau()
    monkeypatch.setattr(tool, "resolve_binary", lambda *names: "gau")
    captured = {}

    def fake_execute(command, output_file=None, timeout=3600, stdin_data=None):
        captured["command"] = command
        return ToolResult(tool="gau", success=True, command=" ".join(command), runtime=0.0)

    monkeypatch.setattr(tool, "execute", fake_execute)

    tool.run("example.com")

    assert "--proxy" not in captured["command"]
