import os

from config.config import env_get, load_env_file, parse_env_file
from config.network import NetworkConfig


def test_parse_env_file_supports_comments_quotes_and_export(tmp_path):
    path = tmp_path / ".env"
    path.write_text(
        "\ufeff# comment\n"
        "\n"
        "export REHUNT_PROFILE=fast\n"
        'SHODAN_API_KEY="abc123"\n'
        "REHUNT_WORKERS=8  # tune me\n"
        "EMPTY_VALUE=\n",
        encoding="utf-8",
    )

    values = parse_env_file(path)

    assert values["REHUNT_PROFILE"] == "fast"
    assert values["SHODAN_API_KEY"] == "abc123"
    assert values["REHUNT_WORKERS"] == "8"
    assert "EMPTY_VALUE" not in values


def test_load_env_file_fills_missing_values_only(tmp_path, monkeypatch):
    path = tmp_path / "test.env"
    path.write_text(
        "CENSYS_API_KEY=censys-token\n"
        "REHUNT_PROFILE=deep\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("CENSYS_API_KEY", raising=False)
    monkeypatch.setenv("REHUNT_PROFILE", "fast")

    loaded = load_env_file(path)

    assert loaded == path
    assert os.environ["CENSYS_API_KEY"] == "censys-token"
    # Shell environment wins over the file.
    assert os.environ["REHUNT_PROFILE"] == "fast"
    assert env_get("PROFILE") == "fast"


def test_network_env_settings(monkeypatch):
    monkeypatch.setenv("REHUNT_PROXY", "http://127.0.0.1:8081")
    monkeypatch.setenv("REHUNT_PROXY_USER", "user")
    monkeypatch.setenv("REHUNT_PROXY_PASS", "pass")
    monkeypatch.setenv("REHUNT_TIMEOUT", "35")
    monkeypatch.setenv("REHUNT_VERIFY_SSL", "0")
    monkeypatch.setattr(NetworkConfig, "proxy", None)
    monkeypatch.setattr(NetworkConfig, "proxy_user", None)
    monkeypatch.setattr(NetworkConfig, "proxy_pass", None)
    monkeypatch.setattr(NetworkConfig, "timeout", 20)
    monkeypatch.setattr(NetworkConfig, "verify_ssl", True)

    NetworkConfig._load_env()

    assert NetworkConfig.proxy == "http://127.0.0.1:8081"
    assert NetworkConfig.proxy_user == "user"
    assert NetworkConfig.proxy_pass == "pass"
    assert NetworkConfig.timeout == 35
    assert NetworkConfig.verify_ssl is False
