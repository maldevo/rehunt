from pathlib import Path

import config.vulns as vulns
from config.vulns import callback_url, load_vuln_config, redact_callback


ENV_KEYS = (
    "REHUNT_SSRF_URL", "REHUNT_SSRF",
    "REHUNT_BXSS_URL", "REHUNT_BXSS",
    "REHUNT_REFERER_PAYLOAD", "REHUNT_REFERER_LINK",
    "REHUNT_OPENREDIRECT_URL", "REHUNT_OPENREDIRECT",
    "REHUNT_REDIRECT_URL", "REHUNT_REDIRECT",
    "HUNTERGPT_SSRF_URL", "HUNTERGPT_SSRF",
    "HUNTERGPT_BXSS_URL", "HUNTERGPT_BXSS",
    "HUNTERGPT_REFERER_PAYLOAD", "HUNTERGPT_REFERER_LINK",
    "HUNTERGPT_OPENREDIRECT_URL", "HUNTERGPT_REDIRECT_URL",
)


def _clean_env(monkeypatch):
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_missing_config_is_not_an_error(monkeypatch):
    _clean_env(monkeypatch)
    monkeypatch.setattr(vulns, "_candidate_files", lambda scope=None: [])

    config = load_vuln_config("example.com")
    assert config.ssrf is None
    assert config.bxss is None
    assert config.referer is None
    assert config.openredirect is None
    assert config.active is False


def test_env_takes_precedence_over_file(monkeypatch, tmp_path):
    _clean_env(monkeypatch)
    monkeypatch.setenv("REHUNT_SSRF_URL", "https://env.example/oob")

    file = _write(tmp_path / "vulns.conf", "ssrf=https://file.example/oob\n")
    monkeypatch.setattr(vulns, "_candidate_files", lambda scope=None: [file])

    config = load_vuln_config("example.com")
    assert config.ssrf == "https://env.example/oob"
    assert config.source == "env"


def test_file_order_first_match_wins(monkeypatch, tmp_path):
    _clean_env(monkeypatch)
    first = _write(tmp_path / "first.conf", "bxss=https://first.example/oob\n")
    second = _write(tmp_path / "second.conf", "bxss=https://second.example/oob\n")
    monkeypatch.setattr(vulns, "_candidate_files", lambda scope=None: [first, second])

    config = load_vuln_config("example.com")
    assert config.bxss == "https://first.example/oob"


def test_referer_payload_overrides_bxss(monkeypatch, tmp_path):
    _clean_env(monkeypatch)
    file = _write(
        tmp_path / "vulns.conf",
        "bxss=https://bxss.example/oob\n"
        "referer_payload=https://referer.example/oob\n",
    )
    monkeypatch.setattr(vulns, "_candidate_files", lambda scope=None: [file])

    config = load_vuln_config("example.com")
    assert config.bxss == "https://bxss.example/oob"
    assert config.referer == "https://referer.example/oob"


def test_invalid_links_are_ignored(monkeypatch, tmp_path):
    _clean_env(monkeypatch)
    file = _write(
        tmp_path / "vulns.conf",
        "ssrf=javascript:alert(1)\n"
        'bxss=<script src="https://evil.example/x"></script>\n'
        "referer_payload=not a link\n"
        "openredirect=not a link\n",
    )
    monkeypatch.setattr(vulns, "_candidate_files", lambda scope=None: [file])

    config = load_vuln_config("example.com")
    assert config.ssrf is None
    assert config.bxss is None
    assert config.referer is None
    assert config.openredirect is None


def test_empty_values_disable_only_that_probe(monkeypatch, tmp_path):
    _clean_env(monkeypatch)
    file = _write(
        tmp_path / "vulns.conf",
        "ssrf=\nbxss=https://bxss.example/oob\n",
    )
    monkeypatch.setattr(vulns, "_candidate_files", lambda scope=None: [file])

    config = load_vuln_config("example.com")
    assert config.ssrf is None
    assert config.bxss == "https://bxss.example/oob"
    assert config.active is True


def test_legacy_env_prefix_still_works(monkeypatch, tmp_path):
    _clean_env(monkeypatch)
    monkeypatch.setenv("HUNTERGPT_BXSS_URL", "https://legacy.example/oob")
    monkeypatch.setattr(vulns, "_candidate_files", lambda scope=None: [])

    config = load_vuln_config("example.com")
    assert config.bxss == "https://legacy.example/oob"


def test_redaction_keeps_host_only():
    assert redact_callback("https://user:pass@oob.example:8443/x?token=abc") == (
        "https://oob.example:8443"
    )
    assert redact_callback("https://oob.example/path?token=abc") == "https://oob.example"
    assert redact_callback(None) == "(disabled)"
    assert redact_callback("not-a-url") == "(invalid)"


def test_callback_url_is_exact():
    assert callback_url("https://oob.example/base/") == "https://oob.example/base"
    assert callback_url("https://oob.example/?id=1") == "https://oob.example/?id=1"


def test_openredirect_env_and_file(monkeypatch, tmp_path):
    _clean_env(monkeypatch)
    monkeypatch.setenv("REHUNT_OPENREDIRECT_URL", "https://oob.example/redirect")
    monkeypatch.setattr(vulns, "_candidate_files", lambda scope=None: [])

    config = load_vuln_config("example.com")
    assert config.openredirect == "https://oob.example/redirect"
    assert config.active is True

    monkeypatch.delenv("REHUNT_OPENREDIRECT_URL", raising=False)
    file = _write(
        tmp_path / "vulns.conf",
        "openredirect=https://file.example/redirect\n",
    )
    monkeypatch.setattr(vulns, "_candidate_files", lambda scope=None: [file])
    config = load_vuln_config("example.com")
    assert config.openredirect == "https://file.example/redirect"
