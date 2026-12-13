from config.apis import redact, resolve_key
from core.profile import get_profile


def test_profiles_are_bounded():
    for name in ("fast", "standard", "deep", "stealth"):
        profile = get_profile(name)
        assert profile["name"] == name
        assert profile["workers"] >= 1
        assert profile["rate"] >= 0


def test_profile_env_override(monkeypatch):
    monkeypatch.setenv("REHUNT_WORKERS", "7")
    assert get_profile("standard")["workers"] == 7


def test_legacy_env_prefix_still_works(monkeypatch):
    monkeypatch.delenv("REHUNT_WORKERS", raising=False)
    monkeypatch.setenv("HUNTERGPT_WORKERS", "6")
    assert get_profile("standard")["workers"] == 6


def test_api_env_precedence(monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "env-secret")
    key, source = resolve_key("shodan")
    assert key == "env-secret"
    assert source.startswith("env:")


def test_missing_key_is_not_an_error(monkeypatch):
    import config.apis as apis_module

    for name in (
        "SHODAN_API_KEY",
        "SHODAN_KEY",
        "REHUNT_APIS_FILE",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(apis_module, "_candidate_files", lambda scope=None: [])
    key, source = resolve_key("shodan")
    assert key is None
    assert source is None


def test_redaction_never_leaks_full_secret():
    assert redact("supersecretvalue") == "supe…alue"
    assert redact("short") == "***"
