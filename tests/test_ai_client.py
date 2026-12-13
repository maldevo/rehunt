"""Tests for the provider-independent AI layer."""

import json

import pytest

from core.ai import cache_key
from core.ai.client import (
    AIDisabled,
    AIInvalidResponse,
    AIUnavailable,
    NullProvider,
    OpenAIProvider,
    OllamaProvider,
    build_provider,
    parse_json_object,
    validate_schema,
)
from core.ai.config import AIConfig, configure_from_flags, current, reset_overrides


@pytest.fixture(autouse=True)
def _clean_overrides(monkeypatch):
    reset_overrides()
    for name in (
        "AI_ENABLED", "AI_PROVIDER", "AI_MODEL", "AI_ENDPOINT", "AI_API_KEY",
        "AI_TIMEOUT", "AI_RETRIES", "AI_MAX_TOKENS", "AI_MAX_CONTEXT",
        "AI_MAX_CANDIDATES", "AI_CONCURRENCY", "AI_CACHE", "AI_BROWSER_VALIDATION",
        "OPENAI_API_KEY", "DEEPSEEK_API_KEY", "GLM_API_KEY", "ZHIPU_API_KEY",
        "BIGMODEL_API_KEY", "DASHSCOPE_API_KEY", "QWEN_API_KEY", "ALIBABA_API_KEY",
        "AI_API_KEY",
    ):
        monkeypatch.delenv(f"REHUNT_{name}", raising=False)
    yield
    reset_overrides()


# ── configuration ────────────────────────────────────────────────────────

def test_ai_is_disabled_by_default():
    config = current()
    assert config.enabled is False
    assert config.active is False


def test_provider_and_model_enable_ai(monkeypatch):
    monkeypatch.setenv("REHUNT_AI_PROVIDER", "ollama")
    monkeypatch.setenv("REHUNT_AI_MODEL", "qwen2.5-coder:1.5b")

    config = current()

    assert config.enabled is True
    assert config.active is True
    assert config.endpoint == "http://127.0.0.1:11434"


def test_explicit_disable_wins(monkeypatch):
    monkeypatch.setenv("REHUNT_AI_PROVIDER", "ollama")
    monkeypatch.setenv("REHUNT_AI_MODEL", "m")
    monkeypatch.setenv("REHUNT_AI_ENABLED", "0")

    assert current().active is False


def test_cli_flags_override_env(monkeypatch):
    monkeypatch.setenv("REHUNT_AI_PROVIDER", "ollama")
    monkeypatch.setenv("REHUNT_AI_MODEL", "env-model")

    configure_from_flags(
        {"ai": True, "ai_provider": "openai", "ai_model": "cli-model", "ai_timeout": "12"}
    )
    config = current()

    assert config.provider == "openai"
    assert config.model == "cli-model"
    assert config.timeout == 12.0
    assert config.active is True


def test_no_ai_flag_disables(monkeypatch):
    monkeypatch.setenv("REHUNT_AI_PROVIDER", "ollama")
    monkeypatch.setenv("REHUNT_AI_MODEL", "m")

    configure_from_flags({"no_ai": True})

    assert current().active is False


def test_safe_dict_never_leaks_api_key():
    config = AIConfig(api_key="super-secret", provider="openai", model="m", enabled=True)
    assert "super-secret" not in json.dumps(config.safe_dict())


# ── JSON handling ────────────────────────────────────────────────────────

def test_parse_json_object_accepts_fences_and_prose():
    assert parse_json_object('```json\n{"a": 1}\n```') == {"a": 1}
    assert parse_json_object('Here you go: {"a": {"b": [1,2]}} done') == {"a": {"b": [1, 2]}}


def test_parse_json_object_rejects_garbage():
    with pytest.raises(AIInvalidResponse):
        parse_json_object("not json at all")
    with pytest.raises(AIInvalidResponse):
        parse_json_object('{"a": 1')


def test_validate_schema_reports_missing_and_type_errors():
    schema = {
        "type": "object",
        "required": ["status", "confidence"],
        "properties": {
            "status": {"enum": ["ok", "no"]},
            "confidence": {"type": "integer", "minimum": 0, "maximum": 100},
        },
        "additionalProperties": False,
    }
    assert validate_schema({"status": "ok", "confidence": 50}, schema) == []

    errors = validate_schema({"status": "bad", "confidence": 150, "x": 1}, schema)
    assert any("not in" in e for e in errors)
    assert any("maximum" in e for e in errors)
    assert any("unexpected keys" in e for e in errors)

    missing = validate_schema({"status": "ok"}, schema)
    assert any("missing required" in e for e in missing)


def test_cache_key_changes_with_inputs():
    assert cache_key("a", "b") == cache_key("a", "b")
    assert cache_key("a", "b") != cache_key("a", "c")


# ── providers ────────────────────────────────────────────────────────────

class _Response:
    def __init__(self, status_code=200, data=None, text="", headers=None):
        self.status_code = status_code
        self._data = data or {}
        self.text = text
        self.headers = headers or {}

    def json(self):
        return self._data


class _Client:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def post(self, url, json=None, headers=None):
        self.calls.append({"url": url, "json": json, "headers": headers})
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _patch_client(monkeypatch, module, client):
    monkeypatch.setattr(module, "_client", lambda config, timeout: client)


def test_openai_provider_sends_auth_and_parses(monkeypatch):
    import core.ai.client as client_module

    fake = _Client([_Response(data={"choices": [{"message": {"content": '{"x": 1}'}}]})])
    _patch_client(monkeypatch, client_module, fake)
    provider = OpenAIProvider(
        AIConfig(enabled=True, provider="openai", model="m", api_key="k",
                 endpoint="https://api.example/v1", retries=0)
    )

    result = provider.complete_json("sys", "user", schema={})

    assert result.data == {"x": 1}
    assert fake.calls[0]["url"] == "https://api.example/v1/chat/completions"
    assert fake.calls[0]["headers"]["Authorization"] == "Bearer k"
    assert fake.calls[0]["json"]["response_format"] == {"type": "json_object"}


def test_openai_provider_retries_on_500(monkeypatch):
    import core.ai.client as client_module

    monkeypatch.setattr(client_module.time, "sleep", lambda _s: None)
    fake = _Client([
        _Response(status_code=500, text="oops"),
        _Response(data={"choices": [{"message": {"content": '{"ok": true}'}}]}),
    ])
    _patch_client(monkeypatch, client_module, fake)
    provider = OpenAIProvider(
        AIConfig(enabled=True, provider="openai", model="m", endpoint="http://x/v1", retries=1)
    )

    result = provider.complete_json("s", "u", schema={})

    assert result.data == {"ok": True}
    assert result.attempts == 2


def test_openai_provider_raises_after_retries(monkeypatch):
    import core.ai.client as client_module

    monkeypatch.setattr(client_module.time, "sleep", lambda _s: None)
    fake = _Client([_Response(status_code=503, text="down"), _Response(status_code=503)])
    _patch_client(monkeypatch, client_module, fake)
    provider = OpenAIProvider(
        AIConfig(enabled=True, provider="openai", model="m", endpoint="http://x/v1", retries=1)
    )

    with pytest.raises(AIUnavailable):
        provider.complete_json("s", "u", schema={})


def test_ollama_provider_uses_json_format(monkeypatch):
    import core.ai.client as client_module

    fake = _Client([
        _Response(data={"message": {"content": '{"decision": "ok"}'}})
    ])
    _patch_client(monkeypatch, client_module, fake)
    provider = OllamaProvider(
        AIConfig(enabled=True, provider="ollama", model="qwen", endpoint="http://127.0.0.1:11434")
    )

    result = provider.complete_json("s", "u", schema={})

    assert result.data == {"decision": "ok"}
    assert fake.calls[0]["url"].endswith("/api/chat")
    assert fake.calls[0]["json"]["format"] == "json"


def test_null_provider_is_disabled():
    with pytest.raises(AIDisabled):
        NullProvider(AIConfig()).complete_json("s", "u", schema={})


def test_build_provider_respects_active():
    assert isinstance(build_provider(AIConfig()), NullProvider)
    assert isinstance(
        build_provider(AIConfig(enabled=True, provider="ollama", model="m")),
        OllamaProvider,
    )


def test_ai_client_honours_network_proxy(monkeypatch):
    import core.ai.client as client_module
    from config.network import NetworkConfig

    captured = {}

    class _Recorder:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(client_module.httpx, "Client", _Recorder)
    monkeypatch.setattr(NetworkConfig, "proxy", "socks5h://127.0.0.1:9050")
    monkeypatch.setattr(NetworkConfig, "verify_ssl", False)

    client_module._client(AIConfig(), 5.0)

    assert captured["proxy"] == "socks5h://127.0.0.1:9050"
    assert captured["verify"] is False


# ── cloud presets ────────────────────────────────────────────────────────

def test_deepseek_preset(monkeypatch):
    monkeypatch.setenv("REHUNT_AI_PROVIDER", "deepseek")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "ds-key")

    config = current()

    assert config.active is True
    assert config.model == "deepseek-chat"
    assert config.endpoint == "https://api.deepseek.com/v1"
    assert config.api_key == "ds-key"


def test_glm_preset(monkeypatch):
    monkeypatch.setenv("REHUNT_AI_PROVIDER", "glm")
    monkeypatch.setenv("ZHIPU_API_KEY", "glm-key")

    config = current()

    assert config.model == "glm-4-flash"
    assert config.endpoint == "https://open.bigmodel.cn/api/paas/v4"
    assert config.api_key == "glm-key"


def test_qwen_preset(monkeypatch):
    monkeypatch.setenv("REHUNT_AI_PROVIDER", "qwen")
    monkeypatch.setenv("DASHSCOPE_API_KEY", "qw-key")

    config = current()

    assert config.model == "qwen-plus"
    assert config.endpoint == "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
    assert config.api_key == "qw-key"


def test_ai_api_key_takes_precedence(monkeypatch):
    monkeypatch.setenv("REHUNT_AI_PROVIDER", "deepseek")
    monkeypatch.setenv("REHUNT_AI_API_KEY", "shared")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "specific")

    assert current().api_key == "shared"


def test_model_and_endpoint_overrides_win(monkeypatch):
    monkeypatch.setenv("REHUNT_AI_PROVIDER", "qwen")
    monkeypatch.setenv("DASHSCOPE_API_KEY", "k")
    monkeypatch.setenv("REHUNT_AI_MODEL", "qwen-max")
    monkeypatch.setenv("REHUNT_AI_ENDPOINT", "https://dashscope-us.aliyuncs.com/compatible-mode/v1")

    config = current()

    assert config.model == "qwen-max"
    assert "dashscope-us" in config.endpoint


def test_ollama_model_is_not_reused_for_cloud(monkeypatch):
    monkeypatch.setenv("REHUNT_AI_PROVIDER", "deepseek")
    monkeypatch.setenv("REHUNT_LLM_MODEL", "qwen2.5-coder:1.5b")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "k")

    # The Ollama model name must not leak into a cloud provider.
    assert current().model == "deepseek-chat"


def test_chat_url_keeps_versioned_paths():
    from core.ai.client import _chat_url

    assert _chat_url("https://api.deepseek.com") == (
        "https://api.deepseek.com/v1/chat/completions"
    )
    assert _chat_url("https://api.deepseek.com/v1") == (
        "https://api.deepseek.com/v1/chat/completions"
    )
    assert _chat_url("https://open.bigmodel.cn/api/paas/v4") == (
        "https://open.bigmodel.cn/api/paas/v4/chat/completions"
    )
    assert _chat_url(
        "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
    ) == "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/chat/completions"


def test_build_provider_reports_the_real_provider(monkeypatch):
    from core.ai.client import OpenAIProvider, build_provider

    config = AIConfig(
        enabled=True, provider="glm", model="glm-4-flash",
        endpoint="https://open.bigmodel.cn/api/paas/v4", api_key="k",
    )
    provider = build_provider(config)

    assert isinstance(provider, OpenAIProvider)
    assert provider.name == "glm"


def test_cloud_provider_sends_provider_name(monkeypatch):
    monkeypatch.setenv("REHUNT_AI_PROVIDER", "deepseek")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "k")
    config = current()
    assert config.provider == "deepseek"
    assert config.active is True
