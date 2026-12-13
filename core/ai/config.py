"""
core/ai/config.py
─────────────────
Provider-independent configuration for Rehunt's AI-assisted analysis.

Everything is optional: with no provider/model configured ``AIConfig.active``
is ``False`` and callers fall back to their deterministic path.  Values come
from ``REHUNT_AI_*`` environment variables and can be overridden per run by
CLI flags (``--ai``, ``--ai-provider`` …) through :func:`configure_from_flags`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace

from config.config import env_get

#: OpenAI-compatible cloud providers.  Each entry supplies the default
#: endpoint, model and the environment variables searched for the key.
PROVIDER_PRESETS: dict[str, dict] = {
    "openai": {
        "endpoint": "https://api.openai.com/v1",
        "model": "",
        "keys": ("AI_API_KEY", "OPENAI_API_KEY"),
    },
    "deepseek": {
        "endpoint": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "keys": ("AI_API_KEY", "DEEPSEEK_API_KEY"),
    },
    "glm": {
        "endpoint": "https://open.bigmodel.cn/api/paas/v4",
        "model": "glm-4-flash",
        "keys": ("AI_API_KEY", "GLM_API_KEY", "ZHIPU_API_KEY", "BIGMODEL_API_KEY"),
    },
    "qwen": {
        "endpoint": "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        "model": "qwen-plus",
        "keys": ("AI_API_KEY", "DASHSCOPE_API_KEY", "QWEN_API_KEY", "ALIBABA_API_KEY"),
    },
}

PROVIDERS = ("none", "ollama") + tuple(PROVIDER_PRESETS)


def _secret(*names: str) -> str:
    """First non-empty secret from the environment (REHUNT_* also accepted)."""
    for name in names:
        for candidate in (name, f"REHUNT_{name}"):
            value = os.environ.get(candidate)
            if value and value.strip():
                return value.strip()
    return ""


def _bool(name: str, default: bool) -> bool:
    raw = env_get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(env_get(name, str(default)) or default)
    except (TypeError, ValueError):
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(env_get(name, str(default)) or default)
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class AIConfig:
    """Resolved AI configuration for one run."""

    enabled: bool = False
    provider: str = "none"
    model: str = ""
    endpoint: str = ""
    api_key: str = ""
    timeout: float = 60.0
    retries: int = 2
    max_tokens: int = 900
    max_context: int = 6000
    max_candidates: int = 60
    concurrency: int = 3
    temperature: float = 0.0
    cache: bool = True
    browser_validation: bool = False

    @property
    def active(self) -> bool:
        """True only when a usable provider and model are configured."""
        return (
            self.enabled
            and self.provider in PROVIDERS
            and self.provider != "none"
            and bool(self.model.strip())
        )

    def safe_dict(self) -> dict:
        """Configuration for logs/artifacts (never includes the API key)."""
        return {
            "enabled": self.enabled,
            "provider": self.provider,
            "model": self.model,
            "endpoint": self.endpoint,
            "timeout": self.timeout,
            "retries": self.retries,
            "max_tokens": self.max_tokens,
            "max_context": self.max_context,
            "max_candidates": self.max_candidates,
            "concurrency": self.concurrency,
            "cache": self.cache,
            "browser_validation": self.browser_validation,
            "active": self.active,
        }


_overrides: dict = {}


def configure_from_flags(flags: dict | None) -> None:
    """
    Apply CLI overrides for the current process.

    Recognised keys: ``ai``, ``no_ai``, ``ai_provider``, ``ai_model``,
    ``ai_endpoint``, ``ai_timeout``, ``ai_max_candidates``, ``ai_concurrency``.
    """
    global _overrides
    if not flags:
        return
    mapping = {
        "ai": "enabled",
        "no_ai": "disabled",
        "ai_provider": "provider",
        "ai_model": "model",
        "ai_endpoint": "endpoint",
        "ai_timeout": "timeout",
        "ai_max_candidates": "max_candidates",
        "ai_concurrency": "concurrency",
    }
    for flag, key in mapping.items():
        if flag not in flags or flags[flag] in (None, ""):
            continue
        value = flags[flag]
        if key == "timeout":
            try:
                value = float(value)
            except (TypeError, ValueError):
                continue
        elif key in {"max_candidates", "concurrency"}:
            try:
                value = int(value)
            except (TypeError, ValueError):
                continue
        _overrides[key] = value

    # ``--ai`` without an explicit provider means "use the local model".
    if flags.get("ai") and "ai_provider" not in flags:
        env_provider = (env_get("AI_PROVIDER", "none") or "none").strip().lower()
        if env_provider == "none":
            _overrides.setdefault("provider", "ollama")


def reset_overrides() -> None:
    global _overrides
    _overrides = {}


def current() -> AIConfig:
    """Build the effective configuration (env + CLI overrides)."""
    provider = (env_get("AI_PROVIDER", "none") or "none").strip().lower()
    if provider not in PROVIDERS:
        provider = "none"

    preset = PROVIDER_PRESETS.get(provider, {})
    explicit_model = (env_get("AI_MODEL") or "").strip()
    if explicit_model:
        model = explicit_model
    elif provider == "ollama":
        # The existing LLM setting is an Ollama model; never reuse it for a
        # cloud provider (qwen2.5-coder is not a DashScope model).
        model = (env_get("LLM_MODEL") or "").strip()
    else:
        model = str(preset.get("model") or "")

    if provider == "ollama":
        endpoint = (env_get("AI_ENDPOINT") or "http://127.0.0.1:11434").strip()
        api_key = ""
    elif provider in PROVIDER_PRESETS:
        endpoint = (env_get("AI_ENDPOINT") or str(preset["endpoint"])).strip()
        api_key = _secret(*preset["keys"])
    else:
        endpoint = ""
        api_key = ""

    explicit_enabled = env_get("AI_ENABLED")
    enabled = (
        _bool("AI_ENABLED", False)
        if explicit_enabled is not None
        else (provider != "none" and bool(model))
    )

    config = AIConfig(
        enabled=enabled,
        provider=provider,
        model=model,
        endpoint=endpoint,
        api_key=api_key,
        timeout=max(5.0, _float("AI_TIMEOUT", 60.0)),
        retries=max(0, min(5, _int("AI_RETRIES", 2))),
        max_tokens=max(128, _int("AI_MAX_TOKENS", 900)),
        max_context=max(1000, _int("AI_MAX_CONTEXT", 6000)),
        max_candidates=max(0, _int("AI_MAX_CANDIDATES", 60)),
        concurrency=max(1, min(8, _int("AI_CONCURRENCY", 3))),
        temperature=max(0.0, min(1.0, _float("AI_TEMPERATURE", 0.0))),
        cache=_bool("AI_CACHE", True),
        browser_validation=_bool("AI_BROWSER_VALIDATION", False),
    )

    if "enabled" in _overrides:
        config = replace(config, enabled=bool(_overrides["enabled"]))
    if _overrides.get("disabled"):
        config = replace(config, enabled=False)
    for key in ("provider", "model", "endpoint", "timeout", "max_candidates", "concurrency"):
        if key in _overrides:
            config = replace(config, **{key: _overrides[key]})

    if config.provider not in PROVIDERS:
        config = replace(config, provider="none")
    return config
