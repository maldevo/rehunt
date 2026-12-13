"""core/ai — provider-independent AI plumbing for Rehunt."""

from core.ai.cache import AICache, cache_key
from core.ai.client import (
    AIDisabled,
    AIError,
    AIInvalidResponse,
    AIProvider,
    AIResult,
    AIUnavailable,
    build_provider,
    parse_json_object,
    validate_schema,
)
from core.ai.config import AIConfig, configure_from_flags, current, reset_overrides

__all__ = [
    "AICache",
    "AIConfig",
    "AIDisabled",
    "AIError",
    "AIInvalidResponse",
    "AIProvider",
    "AIResult",
    "AIUnavailable",
    "build_provider",
    "cache_key",
    "configure_from_flags",
    "current",
    "parse_json_object",
    "reset_overrides",
    "validate_schema",
]
