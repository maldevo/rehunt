"""
core/ai/client.py
─────────────────
Provider-independent JSON completion client.

Supported providers:

* ``ollama``  — local or remote Ollama (``/api/chat``, ``format=json``)
* ``openai``  — any OpenAI-compatible ``/chat/completions`` endpoint

The client only ever returns *data*.  It never executes tools, never follows
model-provided URLs and never decides that a finding is confirmed; those
responsibilities stay in the deterministic vulnerability engine.

All HTTP traffic honours :class:`config.network.NetworkConfig`, so a scan that
runs through Burp or Tor keeps its model requests on the same egress.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx

from config.config import logger
from core.ai.config import PROVIDER_PRESETS, AIConfig

_JSON_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


class AIError(RuntimeError):
    """Base class for AI client failures."""


class AIDisabled(AIError):
    """No provider/model is configured; callers must use the fallback."""


class AIUnavailable(AIError):
    """The provider could not be reached or returned an error."""


class AIInvalidResponse(AIError):
    """The provider answered, but not with a valid decision object."""


@dataclass
class AIResult:
    data: dict
    raw: str
    provider: str
    model: str
    attempts: int
    duration_ms: int


# ──────────────────────────────────────────────────────────────────────────
# JSON handling
# ──────────────────────────────────────────────────────────────────────────

def parse_json_object(text: str) -> dict:
    """
    Extract the first JSON object from *text*.

    Models sometimes wrap JSON in prose or markdown fences; a repair prompt is
    tried by the caller before this raises.
    """
    if not text or not text.strip():
        raise AIInvalidResponse("empty response")
    cleaned = _JSON_FENCE.sub("", text.strip())
    try:
        value = json.loads(cleaned)
        if isinstance(value, dict):
            return value
    except ValueError:
        pass

    # Scan for the first balanced object, ignoring braces inside strings.
    start = cleaned.find("{")
    if start < 0:
        raise AIInvalidResponse("no JSON object in response")
    depth = 0
    in_string = False
    escape = False
    for index in range(start, len(cleaned)):
        char = cleaned[index]
        if in_string:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                candidate = cleaned[start: index + 1]
                try:
                    value = json.loads(candidate)
                except ValueError as exc:
                    raise AIInvalidResponse(f"invalid JSON object: {exc}") from exc
                if not isinstance(value, dict):
                    raise AIInvalidResponse("response is not a JSON object")
                return value
    raise AIInvalidResponse("unterminated JSON object")


_TYPE_CHECKS = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


def validate_schema(value: Any, schema: dict, path: str = "$") -> list[str]:
    """Minimal JSON-schema validation (no external dependency)."""
    errors: list[str] = []
    expected = schema.get("type")
    if expected and expected in _TYPE_CHECKS and not _TYPE_CHECKS[expected](value):
        return [f"{path}: expected {expected}, got {type(value).__name__}"]

    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in {schema['enum']}")

    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{path}: missing required key '{key}'")
        props = schema.get("properties") or {}
        for key, sub in props.items():
            if key in value:
                errors.extend(validate_schema(value[key], sub, f"{path}.{key}"))
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(props)
            if extra:
                errors.append(f"{path}: unexpected keys {sorted(extra)}")

    if isinstance(value, list) and isinstance(schema.get("items"), dict):
        for index, item in enumerate(value):
            errors.extend(validate_schema(item, schema["items"], f"{path}[{index}]"))

    for key in ("minimum", "maximum"):
        if key in schema and isinstance(value, (int, float)):
            if key == "minimum" and value < schema[key]:
                errors.append(f"{path}: {value} < minimum {schema[key]}")
            if key == "maximum" and value > schema[key]:
                errors.append(f"{path}: {value} > maximum {schema[key]}")
    return errors


# ──────────────────────────────────────────────────────────────────────────
# Providers
# ──────────────────────────────────────────────────────────────────────────

class AIProvider:
    name = "base"

    def __init__(self, config: AIConfig) -> None:
        self.config = config

    def complete_json(
        self,
        system: str,
        user: str,
        *,
        schema: dict,
        timeout: float | None = None,
    ) -> AIResult:
        raise NotImplementedError


class NullProvider(AIProvider):
    name = "none"

    def complete_json(self, system, user, *, schema, timeout=None) -> AIResult:
        raise AIDisabled("AI analysis is disabled (no provider/model configured)")


def _client(config: AIConfig, timeout: float) -> httpx.Client:
    from config.network import NetworkConfig

    kwargs: dict = {"timeout": timeout, "follow_redirects": False}
    if NetworkConfig.proxy:
        kwargs["proxy"] = NetworkConfig.proxy
    if not NetworkConfig.verify_ssl:
        kwargs["verify"] = False
    return httpx.Client(**kwargs)


def _retry_delay(attempt: int, response: httpx.Response | None) -> float:
    if response is not None:
        retry_after = response.headers.get("Retry-After")
        if retry_after:
            try:
                return min(30.0, max(0.0, float(retry_after)))
            except ValueError:
                pass
    return min(20.0, 1.5 * (2 ** attempt))


class OllamaProvider(AIProvider):
    name = "ollama"

    def complete_json(self, system, user, *, schema, timeout=None) -> AIResult:
        url = self.config.endpoint.rstrip("/") + "/api/chat"
        payload = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
            "format": "json",
            "options": {
                "temperature": self.config.temperature,
                "num_predict": self.config.max_tokens,
            },
        }
        return self._post(url, payload, {}, timeout)

    def _post(self, url, payload, headers, timeout) -> AIResult:
        started = time.time()
        attempts = 0
        last_error = ""
        for attempt in range(self.config.retries + 1):
            attempts = attempt + 1
            response = None
            try:
                with _client(self.config, timeout or self.config.timeout) as client:
                    response = client.post(url, json=payload, headers=headers)
                if response.status_code == 429 or response.status_code >= 500:
                    last_error = f"HTTP {response.status_code}"
                    if attempt < self.config.retries:
                        time.sleep(_retry_delay(attempt, response))
                        continue
                    break
                if response.status_code >= 400:
                    raise AIUnavailable(
                        f"{self.name} HTTP {response.status_code}: "
                        f"{response.text[:300]}"
                    )
                body = response.json()
                content = ""
                message = body.get("message")
                if isinstance(message, dict):
                    content = str(message.get("content") or "")
                if not content:
                    content = str(body.get("response") or "")
                return AIResult(
                    data=parse_json_object(content),
                    raw=content,
                    provider=self.name,
                    model=self.config.model,
                    attempts=attempts,
                    duration_ms=int((time.time() - started) * 1000),
                )
            except (httpx.HTTPError, ValueError) as exc:
                last_error = str(exc)[:300]
                if attempt < self.config.retries:
                    time.sleep(_retry_delay(attempt, response))
                    continue
        raise AIUnavailable(f"{self.name} unavailable after {attempts} attempt(s): {last_error}")


class OpenAIProvider(AIProvider):
    """OpenAI-compatible provider (OpenAI, DeepSeek, GLM, Qwen/DashScope)."""

    name = "openai"

    def __init__(self, config: AIConfig) -> None:
        super().__init__(config)
        # Report the real provider in logs, artifacts and cache keys.
        self.name = config.provider or "openai"

    def complete_json(self, system, user, *, schema, timeout=None) -> AIResult:
        url = _chat_url(self.config.endpoint)
        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        payload = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
            "response_format": {"type": "json_object"},
        }
        try:
            return self._post(url, payload, headers, timeout)
        except AIUnavailable as exc:
            # Some compatible gateways reject response_format; retry plainly.
            if "HTTP 400" not in str(exc):
                raise
            payload.pop("response_format", None)
            return self._post(url, payload, headers, timeout)

    def _post(self, url, payload, headers, timeout) -> AIResult:
        started = time.time()
        attempts = 0
        last_error = ""
        for attempt in range(self.config.retries + 1):
            attempts = attempt + 1
            response = None
            try:
                with _client(self.config, timeout or self.config.timeout) as client:
                    response = client.post(url, json=payload, headers=headers)
                if response.status_code == 429 or response.status_code >= 500:
                    last_error = f"HTTP {response.status_code}"
                    if attempt < self.config.retries:
                        time.sleep(_retry_delay(attempt, response))
                        continue
                    break
                if response.status_code >= 400:
                    raise AIUnavailable(
                        f"{self.name} HTTP {response.status_code}: "
                        f"{response.text[:300]}"
                    )
                body = response.json()
                choices = body.get("choices") or []
                if not choices or not isinstance(choices[0], dict):
                    raise AIInvalidResponse("no choices in completion")
                message = choices[0].get("message") or {}
                content = str(message.get("content") or "")
                return AIResult(
                    data=parse_json_object(content),
                    raw=content,
                    provider=self.name,
                    model=self.config.model,
                    attempts=attempts,
                    duration_ms=int((time.time() - started) * 1000),
                )
            except (httpx.HTTPError, ValueError) as exc:
                last_error = str(exc)[:300]
                if attempt < self.config.retries:
                    time.sleep(_retry_delay(attempt, response))
                    continue
        raise AIUnavailable(f"{self.name} unavailable after {attempts} attempt(s): {last_error}")


def _chat_url(endpoint: str) -> str:
    """
    Build the chat-completions URL for an OpenAI-compatible endpoint.

    Adds ``/v1`` only when the endpoint has no path, so provider bases that
    already carry a version (``/v1``, ``/v4``, ``/compatible-mode/v1``) are
    left untouched.
    """
    from urllib.parse import urlsplit

    base = (endpoint or "").strip().rstrip("/")
    try:
        parts = urlsplit(base)
    except ValueError:
        return base + "/v1/chat/completions"
    if not parts.path or parts.path == "/":
        base += "/v1"
    return base + "/chat/completions"


def build_provider(config: AIConfig) -> AIProvider:
    """Return the configured provider, or a disabled one."""
    if not config.active:
        return NullProvider(config)
    if config.provider == "ollama":
        return OllamaProvider(config)
    if config.provider in PROVIDER_PRESETS:
        return OpenAIProvider(config)
    logger.debug(f"[-] Unknown AI provider '{config.provider}'; AI disabled")
    return NullProvider(config)
