"""Provider-independent LLM adapter interfaces, HTTPX clients, and fallback."""

from abc import ABC, abstractmethod
import re
import time
from typing import Any

import httpx

from tracenet.ai.config import AIConfig
from tracenet.ai.schemas import LLMResponse

_ANTHROPIC_VERSION = "2023-06-01"
_DEFAULT_ANTHROPIC_MAX_TOKENS = 1024
_TRANSIENT_HTTP_STATUSES = {429, 502, 503, 504}
_MAX_TRANSIENT_ATTEMPTS = 3
_AUTH_HEADER_RE = re.compile(
    r"(Bearer\s+)[A-Za-z0-9._\-]+",
    re.IGNORECASE,
)


class AIProviderError(Exception):
    """Base exception for AI provider configuration and transport errors."""


class AIConfigurationError(AIProviderError):
    """Raised when AIConfig is incomplete or invalid for the selected provider."""


class ExternalProviderBlockedError(AIProviderError):
    """Raised when an external LLM provider is blocked by allow_external_llm=False."""


class AIProviderRequestError(AIProviderError):
    """Raised when an HTTP LLM provider call fails or returns an invalid payload."""


def _redact_secrets(text: str, secrets: list[str] | None = None) -> str:
    """Scrub any API key values or bearer tokens from error messages."""
    sanitized = text
    for secret in secrets or []:
        if secret:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    return _AUTH_HEADER_RE.sub(r"\1[REDACTED]", sanitized)


class LLMProvider(ABC):
    """Abstract interface implemented by all TraceNet AI LLM providers."""

    provider_name: str
    model_name: str
    is_fallback: bool = False

    @abstractmethod
    def generate(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        """Generate a normalized completion from system and user prompts."""


class DeterministicFallbackProvider(LLMProvider):
    """Offline, zero-network provider returning structured deterministic output."""

    def __init__(self, model_name: str = "deterministic") -> None:
        self.provider_name = "deterministic_fallback"
        self.model_name = model_name
        self.is_fallback = True

    def generate(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        """Return a deterministic response echoing only supplied context boundaries."""
        del system_prompt
        excerpt = user_prompt.strip()
        if len(excerpt) > 1200:
            excerpt = excerpt[:1200].rstrip() + "..."
        content = (
            "[Deterministic Fallback Mode — No external LLM invoked]\n"
            "Summary derived strictly from provided investigation context:\n"
            f"{excerpt}"
        )
        return LLMResponse(
            content=content,
            provider=self.provider_name,
            model=self.model_name,
            is_fallback=True,
            usage={},
        )


def _retry_sleep(seconds: float) -> None:
    """Sleep helper for bounded sequential retry backoff."""
    time.sleep(seconds)


def _compute_retry_delay(attempt_index: int, response: httpx.Response | None = None) -> float:
    if response is not None:
        retry_after = response.headers.get("Retry-After")
        if retry_after:
            try:
                return max(0.1, min(float(retry_after.strip()), 3.0))
            except ValueError:
                pass
    return 0.5 * (2**attempt_index)


class _BaseHttpProvider(LLMProvider):
    """Shared lightweight HTTPX transport and secret-safe error handling."""

    def __init__(
        self,
        config: AIConfig,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.config = config
        self.provider_name = config.provider
        self.model_name = config.model
        self.is_fallback = False
        self._transport = transport
        base = config.resolved_base_url()
        if not base:
            raise AIConfigurationError(
                f"No base_url resolved for provider '{config.provider}'."
            )
        self._base_url = base.rstrip("/")

    def _secret_value(self, *, required: bool = True) -> str | None:
        if self.config.api_key is None:
            if required:
                raise AIConfigurationError(
                    f"API key is required for provider '{self.config.provider}'."
                )
            return None
        value = self.config.api_key.get_secret_value().strip()
        if required and not value:
            raise AIConfigurationError(
                f"API key must not be empty for provider '{self.config.provider}'."
            )
        return value or None

    def _secrets_list(self) -> list[str]:
        if self.config.api_key is None:
            return []
        val = self.config.api_key.get_secret_value().strip()
        return [val] if val else []

    def _post_json(
        self,
        url: str,
        *,
        headers: dict[str, str],
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        secrets = self._secrets_list()
        response: httpx.Response | None = None

        with httpx.Client(
            timeout=self.config.timeout_seconds,
            transport=self._transport,
        ) as client:
            for attempt in range(_MAX_TRANSIENT_ATTEMPTS):
                try:
                    response = client.post(url, headers=headers, json=payload)
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    if attempt < _MAX_TRANSIENT_ATTEMPTS - 1:
                        _retry_sleep(_compute_retry_delay(attempt))
                        continue
                    safe_msg = _redact_secrets(
                        f"HTTP request to '{self.provider_name}' failed after "
                        f"{_MAX_TRANSIENT_ATTEMPTS} attempt(s): {exc}",
                        secrets,
                    )
                    raise AIProviderRequestError(safe_msg) from exc
                except httpx.HTTPError as exc:
                    safe_msg = _redact_secrets(
                        f"HTTP request to '{self.provider_name}' failed: {exc}",
                        secrets,
                    )
                    raise AIProviderRequestError(safe_msg) from exc

                if (
                    response.status_code in _TRANSIENT_HTTP_STATUSES
                    and attempt < _MAX_TRANSIENT_ATTEMPTS - 1
                ):
                    _retry_sleep(_compute_retry_delay(attempt, response))
                    continue
                break

        assert response is not None
        if response.status_code >= 400:
            body_preview = response.text[:300]
            safe_msg = _redact_secrets(
                f"Provider '{self.provider_name}' returned HTTP {response.status_code}: {body_preview}",
                secrets,
            )
            raise AIProviderRequestError(safe_msg)

        try:
            data = response.json()
        except ValueError as exc:
            raise AIProviderRequestError(
                f"Provider '{self.provider_name}' returned invalid JSON."
            ) from exc

        if not isinstance(data, dict):
            raise AIProviderRequestError(
                f"Provider '{self.provider_name}' returned unexpected JSON structure."
            )
        return data


class OpenAICompatibleProvider(_BaseHttpProvider):
    """Adapter for OpenAI and OpenAI-compatible /chat/completions APIs."""

    def generate(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        api_key = self._secret_value(required=True)
        url = f"{self._base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model_name,
            "temperature": self.config.temperature,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        data = self._post_json(url, headers=headers, payload=payload)

        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise AIProviderRequestError(
                "OpenAI-compatible response missing 'choices'."
            )
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise AIProviderRequestError(
                "OpenAI-compatible response contained empty message content."
            )

        raw_usage = data.get("usage")
        usage = _extract_int_usage(raw_usage, ("prompt_tokens", "completion_tokens", "total_tokens"))
        return LLMResponse(
            content=content.strip(),
            provider=self.provider_name,
            model=self.model_name,
            is_fallback=False,
            usage=usage,
        )


class OllamaProvider(_BaseHttpProvider):
    """Adapter for local Ollama /api/chat REST API."""

    def generate(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        url = f"{self._base_url}/api/chat"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        optional_key = self._secret_value(required=False)
        if optional_key:
            headers["Authorization"] = f"Bearer {optional_key}"

        payload = {
            "model": self.model_name,
            "stream": False,
            "options": {"temperature": self.config.temperature},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        data = self._post_json(url, headers=headers, payload=payload)

        message = data.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise AIProviderRequestError("Ollama response missing 'message.content'.")

        usage = _extract_int_usage(data, ("prompt_eval_count", "eval_count"))
        return LLMResponse(
            content=content.strip(),
            provider=self.provider_name,
            model=self.model_name,
            is_fallback=False,
            usage=usage,
        )


class GeminiProvider(_BaseHttpProvider):
    """Adapter for Google Gemini REST generateContent API."""

    def generate(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        api_key = self._secret_value(required=True)
        model_id = self.model_name.removeprefix("models/")
        url = f"{self._base_url}/models/{model_id}:generateContent"
        headers = {
            "x-goog-api-key": str(api_key),
            "Content-Type": "application/json",
        }
        payload = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": self.config.temperature},
        }
        data = self._post_json(url, headers=headers, payload=payload)

        candidates = data.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            block_reason = (
                data.get("promptFeedback", {}).get("blockReason")
                if isinstance(data.get("promptFeedback"), dict)
                else None
            )
            detail = f" (blockReason={block_reason})" if block_reason else ""
            raise AIProviderRequestError(f"Gemini response missing 'candidates'{detail}.")
        first_candidate = candidates[0] if isinstance(candidates[0], dict) else {}
        finish_reason = first_candidate.get("finishReason")
        content_obj = first_candidate.get("content")
        parts = content_obj.get("parts") if isinstance(content_obj, dict) else None
        if not isinstance(parts, list) or not parts:
            detail = f" (finishReason={finish_reason})" if finish_reason else ""
            raise AIProviderRequestError(f"Gemini response missing 'content.parts'{detail}.")

        texts = [
            p.get("text", "")
            for p in parts
            if isinstance(p, dict)
            and isinstance(p.get("text"), str)
            and not p.get("thought")
        ]
        if not texts:
            texts = [
                p.get("text", "")
                for p in parts
                if isinstance(p, dict) and isinstance(p.get("text"), str)
            ]
        combined = "\n".join(t.strip() for t in texts if t.strip()).strip()
        if not combined:
            detail = f" (finishReason={finish_reason})" if finish_reason else ""
            raise AIProviderRequestError(f"Gemini response contained empty text{detail}.")

        raw_usage = data.get("usageMetadata")
        usage = _extract_int_usage(
            raw_usage,
            ("promptTokenCount", "candidatesTokenCount", "totalTokenCount"),
        )
        return LLMResponse(
            content=combined,
            provider=self.provider_name,
            model=self.model_name,
            is_fallback=False,
            usage=usage,
        )


class AnthropicProvider(_BaseHttpProvider):
    """Adapter for Anthropic Messages REST API."""

    def generate(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        api_key = self._secret_value(required=True)
        url = f"{self._base_url}/messages"
        headers = {
            "x-api-key": str(api_key),
            "anthropic-version": _ANTHROPIC_VERSION,
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model_name,
            "max_tokens": _DEFAULT_ANTHROPIC_MAX_TOKENS,
            "temperature": self.config.temperature,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        data = self._post_json(url, headers=headers, payload=payload)

        blocks = data.get("content")
        if not isinstance(blocks, list) or not blocks:
            raise AIProviderRequestError("Anthropic response missing 'content'.")

        texts = [
            b.get("text", "")
            for b in blocks
            if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)
        ]
        combined = "\n".join(t.strip() for t in texts if t.strip()).strip()
        if not combined:
            raise AIProviderRequestError("Anthropic response contained empty text.")

        raw_usage = data.get("usage")
        usage = _extract_int_usage(raw_usage, ("input_tokens", "output_tokens"))
        return LLMResponse(
            content=combined,
            provider=self.provider_name,
            model=self.model_name,
            is_fallback=False,
            usage=usage,
        )


def _extract_int_usage(raw: Any, keys: tuple[str, ...]) -> dict[str, int]:
    if not isinstance(raw, dict):
        return {}
    return {k: int(raw[k]) for k in keys if isinstance(raw.get(k), int)}


def create_llm_provider(
    config: AIConfig,
    *,
    transport: httpx.BaseTransport | None = None,
) -> LLMProvider:
    """Instantiate the configured LLMProvider while enforcing external-provider policy."""
    if config.provider == "none":
        return DeterministicFallbackProvider(model_name=config.model)

    if not config.allow_external_llm:
        if config.provider != "ollama" or not config.is_local_endpoint():
            raise ExternalProviderBlockedError(
                f"External LLM provider '{config.provider}' is blocked because "
                f"allow_external_llm is False. Use 'none', local 'ollama', or set "
                f"allow_external_llm=True."
            )

    if config.provider == "ollama":
        return OllamaProvider(config, transport=transport)
    if config.provider == "openai_compatible":
        provider = OpenAICompatibleProvider(config, transport=transport)
        provider._secret_value(required=True)
        return provider
    if config.provider == "gemini":
        provider = GeminiProvider(config, transport=transport)
        provider._secret_value(required=True)
        return provider
    if config.provider == "anthropic":
        provider = AnthropicProvider(config, transport=transport)
        provider._secret_value(required=True)
        return provider

    raise AIConfigurationError(f"Unsupported AI provider: '{config.provider}'.")
