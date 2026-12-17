"""Unit tests for Phase 5 Stage 5.1 AI configuration, schemas, and LLM providers."""

import json

import httpx
from pydantic import SecretStr, ValidationError
import pytest

from tracenet.ai.config import AIConfig
from tracenet.ai.providers import (
    AIConfigurationError,
    AIProviderRequestError,
    DeterministicFallbackProvider,
    ExternalProviderBlockedError,
    create_llm_provider,
)
from tracenet.ai.schemas import (
    AttackProgressionResponse,
    FindingExplanationResponse,
    InvestigationQuestionRequest,
    InvestigationQuestionResponse,
    InvestigationReportResponse,
)
from tracenet.config import Settings


def test_openai_compatible_request_and_response_parsing() -> None:
    """Verify OpenAI-compatible adapter formats headers/body and parses response."""
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": "Grounded answer."}}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 15, "total_tokens": 135},
            },
        )

    config = AIConfig(
        provider="openai_compatible",
        model="gpt-4o-mini",
        api_key=SecretStr("sk-test-openai-secret-123"),
        allow_external_llm=True,
        temperature=0.2,
    )
    provider = create_llm_provider(config, transport=httpx.MockTransport(handler))
    resp = provider.generate("System rules", "Explain finding fnd_123")

    assert captured["url"] == "https://api.openai.com/v1/chat/completions"
    assert captured["auth"] == "Bearer sk-test-openai-secret-123"
    assert captured["body"]["model"] == "gpt-4o-mini"
    assert captured["body"]["temperature"] == 0.2
    assert captured["body"]["messages"] == [
        {"role": "system", "content": "System rules"},
        {"role": "user", "content": "Explain finding fnd_123"},
    ]
    assert resp.content == "Grounded answer."
    assert resp.provider == "openai_compatible"
    assert resp.model == "gpt-4o-mini"
    assert resp.is_fallback is False
    assert resp.usage == {"prompt_tokens": 120, "completion_tokens": 15, "total_tokens": 135}


def test_ollama_local_request_and_response_parsing() -> None:
    """Verify local Ollama is allowed when allow_external_llm=False and parses /api/chat."""
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "message": {"role": "assistant", "content": "Ollama grounded summary."},
                "prompt_eval_count": 80,
                "eval_count": 20,
            },
        )

    config = AIConfig(
        provider="ollama",
        model="llama3.2",
        allow_external_llm=False,
    )
    provider = create_llm_provider(config, transport=httpx.MockTransport(handler))
    resp = provider.generate("Sys", "User prompt")

    assert captured["url"] == "http://127.0.0.1:11434/api/chat"
    assert captured["body"]["model"] == "llama3.2"
    assert captured["body"]["stream"] is False
    assert captured["body"]["options"] == {"temperature": 0.1}
    assert resp.content == "Ollama grounded summary."
    assert resp.provider == "ollama"
    assert resp.is_fallback is False
    assert resp.usage == {"prompt_eval_count": 80, "eval_count": 20}


def test_gemini_request_and_response_parsing() -> None:
    """Verify Gemini adapter sends key via header (not URL) and parses candidates."""
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["key_header"] = request.headers.get("x-goog-api-key")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {"content": {"parts": [{"text": "Gemini analysis text."}]}}
                ],
                "usageMetadata": {
                    "promptTokenCount": 50,
                    "candidatesTokenCount": 10,
                    "totalTokenCount": 60,
                },
            },
        )

    config = AIConfig(
        provider="gemini",
        model="gemini-2.5-flash",
        api_key=SecretStr("AIza-test-gemini-secret"),
        allow_external_llm=True,
    )
    provider = create_llm_provider(config, transport=httpx.MockTransport(handler))
    resp = provider.generate("Sys prompt", "User question")

    assert (
        captured["url"]
        == "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
    )
    assert "AIza-test-gemini-secret" not in captured["url"]
    assert captured["key_header"] == "AIza-test-gemini-secret"
    assert captured["body"]["system_instruction"]["parts"][0]["text"] == "Sys prompt"
    assert captured["body"]["contents"][0]["parts"][0]["text"] == "User question"
    assert resp.content == "Gemini analysis text."
    assert resp.usage == {"promptTokenCount": 50, "candidatesTokenCount": 10, "totalTokenCount": 60}


def test_anthropic_request_and_response_parsing() -> None:
    """Verify Anthropic adapter formats /messages headers/body and parses text blocks."""
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["key_header"] = request.headers.get("x-api-key")
        captured["version"] = request.headers.get("anthropic-version")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "content": [{"type": "text", "text": "Anthropic grounded output."}],
                "usage": {"input_tokens": 90, "output_tokens": 12},
            },
        )

    config = AIConfig(
        provider="anthropic",
        model="claude-3-5-haiku-latest",
        api_key=SecretStr("sk-ant-test-secret-999"),
        allow_external_llm=True,
    )
    provider = create_llm_provider(config, transport=httpx.MockTransport(handler))
    resp = provider.generate("Sys prompt", "User question")

    assert captured["url"] == "https://api.anthropic.com/v1/messages"
    assert captured["key_header"] == "sk-ant-test-secret-999"
    assert captured["version"] == "2023-06-01"
    assert captured["body"]["system"] == "Sys prompt"
    assert captured["body"]["messages"] == [{"role": "user", "content": "User question"}]
    assert resp.content == "Anthropic grounded output."
    assert resp.usage == {"input_tokens": 90, "output_tokens": 12}


def test_api_key_masking_in_config_and_exceptions() -> None:
    """Ensure API keys never appear in config representations, responses, or HTTP errors."""
    secret = "sk-super-sensitive-token-xyz"
    config = AIConfig(
        provider="openai_compatible",
        model="gpt-4o-mini",
        api_key=SecretStr(secret),
        allow_external_llm=True,
    )

    assert secret not in repr(config)
    assert secret not in str(config)
    settings = Settings(ai_config=config)
    assert secret not in repr(settings)

    def error_handler(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(
            401,
            text=f"Invalid auth header: Bearer {secret}",
        )

    provider = create_llm_provider(config, transport=httpx.MockTransport(error_handler))
    with pytest.raises(AIProviderRequestError) as exc_info:
        provider.generate("Sys", "User")
    assert secret not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)

    # None of the response schemas expose api_key fields
    for model_cls in (
        FindingExplanationResponse,
        InvestigationQuestionResponse,
        AttackProgressionResponse,
        InvestigationReportResponse,
    ):
        assert "api_key" not in model_cls.model_fields


def test_external_provider_restrictions() -> None:
    """Block external cloud providers and non-local Ollama when allow_external_llm=False."""
    for provider_name in ("openai_compatible", "gemini", "anthropic"):
        cfg = AIConfig(
            provider=provider_name,
            model="test-model",
            api_key=SecretStr("secret-key"),
            allow_external_llm=False,
        )
        with pytest.raises(ExternalProviderBlockedError):
            create_llm_provider(cfg)

    remote_ollama = AIConfig(
        provider="ollama",
        model="llama3.2",
        base_url="https://remote-ollama.example.com",
        allow_external_llm=False,
    )
    with pytest.raises(ExternalProviderBlockedError):
        create_llm_provider(remote_ollama)

    local_ollama = AIConfig(
        provider="ollama",
        model="llama3.2",
        base_url="http://localhost:11434",
        allow_external_llm=False,
    )
    assert create_llm_provider(local_ollama).provider_name == "ollama"


def test_deterministic_fallback_provider() -> None:
    """Verify provider='none' returns offline DeterministicFallbackProvider."""
    cfg = AIConfig(provider="none", allow_external_llm=False)
    provider = create_llm_provider(cfg)

    assert isinstance(provider, DeterministicFallbackProvider)
    assert provider.is_fallback is True

    resp = provider.generate("System prompt", "Observed 12 packets from 10.0.0.50")
    assert resp.is_fallback is True
    assert resp.provider == "deterministic_fallback"
    assert "Observed 12 packets from 10.0.0.50" in resp.content


def test_invalid_configuration_and_provider_errors() -> None:
    """Validate config errors, missing keys, invalid payloads, and network errors."""
    # Missing API key for cloud providers
    for provider_name in ("openai_compatible", "gemini", "anthropic"):
        cfg = AIConfig(
            provider=provider_name,
            model="test-model",
            api_key=None,
            allow_external_llm=True,
        )
        with pytest.raises(AIConfigurationError):
            create_llm_provider(cfg)

    # Empty model or bad URL or invalid temperature
    with pytest.raises(ValidationError):
        AIConfig(model="   ")
    with pytest.raises(ValidationError):
        AIConfig(base_url="ftp://invalid.local")
    with pytest.raises(ValidationError):
        AIConfig(temperature=2.5)
    with pytest.raises(ValidationError):
        InvestigationQuestionRequest(question="hi")

    # Malformed JSON and missing content fields
    bad_json_cfg = AIConfig(
        provider="openai_compatible",
        model="gpt-4o-mini",
        api_key=SecretStr("sk-123"),
        allow_external_llm=True,
    )
    bad_json_provider = create_llm_provider(
        bad_json_cfg,
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text="not json")),
    )
    with pytest.raises(AIProviderRequestError):
        bad_json_provider.generate("s", "u")

    empty_choices_provider = create_llm_provider(
        bad_json_cfg,
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"choices": []})),
    )
    with pytest.raises(AIProviderRequestError):
        empty_choices_provider.generate("s", "u")

    # Network transport failure
    def connect_fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    net_fail_provider = create_llm_provider(
        bad_json_cfg,
        transport=httpx.MockTransport(connect_fail),
    )
    with pytest.raises(AIProviderRequestError):
        net_fail_provider.generate("s", "u")


def test_settings_integration_preserves_existing_defaults() -> None:
    """Verify Settings includes AIConfig without breaking Phase 1-4 defaults."""
    settings = Settings()
    assert settings.app_name == "TraceNet AI"
    assert settings.api_port == 8000
    assert settings.ai_config.provider == "none"
    assert settings.ai_config.allow_external_llm is False
    assert settings.detection_thresholds.port_scan_min_unique_ports == 15
    assert settings.correlation_config.temporal_proximity_seconds == 300.0
