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
        model="gemini-3.5-flash-lite",
        api_key=SecretStr("AIza-test-gemini-secret"),
        allow_external_llm=True,
    )
    provider = create_llm_provider(config, transport=httpx.MockTransport(handler))
    resp = provider.generate("Sys prompt", "User question")

    assert (
        captured["url"]
        == "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent"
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


def test_settings_integration_preserves_existing_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Settings includes AIConfig without breaking Phase 1-4 defaults."""
    for env_key in (
        "TRACENET_AI_CONFIG__PROVIDER",
        "TRACENET_AI_CONFIG__MODEL",
        "TRACENET_AI_CONFIG__ALLOW_EXTERNAL_LLM",
        "TRACENET_AI_CONFIG__API_KEY",
        "TRACENET_AI_CONFIG__BASE_URL",
    ):
        monkeypatch.delenv(env_key, raising=False)

    settings = Settings(_env_file=None)
    assert settings.app_name == "TraceNet AI"
    assert settings.api_port == 8000
    assert settings.ai_config.provider == "none"
    assert settings.ai_config.model == "deterministic"
    assert settings.ai_config.allow_external_llm is False
    assert settings.detection_thresholds.port_scan_min_unique_ports == 15
    assert settings.correlation_config.temporal_proximity_seconds == 300.0


def test_nested_env_vars_populate_ai_config_and_select_gemini(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify TRACENET_AI_CONFIG__* env vars populate nested AIConfig and select GeminiProvider."""
    from tracenet.ai.providers import GeminiProvider

    dummy_key = "AIza-nested-env-regression-key"
    monkeypatch.setenv("TRACENET_AI_CONFIG__PROVIDER", "gemini")
    monkeypatch.setenv("TRACENET_AI_CONFIG__MODEL", "gemini-3.5-flash-lite")
    monkeypatch.setenv("TRACENET_AI_CONFIG__ALLOW_EXTERNAL_LLM", "true")
    monkeypatch.setenv("TRACENET_AI_CONFIG__API_KEY", dummy_key)

    loaded = Settings()
    assert loaded.ai_config.provider == "gemini"
    assert loaded.ai_config.model == "gemini-3.5-flash-lite"
    assert loaded.ai_config.allow_external_llm is True
    assert loaded.ai_config.api_key is not None
    assert loaded.ai_config.api_key.get_secret_value() == dummy_key
    assert dummy_key not in repr(loaded)
    assert dummy_key not in repr(loaded.ai_config)

    selected = create_llm_provider(loaded.ai_config)
    assert isinstance(selected, GeminiProvider)
    assert selected.is_fallback is False
    assert selected.model_name == "gemini-3.5-flash-lite"

    # When TRACENET_AI_CONFIG__MODEL is omitted, Gemini resolves to gemini-3.5-flash-lite
    monkeypatch.delenv("TRACENET_AI_CONFIG__MODEL")
    default_gemini = Settings()
    assert default_gemini.ai_config.provider == "gemini"
    assert default_gemini.ai_config.model == "gemini-3.5-flash-lite"


def test_gemini_transient_retry_on_429_503_and_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify bounded retries recover from 429/503/timeout while failing fast on 401/404."""
    from tracenet.ai import providers as providers_mod

    recorded_sleeps: list[float] = []
    monkeypatch.setattr(providers_mod, "_retry_sleep", lambda s: recorded_sleeps.append(s))

    cfg = AIConfig(
        provider="gemini",
        model="gemini-3.5-flash-lite",
        api_key=SecretStr("AIza-retry-test-key"),
        allow_external_llm=True,
    )

    # 1. Recover after 429 (Retry-After: 2) and 503 -> succeeds on 3rd sequential attempt
    attempts_1 = 0

    def handler_429_503_ok(request: httpx.Request) -> httpx.Response:
        nonlocal attempts_1
        del request
        attempts_1 += 1
        if attempts_1 == 1:
            return httpx.Response(429, headers={"Retry-After": "2"}, text="Rate limited")
        if attempts_1 == 2:
            return httpx.Response(503, text="Temporarily overloaded")
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {"text": "internal reasoning", "thought": True},
                                {"text": "Final grounded Gemini summary."},
                            ]
                        }
                    }
                ]
            },
        )

    p1 = create_llm_provider(cfg, transport=httpx.MockTransport(handler_429_503_ok))
    resp1 = p1.generate("Sys", "User")
    assert attempts_1 == 3
    assert recorded_sleeps == [2.0, 1.0]
    assert resp1.content == "Final grounded Gemini summary."
    assert resp1.is_fallback is False

    # 2. Recover after ReadTimeout on attempt 1
    recorded_sleeps.clear()
    attempts_2 = 0

    def handler_timeout_ok(request: httpx.Request) -> httpx.Response:
        nonlocal attempts_2
        attempts_2 += 1
        if attempts_2 == 1:
            raise httpx.ReadTimeout("timed out", request=request)
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": "Recovered after timeout."}]}}]},
        )

    p2 = create_llm_provider(cfg, transport=httpx.MockTransport(handler_timeout_ok))
    resp2 = p2.generate("Sys", "User")
    assert attempts_2 == 2
    assert recorded_sleeps == [0.5]
    assert resp2.content == "Recovered after timeout."

    # 3. Non-transient 404 fails immediately with 0 retries, and missing parts reports finishReason
    recorded_sleeps.clear()
    attempts_3 = 0

    def handler_404(request: httpx.Request) -> httpx.Response:
        nonlocal attempts_3
        del request
        attempts_3 += 1
        return httpx.Response(404, text="Not found")

    p3 = create_llm_provider(cfg, transport=httpx.MockTransport(handler_404))
    with pytest.raises(AIProviderRequestError) as exc_404:
        p3.generate("Sys", "User")
    assert attempts_3 == 1
    assert recorded_sleeps == []
    assert "HTTP 404" in str(exc_404.value)

    p_max = create_llm_provider(
        cfg,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, json={"candidates": [{"finishReason": "MAX_TOKENS"}]})
        ),
    )
    with pytest.raises(AIProviderRequestError) as exc_max:
        p_max.generate("Sys", "User")
    assert "finishReason=MAX_TOKENS" in str(exc_max.value)
