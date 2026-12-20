"""Secure, provider-independent AI configuration for TraceNet AI."""

from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator

AIProviderType = Literal[
    "none",
    "openai_compatible",
    "ollama",
    "gemini",
    "anthropic",
]

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}

DEFAULT_BASE_URLS: dict[str, str] = {
    "openai_compatible": "https://api.openai.com/v1",
    "ollama": "http://127.0.0.1:11434",
    "gemini": "https://generativelanguage.googleapis.com/v1beta",
    "anthropic": "https://api.anthropic.com/v1",
}

DEFAULT_MODELS: dict[str, str] = {
    "none": "deterministic",
    "openai_compatible": "gpt-4o-mini",
    "ollama": "llama3.2",
    "gemini": "gemini-3.5-flash-lite",
    "anthropic": "claude-3-5-haiku-latest",
}


class AIConfig(BaseModel):
    """Configuration for optional LLM-assisted network investigation."""

    provider: AIProviderType = "none"
    model: str = "deterministic"
    base_url: str | None = None
    api_key: SecretStr | None = None
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)
    max_context_tokens_budget: int = Field(default=3000, ge=256, le=32000)
    max_evidence_packets: int = Field(default=40, ge=1, le=500)
    temperature: float = Field(default=0.1, ge=0.0, le=1.0)
    allow_external_llm: bool = False

    @field_validator("model")
    @classmethod
    def _validate_model(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("AI model name must not be empty.")
        return stripped

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip().rstrip("/")
        if not stripped:
            return None
        parsed = urlparse(stripped)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("AI base_url must be a valid http or https URL.")
        return stripped

    @model_validator(mode="after")
    def _resolve_provider_default_model(self) -> "AIConfig":
        if self.provider != "none" and self.model == "deterministic":
            self.model = DEFAULT_MODELS.get(self.provider, self.model)
        return self

    def resolved_base_url(self) -> str | None:
        """Return explicit base_url or default endpoint URL for the configured provider."""
        if self.base_url:
            return self.base_url
        return DEFAULT_BASE_URLS.get(self.provider)

    def is_local_endpoint(self) -> bool:
        """Return True if provider is 'none' or targets a loopback host."""
        if self.provider == "none":
            return True
        url = self.resolved_base_url()
        if not url:
            return False
        hostname = (urlparse(url).hostname or "").lower()
        return hostname in _LOCAL_HOSTS
