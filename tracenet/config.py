"""Centralized configuration for TraceNet AI."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from tracenet import APP_FULL_NAME, APP_NAME, __version__
from tracenet.ai.config import AIConfig
from tracenet.detection.config import DetectionThresholds
from tracenet.investigation.config import CorrelationConfig


class Settings(BaseSettings):
    """Application settings loaded from environment variables or defaults."""

    app_name: str = APP_NAME
    app_full_name: str = APP_FULL_NAME
    app_version: str = __version__
    environment: str = "development"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    api_base_url: str = "http://127.0.0.1:8000"
    database_path: Path = Path("data/tracenet.db")
    upload_dir: Path = Path("data/uploads")
    max_upload_size_bytes: int = 25 * 1024 * 1024  # 25 MB limit for 8 GB RAM systems
    detection_thresholds: DetectionThresholds = Field(default_factory=DetectionThresholds)
    correlation_config: CorrelationConfig = Field(default_factory=CorrelationConfig)
    ai_config: AIConfig = Field(default_factory=AIConfig)

    model_config = SettingsConfigDict(
        env_prefix="TRACENET_",
        env_nested_delimiter="__",
        env_file=".env",
        extra="ignore",
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
