"""Server settings, loaded from environment variables (prefix ``SENTINEL_``) or ``.env``.

Secrets are only ever read from the environment; they are never stored in the database or
returned by the API (the settings API reports only whether each secret is configured).
"""

from __future__ import annotations

import logging
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

log = logging.getLogger(__name__)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    environment: Literal["development", "production", "test"] = "development"
    database_url: str = "sqlite:///./sentinel.db"
    secret_key: SecretStr = SecretStr("")
    access_token_minutes: int = Field(default=30, ge=5, le=24 * 60)
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    # Built dashboard to serve at "/". Defaults to frontend/dist in a source checkout.
    frontend_dist: Path | None = None
    log_level: str = "INFO"
    json_logs: bool = True

    # Abuse controls
    login_rate_limit: int = 10  # attempts per IP per minute
    api_rate_limit: int = 600  # requests per user per minute
    ingest_rate_limit: int = 120  # uploads per agent per minute
    lockout_threshold: int = 5
    lockout_minutes: int = 15
    max_ingest_bytes: int = 5 * 1024 * 1024

    # Agents
    agent_offline_after_seconds: int = 180
    enrollment_token_hours: int = 24

    # Background work
    scheduler_enabled: bool = True
    scheduler_tick_seconds: int = 30

    # Demo
    demo_mode: bool = False

    # Optional first admin (only used when the users table is empty)
    bootstrap_admin_username: str = ""
    bootstrap_admin_password: SecretStr = SecretStr("")

    # Notifications
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: SecretStr = SecretStr("")
    smtp_from: str = ""
    smtp_starttls: bool = True
    webhook_url: str = ""
    webhook_secret: SecretStr = SecretStr("")
    notification_recipients: list[str] = []

    # Optional AI assistant
    ai_provider: Literal["none", "anthropic", "openai"] = "none"
    ai_model: str = ""
    anthropic_api_key: SecretStr = SecretStr("")
    openai_api_key: SecretStr = SecretStr("")
    ai_timeout_seconds: float = 60.0

    @model_validator(mode="after")
    def _check_secret_key(self) -> Settings:
        key = self.secret_key.get_secret_value()
        if self.environment == "production":
            if len(key) < 32:
                raise ValueError("SENTINEL_SECRET_KEY must be set to at least 32 characters in production")
            if self.database_url.startswith("sqlite"):
                log.warning("SQLite in production is not recommended; use PostgreSQL")
        elif not key:
            # Ephemeral key for development: tokens stop working on restart, which is fine.
            self.secret_key = SecretStr(secrets.token_urlsafe(48))
        return self

    @property
    def ai_enabled(self) -> bool:
        if self.ai_provider == "anthropic":
            return bool(self.anthropic_api_key.get_secret_value())
        if self.ai_provider == "openai":
            return bool(self.openai_api_key.get_secret_value())
        return False


@lru_cache
def get_settings() -> Settings:
    return Settings()
