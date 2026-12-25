"""Application configuration loaded from environment variables."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Strongly-typed application settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_name: str = "VulnScope"
    app_env: str = "development"
    log_level: str = "INFO"

    # Security / Auth
    # If unset, a random ephemeral secret is generated per process so no weak
    # hardcoded secret is ever used. Set JWT_SECRET_KEY in .env for persistence.
    jwt_secret_key: str = Field(default_factory=lambda: secrets.token_hex(32))
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 120

    # Persistence
    database_url: str = "sqlite:///./data/vulnscope.db"
    reports_dir: str = "./reports"

    # CORS
    cors_allowed_origins: str = (
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:3000,http://127.0.0.1:3000"
    )

    # Scope & Lab Mode
    local_lab_mode_enabled: bool = False
    local_lab_allowed_hosts: str = "localhost,127.0.0.1,juice-shop,host.docker.internal"

    # Scanner Safety Limits
    scan_connect_timeout_seconds: float = 8.0
    scan_read_timeout_seconds: float = 12.0
    scan_module_timeout_seconds: float = 45.0
    scan_max_response_bytes: int = 2 * 1024 * 1024  # 2 MiB
    scan_request_interval_seconds: float = 0.25
    scan_max_redirects: int = 5
    scan_max_urls_per_scan: int = 12
    scan_max_concurrent_per_user: int = 2
    scan_max_concurrent_global: int = 6
    scan_user_agent: str = "VulnScope-Security-Scanner/1.0 (+authorized-assessment)"

    # Optional OWASP ZAP Baseline (passive only)
    zap_enabled: bool = False
    zap_runner: str = "docker"  # "docker" or "local"
    zap_docker_image: str = "ghcr.io/zaproxy/zaproxy:stable"
    zap_local_path: str = "zap-baseline.py"
    zap_timeout_seconds: int = 180

    @field_validator("jwt_secret_key", mode="before")
    @classmethod
    def _ensure_non_empty_secret(cls, value: str | None) -> str:
        if not value or not str(value).strip() or "replace-with-a-strong" in str(value):
            return secrets.token_hex(32)
        return str(value).strip()

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.cors_allowed_origins.split(",") if o.strip()]

    @property
    def lab_allowed_hosts_list(self) -> List[str]:
        return [
            h.strip().lower()
            for h in self.local_lab_allowed_hosts.split(",")
            if h.strip()
        ]

    @property
    def reports_path(self) -> Path:
        path = Path(self.reports_dir).resolve()
        path.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
