"""Application settings, loaded only from the process environment.

Secrets are never hard-coded. Values come from environment variables
(Docker Compose ``environment:``) or, for local development, from an env file
whose path is given explicitly in ``HAMOON_ENV_FILE``. No env file is read
implicitly, so a stray ``.env`` cannot silently change behaviour.
"""

from __future__ import annotations

import os
from enum import StrEnum
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL


class AppEnv(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


# Placeholder values from .env.example; refusing them catches "copied the
# example file and forgot to change it".
_PLACEHOLDER_PASSWORDS = frozenset({"change-me", "changeme", "password", "postgres", "hamoon"})
_MIN_PRODUCTION_PASSWORD_LENGTH = 16

DbSslMode = Literal["disable", "prefer", "require", "verify-ca", "verify-full"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=None,
        extra="ignore",  # the legacy prototype .env holds unrelated keys
        case_sensitive=False,
        frozen=True,
    )

    app_env: AppEnv = Field(default=AppEnv.DEVELOPMENT, alias="APP_ENV")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = Field(
        default="INFO", alias="LOG_LEVEL"
    )

    db_host: str = Field(alias="DB_HOST")
    db_port: int = Field(default=5432, ge=1, le=65535, alias="DB_PORT")
    db_name: str = Field(alias="DB_NAME", min_length=1)
    db_user: str = Field(alias="DB_USER", min_length=1)
    db_password: SecretStr = Field(alias="DB_PASSWORD")
    db_sslmode: DbSslMode = Field(default="disable", alias="DB_SSLMODE")
    db_pool_size: int = Field(default=5, ge=1, le=100, alias="DB_POOL_SIZE")
    db_max_overflow: int = Field(default=5, ge=0, le=100, alias="DB_MAX_OVERFLOW")
    db_pool_timeout_s: float = Field(default=10.0, gt=0, alias="DB_POOL_TIMEOUT_S")
    db_connect_timeout_s: float = Field(default=10.0, gt=0, alias="DB_CONNECT_TIMEOUT_S")
    db_echo: bool = Field(default=False, alias="DB_ECHO")

    @model_validator(mode="after")
    def _validate_for_environment(self) -> Settings:
        password = self.db_password.get_secret_value()
        if not password:
            raise ValueError("DB_PASSWORD must not be empty")

        if self.app_env is AppEnv.PRODUCTION:
            problems: list[str] = []
            if password.lower() in _PLACEHOLDER_PASSWORDS:
                problems.append("DB_PASSWORD is a placeholder value")
            if len(password) < _MIN_PRODUCTION_PASSWORD_LENGTH:
                problems.append(
                    f"DB_PASSWORD must be at least {_MIN_PRODUCTION_PASSWORD_LENGTH} characters"
                )
            if self.db_echo:
                problems.append("DB_ECHO must be false (SQL echo can log personal data)")
            if self.log_level == "DEBUG":
                problems.append("LOG_LEVEL=DEBUG is not allowed in production")
            if problems:
                raise ValueError("invalid production settings: " + "; ".join(problems))
        return self

    @property
    def is_production(self) -> bool:
        return self.app_env is AppEnv.PRODUCTION

    @property
    def database_url(self) -> URL:
        """Async SQLAlchemy URL. ``str()``/``repr()`` of a URL mask the password."""
        return URL.create(
            drivername="postgresql+asyncpg",
            username=self.db_user,
            password=self.db_password.get_secret_value(),
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
        )


def load_settings(env_file: str | None = None) -> Settings:
    """Build settings from the environment (and an explicit env file, if any)."""
    path = env_file if env_file is not None else os.environ.get("HAMOON_ENV_FILE")
    if path:
        return Settings(_env_file=path)  # type: ignore[call-arg]
    return Settings()  # type: ignore[call-arg]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide settings singleton."""
    return load_settings()
