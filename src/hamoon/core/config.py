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

from pydantic import Field, SecretStr, ValidationError, model_validator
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


def _env_files(env_file: str | None) -> tuple[str, ...] | None:
    """Explicit env file(s): ``HAMOON_ENV_FILE`` may list several, comma separated.

    Later files override earlier ones; real process environment variables
    override all files (pydantic-settings precedence).
    """
    raw = env_file if env_file is not None else os.environ.get("HAMOON_ENV_FILE")
    if not raw:
        return None
    files = tuple(p.strip() for p in raw.split(",") if p.strip())
    return files or None


def _build[S: BaseSettings](cls: type[S], env_file: str | None) -> S:
    files = _env_files(env_file)
    if files:
        return cls(_env_file=files)  # type: ignore[call-arg]
    return cls()  # type: ignore[call-arg]


def load_settings(env_file: str | None = None) -> Settings:
    """Build settings from the environment (and explicit env file(s), if any)."""
    return _build(Settings, env_file)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide settings singleton."""
    return load_settings()


# --- Telegram bot -------------------------------------------------------------


class BotSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore", frozen=True)

    bot_token: SecretStr = Field(alias="BOT_TOKEN")
    # Comma separated Telegram user ids. Empty list is refused: the test build
    # must never be open to everyone by accident.
    allowed_telegram_ids_raw: str = Field(alias="ALLOWED_TELEGRAM_IDS")
    consent_version: str = Field(default="inline-1", alias="CONSENT_VERSION")
    recovery_interval_s: int = Field(default=60, ge=10, le=3600, alias="RECOVERY_INTERVAL_S")

    @property
    def allowed_telegram_ids(self) -> frozenset[int]:
        return _parse_ids(self.allowed_telegram_ids_raw)

    @model_validator(mode="after")
    def _validate(self) -> BotSettings:
        if not self.bot_token.get_secret_value().strip():
            raise ValueError("BOT_TOKEN must not be empty")
        _parse_ids(self.allowed_telegram_ids_raw)
        return self


def _parse_ids(raw: str) -> frozenset[int]:
    ids: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if not part.isdigit() or int(part) <= 0:
            raise ValueError("ALLOWED_TELEGRAM_IDS must be positive integers")
        ids.add(int(part))
    if not ids:
        raise ValueError("ALLOWED_TELEGRAM_IDS must list at least one Telegram id")
    return frozenset(ids)


def load_bot_settings(env_file: str | None = None) -> BotSettings:
    return _build(BotSettings, env_file)


# --- Karvar API ----------------------------------------------------------------


KARVAR_BUSINESS_CALLS = frozenset({"submit_key", "verify_otp"})


class KarvarSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore", frozen=True)

    # Host only; endpoint paths (/api/login, ...) come from the documentation.
    base_url: str = Field(default="https://karvar.artadata.ir", alias="KARVAR_BASE_URL")
    username: SecretStr = Field(alias="KARVAR_USERNAME")
    password: SecretStr = Field(alias="KARVAR_PASSWORD")
    connect_timeout_s: float = Field(default=10.0, gt=0, le=60, alias="KARVAR_CONNECT_TIMEOUT_S")
    read_timeout_s: float = Field(default=20.0, gt=0, le=120, alias="KARVAR_READ_TIMEOUT_S")
    # Approved decision: 1 hour margin on top of the documented 3 day window.
    pending_margin_s: int = Field(default=3600, ge=0, le=86400, alias="KARVAR_PENDING_MARGIN_S")
    token_refresh_margin_s: int = Field(default=300, ge=0, le=1800, alias="KARVAR_TOKEN_MARGIN_S")
    # Interlock: business calls that may reach Karvar ("" = none). FAIL SAFE: unless
    # KARVAR_ENABLED_CALLS explicitly lists them, submit-key / verify-otp are never sent
    # (enforced in RegistrationService and again in KarvarClient). Login is always allowed.
    enabled_calls_raw: str = Field(default="", alias="KARVAR_ENABLED_CALLS")

    @property
    def enabled_calls(self) -> frozenset[str]:
        return frozenset(x.strip() for x in self.enabled_calls_raw.split(",") if x.strip())

    @model_validator(mode="after")
    def _validate(self) -> KarvarSettings:
        unknown = self.enabled_calls - KARVAR_BUSINESS_CALLS
        if unknown:
            raise ValueError("KARVAR_ENABLED_CALLS may only contain submit_key, verify_otp")
        if not self.base_url.startswith("https://"):
            raise ValueError("KARVAR_BASE_URL must use https")
        if self.base_url.rstrip("/").endswith("/api"):
            raise ValueError("KARVAR_BASE_URL must be the host only (paths include /api)")
        if not self.username.get_secret_value() or not self.password.get_secret_value():
            raise ValueError("KARVAR_USERNAME and KARVAR_PASSWORD are required")
        return self

    @property
    def total_timeout_s(self) -> float:
        return self.connect_timeout_s + self.read_timeout_s


def load_karvar_settings(env_file: str | None = None) -> KarvarSettings:
    return _build(KarvarSettings, env_file)


class WorkerSettings(BaseSettings):
    """Background worker. Needs no Karvar credentials (it never calls Karvar)."""

    model_config = SettingsConfigDict(env_file=None, extra="ignore", frozen=True)

    interval_s: int = Field(default=60, ge=10, le=3600, alias="WORKER_INTERVAL_S")
    karvar_connect_timeout_s: float = Field(default=10.0, gt=0, le=60, alias="KARVAR_CONNECT_TIMEOUT_S")
    karvar_read_timeout_s: float = Field(default=20.0, gt=0, le=120, alias="KARVAR_READ_TIMEOUT_S")

    @property
    def total_timeout_s(self) -> float:  # same in-flight bound as KarvarSettings
        return self.karvar_connect_timeout_s + self.karvar_read_timeout_s


def load_worker_settings(env_file: str | None = None) -> WorkerSettings:
    return _build(WorkerSettings, env_file)


# --- Encryption keys ---------------------------------------------------------------


class CryptoSettings(BaseSettings):
    """Raw key material; parsed and validated (fail fast) by ``hamoon.core.crypto``."""

    model_config = SettingsConfigDict(env_file=None, extra="ignore", frozen=True)

    keyno_enc_keys: SecretStr = Field(alias="KEYNO_ENC_KEYS")
    keyno_enc_active_version: int = Field(alias="KEYNO_ENC_ACTIVE_VERSION")
    mobile_enc_keys: SecretStr = Field(alias="MOBILE_ENC_KEYS")
    mobile_enc_active_version: int = Field(alias="MOBILE_ENC_ACTIVE_VERSION")
    privacy_hmac_keys: SecretStr = Field(alias="PRIVACY_HMAC_KEYS")
    privacy_hmac_active_version: int = Field(alias="PRIVACY_HMAC_ACTIVE_VERSION")


def load_crypto_settings(env_file: str | None = None) -> CryptoSettings:
    return _build(CryptoSettings, env_file)


class AdminCryptoSettings(BaseSettings):
    """Key ring for admin data (TOTP secrets, evidence references, review notes)."""

    model_config = SettingsConfigDict(env_file=None, extra="ignore", frozen=True)

    admin_data_enc_keys: SecretStr = Field(alias="ADMIN_DATA_ENC_KEYS")
    admin_data_enc_active_version: int = Field(alias="ADMIN_DATA_ENC_ACTIVE_VERSION")


def load_admin_crypto_settings(env_file: str | None = None) -> AdminCryptoSettings:
    return _build(AdminCryptoSettings, env_file)


def describe_validation_error(exc: ValidationError) -> str:
    """Field names and error types only — never the offending input (may be a secret)."""
    parts = []
    for err in exc.errors(include_input=False, include_url=False, include_context=False):
        loc = ".".join(str(x) for x in err.get("loc", ())) or "?"
        parts.append(f"{loc}: {err.get('type', 'invalid')}")
    return "invalid configuration: " + "; ".join(parts)
