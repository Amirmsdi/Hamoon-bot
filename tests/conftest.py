import pytest

from hamoon.core.config import get_settings

# Every DB_*/APP_* variable a test might inherit from the shell.
SETTINGS_ENV_VARS = (
    "APP_ENV",
    "LOG_LEVEL",
    "DB_HOST",
    "DB_PORT",
    "DB_NAME",
    "DB_USER",
    "DB_PASSWORD",
    "DB_SSLMODE",
    "DB_POOL_SIZE",
    "DB_MAX_OVERFLOW",
    "DB_POOL_TIMEOUT_S",
    "DB_CONNECT_TIMEOUT_S",
    "DB_ECHO",
    "HAMOON_ENV_FILE",
    "BOT_TOKEN",
    "ALLOWED_TELEGRAM_IDS",
    "KARVAR_USERNAME",
    "KARVAR_PASSWORD",
    "KARVAR_BASE_URL",
    "KARVAR_ENABLED_CALLS",
)


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """Isolate a unit test from whatever settings the shell/container has."""
    for name in SETTINGS_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()
    yield monkeypatch
    get_settings.cache_clear()
