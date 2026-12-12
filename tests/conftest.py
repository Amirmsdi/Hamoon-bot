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
    "WORKER_INTERVAL_S",
    "ADMIN_BOT_TOKEN",
    "WEB_SESSION_SECRET",
    "WEB_COOKIE_SECURE",
)


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """Isolate a unit test from whatever settings the shell/container has."""
    for name in SETTINGS_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()
    yield monkeypatch
    get_settings.cache_clear()


# --- safety net: no test may ever reach the real Karvar service -----------------------------
import socket  # noqa: E402

REAL_KARVAR_HOSTS = frozenset({"karvar.artadata.ir"})
_real_getaddrinfo = socket.getaddrinfo


@pytest.fixture(autouse=True)
def _block_real_karvar(monkeypatch: pytest.MonkeyPatch) -> None:
    def guarded(host, *args, **kwargs):
        if isinstance(host, str | bytes) and (host.decode() if isinstance(host, bytes) else host).lower().rstrip(".") in REAL_KARVAR_HOSTS:
            raise OSError("tests must never resolve the real Karvar host")
        return _real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", guarded)


# --- safety net: integration tests never run against an application database ------------
import os  # noqa: E402

TEST_DATABASES = frozenset({"hamoon_ci", "hamoon_test"})


def is_test_database(name: str) -> bool:
    return name in TEST_DATABASES or (name.endswith(("_ci", "_test")) and name != "_ci")


@pytest.fixture(autouse=True)
def _integration_db_guard(request: pytest.FixtureRequest) -> None:
    """Integration tests write append-only synthetic rows: refuse any database that is not
    an explicit CI/test database (e.g. hamoon_app or hamoon)."""
    if request.node.get_closest_marker("integration") is None:
        return
    name = os.environ.get("DB_NAME", "")
    if not is_test_database(name):
        pytest.fail(f"refusing to run integration tests against database {name!r} (not a CI/test database)")
