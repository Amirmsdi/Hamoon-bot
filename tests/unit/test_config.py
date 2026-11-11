import pytest
from pydantic import ValidationError

from hamoon.core.config import AppEnv, load_settings

FAKE_PASSWORD = "unit-test-password-0123456789"  # not a real secret


def _set_minimal(env: pytest.MonkeyPatch, **overrides: str) -> None:
    values = {
        "DB_HOST": "db.example.invalid",
        "DB_NAME": "hamoon_test",
        "DB_USER": "hamoon_test",
        "DB_PASSWORD": FAKE_PASSWORD,
    } | overrides
    for key, value in values.items():
        env.setenv(key, value)


def test_loads_from_environment_with_defaults(clean_env):
    _set_minimal(clean_env)
    s = load_settings()
    assert s.app_env is AppEnv.DEVELOPMENT
    assert s.db_port == 5432
    assert s.db_sslmode == "disable"
    assert s.db_echo is False


def test_required_database_settings_are_enforced(clean_env):
    with pytest.raises(ValidationError) as exc:
        load_settings()
    missing = {err["loc"][0] for err in exc.value.errors()}
    assert {"DB_HOST", "DB_NAME", "DB_USER", "DB_PASSWORD"} <= missing


def test_password_never_appears_in_repr_or_url_string(clean_env):
    _set_minimal(clean_env)
    s = load_settings()
    assert FAKE_PASSWORD not in repr(s)
    assert FAKE_PASSWORD not in str(s.database_url)
    assert FAKE_PASSWORD not in repr(s.database_url)
    # ...while the real URL still carries it for the driver.
    assert s.database_url.password == FAKE_PASSWORD
    assert s.database_url.drivername == "postgresql+asyncpg"


def test_env_file_is_read_only_when_explicitly_given(clean_env, tmp_path):
    env_file = tmp_path / "test.env"
    env_file.write_text(
        "DB_HOST=file-host\nDB_NAME=n\nDB_USER=u\nDB_PASSWORD=p\n", encoding="utf-8"
    )
    with pytest.raises(ValidationError):
        load_settings()  # no implicit .env
    clean_env.setenv("HAMOON_ENV_FILE", str(env_file))
    assert load_settings().db_host == "file-host"


def test_unknown_legacy_variables_are_ignored(clean_env):
    _set_minimal(clean_env, BOT_TOKEN="ignored", DB_PATH="data/bot.db")
    load_settings()


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({"DB_PASSWORD": "change-me"}, "placeholder"),
        ({"DB_PASSWORD": "short-pass"}, "at least 16"),
        ({"DB_ECHO": "true"}, "DB_ECHO"),
        ({"LOG_LEVEL": "DEBUG"}, "DEBUG"),
    ],
)
def test_production_rejects_unsafe_settings(clean_env, overrides, expected):
    _set_minimal(clean_env, APP_ENV="production", **overrides)
    with pytest.raises(ValidationError, match=expected):
        load_settings()


def test_production_accepts_safe_settings(clean_env):
    _set_minimal(clean_env, APP_ENV="production")
    assert load_settings().is_production


def test_development_allows_weak_local_password(clean_env):
    _set_minimal(clean_env, DB_PASSWORD="change-me", DB_ECHO="true", LOG_LEVEL="DEBUG")
    assert load_settings().db_echo is True


def test_empty_password_is_rejected_everywhere(clean_env):
    _set_minimal(clean_env, DB_PASSWORD="")
    with pytest.raises(ValidationError, match="must not be empty"):
        load_settings()
