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


def test_multiple_env_files_later_wins(clean_env, tmp_path):
    a = tmp_path / "a.env"
    b = tmp_path / "b.env"
    a.write_text("DB_HOST=a\nDB_NAME=n\nDB_USER=u\nDB_PASSWORD=p\n", encoding="utf-8")
    b.write_text("DB_HOST=b\n", encoding="utf-8")
    clean_env.setenv("HAMOON_ENV_FILE", f"{a},{b}")
    assert load_settings().db_host == "b"


def test_bot_settings_allowlist(clean_env):
    from hamoon.core.config import load_bot_settings

    clean_env.setenv("BOT_TOKEN", "123:fake")
    clean_env.setenv("ALLOWED_TELEGRAM_IDS", "1000000001, 42")
    assert load_bot_settings().allowed_telegram_ids == frozenset({1000000001, 42})
    for bad in ("", " , ", "abc", "-5"):
        clean_env.setenv("ALLOWED_TELEGRAM_IDS", bad)
        with pytest.raises(ValidationError):
            load_bot_settings()


def test_karvar_settings_validation(clean_env):
    from hamoon.core.config import load_karvar_settings

    clean_env.setenv("KARVAR_USERNAME", "u")
    clean_env.setenv("KARVAR_PASSWORD", "fake-secret-xyz")
    ks = load_karvar_settings()
    assert ks.base_url == "https://karvar.artadata.ir" and "fake-secret-xyz" not in repr(ks)
    for bad in ("http://karvar.artadata.ir", "https://karvar.artadata.ir/api/"):
        clean_env.setenv("KARVAR_BASE_URL", bad)
        with pytest.raises(ValidationError):
            load_karvar_settings()


def test_karvar_enabled_calls_interlock(clean_env):
    from hamoon.core.config import load_karvar_settings

    clean_env.setenv("KARVAR_USERNAME", "u")
    clean_env.setenv("KARVAR_PASSWORD", "fake-secret-xyz")
    assert load_karvar_settings().enabled_calls == {"submit_key", "verify_otp"}  # code default
    clean_env.setenv("KARVAR_ENABLED_CALLS", "")
    assert load_karvar_settings().enabled_calls == frozenset()  # compose default for the bot
    clean_env.setenv("KARVAR_ENABLED_CALLS", " submit_key ")
    assert load_karvar_settings().enabled_calls == {"submit_key"}
    for bad in ("login", "submit_key,refresh", "resend-otp"):
        clean_env.setenv("KARVAR_ENABLED_CALLS", bad)
        with pytest.raises(ValidationError):
            load_karvar_settings()
