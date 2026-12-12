"""User bot startup settings for intermittent Telegram connectivity (no network, no database)."""

from __future__ import annotations

from types import SimpleNamespace

from telegram.ext import ApplicationBuilder

from hamoon.bot import app as bot_app


def test_polling_settings():
    assert bot_app.POLLING_KWARGS == {
        "allowed_updates": ["message", "callback_query"],
        "drop_pending_updates": False,
        "bootstrap_retries": -1,
    }


def test_timeouts_apply_to_api_calls_and_get_updates():
    app = bot_app.configure_timeouts(ApplicationBuilder().token("123456:TEST-not-a-real-token")).build()
    for request in (app.bot.request, app.updater.bot._request[0]):  # API calls / getUpdates
        settings = request._client_kwargs["timeout"]
        assert (settings.connect, settings.read, settings.write) == (15.0, 20.0, 20.0)


def test_main_runs_polling_with_resilient_settings(monkeypatch):
    calls = {}
    fake_app = SimpleNamespace(run_polling=lambda **kw: calls.update(kw))
    monkeypatch.setattr(bot_app, "get_settings", lambda: SimpleNamespace(log_level="INFO"))
    monkeypatch.setattr(bot_app, "setup_logging", lambda level: None)
    monkeypatch.setattr(bot_app, "build_application", lambda: fake_app)
    bot_app.main()
    assert calls == bot_app.POLLING_KWARGS
