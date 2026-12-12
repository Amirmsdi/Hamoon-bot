"""Worker loop without a database: every job runs, one failing job does not stop the others."""

import asyncio

import pytest

from hamoon.core.config import load_worker_settings
from hamoon.worker import __main__ as worker


async def test_run_once_runs_all_jobs_and_survives_failures(monkeypatch, caplog):
    calls = []

    async def ok_partitions(engine):
        calls.append("partitions")
        return 1

    async def bad_recovery(engine, settings):
        calls.append("recovery")
        raise RuntimeError("secret detail must not be logged")

    async def ok_expiry(engine):
        calls.append("review_expiry")
        return {"checked": 2, "succeeded": 2, "failed": 0}

    monkeypatch.setattr(worker, "ensure_partitions", ok_partitions)
    monkeypatch.setattr(worker, "run_recovery", bad_recovery)
    monkeypatch.setattr(worker, "expire_overdue_proposals", ok_expiry)
    await worker.run_once(object(), object())
    assert calls == ["partitions", "recovery", "review_expiry"]
    assert "RuntimeError" in caplog.text and "secret detail" not in caplog.text


def test_worker_settings_need_no_karvar_credentials(clean_env):
    s = load_worker_settings()
    assert s.interval_s == 60 and s.total_timeout_s == 30.0
    clean_env.setenv("WORKER_INTERVAL_S", "5")
    with pytest.raises(Exception):  # noqa: B017 - pydantic ValidationError
        load_worker_settings()


async def test_stop_event_ends_loop(monkeypatch):
    async def noop(*a):
        return None

    for name in ("ensure_partitions", "run_recovery", "expire_overdue_proposals"):
        monkeypatch.setattr(worker, name, noop)

    class _Engine:
        async def dispose(self):
            pass

    monkeypatch.setattr(worker, "build_engine", lambda *a, **k: _Engine())
    monkeypatch.setattr(worker, "get_settings", lambda: None)
    stop = asyncio.Event()
    stop.set()
    await asyncio.wait_for(worker._main(stop), timeout=2)


def test_heartbeat_and_healthcheck(tmp_path, monkeypatch):
    import time

    monkeypatch.setattr(worker, "HEARTBEAT", tmp_path / "hb")
    assert not worker.healthy(60)  # no heartbeat yet
    worker.beat()
    assert worker.healthy(60)
    (tmp_path / "hb").write_text(str(int(time.time()) - 600))
    assert not worker.healthy(60)  # stuck loop -> unhealthy
    (tmp_path / "hb").write_text("garbage")
    assert not worker.healthy(60)


def test_integration_guard_refuses_application_databases():
    from tests.conftest import is_test_database

    for ok in ("hamoon_ci", "hamoon_test", "x_ci", "x_test"):
        assert is_test_database(ok)
    for bad in ("hamoon_app", "hamoon", "", "postgres", "ci", "hamoon_ci_prod"):
        assert not is_test_database(bad)
