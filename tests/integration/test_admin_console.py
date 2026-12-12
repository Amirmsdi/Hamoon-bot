"""Telegram admin console services against a *disposable* PostgreSQL migrated to 0011.

Synthetic users/admins only (random Telegram ids >= 9e9). No Karvar call is made.
    HAMOON_TEST_MIGRATED_DB=1 pytest -m integration tests/integration/test_admin_console.py
"""

import base64
import os
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from hamoon.core import crypto
from hamoon.core.config import load_settings
from hamoon.database.engine import build_engine
from hamoon.repositories import admins as arepo
from hamoon.repositories import store
from hamoon.services.admin import AdminContext, AdminService, Forbidden, Invalid, NotFound
from hamoon.services.console import PAGE_SIZE, ConsoleService

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("HAMOON_TEST_MIGRATED_DB") != "1",
                       reason="needs a disposable database migrated to 0011 (HAMOON_TEST_MIGRATED_DB=1)"),
]

PASSWORD = "synthetic-pass-" + "x7Q!"  # test-only


def _ring(name):
    return crypto.parse_key_ring(name, "1:" + base64.b64encode(os.urandom(32)).decode(), 1)


def _tg() -> int:
    return 9_000_000_000 + uuid.uuid4().int % 900_000_000


@pytest.fixture
async def env():
    engine = build_engine(load_settings(), application_name="hamoon-console-tests")
    admins = AdminService(engine)
    async with engine.begin() as conn:
        owner = await arepo.by_username(conn, "it_owner")
        empty = await arepo.count(conn) == 0
    if owner is None:
        if not empty:
            pytest.skip("database already has admins from another source")
        owner = await admins.bootstrap_owner("it_owner", "IT Owner", PASSWORD)
    keys = crypto.Crypto(_ring("K"), _ring("M"), _ring("H"))
    yield SimpleNamespace(engine=engine, admins=admins, console=ConsoleService(engine, keys, frozenset()),
                          owner=owner, octx=AdminContext(owner.id, "admin_bot", uuid.uuid4()))
    await engine.dispose()


async def _user(env) -> tuple[int, int]:
    tg = _tg()
    async with env.engine.begin() as conn:
        uid, _ = await store.upsert_user(conn, tg, first_name="Synthetic", last_name=None, username=None,
                                         language_code="fa", count_start=True)
    return uid, tg


async def _tg_admin(env, role):
    tg = _tg()
    return await env.admins.create_telegram_admin(env.octx, telegram_id=tg, role=role), tg


async def test_owner_adds_telegram_admins_and_others_cannot(env):
    admin, tg = await _tg_admin(env, "admin")
    assert admin.role == "admin" and admin.telegram_id == tg and admin.username == f"tg{tg}"
    assert (await env.admins.active_admin_for_telegram(tg)).id == admin.id
    with pytest.raises(Invalid):  # duplicate Telegram id
        await env.admins.create_telegram_admin(env.octx, telegram_id=tg, role="viewer")
    actx = AdminContext(admin.id, "admin_bot", uuid.uuid4())
    for role in ("owner", "admin", "support", "viewer"):
        with pytest.raises(Forbidden):
            await env.admins.create_telegram_admin(actx, telegram_id=_tg(), role=role)
    # owner changes role, disables (then no console access), reactivates
    await env.admins.change_role(env.octx, admin.public_id, "support")
    await env.admins.set_status(env.octx, admin.public_id, "disabled")
    assert await env.admins.active_admin_for_telegram(tg) is None
    await env.admins.set_status(env.octx, admin.public_id, "active")
    async with env.engine.connect() as conn:
        events = set((await conn.execute(text(
            "SELECT event_type FROM hamoon.audit_events WHERE subject_admin_id = :a"), {"a": admin.id})).scalars())
        denied = (await conn.execute(text(
            "SELECT count(*) FROM hamoon.audit_events WHERE event_type = 'security.rbac_denied' "
            "AND actor_admin_id = :a"), {"a": admin.id})).scalar_one()
    assert {"admin.created", "admin.role_changed", "admin.status_changed"} <= events
    assert denied >= 4  # every refused attempt is audited


async def test_cli_link_is_owner_only(env):
    support, _ = await _tg_admin(env, "support")
    with pytest.raises(Invalid):
        await env.admins.link_owner_telegram_cli(support.username, _tg())
    with pytest.raises(Invalid):  # id already used by another admin
        await env.admins.link_owner_telegram_cli("it_owner", support.telegram_id)
    with pytest.raises(NotFound):
        await env.admins.link_owner_telegram_cli("it_nobody", _tg())


async def test_block_and_unblock_user_is_audited_and_rbac_checked(env):
    uid, tg = await _user(env)
    viewer, _ = await _tg_admin(env, "viewer")
    support, _ = await _tg_admin(env, "support")
    for a in (viewer, support):
        with pytest.raises(Forbidden):
            await env.console.set_user_blocked(AdminContext(a.id, "admin_bot", uuid.uuid4()), uid, True)
    assert await env.console.set_user_blocked(env.octx, uid, True) == "blocked"
    assert (await env.console.user(env.octx, uid)).user.status == "blocked"
    assert await env.console.set_user_blocked(env.octx, uid, False) == "active"
    hist = await env.console.user_history(env.octx, uid)
    changes = [e for e in hist.items if e.event_type == "admin.user_status_changed"]
    assert [e.metadata["user_status"] for e in changes] == ["active", "blocked"]  # newest first
    found = await env.console.user_by_telegram(env.octx, tg)
    assert found.id == uid


async def test_database_refuses_unaudited_or_unauthorized_blocking(env):
    uid, _ = await _user(env)
    viewer, _ = await _tg_admin(env, "viewer")
    with pytest.raises(DBAPIError):  # no acting admin
        async with env.engine.begin() as conn:
            await conn.execute(text("UPDATE hamoon.users SET status = 'blocked' WHERE id = :u"), {"u": uid})
    with pytest.raises(DBAPIError):  # viewer acting
        async with env.engine.begin() as conn:
            await arepo.set_actor(conn, viewer.id)
            await conn.execute(text("UPDATE hamoon.users SET status = 'blocked' WHERE id = :u"), {"u": uid})
    with pytest.raises(DBAPIError):  # owner acting but no audit event
        async with env.engine.begin() as conn:
            await arepo.set_actor(conn, env.owner.id)
            await conn.execute(text("UPDATE hamoon.users SET status = 'blocked' WHERE id = :u"), {"u": uid})
    with pytest.raises(DBAPIError):  # 'erased' is not reachable here
        async with env.engine.begin() as conn:
            await arepo.set_actor(conn, env.owner.id)
            await conn.execute(text("UPDATE hamoon.users SET status = 'erased' WHERE id = :u"), {"u": uid})


async def test_active_admin_cannot_be_blocked_as_user(env):
    admin, tg = await _tg_admin(env, "viewer")
    async with env.engine.begin() as conn:
        uid, _ = await store.upsert_user(conn, tg, first_name="Adm", last_name=None, username=None,
                                         language_code=None, count_start=False)
    with pytest.raises(Forbidden):
        await env.console.set_user_blocked(env.octx, uid, True)
    assert (await env.console.user(env.octx, uid)).is_admin


async def test_lists_paginate_and_reports_render(env):
    for _ in range(PAGE_SIZE + 1):
        await _user(env)
    first = await env.console.users(env.octx, 0)
    second = await env.console.users(env.octx, 1)
    assert len(first.items) == PAGE_SIZE and first.total >= PAGE_SIZE + 1 and first.pages >= 2
    assert not {u.id for u in first.items} & {u.id for u in second.items}
    for flt in ("all", "otp", "review", "failed", "verified"):
        page = await env.console.requests(env.octx, flt, 0)
        assert len(page.items) <= PAGE_SIZE
    with pytest.raises(Invalid):
        await env.console.requests(env.octx, "nope", 0)
    stats = await env.console.stats(env.octx, 7)
    assert stats.users >= PAGE_SIZE + 1 and len(stats.per_day) == 7
    audit = await env.console.audit(env.octx, category="admin", days=1)
    assert all(e.event_type.startswith("admin.") for e in audit.items)
    status, enabled = await env.console.status(env.octx)
    assert status.db_ok and enabled == []
    subs = await env.console.subscriptions(env.octx, 0)
    assert all(sum(ch.isdigit() for ch in s.masked_keyno) <= 4 for s in subs.items)  # never the full number


async def test_viewer_permissions_in_console(env):
    viewer, _ = await _tg_admin(env, "viewer")
    vctx = AdminContext(viewer.id, "admin_bot", uuid.uuid4())
    await env.console.subscriptions(vctx, 0)
    await env.console.requests(vctx, "all", 0)
    await env.console.stats(vctx, 7)
    for call in (env.console.users(vctx, 0), env.console.audit(vctx), env.admins.list_admins(vctx)):
        with pytest.raises(Forbidden):
            await call
