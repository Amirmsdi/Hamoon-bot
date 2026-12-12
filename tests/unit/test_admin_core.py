"""Admin core without a database: RBAC matrix, auth primitives, admin crypto, service guards."""

import base64
import importlib.util
import os
import stat
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from hamoon.audit import writer
from hamoon.core import crypto
from hamoon.services import auth
from hamoon.services import permissions as p
from hamoon.services.admin import AdminContext, Forbidden, Invalid, validate_username
from hamoon.services.review import ReviewService, _clean_note, _clean_reference, mask_keyno
from hamoon.services.states import Status

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("m10_core", next((ROOT / "migrations" / "versions").glob("0010_*.py")))
M10 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(M10)
_spec11 = importlib.util.spec_from_file_location("m11_core", next((ROOT / "migrations" / "versions").glob("0011_*.py")))
M11 = importlib.util.module_from_spec(_spec11)
_spec11.loader.exec_module(M11)
_spec12 = importlib.util.spec_from_file_location("m12_core", next((ROOT / "migrations" / "versions").glob("0012_*.py")))
M12 = importlib.util.module_from_spec(_spec12)
_spec12.loader.exec_module(M12)

R, P = p.Role, p.Permission

# --- RBAC matrix (approved design) ---------------------------------------------------------

EXPECTED = {
    R.OWNER: set(P),
    R.ADMIN: set(P) - {P.ADMINS_MANAGE},  # only the owner manages admins
    R.SUPPORT: {P.DASHBOARD_VIEW, P.REQUESTS_VIEW, P.REQUESTS_VIEW_SENSITIVE, P.REVIEW_VIEW, P.REVIEW_PROPOSE,
                P.SUBSCRIPTIONS_VIEW, P.USERS_VIEW},
    R.VIEWER: {P.DASHBOARD_VIEW, P.REQUESTS_VIEW, P.SUBSCRIPTIONS_VIEW},
}


@pytest.mark.parametrize("role", list(R))
@pytest.mark.parametrize("perm", list(P))
def test_permission_matrix(role, perm):
    assert p.has(role, perm) is (perm in EXPECTED[role])


def test_only_owner_and_admin_decide_reviews():
    assert {r for r in R if p.has(r, P.REVIEW_DECIDE)} == {R.OWNER, R.ADMIN}
    assert {r for r in R if p.has(r, P.REVIEW_PROPOSE)} == {R.OWNER, R.ADMIN, R.SUPPORT}


@pytest.mark.parametrize(
    ("actor", "new", "ok"),
    [(R.OWNER, R.OWNER, True), (R.OWNER, R.ADMIN, True), (R.OWNER, R.VIEWER, True), (R.ADMIN, R.ADMIN, False),
     (R.ADMIN, R.OWNER, False), (R.ADMIN, R.SUPPORT, False), (R.ADMIN, R.VIEWER, False), (R.SUPPORT, R.VIEWER, False),
     (R.VIEWER, R.VIEWER, False)],
)
def test_can_create(actor, new, ok):
    assert p.can_create(actor, new) is ok


def test_can_manage_and_reactivate():
    assert p.can_manage(R.OWNER, R.OWNER) and p.can_manage(R.OWNER, R.ADMIN, R.VIEWER)
    assert not p.can_manage(R.ADMIN, R.SUPPORT, R.VIEWER)  # owner-only (0011)
    assert not p.can_manage(R.ADMIN, R.ADMIN) and not p.can_manage(R.ADMIN, R.SUPPORT, R.ADMIN)
    assert not p.can_manage(R.SUPPORT, R.VIEWER)
    assert p.can_reactivate(R.OWNER) and not any(p.can_reactivate(r) for r in (R.ADMIN, R.SUPPORT, R.VIEWER))


def test_python_literals_match_migration_0010():
    assert set(M10.ROLES) == {r.value for r in R}
    assert set(M10.PERMISSIONS) | set(M11.NEW_PERMISSIONS) == {x.value for x in P}
    assert not set(M10.PERMISSIONS) & set(M11.NEW_PERMISSIONS)
    assert set(M10.PROPOSER_ROLES) == {r.value for r in R if p.has(r, P.REVIEW_PROPOSE)}
    assert set(M10.DECIDER_ROLES) == {r.value for r in R if p.has(r, P.REVIEW_DECIDE)}
    assert M10.ENV_TOTP == crypto.ADMIN_TOTP.envelope_len
    assert M10.ENV_REFERENCE == crypto.EVIDENCE_REFERENCE.envelope_len
    assert M10.ENV_NOTE == crypto.RESOLUTION_NOTE.envelope_len
    events = {code for code, *_ in M10.NEW_EVENT_TYPES}
    assert {"review.resolution_proposed", "review.resolution_approved", "auth.login_failed",
            "admin.status_changed", "security.rbac_denied", "review.sensitive_viewed"} <= events
    assert set(M10.STATE_EVENTS.values()) <= events


# --- passwords / TOTP / sessions ------------------------------------------------------------

def test_password_hash_roundtrip_and_policy():
    h = auth.hash_password("correct horse battery")
    assert h.startswith("$argon2id$") and len(h) <= 255
    assert auth.verify_password("correct horse battery", h)
    assert not auth.verify_password("correct horse batterY", h)
    assert not auth.verify_password("x", "not-a-hash")
    for bad in ("short", "aaaaaaaaaaaaaaaa", " leading-space-pass", "x" * 300):
        with pytest.raises(ValueError):
            auth.check_password_policy(bad)


RFC_SECRET = b"12345678901234567890"  # RFC 6238 appendix B (SHA-1)


@pytest.mark.parametrize(("t", "code8"), [(59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"),
                                          (2000000000, "69279037")])
def test_totp_rfc6238_vectors(t, code8):
    assert auth.totp_code(RFC_SECRET, t // 30) == code8[-6:]


def test_totp_window_and_replay():
    secret = auth.new_totp_secret()
    now = 1_700_000_000.0
    step = int(now // 30)
    code = auth.totp_code(secret, step)
    assert auth.totp_match(secret, code, now=now) == step
    assert auth.totp_match(secret, auth.totp_code(secret, step - 1), now=now) == step - 1
    assert auth.totp_match(secret, auth.totp_code(secret, step - 2), now=now) is None
    assert auth.totp_match(secret, code, now=now, last_step=step) is None  # replay refused
    for bad in ("", "12345", "1234567", "abcdef", None):
        assert auth.totp_match(secret, bad, now=now) is None
    uri = auth.totp_uri(secret, "owner")
    assert uri.startswith("otpauth://totp/Hamoon:owner?secret=") and "=" not in uri.split("secret=")[1].split("&")[0]


def test_session_token_hash():
    assert len(auth.token_hash("abc")) == 32 and auth.token_hash("abc") != auth.token_hash("abd")


# --- admin crypto -----------------------------------------------------------------------------

def _ring(name="ADMIN_DATA_ENC_KEYS"):
    return crypto.parse_key_ring(name, "1:" + base64.b64encode(os.urandom(32)).decode(), 1)


def test_text_envelopes_bind_to_resolution():
    ring, pid = _ring(), uuid.uuid4()
    for spec, size in ((crypto.EVIDENCE_REFERENCE, crypto.REFERENCE_MAX_BYTES), (crypto.RESOLUTION_NOTE, crypto.NOTE_MAX_BYTES)):
        env = crypto.seal(ring, spec, pid, crypto.encode_text("مرجع رسمی ۱۲۳-AB", size))
        assert len(env) == spec.envelope_len
        assert crypto.decode_text(crypto.open_envelope(ring, spec, pid, env)) == "مرجع رسمی ۱۲۳-AB"
        with pytest.raises(crypto.EnvelopeError):
            crypto.open_envelope(ring, spec, uuid.uuid4(), env)  # cannot be moved to another resolution
    with pytest.raises(ValueError):
        crypto.encode_text("", 10)
    with pytest.raises(ValueError):
        crypto.encode_text("x" * 11, 10)


def test_admin_ring_must_differ_from_other_rings():
    a = _ring()
    with pytest.raises(crypto.KeyConfigError):
        crypto.ensure_disjoint(a, crypto.KeyRing("KEYNO_ENC_KEYS", dict(a.keys), 1))


def test_keygen_adds_only_missing_rings(tmp_path):
    env = tmp_path / ".env.test"
    script = ROOT / "src" / "hamoon" / "core" / "keygen.py"
    def run():
        return subprocess.run([sys.executable, "-I", str(script), "--append", str(env)],  # noqa: S603
                              capture_output=True, text=True)

    first = run()
    assert first.returncode == 0 and "ADMIN_DATA_ENC_KEYS" in first.stdout
    content = env.read_text()
    assert content.count("_KEYS=1:") == 4 and stat.S_IMODE(env.stat().st_mode) == 0o600
    assert run().stdout.startswith("all key rings already present") and env.read_text() == content
    for line in content.splitlines():  # key material never printed
        if "_KEYS=" in line:
            assert line.split("=", 1)[1] not in first.stdout
    env.write_text(content + "ADMIN_DATA_ENC_KEYS_X=1\n")
    env2 = tmp_path / ".env.half"
    env2.write_text("ADMIN_DATA_ENC_KEYS=1:abc\n")
    half = subprocess.run([sys.executable, "-I", str(script), "--append", str(env2)],  # noqa: S603
                          capture_output=True, text=True)
    assert half.returncode == 1 and "incomplete" in half.stderr


# --- audit writer ----------------------------------------------------------------------------------

class _Conn:
    def __init__(self):
        self.calls = []

    async def execute(self, stmt, params):
        self.calls.append((str(stmt), params))


async def test_writer_omits_admin_columns_for_user_and_system_events():
    conn = _Conn()
    await writer.write_event(conn, "user.restart", actor=writer.Actor.user(5), correlation_id=uuid.uuid4())
    sql, params = conn.calls[-1]
    assert "actor_admin_id" not in sql and "actor_admin_id" not in params  # works on a 0009 schema
    await writer.write_event(conn, "admin.created", actor=writer.Actor.admin(3), correlation_id=uuid.uuid4(),
                             subject_admin_id=4, source="web", metadata={"role": "viewer"})
    sql, params = conn.calls[-1]
    assert "subject_admin_id" in sql and params["actor_admin_id"] == 3 and params["actor_type"] == "admin"


# --- service guards before any database access -----------------------------------------------------

def test_admin_context_source_is_validated():
    with pytest.raises(ValueError):
        AdminContext(1, "bot", uuid.uuid4())


async def test_decide_requires_web_mfa_session():
    svc = ReviewService(None, None, None)  # never reaches the database
    for ctx in (AdminContext(1, "admin_bot", uuid.uuid4()), AdminContext(1, "web", uuid.uuid4(), session_id=None)):
        with pytest.raises(Forbidden):
            await svc.decide(ctx, uuid.uuid4(), approve=True)


async def test_propose_validates_input_before_database():
    svc = ReviewService(None, None, None)
    ctx = AdminContext(1, "admin_bot", uuid.uuid4())
    with pytest.raises(Forbidden):
        await svc.propose(AdminContext(1, "cli", uuid.uuid4()), uuid.uuid4(), outcome="activation_confirmed",
                          note="x", evidence=[("karvar_panel_record", "R-1")])
    for kwargs in (
        {"outcome": "bogus", "note": "x", "evidence": [("karvar_panel_record", "R-1")]},
        {"outcome": "activation_confirmed", "note": "", "evidence": [("karvar_panel_record", "R-1")]},
        {"outcome": "activation_confirmed", "note": "x", "evidence": []},
        {"outcome": "activation_confirmed", "note": "x", "evidence": [("screenshot", "R-1")]},
        {"outcome": "activation_confirmed", "note": "x", "evidence": [("karvar_panel_record", "a\nb")]},
    ):
        with pytest.raises(Invalid):
            await svc.propose(ctx, uuid.uuid4(), **kwargs)


class _Case:
    def __init__(self, status, verify_calls):
        self.status, self.verify_call_count = status, verify_calls


def test_allowed_outcomes_follow_the_evidence_rules():
    assert ReviewService.allowed_outcomes(_Case(Status.SUBMISSION_UNKNOWN, 0)) == [
        "not_activated_confirmed", "not_registered_confirmed"]
    assert "activation_confirmed" not in ReviewService.allowed_outcomes(_Case(Status.NEEDS_REVIEW, 0))
    assert "activation_confirmed" in ReviewService.allowed_outcomes(_Case(Status.VERIFICATION_UNKNOWN, 1))
    assert ReviewService.allowed_outcomes(_Case(Status.VERIFIED, 1)) == []


def test_small_validators():
    assert mask_keyno("10000000001") == "•••••••0001"
    assert _clean_reference("  TK-123  ") == "TK-123"
    for bad in ("", "x" * 65, "a\rb"):
        with pytest.raises(Invalid):
            _clean_reference(bad)
    with pytest.raises(Invalid):
        _clean_note("ن" * 300)  # > 400 bytes in UTF-8
    assert validate_username(" Owner ") == "owner"
    for bad in ("ab", "1abc", "a" * 33, "bad name"):
        with pytest.raises(Invalid):
            validate_username(bad)


def test_foreign_key_ring_data_is_reported_not_crashed():
    from hamoon.services.review import UNDECRYPTABLE_MASK

    keys = crypto.Crypto(_ring("K1"), _ring("M1"), _ring("H1"))
    other = crypto.Crypto(_ring("K2"), _ring("M2"), _ring("H2"))
    pid = uuid.uuid4()
    case = type("C", (), {"request_public_id": pid,
                          "keyno_enc": crypto.seal(other.keyno_enc, crypto.REQUEST_KEYNO, pid,
                                                   crypto.encode_keyno("10000000001"))})()
    svc = ReviewService(None, keys, _ring())
    assert svc._masked(case) == UNDECRYPTABLE_MASK
    with pytest.raises(Invalid):
        svc._keyno(case)


# --- 0012: Telegram decisions -----------------------------------------------------------------


def test_python_literals_match_migration_0012():
    assert auth.BOT_SESSION_TTL.total_seconds() == 300 and M12.BOT_SESSION_TTL == "5 minutes"
    assert "single_use" in M12.REVOKE_REASONS and set(M10.REVOKE_REASONS) < set(M12.REVOKE_REASONS)
    assert set(M12.CHANNELS) == {"web", "admin_bot"} and "admin_bot" in M10.SOURCES
    assert set(M12.NEW_AUTH_FAILURES) == {"rate_limited"} and not set(M12.NEW_AUTH_FAILURES) & set(M10.AUTH_FAILURES)


def test_0012_sql_keeps_every_0010_rule_and_adds_the_telegram_rules():
    up = []
    M12.run = lambda stmts: up.extend(stmts)
    M12.upgrade()
    sql = "\n".join(up)
    assert "a10_review_resolutions_guard" not in sql and "review_resolutions_guard()" not in sql  # 0010 untouched
    assert "DROP TRIGGER" not in sql and "DROP FUNCTION" not in sql and "DELETE" not in sql
    for needle in ("telegram_id = NEW.telegram_id", "mfa_totp_step IS DISTINCT FROM v_step", "ux_as_bot_totp_step",
                   "ux_rr_bot_session_once", "revoke_reason = 'single_use'", "DEFERRABLE INITIALLY DEFERRED",
                   "interval '5 minutes'", "password login of an admin cannot be switched on or off",
                   "session channel and Telegram id are immutable"):
        assert needle in sql, needle


def test_limiter_window():
    now = [0.0]
    lim = auth.SlidingWindowLimiter(2, 60.0, clock=lambda: now[0])
    assert lim.allow("a") and lim.allow("a") and not lim.allow("a") and lim.allow("b")
    now[0] = 61.0
    assert lim.allow("a")


async def test_telegram_decision_requires_the_telegram_channel():
    svc = ReviewService(None, None, None)
    with pytest.raises(Forbidden):
        await svc.decide_via_telegram(AdminContext(1, "web", uuid.uuid4()), uuid.uuid4(), approve=True,
                                      code="123456", telegram_id=1)


def test_enroll_totp_cli_refuses_without_a_tty():
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    out = subprocess.run([sys.executable, "-m", "hamoon.admin", "enroll-totp", "--username", "nobody"],
                         stdin=subprocess.PIPE, capture_output=True, text=True, env=env, timeout=60, check=False)
    assert out.returncode == 2 and "TTY" in out.stderr and "key:" not in out.stdout
