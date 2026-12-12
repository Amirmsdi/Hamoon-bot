# Hamoon — Architecture

Hamoon registers gas subscriptions for Telegram users through the operator API of
Karvar (`karvar.artadata.ir`, PDF spec 1.0.4) and gives admins a review and audit
workflow. Python 3.12, PostgreSQL 17, Docker Compose.

## Components

| Component | Entry point | Role | Talks to |
|---|---|---|---|
| Bot | `python -m hamoon.bot` | Telegram UI for users (menu, subscription number with a one-line consent notice and a “where is my number?” help image, OTP) **and** the admin console (`bot/admin_panel.py`, shown only to active admins by Telegram id) | Telegram, PostgreSQL, Karvar (only when enabled) |
| Worker | `python -m hamoon.worker` | Background jobs every `WORKER_INTERVAL_S` | PostgreSQL only (never Karvar) |
| Admin CLI | `python -m hamoon.admin` | Server console: first owner, link owner ↔ Telegram id, TOTP enrolment/reset (TTY only), password recovery | PostgreSQL |
| Migrations | `alembic upgrade head` (`migrate` service) | Schema 0001–0012 (hand-written SQL) | PostgreSQL (superuser) |

The web admin panel and the separate admin bot were removed (2026-11-15); the admin
console lives in the single bot. Shared admin infrastructure (`services/admin.py`,
`services/review.py`, `services/auth.py`, `services/permissions.py`, repositories, the
0010 tables) is kept.

Layering (`src/hamoon`): `core` (config, crypto, normalization, logging) → `repositories`
(parameterised SQL only) → `services` (business rules, RBAC, state machine) → UIs
(`bot`: `handlers.py` for users, `admin_panel.py` for admins). UIs contain no business rules; the database re-checks the
critical rules with constraints and triggers.

## Registration state machine (`services/states.py`, migration 0005/0010)

```
awaiting_consent → submitting → awaiting_access_confirmation → awaiting_otp → verifying → verified
        │              │                     │                      │            │
   cancelled     failed (not sent)     withdrawn / expired     withdrawn /   awaiting_otp (not sent)
                 submission_unknown                             expired      verification_unknown
                 needs_review                                   needs_review needs_review
review states (submission_unknown, verification_unknown, needs_review) → verified / failed / expired
  only through a two-admin approved resolution (migration 0010)
```

* No Karvar call is ever retried automatically. Anything not provably unsent becomes
  `*_unknown` and opens a review case.
* `verify-otp`: only a documented 2xx with `status: true` verifies. No 4xx is assumed to be
  a wrong OTP (no official error schema) → `verification_unknown`.
* One open request per subscription number (U1) and one interactive request per user (U2)
  are unique indexes; owned numbers can never start a new request (C16).
* No separate consent step (0013): the number prompt shows the active consent text `inline-1` (one line); sending the number records acceptance of exactly that text, bound to the request (rule C5 unchanged: no submit without an accepted consent row). Request rows still pass through `awaiting_consent` inside the submit transaction.

## Karvar safety interlock

`KARVAR_ENABLED_CALLS` (empty by default — **fail safe, also outside Compose**). Checked in
`RegistrationService` (before any DB or network access) and again in `KarvarClient`.
Login is always allowed (needed for stage-1 connectivity checks only). Only the user bot
and the `karvar-login` tool can build a Karvar client (enforced by a unit test). Tests
cannot resolve the real Karvar host (autouse guard in `tests/conftest.py`).

## Karvar client

`karvar/client.py`: only `POST /api/login`, `/api/submit-key` (without `mobile`), `/api/verify-otp`.
One shared token per process behind an `asyncio.Lock` (no parallel logins); lifetime from
`expires_in`, else from the JWT `exp`/`iat` claims (Karvar omits `expires_in`), else 60 s;
refreshed 5 min before expiry; invalidated on 401. No HTTP retries (`retries=0`, no redirects,
`trust_env=False`); transport phase tracked so only provably unsent calls count as `not_sent`.
Bodies, tokens, OTPs, numbers and passwords are never logged or stored; only sanitised metadata
goes to `karvar_api_calls`.

## Data protection

* Subscription numbers and mobiles: AES-256-GCM envelopes (key rings `KEYNO_ENC_KEYS`,
  `MOBILE_ENC_KEYS`, AAD bound to table/column/row); lookups via HMAC (`PRIVACY_HMAC_KEYS`).
* Admin data (TOTP secrets, evidence references, review notes): `ADMIN_DATA_ENC_KEYS`.
* Mobile numbers are purged as soon as no verify call is possible; OTPs are never stored.
* Audit (`audit_events`): append-only, monthly partitions, server-side ids/timestamps,
  catalogued metadata keys only (no free text, no secrets).

## Admin model (migrations 0010 + 0011 + 0012)

Roles `owner` > `admin` > `support` > `viewer` (`services/permissions.py`). **Only the owner**
adds admins or changes another admin's role/status/Telegram link (service + trigger
`a11_admins_owner_only`, 0011); nobody can change their own role/status; at least one active
owner. Admins are identified in the bot by `admins.telegram_id`; every admin callback
re-reads the admin and the services re-check the permission (`admin_tx`, denials audited).
Owner/admin may block/unblock users (0011, audited `admin.user_status_changed`; active
admins cannot be blocked).

**Review (two admins).** A proposal (owner/admin/support, with encrypted official evidence)
is made in the bot. A *different* owner/admin approves or rejects it in the bot
(`ReviewService.decide_via_telegram`), in **one transaction**: TOTP code verified and its
time step consumed (credentials row `FOR UPDATE`; replayed/old codes refused) → single-use
MFA session `channel='admin_bot'` bound to the decider's Telegram id and the consumed step
→ decision (all 0010 rules: proposer ≠ decider, role, evidence, 7-day expiry, review state,
Karvar window, own-request ban) → session revoked `single_use`. Any failure rolls back all
of it; a wrong code is then counted separately (5 → 15-minute lock) and attempts are
rate-limited (5/min per admin, 30/min overall). The database enforces the channel rules
(0012): Telegram session identity/TTL ≤ 5 min/immutability, MFA only with the consumed step
(unique per admin), one decision per Telegram session, revocation at commit, and
`decided_source` must match the session channel. The 0010 web channel still exists in the
database/services but has no UI.

TOTP secrets are enrolled only from the server console (`python -m hamoon.admin enroll-totp`,
refuses without a TTY; confirmed with a code; `--reset` is explicit and audited). Admins
added from the bot are **Telegram-only**: `admin_credentials.password_hash` is NULL, password
login is impossible and cannot be switched on later (DB trigger + service).

The source identifier of the Telegram console stays `admin_bot` (from 0010): it is stored in
append-only audit rows, so renaming it would require rewriting audit history.
The acting admin is set per transaction (`hamoon.actor_admin_id`) and re-checked by triggers.

## Worker jobs

| Job | Effect | Recorded |
|---|---|---|
| partitions | creates next months' audit partitions (SECURITY DEFINER) | – |
| recovery | stale in-flight → `*_unknown`; expired pending windows; consent timeout | `worker_runs` + `system.worker_run`, **only when there was work** |
| review_expiry | pending proposals older than 7 days → `expired` | same |

Idle polls record nothing (no audit noise). Each item is handled in its own transaction
with `FOR UPDATE SKIP LOCKED`; one running instance per job (unique index). A heartbeat
file backs the container healthcheck (`python -m hamoon.worker --healthcheck`).

## Database roles

* Superuser (`DB_USER`): migrations and CI tests only.
* `hamoon_runtime` (NOLOGIN): column-level grants from the migrations.
* `hamoon_svc` (LOGIN, member of `hamoon_runtime`, created by `scripts/create_app_role.sh`):
  used by bot and worker. No DELETE/TRUNCATE anywhere, no DDL.

## Environments (current development host)

| Compose project | Database | Use |
|---|---|---|
| `hamoon_ci` | `hamoon_app` | application database (bot, worker) |
| `hamoon_ci` | `hamoon_ci` | CI / integration tests (synthetic data) |
| `hamoon-test` | `hamoon_test` | earlier test environment |
| `hamoon` | `hamoon` | empty, unused |

Integration tests refuse any database that is not a CI/test database (`tests/conftest.py`).
On the VPS, use a dedicated project (e.g. `hamoon`) with only the application database —
see `docs/OPERATIONS.md`.
