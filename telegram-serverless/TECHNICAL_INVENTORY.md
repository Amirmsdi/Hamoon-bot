# Technical inventory of the existing Hamoon project

Inspection date: 2026-12-12. Project root: repository root (absolute local paths intentionally omitted).
No `AGENTS.md` or root README was present. Documentation read: `docs/ARCHITECTURE.md`, `docs/OPERATIONS.md`, `docs/api/README.md`; configuration read: `pyproject.toml`, requirements and locks, Dockerfiles/Compose, Alembic config and migrations. Tests and active modules were inspected. Secret values were not printed or copied into this report.

## Architecture and execution flow

The active application is under `src/hamoon` (Python 3.12). Compose defines PostgreSQL 17, a polling Telegram bot, a periodic worker, and one-shot migrations/tools. Startup (`src/hamoon/bot/__main__.py` → `bot/app.py`) loads validated settings, opens the async SQLAlchemy engine, constructs cryptographic key rings, repositories/services, and Telegram handlers. The handler gate checks user allow-list/admin status, touches the user, and denies blocked users. Message and callback handlers call `RegistrationService`; service transactions commit before making a Karvar call, then a second transaction records its outcome. Admin routes resolve active admin status again per interaction and call permission-checked services. The worker periodically recovers interrupted operations, expires proposals, and manages audit partitions; it never calls Karvar.

The root `bot/` and `main.py` are a legacy prototype, separate from the active `src/hamoon` application. `.env.example` explicitly marks them as unused by the active code.

## User registration and Telegram

`/start` creates/updates a user, writes an audit event, returns the menu, and gives resumable-state guidance. The menu supports registration, subscriptions, help, local cancellation and callback actions. Subscription input is normalized (Persian and Arabic-Indic digit conversion, whitespace removal, leading-zero trimming, digits only, 1–20 digit limit). Inline consent text is bound to the request when input is submitted. The flow reserves the number and user under PostgreSQL uniqueness rules, submits to Karvar only if the independent stage interlock enables it, asks the user to confirm access to a masked mobile, accepts OTP (4–8 digits), deletes OTP chat messages, and removes encrypted mobile data after verification/withdrawal as appropriate. Late updates are rejected. Local cancel never cancels a Karvar operation.

## Admin functionality

The bot includes a role-based admin console. It supports paginated user, subscription, request, review and audit views; dashboards/system status; admin management; sensitive-value reveal with short-lived message deletion; and review proposals. Sensitive reads and changes are audited. Admin credentials use password hashing and encrypted TOTP material. Review resolution requires a proposal with evidence and a different eligible admin to decide through an MFA session. The CLI provisions the owner and enrolls/resets TOTP.

## Database and migrations

Alembic migrations `0001`–`0013` create the `hamoon` PostgreSQL schema, roles, users and user sessions, audit catalogs/events, consent text/history, registration requests, subscriptions, review cases, Karvar-call and worker-run history, admins/credentials/sessions, evidence/resolutions, and later user-blocking/console/Telegram-review changes. PostgreSQL uses bigint identities, UUIDs, timestamptz, JSONB, partial/expression indexes, composite/foreign-key constraints, triggers/functions, append-only enforcement, and monthly audit partitions. Registration integrity is protected by state constraints/triggers and unique partial indexes (one open number and one interactive request per user).

## Background jobs, Karvar, audit, errors

The worker performs recovery from indeterminate submitting/verifying states without retrying external operations, expires stale/overdue cases, ensures audit partitions, and writes worker heartbeats. Karvar endpoints are narrowly fixed to login, submit-key, and verify-otp; the latter two require `KARVAR_ENABLED_CALLS` to include the operation and are independently checked in the service and client. Calls have no retries; uncertain outcomes enter review. `submit-key` can send an actual SMS. Current migration work does not call any endpoint.

Audit events are sanitized, typed and append-only. Encryption uses independent AES-256-GCM key rings for subscription numbers, mobiles and admin data; keyed HMACs support lookup. OTPs and Karvar tokens/passwords are not stored or logged. Error handling distinguishes provably-not-sent from uncertain network results; no blind retry occurs.

## Environment and dependencies

Environment variable names are documented in the sanitized `.env.example`: runtime/database (`APP_ENV`, `LOG_LEVEL`, `DB_*`, `APP_DB_*`), bot (`BOT_TOKEN`, `ALLOWED_TELEGRAM_IDS`, `CONSENT_VERSION`, `RECOVERY_INTERVAL_S`), Karvar (`KARVAR_*`), encryption (`KEYNO_ENC_*`, `MOBILE_ENC_*`, `PRIVACY_HMAC_*`, `ADMIN_DATA_ENC_*`), worker (`WORKER_INTERVAL_S`), and secret-file selector (`HAMOON_SECRETS_FILE`). Secret values were not displayed. Direct Python dependencies include SQLAlchemy/asyncpg/Alembic, Pydantic settings, python-telegram-bot, httpx and cryptography; dev dependencies include pytest, pytest-asyncio, Ruff and respx, with hash-pinned lock files.

External systems: Telegram Bot API, PostgreSQL, and Karvar when explicitly enabled. The project includes Docker Compose and a local SQLite prototype at `data/bot.db`. At inspection time Docker API access was denied by the environment, so active containers and PostgreSQL reachability could not be established. No claim is made about a production database state.

## Test coverage found

Existing unit and integration suites cover normalization, config, crypto, sanitization/logging, state decisions, SQL migrations, worker recovery, Karvar interlock/client behavior, bot handlers/app, admin services/panel, and registration/admin/Telegram database flows. Integration tests require an explicitly configured test database and are opt-in. This migration did not modify or run the Python suite.
