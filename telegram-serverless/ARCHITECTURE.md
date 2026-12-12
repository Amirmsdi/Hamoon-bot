# Architecture and component mapping

| Python component | JavaScript target | Port status |
|---|---|---|
| `bot/handlers.py`, `keyboards.py`, `texts.py` | `tgcloud/handlers/message.js`, `callback_query.js`, `lib/ui.js` | `/start`, `/help`, `/cancel`, menu, registration prompt, help text, subscription view and disabled input response are present; image media upload is not migrated |
| `services/registration.py`, `states.py`, `decisions.py` | `lib/registration.js`, `lib/logic.js`, `lib/store.js` | Normalization, consent lookup, user session state, cancellation, access confirmation and pure outcome decisions are present. Request creation and OTP verification remain hard-disabled with Karvar |
| `repositories/store.py` | `lib/store.js`, `schema.js` | Async SDK persistence and guarded request state updates are modeled. SQL transactions, FKs, triggers and database-enforced actor identity are unavailable |
| `bot/admin_panel.py`, `services/admin.py`, console/RBAC | `lib/admin.js`, `lib/adminPolicy.js`, schema admin tables | Entry point only; all runtime admin console actions are disabled until secure login/MFA is ported. Pure RBAC policy is modeled/tested |
| `audit/*` | `auditEvents`, `lib/store.js` | Whitelisted metadata and core events exist. Append-only DB enforcement, full catalog validation and atomic transaction coupling are not equivalent |
| `worker/*`, `services/recovery.py`, review expiry | `tasks/maintenance.js`, disabled schedule in `tgcloud.jsonc` | Local stale/expiry transitions and review proposal expiry are implemented. Schedule is disabled pending isolated platform validation; PostgreSQL partitions are unsupported |
| `karvar/*` | No runtime client | Deliberately absent. `KARVAR_ENABLED` is an immutable false constant |
| `core/crypto.py` | No compatible crypto layer | Not ported; sensitive writes/reveals and decisions requiring TOTP remain closed |
| Alembic/PostgreSQL migrations | `tgcloud/schema.js` | Broad table/index shape is declared. This is not a lossless import or applied migration |

## Update flow

Telegram routes private messages and callback queries to the matching flat handler. Handlers check active-admin or allow-list membership and the blocked-user status, refresh/create the user row, then call shared services and the SDK. Registration opens the existing inline-consent prompt and stores session state. A valid subscription number is normalized in memory; the immutable Karvar gate returns before the repository is called, so there is no request row, OTP, mobile lookup, or outbound integration request.

The consent copy is selected from the active `registration` text at version `inline-1`. `/cancel` resets a local key-entry state or applies the state-machine decision for a request. Callbacks are allow-listed and request IDs are validated before use. Subscriptions are listed without decrypting identifiers because compatible cryptography is not available.

Admin data views and operations are fail-closed behind `ADMIN_CONSOLE_ENABLED = false`. The Python panel requires password/TOTP-backed sessions; active Telegram admin membership alone is not sufficient. Until a compatible secure authentication flow is available, clicking admin callbacks returns an unavailable notice and pending admin text is not processed. Pure RBAC policy helpers are tested, but do not grant runtime access.

## Background task

`tasks/maintenance.js` only reclassifies stale in-flight and expired local requests and expires overdue review proposals. It never calls Karvar. The UTC schedule is declared but disabled until the project has been validated against an isolated tgcloud database. The Python worker's PostgreSQL partition maintenance has no direct target equivalent.

## Platform constraints verified

The official runtime is an isolated V8 module environment. Only `sdk` / its submodules and relative `.js` project imports resolve; Node APIs, filesystem, third-party runtime packages and arbitrary network access are unavailable. The built-in database is SQLite-backed and accessed asynchronously through `sdk/db`; foreign keys are unsupported. Tasks are at-most-once without automatic retries. Schedules use UTC cron and are part of the full project config set. See the [official Telegram Serverless documentation](https://core.telegram.org/bots/serverless/).

## Material differences

This version intentionally does not create actual registration requests because their safe implementation requires compatible AES-GCM/HMAC key handling and would lead toward prohibited Karvar side effects. Python's key-number/mobile decryption, TOTP admin authentication, evidence/review resolution, and encrypted audit metadata are unavailable here. Preserve Python as the active implementation.
