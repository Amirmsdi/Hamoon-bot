# Architecture and component mapping

| Python component | Responsibility | JavaScript target | Status |
|---|---|---|---|
| `src/hamoon/bot/handlers.py`, `keyboards.py`, `texts.py` | Telegram updates/UI | `tgcloud/handlers/message.js`, `callback_query.js`, `lib/ui.js` | Partial: start/help/cancel/menu/register prompt and input validation |
| `src/hamoon/services/states.py`, `registration.py` | State machine and registration rules | `tgcloud/lib/logic.js`, `store.js`, `schema.js` | Partial: user prompt state only; no request creation or Karvar transition |
| `src/hamoon/repositories/store.py` | PostgreSQL repository | `tgcloud/lib/store.js` | Minimal user/session/audit operations only |
| `src/hamoon/bot/admin_panel.py`, `services/admin.py`, `console.py`, `review.py`, auth/permissions, CLI | Admin UI, RBAC, MFA, audit and two-person resolution | `admins`, `reviewCases`, `reviewResolutions`, `adminAudit` target tables | Not implemented beyond DB-backed admin identification and a restricted notice |
| `src/hamoon/audit/*` | Sanitized append-only audit | `auditEvents`, `lib/store.js` | Basic code-only metadata writes; no equivalent DB-enforced immutability/catalog |
| `src/hamoon/worker/*`, `services/recovery.py` | Recovery/expiry/partition maintenance | `tgcloud/tasks/` and schedules | Not migrated; no scheduled task is enabled |
| `src/hamoon/karvar/*` | API login/submit/verify | No live module | Deliberately absent and disabled |
| `src/hamoon/core/crypto.py` | AES-GCM/HMAC envelopes/key rotation | None yet | Not migrated; sensitive data is not persisted |
| Alembic/PostgreSQL | Schema, triggers and constraints | `tgcloud/schema.js` | Partial target only; additive SQLite model, no FKs/triggers/partitioning |

## Runtime flow

Telegram routes messages and callback queries to one flat handler per update type. The handlers accept only private chats, check the database allow-list or active-admin record, then check blocked status. They use the official SDK for Telegram API calls and async database access. User identifiers and flow state are persisted. When a valid subscription number arrives it is normalized in memory, discarded, and the bot confirms that registration is disabled. No OTP is requested and no external request is made.

The state is deliberately left at `awaiting_keyno` after a valid number so the user can retry when a future separately approved version is ready; `/cancel` resets it. There are no background tasks because the current safe prototype creates no expiring request or review data.

## Platform constraints verified from Telegram docs

Runtime modules are isolated V8 JavaScript. Only `sdk` and relative `.js` modules resolve; no filesystem, npm packages, Node APIs or arbitrary network calls. `sdk/db` provides SQLite-backed Drizzle-like operations, typed columns, indexes and async queries. There are no foreign keys. Telegram API and HTTP use SDK methods. Tasks are at-most-once and have no automatic retry; cron schedules are UTC and declared in `tgcloud.jsonc`. These differ materially from Python's always-on polling, PostgreSQL triggers and recovery worker.

Official references: [Telegram Serverless overview, project conventions and runtime model](https://core.telegram.org/bots/serverless/), [database DSL and migration limits](https://core.telegram.org/bots/serverless/#the-database), [SDK and supported HTTP](https://core.telegram.org/bots/serverless/#the-sdk).
