# Migration report

## Scope and state

A separate JavaScript project is at `telegram-serverless/`. The Python implementation remains the operational source and has not been edited in this migration. This is a substantial compatibility prototype, not complete feature parity or production-ready software. No tgcloud login, deployment, database migration, live Telegram test, or Karvar request was performed.

## Implemented

- Official tgcloud module layout, package metadata, project rules and UTC maintenance schedule (declared disabled).
- Private-chat `/start`, `/help`, `/cancel`, menus and callbacks for registration, help, subscriptions and administration.
- Database-backed user/session access flow, allow-list/admin checks, block checks, start counts and filtered audit events.
- Python-compatible Persian/Arabic digit normalization, whitespace removal, leading-zero trimming, digit-only validation and 20-digit maximum for subscription numbers; Iranian mobile normalization/masking helper; OTP format validation without persistence.
- Inline consent lookup/version display, active-request guard, access confirmation, cancellation and pure state/recovery decisions.
- Broad target schema for source user/session, consent, request, subscription, admin, review, audit, Karvar-call and worker-run data.
- Maintenance task logic. Admin UI entry is present, but every admin console operation is fail-closed behind `ADMIN_CONSOLE_ENABLED = false`; no admin data is exposed or mutated until password/TOTP-backed sessions are ported.
- Mock-based tests, including proof the disabled registration and OTP services do not call their repository adapter.

## Deliberately unavailable

Karvar remains disabled and there is no client or transport. A valid subscription number is discarded after validation; no request row is created. No OTP is requested, stored, logged or sent. The code cannot decrypt and reveal migrated key numbers/mobile values. Admin TOTP/password login, secure secret bootstrap, evidence encryption, review proposal and two-person resolution are disabled. The help image was not migrated. PostgreSQL audit partition maintenance cannot be reproduced on this platform.

These gaps are security-driven: official runtime documentation does not establish a supported crypto/key provisioning interface equivalent to Python's AES-GCM/HMAC/TOTP design. Do not claim operational parity or import sensitive records into these fields until an independently reviewed compatible design exists.

## Database and operations

`tgcloud/schema.js` is a reviewed target model only. It has not been run through the official CLI or applied. SQLite table shapes cannot reproduce PostgreSQL transactions, foreign keys, triggers, roles, identity semantics, and partitioned audit retention. There is no importer/exporter and no production PostgreSQL dump available in the prior backup. Data migration is not ready.

Keep Python connected to its current database. Do not redirect traffic, import data, or deploy this candidate until platform validation, secret handling, migration reconciliation, full behavior tests, and an explicit deployment decision are complete.
