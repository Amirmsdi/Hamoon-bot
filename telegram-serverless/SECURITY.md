# Security status

## Safety controls

`KARVAR_ENABLED` in `tgcloud/lib/logic.js` is a source-level `false` constant. No runtime module contains a Karvar client or HTTP call path. The registration service returns before repository access when the stage is disabled. A valid key number is processed in memory and discarded. OTP input is deleted from Telegram where possible, format-checked, then discarded; it is never stored, logged, or transmitted. Mock tests assert no adapter/transport call occurs.

Handlers accept private chats, check the active admin or allow-list, and apply blocked-user checks. Callback data is length- and pattern-validated. Audit metadata is whitelisted and excludes sensitive values. Error logs contain fixed labels rather than exception text or user input. Subscription views do not reveal encrypted identifiers.

## Limitations

The Python AES-GCM/HMAC envelope, key rotation, TOTP, password hashing/authentication, admin sessions and encrypted review evidence are not ported. Do not write sensitive fields or enable sensitive admin actions. The presence of BLOB columns in the schema does not mean encryption is implemented. No supported key provisioning or crypto API equivalent was established from the official runtime reference used for this implementation.

Runtime admin console operations are fail-closed behind `ADMIN_CONSOLE_ENABLED = false`. Python requires password/TOTP-backed sessions; linked Telegram admin membership alone is insufficient. Admin record bootstrap and allow-list import require a secure, reviewed procedure. Audit rows are not database-enforced append-only and writes are not transactionally coupled to every state change. Application-level access checks are weaker than PostgreSQL triggers and constraints.

The maintenance schedule is declared disabled. Enable it only after isolated platform tests, reviewed migrations and an explicit deployment approval. The task has no Karvar code and only changes local workflow statuses/overdue review proposals.

## Required before use

1. Establish and independently review supported encryption, key custody/rotation and admin MFA designs for this runtime.
2. Complete secure allow-list/admin bootstrap and migrate records with row-count and ciphertext integrity reconciliation.
3. Run platform validation and tests only against an isolated project/database, with external integrations mocked.
4. Review the exact code/schema/schedule diff before a separate deployment approval.

No production deployment, database migration, BotFather change, live Telegram test or Karvar integration test has taken place.
