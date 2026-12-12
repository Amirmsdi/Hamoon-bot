# Security status

## Hard safety rules in this migration

`KARVAR_ENABLED` is a source-level constant set to `false`. There is no Karvar adapter, base URL, secret, or fetch path in runtime modules. No submit-key, verify-otp, login, SMS, OTP or registration request was sent. Subscription input is checked in memory then discarded. Tests use a mock transport sentinel and assert the disabled gate prevents calling it. Do not add a configuration override during this migration.

The JS code does not log user messages, callback payloads, exception text, tokens or personal data. Errors returned to users are generic. Audit metadata is whitelisted to short categorical codes. Mobile masking helper accepts a valid Iranian mobile and reveals only the first three and last two digits; the current handler never receives or stores mobiles. Callback values are constrained and sensitive admin callbacks are not implemented.

## Important gaps

The existing Python cryptographic envelope and key rotation system is not migrated. The target schema's ciphertext fields do not by themselves provide encryption. Do not persist subscription numbers, mobiles, OTPs, TOTP secrets, credentials or review evidence until an approved Web Crypto-based envelope and key provisioning design is tested. Tgcloud runtime documentation supports SDK modules and V8 but this prototype does not assume Node crypto or filesystem access.

Allow-list/admin records need a reviewed secure bootstrap/import. A deployment with empty or incorrect access rows may reject all users; permissive seeding would expose the bot. Basic admin table membership is not equivalent to Python RBAC, MFA, two-person approval or DB-enforced role controls. The current schema lacks the source database's append-only triggers and constraints; the basic audit writer is not tamper-proof.

No production deployment, database migration, BotFather change, live Telegram test or Karvar integration test has taken place. Maintain Python operationally until these gaps are addressed and a separate approval is given.
