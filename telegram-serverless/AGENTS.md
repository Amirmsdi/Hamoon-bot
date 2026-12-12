# Hamoon Telegram Serverless project rules

- This is a separate migration project; never edit the Python implementation from here.
- Read `README.md`, `MIGRATION_REPORT.md`, `DATABASE_MIGRATION.md` and `SECURITY.md` before changes.
- Runtime files are JavaScript modules only under `tgcloud/`. Use only imports from `sdk` / `sdk/db` and relative `.js` modules. No Node APIs, filesystem, packages or direct network APIs in runtime code.
- Telegram updates use one flat handler per update type; DB operations are async.
- `KARVAR_ENABLED` must remain false. Never call submit-key, verify-otp, request an OTP, or test a live integration. Only mock-based tests are allowed.
- Never store or log a subscription number, mobile, OTP, token or credential. Do not reveal full mobile numbers.
- No production migration or deployment commands without separate explicit approval. Do not run `tgcloud login`, `tgcloud push`, or `tgcloud migrate` against any account/database.
- Database relationships are checked in application code because the platform does not support foreign keys.
