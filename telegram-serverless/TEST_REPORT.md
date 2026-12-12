# Test report

Command: `npm test` (Node's built-in test runner, no third-party test runtime). Result: passed (15 tests). Tests cover Persian/Arabic digit normalization, key-number and mobile validation/masking, callback validation, workflow transitions, role/access policy, audit metadata filtering, generic error privacy, and mocked registration/OTP service paths proving the Karvar-disabled guard returns before repository access. The handler/task modules are syntax-checked, but cannot be executed under plain Node because `sdk` is a platform-provided module. The mocked transport sentinel is never called.

Syntax checks are run separately on every JavaScript file. No Telegram API, tgcloud account/database, PostgreSQL service, or Karvar endpoint was contacted. No production migration or deployment command was run.

These are local pure-policy and adapter-mock tests. They do not prove official SDK module resolution, tgcloud database migration behavior, Telegram API compatibility, concurrency behavior, cryptography, secure admin login, data import, or complete feature parity. The official tgcloud CLI is declared but was not invoked; full platform validation remains pending in an isolated project after credentials and environment are separately prepared.
