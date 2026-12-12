# Test report

Test command: `npm test` (`node --test`), using only Node's built-in test runner and mocks. No Node package was installed. No tgcloud platform, Telegram, PostgreSQL or Karvar service was contacted.

Coverage in `test/logic.test.js`: Persian/Arabic digit normalization, whitespace/zero trimming and invalid/overlength subscription numbers; Iranian mobile masking; callback allow-list/length; user-flow state transitions; admin/allow-list/blocked access decisions; audit metadata filtering; generic error privacy; and Karvar disabled behavior with a mock transport that must remain unused.

This test suite exercises pure policy helpers. It does **not** prove SDK module resolution, tgcloud database behavior, Telegram API compatibility, migrations, complete admin workflows, encryption, or feature parity. Those require official tgcloud local validation and additional isolated integration tests.

`node --check` passed for `schema.js`, both handlers, and every `lib/*.js` module. SDK calls were cross-checked against the current official Serverless SDK and DB reference. The CLI is declared as the official `@tgcloud/cli` 0.3.0 development dependency; it was not installed or invoked because doing so is unnecessary for the local unit checks and no account/deploy actions are authorized. Platform-level validation is therefore still outstanding.
