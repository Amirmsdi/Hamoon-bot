# What happens when the JavaScript bot runs

This describes the current code in `tgcloud/`. It does not claim that the project has been deployed or that its schema/data have been initialized.

## Before Telegram can deliver updates

1. Install Node.js 18+ and project development dependencies (`npm install`); no third-party package is used by runtime modules.
2. A bot owner must enable Telegram Serverless for the intended bot through BotFather and link this project with the official tgcloud CLI. This project has not been linked or deployed.
3. Review the CLI `status` and `diff`. The current `tgcloud.jsonc` declares a one-minute UTC maintenance schedule but keeps it disabled.
4. Review/apply the tgcloud schema separately from code deployment. The runtime also needs a reviewed `allowed_users` seed and the active `registration` consent text version `inline-1`. No import/seed tool is included, so those rows must not be guessed or copied with secrets.
5. Do not have the Python polling bot and this bot process the same Telegram bot token concurrently. Before any separately approved cutover, stop the Python poller and rehearse rollback. Keep its source and PostgreSQL database intact.

The official platform separates code `push` from schema `migrate`; neither was run. See the [official Serverless guide](https://core.telegram.org/bots/serverless/).

## Incoming message, in order

1. `handlers/message.js` ignores non-private chats and messages without a Telegram user ID.
2. It checks whether the sender is an active admin. Otherwise it checks the database allow-list. A sender outside both is audited as denied and receives the internal-testing access message.
3. It creates/refreshes the Telegram user and ensures a session exists. Non-admin users marked blocked are audited and receive the blocked-access message. As in Python, active admins are exempt from the blocked-user gate.
4. If the sender is an admin with a pending admin input, the secure admin feature gate is checked. In this build it is off; admin text is not processed as an admin action.
5. Commands:
   - `/start`: increments the start count, writes first-start/restart audit, sends the new/returning greeting and menu, then a resume hint for a saved registration state.
   - `/help`: sends the help text and a menu button.
   - `/cancel`: locally resets the key-number entry state or applies the request state decision. It never cancels anything at Karvar. With no cancellable state it returns the main greeting; concurrent state changes return a busy response.
   - Other commands: send the unknown-operation message and menu.
6. Non-text messages receive the unsupported-message response and do not advance registration state.
7. In `awaiting_keyno` state, messages older than five minutes are rejected for safety. Other input is normalized: Persian/Arabic digits become ASCII, whitespace is removed, leading zeroes are trimmed, and only 1–20 digits are accepted. Invalid input gets the validation message. A valid number is then discarded in memory and receives the stage-disabled message plus a cancel button. The session remains at `awaiting_keyno`; no request row, mobile lookup, OTP, audit value, or network call is created.
8. In `awaiting_otp` state (reachable only from pre-existing/imported state; this JS version cannot create that state through a new registration), the incoming Telegram message is deleted on a best-effort basis, stale input is rejected, and OTP format is checked. Even a valid OTP is discarded and the service returns stage-disabled before database or network access. No OTP is sent to Karvar.
9. Other text receives the returning greeting and menu. Handler failures log a fixed, non-sensitive label and return a generic error.

## Callback button, in order

1. `handlers/callback_query.js` accepts private-chat callbacks only, validates the callback string and acknowledges valid callbacks.
2. It repeats the admin/allow-list and blocked-user checks, then creates/refreshes the user row.
3. `menu` displays the main menu; `help` displays help; `keyno_help` sends text only. Python's sample bill image is not included in this runtime.
4. `reg` looks up the active consent text `registration / inline-1`. If missing, the user sees “registration temporarily unavailable.” If present and there is no active request, it records the local `awaiting_keyno` session and displays the consent copy with the number prompt. This prompt's inline consent display is more explicit than the current Python callback handler, which retrieves but does not render the consent body.
5. `cancel` uses the same local-only behavior as `/cancel`. Legacy consent callbacks do not accept or decline anything. Access-confirmation callbacks validate the request UUID and current state; because this build does not create a request, a fresh flow cannot reach that step.
6. `subs` lists visible (`listed`) subscriptions and safe status labels for held requests. It does not decrypt or reveal subscription numbers. If there are no listed records, it says there are no verified subscriptions.
7. `adm:*` callbacks show an unavailable notice. `ADMIN_CONSOLE_ENABLED` is hard-coded false because password/TOTP-backed sessions were not ported. No admin data read or admin state change runs.

## Scheduled task

If a separately reviewed deployment enables the schedule, `tasks/maintenance.js` runs every minute in UTC. It checks stale in-flight requests (Python defaults: 30-second timeout plus two-minute grace), 30-minute pre-submit consent inactivity, request expiry, and overdue review proposals. It only changes local states, updates worker/audit rows, never retries a request, and contains no Karvar client. The tgcloud task model is at-most-once; unlike the Python long-running worker it has no automatic retry. Audit partition maintenance is not reproduced.

## Current limitations before actual use

- No tgcloud project has been linked; code has not been pushed and schema has not been migrated or validated by the CLI.
- There is no allow-list/admin/consent seed or Python-to-SQLite importer. Without the allow-list row users are denied; without active `inline-1` consent registration cannot start.
- New registration requests/subscriptions and Karvar interactions are intentionally absent. Python crypto/key rotation, sensitive reveals, secure admin login/MFA and review decisions remain unavailable.
- Data transitions are not transactionally coupled to audit writes as in PostgreSQL. Rehearse concurrency and database behavior on an isolated tgcloud project before any cutover.

This is an evaluation build. Keep the Python bot operational until all listed gaps are resolved and a separate deployment/cutover approval is given.
