# Migration report

## Scope and state

A separate JavaScript project was created at `telegram-serverless/`. The Python implementation was not edited by this migration work. This is a conservative prototype, not feature parity or production-ready software. No tgcloud login, deployment, migration, Telegram live test or Karvar request was performed.

## Implemented

- Official tgcloud module layout, project config, package scripts and agent guidance.
- `/start`, `/help`, `/cancel`; private-message handling; main menu callbacks for register/help/subscriptions/admin home.
- Database-backed user and prompt state, allow-list/admin gate, blocked-user gate, and basic sanitized audit records.
- Subscription-number normalization matching the Python rules (digit scripts, whitespace, zero trim, digits only, 20 digit cap).
- Fail-closed registration prompt: input is not persisted; users get a disabled notice. No actual request is created.
- Minimal target schema for identity, sessions, allow-list, subscriptions, consent, request, review and audit concepts.
- Unit tests for pure logic and the disabled Karvar path.

## Not migrated yet

The key registration/OTP flow, mobile lookup and display (including production-grade encrypted storage), subscription listing/decryption, consent history, request reservation/duplicate protection, Karvar auth/submit/verify, retry/unknown-outcome recovery, review decisions, sensitive-data reveal, full admin CRUD/RBAC/MFA/TOTP, admin CLI, admin dashboards/audit browser, worker jobs, media help image, and all production schema invariants remain in Python only. Database seed/import tooling has not been built. `tgcloud/schema.js` is a reviewed target proposal, not a data migration or applied schema.

No behavior was silently claimed to be equivalent. This implementation changes the valid-number response to a disabled notice because Karvar is prohibited during this migration. It omits Python's consent UI and help image. It preserves local prompt/cancel behavior only.

## Operational decision

Keep Python as the active bot. Do not route users to this project until data transformation, complete parity, review of security controls, official CLI validation and explicit deployment approval are complete.
