# Hamoon — Telegram Serverless migration

This is a separate, non-deployed JavaScript migration project. The Python application remains the operational implementation. The JavaScript project is currently a security-focused prototype, not a feature-complete replacement.

## Local checks

```sh
npm test
```

The runtime modules use only the official `sdk` / `sdk/db` imports and relative `.js` imports. There are no runtime npm dependencies. See the migration/security documents before changing the scope.

## Safety status

Karvar calls are hard-disabled in `tgcloud/lib/logic.js`; there is no Karvar client or outbound call path in this build. Valid subscription input is validated in memory, then discarded. No registration request, OTP, subscription, or mobile is created or sent. The database is a target schema and is not deployed or migrated.

## Documents

- `TECHNICAL_INVENTORY.md` — inspection results for the current Python project.
- `ARCHITECTURE.md` — component mapping and update flow.
- `DATABASE_MIGRATION.md` — table mapping, gaps, and staged export/import plan.
- `SECURITY.md` — controls and current limitations.
- `MIGRATION_REPORT.md` — behavioral parity and missing functions.
- `TEST_REPORT.md` — local test coverage and results.
- `DEPLOYMENT_GUIDE.md` — manual, approval-gated future procedure and rollback.
- `../BACKUP_REPORT.md` — current recoverable snapshot.

The official `@tgcloud/cli` 0.3.0 is a development dependency only. Install dependencies locally before using its offline validation commands; the migration work did not install it or authenticate.
