# Hamoon — Telegram Serverless JavaScript edition

This is a separate evaluation project at `telegram-serverless/`. The Python bot remains the operational implementation. This JavaScript edition is a compatibility prototype; it is not production-ready or full feature parity.

## Local checks

```sh
npm test
```

Runtime modules use only the official `sdk` / `sdk/db` imports and relative `.js` imports. There are no runtime npm dependencies. No official CLI login, push, or migration has been run.

## Safety and limitations

Karvar calls are hard-disabled in `tgcloud/lib/logic.js`; there is no Karvar client or HTTP path. A valid subscription number is validated in memory then discarded. No registration request, OTP, mobile lookup, or subscription is created or sent. OTP input is not persisted or logged. Sensitive decryption/reveal, all admin console operations, and MFA/two-person review are disabled because compatible supported cryptography and authentication have not been established.

The target schema is not applied and no production data was imported. See the migration, architecture, database, security, test, and deployment reports for parity gaps. Keep the Python implementation operational.

## Documents

- `TECHNICAL_INVENTORY.md` — Python project inspection.
- `ARCHITECTURE.md` — implementation map and runtime flow.
- `DATABASE_MIGRATION.md` — target mapping, compatibility limits and migration plan.
- `SECURITY.md` — controls and unresolved security requirements.
- `MIGRATION_REPORT.md` — implemented and unavailable behavior.
- `TEST_REPORT.md` — local test coverage/results and limits.
- `DEPLOYMENT_GUIDE.md` — manual procedure for a separately approved future deployment.
- `TELEGRAM_RUN_FLOW.md` — ordered setup and incoming Telegram update behavior.
- `../BACKUP_REPORT.md` — earlier backup status.
