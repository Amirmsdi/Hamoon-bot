# Deployment guide — future work only

Deployment is not authorized by this document. Do not run `tgcloud login`, `tgcloud push`, `tgcloud migrate`, or edit BotFather settings until the user separately approves deployment after reviewing a complete, verified candidate.

## Before any future deployment

1. Keep the Python bot operating and take a verified PostgreSQL custom-format dump plus secure config backup. This migration's current backup did not include a PostgreSQL dump because Docker access was unavailable.
2. Complete parity, schema, encrypted data conversion, admin bootstrap, tests and a cutover/rollback rehearsal in isolated environments. Resolve every gap in `MIGRATION_REPORT.md`, `DATABASE_MIGRATION.md`, and `SECURITY.md`.
3. Verify current official Telegram documentation/CLI version and inspect generated diffs. Add the official CLI only as a development dependency if needed. Never place secrets in `package.json`, Git, logs, or test fixtures.
4. Confirm the correct bot and Serverless app with the owner. Prepare an independently reviewed mapping of imported row counts and unique IDs. Keep Karvar disabled.
5. Only after explicit user approval: authenticate with the separate tgcloud CLI access token, inspect offline `status`/`diff`, review the exact code/schema, push code, review the schema diff, then separately approve any database migration. Do not combine deployment with production import.
6. Verify with mocks and a controlled Telegram test account only after explicit approval. Live Karvar requests remain separately prohibited unless separately approved later.

## Rollback

For code, restore the last known tgcloud module set from version control / backup and use the CLI's reviewed sync flow. For data, the SQLite schema migration is not automatically reversible in every case; restore/reconcile into an isolated copy first. Keep PostgreSQL and the Python bot intact as the authoritative rollback until a signed cutover. Never point Python at the tgcloud SQLite database or assume reverse migration exists.
