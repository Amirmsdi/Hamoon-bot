# Deployment guide — future work only

Deployment is not authorized by this guide. Do not run `tgcloud login`, `tgcloud push`, `tgcloud migrate`, or edit BotFather settings until the user separately approves deployment after reviewing a complete candidate.

## Preconditions

1. Keep Python operating against its existing PostgreSQL database and retain a verified backup. No database dump/import was performed as part of this JavaScript project.
2. Resolve the cryptography, key custody, admin MFA, secure bootstrap, PostgreSQL-to-SQLite data mapping, transaction and parity gaps in the migration/security/database reports.
3. Install and use the official CLI only after preparation; verify its current docs and CLI version. First validate against an isolated bot/project and empty disposable database, never the operational bot/database.
4. Inspect the target bot's deployed modules and schedule set. `tgcloud.jsonc` declares the complete schedule set and its maintenance schedule is disabled; project pushes manage schedules as a full set.
5. Review and separately approve any data-export/import protocol, deploy, and schema migration. Keep Karvar disabled.

## Manual procedure after explicit approval

- Confirm the correct bot/app and isolated target with the owner.
- Authenticate with the separate tgcloud CLI token, then inspect offline `status` and `diff` before any push.
- Push code only after reviewing the exact module and schedule diff. Review the schema separately and run `migrate` only against the approved isolated database.
- Exercise local/platform tests with mock integrations. Never use live Karvar endpoints; no real OTP or registration request is part of this migration.
- Do not redirect users or disable Python until imports, behavior, security review, data counts, rollback rehearsal and a separate cutover approval are complete.

## Rollback

Keep Python and PostgreSQL authoritative during evaluation. Restore JavaScript modules from version control only through a separately reviewed tgcloud sync; restore SQLite data from a verified isolated backup because schema migrations may not be reversible. Never point Python at the tgcloud database or assume reverse migration exists.
