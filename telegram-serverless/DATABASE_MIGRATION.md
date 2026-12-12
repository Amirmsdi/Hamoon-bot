# Database migration plan

## Source model

The active source is PostgreSQL schema `hamoon` with revisions 0001–0013. It includes: `users`, `user_sessions`, consent text/catalog and consent history, registration requests, subscriptions, review cases, review proposals/resolutions/evidence, admins/credentials/sessions, audit catalogs/metadata/events, Karvar API call records and worker runs. PostgreSQL sequences/identities and migration metadata are also part of the source state. The backup must include an actual `pg_dump` before migration planning can be finalized; the current environment denied Docker access, so no PostgreSQL dump was obtained.

## Target schema proposal

`tgcloud/schema.js` declares counterparts for `audit_metadata_keys`, `audit_event_types`, `consent_texts`, `users`, `user_sessions`, `registration_requests`, `consents`, `subscriptions`, `review_cases`, `karvar_api_calls`, `worker_runs`, `admins`, `admin_credentials`, `admin_sessions`, `review_resolutions`, `review_evidence`, `audit_events`, and `allowed_users`. It includes SQLite-compatible identity columns, indexes/unique indexes/check constraints, UTC millisecond timestamps, BLOB ciphertext/HMAC placeholders, and JSON columns.

This is a schema draft, not proof of lossless PostgreSQL equivalence. There are no foreign keys, database transactions or trigger-enforced invariants in this model. Some source fields/constraints and PostgreSQL-specific indexes/functions are not represented. The Python schema remains authoritative. The official CLI has not validated or applied this target.

## PostgreSQL features without direct equivalents

- Foreign keys are prohibited by the platform; relationships need transactional application checks and orphan validation.
- PostgreSQL triggers/functions and session-local actor identity cannot be carried across. State transitions, immutable audit behavior, admin separation-of-duty, and sensitive access need explicit code checks, with weaker database enforcement.
- Monthly partitioning, PostgreSQL roles/schema grants, partial/expression indexes and some trigger-backed constraints need redesign. SQLite indexes are supported, but not a substitute for DB-enforced state machines.
- PostgreSQL UUID, timestamptz, JSONB, bytea and xid8 need conversion to text IDs/transaction markers, integer timestamps, JSON and bytes/text. Serverless cannot reproduce PostgreSQL transaction identity or transactionally couple audit and state writes; any target-local worker marker is not a source transaction ID. Preserve original IDs as text during initial import to avoid identity collision.
- AES-GCM/HMAC envelopes are not portable as plaintext. Preserve ciphertext bytes and key version metadata only if the same cryptographic format and key custody are independently reviewed. Never export decrypted key numbers, mobile numbers or TOTP secrets as ordinary CSV.
- Partitioned audit history and any archived partitions must be included in the export and row-count reconciliation.

## Proposed non-production migration sequence

1. Keep Python running against its unchanged PostgreSQL database. Take and verify a timestamped `pg_dump --format=custom` plus globals/role manifest using an approved secure environment; verify with `pg_restore --list` and restore into a new isolated PostgreSQL database.
2. Record a consistent snapshot timestamp, migration head, table counts, min/max IDs/timestamps, unique-key counts, and checksums for every source table. Include `audit_events` partitions and archived data.
3. Design a versioned export manifest. Export data by table in FK dependency order; preserve original IDs, timestamps, enum/status strings, JSON and nulls. Keep sensitive ciphertext/HMAC unchanged. Encrypt transport and intermediate files; never put secrets in repo or logs.
4. Transform only representation: timestamps to Unix seconds, UUIDs to canonical strings, JSONB to JSON, bytea to approved base64/hex with explicit encoding metadata. Use a staging database and documented scripts with deterministic, restartable batches. Do not normalize business values or discard rows.
5. Import users/admins first and then sessions, consent, requests/subscriptions, reviews, credentials/evidence, and audit history. Because there are no FKs, enforce parent existence in the importer and run orphan scans. Keep source IDs in explicit `source_id` columns until reconciled; do not rely on target autoincrement IDs.
6. Validate every table's source/target row counts, IDs, timestamps, status counts, uniqueness, relationship coverage, and ciphertext/HMAC byte equality. Validate audit chronological order and append-only export checksums. Compare every transformed record by deterministic digest.
7. Run the full feature test suite against an isolated tgcloud database using official local runner only after a supported secret/admin bootstrap design is agreed. No production import/migration is authorized here.
8. Rehearse cutover with a write freeze or dual-run protocol that prevents lost registrations and duplicate external side effects. Keep Python as rollback source until parity and counts are signed off. Karvar remains disabled throughout this migration.

## Status

No production or local tgcloud migration was run. No PostgreSQL dump is available. The project has no data exporter/importer, compatible sensitive-data crypto design, or complete verified schema. Data migration is **not ready**; no production data may be discarded, transformed in place or imported on the basis of this draft.
