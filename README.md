# Hamoon Telegram Bot

Hamoon is a Persian-language Telegram bot for gas subscription registration and operator review. The active implementation is Python 3.12, PostgreSQL, and Docker Compose. A separate experimental JavaScript project for Telegram Serverless lives under `telegram-serverless/`; it is not a replacement and is not ready for deployment.

## Features

- Telegram user onboarding, subscription registration flow, help, status and local cancellation.
- Consent capture, duplicate-request protection, encrypted subscription/mobile values and audit history.
- Admin console with role-based access, MFA support, review proposals and two-person resolution.
- Background recovery and expiry jobs.
- Karvar integration guarded by a fail-closed feature switch. Business calls are disabled by default; enabling them can submit an actual SMS request and requires a separately approved operational change.

## Architecture

The active code is layered: `src/hamoon/core` handles configuration, cryptography and normalization; repositories use parameterized SQL; services enforce business rules and state transitions; Telegram handlers and the admin panel provide the user interfaces. PostgreSQL migrations are under `migrations/versions/`. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```text
src/hamoon/        Active Python application
  bot/             Telegram user and admin UI
  services/        Registration, state, review and admin rules
  repositories/    Database access
  audit/           Audit sanitization and writes
  karvar/          Guarded external API client
  worker/          Recovery and scheduled maintenance
migrations/        PostgreSQL schema history
telegram-serverless/  Experimental, separate JavaScript migration
```

## Requirements

- Python 3.12
- PostgreSQL 17 (or Docker Compose for local development)
- Docker Compose v2 for the container workflow

## Local development

1. Create a private environment file from the sanitized template and replace placeholders with development-only values:

   ```sh
   cp .env.example .env.dev
   ```

   Keep actual `.env*` files out of Git. Do not reuse production credentials for development.

2. Start the local PostgreSQL service, published on localhost only:

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.dev.yml --env-file .env.dev up -d postgres
   ```

3. Install Python dependencies in a virtual environment:

   ```sh
   python3.12 -m venv .venv
   . .venv/bin/activate
   pip install -r requirements-dev.lock
   pip install --no-deps -e .
   ```

4. Apply migrations only to the local development database:

   ```sh
   docker compose --env-file .env.dev --profile tools run --rm migrate
   ```

5. Run unit tests:

   ```sh
   pytest
   ```

Integration tests are opt-in and require a disposable test database configured separately. Never point them at production.

To run the bot locally, create a private `.env.local` with the required development Telegram and encryption settings, then use the Compose `bot` profile. The allow-list is required. Leave `KARVAR_ENABLED_CALLS` empty; no real Karvar request is needed for ordinary unit testing.

## Configuration

Copy `.env.example` to an ignored local file and consult its comments for the supported variables. It contains placeholders, not credentials. The main groups are:

- `DB_*` and `APP_DB_*`: PostgreSQL connections and least-privilege app role.
- `BOT_TOKEN`, `ALLOWED_TELEGRAM_IDS`, `CONSENT_VERSION`: bot access and consent configuration.
- `KEYNO_ENC_*`, `MOBILE_ENC_*`, `PRIVACY_HMAC_*`, `ADMIN_DATA_ENC_*`: independent key rings.
- `KARVAR_*`: external API settings. Keep `KARVAR_ENABLED_CALLS` empty unless an independently approved live operation is intended.
- `WORKER_INTERVAL_S`, `RECOVERY_INTERVAL_S`: background maintenance.

Never commit actual environment files, private keys, local databases, backups, logs, or personal data.

## Migrations and Docker

The Compose stack separates PostgreSQL, migration, bot and worker services. Apply Alembic migrations explicitly to the intended non-production database before starting application services. Review [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and the migration files before any schema change. Production operations require a verified database backup and a separately reviewed deployment plan.

## Tests

The default `pytest` command runs unit tests. Database integration tests are marked `integration` and intentionally excluded by default; run them only against an isolated test database. Tests mock external calls and block live Karvar DNS access.

The experimental Serverless project has its own tests:

```sh
cd telegram-serverless
npm test
```

It currently implements only a subset of the Python bot. Its registration input is discarded while Karvar is disabled; it must not be deployed as a replacement.

## Security

- Do not commit credentials, private configuration, databases, backups, logs, or user-generated files.
- Bot tokens and personal data must not appear in logs.
- OTPs are not stored; the Karvar client has no automatic business-call retries.
- Admin and sensitive registration operations depend on database constraints and audit controls; preserve these protections when changing the system.
- Review [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and the Serverless project's [security notes](telegram-serverless/SECURITY.md) before changing integrations.

## Deployment

Production deployment is intentionally not automated by this repository. Before deployment, verify the target environment, backup and restore plan, migrations, secrets handling, allow-list/admin bootstrap, and Karvar interlock. Never run production migrations or enable Karvar business calls without a separate operational approval.
