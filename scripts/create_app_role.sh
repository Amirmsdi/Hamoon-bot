#!/usr/bin/env sh
# Creates (or updates) the application's LOGIN database role: NOSUPERUSER, no
# CREATEDB/CREATEROLE/REPLICATION/BYPASSRLS, member of hamoon_runtime (the
# column-level privileges granted by the migrations). Run AFTER the migrations.
#
#   scripts/create_app_role.sh <compose-project> <db-env-file>
#   e.g. scripts/create_app_role.sh hamoon-test .env.testdb
#
# APP_DB_USER (default hamoon_svc) / APP_DB_PASSWORD are read from <db-env-file>.
# If APP_DB_PASSWORD is missing, a random one is generated and appended (file mode
# 600). The password is never printed and never passed on a command line.
set -eu

[ $# -eq 2 ] || { echo "usage: $0 <compose-project> <db-env-file>" >&2; exit 2; }
PROJECT=$1
ENVF=$2
cd "$(dirname "$0")/.."
[ -f "$ENVF" ] || { echo "env file not found: $ENVF" >&2; exit 2; }

if ! grep -q '^APP_DB_PASSWORD=.' "$ENVF"; then
  umask 077
  python3 -I -c 'import secrets; print("APP_DB_PASSWORD=" + secrets.token_urlsafe(32))' >> "$ENVF"
  grep -q '^APP_DB_USER=' "$ENVF" || echo "APP_DB_USER=hamoon_svc" >> "$ENVF"
  chmod 600 "$ENVF"
  echo "generated APP_DB_PASSWORD in $ENVF (value not shown)"
fi
APP_USER=$(sed -n 's/^APP_DB_USER=//p' "$ENVF" | tail -n 1)
APP_USER=${APP_USER:-hamoon_svc}
APP_PW=$(sed -n 's/^APP_DB_PASSWORD=//p' "$ENVF" | tail -n 1)
case "$APP_USER" in *[!a-z0-9_]*|"") echo "APP_DB_USER must match [a-z0-9_]+" >&2; exit 2;; esac
case "$APP_PW" in *[!A-Za-z0-9_-]*) echo "APP_DB_PASSWORD must match [A-Za-z0-9_-]+" >&2; exit 2;; esac
[ ${#APP_PW} -ge 24 ] || { echo "APP_DB_PASSWORD must be at least 24 characters" >&2; exit 2; }

# SQL (with the password) goes through stdin only.
{
  printf '\\set app_user %s\n\\set app_pw %s\n' "$APP_USER" "$APP_PW"
  cat <<'SQL'
\set ON_ERROR_STOP on
SELECT pg_catalog.format('CREATE ROLE %I LOGIN', :'app_user')
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :'app_user') \gexec
SELECT pg_catalog.format('ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT PASSWORD %L',
                         :'app_user', :'app_pw') \gexec
SELECT pg_catalog.format('GRANT hamoon_runtime TO %I', :'app_user') \gexec
SELECT pg_catalog.format('GRANT CONNECT ON DATABASE %I TO %I', pg_catalog.current_database(), :'app_user') \gexec
SELECT 'app role ready: ' || rolname || ' (superuser=' || rolsuper || ')' FROM pg_catalog.pg_roles WHERE rolname = :'app_user';
SQL
} | docker compose -p "$PROJECT" -f docker-compose.yml --env-file "$ENVF" exec -T postgres \
      sh -c 'psql -X -q -At -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
