#!/usr/bin/env bash
# Verifies an encrypted Hamoon database backup by restoring it into a THROWAWAY,
# isolated PostgreSQL (no network, data in memory only), then destroys it.
# Never touches the live database.
#
#   scripts/restore_verify.sh <hamoon_app-<UTC>.dump.gpg>
#
# Needs the recipient's private key (gpg asks for its passphrase). Prints only
# structural counts and digests — never row contents or secrets.
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <dump.gpg>" >&2; exit 2; }
FILE=$1
[ -f "$FILE" ] || { echo "not found: $FILE" >&2; exit 2; }
SUMS="$(dirname "$FILE")/SHA256SUMS-$(basename "$FILE" | sed -E 's/.*-([0-9TZ]+)\.dump\.gpg$/\1/')"
if [ -f "$SUMS" ]; then
  ( cd "$(dirname "$FILE")" && grep " $(basename "$FILE")\$" "$(basename "$SUMS")" | sha256sum -c --quiet - ) \
    && echo "checksum: OK" || { echo "checksum MISMATCH" >&2; exit 1; }
fi

IMAGE="postgres:17.11-bookworm@sha256:665dc7b37ac52a17e298511414c21d23ffa4e6a6ef6225b3e5d59c7afb35e994"
NAME="hamoon_restore_verify_$$"
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
PW=$(python3 -I -c "import secrets; print(secrets.token_urlsafe(24))")
docker run -d --name "$NAME" --network none --tmpfs /var/lib/postgresql/data:rw,size=1g \
  -e POSTGRES_USER=restore -e POSTGRES_DB=restore_check -e POSTGRES_PASSWORD="$PW" "$IMAGE" >/dev/null
unset PW
for _ in $(seq 1 60); do docker exec "$NAME" pg_isready -q -U restore -d restore_check 2>/dev/null && break; sleep 1; done
docker exec "$NAME" psql -X -q -U restore -d restore_check -c "CREATE ROLE hamoon_runtime NOLOGIN"

gpg --decrypt -- "$FILE" | docker exec -i "$NAME" pg_restore -U restore -d restore_check --no-owner --exit-on-error
echo "restore: OK (isolated, in-memory)"
docker exec -i "$NAME" psql -X -At -U restore -d restore_check <<'SQL'
SELECT 'revision=' || version_num FROM public.alembic_version;
SELECT 'tables=' || count(*) FROM information_schema.tables WHERE table_schema = 'hamoon';
SELECT 'triggers=' || count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
 WHERE c.relnamespace = 'hamoon'::regnamespace AND NOT t.tgisinternal;
SELECT 'admins=' || count(*) FROM hamoon.admins;
SELECT 'users=' || count(*) || ' requests=' || (SELECT count(*) FROM hamoon.registration_requests)
       || ' subscriptions=' || (SELECT count(*) FROM hamoon.subscriptions)
       || ' audit=' || (SELECT count(*) FROM hamoon.audit_events) FROM hamoon.users;
SQL
echo "throwaway database destroyed on exit"
