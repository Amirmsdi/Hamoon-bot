#!/usr/bin/env bash
# Encrypted backup of the Hamoon application database and its secrets.
#
#   scripts/backup.sh <gpg-recipient> [backup-dir]
#
# Writes to <backup-dir> (default ~/hamoon-backups, mode 700, outside the repo):
#   hamoon_app-<UTC>.dump.gpg     pg_dump -Fc of the app database, encrypted to the recipient
#   hamoon_secrets-<UTC>.tar.gpg  .env.local + .env.ci (bot token, Karvar login, ENCRYPTION KEY
#                                 RINGS, DB passwords), encrypted to the recipient
#   SHA256SUMS-<UTC>              checksums of the two encrypted files
#
# * Public-key encryption (GnuPG): backups need no passphrase; restoring needs the
#   recipient's PRIVATE key, which must be kept offline (never on this server).
# * Nothing is ever written to disk unencrypted; no secret is printed.
# * The database dump is useless without the key rings (encrypted columns) and the key
#   rings are the most sensitive part: keep a copy of the secrets file in a second,
#   separate place (e.g. offline USB / password manager).
#
# Environment: HAMOON_PROJECT (default hamoon_ci), HAMOON_DB (default hamoon_app).
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: $0 <gpg-recipient> [backup-dir]" >&2; exit 2; }
RCPT=$1
DIR=${2:-$HOME/hamoon-backups}
PROJECT=${HAMOON_PROJECT:-hamoon_ci}
DB=${HAMOON_DB:-hamoon_app}
PG="${PROJECT}-postgres-1"
cd "$(dirname "$0")/.."

case "$DB" in *[!a-z0-9_]*|"") echo "invalid database name" >&2; exit 2;; esac
gpg --batch --list-keys -- "$RCPT" >/dev/null 2>&1 || { echo "public key for recipient not found in gpg" >&2; exit 2; }
if gpg --batch --list-secret-keys -- "$RCPT" >/dev/null 2>&1; then
  echo "WARNING: the PRIVATE key of this recipient is on this machine; keep it offline in production" >&2
fi
for f in .env.local .env.ci; do [ -f "$f" ] || { echo "missing $f" >&2; exit 2; }; done
[ "$(docker inspect -f '{{.State.Running}}' "$PG" 2>/dev/null)" = "true" ] || { echo "container $PG not running" >&2; exit 2; }
case "$(realpath -m "$DIR")" in "$(realpath .)"*) echo "backup dir must be outside the repository" >&2; exit 2;; esac

umask 077
mkdir -p "$DIR"
chmod 700 "$DIR"
TS=$(date -u +%Y%m%dT%H%M%SZ)
GPG=(gpg --batch --yes --trust-model always --encrypt --recipient "$RCPT")

DUMP="$DIR/${DB}-$TS.dump.gpg"
SECRETS="$DIR/hamoon_secrets-$TS.tar.gpg"
trap 'rm -f "$DUMP.partial" "$SECRETS.partial"' EXIT

docker exec "$PG" sh -c "pg_dump -Fc -U \"\$POSTGRES_USER\" -d $DB" | "${GPG[@]}" --output "$DUMP.partial"
tar -cf - .env.local .env.ci | "${GPG[@]}" --output "$SECRETS.partial"
mv "$DUMP.partial" "$DUMP"
mv "$SECRETS.partial" "$SECRETS"
( cd "$DIR" && sha256sum "$(basename "$DUMP")" "$(basename "$SECRETS")" > "SHA256SUMS-$TS" )
chmod 600 "$DUMP" "$SECRETS" "$DIR/SHA256SUMS-$TS"
echo "backup written to $DIR: $(basename "$DUMP"), $(basename "$SECRETS"), SHA256SUMS-$TS"
