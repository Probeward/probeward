#!/bin/sh
# Restore a backup made by backup.sh onto this installation, replacing its database, vault key and
# template directory.
#
# Usage: ./restore.sh --yes [--key FILE] BACKUP_DIR
#
# Run it on a freshly installed stack (./install.sh), from the same directory. It stops Probeward
# and Caddy, drops the probeward database, restores the dump, installs the vault key, replaces the
# template directory with BACKUP_DIR/templates.tar (a backup without that file leaves the
# directory as it is) and starts everything again. It destroys what is in the installation now,
# so it insists on --yes.
#
#   --key FILE   take the vault key from FILE instead of BACKUP_DIR/vault.key (for a backup made
#                with --without-key)
#
# It does not restore .env or the Caddyfile: the new host has its own addresses and password.
# BACKUP_DIR/deploy.env is there to read from.
set -eu

cd "$(dirname "$0")"

yes=0
keyfile=""
backup=""

while [ $# -gt 0 ]; do
    case "$1" in
        --yes) yes=1; shift ;;
        --key) [ $# -ge 2 ] || { echo "--key needs a value" >&2; exit 2; }; keyfile=$2; shift 2 ;;
        --help|-h) sed -n '2,17p' "$(basename "$0")" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) echo "unknown option: $1" >&2; exit 2 ;;
        *) [ -z "$backup" ] || { echo "only one backup directory" >&2; exit 2; }; backup=$1; shift ;;
    esac
done

[ -n "$backup" ] || { echo "usage: ./restore.sh --yes [--key FILE] BACKUP_DIR" >&2; exit 2; }
[ -d "$backup" ] || { echo "error: $backup is not a directory" >&2; exit 1; }
[ -r "$backup/database.dump" ] || { echo "error: $backup/database.dump not found" >&2; exit 1; }
[ -r .env ] || { echo "error: .env not found; run ./install.sh first" >&2; exit 1; }
[ "$yes" = 1 ] || { echo "error: this replaces the current database and vault key; pass --yes to go on" >&2; exit 1; }

if [ -z "$keyfile" ]; then
    keyfile="$backup/vault.key"
fi
[ -r "$keyfile" ] || { echo "error: vault key $keyfile not found; use --key FILE" >&2; exit 1; }
size=$(wc -c < "$keyfile" | tr -d ' ')
[ "$size" = 32 ] || { echo "error: $keyfile has $size bytes, a vault key has exactly 32" >&2; exit 1; }

if [ -r "$backup/SHA256SUMS" ]; then
    echo "Checking the backup's checksums..."
    ( cd "$backup" && sha256sum --check --quiet SHA256SUMS ) || {
        echo "error: the backup does not match its checksums" >&2
        exit 1
    }
fi

echo "Stopping Probeward and Caddy..."
docker compose stop caddy probeward
docker compose up -d --wait postgres

echo "Replacing the database..."
docker compose exec -T postgres psql -U probeward -d postgres -v ON_ERROR_STOP=1 \
    -c "DROP DATABASE IF EXISTS probeward WITH (FORCE)" \
    -c "CREATE DATABASE probeward OWNER probeward"
docker compose exec -T postgres pg_restore -U probeward -d probeward \
    --no-owner --exit-on-error < "$backup/database.dump"

echo "Installing the vault key..."
# A one-off container as root writes the key into the volume with the owner and mode the server
# demands. The key goes in over standard input, never on a command line.
docker compose run --rm -T --no-deps --user root --entrypoint sh probeward -c \
    'umask 077 && cat > /var/lib/probeward/vault/vault.key \
     && chown probeward:probeward /var/lib/probeward/vault/vault.key \
     && chmod 600 /var/lib/probeward/vault/vault.key' < "$keyfile"

if [ -r "$backup/templates.tar" ]; then
    echo "Replacing the template directory..."
    # Extracted without the archive's owners, then handed to the service user, so a file in it
    # cannot come out owned by anyone else.
    docker compose run --rm -T --no-deps --user root --entrypoint sh probeward -c \
        'find /var/lib/probeward/templates -mindepth 1 -delete \
         && tar -xf - -o -C /var/lib/probeward/templates \
         && chown -R probeward:probeward /var/lib/probeward/templates' < "$backup/templates.tar"
else
    echo "The backup has no templates.tar; the template directory is left as it is."
fi

echo "Starting the stack..."
if ! docker compose up -d --wait --wait-timeout 240; then
    echo "error: the stack did not become healthy. Look at: docker compose logs --tail 100 probeward" >&2
    exit 1
fi
echo "Restore finished. Sign in with a user from the backup."
