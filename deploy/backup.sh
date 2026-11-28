#!/bin/sh
# Back up a running reference installation: the database (pg_dump, custom format), the vault
# master key, the template directory and a copy of the deployment settings (.env and Caddyfile).
#
# Usage: ./backup.sh [--output DIR] [--without-key]
#
# The backup goes to a new directory (default ./backups/probeward-<UTC timestamp>) created with
# mode 0700 and holding:
#   database.dump   pg_dump -Fc of the probeward database
#   vault.key       the vault master key (left out with --without-key)
#   templates.tar   the device templates in the templates volume, imported ones included
#   deploy.env      a copy of .env (contains the database password)
#   Caddyfile       a copy of the Caddy configuration
#   SHA256SUMS      checksums of the files above
#
# The key decrypts every stored credential. Keep it apart from the database dump, for example
# by running with --without-key and copying vault.key from the volume to a separate secret
# store. See docs/backup-restore.md. Run it from cron as often as your recovery point needs.
set -eu

cd "$(dirname "$0")"

output=""
with_key=1

while [ $# -gt 0 ]; do
    case "$1" in
        --output) [ $# -ge 2 ] || { echo "--output needs a value" >&2; exit 2; }; output=$2; shift 2 ;;
        --without-key) with_key=0; shift ;;
        --help|-h) sed -n '2,18p' "$(basename "$0")" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

[ -r .env ] || { echo "error: .env not found; is this the installation directory?" >&2; exit 1; }

if [ -z "$output" ]; then
    output="backups/probeward-$(date -u +%Y%m%dT%H%M%SZ)"
fi
[ ! -e "$output" ] || { echo "error: $output already exists" >&2; exit 1; }

umask 077
mkdir -p "$output"

echo "Dumping the database..."
if ! docker compose exec -T postgres pg_dump -U probeward -d probeward -Fc > "$output/database.dump"; then
    echo "error: pg_dump failed; is the postgres service running?" >&2
    rm -rf "$output"
    exit 1
fi
[ -s "$output/database.dump" ] || { echo "error: the dump is empty" >&2; rm -rf "$output"; exit 1; }

if [ "$with_key" = 1 ]; then
    echo "Copying the vault key..."
    if ! docker compose exec -T probeward cat /var/lib/probeward/vault/vault.key > "$output/vault.key"; then
        echo "error: cannot read the vault key from the probeward container" >&2
        rm -rf "$output"
        exit 1
    fi
    # The key is exactly 32 raw bytes.
    size=$(wc -c < "$output/vault.key" | tr -d ' ')
    [ "$size" = 32 ] || { echo "error: the key file has $size bytes, expected 32" >&2; rm -rf "$output"; exit 1; }
fi

echo "Archiving the template directory..."
if ! docker compose exec -T probeward tar -cf - -C /var/lib/probeward/templates . > "$output/templates.tar"; then
    echo "error: cannot read the template directory from the probeward container" >&2
    rm -rf "$output"
    exit 1
fi

cp .env "$output/deploy.env"
cp Caddyfile "$output/Caddyfile"

( cd "$output" && sha256sum ./* > SHA256SUMS )

echo "Backup written to $output"
if [ "$with_key" = 1 ]; then
    echo "It contains the vault key and the database password. Move it somewhere safe, and keep the"
    echo "key apart from the dump where you can."
else
    echo "The vault key is NOT in it. Without that key the stored credentials cannot be decrypted."
fi
