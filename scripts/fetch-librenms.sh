#!/bin/sh
# Download the pinned LibreNMS release that the importer's evidence test runs against, into a
# cache outside the repository, and check it against the pinned checksum. Nothing from it is
# ever copied into the repository. Prints the directory to pass as PROBEWARD_LIBRENMS_DIR.
# Usage: scripts/fetch-librenms.sh [cache-dir]
set -eu

version="26.10.2"
sha256="51a8563f534d0b0053375ac816b68199abb533f4ee10150adef4d82641d19b97"
url="https://codeload.github.com/librenms/librenms/tar.gz/refs/tags/${version}"

cache="${1:-${XDG_CACHE_HOME:-$HOME/.cache}/probeward/librenms}"
tarball="$cache/librenms-${version}.tar.gz"
# Extracted into a directory of its own: the archive is someone else's code.
src="$cache/src"
dir="$src/librenms-${version}"

if [ -f "$dir/LibreNMS/Util/Version.php" ]; then
    echo "$dir"
    exit 0
fi

mkdir -p "$cache"
if [ ! -f "$tarball" ]; then
    curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 \
        --output "$tarball.part" "$url"
    mv "$tarball.part" "$tarball"
fi

got=$(sha256sum "$tarball" | cut -d' ' -f1)
if [ "$got" != "$sha256" ]; then
    echo "checksum mismatch for $tarball: expected $sha256, got $got" >&2
    rm -f "$tarball"
    exit 1
fi

rm -rf "$src"
mkdir -p "$src"
tar -xzf "$tarball" -C "$src" --no-same-owner --no-same-permissions
echo "$dir"
