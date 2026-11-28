#!/bin/sh
# Print the CHANGELOG.md section of one version, for the text of a release.
# Usage: packaging/release-notes.sh 0.1.0
# Fails if CHANGELOG.md has no section for that version, so a release cannot go out without notes.
set -eu

version=${1:?usage: release-notes.sh VERSION}
changelog=$(cd "$(dirname "$0")/.." && pwd)/CHANGELOG.md

notes=$(awk -v v="$version" '
    /^## \[/ {
        if (found) exit
        if (index($0, "## [" v "]") == 1) { found = 1; next }
    }
    found { print }
' "$changelog")

if [ -z "$notes" ]; then
    echo "CHANGELOG.md has no section for version $version" >&2
    exit 1
fi
printf '%s\n' "$notes"
