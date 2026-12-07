#!/bin/sh
# Run shellcheck over the repository's shell scripts, with the installed shellcheck or, failing
# that, its container image. Usage: scripts/shellcheck.sh
set -eu

cd "$(dirname "$0")/.."

# POSIX sh scripts, and the maintainer scripts of the package, which have no extension.
files="deploy/backup.sh deploy/install.sh deploy/restore.sh deploy/get.sh deploy/probe/install.sh
scripts/shellcheck.sh packaging/build-debs.sh packaging/build-image.sh packaging/release-artifacts.sh packaging/release-notes.sh packaging/publish-edge.sh packaging/sign-checksums.sh
scripts/fetch-librenms.sh crates/probeward-sensors/tests/containers/k3s/cluster.sh
packaging/lint-debs.sh packaging/deb/build-deb.sh packaging/deb/postinst packaging/deb/prerm
packaging/deb/postrm packaging/deb/probeward-admin
packaging/windows/build.sh packaging/windows/cargo.sh packaging/windows/make-msi.sh"

if command -v shellcheck >/dev/null 2>&1; then
    # shellcheck disable=SC2086 # the list is words on purpose
    shellcheck -x $files
else
    # shellcheck disable=SC2086
    docker run --rm -v "$PWD:/mnt:ro" -w /mnt koalaman/shellcheck:stable -x $files
fi
echo "shellcheck: no findings"
