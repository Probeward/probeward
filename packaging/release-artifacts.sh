#!/bin/sh
# Build everything a release publishes into dist/release/ and write SHA256SUMS:
#
#   probeward_<version>_amd64.deb, probeward_<version>_arm64.deb
#   probeward-<version>-linux-amd64, probeward-<version>-linux-arm64   (static binaries)
#   probeward-<version>-windows-x64.exe                                 (the Windows probe)
#   probeward-probe-<version>-x64.msi                                   (its installer)
#   probeward-<version>-probe-binaries.tar.gz  (manifest.json and the probe binaries, for
#                                               PROBEWARD_PROBE_BINARIES_DIR: probe self-update)
#   probeward-<version>-image.tar.gz                                    (docker save of the image)
#   SHA256SUMS
#
# Usage: packaging/release-artifacts.sh        (see `just release-artifacts`)
#
# The version is the workspace version in Cargo.toml. The x86-64 binary is run once to check that
# `probeward version` prints it; the ARM64 and Windows binaries cannot be run on an x86-64 Linux
# host and are not.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
version=$(grep -m1 '^version = ' "$repo/Cargo.toml" | cut -d'"' -f2)
[ -n "$version" ] || { echo "cannot read the version from Cargo.toml" >&2; exit 1; }

dist=$repo/dist
release=$dist/release
rm -rf "$release"
mkdir -p "$release"

"$here/build-debs.sh"

cp "$dist/build/amd64/probeward" "$release/probeward-${version}-linux-amd64"
cp "$dist/build/arm64/probeward" "$release/probeward-${version}-linux-arm64"
cp "$dist/probeward_${version}_amd64.deb" "$dist/probeward_${version}_arm64.deb" "$release/"
chmod 0755 "$release/probeward-${version}-linux-amd64" "$release/probeward-${version}-linux-arm64"

printed=$("$release/probeward-${version}-linux-amd64" version)
if [ "$printed" != "probeward $version" ]; then
    echo "version check failed: the binary printed '$printed', Cargo.toml says '$version'" >&2
    exit 1
fi
echo "Version check: '$printed' matches Cargo.toml."

echo "== Building the Windows probe and its installer"
"$here/windows/build.sh" --version "$version"
cp "$dist/build/windows/probeward.exe" "$release/probeward-${version}-windows-x64.exe"
cp "$dist/probeward-probe-${version}-x64.msi" "$release/"

echo "== Collecting the probe update files"
# The names are the release targets the probes report (see probe::protocol::this_target).
updates=$dist/build/probe-binaries
rm -rf "$updates"
mkdir -p "$updates"
cp "$dist/build/amd64/probeward" "$updates/probeward-x86_64-unknown-linux-musl"
cp "$dist/build/arm64/probeward" "$updates/probeward-aarch64-unknown-linux-musl"
cp "$dist/build/windows/probeward.exe" "$updates/probeward-x86_64-pc-windows-gnu.exe"
chmod 0755 "$updates"/probeward-*
cat > "$updates/manifest.json" <<EOF
{
  "version": "$version",
  "files": {
    "x86_64-unknown-linux-musl": "probeward-x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl": "probeward-aarch64-unknown-linux-musl",
    "x86_64-pc-windows-gnu": "probeward-x86_64-pc-windows-gnu.exe"
  }
}
EOF
sde=${SOURCE_DATE_EPOCH:-$(git -C "$repo" log -1 --format=%ct)}
tar -C "$dist/build" --sort=name --mtime="@$sde" --owner=0 --group=0 --numeric-owner \
    -cf - probe-binaries | gzip -n > "$release/probeward-${version}-probe-binaries.tar.gz"

echo "== Building the container image"
tag="probeward:$version"
docker build -f "$repo/deploy/Dockerfile" -t "$tag" "$repo"
docker save "$tag" | gzip -n > "$release/probeward-${version}-image.tar.gz"

# Written outside the directory first, so that the checksum file is never one of its own entries.
(cd "$release" && sha256sum -- * > "$dist/SHA256SUMS.tmp") && mv "$dist/SHA256SUMS.tmp" "$release/SHA256SUMS"
# Signs the checksums when a key is configured, and says so when it is not.
"$here/sign-checksums.sh" "$release"
echo "== Release artefacts in $release"
ls -l "$release"
