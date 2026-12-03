#!/bin/sh
# Build everything a release publishes into dist/release/ and write SHA256SUMS:
#
#   probeward_<version>_amd64.deb, probeward_<version>_arm64.deb
#   probeward-<version>-linux-amd64, probeward-<version>-linux-arm64   (static binaries)
#   probeward-<version>-windows-x64.exe                                 (the Windows probe)
#   probeward-probe-<version>-x64.msi                                   (its installer)
#   probeward-<version>-probe-binaries.tar.gz  (manifest.json and the probe binaries, for
#                                               PROBEWARD_PROBE_BINARIES_DIR: probe self-update)
#   probeward-<version>-image.tar.gz           (docker save of the x86-64 image)
#   probeward-<version>-deploy.tar.gz          (the Compose installation: deploy/ and a VERSION file)
#   install.sh, install-probe.sh, install-probe.ps1   (the installers that fetch the files above)
#   SHA256SUMS
#
# Usage: packaging/release-artifacts.sh        (see `just release-artifacts`)
#
# The version is the workspace version in Cargo.toml, or PROBEWARD_BUILD_VERSION when that is set:
# a build from main is 0.3.0-dev.412, which sorts after every earlier build and before 0.3.0. The
# x86-64 binary is run once to check that `probeward version` prints it; the ARM64 and Windows
# binaries cannot be run on an x86-64 Linux host and are not.
#
# The installers install the release they are attached to: a -dev build's follow the rolling
# `edge` release, a pre-release's name their own version, and a release's follow the latest release.
# The image is built from the binaries above by packaging/build-image.sh, which also pushes it.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
version=${PROBEWARD_BUILD_VERSION:-$(grep -m1 '^version = ' "$repo/Cargo.toml" | cut -d'"' -f2)}
[ -n "$version" ] || { echo "cannot read the version from Cargo.toml" >&2; exit 1; }
# It becomes part of file names, a tag and a sed expression.
case "$version" in
    *[!0-9A-Za-z.-]* | -* | .*) echo "'$version' is not a version this script can package" >&2; exit 1 ;;
esac
# dpkg sorts 0.3.0~dev.412 before 0.3.0, as the pre-release it is; with a hyphen it would be a
# package revision and sort after it.
deb_version=$(printf '%s' "$version" | sed 's/-/~/')

dist=$repo/dist
release=$dist/release
rm -rf "$release"
mkdir -p "$release"

"$here/build-debs.sh" --version "$deb_version"

cp "$dist/build/amd64/probeward" "$release/probeward-${version}-linux-amd64"
cp "$dist/build/arm64/probeward" "$release/probeward-${version}-linux-arm64"
# The files keep the plain version in their names: a release asset cannot have a tilde in its
# name, and the version inside the package is what dpkg reads.
cp "$dist/probeward_${deb_version}_amd64.deb" "$release/probeward_${version}_amd64.deb"
cp "$dist/probeward_${deb_version}_arm64.deb" "$release/probeward_${version}_arm64.deb"
chmod 0755 "$release/probeward-${version}-linux-amd64" "$release/probeward-${version}-linux-arm64"

printed=$("$release/probeward-${version}-linux-amd64" version)
if [ "$printed" != "probeward $version" ]; then
    echo "version check failed: the binary printed '$printed', expected 'probeward $version'" >&2
    exit 1
fi
echo "Version check: the binary prints '$printed'."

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
"$here/build-image.sh" --version "$version" --tag "$tag" --arch amd64
docker save "$tag" | gzip -n > "$release/probeward-${version}-image.tar.gz"

echo "== Collecting the Compose installation and the installers"
bundle=$dist/build/deploy
rm -rf "$bundle"
mkdir -p "$bundle/probe"
for f in compose.yml compose.probes.yml compose.telemetry.yml otel-collector.yaml Caddyfile .env.example; do
    install -m 0644 "$repo/deploy/$f" "$bundle/$f"
done
for f in install.sh backup.sh restore.sh; do
    install -m 0755 "$repo/deploy/$f" "$bundle/$f"
done
install -m 0644 "$repo/deploy/probe/probeward-probe.service" "$repo/deploy/probe/probe.env.example" "$bundle/probe/"
printf '%s\n' "$version" > "$bundle/VERSION"

# Which release an installer follows when it is given no --channel or --version.
case "$version" in
    *-dev.*) channel=edge pinned="" ;;
    *-*) channel=stable pinned=$version ;;
    *) channel=stable pinned="" ;;
esac
stamp() {
    sed -e "s/^default_channel=stable\$/default_channel=$channel/" \
        -e "s/^default_version=\$/default_version=$pinned/" "$1" > "$2"
    if ! grep -q "^default_channel=$channel\$" "$2" || ! grep -q "^default_version=$pinned\$" "$2"; then
        echo "cannot set the channel in $1" >&2
        exit 1
    fi
}
stamp "$repo/deploy/get.sh" "$release/install.sh"
stamp "$repo/deploy/probe/install.sh" "$release/install-probe.sh"
sed -e "s/^\\\$DefaultChannel = 'stable'\$/\$DefaultChannel = '$channel'/" \
    -e "s/^\\\$DefaultVersion = ''\$/\$DefaultVersion = '$pinned'/" \
    "$repo/deploy/probe/install.ps1" > "$release/install-probe.ps1"
grep -q "^\\\$DefaultChannel = '$channel'\$" "$release/install-probe.ps1" \
    || { echo "cannot set the channel in deploy/probe/install.ps1" >&2; exit 1; }
chmod 0755 "$release/install.sh" "$release/install-probe.sh"
# The installed copy of the installer is what an update runs, so it follows the same release.
install -m 0755 "$release/install.sh" "$bundle/get.sh"
tar -C "$bundle" --sort=name --mtime="@$sde" --owner=0 --group=0 --numeric-owner \
    -cf - . | gzip -n > "$release/probeward-${version}-deploy.tar.gz"

# Written outside the directory first, so that the checksum file is never one of its own entries.
(cd "$release" && sha256sum -- * > "$dist/SHA256SUMS.tmp") && mv "$dist/SHA256SUMS.tmp" "$release/SHA256SUMS"
# Signs the checksums when a key is configured, and says so when it is not.
"$here/sign-checksums.sh" "$release"
echo "== Release artefacts in $release"
ls -l "$release"
