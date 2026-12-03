#!/bin/sh
# Build probeward_<version>_amd64.deb and probeward_<version>_arm64.deb into dist/, inside
# containers: the host needs only Docker. See `just deb` and docs/releasing.md.
#
# Usage: packaging/build-debs.sh [--version DEBIAN_VERSION] [--source DIR] [--arch amd64|arm64]...
#
#   --version   the version written into the package; default is the workspace version in
#               Cargo.toml. A lower one such as 0.1.0~m1 is for upgrade tests.
#   --source    the repository to build; default is the one this script is in
#   --arch      build only this architecture; repeatable; default is both
#
# Environment:
#   SOURCE_DATE_EPOCH  stamped on every file in the packages; default the last commit's time
#   DEB_IMAGE          the Debian image the packages are assembled in; default debian:13
#   RUST_IMAGE, NODE_IMAGE  the images the binary and the UI are built in; give digests to pin them
#   BINARY_AMD64, BINARY_ARM64  use a prebuilt binary instead of building one (upgrade tests)
#   PROBEWARD_BUILD_VERSION  the version the binaries report, when it is not the workspace version
#   CARGO_BUILD_JOBS   parallel compiler jobs, to leave the machine usable while it builds
set -eu

here=$(cd "$(dirname "$0")" && pwd)
source_dir=$(cd "$here/.." && pwd)
version=""
archs=""

while [ $# -gt 0 ]; do
    case "$1" in
        --version) version=$2; shift 2 ;;
        --source) source_dir=$(cd "$2" && pwd); shift 2 ;;
        --arch) archs="$archs $2"; shift 2 ;;
        --help | -h) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

[ -n "$archs" ] || archs="amd64 arm64"
if [ -z "$version" ]; then
    version=$(grep -m1 '^version = ' "$source_dir/Cargo.toml" | cut -d'"' -f2)
fi
[ -n "$version" ] || { echo "cannot read the version from Cargo.toml" >&2; exit 1; }
sde=${SOURCE_DATE_EPOCH:-$(git -C "$source_dir" log -1 --format=%ct 2>/dev/null || true)}
[ -n "$sde" ] || { echo "set SOURCE_DATE_EPOCH: there is no git history to take it from" >&2; exit 1; }
deb_image=${DEB_IMAGE:-debian:13}
build_args=""
[ -z "${RUST_IMAGE:-}" ] || build_args="$build_args --build-arg RUST_IMAGE=$RUST_IMAGE"
[ -z "${NODE_IMAGE:-}" ] || build_args="$build_args --build-arg NODE_IMAGE=$NODE_IMAGE"
[ -z "${PROBEWARD_BUILD_VERSION:-}" ] || build_args="$build_args --build-arg PROBEWARD_BUILD_VERSION=$PROBEWARD_BUILD_VERSION"
[ -z "${CARGO_BUILD_JOBS:-}" ] || build_args="$build_args --build-arg CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS"

dist=$here/../dist
mkdir -p "$dist/build"
dist=$(cd "$dist" && pwd)

for arch in $archs; do
    case "$arch" in
        amd64) prebuilt=${BINARY_AMD64:-} ;;
        arm64) prebuilt=${BINARY_ARM64:-} ;;
        *) echo "unsupported architecture: $arch" >&2; exit 2 ;;
    esac
    if [ -n "$prebuilt" ]; then
        mkdir -p "$dist/build/$arch"
        cp "$prebuilt" "$dist/build/$arch/probeward"
    else
        echo "== Building the $arch binary"
        # shellcheck disable=SC2086 # build_args is a list of words on purpose
        docker build $build_args -f "$source_dir/packaging/deb/Dockerfile" --target "binary-$arch" \
            --output "type=local,dest=$dist/build/$arch" "$source_dir"
    fi
done

echo "== Collecting third-party licences"
# shellcheck disable=SC2086
docker build $build_args -f "$source_dir/packaging/deb/Dockerfile" --target licences \
    --output "type=local,dest=$dist/build/licences" "$source_dir"

for arch in $archs; do
    echo "== Assembling probeward_${version}_${arch}.deb"
    docker run --rm --user "$(id -u):$(id -g)" \
        -e SOURCE_DATE_EPOCH="$sde" \
        -v "$source_dir:/src:ro" -v "$dist:/dist" \
        "$deb_image" /src/packaging/deb/build-deb.sh \
        --arch "$arch" --binary "/dist/build/$arch/probeward" \
        --licences /dist/build/licences/THIRD-PARTY-LICENSES.txt \
        --version "$version" --source /src --out /dist
done

ls -l "$dist"/probeward_"${version}"_*.deb
