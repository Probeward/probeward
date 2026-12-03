#!/bin/sh
# Build the Windows probe, probeward.exe, and its installer, probeward-probe-<version>-x64.msi, into
# dist/, inside containers: the host needs only Docker. See `just windows-msi` and
# docs/dev/windows-build.md.
#
# Usage: packaging/windows/build.sh [--version VERSION] [--binary FILE] [--no-msi]
#
#   --version   the version in the installer and its name; default is the workspace version in
#               Cargo.toml. Only its first three numbers reach Windows Installer.
#   --binary    use this probeward.exe instead of building one (upgrade tests)
#   --no-msi    build the binary only
#
# Output:
#   dist/build/windows/probeward.exe and imports.txt (the DLLs it needs, all part of Windows)
#   dist/build/licences/THIRD-PARTY-LICENSES.txt
#   dist/probeward-probe-<version>-x64.msi
#
# Environment:
#   SOURCE_DATE_EPOCH  the time stamped into the installer; default the last commit's time
#   RUST_IMAGE, NODE_IMAGE, MSI_IMAGE  the images used; give digests to pin them
#   PROBEWARD_BUILD_VERSION  the version the binary reports, when it is not the workspace version
#   CARGO_BUILD_JOBS   parallel compiler jobs, to leave the machine usable while it builds
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
version="" binary="" msi=yes
while [ $# -gt 0 ]; do
    case "$1" in
        --version) version=$2; shift 2 ;;
        --binary) binary=$2; shift 2 ;;
        --no-msi) msi=""; shift ;;
        --help | -h) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done
[ -n "$version" ] || version=$(grep -m1 '^version = ' "$repo/Cargo.toml" | cut -d'"' -f2)
[ -n "$version" ] || { echo "cannot read the version from Cargo.toml" >&2; exit 1; }
sde=${SOURCE_DATE_EPOCH:-$(git -C "$repo" log -1 --format=%ct 2>/dev/null || true)}
[ -n "$sde" ] || { echo "set SOURCE_DATE_EPOCH: there is no git history to take it from" >&2; exit 1; }
build_args=""
for v in RUST_IMAGE NODE_IMAGE MSI_IMAGE PROBEWARD_BUILD_VERSION CARGO_BUILD_JOBS; do
    eval "val=\${$v:-}"
    # shellcheck disable=SC2154 # val is set by the eval
    [ -z "$val" ] || build_args="$build_args --build-arg $v=$val"
done

dist=$repo/dist
out=$dist/build/windows
mkdir -p "$out"

if [ -n "$binary" ]; then
    if ! [ "$binary" -ef "$out/probeward.exe" ]; then
        cp "$binary" "$out/probeward.exe"
    fi
else
    echo "== Building probeward.exe"
    # shellcheck disable=SC2086 # build_args is a list of words on purpose
    docker build $build_args -f "$here/Dockerfile" --target binary --output "type=local,dest=$out" "$repo"
    # Nothing but Windows itself: a DLL that is not part of every installation would have to ship.
    unexpected=$(grep -viE 'DLL Name: (kernel32|ntdll|advapi32|ws2_32|bcrypt|bcryptprimitives|combase|crypt32|ole32|oleaut32|secur32|userenv|iphlpapi|shell32|user32|msvcrt|api-ms-win-[a-z0-9-]+|ucrtbase|ncrypt|propsys|rpcrt4|wbemuuid|synchronization)\.dll' "$out/imports.txt" || true)
    if [ -n "$unexpected" ]; then
        echo "probeward.exe needs DLLs that Windows does not provide:" >&2
        echo "$unexpected" >&2
        exit 1
    fi
fi

[ -n "$msi" ] || exit 0

echo "== Collecting third-party licences"
# shellcheck disable=SC2086
docker build $build_args -f "$repo/packaging/deb/Dockerfile" --target licences \
    --output "type=local,dest=$dist/build/licences" "$repo"

echo "== Assembling probeward-probe-${version}-x64.msi"
image=probeward-msitools:local
# shellcheck disable=SC2086
docker build --quiet $build_args -f "$here/Dockerfile" --target msitools -t "$image" "$repo" > /dev/null
docker run --rm --user "$(id -u):$(id -g)" -e SOURCE_DATE_EPOCH="$sde" \
    -v "$repo:/src:ro" -v "$dist:/dist" "$image" /src/packaging/windows/make-msi.sh \
    --binary /dist/build/windows/probeward.exe \
    --licences /dist/build/licences/THIRD-PARTY-LICENSES.txt \
    --version "$version" --source /src --out /dist
