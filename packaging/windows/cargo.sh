#!/bin/sh
# Run cargo for the Windows target (x86_64-pc-windows-gnu) inside the cross toolchain container,
# with this repository mounted. The host needs only Docker.
#
# Usage: packaging/windows/cargo.sh <cargo arguments>
#   packaging/windows/cargo.sh clippy --workspace --all-targets --all-features -- -D warnings
#   packaging/windows/cargo.sh build -p probeward-server --bin probeward
#
# The --target option is added. Build output goes to target/windows/ in the repository, and the
# crates.io download cache of the host is shared, so a second run does not download again.
#
# Environment:
#   RUST_IMAGE  the Rust image the toolchain is built from (give a digest to pin it)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
image=probeward-windows-toolchain:local
build_args=""
[ -z "${RUST_IMAGE:-}" ] || build_args="--build-arg RUST_IMAGE=$RUST_IMAGE"

# shellcheck disable=SC2086 # build_args is a list of words on purpose
docker build --quiet $build_args -f "$here/Dockerfile" --target toolchain -t "$image" "$repo" > /dev/null

registry=${CARGO_HOME:-$HOME/.cargo}/registry
mkdir -p "$registry" "$repo/target/windows"

sub=$1
shift
exec docker run --rm --user "$(id -u):$(id -g)" \
    -v "$repo:/src" -v "$registry:/cargo/registry" \
    -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/src/target/windows -e CARGO_TERM_COLOR \
    -w /src "$image" cargo "$sub" --target x86_64-pc-windows-gnu "$@"
