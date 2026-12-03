#!/bin/sh
# Build the published container image, the `release` target of deploy/Dockerfile, from binaries
# that are already built: dist/build/{amd64,arm64}/probeward and the probe update files in
# dist/build/probe-binaries (packaging/release-artifacts.sh makes all of them). Nothing is
# compiled here, so the ARM64 image needs emulation only for the few commands that create the
# user in it.
#
# Usage: packaging/build-image.sh --version VERSION --tag REF [--tag REF]... [--arch ARCH]...
#            [--from-release DIR] [--push]
#
#   --version  the version label of the image
#   --from-release  take the binaries from the files of a release in DIR (the static binaries and
#              the probe-binaries archive of that version) instead of dist/build. The workflows
#              publish the image this way, from exactly the files they attach to the release.
#   --tag      a name for the image, such as probeward:0.3.0 or ghcr.io/probeward/probeward:edge
#   --arch     amd64 or arm64; repeatable. The default is the architecture of this machine without
#              --push, and both with it.
#   --push     push to the registry of the tags, as one multi-architecture image, instead of
#              loading it into the local Docker. Log in first. The digest of what was pushed is
#              written to dist/build/image/digest.
#
# In the image the probe binary of the image's own architecture is a link to the server binary:
# they are the same file, and a copy would add its size to every pull.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
version="" tags="" archs="" push="" from=""
while [ $# -gt 0 ]; do
    case "$1" in
        --version) version=$2; shift 2 ;;
        --tag) tags="$tags --tag $2"; shift 2 ;;
        --arch) archs="$archs $2"; shift 2 ;;
        --from-release) from=$2; shift 2 ;;
        --push) push=yes; shift ;;
        --help | -h) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done
[ -n "$version" ] || { echo "--version is required" >&2; exit 2; }
[ -n "$tags" ] || { echo "at least one --tag is required" >&2; exit 2; }
if [ -z "$archs" ]; then
    if [ -n "$push" ]; then
        archs="amd64 arm64"
    else
        case "$(uname -m)" in
            x86_64) archs=amd64 ;;
            aarch64 | arm64) archs=arm64 ;;
            *) echo "no image is built for $(uname -m)" >&2; exit 1 ;;
        esac
    fi
fi

build=$repo/dist/build
if [ -n "$from" ]; then
    build=$repo/dist/build/from-release
    rm -rf "$build"
    for arch in $archs; do
        mkdir -p "$build/$arch"
        cp "$from/probeward-${version}-linux-${arch}" "$build/$arch/probeward"
    done
    tar -xzf "$from/probeward-${version}-probe-binaries.tar.gz" -C "$build"
fi
updates=$build/probe-binaries
[ -f "$updates/manifest.json" ] || {
    echo "$updates/manifest.json does not exist; run packaging/release-artifacts.sh" >&2
    exit 1
}

triple() {
    case "$1" in
        amd64) echo x86_64-unknown-linux-musl ;;
        arm64) echo aarch64-unknown-linux-musl ;;
        *) echo "unsupported architecture: $1" >&2; exit 2 ;;
    esac
}

context=$repo/dist/build/image
rm -rf "$context"
platforms=""
for arch in $archs; do
    own=probeward-$(triple "$arch")
    [ -f "$build/$arch/probeward" ] || { echo "$build/$arch/probeward does not exist" >&2; exit 1; }
    bin=$context/$arch/usr/local/bin
    share=$context/$arch/usr/share/probeward/probe-binaries
    mkdir -p "$bin" "$share"
    install -m 0755 "$build/$arch/probeward" "$bin/probeward"
    for f in "$updates"/*; do
        name=$(basename "$f")
        if [ "$name" = "$own" ]; then
            ln -s /usr/local/bin/probeward "$share/$name"
        elif [ "$name" = manifest.json ]; then
            install -m 0644 "$f" "$share/$name"
        else
            install -m 0755 "$f" "$share/$name"
        fi
    done
    platforms="${platforms:+$platforms,}linux/$arch"
done

revision=$(git -C "$repo" rev-parse HEAD 2>/dev/null || true)
if [ -n "$push" ]; then
    # Several architectures in one push need a builder of their own: the one Docker starts with
    # cannot always hold an image for another architecture.
    builder=probeward-image
    docker buildx inspect "$builder" > /dev/null 2>&1 \
        || docker buildx create --name "$builder" --driver docker-container > /dev/null
    output="--builder $builder --push --metadata-file $context/metadata.json"
else
    output="--load"
fi
# shellcheck disable=SC2086 # tags and output are lists of words on purpose
docker buildx build $output --platform "$platforms" \
    --file "$repo/deploy/Dockerfile" --target release \
    --build-context "prebuilt=$context" \
    --build-arg "VERSION=$version" --build-arg "REVISION=$revision" \
    $tags "$repo"

if [ -n "$push" ]; then
    digest=$(sed -n 's/.*"containerimage.digest": *"\(sha256:[0-9a-f]\{64\}\)".*/\1/p' "$context/metadata.json" | head -n 1)
    [ -n "$digest" ] || { echo "the push reported no digest" >&2; exit 1; }
    printf '%s\n' "$digest" > "$context/digest"
    echo "Pushed $digest"
fi
