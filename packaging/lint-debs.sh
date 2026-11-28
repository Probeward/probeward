#!/bin/sh
# Run lintian over the packages in dist/ inside a Debian container. Warnings and errors fail the
# run; the few that are accepted are overridden in packaging/deb/lintian-overrides, each with its
# reason. Usage: packaging/lint-debs.sh   (see `just deb-lint`)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
dist=$(cd "$here/../dist" && pwd)
version=$(grep -m1 '^version = ' "$here/../Cargo.toml" | cut -d'"' -f2)
image=${DEB_IMAGE:-debian:13}

docker run --rm -v "$dist:/dist:ro" "$image" sh -c '
    set -eu
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends lintian >/dev/null
    lintian --version
    lintian --info --tag-display-limit 0 --fail-on error,warning '"/dist/probeward_${version}_amd64.deb /dist/probeward_${version}_arm64.deb"'
'
