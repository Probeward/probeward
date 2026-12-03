# syntax=docker/dockerfile:1
# Build the static binaries and the third-party licence list that the deb packages and the release
# artefacts are made from. Build from the repository root; `just deb` picks the targets:
#
#   binary-amd64   /probeward, x86-64 musl, built natively on Alpine like deploy/Dockerfile
#   binary-arm64   /probeward, aarch64 musl, cross-compiled with cargo-zigbuild (zig as the C
#                  compiler and linker); it is never executed during the build
#   licences       /THIRD-PARTY-LICENSES.txt, from the Cargo and pnpm dependency trees
#
# The UI stage and the Rust toolchain match deploy/Dockerfile, so the binary in the image and the
# binary in the package differ only in the build path being remapped.

ARG RUST_IMAGE=rust:1-alpine
ARG NODE_IMAGE=node:24-alpine

# --- The web UI ---------------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS ui
ARG PNPM_VERSION=12.6.0
RUN npm install --global pnpm@${PNPM_VERSION}
WORKDIR /src/ui
COPY ui/package.json ui/pnpm-lock.yaml ui/pnpm-workspace.yaml ./
RUN --mount=type=cache,id=probeward-pnpm,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile
COPY ui/ ./
RUN pnpm build
# The production dependencies are bundled into the UI, so their licences belong in the list too.
COPY packaging/licences/render-ui-licences.mjs /tmp/render-ui-licences.mjs
RUN pnpm licenses list --prod --json > /tmp/ui-licences.json \
    && node /tmp/render-ui-licences.mjs /tmp/ui-licences.json > /ui-licences.txt

# --- Shared Rust build setup -------------------------------------------------------------------
FROM ${RUST_IMAGE} AS rust-base
RUN apk add --no-cache build-base
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# rust-embed reads ../../ui/dist relative to crates/probeward-server at compile time.
COPY --from=ui /src/ui/dist ./ui/dist
# Paths of the build machine must not end up in the binary: panics and debug info carry them.
ENV RUSTFLAGS="--remap-path-prefix=/src=/build --remap-path-prefix=/usr/local/cargo=/cargo" \
    CARGO_INCREMENTAL=0

# --- x86-64 ------------------------------------------------------------------------------------
FROM rust-base AS build-amd64
# The version the binary reports when it is not the workspace version (a build from main between
# two releases), and the number of parallel compiler jobs, for a build that must leave the machine
# usable. Both are empty by default, which changes nothing.
ARG PROBEWARD_BUILD_VERSION=
ARG CARGO_BUILD_JOBS=
RUN --mount=type=cache,id=probeward-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=probeward-deb-target-amd64,target=/src/target \
    { [ -n "$PROBEWARD_BUILD_VERSION" ] || unset PROBEWARD_BUILD_VERSION; } \
    && { [ -n "$CARGO_BUILD_JOBS" ] || unset CARGO_BUILD_JOBS; } \
    && cargo build --release --locked -p probeward-server --bin probeward \
    && install -D target/release/probeward /out/probeward

FROM scratch AS binary-amd64
COPY --from=build-amd64 /out/probeward /probeward

# --- ARM64 -------------------------------------------------------------------------------------
FROM rust-base AS build-arm64
# zig is a self-contained C cross-compiler. The archive is checked against the checksum published
# at https://ziglang.org/download/index.json, so a changed download fails the build.
ARG ZIG_VERSION=0.15.2
ARG ZIG_SHA256=02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239
ARG CARGO_ZIGBUILD_VERSION=0.24.1
RUN apk add --no-cache curl xz \
    && curl -fsSL -o /tmp/zig.tar.xz "https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz" \
    && echo "${ZIG_SHA256}  /tmp/zig.tar.xz" | sha256sum -c - \
    && mkdir /opt/zig && tar -xJf /tmp/zig.tar.xz -C /opt/zig --strip-components=1 \
    && rm /tmp/zig.tar.xz
ENV PATH="/opt/zig:${PATH}"
RUN --mount=type=cache,id=probeward-cargo-registry,target=/usr/local/cargo/registry \
    rustup target add aarch64-unknown-linux-musl \
    && cargo install cargo-zigbuild --locked --version ${CARGO_ZIGBUILD_VERSION}
# As for x86-64: the reported version and the number of compiler jobs.
ARG PROBEWARD_BUILD_VERSION=
ARG CARGO_BUILD_JOBS=
RUN --mount=type=cache,id=probeward-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=probeward-deb-target-arm64,target=/src/target \
    { [ -n "$PROBEWARD_BUILD_VERSION" ] || unset PROBEWARD_BUILD_VERSION; } \
    && { [ -n "$CARGO_BUILD_JOBS" ] || unset CARGO_BUILD_JOBS; } \
    && cargo zigbuild --release --locked --target aarch64-unknown-linux-musl -p probeward-server --bin probeward \
    && install -D target/aarch64-unknown-linux-musl/release/probeward /out/probeward

FROM scratch AS binary-arm64
COPY --from=build-arm64 /out/probeward /probeward

# --- Third-party licences ----------------------------------------------------------------------
# cargo-about reads the licence texts out of the crates themselves, for the targets that ship.
# --offline keeps it from asking a web service for texts a crate does not carry: a crate without a
# licence text fails the generation and is dealt with explicitly.
FROM rust-base AS licences-build
ARG CARGO_ABOUT_VERSION=0.9.3
RUN --mount=type=cache,id=probeward-cargo-registry,target=/usr/local/cargo/registry \
    cargo install cargo-about --locked --version ${CARGO_ABOUT_VERSION} --features cli
COPY packaging/licences /src/packaging/licences
COPY --from=ui /ui-licences.txt /ui-licences.txt
RUN --mount=type=cache,id=probeward-cargo-registry,target=/usr/local/cargo/registry \
    cargo fetch --locked \
    && cargo about generate --locked --offline --config packaging/licences/about.toml \
        --manifest-path crates/probeward-server/Cargo.toml packaging/licences/about.hbs \
        > /rust-licences.txt \
    && { cat /rust-licences.txt; echo; cat /ui-licences.txt; } > /THIRD-PARTY-LICENSES.txt

FROM scratch AS licences
COPY --from=licences-build /THIRD-PARTY-LICENSES.txt /THIRD-PARTY-LICENSES.txt
