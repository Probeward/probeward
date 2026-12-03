# syntax=docker/dockerfile:1
# Build the Probeward image: web UI, then a statically linked binary with the UI embedded, then a
# small runtime image. Build from the repository root:
#   docker build -f deploy/Dockerfile -t probeward:local .
#
# The published image is the `release` target: the same runtime with the binaries that
# packaging/build-debs.sh and packaging/windows/build.sh made, and the probe binaries of every
# target beside them, so that probes update themselves from the core. packaging/build-image.sh
# builds it; it compiles nothing.

# --- Stage 1: the web UI ------------------------------------------------------------------------
FROM node:24-alpine AS ui
ARG PNPM_VERSION=12.6.0
RUN npm install --global pnpm@${PNPM_VERSION}
WORKDIR /src/ui
# Dependencies first, so a source-only change does not reinstall them.
COPY ui/package.json ui/pnpm-lock.yaml ui/pnpm-workspace.yaml ./
RUN --mount=type=cache,id=probeward-pnpm,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile
COPY ui/ ./
RUN pnpm build

# --- Stage 2: the server ------------------------------------------------------------------------
# The Alpine toolchain targets musl, so the result is a fully static executable. TLS is rustls with
# the ring provider and the database client is sqlx with rustls: nothing links to OpenSSL.
FROM rust:1-alpine AS build
RUN apk add --no-cache build-base
# The version the binary reports when it is not the workspace version: a build from main between
# two releases says which one it is.
ARG PROBEWARD_BUILD_VERSION=
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# The target directory is a cache shared between builds, and cargo decides what is stale by file
# time. Sources copied from a checkout of another branch can be older than what the cache was built
# from, so the build below marks the workspace's own sources as new: they are compiled every time,
# the dependencies stay cached.
# rust-embed reads ../../ui/dist relative to crates/probeward-server at compile time.
COPY --from=ui /src/ui/dist ./ui/dist
RUN --mount=type=cache,id=probeward-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=probeward-cargo-target,target=/src/target \
    find crates -name '*.rs' -exec touch {} + \
    && { [ -n "$PROBEWARD_BUILD_VERSION" ] || unset PROBEWARD_BUILD_VERSION; } \
    && cargo build --release --locked -p probeward-server --bin probeward \
    && install -D target/release/probeward /out/probeward

# --- Stage 3: runtime ---------------------------------------------------------------------------
# Alpine supplies CA certificates, time zone data and a busybox wget for the health check. The
# binary itself needs none of the rest.
FROM alpine:3 AS base
# A named volume mounted on a directory of the image starts as a copy of it, owner and mode
# included, which is why the vault and template directories are made here, owned by the service
# user.
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 10001 probeward \
    && adduser -S -u 10001 -G probeward -h /var/lib/probeward -s /sbin/nologin probeward \
    && install -d -o probeward -g probeward -m 0700 /var/lib/probeward /var/lib/probeward/vault \
        /var/lib/probeward/templates
USER probeward:probeward
WORKDIR /var/lib/probeward
ENV PROBEWARD_LISTEN=0.0.0.0:8080 \
    PROBEWARD_VAULT_KEY_FILE=/var/lib/probeward/vault/vault.key \
    PROBEWARD_TEMPLATE_DIR=/var/lib/probeward/templates
EXPOSE 8080
# /readyz answers 200 only while the database answers too.
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/readyz || exit 1
ENTRYPOINT ["/usr/local/bin/probeward"]
CMD ["serve"]

# --- The published image ------------------------------------------------------------------------
# Built by packaging/build-image.sh with `--build-context prebuilt=dist/build/image`, which holds
# one tree per architecture: usr/local/bin/probeward and usr/share/probeward/probe-binaries, where
# the probe binary of the image's own architecture is a link to the server binary (they are the
# same file). A core started from this image offers its probes the version it runs itself.
FROM base AS release
ARG TARGETARCH
COPY --from=prebuilt ${TARGETARCH}/ /
ENV PROBEWARD_PROBE_BINARIES_DIR=/usr/share/probeward/probe-binaries
ARG VERSION=
ARG REVISION=
LABEL org.opencontainers.image.title="Probeward" \
      org.opencontainers.image.description="Network and infrastructure monitoring: the core server, which also runs as a remote probe" \
      org.opencontainers.image.source="https://github.com/Probeward/probeward" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

# --- The image built from this checkout: the default target -------------------------------------
FROM base AS runtime
COPY --from=build /out/probeward /usr/local/bin/probeward
