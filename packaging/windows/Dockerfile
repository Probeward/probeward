# syntax=docker/dockerfile:1
# Build the Windows probe from Linux. Build from the repository root; packaging/windows/build.sh
# and the `just windows-*` recipes pick the targets:
#
#   toolchain   Rust with the x86_64-pc-windows-gnu target and the mingw-w64 cross compiler, used
#               by packaging/windows/cargo.sh (`just windows-check`) with the source mounted
#   binary      /probeward.exe, the release build with the UI embedded, and /imports.txt, the DLLs
#               it imports
#   msitools    wixl and friends, in which packaging/windows/make-msi.sh assembles the MSI
#
# Why mingw-w64 and not the MSVC target: see docs/dev/windows-build.md. In short, every part of this
# toolchain is free software installed from Alpine's repositories, the C runtime pieces that end up
# in the binary (mingw-w64 CRT, libgcc under the GCC runtime library exception) are linked
# statically, and nothing has to be downloaded under a licence that forbids redistribution.

ARG RUST_IMAGE=rust:1-alpine
ARG NODE_IMAGE=node:24-alpine
ARG MSI_IMAGE=alpine:3.24

# --- The web UI: the Windows binary is the same program as the Linux one, UI included -----------
FROM ${NODE_IMAGE} AS ui
ARG PNPM_VERSION=12.6.0
RUN npm install --global pnpm@${PNPM_VERSION}
WORKDIR /src/ui
COPY ui/package.json ui/pnpm-lock.yaml ui/pnpm-workspace.yaml ./
RUN --mount=type=cache,id=probeward-pnpm,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile
COPY ui/ ./
RUN pnpm build

# --- Cross toolchain ---------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS toolchain
RUN apk add --no-cache build-base mingw-w64-gcc \
    && rustup target add x86_64-pc-windows-gnu \
    && rustup component add clippy rustfmt
# The C parts (ring) are compiled with the mingw-w64 compiler; Rust links with it as well.
ENV CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
    CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
    AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
    CARGO_INCREMENTAL=0
WORKDIR /src

# --- Release binary ----------------------------------------------------------------------------
FROM toolchain AS build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY --from=ui /src/ui/dist ./ui/dist
# Paths of the build machine must not end up in the binary. libgcc and libwinpthread are linked
# statically so the program needs no DLL beyond those every Windows installation has.
ENV RUSTFLAGS="--remap-path-prefix=/src=/build --remap-path-prefix=/usr/local/cargo=/cargo -C target-feature=+crt-static"
# The version the binary reports when it is not the workspace version (a build from main between
# two releases), and the number of parallel compiler jobs, for a build that must leave the machine
# usable. Both are empty by default, which changes nothing.
ARG PROBEWARD_BUILD_VERSION=
ARG CARGO_BUILD_JOBS=
RUN --mount=type=cache,id=probeward-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=probeward-windows-target,target=/src/target \
    { [ -n "$PROBEWARD_BUILD_VERSION" ] || unset PROBEWARD_BUILD_VERSION; } \
    && { [ -n "$CARGO_BUILD_JOBS" ] || unset CARGO_BUILD_JOBS; } \
    && cargo build --release --locked --target x86_64-pc-windows-gnu -p probeward-server --bin probeward \
    && install -D target/x86_64-pc-windows-gnu/release/probeward.exe /out/probeward.exe \
    && x86_64-w64-mingw32-objdump -p /out/probeward.exe | grep 'DLL Name' | sort -u > /out/imports.txt

FROM scratch AS binary
COPY --from=build /out/probeward.exe /probeward.exe
COPY --from=build /out/imports.txt /imports.txt

# --- MSI tools ---------------------------------------------------------------------------------
# wixl (msitools) compiles the WiX source; packaging/windows/make-msi.sh runs in this image with the
# repository and dist/ mounted.
FROM ${MSI_IMAGE} AS msitools
RUN apk add --no-cache msitools libfaketime
