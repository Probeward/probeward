# Probeward development recipes. Run `just` to list them.

db_url := "postgres://probeward:probeward@127.0.0.1:54329/probeward"

# Database tests use this server; CI sets the variable to its own service container.
export PROBEWARD_TEST_DATABASE_URL := env_var_or_default("PROBEWARD_TEST_DATABASE_URL", db_url)

# The MySQL and MariaDB servers of `just dev-up`, for the database query sensors' live tests. The
# PostgreSQL sensor is tested against the database above.
export PROBEWARD_TEST_MYSQL_ADDR := env_var_or_default("PROBEWARD_TEST_MYSQL_ADDR", "127.0.0.1:54330")
export PROBEWARD_TEST_MYSQL_USER := env_var_or_default("PROBEWARD_TEST_MYSQL_USER", "root")
export PROBEWARD_TEST_MYSQL_PASSWORD := env_var_or_default("PROBEWARD_TEST_MYSQL_PASSWORD", "probeward")
export PROBEWARD_TEST_MYSQL_TLS := env_var_or_default("PROBEWARD_TEST_MYSQL_TLS", "1")
export PROBEWARD_TEST_MARIADB_ADDR := env_var_or_default("PROBEWARD_TEST_MARIADB_ADDR", "127.0.0.1:54331")
export PROBEWARD_TEST_MARIADB_USER := env_var_or_default("PROBEWARD_TEST_MARIADB_USER", "root")
export PROBEWARD_TEST_MARIADB_PASSWORD := env_var_or_default("PROBEWARD_TEST_MARIADB_PASSWORD", "probeward")

# The OpenBao of `just dev-up`, for the external credential store's tests. Development mode only.
export PROBEWARD_TEST_OPENBAO_ADDR := env_var_or_default("PROBEWARD_TEST_OPENBAO_ADDR", "http://127.0.0.1:54332")
export PROBEWARD_TEST_OPENBAO_TOKEN := env_var_or_default("PROBEWARD_TEST_OPENBAO_TOKEN", "probeward-dev")

default:
    @just --list

# Start PostgreSQL, Mailpit and the other test services for development and tests
dev-up:
    docker compose -f compose.dev.yml up -d --wait

# Stop the development services and delete their data
dev-down:
    docker compose -f compose.dev.yml down -v

# Format, lint and type-check
check:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# Run every Rust test except the capacity test
test: dev-up
    cargo test --workspace --all-features

# The Kubernetes sensors against a single-node k3s cluster in a privileged container, about a
# minute. PROBEWARD_TEST_K3S_CPUS limits its CPUs, default 2 (docs/dev/live-tests.md)
k3s-test:
    PROBEWARD_TEST_K3S=1 cargo test -p probeward-sensors --locked --test k8s_k3s -- --nocapture

# OpenBao TLS certificate login against a development OpenBao with TLS in its own container, a few
# seconds (docs/dev/live-tests.md)
openbao-tls-test:
    PROBEWARD_TEST_OPENBAO_TLS=1 cargo test -p probeward-server --locked --test runtime openbao::tls -- --nocapture

# Install the UI's dependencies from the lock file
ui-install:
    cd ui && pnpm install --frozen-lockfile

# Build the web UI into ui/dist, where the server build embeds it from
ui-build: ui-install
    cd ui && pnpm build

# The release binary with the UI embedded: target/release/probeward
build-release: ui-build
    cargo build --release --locked -p probeward-server --bin probeward

# Build the container image used by deploy/compose.yml
image tag="probeward:local":
    docker build -f deploy/Dockerfile -t {{tag}} .

# deb packages for amd64 and arm64 in dist/, built in containers (docs/releasing.md)
deb:
    packaging/build-debs.sh

# Lint the packages in dist/ with lintian, in a Debian container
deb-lint:
    packaging/lint-debs.sh

# Clippy for the Windows probe (x86_64-pc-windows-gnu), in the cross toolchain container
windows-check:
    packaging/windows/cargo.sh clippy --workspace --all-targets --all-features --locked -- -D warnings

# The Windows probe, dist/build/windows/probeward.exe, built in a container
windows-build:
    packaging/windows/build.sh --no-msi

# The Windows probe and its installer, dist/probeward-probe-<version>-x64.msi (docs/probes-windows.md)
windows-msi:
    packaging/windows/build.sh

# Debs, static binaries, the Windows probe and its MSI, container image, probe update files, the
# Compose installation, the installers and SHA256SUMS in dist/release/. PROBEWARD_BUILD_VERSION
# names a build that is not the workspace version (docs/releasing.md)
release-artifacts:
    packaging/release-artifacts.sh

# Check relative links between Markdown files and forbidden words
docs-check:
    python3 -I scripts/docs-check.py

# Install the documentation site's dependencies from its own lock file
docs-install:
    cd docs && pnpm install --frozen-lockfile

# Build the documentation site into docs/.vitepress/dist; fails on a dead link. DOCS_BASE sets the
# path it is served under (default /probeward/)
docs-build: docs-install
    cd docs && pnpm build

# Serve the documentation site with live reload
docs-dev: docs-install
    cd docs && pnpm dev

# Convert the pinned LibreNMS release and check the result against its recorded devices.
# Downloads the release into a cache outside the repository first (docs/librenms-import.md)
librenms-evidence:
    PROBEWARD_LIBRENMS_DIR="$(scripts/fetch-librenms.sh)" cargo test --release -p probeward-librenms --test evidence -- --nocapture

# Lint the shell scripts (uses shellcheck if installed, else its container image)
shellcheck:
    scripts/shellcheck.sh

# Check licences, advisories, bans and sources (needs `cargo install cargo-deny --locked`)
deny:
    cargo deny check

# Scan the history for secrets and the lock files for known vulnerabilities, as the nightly job does
# (needs gitleaks and osv-scanner installed)
scan:
    gitleaks git --redact --no-banner --exit-code 1 .
    osv-scanner scan source --recursive --config osv-scanner.toml .

# UI type-check, lint and unit tests
ui-check: ui-install
    cd ui && pnpm typecheck
    cd ui && pnpm lint
    cd ui && pnpm test

# Everything the main CI job runs. Needs PostgreSQL 18 and a docker CLI (see compose.dev.yml, or
# `just dev-up`). CI checks the Windows build in a job of its own: `just windows-check`.
ci:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    cargo test --workspace --all-features --locked
    just ui-check
    just docs-check
    just shellcheck
