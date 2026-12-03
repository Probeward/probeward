#!/bin/sh
# Install or update the reference Probeward stack on this host.
#
# What it does:
#   1. creates .env from .env.example with a random database password, if .env does not exist;
#   2. builds the Probeward image from this repository, or pulls it: with --image, and with
#      --no-build when PROBEWARD_IMAGE in .env names a registry image;
#   3. starts the stack and waits until every service reports healthy;
#   4. with --with-librenms, imports device templates from that LibreNMS release;
#   5. prints the URL and the next step.
#
# It never overwrites an existing .env, and it never touches the vault key, which the server
# creates inside its own volume on first start. Running it again is safe.
#
# This is the installer of a checkout and of the directory the online installer (get.sh) made;
# get.sh downloads a release and then runs this script. See docs/install.md.
#
# Options (all optional; the first three only matter when .env is created):
#   --domain NAME            site address: a domain name, an IP address or localhost
#   --http-port N            host port for HTTP (default 80)
#   --https-port N           host port for HTTPS (default 443)
#   --no-build               do not build the image, pull it instead
#   --image REF              run this image, for example ghcr.io/probeward/probeward:0.3.0: writes
#                            it to .env as PROBEWARD_IMAGE and pulls it. Implies --no-build.
#   --probes                 turn on the listener remote probes connect to, by adding
#                            compose.probes.yml to COMPOSE_FILE in .env (docs/probes.md)
#   --probe-port N           host port of that listener (default 8443); with --probes
#   --with-librenms TAG      download the LibreNMS release TAG (for example 26.10.2) from GitHub
#                            and convert its device definitions into templates in the templates
#                            volume. Probeward ships nothing from LibreNMS: this downloads it at
#                            your request, and the templates written stay under LibreNMS's licence
#                            (GPL). Run again with a newer TAG to re-import. See
#                            docs/librenms-import.md.
#   --librenms-sha256 HEX    the SHA-256 the downloaded release must have. Without it, the
#                            checksum is printed, and checked only for the release pinned in
#                            ../scripts/fetch-librenms.sh.
#   --help
set -eu
umask 077

cd "$(dirname "$0")"

domain=""
http_port=""
https_port=""
build=1
image=""
probes=0
probe_port=""
librenms_tag=""
librenms_sha256=""

usage() {
    sed -n '2,38p' "$(basename "$0")" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --domain) [ $# -ge 2 ] || { echo "--domain needs a value" >&2; exit 2; }; domain=$2; shift 2 ;;
        --http-port) [ $# -ge 2 ] || { echo "--http-port needs a value" >&2; exit 2; }; http_port=$2; shift 2 ;;
        --https-port) [ $# -ge 2 ] || { echo "--https-port needs a value" >&2; exit 2; }; https_port=$2; shift 2 ;;
        --no-build) build=0; shift ;;
        --image) [ $# -ge 2 ] || { echo "--image needs a value" >&2; exit 2; }; image=$2; build=0; shift 2 ;;
        --probes) probes=1; shift ;;
        --probe-port) [ $# -ge 2 ] || { echo "--probe-port needs a value" >&2; exit 2; }; probe_port=$2; probes=1; shift 2 ;;
        --with-librenms) [ $# -ge 2 ] || { echo "--with-librenms needs a value" >&2; exit 2; }; librenms_tag=$2; shift 2 ;;
        --librenms-sha256) [ $# -ge 2 ] || { echo "--librenms-sha256 needs a value" >&2; exit 2; }; librenms_sha256=$2; shift 2 ;;
        --help|-h) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

# These go into .env through sed: a registry reference and a port, nothing else.
case "$image" in
    *[!0-9A-Za-z._:/@-]*) echo "error: --image takes an image reference such as ghcr.io/probeward/probeward:0.3.0" >&2; exit 2 ;;
esac
case "$probe_port" in
    *[!0-9]*) echo "error: --probe-port takes a port number" >&2; exit 2 ;;
esac

# The tag goes into a URL and a path: digits separated by single dots, nothing else.
if [ -n "$librenms_tag" ]; then
    case "$librenms_tag" in
        *[!0-9.]* | .* | *. | *..*)
            echo "error: --with-librenms takes a release tag such as 26.10.2" >&2
            exit 2 ;;
    esac
    [ "${#librenms_tag}" -le 32 ] || { echo "error: the LibreNMS tag is too long" >&2; exit 2; }
fi
if [ -n "$librenms_sha256" ]; then
    [ -n "$librenms_tag" ] || { echo "error: --librenms-sha256 needs --with-librenms" >&2; exit 2; }
    librenms_sha256=$(printf '%s' "$librenms_sha256" | tr 'A-F' 'a-f')
    case "$librenms_sha256" in
        *[!0-9a-f]*) echo "error: --librenms-sha256 takes 64 hexadecimal digits" >&2; exit 2 ;;
    esac
    [ "${#librenms_sha256}" = 64 ] || { echo "error: --librenms-sha256 takes 64 hexadecimal digits" >&2; exit 2; }
fi

need() {
    command -v "$1" >/dev/null 2>&1 || { echo "error: $1 is required but not installed" >&2; exit 1; }
}

need docker
if [ -n "$librenms_tag" ]; then
    need curl
    need tar
    need sha256sum
fi
docker compose version >/dev/null 2>&1 || {
    echo "error: the Docker Compose plugin (docker compose) is required" >&2
    exit 1
}

# Replace KEY=... in .env, or add the line when an older .env does not have it. Values here are
# names, ports, URLs and image references, never containing | or &.
set_var() {
    if grep -q "^$1=" .env; then
        sed "s|^$1=.*|$1=$2|" .env > .env.tmp && cat .env.tmp > .env && rm -f .env.tmp
    else
        printf '%s=%s\n' "$1" "$2" >> .env
    fi
}

# Read KEY from .env.
get_var() {
    sed -n "s/^$1=//p" .env | tail -n 1
}

random_password() {
    # 192 bits as hex: no characters that need escaping in a URL.
    head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'
}

if [ -e .env ]; then
    echo "Keeping the existing .env."
else
    [ -r .env.example ] || { echo "error: .env.example is missing" >&2; exit 1; }
    cp .env.example .env
    set_var POSTGRES_PASSWORD "$(random_password)"
    if [ -n "$domain" ]; then
        set_var PROBEWARD_SITE_ADDRESS "$domain"
    fi
    [ -z "$http_port" ] || set_var PROBEWARD_HTTP_PORT "$http_port"
    [ -z "$https_port" ] || set_var PROBEWARD_HTTPS_PORT "$https_port"
    site=$(get_var PROBEWARD_SITE_ADDRESS)
    port=$(get_var PROBEWARD_HTTPS_PORT)
    if [ "$port" = "443" ]; then
        set_var PROBEWARD_PUBLIC_URL "https://$site"
    else
        set_var PROBEWARD_PUBLIC_URL "https://$site:$port"
    fi
    echo "Created .env with a random database password. Review it before going live."
fi

if [ -n "$image" ] && [ "$(get_var PROBEWARD_IMAGE)" != "$image" ]; then
    set_var PROBEWARD_IMAGE "$image"
    echo "Set PROBEWARD_IMAGE=$image in .env."
fi

# The probe listener is one more Compose file, named in COMPOSE_FILE. A value that is already
# there (the telemetry file, for example) is kept and extended.
if [ "$probes" = 1 ]; then
    files=$(get_var COMPOSE_FILE)
    case ":$files:" in
        *:compose.probes.yml:*) ;;
        *)
            set_var COMPOSE_FILE "${files:-compose.yml}:compose.probes.yml"
            echo "Turned on the probe listener (COMPOSE_FILE in .env). Open its port in the firewall."
            ;;
    esac
    [ -z "$probe_port" ] || set_var PROBEWARD_PROBE_PORT "$probe_port"
fi

if [ "$build" = 1 ]; then
    echo "Pulling PostgreSQL and Caddy images..."
    docker compose pull --quiet postgres caddy
    echo "Building the Probeward image (the first build takes several minutes)..."
    docker compose build probeward
else
    echo "Pulling images..."
    docker compose pull --quiet
fi

echo "Starting the stack..."
if ! docker compose up -d --wait --wait-timeout 240; then
    echo "error: the stack did not become healthy. Look at the logs with:" >&2
    echo "    docker compose logs --tail 100" >&2
    exit 1
fi

# Download the release, keep only what the importer reads, and run the importer in a one-off
# container of the probeward service, which has the templates volume and PROBEWARD_TEMPLATE_DIR.
# The importer replaces the files it wrote before, so running this again re-imports.
import_librenms() {
    tag=$1
    expected=$2
    # The release checksum pinned for the importer's evidence test, when the tag is that release.
    pinned_script=../scripts/fetch-librenms.sh
    if [ -z "$expected" ] && [ -r "$pinned_script" ] \
        && [ "$(sed -n 's/^version="\(.*\)"$/\1/p' "$pinned_script")" = "$tag" ]; then
        expected=$(sed -n 's/^sha256="\([0-9a-f]\{64\}\)"$/\1/p' "$pinned_script")
    fi

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM

    echo "Downloading LibreNMS $tag from GitHub (Probeward ships nothing from LibreNMS)..."
    if ! curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' --tlsv1.2 \
        --output "$tmp/librenms.tar.gz" \
        "https://codeload.github.com/librenms/librenms/tar.gz/refs/tags/$tag"; then
        echo "error: cannot download LibreNMS $tag; is it a release tag?" >&2
        exit 1
    fi
    got=$(sha256sum "$tmp/librenms.tar.gz" | cut -d' ' -f1)
    echo "SHA-256 of the download: $got"
    if [ -n "$expected" ]; then
        if [ "$got" != "$expected" ]; then
            echo "error: checksum mismatch: expected $expected" >&2
            exit 1
        fi
        echo "It matches the expected checksum."
    else
        echo "No checksum to compare with; pass --librenms-sha256 to have it checked."
    fi

    # The extracted tree must be readable by the container's user (uid 10001), so it is the one
    # thing here not made under umask 077. Nothing in it is secret, and the directory above it
    # stays private: the bind mount does not need it to be traversable.
    src="$tmp/src"
    top="librenms-$tag"
    if ! (umask 022 && mkdir "$src" \
        && tar -xzf "$tmp/librenms.tar.gz" -C "$src" --strip-components=1 \
            --no-same-owner --no-same-permissions \
            "$top/resources/definitions" "$top/mibs" "$top/includes/discovery" \
            "$top/LibreNMS/OS" "$top/LibreNMS/Util/Version.php" "$top/composer.json"); then
        echo "error: the download is not a LibreNMS release with the files the importer reads" >&2
        exit 1
    fi
    rm -f "$tmp/librenms.tar.gz"

    echo "Converting the LibreNMS definitions into device templates..."
    if ! docker compose run --rm -T --no-deps -v "$src:/librenms:ro" probeward \
        admin import-librenms /librenms --apply > "$tmp/import.log" 2>&1; then
        tail -n 20 "$tmp/import.log" >&2
        echo "error: the LibreNMS import failed" >&2
        exit 1
    fi
    grep -E '^[0-9]+ systems: |^[0-9]+ new, |^Wrote ' "$tmp/import.log" || true
    echo "The full report is librenms/import-report.json in the templates volume."

    rm -rf "$tmp"
    trap - EXIT HUP INT TERM
}

if [ -n "$librenms_tag" ]; then
    import_librenms "$librenms_tag" "$librenms_sha256"
fi

url=$(get_var PROBEWARD_PUBLIC_URL)
echo
echo "Probeward is running."
echo "  Open:  $url"
echo "  Next:  create the first administrator in the browser. The setup page appears on the"
echo "         first visit and works once."
echo "  If the browser warns about the certificate, Caddy's local authority issued it; see"
echo "  docs/install.md (TLS) for how to trust it."
echo "  Back up the vault key now and keep it apart from database backups: docs/backup-restore.md."
