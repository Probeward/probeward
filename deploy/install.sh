#!/bin/sh
# Install or update the reference Probeward stack on this host.
#
# What it does:
#   1. creates .env from .env.example with a random database password, if .env does not exist;
#   2. builds the Probeward image from this repository (or pulls it when PROBEWARD_IMAGE names a
#      registry image and --no-build is given);
#   3. starts the stack and waits until every service reports healthy;
#   4. prints the URL and the next step.
#
# It never overwrites an existing .env, and it never touches the vault key, which the server
# creates inside its own volume on first start. Running it again is safe.
#
# Options (all optional; they only matter when .env is created):
#   --domain NAME     site address: a domain name, an IP address or localhost
#   --http-port N     host port for HTTP (default 80)
#   --https-port N    host port for HTTPS (default 443)
#   --no-build        do not build the image, pull it instead
#   --help
set -eu

cd "$(dirname "$0")"

domain=""
http_port=""
https_port=""
build=1

usage() {
    sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --domain) [ $# -ge 2 ] || { echo "--domain needs a value" >&2; exit 2; }; domain=$2; shift 2 ;;
        --http-port) [ $# -ge 2 ] || { echo "--http-port needs a value" >&2; exit 2; }; http_port=$2; shift 2 ;;
        --https-port) [ $# -ge 2 ] || { echo "--https-port needs a value" >&2; exit 2; }; https_port=$2; shift 2 ;;
        --no-build) build=0; shift ;;
        --help|-h) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

need() {
    command -v "$1" >/dev/null 2>&1 || { echo "error: $1 is required but not installed" >&2; exit 1; }
}

need docker
docker compose version >/dev/null 2>&1 || {
    echo "error: the Docker Compose plugin (docker compose) is required" >&2
    exit 1
}

# Replace KEY=... in .env. Values here are names, ports and URLs, never containing | or &.
set_var() {
    sed "s|^$1=.*|$1=$2|" .env > .env.tmp && cat .env.tmp > .env && rm -f .env.tmp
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
    umask 077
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

url=$(get_var PROBEWARD_PUBLIC_URL)
echo
echo "Probeward is running."
echo "  Open:  $url"
echo "  Next:  create the first administrator in the browser. The setup page appears on the"
echo "         first visit and works once."
echo "  If the browser warns about the certificate, Caddy's local authority issued it; see"
echo "  docs/install.md (TLS) for how to trust it."
echo "  Back up the vault key now and keep it apart from database backups: docs/backup-restore.md."
