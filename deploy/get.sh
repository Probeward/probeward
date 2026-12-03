#!/bin/sh
# Install Probeward on this host from a published release, or update an installation this script
# made. Every release carries it as install.sh:
#
#   curl -fsSL https://github.com/Probeward/probeward/releases/latest/download/install.sh \
#       | sudo sh -s -- --domain monitor.example.org
#
# What it does:
#   1. finds the newest release of the channel and downloads its Compose files, checked against
#      the release's SHA256SUMS (and, when cosign is installed, the signature of that file);
#   2. on an update, backs the installation up first (./backup.sh) and keeps the three newest of
#      these backups;
#   3. puts the files in the installation directory, never touching .env, and runs ./install.sh
#      there with the release's image from the registry: nothing is built on this host;
#   4. with --auto-update, installs a systemd timer that runs this script again.
#
# Running it again updates. The installed copy is get.sh in the installation directory, and it
# remembers the channel: `sudo /opt/probeward/get.sh` is the whole update. See docs/install.md.
#
# Options (all optional):
#   --domain NAME            the address you open Probeward at: a DNS name or an IP address
#   --http-port N            host port for HTTP (default 80)
#   --https-port N           host port for HTTPS (default 443)
#                            These three apply when the installation is created; edit .env later.
#   --probes                 turn on the listener remote probes connect to (docs/probes.md)
#   --probe-port N           host port of that listener (default 8443)
#   --channel NAME           stable: the latest release. edge: the newest build of the main
#                            branch, for testing. The default is the channel of the release this
#                            script came from, or the one the installation already follows.
#   --version VERSION        install exactly this release, for example 0.3.0, and stay on it
#   --dir DIR                the installation directory (default /opt/probeward)
#   --import DIR             take the settings (.env) of an installation made from a checkout,
#                            whose deploy directory is DIR. Its containers and volumes carry on
#                            under the new directory; the checkout is not needed afterwards.
#   --auto-update WHEN       daily, hourly or off: a systemd timer that runs this script
#   --install-docker         install Docker with Docker's own script (get.docker.com) if this
#                            host has none
#   --with-librenms TAG      import device templates from that LibreNMS release
#   --librenms-sha256 HEX    the checksum that download must have (docs/librenms-import.md)
#   --no-backup              do not back up before an update
#   --allow-downgrade        install an older version over a newer one. The database only moves
#                            forward, so the older version may refuse it: docs/upgrade.md
#   --unattended             for the timer: say nothing when there is nothing to do, and never
#                            downgrade
#   --help
#
# Environment, for mirrors, hosts without internet access and tests:
#   PROBEWARD_DOWNLOAD_URL   where the release's files are, instead of GitHub
#   PROBEWARD_IMAGE_REPO     the image without its tag, instead of ghcr.io/probeward/probeward
set -eu

# Which release this copy follows when nothing else says so. A release build sets both.
default_channel=stable
default_version=

github=https://github.com/Probeward/probeward
default_image_repo=ghcr.io/probeward/probeward

# The whole script is one function, called on the last line: a download that stops half way runs
# nothing, and an update can replace the file while it runs.
main() {
    umask 077

    dir=/opt/probeward
    domain="" http_port="" https_port="" probes="" probe_port=""
    channel="" version="" import="" auto_update="" install_docker=""
    librenms_tag="" librenms_sha256="" backup=yes allow_downgrade="" unattended=""

    while [ $# -gt 0 ]; do
        case "$1" in
            --domain) need_value "$@"; domain=$2; shift 2 ;;
            --http-port) need_value "$@"; http_port=$2; shift 2 ;;
            --https-port) need_value "$@"; https_port=$2; shift 2 ;;
            --probes) probes=yes; shift ;;
            --probe-port) need_value "$@"; probe_port=$2; probes=yes; shift 2 ;;
            --channel) need_value "$@"; channel=$2; shift 2 ;;
            --version) need_value "$@"; version=${2#v}; shift 2 ;;
            --dir) need_value "$@"; dir=$2; shift 2 ;;
            --import) need_value "$@"; import=$2; shift 2 ;;
            --auto-update) need_value "$@"; auto_update=$2; shift 2 ;;
            --install-docker) install_docker=yes; shift ;;
            --with-librenms) need_value "$@"; librenms_tag=$2; shift 2 ;;
            --librenms-sha256) need_value "$@"; librenms_sha256=$2; shift 2 ;;
            --no-backup) backup=""; shift ;;
            --allow-downgrade) allow_downgrade=yes; shift ;;
            --unattended) unattended=yes; shift ;;
            --help | -h) usage; exit 0 ;;
            *) echo "unknown option: $1" >&2; echo "Run with --help for the options." >&2; exit 2 ;;
        esac
    done

    case "$channel" in
        "" | stable | edge) ;;
        *) die "--channel takes stable or edge" ;;
    esac
    case "$auto_update" in
        "" | daily | hourly | off) ;;
        *) die "--auto-update takes daily, hourly or off" ;;
    esac
    [ -z "$version" ] || check_version "$version"
    if [ -n "$version" ] && [ -n "$channel" ]; then
        die "give --channel or --version, not both"
    fi
    # The directory is written into a systemd unit, so it is kept to plain characters.
    case "$dir" in
        *[!0-9A-Za-z/._-]*) die "--dir takes a path of letters, digits, / . _ and -" ;;
        /*) ;;
        *) die "--dir takes an absolute path" ;;
    esac

    for tool in tar sha256sum sed grep mktemp cmp install; do
        command -v "$tool" > /dev/null 2>&1 || die "$tool is required but not installed"
    done
    if command -v curl > /dev/null 2>&1; then
        downloader=curl
    elif command -v wget > /dev/null 2>&1; then
        downloader=wget
    else
        die "curl or wget is required but neither is installed"
    fi

    # The directory, and whether this user may write it.
    if [ -d "$dir" ]; then
        [ -w "$dir" ] || die "cannot write to $dir: run this as root (sudo), or give --dir"
    else
        mkdir -p "$dir" 2> /dev/null || die "cannot create $dir: run this as root (sudo), or give --dir"
    fi
    chmod 0700 "$dir"

    # What the installation follows already, unless the command line says otherwise.
    conf=$dir/install.conf
    download_url=${PROBEWARD_DOWNLOAD_URL:-}
    image_repo=${PROBEWARD_IMAGE_REPO:-}
    if [ -r "$conf" ]; then
        if [ -z "$channel" ] && [ -z "$version" ]; then
            channel=$(conf_get channel)
            version=$(conf_get version)
        fi
        [ -n "$download_url" ] || download_url=$(conf_get download_url)
        [ -n "$image_repo" ] || image_repo=$(conf_get image_repo)
        [ -n "$auto_update" ] || auto_update=$(conf_get auto_update)
    fi
    if [ -z "$channel" ] && [ -z "$version" ]; then
        channel=$default_channel
        version=$default_version
    fi
    [ -z "$version" ] || check_version "$version"
    custom_source=$download_url
    [ -n "$image_repo" ] || image_repo=$default_image_repo
    if [ -z "$download_url" ]; then
        if [ -n "$version" ]; then
            download_url=$github/releases/download/v$version
        elif [ "$channel" = edge ]; then
            download_url=$github/releases/download/edge
        else
            download_url=$github/releases/latest/download
        fi
    fi

    installed=""
    [ ! -r "$dir/VERSION" ] || installed=$(head -n 1 "$dir/VERSION")
    if [ -n "$import" ]; then
        [ -r "$import/.env" ] || die "$import/.env does not exist: --import takes the deploy directory of a checkout"
        [ ! -e "$dir/.env" ] || die "$dir already has an installation (.env); --import is for a new directory"
    fi

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM

    # --- Which version, and its files -----------------------------------------------------------
    if ! fetch "$download_url/SHA256SUMS" "$tmp/SHA256SUMS"; then
        echo "error: cannot download $download_url/SHA256SUMS" >&2
        if [ -z "$version" ] && [ "$channel" = stable ]; then
            echo "If no release has been published yet, the builds of the main branch are on the" >&2
            echo "edge channel: run again with --channel edge." >&2
        fi
        exit 1
    fi
    bundle=$(sed -n 's/^[0-9a-f]\{64\}[ *] *\(probeward-[0-9A-Za-z.-]*-deploy\.tar\.gz\)$/\1/p' "$tmp/SHA256SUMS" | head -n 1)
    [ -n "$bundle" ] || die "the release at $download_url has no Compose files (probeward-<version>-deploy.tar.gz)"
    new=${bundle#probeward-}
    new=${new%-deploy.tar.gz}
    check_version "$new"
    if [ -n "$version" ] && [ "$new" != "$version" ]; then
        die "$download_url holds version $new, not the $version that was asked for"
    fi

    if [ "$new" = "$installed" ] && [ -n "$unattended" ]; then
        exit 0
    fi
    if [ -n "$installed" ] && [ "$new" != "$installed" ] && older "$new" "$installed"; then
        if [ -n "$unattended" ]; then
            echo "Probeward $installed is installed and the $channel channel has the older $new; nothing is changed."
            exit 0
        fi
        [ -n "$allow_downgrade" ] || {
            echo "error: Probeward $installed is installed and this would install the older $new." >&2
            echo "The database only moves forward, so an older version may refuse to start on it." >&2
            echo "Read docs/upgrade.md (Rolling back); --allow-downgrade does it anyway." >&2
            exit 1
        }
    fi

    # --- Docker ---------------------------------------------------------------------------------
    if ! command -v docker > /dev/null 2>&1; then
        if [ -n "$install_docker" ]; then
            [ "$(id -u)" = 0 ] || die "installing Docker needs root: run this with sudo"
            echo "Installing Docker with Docker's own script (https://get.docker.com)..."
            fetch https://get.docker.com "$tmp/get-docker.sh" || die "cannot download https://get.docker.com"
            sh "$tmp/get-docker.sh"
        else
            echo "error: Docker is not installed." >&2
            echo "Run this again with --install-docker to have it installed with Docker's own script," >&2
            echo "or install Docker Engine and the Compose plugin yourself: https://docs.docker.com/engine/install/" >&2
            exit 1
        fi
    fi
    docker compose version > /dev/null 2>&1 || die "the Docker Compose plugin (docker compose) is required"
    docker info > /dev/null 2>&1 || die "cannot talk to Docker: is it running, and may this user use it?"

    if [ "$new" = "$installed" ]; then
        echo "Probeward $new is installed already; making sure it runs."
    else
        fetch "$download_url/$bundle" "$tmp/$bundle" || die "cannot download $download_url/$bundle"
        (cd "$tmp" && grep " [ *]\{0,1\}$bundle\$" SHA256SUMS | sha256sum -c - > /dev/null 2>&1) \
            || die "$bundle does not match its checksum in SHA256SUMS"
        verify_signature
        mkdir "$tmp/files"
        tar -xzf "$tmp/$bundle" -C "$tmp/files" --no-same-owner
        [ "$(head -n 1 "$tmp/files/VERSION")" = "$new" ] || die "$bundle does not hold version $new"

        if [ -n "$installed" ]; then
            echo "Updating Probeward $installed to $new in $dir."
            backup_first "$installed"
            place_files
        else
            echo "Installing Probeward $new in $dir."
            place_files
            if [ -n "$import" ]; then
                cp "$import/.env" "$dir/.env"
                chmod 0600 "$dir/.env"
                echo "Took the settings from $import/.env."
                backup_first imported
            fi
        fi
    fi

    old_image=""
    [ ! -r "$dir/.env" ] || old_image=$(sed -n 's/^PROBEWARD_IMAGE=//p' "$dir/.env" | tail -n 1)
    image=$image_repo:$new

    set -- --image "$image"
    [ -z "$domain" ] || set -- "$@" --domain "$domain"
    [ -z "$http_port" ] || set -- "$@" --http-port "$http_port"
    [ -z "$https_port" ] || set -- "$@" --https-port "$https_port"
    [ -z "$probes" ] || set -- "$@" --probes
    [ -z "$probe_port" ] || set -- "$@" --probe-port "$probe_port"
    [ -z "$librenms_tag" ] || set -- "$@" --with-librenms "$librenms_tag"
    [ -z "$librenms_sha256" ] || set -- "$@" --librenms-sha256 "$librenms_sha256"
    if ! "$dir/install.sh" "$@"; then
        echo "error: Probeward $new did not start." >&2
        [ -z "${backup_dir:-}" ] || echo "The backup made before the update is $dir/$backup_dir; docs/upgrade.md says how to go back." >&2
        exit 1
    fi
    printf '%s\n' "$new" > "$dir/VERSION"

    # The image of the version that was replaced is of no further use, and on the edge channel
    # they would pile up.
    if [ -n "$old_image" ] && [ "$old_image" != "$image" ] && [ "$old_image" != probeward:local ]; then
        docker image rm "$old_image" > /dev/null 2>&1 || true
    fi

    {
        echo "# Written by get.sh: what this installation follows. Change it by running get.sh"
        echo "# with --channel, --version or --auto-update."
        echo "channel=$channel"
        echo "version=$version"
        echo "download_url=$custom_source"
        echo "image_repo=${PROBEWARD_IMAGE_REPO:-$(conf_get image_repo)}"
        echo "auto_update=$auto_update"
    } > "$conf.tmp"
    mv -f "$conf.tmp" "$conf"

    set_timer "$auto_update"

    if [ -z "$unattended" ]; then
        echo
        if [ -n "$version" ]; then
            echo "This installation stays on version $version. To move it: $dir/get.sh --channel stable"
        else
            echo "To update to the newest release of the $channel channel: $dir/get.sh"
        fi
        case "$auto_update" in
            daily | hourly) echo "It also updates itself $auto_update (systemctl list-timers probeward-update.timer)." ;;
            *) echo "To have it update itself: $dir/get.sh --auto-update daily" ;;
        esac
    else
        echo "Probeward is now at $new."
    fi
}

usage() {
    # The header of this file, when it is a file; piped into a shell there is nothing to read.
    if [ -r "$0" ] && grep -q '^# Install Probeward on this host' "$0" 2> /dev/null; then
        sed -n '2,49p' "$0" | sed 's/^# \{0,1\}//'
    else
        echo "Options are described at the top of the script and in docs/install.md:"
        echo "  $github/blob/main/deploy/get.sh"
    fi
}

die() {
    echo "error: $*" >&2
    exit 1
}

need_value() {
    [ $# -ge 2 ] || die "$1 needs a value"
}

# A version becomes part of a URL, a file name and an image tag.
check_version() {
    case "$1" in
        "" | *[!0-9A-Za-z.-]* | -* | .*) die "'$1' is not a version" ;;
    esac
    [ "${#1}" -le 64 ] || die "the version is too long"
}

conf_get() {
    [ -r "$conf" ] || return 0
    sed -n "s/^$1=//p" "$conf" | tail -n 1
}

# fetch URL FILE. HTTPS only, redirects included, unless the source was given by hand.
fetch() {
    if [ "$downloader" = curl ]; then
        case "$1" in
            https://*) curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
                --tlsv1.2 --retry 3 --output "$2" "$1" ;;
            *) curl --fail --location --silent --show-error --retry 3 --output "$2" "$1" ;;
        esac
    else
        wget --quiet --tries 3 --output-document "$2" "$1"
    fi
}

# older A B: version A sorts before version B. A pre-release (0.3.0-dev.412, 0.3.0-rc.1) sorts
# before its release, which version sort does once the hyphen is a tilde. Where sort has no
# version order nothing is called older, and the check is left to the reader of the changelog.
older() {
    [ "$1" != "$2" ] || return 1
    a=$(printf '%s' "$1" | sed 's/-/~/')
    b=$(printf '%s' "$2" | sed 's/-/~/')
    first=$(printf '%s\n%s\n' "$a" "$b" | sort -V 2> /dev/null | head -n 1) || return 1
    [ -n "$first" ] && [ "$first" = "$a" ]
}

# The checksums are signed by the workflow that built the release. Verifying needs cosign, which
# most hosts do not have: without it the download is still checked against SHA256SUMS, fetched
# over HTTPS from the same release.
verify_signature() {
    [ -z "$custom_source" ] || return 0
    if ! command -v cosign > /dev/null 2>&1; then
        echo "cosign is not installed: the files are checked against SHA256SUMS, whose signature is not verified."
        return 0
    fi
    fetch "$download_url/SHA256SUMS.cosign.bundle" "$tmp/SHA256SUMS.cosign.bundle" \
        || die "cannot download the signature of SHA256SUMS"
    cosign verify-blob --bundle "$tmp/SHA256SUMS.cosign.bundle" \
        --certificate-identity-regexp "^$github/\.github/workflows/(release\.yml@refs/tags/v|edge\.yml@refs/heads/main\$)" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        "$tmp/SHA256SUMS" > /dev/null 2>&1 \
        || die "the signature of SHA256SUMS does not verify: the release is not what the project's workflows built"
    echo "The signature of SHA256SUMS verifies."
}

# Back up before the new version touches the database, and keep the three newest of these.
backup_first() {
    [ -n "$backup" ] || return 0
    [ -x "$dir/backup.sh" ] && [ -r "$dir/.env" ] || return 0
    if [ -z "$(cd "$dir" && docker compose ps --status running --quiet postgres 2> /dev/null)" ]; then
        echo "The database is not running, so no backup is made before the update."
        return 0
    fi
    backup_dir=backups/pre-update-$1-$(date -u +%Y%m%dT%H%M%SZ)
    echo "Backing up to $dir/$backup_dir first..."
    (cd "$dir" && mkdir -p backups && ./backup.sh --output "$backup_dir" > "$tmp/backup.log" 2>&1) || {
        tail -n 20 "$tmp/backup.log" >&2
        die "the backup failed, so nothing was changed. --no-backup updates without one."
    }
    # shellcheck disable=SC2012 # the names are made above: no spaces, sorted by their timestamp
    (cd "$dir/backups" && ls -1d pre-update-* 2> /dev/null | sed 's/.*-\([0-9]*T[0-9]*Z\)$/\1 &/' | sort -r \
        | sed -n '4,$s/^[^ ]* //p' | while read -r old; do rm -rf -- "$old"; done)
}

# Move the release's files into the installation directory. Each one is renamed into place, so
# the copy of this script that is running is not written to while the shell reads it.
place_files() {
    (cd "$tmp/files" && find . -type d) | while read -r d; do
        mkdir -p "$dir/$d"
    done
    (cd "$tmp/files" && find . -type f ! -name VERSION) | while read -r f; do
        cp -p "$tmp/files/$f" "$dir/$f.new"
        mv -f "$dir/$f.new" "$dir/$f"
    done
}

# The timer that runs this script. off removes it; an empty value leaves things as they are.
set_timer() {
    unit=/etc/systemd/system/probeward-update
    case "$1" in
        daily) calendar="*-*-* 03:30:00" spread=1h ;;
        hourly) calendar=hourly spread=10m ;;
        off)
            if [ -e "$unit.timer" ]; then
                systemctl disable --now probeward-update.timer > /dev/null 2>&1 || true
                rm -f "$unit.timer" "$unit.service"
                systemctl daemon-reload
                echo "Automatic updates are off."
            fi
            return 0 ;;
        *) return 0 ;;
    esac
    if [ "$(id -u)" != 0 ] || ! command -v systemctl > /dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
        echo "Automatic updates need root and systemd: no timer was installed. Run $dir/get.sh from cron instead." >&2
        return 0
    fi
    cat > "$tmp/update.service" <<EOF
[Unit]
Description=Update Probeward to the newest release of its channel
Documentation=$github/blob/main/docs/upgrade.md
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
Environment=HOME=/root
ExecStart=$dir/get.sh --unattended --dir $dir
EOF
    cat > "$tmp/update.timer" <<EOF
[Unit]
Description=Update Probeward $1

[Timer]
OnCalendar=$calendar
RandomizedDelaySec=$spread
Persistent=true

[Install]
WantedBy=timers.target
EOF
    # Nothing to do when the units are in place: the timer itself runs this, every time.
    if cmp -s "$tmp/update.service" "$unit.service" && cmp -s "$tmp/update.timer" "$unit.timer" \
        && systemctl is-enabled --quiet probeward-update.timer 2> /dev/null; then
        return 0
    fi
    install -m 0644 "$tmp/update.service" "$unit.service"
    install -m 0644 "$tmp/update.timer" "$unit.timer"
    systemctl daemon-reload
    systemctl enable probeward-update.timer > /dev/null 2>&1
    # A changed schedule takes effect only when the timer starts again.
    systemctl restart probeward-update.timer
    echo "Automatic updates are on: $1."
}

main "$@"
