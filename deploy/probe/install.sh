#!/bin/sh
# Install a Probeward remote probe on this Linux host from a published release, as the systemd
# service probeward-probe. Every release carries it as install-probe.sh:
#
#   curl -fsSL https://github.com/Probeward/probeward/releases/latest/download/install-probe.sh \
#       | sudo sh -s -- --core core.example.org:8443 --token PWP1-...
#
# What it does:
#   1. downloads the static binary for this machine and the unit, checked against the release's
#      SHA256SUMS;
#   2. creates the user probeward-probe, /opt/probeward-probe for the binary (the probe owns it,
#      so that it can update itself), /etc/probeward-probe/probe.env and the state directory
#      /var/lib/probeward-probe, and runs the binary once to see that it is the right version;
#   3. leaves the pairing token in the state directory, where the probe reads it once and
#      deletes it: it is written to no unit and no settings file;
#   4. lets the probe's group send pings if the kernel setting allows nobody;
#   5. enables and starts the service.
#
# After that the core keeps the probe up to date. Running this again replaces the binary and the
# unit and keeps the settings, the identity and the buffer. See docs/probes.md.
#
# Options:
#   --core HOST:PORT     the core's probe listener. Required for the first installation.
#   --token TOKEN        the pairing token from Settings, Probes. `--token -` asks for it on the
#                        terminal, which keeps it out of the command line and the shell history.
#                        PROBEWARD_PROBE_PAIRING_TOKEN in the environment works too.
#   --channel NAME       stable: the latest release. edge: the newest build of the main branch.
#                        The default is the channel of the release this script came from.
#   --version VERSION    install exactly this release, for example 0.3.0
#   --uninstall          stop and remove the service, the binary and the unit; the settings and
#                        the state stay. With --purge they go too, and the user with them.
#   --help
#
# Environment, for mirrors, hosts without internet access and tests:
#   PROBEWARD_DOWNLOAD_URL   where the release's files are, instead of GitHub
set -eu

# Which release this copy follows when nothing else says so. A release build sets both.
default_channel=stable
default_version=

github=https://github.com/Probeward/probeward
user=probeward-probe
bin_dir=/opt/probeward-probe
etc_dir=/etc/probeward-probe
state_dir=/var/lib/probeward-probe
unit=/etc/systemd/system/probeward-probe.service
sysctl_file=/etc/sysctl.d/60-probeward-probe.conf

# One function, called on the last line: a download that stops half way runs nothing.
main() {
    umask 077
    core="" token=${PROBEWARD_PROBE_PAIRING_TOKEN:-} channel="" version="" uninstall="" purge=""

    while [ $# -gt 0 ]; do
        case "$1" in
            --core) need_value "$@"; core=$2; shift 2 ;;
            --token) need_value "$@"; token=$2; shift 2 ;;
            --channel) need_value "$@"; channel=$2; shift 2 ;;
            --version) need_value "$@"; version=${2#v}; shift 2 ;;
            --uninstall) uninstall=yes; shift ;;
            --purge) purge=yes; uninstall=yes; shift ;;
            --help | -h) usage; exit 0 ;;
            *) echo "unknown option: $1" >&2; echo "Run with --help for the options." >&2; exit 2 ;;
        esac
    done

    [ "$(id -u)" = 0 ] || die "this installs a system service: run it as root (sudo)"
    command -v systemctl > /dev/null 2>&1 && [ -d /run/systemd/system ] \
        || die "this host does not run systemd; start 'probeward probe' your own way (docs/probes.md)"

    if [ -n "$uninstall" ]; then
        remove "$purge"
        exit 0
    fi

    case "$channel" in
        "" | stable | edge) ;;
        *) die "--channel takes stable or edge" ;;
    esac
    if [ -n "$version" ] && [ -n "$channel" ]; then
        die "give --channel or --version, not both"
    fi
    if [ -z "$channel" ] && [ -z "$version" ]; then
        channel=$default_channel
        version=$default_version
    fi
    [ -z "$version" ] || check_version "$version"

    # The address goes into a settings file read by systemd: a host name or address and a port.
    case "$core" in
        "") [ -r "$etc_dir/probe.env" ] || die "--core HOST:PORT is required: the core's probe listener" ;;
        *[!][0-9A-Za-z.:_-]* | *[!0-9] | :*) die "--core takes HOST:PORT, for example core.example.org:8443" ;;
        *:*) ;;
        *) die "--core takes HOST:PORT, for example core.example.org:8443" ;;
    esac
    if [ "$token" = - ]; then
        [ -r /dev/tty ] || die "--token - needs a terminal to ask on"
        printf 'Pairing token: ' > /dev/tty
        IFS= read -r token < /dev/tty
    fi
    case "$token" in
        *[!0-9A-Za-z._-]*) die "that is not a pairing token: it looks like PWP1-..." ;;
    esac

    case "$(uname -m)" in
        x86_64 | amd64) arch=amd64 ;;
        aarch64 | arm64) arch=arm64 ;;
        *) die "there is no probe binary for $(uname -m); x86-64 and ARM64 are built" ;;
    esac
    [ "$(uname -s)" = Linux ] || die "this installs the Linux probe; for Windows see docs/probes-windows.md"

    for tool in tar sha256sum sed grep mktemp install; do
        command -v "$tool" > /dev/null 2>&1 || die "$tool is required but not installed"
    done
    if command -v curl > /dev/null 2>&1; then
        downloader=curl
    elif command -v wget > /dev/null 2>&1; then
        downloader=wget
    else
        die "curl or wget is required but neither is installed"
    fi

    download_url=${PROBEWARD_DOWNLOAD_URL:-}
    if [ -z "$download_url" ]; then
        if [ -n "$version" ]; then
            download_url=$github/releases/download/v$version
        elif [ "$channel" = edge ]; then
            download_url=$github/releases/download/edge
        else
            download_url=$github/releases/latest/download
        fi
    fi

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM

    if ! fetch "$download_url/SHA256SUMS" "$tmp/SHA256SUMS"; then
        echo "error: cannot download $download_url/SHA256SUMS" >&2
        if [ -z "$version" ] && [ "$channel" = stable ]; then
            echo "If no release has been published yet, the builds of the main branch are on the" >&2
            echo "edge channel: run again with --channel edge." >&2
        fi
        exit 1
    fi
    binary=$(sed -n "s/^[0-9a-f]\{64\}[ *] *\(probeward-[0-9A-Za-z.-]*-linux-$arch\)\$/\1/p" "$tmp/SHA256SUMS" | head -n 1)
    bundle=$(sed -n 's/^[0-9a-f]\{64\}[ *] *\(probeward-[0-9A-Za-z.-]*-deploy\.tar\.gz\)$/\1/p' "$tmp/SHA256SUMS" | head -n 1)
    [ -n "$binary" ] && [ -n "$bundle" ] || die "the release at $download_url has no probe for linux-$arch"
    new=${binary#probeward-}
    new=${new%-linux-"$arch"}
    check_version "$new"

    echo "Downloading the Probeward probe $new for linux-$arch..."
    for f in "$binary" "$bundle"; do
        fetch "$download_url/$f" "$tmp/$f" || die "cannot download $download_url/$f"
        (cd "$tmp" && grep " [ *]\{0,1\}$f\$" SHA256SUMS | sha256sum -c - > /dev/null 2>&1) \
            || die "$f does not match its checksum in SHA256SUMS"
    done
    mkdir "$tmp/files"
    tar -xzf "$tmp/$bundle" -C "$tmp/files" --no-same-owner ./probe/probeward-probe.service ./probe/probe.env.example

    # --- The user, the directories and the files ------------------------------------------------
    if ! id "$user" > /dev/null 2>&1; then
        nologin=/usr/sbin/nologin
        [ -x "$nologin" ] || nologin=/sbin/nologin
        useradd --system --user-group --home-dir "$state_dir" --no-create-home --shell "$nologin" "$user"
    fi
    install -d -o "$user" -g "$user" -m 0755 "$bin_dir"
    install -d -o root -g "$user" -m 0750 "$etc_dir"
    install -d -o "$user" -g "$user" -m 0700 "$state_dir"

    # Asked for its version where it will live, because a temporary directory is often mounted
    # noexec. Then renamed into place: the running probe keeps the file it was started from until
    # it restarts.
    install -o "$user" -g "$user" -m 0755 "$tmp/$binary" "$bin_dir/probeward.new"
    printed=$("$bin_dir/probeward.new" version 2> /dev/null || true)
    if [ "$printed" != "probeward $new" ]; then
        rm -f "$bin_dir/probeward.new"
        die "the downloaded binary says '$printed', not 'probeward $new'"
    fi
    mv -f "$bin_dir/probeward.new" "$bin_dir/probeward"

    if [ ! -e "$etc_dir/probe.env" ]; then
        sed -e "s|^PROBEWARD_PROBE_CORE_URL=.*|PROBEWARD_PROBE_CORE_URL=$core|" \
            -e '/^# The pairing token/,/^PROBEWARD_PROBE_PAIRING_TOKEN=/d' \
            "$tmp/files/probe/probe.env.example" > "$tmp/probe.env"
        install -o root -g "$user" -m 0640 "$tmp/probe.env" "$etc_dir/probe.env"
    elif [ -n "$core" ]; then
        sed "s|^PROBEWARD_PROBE_CORE_URL=.*|PROBEWARD_PROBE_CORE_URL=$core|" "$etc_dir/probe.env" > "$tmp/probe.env"
        cat "$tmp/probe.env" > "$etc_dir/probe.env"
    fi

    if [ -n "$token" ]; then
        if [ -e "$state_dir/identity.json" ]; then
            echo "This probe is paired already, and a paired probe ignores a token. To pair it again,"
            echo "delete $state_dir/identity.json and run this again with a new token."
        else
            printf '%s\n' "$token" > "$tmp/pairing-token"
            install -o "$user" -g "$user" -m 0600 "$tmp/pairing-token" "$state_dir/pairing-token"
        fi
    elif [ ! -e "$state_dir/identity.json" ] && [ ! -e "$state_dir/pairing-token" ]; then
        echo "No pairing token was given, so the probe cannot pair yet. Create the probe in Settings,"
        echo "Probes and run this again with --token."
    fi

    # Ping sensors use unprivileged ICMP sockets, which the kernel allows only for the groups in
    # this range. Its own default allows nobody; most distributions widen it, and then it is left
    # alone.
    range=$(cat /proc/sys/net/ipv4/ping_group_range 2> /dev/null | tr -s '\t ' ' ' || true)
    if [ "$range" = "1 0" ]; then
        umask 022
        {
            echo "# Written by the Probeward probe installer: lets unprivileged programs, the probe"
            echo "# among them, send pings. The kernel's default allows no group at all."
            echo "net.ipv4.ping_group_range = 0 2147483647"
        } > "$sysctl_file"
        umask 077
        if sysctl -q -p "$sysctl_file" 2> /dev/null; then
            echo "Allowed unprivileged pings ($sysctl_file)."
        else
            echo "Could not allow unprivileged pings here (a container?); set net.ipv4.ping_group_range on the host." >&2
        fi
    fi

    install -o root -g root -m 0644 "$tmp/files/probe/probeward-probe.service" "$unit"
    systemctl daemon-reload
    systemctl enable probeward-probe > /dev/null 2>&1
    systemctl restart probeward-probe

    # A probe that cannot reach the core keeps trying, so "active" is all that is checked here.
    i=0
    while [ $i -lt 10 ] && ! systemctl is-active --quiet probeward-probe; do
        sleep 1
        i=$((i + 1))
    done
    if ! systemctl is-active --quiet probeward-probe; then
        journalctl -u probeward-probe -n 20 --no-pager >&2 || true
        die "the probe did not start; its log is above"
    fi
    sleep 3
    echo
    echo "The Probeward probe $new is running as the service probeward-probe."
    echo "  Settings, Probes on the core shows it as connected within a few seconds."
    echo "  Its log:       journalctl -u probeward-probe -f"
    echo "  Its settings:  $etc_dir/probe.env"
    echo "  The core updates it from now on; to remove it, run this again with --uninstall."
    journalctl -u probeward-probe -n 5 --no-pager 2> /dev/null | sed 's/^/  | /' || true
}

usage() {
    if [ -r "$0" ] && grep -q '^# Install a Probeward remote probe' "$0" 2> /dev/null; then
        sed -n '2,35p' "$0" | sed 's/^# \{0,1\}//'
    else
        echo "Options are described at the top of the script and in docs/probes.md:"
        echo "  $github/blob/main/deploy/probe/install.sh"
    fi
}

die() {
    echo "error: $*" >&2
    exit 1
}

need_value() {
    [ $# -ge 2 ] || die "$1 needs a value"
}

check_version() {
    case "$1" in
        "" | *[!0-9A-Za-z.-]* | -* | .*) die "'$1' is not a version" ;;
    esac
    [ "${#1}" -le 64 ] || die "the version is too long"
}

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

remove() {
    systemctl disable --now probeward-probe > /dev/null 2>&1 || true
    rm -f "$unit"
    systemctl daemon-reload
    rm -rf "$bin_dir"
    if [ -n "$1" ]; then
        rm -rf "$etc_dir" "$state_dir"
        rm -f "$sysctl_file"
        ! id "$user" > /dev/null 2>&1 || userdel "$user" > /dev/null 2>&1 || true
        echo "The probe, its settings and its state are removed. Delete the probe in Settings, Probes too."
    else
        echo "The probe is removed. Its settings ($etc_dir) and state ($state_dir) are kept;"
        echo "--purge removes them as well."
    fi
}

main "$@"
