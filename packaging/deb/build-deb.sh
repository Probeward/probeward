#!/bin/sh
# Assemble probeward_<version>_<arch>.deb from a built binary. Run it inside a Debian container
# (`just deb` does): it needs dpkg-deb and gzip, which the base image has, and nothing from the
# network. The same inputs give the same package: every timestamp is SOURCE_DATE_EPOCH.
#
# Usage: build-deb.sh --arch amd64|arm64 --binary FILE --licences FILE --version VERSION \
#                     --source DIR --out DIR
#   --source   the repository (read only)
#   --version  the Debian version, for example 0.1.0 or 0.1.0~m1
#
# Environment: SOURCE_DATE_EPOCH (required) the time stamped on every file in the package.
set -eu

arch=""
binary=""
licences=""
version=""
source_dir=""
out=""

while [ $# -gt 0 ]; do
    case "$1" in
        --arch) arch=$2; shift 2 ;;
        --binary) binary=$2; shift 2 ;;
        --licences) licences=$2; shift 2 ;;
        --version) version=$2; shift 2 ;;
        --source) source_dir=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        *) echo "build-deb.sh: unknown option $1" >&2; exit 2 ;;
    esac
done

for v in arch binary licences version source_dir out; do
    eval "val=\${$v}"
    [ -n "$val" ] || { echo "build-deb.sh: --$v is required" >&2; exit 2; }
done
: "${SOURCE_DATE_EPOCH:?SOURCE_DATE_EPOCH must be set}"
case "$arch" in amd64 | arm64) ;; *) echo "build-deb.sh: unsupported architecture $arch" >&2; exit 2 ;; esac

pkg_dir=$source_dir/packaging/deb
# shellcheck source=packaging/deb/package.conf
. "$pkg_dir/package.conf"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root
doc=$root/usr/share/doc/probeward
mkdir -p "$root/DEBIAN" "$doc" "$root/usr/bin" "$root/usr/share/man/man8" \
    "$root/usr/lib/systemd/system" "$root/usr/lib/sysctl.d" "$root/etc/probeward"

install -m 0755 "$binary" "$root/usr/bin/probeward"
install -m 0755 "$pkg_dir/probeward-admin" "$root/usr/bin/probeward-admin"
install -m 0644 "$pkg_dir/probeward.service" "$root/usr/lib/systemd/system/probeward.service"
install -m 0644 "$pkg_dir/probeward-probe.service" "$root/usr/lib/systemd/system/probeward-probe.service"
install -m 0644 "$pkg_dir/60-probeward.conf" "$root/usr/lib/sysctl.d/60-probeward.conf"
# Readable by root only: it holds the database password. systemd reads it before dropping rights.
install -m 0600 "$pkg_dir/probeward.env" "$root/etc/probeward/probeward.env"
# The probe's file holds the pairing token: root only as well.
install -m 0600 "$pkg_dir/probeward-probe.env" "$root/etc/probeward/probeward-probe.env"

install -D -m 0644 "$pkg_dir/lintian-overrides" "$root/usr/share/lintian/overrides/probeward"
gzip -9n -c "$pkg_dir/probeward.8" > "$root/usr/share/man/man8/probeward.8.gz"
ln -s probeward.8.gz "$root/usr/share/man/man8/probeward-admin.8.gz"

# Documentation. Upstream's changelog is changelog.gz; the package's own is changelog.Debian.gz.
for f in install upgrade configuration backup-restore security scripts probes telemetry; do
    gzip -9n -c "$source_dir/docs/$f.md" > "$doc/$f.md.gz"
done
gzip -9n -c "$source_dir/README.md" > "$doc/README.md.gz"
gzip -9n -c "$source_dir/CHANGELOG.md" > "$doc/changelog.gz"
gzip -9n -c "$licences" > "$doc/THIRD-PARTY-LICENSES.txt.gz"
sed -e "s|@VERSION@|$version|g" -e "s|@MAINTAINER@|$MAINTAINER|g" "$pkg_dir/changelog.in" |
    gzip -9n > "$doc/changelog.Debian.gz"

# The copyright file: machine-readable, with the full text of the licence because Debian's common
# licence directory has no copy of the AGPL.
{
    cat <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: probeward
Upstream-Contact: $MAINTAINER
Source: https://github.com/Probeward/probeward

Files: *
Copyright: 2026 The Probeward contributors
License: AGPL-3.0-only

Files: usr/bin/probeward
Copyright: 2026 The Probeward contributors
 and the authors of the libraries linked into it
License: AGPL-3.0-only
Comment: The binary contains third-party Rust crates and the bundled web interface, each under
 its own permissive licence, which is compatible with the AGPL. The full list, with the licence
 texts, is in /usr/share/doc/probeward/THIRD-PARTY-LICENSES.txt.gz, generated from the dependency
 trees of the build.

License: AGPL-3.0-only
 Probeward is free software: you can redistribute it and/or modify it under the terms of the
 GNU Affero General Public License as published by the Free Software Foundation, version 3 of
 the License only.
 .
 Probeward is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
 even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 Affero General Public License for more details.
 .
 You should have received a copy of the GNU Affero General Public License along with Probeward.
 If not, see <https://www.gnu.org/licenses/>.
 .
EOF
    # The licence text, in the continuation format of the copyright file: a leading space, and a
    # lone dot for an empty line.
    sed -e 's/[[:space:]]*$//' -e 's/^$/./' -e 's/^/ /' "$source_dir/LICENSE"
} > "$doc/copyright"
chmod 0644 "$doc"/*

printf '/etc/probeward/probeward.env\n/etc/probeward/probeward-probe.env\n' > "$root/DEBIAN/conffiles"
install -m 0755 "$pkg_dir/postinst" "$root/DEBIAN/postinst"
install -m 0755 "$pkg_dir/prerm" "$root/DEBIAN/prerm"
install -m 0755 "$pkg_dir/postrm" "$root/DEBIAN/postrm"

installed_size=$(du -sk --apparent-size --exclude=DEBIAN "$root" | cut -f1)
sed -e "s|@VERSION@|$version|" -e "s|@ARCH@|$arch|" -e "s|@MAINTAINER@|$MAINTAINER|" \
    -e "s|@INSTALLED_SIZE@|$installed_size|" -e "s|@HOMEPAGE@|$HOMEPAGE|" \
    "$pkg_dir/control.in" > "$root/DEBIAN/control"

# Normalise what would otherwise differ between builds: directory modes, and every mtime.
find "$root" -type d -exec chmod 0755 {} +
chmod 0755 "$root/DEBIAN"
find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

mkdir -p "$out"
dpkg-deb --root-owner-group -Zxz -z6 --build "$root" "$out/probeward_${version}_${arch}.deb"
