#!/bin/sh
# Assemble probeward-probe-<version>-x64.msi from a built probeward.exe. Runs in the msitools image
# of packaging/windows/Dockerfile; packaging/windows/build.sh calls it.
#
# Usage: make-msi.sh --binary FILE --licences FILE --version VERSION --source DIR --out DIR
#
# With SOURCE_DATE_EPOCH set, the same inputs give the same file.
#
# wixl leaves out or gets wrong some of what the installer needs, so the database is adjusted
# afterwards with SQL:
#   - the configure action gets the HideTarget flag, so that its command line, which carries the
#     pairing token, is not written to an installation log, and is sequenced between
#     InstallServices and StartServices (wixl puts it before InstallInitialize, where a deferred
#     action cannot run)
#   - CORE and TOKEN are listed in SecureCustomProperties, so that they reach the elevated part of
#     the installation that runs the action
#   - a search for an existing %ProgramData%\Probeward\probe.conf, so that an upgrade needs no
#     CORE or TOKEN
#   - what a self-update leaves next to the binary is removed on uninstall
# The result is checked at the end; a wixl that changes its output fails the build here.
set -eu

binary="" licences="" version="" source="" out=""
while [ $# -gt 0 ]; do
    case "$1" in
        --binary) binary=$2; shift 2 ;;
        --licences) licences=$2; shift 2 ;;
        --version) version=$2; shift 2 ;;
        --source) source=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done
for v in binary licences version source out; do
    eval "[ -n \"\${$v}\" ]" || { echo "--$v is required" >&2; exit 2; }
done

# Windows Installer versions are three numbers; a pre-release suffix (0.2.0-rc.1, 0.2.0~m3) cannot
# be expressed and is dropped, so such a build upgrades like its release.
msi_version=$(printf '%s' "$version" | sed 's/[-~+].*//')
printf '%s' "$msi_version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' \
    || { echo "cannot make an installer version from '$version'" >&2; exit 1; }

upgrade_code=fc614968-4938-4e3c-a2fb-e375304bde10
# A name-based GUID: the same input always gives the same one.
guid() {
    h=$(printf '%s' "$1" | sha1sum | cut -c1-32)
    printf '%s-%s-5%s-%x%s-%s' "$(echo "$h" | cut -c1-8)" "$(echo "$h" | cut -c9-12)" \
        "$(echo "$h" | cut -c14-16)" "$(( (0x$(echo "$h" | cut -c17) & 3) | 8 ))" \
        "$(echo "$h" | cut -c18-20)" "$(echo "$h" | cut -c21-32)" | tr 'a-f' 'A-F'
}
product_code=$(guid "$upgrade_code product $msi_version")
# The package code names this exact file; it changes with the binary.
package_code=$(guid "$upgrade_code package $version $(sha256sum "$binary" | cut -d' ' -f1)")

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
msi=$work/probe.msi
cp "$binary" "$work/probeward.exe"
cp "$source/LICENSE" "$work/LICENSE.txt"
cp "$licences" "$work/THIRD-PARTY-LICENSES.txt"

# Reproducible: the files, the database and the cabinet carry SOURCE_DATE_EPOCH as their time, and
# the package code is derived above instead of random.
sde=${SOURCE_DATE_EPOCH:-}
at() { "$@"; }
if [ -n "$sde" ]; then
    stamp=$(date -u -d "@$sde" '+%Y-%m-%d %H:%M:%S')
    touch -d "$stamp" "$work"/*
    at() { faketime "$stamp" "$@"; }
fi

at wixl --arch x64 \
    -D Version="$msi_version" -D ProductCode="$product_code" -D PackageCode="$package_code" \
    -D Binary="$work/probeward.exe" -D Licence="$work/LICENSE.txt" \
    -D ThirdParty="$work/THIRD-PARTY-LICENSES.txt" \
    -o "$msi" "$source/packaging/windows/probeward-probe.wxs"

sql() { at msibuild "$msi" -q "$1" || { echo "failed: $1" >&2; exit 1; }; }
# 11282: an executable from the installed files (18), deferred (1024), as LocalSystem (2048),
# with its command line kept out of the log (8192).
sql "UPDATE CustomAction SET Type = 11282 WHERE Action = 'ConfigureProbe'"
sql "UPDATE InstallExecuteSequence SET Sequence = 5850 WHERE Action = 'ConfigureProbe'"
secure=$(msiinfo export "$msi" Property | awk -F '\t' '$1 == "SecureCustomProperties" { print $2 }' | tr -d '\r')
sql "UPDATE Property SET Value = '${secure:+$secure;}CORE;TOKEN' WHERE Property = 'SecureCustomProperties'"
sql "CREATE TABLE \`DrLocator\` (\`Signature_\` CHAR(72) NOT NULL, \`Parent\` CHAR(72),
     \`Path\` CHAR(255), \`Depth\` SHORT PRIMARY KEY \`Signature_\`, \`Parent\`, \`Path\`)"
sql "INSERT INTO DrLocator (Signature_, Parent, Path, Depth)
     VALUES ('ProbeConf', '', '[CommonAppDataFolder]Probeward', 0)"
sql "INSERT INTO Signature (Signature, FileName) VALUES ('ProbeConf', 'probe.conf')"
sql "INSERT INTO AppSearch (Property, Signature_) VALUES ('PROBECONF', 'ProbeConf')"
sql "INSERT INTO InstallExecuteSequence (Action, Sequence) VALUES ('AppSearch', 50)"
sql "INSERT INTO InstallUISequence (Action, Sequence) VALUES ('AppSearch', 50)"
remove_on_uninstall() {
    sql "INSERT INTO RemoveFile (FileKey, Component_, FileName, DirProperty, InstallMode)
         VALUES ('$1', 'Probe', '$2', 'INSTALLDIR', 2)"
}
remove_on_uninstall UpdatePrevious probeward.exe.previous
remove_on_uninstall UpdateFailed probeward.exe.failed
remove_on_uninstall UpdateDownload 'probeward-update-*.exe'

at msibuild "$msi" -s "Probeward probe $msi_version" Probeward "x64;1033" "{$package_code}"

# Check what the installer relies on.
ca=$(msiinfo export "$msi" CustomAction | awk -F '\t' '$1 == "ConfigureProbe" { print $2 }')
[ -n "$ca" ] && [ $(( ca & 8192 )) -ne 0 ] && [ $(( ca & 1024 )) -ne 0 ] && [ $(( ca & 2048 )) -ne 0 ] \
    || { echo "the configure action is not deferred, elevated and hidden (type '$ca')" >&2; exit 1; }
msiinfo export "$msi" Property | grep -q '^SecureCustomProperties	.*CORE.*' \
    || { echo "CORE is not a secure property" >&2; exit 1; }
msiinfo export "$msi" Property | grep -q '^SecureCustomProperties	.*TOKEN' \
    || { echo "TOKEN is not a secure property" >&2; exit 1; }
msiinfo export "$msi" Property | grep -q '^MsiHiddenProperties	TOKEN' \
    || { echo "TOKEN is not hidden" >&2; exit 1; }
msiinfo export "$msi" ServiceInstall | grep -q 'ProbewardProbe' \
    || { echo "the service is not installed" >&2; exit 1; }
sequence() { msiinfo export "$msi" InstallExecuteSequence | awk -F '\t' -v a="$1" '$1 == a { print $3 }' | tr -d '\r'; }
[ "$(sequence InstallServices)" -lt "$(sequence ConfigureProbe)" ] \
    && [ "$(sequence ConfigureProbe)" -lt "$(sequence StartServices)" ] \
    && [ "$(sequence AppSearch)" -lt "$(sequence LaunchConditions)" ] \
    || { echo "the actions are not in the order the installer needs" >&2; exit 1; }

mkdir -p "$out"
name=probeward-probe-${version}-x64.msi
cp "$msi" "$out/$name"
echo "$out/$name (installer version $msi_version, product $product_code)"
