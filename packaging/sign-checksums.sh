#!/bin/sh
# Sign dist/release/SHA256SUMS with cosign, if a way to sign is configured. Otherwise say so and
# succeed: an unsigned local build is normal, an unsigned release is the maintainer's call.
#
# Usage: packaging/sign-checksums.sh [DIRECTORY]      (default dist/release)
#
#   SIGN_KEYLESS=1     sign with the identity of the GitHub Actions workflow (needs the job
#                      permission id-token: write). The release workflow sets it. No key exists.
#   COSIGN_KEY=FILE    sign with this cosign private key file (cosign generate-key-pair makes
#                      one); the passphrase, if any, is read from COSIGN_PASSWORD. The key is
#                      supplied at release time and never lives in the repository.
#
# The result is SHA256SUMS.cosign.bundle next to SHA256SUMS. docs/releasing.md says how to verify it.
set -eu

dir=${1:-"$(cd "$(dirname "$0")/.." && pwd)/dist/release"}
sums=$dir/SHA256SUMS
bundle=$dir/SHA256SUMS.cosign.bundle

[ -f "$sums" ] || { echo "sign-checksums: $sums does not exist; run 'just release-artifacts' first" >&2; exit 1; }

if [ -n "${COSIGN_KEY:-}" ]; then
    mode=key
elif [ "${SIGN_KEYLESS:-}" = 1 ]; then
    mode=keyless
else
    echo "sign-checksums: NOT SIGNING. No key is configured (set COSIGN_KEY to a cosign key file, or run" >&2
    echo "sign-checksums: in the release workflow, which signs keylessly). SHA256SUMS is unsigned." >&2
    exit 0
fi

command -v cosign >/dev/null 2>&1 || {
    echo "sign-checksums: cosign is not installed (https://docs.sigstore.dev/cosign/installation/)" >&2
    exit 1
}

rm -f "$bundle"
if [ "$mode" = key ]; then
    [ -r "$COSIGN_KEY" ] || { echo "sign-checksums: cannot read the key file $COSIGN_KEY" >&2; exit 1; }
    cosign sign-blob --yes --key "$COSIGN_KEY" --bundle "$bundle" "$sums" > /dev/null
else
    cosign sign-blob --yes --bundle "$bundle" "$sums" > /dev/null
fi
echo "sign-checksums: signed $sums ($mode); bundle $bundle"
