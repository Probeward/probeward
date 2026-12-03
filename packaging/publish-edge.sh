#!/bin/sh
# Publish the files of a build of main as the rolling pre-release `edge`, replacing the build that
# was there. The edge workflow runs it; it needs gh and a token that may write releases.
#
# Usage: packaging/publish-edge.sh DIRECTORY VERSION COMMIT
#
# A release cannot be replaced in one step, so the order keeps an installer that runs meanwhile
# either working or failing cleanly: the new files go up first under their versioned names, then
# the installers and SHA256SUMS, which names them, and only then do the old build's files go.
set -eu

dir=${1:?usage: publish-edge.sh DIRECTORY VERSION COMMIT}
version=${2:?usage: publish-edge.sh DIRECTORY VERSION COMMIT}
commit=${3:?usage: publish-edge.sh DIRECTORY VERSION COMMIT}
repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}
tag=edge

[ -f "$dir/SHA256SUMS" ] || { echo "$dir/SHA256SUMS does not exist" >&2; exit 1; }

notes=$(mktemp)
trap 'rm -f "$notes"' EXIT
cat > "$notes" <<NOTES
Build \`$version\` of the main branch, commit $commit. It passed CI and is published for testing:
it is not a release, and the next push to main replaces it.

Install it, or move an installation to it:

\`\`\`sh
curl -fsSL https://github.com/$repo/releases/download/edge/install.sh | sudo sh -s -- --domain <address>
\`\`\`

A remote probe, with the token from Settings, Probes:

\`\`\`sh
curl -fsSL https://github.com/$repo/releases/download/edge/install-probe.sh | sudo sh -s -- --core <address>:8443 --token <token>
\`\`\`

The image is \`ghcr.io/probeward/probeward:$version\`, also tagged \`edge\`. See
[install](https://github.com/$repo/blob/main/docs/install.md).
NOTES

title="Edge build $version"
if ! gh release view "$tag" --repo "$repo" > /dev/null 2>&1; then
    gh release create "$tag" "$dir"/* --repo "$repo" --target "$commit" --prerelease --latest=false \
        --title "$title" --notes-file "$notes"
    exit 0
fi

before=$(gh release view "$tag" --repo "$repo" --json assets --jq '.assets[].name')
# Everything but the checksums first, then the checksums.
for f in "$dir"/*; do
    case "$(basename "$f")" in
        SHA256SUMS*) ;;
        *) set -- "$@" "$f" ;;
    esac
done
shift 3
gh release upload "$tag" "$@" --repo "$repo" --clobber
gh release upload "$tag" "$dir"/SHA256SUMS* --repo "$repo" --clobber
for name in $before; do
    [ -e "$dir/$name" ] || gh release delete-asset "$tag" "$name" --repo "$repo" --yes
done
# The tag follows the build, so that the release names the commit it was built from.
gh api --method PATCH "repos/$repo/git/refs/tags/$tag" -f "sha=$commit" -F force=true > /dev/null
gh release edit "$tag" --repo "$repo" --prerelease --latest=false --title "$title" --notes-file "$notes"
