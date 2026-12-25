#!/bin/sh
# Publish the fork dev build as a rolling public prerelease
# (see docs/fork.md).
#
# Release assets on a public repo download anonymously, so the
# fork build lives on a rolling prerelease with the fixed tag
# `dev` and fixed asset names — stable wget URLs, replaced on
# every master build:
#
#   https://github.com/jshawnwang/herdr-core/releases/download/dev/herdr-core-linux-aarch64.tar.gz
#   https://github.com/jshawnwang/herdr-core/releases/download/dev/herdr-core-linux-x86_64.tar.gz
#   https://github.com/jshawnwang/herdr-core/releases/download/dev/herdr-core-windows-x86_64.zip
#
# It is a prerelease (never "Latest"), never a v* tag, and the
# binary inside reports the upstream base version; VERSION.txt
# in each tarball and the notes below carry the fork commit.
#
# Alongside the rolling `dev`, each build also gets an immutable
# per-commit prerelease `dev-<short12>` with the same assets,
# created once and never clobbered or moved. Pinned consumers
# must use the immutable URL + sha256 + commit: the rolling dev
# assets are replaced on every master build, so a pin against
# `dev` breaks (fail-closed) at the next fork merge.
#
# Usage: GITHUB_SHA=<sha> sh scripts/publish-fork-dev.sh [dist-dir]
# Needs: gh (authenticated; in CI GH_TOKEN with contents: write),
#        herdr-core-linux-*.tar.gz + herdr-core-windows-x86_64.zip
#        in dist-dir.
set -eu

dist="${1:-dist}"
sha="${GITHUB_SHA:?GITHUB_SHA (built commit) is required}"
repo="${GITHUB_REPOSITORY:-jshawnwang/herdr-core}"
tag="dev"
asset_x86="herdr-core-linux-x86_64.tar.gz"
asset_arm="herdr-core-linux-aarch64.tar.gz"
asset_win="herdr-core-windows-x86_64.zip"

for asset in "$asset_x86" "$asset_arm" "$asset_win"; do
  if [ ! -f "$dist/$asset" ]; then
    echo "publish-fork-dev: missing $dist/$asset" >&2
    exit 1
  fi
done
(cd "$dist" && sha256sum "$asset_x86" "$asset_arm" "$asset_win" > SHA256SUMS.txt)
cat "$dist/SHA256SUMS.txt"

# Base version from the tarball's VERSION.txt, so the notes state
# exactly what the binary reports.
base=$(tar -xzOf "$dist/$asset_arm" VERSION.txt | sed -n 's/^herdr-core \([0-9][^ ]*\).*/\1/p' | head -1)
[ -n "$base" ] || { echo "publish-fork-dev: no base version in VERSION.txt" >&2; exit 1; }

notes="$(mktemp)"
trap 'rm -f "$notes"' EXIT
cat > "$notes" <<EOF
Rolling **fork dev** build of herdr-core (\`hc\`): static musl
linux x86_64 + aarch64 and windows x86_64 (exe + ConPTY),
replaced on every build of \`master\`.
Not a formal release and not an upstream release: it is a
prerelease, never marked Latest, and no \`v*\` tag is pushed
from this fork. See \`docs/fork.md\` for the maintenance rules.

- Binary version: \`hc ${base}\` (upstream base version, unchanged)
- Fork commit: \`${sha}\`
- Each linux tarball contains \`herdr-core\`, \`LICENSE\`,
  \`THIRD-PARTY-NOTICES\`, and \`VERSION.txt\` (commit + base version)
- The windows zip contains \`herdr-core.exe\`, \`conpty/\`,
  \`LICENSE\`, \`THIRD-PARTY-NOTICES/\`, and \`VERSION.txt\`

Download and test (no GitHub login needed):

\`\`\`sh
wget https://github.com/${repo}/releases/download/${tag}/${asset_arm}
wget https://github.com/${repo}/releases/download/${tag}/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt
tar xzf ${asset_arm}
./herdr-core --version
\`\`\`

The \`dev\` tag moves with each build; pin the sha256 and fork
commit, not just the URL.
EOF

title="herdr-core fork dev hc ${base} @ ${sha} (linux musl + windows, rolling)"

if gh release view "$tag" --repo "$repo" >/dev/null 2>&1; then
  # Replace in place: drop stale assets, clobber-upload the stable
  # names, refresh title/notes, keep it a prerelease, then move
  # the tag to this commit.
  assets_list="$(mktemp)"
  gh release view "$tag" --repo "$repo" --json assets \
    --jq '.assets[].name' > "$assets_list"
  while IFS= read -r name; do
    case "$name" in
      "$asset_x86"|"$asset_arm"|"$asset_win"|SHA256SUMS.txt) ;;
      *) gh release delete-asset "$tag" "$name" --repo "$repo" --yes ;;
    esac
  done < "$assets_list"
  rm -f "$assets_list"
  gh release upload "$tag" "$dist/$asset_x86" "$dist/$asset_arm" \
    "$dist/$asset_win" "$dist/SHA256SUMS.txt" --repo "$repo" --clobber
  gh release edit "$tag" --repo "$repo" \
    --title "$title" --notes-file "$notes" --prerelease
  # Force-move the rolling tag; create the ref if it vanished.
  gh api -X PATCH "repos/${repo}/git/refs/tags/${tag}" \
    -f sha="$sha" -F force=true >/dev/null 2>&1 ||
  gh api -X POST "repos/${repo}/git/refs" \
    -f ref="refs/tags/${tag}" -f sha="$sha" >/dev/null
else
  gh release create "$tag" "$dist/$asset_x86" "$dist/$asset_arm" \
    "$dist/$asset_win" "$dist/SHA256SUMS.txt" --repo "$repo" --prerelease --latest=false \
    --target "$sha" --title "$title" --notes-file "$notes"
fi

echo "fork dev prerelease updated: https://github.com/${repo}/releases/download/${tag}/${asset_arm}"

# Immutable per-commit prerelease: same assets, tag dev-<short12>,
# created once, never edited/clobbered/moved. A re-run for the
# same commit skips it (assets for a commit are final).
short=$(printf '%s' "$sha" | cut -c1-12)
itag="dev-${short}"
if gh release view "$itag" --repo "$repo" >/dev/null 2>&1; then
  echo "immutable prerelease ${itag} already exists, leaving it untouched"
else
  inotes="$(mktemp)"
  cat > "$inotes" <<EOF
Immutable **fork dev** build of herdr-core (\`hc\`) at fork
commit \`${sha}\`: static musl linux x86_64 + aarch64 and
windows x86_64 (exe + ConPTY). Same
assets as the rolling \`dev\` prerelease at publish time, but
this tag never moves and its assets are never replaced, so
pinned consumers can rely on it. Not a formal release and not
an upstream release; see \`docs/fork.md\`.

- Binary version: \`hc ${base}\` (upstream base version, unchanged)
- Fork commit: \`${sha}\`
- Each linux tarball contains \`herdr-core\`, \`LICENSE\`,
  \`THIRD-PARTY-NOTICES\`, and \`VERSION.txt\`; the windows zip
  contains \`herdr-core.exe\`, \`conpty/\`, \`LICENSE\`,
  \`THIRD-PARTY-NOTICES/\`, and \`VERSION.txt\`

Pin this URL plus the tarball/binary sha256 and fork commit,
and fail closed on mismatch.
EOF
  gh release create "$itag" "$dist/$asset_x86" "$dist/$asset_arm" \
    "$dist/$asset_win" "$dist/SHA256SUMS.txt" --repo "$repo" --prerelease --latest=false \
    --target "$sha" \
    --title "herdr-core fork dev hc ${base} @ ${short} (linux musl + windows, immutable)" \
    --notes-file "$inotes"
  rm -f "$inotes"
  echo "immutable prerelease created: https://github.com/${repo}/releases/download/${itag}/${asset_arm}"
fi
