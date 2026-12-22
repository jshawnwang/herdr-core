#!/bin/sh
# Daily upstream sync for this fork (refs #25, docs/fork.md).
#
# Fetches upstream, computes divergence, and rebases the fork patch
# commits onto the upstream tip in the working tree (detached HEAD).
# It never pushes and never touches a branch; the workflow publishes.
#
# Patch commits are the non-merge commits in HEAD that are not in
# upstream. That definition survives a previous sync landing as a
# merge commit: the merge commit itself is excluded, upstream commits
# already absorbed are ancestors of the new upstream tip, and only
# the fork patches are replayed. A patch whose change upstream took
# in the meantime replays as empty and is dropped.
#
# Exit codes:
#   0  no drift: upstream tip is already an ancestor of HEAD
#   2  clean drift: HEAD is now upstream tip + replayed fork patches
#   3  broken drift: conflict replaying a patch; tree restored
#   1  operational error
#
# Env:
#   UPSTREAM_URL     default https://github.com/herdrdev/herdr-core.git
#   UPSTREAM_BRANCH  default master
#   REPORT           report file to write (default upstream-sync-report.md)
set -eu

UPSTREAM_URL=${UPSTREAM_URL:-https://github.com/herdrdev/herdr-core.git}
UPSTREAM_BRANCH=${UPSTREAM_BRANCH:-master}
REPORT=${REPORT:-upstream-sync-report.md}
UPSTREAM_REF=refs/upstream-sync/upstream

# The report may live inside the tree; it is the one allowed dirty path.
dirty=$(git status --porcelain | grep -v " $REPORT\$" | grep -v " ${REPORT}.cherry-pick.log\$" || true)
if [ -n "$dirty" ]; then
  echo "upstream-sync: refusing to run on a dirty tree" >&2
  echo "$dirty" >&2
  exit 1
fi

# Cherry-pick needs a committer identity; CI runners have none.
git config user.name >/dev/null 2>&1 || git config user.name "github-actions[bot]"
git config user.email >/dev/null 2>&1 || git config user.email "41898282+github-actions[bot]@users.noreply.github.com"

head_before=$(git rev-parse HEAD)
git fetch --no-tags "$UPSTREAM_URL" "+refs/heads/$UPSTREAM_BRANCH:$UPSTREAM_REF"
upstream_tip=$(git rev-parse "$UPSTREAM_REF")
merge_base=$(git merge-base HEAD "$UPSTREAM_REF")
behind=$(git rev-list --count "$merge_base..$UPSTREAM_REF")
patch_list=$(git rev-list --reverse --no-merges "$UPSTREAM_REF..HEAD")
ahead=$(printf '%s\n' "$patch_list" | grep -c . || true)

emit_outputs() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    {
      echo "result=$1"
      echo "merge_base=$merge_base"
      echo "upstream_tip=$upstream_tip"
      echo "head_before=$head_before"
      echo "ahead=$ahead"
      echo "behind=$behind"
    } >>"$GITHUB_OUTPUT"
  fi
}

{
  echo "## Upstream sync report"
  echo
  echo "- Upstream: \`$UPSTREAM_URL\` branch \`$UPSTREAM_BRANCH\`"
  echo "- Fork HEAD before: \`$head_before\`"
  echo "- Merge-base: \`$merge_base\`"
  echo "- Upstream tip: \`$upstream_tip\`"
  echo "- Fork patch commits (non-merge, not in upstream): $ahead"
  echo "- Upstream commits not yet in fork: $behind"
  echo
  echo "### Upstream range"
  echo
  if [ "$behind" -gt 0 ]; then
    git log --oneline "$merge_base..$UPSTREAM_REF" | sed 's/^/- /'
  else
    echo "- none"
  fi
  echo
  echo "### Fork patch commits replayed"
  echo
  if [ "$ahead" -gt 0 ]; then
    printf '%s\n' "$patch_list" | while read -r sha; do
      git log -1 --oneline "$sha" | sed 's/^/- /'
    done
  else
    echo "- none"
  fi
  echo
  echo "Patch-table impact: check \`docs/fork.md\` fork patch table against"
  echo "the replayed list above; a patch dropped as empty (upstream took an"
  echo "equivalent change) needs its table row removed in a follow-up."
} >"$REPORT"

if git merge-base --is-ancestor "$UPSTREAM_REF" HEAD; then
  echo "upstream-sync: no drift (upstream tip already in HEAD)"
  emit_outputs no-drift
  exit 0
fi

# Replay fork patches onto the upstream tip. Detached HEAD: no branch
# moves unless the workflow publishes the result.
git checkout -q --detach "$UPSTREAM_REF"
if [ "$ahead" -gt 0 ]; then
  # Replay one by one: a patch upstream already absorbed replays empty
  # and is skipped; a real conflict is broken drift. (Older git has no
  # cherry-pick --empty=drop.)
  : >"$REPORT.cherry-pick.log"
  replay_ok=1
  for sha in $patch_list; do
    if git cherry-pick "$sha" >>"$REPORT.cherry-pick.log" 2>&1; then
      continue
    fi
    if [ -n "$(git diff --name-only --diff-filter=U)" ]; then
      replay_ok=0
      break
    fi
    git cherry-pick --skip >>"$REPORT.cherry-pick.log" 2>&1 || { replay_ok=0; break; }
  done
  if [ "$replay_ok" -eq 0 ]; then
    {
      echo
      echo "### Result: broken drift"
      echo
      echo "Replaying fork patches onto upstream tip conflicted:"
      echo
      echo '```'
      cat "$REPORT.cherry-pick.log"
      echo '```'
      echo
      echo "Conflicted paths:"
      echo
      git diff --name-only --diff-filter=U | sed 's/^/- /' || true
    } >>"$REPORT"
    git cherry-pick --abort || true
    git checkout -q --detach "$head_before"
    rm -f "$REPORT.cherry-pick.log"
    echo "upstream-sync: broken drift (conflict), tree restored"
    emit_outputs broken
    exit 3
  fi
  rm -f "$REPORT.cherry-pick.log"
fi

new_head=$(git rev-parse HEAD)
new_ahead=$(git rev-list --count "$UPSTREAM_REF..HEAD")
{
  echo
  echo "### Result: clean drift"
  echo
  echo "- Rebasing onto upstream tip produced: \`$new_head\`"
  echo "- Patch commits after replay: $new_ahead (was $ahead;"
  echo "  a lower count means upstream absorbed a patch and it dropped)"
} >>"$REPORT"
echo "upstream-sync: clean drift, HEAD=$new_head patches=$new_ahead"
emit_outputs clean
exit 2
