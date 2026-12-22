#!/bin/sh
# Fixture tests for scripts/upstream-sync.sh (refs #25).
# Scenarios: no-drift, clean rebase, conflict, merge-commit landing.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SYNC="$SCRIPT_DIR/upstream-sync.sh"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

export GIT_AUTHOR_NAME=fixture GIT_AUTHOR_EMAIL=fixture@example.com
export GIT_COMMITTER_NAME=fixture GIT_COMMITTER_EMAIL=fixture@example.com
export GIT_CONFIG_NOSYSTEM=1 HOME="$TMP"

fail() { echo "FAIL: $1" >&2; exit 1; }
commit() { # dir file content message
  echo "$3" >"$1/$2"
  git -C "$1" add "$2"
  git -C "$1" commit -q -m "$4"
}

# Upstream with one commit; fork adds one patch commit.
git init -q -b master "$TMP/upstream"
commit "$TMP/upstream" base.txt base "base"
git clone -q "$TMP/upstream" "$TMP/fork"
commit "$TMP/fork" patch.txt patch "fork patch"

run_sync() { # dir -> exit code in $?
  (cd "$1" && UPSTREAM_URL="$TMP/upstream" REPORT="$TMP/report.md" sh "$SYNC")
}

# 1. No drift: upstream tip already ancestor of fork HEAD.
set +e; run_sync "$TMP/fork"; rc=$?; set -e
[ "$rc" -eq 0 ] || fail "no-drift exit $rc, want 0"
echo "ok no-drift"

# 2. Clean drift: upstream advances on a different file.
commit "$TMP/upstream" upstream.txt upstream "upstream change"
set +e; run_sync "$TMP/fork"; rc=$?; set -e
[ "$rc" -eq 2 ] || fail "clean exit $rc, want 2"
[ -f "$TMP/fork/upstream.txt" ] || fail "clean: upstream file missing"
[ -f "$TMP/fork/patch.txt" ] || fail "clean: patch file missing"
[ "$(git -C "$TMP/fork" rev-list --count HEAD~1..HEAD)" -eq 1 ] || fail "clean: patch count"
git -C "$TMP/fork" log -1 --format=%s | grep -q "fork patch" || fail "clean: patch subject"
echo "ok clean"

# Land clean sync as a merge commit onto fork master (auto-merge shape),
# then upstream advances again: next sync must replay only the patch.
git -C "$TMP/fork" checkout -q master
git -C "$TMP/fork" merge -q --no-ff -m "merge sync" HEAD@{1} >/dev/null 2>&1 || \
  git -C "$TMP/fork" merge -q --no-ff -m "merge sync" "$(git -C "$TMP/fork" rev-parse HEAD@{1})"
commit "$TMP/upstream" upstream2.txt upstream2 "upstream change 2"
set +e; run_sync "$TMP/fork"; rc=$?; set -e
[ "$rc" -eq 2 ] || fail "merge-landing exit $rc, want 2"
[ -f "$TMP/fork/upstream2.txt" ] || fail "merge-landing: upstream2 missing"
[ -f "$TMP/fork/patch.txt" ] || fail "merge-landing: patch missing"
subjects=$(git -C "$TMP/fork" log --format=%s "$(git -C "$TMP/upstream" rev-parse HEAD)..HEAD")
[ "$subjects" = "fork patch" ] || fail "merge-landing: replayed [$subjects]"
echo "ok merge-commit landing"

# 3. Conflict: upstream and patch edit the same line.
git clone -q "$TMP/upstream" "$TMP/fork2"
git -C "$TMP/fork2" reset -q --hard HEAD~2
commit "$TMP/fork2" base.txt "fork version" "fork patch conflict"
# upstream base.txt still says "base"; make upstream edit it too.
commit "$TMP/upstream" base.txt "upstream version" "upstream conflict"
set +e; run_sync "$TMP/fork2"; rc=$?; set -e
[ "$rc" -eq 3 ] || fail "conflict exit $rc, want 3"
[ "$(cat "$TMP/fork2/base.txt")" = "fork version" ] || fail "conflict: tree not restored"
grep -q "broken drift" "$TMP/report.md" || fail "conflict: report missing broken drift"
echo "ok conflict"

echo "test-upstream-sync: all pass"
