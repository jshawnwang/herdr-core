# Fork maintenance

This repository is a fork of
[herdrdev/herdr-core](https://github.com/herdrdev/herdr-core), kept so
downstream projects can consume an `hc` binary built from a known
commit of this fork instead of an official release. Upstream remains
the source of truth for herdr-core itself.

## Branch strategy

- `master` = upstream `master` plus the fork patches listed below,
  nothing else. Every fork patch is a small, separately reviewable
  commit on top of an upstream commit.
- Work happens on short-lived branches off `master`, one issue and
  one pull request per change, squash-merged after CI is green.
- No pull requests to upstream are opened from this fork without the
  fork owner's explicit go-ahead. Upstream discussion happens in
  upstream issues; code lands here first and is verified here.

## Fork patches

| Patch | Files | Why | Upstream-able? |
| --- | --- | --- | --- |
| Fork maintenance doc | `docs/fork.md` | This runbook: patch list, sync and release procedure | No — fork-only |
| Tailscale machine route (peer listener + local dial) | `crates/herdr-core/src/tailscale.rs`, `cli/tailscale.rs`, config/server/api/platform seams, `docs/tailscale.md` | Opt-in tailnet listener in hc (WhoIs allowlist, identity at dispatch) + `machine add --tailscale` TCP dial with core-id pin, refs #3/#4, vsock host WhoIs shim refs #13; design upstream herdrdev/herdr-core#644 | Yes — shaped to move upstream unchanged; no upstream PR without owner go |
| Scoped share endpoint (slice 1a) | `crates/herdr-core/src/access.rs`, `share.rs`, `cli/share.rs`, hooks in `api.rs`/`server.rs`/`events.rs`, schema | Single-pane observe-only guest sharing enforced in core: per-share endpoint, mandatory guest token, expiry, opt-in LAN TLS listener per share with fingerprint-pinned invite (1b), pointer presence protocol scoped per share, never program input (2a), 4-digit pairing-code exchange bound to share/source/mode/expiry minting a normal guest token (refs #23). Tailnet grant is a later slice | Candidate — additive protocol, isolated module; not proposed upstream yet |
| Fork dev build | `.github/workflows/fork-dev.yml`, `scripts/publish-fork-dev.sh` | Build static musl `hc` (linux x86_64 + aarch64) in CI and publish a rolling `dev` prerelease with stable download URLs | No — fork-only; upstream releases stay tag-driven |

When a patch is added, add a row here in the same pull request. When
a patch is dropped (for example because upstream took an equivalent
change), remove its row in the sync pull request that drops it.

## Sync procedure

1. Check divergence first:
   `git fetch upstream && git rev-list --left-right --count master...upstream/master`
   (left = fork-only commits, should equal the patch list above;
   right = upstream commits not yet in the fork).
2. If the fork has no patches yet, fast-forward: use GitHub's
   "Sync fork" on the Code tab, or
   `git merge --ff-only upstream/master` and push.
3. With patches present, rebase the patch commits onto the new
   upstream `master` on a branch, resolve conflicts patch by patch,
   and open a pull request. Never merge upstream into a patched
   `master` directly — the patch list must stay readable as the
   commits on top of upstream.
4. CI must pass on the sync pull request before merging. Record the
   new upstream base commit in the pull request and in the issue
   how/why comment.

## Release procedure (fork dev build)

There is no formal fork release. The only published artifact is the
rolling `dev` prerelease, rebuilt by
`.github/workflows/fork-dev.yml` on every push to `master` (and by
manual `workflow_dispatch` on `master`):

- Static musl binaries, same shape as upstream's Linux release
  builds: `herdr-core-linux-x86_64.tar.gz` and
  `herdr-core-linux-aarch64.tar.gz`, each containing `herdr-core`,
  `LICENSE`, `THIRD-PARTY-NOTICES`, and `VERSION.txt`.
- `SHA256SUMS.txt` covers both tarballs; stable URLs:
  `https://github.com/jshawnwang/herdr-core/releases/download/dev/herdr-core-linux-aarch64.tar.gz`
  (and `linux-x86_64` likewise).
- Version honesty: the binary reports the upstream base version
  (`hc --version` prints the `crates/herdr-core/Cargo.toml` version,
  unchanged). The exact fork commit is in `VERSION.txt` inside each
  tarball and in the prerelease notes. The fork never fakes an
  upstream version number.
- Each build also gets an immutable per-commit prerelease
  `dev-<short12>` (same assets, created once, never clobbered or
  moved). Consumers pin the immutable URL
  (`releases/download/dev-<short12>/herdr-core-linux-aarch64.tar.gz`)
  plus tarball/binary sha256 and fork commit, and fail closed on
  mismatch. Pinning the rolling `dev` URL breaks at the next fork
  merge by design; `dev` is only the latest pointer. Commits
  published before the immutable scheme have no `dev-<short12>`
  tag.
- The prerelease is never marked Latest, and no `v*` tag is pushed
  from this fork. Formal releases remain upstream's.

## Upstream-ability rules

- Fork patches stay minimal and isolated: prefer new fork-only files
  (docs, workflows, scripts) over edits to upstream code. Any edit
  to upstream code must say, in its issue, whether it is meant to go
  upstream eventually or is local-only and why.
- Behaviour changes follow upstream's own rules (see `AGENTS.md`):
  tests first, no silent behaviour change, schema regenerated when
  the method table changes.
- Before proposing anything upstream: verify it here first (CI plus
  a real `hc` run), then ask the fork owner. Design discussion in
  an upstream issue is not a code contribution.
