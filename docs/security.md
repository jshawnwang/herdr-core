# Security and trust

Core runs commands with your account's access. It is not a sandbox or a permission broker for agents.
Anyone who can connect to its API can run commands, read and change files, and control its terminals with that access.

[Back to the README](../README.md) · [API](../schema/README.md) · [Report a vulnerability](../SECURITY.md)

## What runs

The CLI starts a background core when it needs one.
Holder processes own the terminals so a core restart or update can leave programs running.
Programs run as the account that runs core, with its filesystem and network access.
Templates are shell commands and opening instructions, not isolation rules.

Do not run core as root or as an administrator unless you intend to give its clients that access.
A status of blocked can prevent a normal send, but it is not an access boundary against another client.

## Who can connect

On Unix, core listens on a local Unix socket, not a public TCP port.
It creates its state and socket directories with mode 0700.
It does not repair permissions on directories that already exist.
Keep custom socket paths in directories only your account can enter.
There is no separate API password or per-client permission check.
Other programs running as your account are part of the trust boundary.

On Windows, core uses named pipes. Their access rules allow the current account and SYSTEM.
The integrity label prevents a lower-integrity process from controlling an elevated core.
State files use the filesystem's directory permissions; core does not install a separate Windows state-directory ACL.

Do not expose the socket or forward the raw API to people you would not trust with a shell on that machine.

The one opt-in exception is the [Tailscale listener](tailscale.md):
off by default, bound to one tailnet IP, WhoIs-allowlisted before
any RPC, audited, and never through Funnel. Enabled-but-broken
config leaves it down (degraded) rather than guessing.
Fork divergence — scoped shares: `hc share create <terminal>` opens a
separate observe-only endpoint for that one terminal. A guest must present
the share's capability token; core stores only its hash, the share expires
by default, and the guest connection is default-deny (filtered list/events,
forced observe, no send/create/kill/files/machines). This does not change
the main endpoint: it stays all-or-nothing as described above, and share
tokens are refused there. Shares are in memory only and end on core
restart, revoke, expiry or the shared terminal ending. With
`hc share create --lan`, the share also gets a TLS listener on one
chosen interface IP (ephemeral port, never 0.0.0.0 by default) with a
per-share self-signed certificate; the one-time invite pins the
certificate fingerprint and carries the token, which the guest sends
only inside TLS after the fingerprint verifies. Plain LAN TCP with a
bearer token is not offered. Same LAN/VLAN/VPN only: no NAT traversal,
no discovery; the listener closes with the share. Pointer mode adds
presence only: move/ping/highlight in cell coordinates relayed as
events to that share's guests and the host, scoped per share, flood
coalesced, clamped to the pane grid, cleared on revoke/expiry/pane
exit. Pointer is never forwarded to the program as mouse input, and
view-mode guests cannot publish it. The host publishes its own pointer
per share (`hc share pointer`); not publishing is the opt-out.
Pairing (`hc share pairing <id> --source-ip <guest-ip>`) is a 4-digit
bootstrap, never a capability: bound to one share, source IP (or the
local endpoint), mode and 5-minute expiry, one-time, 5 wrong codes
invalidate, exchanges rate-limited, only a salted verifier kept in
memory (constant-time compare, never logged or listed). Over LAN the
code is sent only inside TLS after the pairing invite's fingerprint
verifies. Success mints a normal per-guest token; the code alone
cannot attach, list or point, and replay, cross-share and cross-IP
presentations are denied. Revoke, expiry and pane-exit kill live
codes; concurrent codes and shares stay isolated.
Generic pairing sessions (`hc pairing create --blob-file F`) reuse
that machinery for a handshake that grants no terminal access: the
session endpoint allows exactly `pairing.exchange` and
`pairing.confirm` (terminal list/attach/read, share methods and token
hello are denied), no guest token is minted, and core never parses or
logs the opaque blobs (16 KiB cap). The guest blob is released to the
host only after the guest confirms with a one-time, source-bound
confirm token; decline, expiry and revoke drop it unreleased and
close the listeners. Sessions are in memory only.
Hosted opaque logs (`hc log create <name> --lan`) reuse the same
endpoint/TLS machinery for a persistent append/read log that grants
no terminal access: the log endpoint allows exactly `log.append`
and `log.read`, management is local host only, and a member token
(at least 256 bits, shown once, hash-only at rest, revocable,
no expiry by default, host-set ttl/revoke, optionally
source-IP bound) reaches that one log only.
Failed authentication is rate-limited and wrong, expired, revoked
and cross-log tokens share one deny shape. Core never parses or
logs payloads (16 KiB cap). Entries and token hashes persist in
the private state directory across a core restart; the LAN invite
(address + fingerprint, no secret) is per run and is redistributed
from `hc log status` after a restart.

## Sessions

The default session is named default.
Setting `HC_SESSION` selects a separate core, terminals, and state directory:

```sh
HC_SESSION=scratch hc ls
```

Sessions are useful for tests and separate sets of work.
They are not security boundaries: another process under the same account can select the same session.
Config and templates are shared across sessions in the same config home.
Tests should also use scratch XDG directories so they do not touch your real state or config.

## Remote trust

SSH handles login, host keys, and encryption. Core carries its protocol through that connection.
A custom connection command must provide its own trust and transport guarantees.
Core does not add another encryption layer or authenticate a remote user itself.

Adding a machine gives local clients access to its hc account's commands, files, and terminals.
Trust the destination, the SSH target, and any custom connection command.
Machine installation or update copies executable code there and restarts that session's core.
Forgetting a machine removes the connection here, not its remote programs or state.
See [machines](machines.md).

## State and endpoints

| Item | Default |
| --- | --- |
| Unix state | `~/.local/state/herdr-core/<session>/` |
| Unix config | `~/.config/herdr-core/config.toml` |
| Windows state | `%LOCALAPPDATA%\herdr-core\<session>\` |
| Windows config | `%APPDATA%\herdr-core\config.toml` |
| Templates | A templates directory beside the config file |

`XDG_STATE_HOME` and `XDG_CONFIG_HOME` override the state and config homes on both platforms.
On Unix, sockets live under `$XDG_RUNTIME_DIR/herdr-core/` when set.
Otherwise core uses `/run/user/<uid>/herdr-core/` if that runtime directory exists, then falls back to the session's state directory.
The client socket is named `<session>.sock`; holder sockets sit beside it.
On Windows, pipe names include the account name and session.

`HC_SOCKET` overrides the client endpoint. Otherwise the socket setting in config can override it.
A custom endpoint does not move the state directory.
Keep Unix socket paths short; the OS limits their length.

State includes terminal records, saved screens and history, machine connections, peer records, and API documents.
Core and holder logs also live there. Treat the whole directory as private: terminal output and saved screens may contain secrets.
State is not encrypted by core. Removing state is destructive, not a way to stop running programs safely.

## Updates and signing

```sh
hc update
hc update --version 0.1.5
```

The version form means at least that version, not an exact downgrade.
Updates restart the core while holders keep the terminals running.
An update may also restart an older running core when the installed binary is already current.

Release installers and updates download a manifest and check the archive's SHA-256 against it.
The default release service is HTTPS at releases.herdr.dev.
This trusts the release service and HTTPS; a checksum is not an independently signed release manifest.
The manifest is not verified with a separate signing key.

Windows release signing is conditional in the release workflow.
When the signing profile is configured, the workflow signs and verifies the executable with Azure Artifact Signing.
If the profile is unset, it publishes unsigned builds. Windows may block those builds.
Do not assume every downloaded build is signed.

`hc update --from /path/to/herdr-core` installs a local build instead of downloading one.
Only use a build you trust. The updater's compatibility checks are not a review of its code.

On macOS, a release that ships `Herdr Core.app` installs as that bundle when hc is installed under your home folder and not as root.
With the default release service, the installer and `hc update` refuse the bundle unless `codesign` finds it signed by Herdr's Apple team (`2W9652Q7QR`) with identifier `dev.herdr.core`.
Once hc runs from the bundle, an update will not replace it with a bare executable.
As root or outside your home folder, they install the plain `herdr-core` executable, checked only by its SHA-256.
With another `HERDR_RELEASES_URL`, or `hc update --from` a bundle, an ad-hoc signature with that identifier is enough, so that service or file is trusted as it is.
