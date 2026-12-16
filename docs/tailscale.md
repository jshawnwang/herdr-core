# Tailscale machine route

Opt-in both sides. Peer side: this machine's core listens on its
tailnet IP and admits peers by Tailscale WhoIs identity. Local side:
`hc machine add --tailscale <host>` dials that listener over TCP, so
the peer appears in `machine.list` like an SSH machine and clients
keep talking to their local hc. Design discussion upstream:
herdrdev/herdr-core#644.

[Back to the README](../README.md) · [Machines](machines.md) ·
[Security](security.md) · [Commands](commands.md)

## Enable

```sh
tailscale ip -4                      # this machine's tailnet IP
hc tailscale enable --bind 100.64.0.1
hc tailscale allow user you@example.com
hc tailscale status
hc server restart                    # config applies at core start
```

Or write the table yourself in `~/.config/herdr-core/config.toml`:

```toml
[tailscale]
enabled = true
bind = "100.64.0.1"        # tailnet IP only, never 0.0.0.0
port = 7420                # default
allow_users = ["you@example.com"]
# allow_devices = ["phone.example.ts.net"]
# allow_tags = ["tag:phone"]
# allow_capabilities = ["example.com/cap/hc"]
# whois_socket = "/var/run/tailscale/tailscaled.sock"  # default
# whois_socket = "vsock:2:7421"  # host WhoIs shim (wasm/tsnet guest, see below)
```

Unknown keys in `[tailscale]` are a config error. Config edits by
the `hc tailscale` admin commands preserve the rest of the file; comments
inside the `[tailscale]` table are lost. Restart the core to apply;
there is no hot reload yet. `hc tailscale allow user … --remove`
revokes.

## Fail closed, loudly

- Disabled by default. Enabled but broken (no bind, empty
  allowlist, `0.0.0.0`/`::`, a LAN/public (non-tailnet, non-loopback)
  bind, reserved pairing keys set, unreadable
  config): the listener stays **down**, the core logs
  `tailscale listener DOWN (degraded): …`, `hc tailscale status`
  shows `degraded` + reason, and the local core keeps serving.
  It never falls back to another bind and never looks enabled.
- There is no env/flag/config override that binds every interface.
- A LAN/public bind is refused, not warned: only a tailnet address
  (100.64.0.0/10, fd7a:115c:a1e0::/48) serves; loopback serves with a
  partial/test-only warning. `hc tailscale status` reports config
  state (`configured`, `listening: "unknown"`), not a live probe.
- `hc tailscale enable` validates and fails plainly, writing
  nothing, instead of staging a broken config (an empty allowlist
  is the one staged step, reported degraded until `allow`).

## Auth: WhoIs identity, no password

Per connection, before any RPC, the core asks tailscaled's LocalAPI
`GET /localapi/v0/whois?addr=<peer>` and checks user / device /
(MagicDNS `Node.Name` for devices — `Hostinfo.Hostname` is audit
detail only and never matches `allow_devices`) / tag / capability
against the allowlist. Unknown or unparsable identity denies.
Deny is one JSON-RPC error line (`denied` or `unavailable`) plus close, and an audit line on the core's stderr:

```text
core: tailscale audit time=… peer=100.64.0.2:1234 user=you@example.com device=phone… hostname=phone tags=[] capabilities=[] decision=allow via="user you@example.com"
core: tailscale audit … decision=method method=terminal.list class=terminal
```

No password and no per-connection one-time code: the WhoIs identity
is the auth.

### WhoIs in a wasm/tsnet guest (no tailscaled)

When tailscale is a host node (e.g. an unkernel try guest joined
via a JS/tsnet host) there is no tailscaled in the guest, so the
default LocalAPI socket does not exist and every hello denies
`unavailable` — fail closed, correctly. Point `whois_socket` at a
host shim instead:

```toml
whois_socket = "vsock:2:7421"
allow_devices = ["phone.example.ts.net"]
```

The host answers the same `GET /localapi/v0/whois?addr=<peer>`
over AF_VSOCK (CID 2, the host, only — the WhoIs source is the
allowlist trust root, so another guest cannot answer it; vsock is
a local VM channel, not tailnet-reachable). A malformed `vsock:`
value refuses to serve, never falls back. The host netmap knows
peer name + addresses only (no user/tags/capabilities), so a shim
can only feed `allow_devices`; unknown peers answer 404 and deny.
WhoIs down or unparsable still denies `unavailable` — there is no
allow-all fallback. Linux guests only; elsewhere vsock whois is a
plain unavailable error.

A one-time pairing code as bootstrap UX is design
only (`hc tailscale pair` says so; `[tailscale.pairing]` /
`allow_public_keys` are reserved and refuse to serve).

An allowlisted caller reaches **this core only**, full minus admin:
no routing to other machines, no `server.stop`/`server.restart`,
no `network.*`, no machine admin (`machine.exec`/`machine.list`
here are allowed). Read-only vs full roles are a later slice.
Known limit: v1 `authorize` is default-allow for unknown methods
(deny list above), so a new admin/lifecycle method must join the
deny list in the same change that adds it; deny-by-default is the
follow-up. The accept loop also has no connection rate limit yet:
any tailnet peer can make the core run WhoIs lookups (denied
peers get one error line and close, but connection flooding is
bounded only by the ACL); rate limiting is a later slice.

## Second gate: tailnet ACL

Keep the ACL least-privilege; the allowlist is not a substitute.
Grant only the intended sources to this host's port, e.g.:

```json
{
  "grants": [
    { "src": ["you@example.com"], "dst": ["100.64.0.1"], "ip": ["tcp:7420"] }
  ]
}
```

Never expose this port through Tailscale Funnel: hc RPC is
shell-equivalent.

## Dial side (local hc)

```sh
hc machine add --tailscale box.example.ts.net --name box  # --port 7420 default
hc machine ls     # route=tailscale, state, why when down
```

TCP dial + the existing framed hello; no LocalAPI, no ssh, no
password on this side (a phone's local hc dials through the
Tailscale app VPN). The peer core id from hello is pinned in
`machines.json` (`route: "tailscale"`, `port`) and checked on
reconnect — a different core answering at that host is refused.
Peer `denied`/`unavailable` surfaces as the machine's plain
`unreachable` reason with slow retry, never a dial storm;
`hc machine login <name>` reconnects. Old `machines.json` records
(no `route`/`port`) load as SSH/via exactly as before. One route
per core: the same core over SSH + Tailscale is refused with a
remove-then-add hint; shadowed-peer/fallback handling is a
follow-up. `--pair <code>` is design-only and refused plainly.
`--session` does not apply to `--tailscale` and is refused, never
silently ignored: the listener serves the session its core runs in
(run the peer core in that session, or give another session's
listener a different `--port`); a hand-edited `machines.json` record
with both is refused at dial time the same way. Host validation is
syntactic only (any DNS name or IP): identity is the peer's WhoIs
allowlist check plus the core-id pin above, trust-on-first-use at
`machine add`; there is no TLS — confidentiality/integrity come from
the tailnet (WireGuard), so only dial hosts your tailnet/ACL mean.

## Limits

- Real tailnet verification needs real tailnet hosts (tailscaled
  WhoIs, MagicDNS, ACL) and, for the phone leg, a real device with
  the Tailscale app VPN. Loopback + mock WhoIs evidence (two
  isolated cores, add/list/exec/run/events/attach, deny, core-id
  mismatch) is partial.
- macOS: the LocalAPI socket path may differ; set `whois_socket`.
  Unverified.
- Windows: tailscaled LocalAPI is a named pipe, not implemented;
  WhoIs returns a plain unavailable error and connections deny.
- Vsock WhoIs (`vsock:2:<port>` host shim): Linux guest only,
  `allow_devices` only, real-guest verification pending.
- Pairing and per-method roles: unimplemented by design.
- No accept-loop rate limit / connection cap yet (see above);
  keep the ACL grant narrow.

Scoped sharing is reserved, not implemented: `[[tailscale.grants]]`
is a distinct table from the full allowlist (never a full allow
entry); setting it refuses to serve in this slice, and status does
not imply grant enforcement. The common `access` seam
(`Principal`, `authorize(caller, method, params)`, cut registry
keyed by identity+grant) is in place for that later slice.
Allowlist removal applies at core restart today (no hot reload);
live-connection cutting lands with grant expiry/revoke.
