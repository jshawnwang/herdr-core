# Commands

Generated from the built binary's help. Do not edit by hand.
Run `just docs` to refresh it and `just docs-check` to check it.

[Start here](../README.md) for a short tour.

## hc

```text
hc - run programs and coding agents in terminals that stay alive

Usage: hc <command> [options]
       hc               pick a terminal and attach (new… on top)

Terminals
  run <cmd|template> [task]   run it and wait like a shell (--bg: don't wait)
  ls                          list live terminals (--all: finished too)
                              --table prints a table even when piped
  get <t>                     show one terminal
  attach [t]                  put this terminal on it (ctrl+\ detaches)
  read <t>                    print its screen and history
  kill <t>                    end its program
  rm <t>                      remove a finished terminal
  label <t> k=v...            set labels
  keep <t> [--off]            recover lost terminals in place (also run --keep)
                              signal death recovers too; streams end on loss, reattach

Talk to programs
  send <t> <text>             paste text and press enter
  keys <t> <keys...>          press keys: enter, esc, up, ctrl+c
  interrupt <t>               press the stop key, report what happened
  wait <t>                    wait until it stops working (--output X: until it prints X,
                              --children: your helpers). Use it instead of sleep.
  put <t> <file>              send a file beside it, print where it landed

Machines
  tailscale enable|status|allow|pair
                              opt-in tailnet listener here (WhoIs allowlist)
  machine add|ls|login|update|rename|rm   machines over SSH, a command, or Tailscale
                              (--via 'fly ssh console -a x --pty=false -C')

Sharing
  share create <t>            observe-only endpoint for a guest with a token
                              (--mode view|pointer, --ttl 15m|1h|8h|until-stopped)
                              --lan [--bind <ip>] also opens a LAN TLS listener
                              and prints a one-time invite + QR (secret)
  share join <invite>         join a LAN share: verify fingerprint, show grant
  share ls                    live shares, guests and time left
  share extend <id> [--by 1h] keep a live share going (expired is dead)
  share revoke <id>           close the endpoint, cut its guests
  share pointer <id> <x> <y>  host pointer presence (never program input)
  share pairing <id> [--source-ip <ip>]
                              4-digit code once: bound share/IP/mode, 5m, one-time
  share pair <invite> <code>  guest exchanges code for a token and joins
                              (local: --endpoint <path> --pairing <id>)
  share pairing-revoke <id>   cancel a live pairing code
  pairing create --label L --blob-file F [--source-ip <ip>]
                              generic pairing session: opaque blob exchange,
                              no terminal access, no guest token; 4-digit
                              code once, 5m, one-time (LAN invite with
                              --source-ip, else local endpoint only)
  pairing status|revoke <id>  session state (guest blob only after
                              confirm) / close it, blob dropped
  pairing exchange <invite> <code> --blob-file F
                              guest: code + blob for host blob + confirm
                              token (local: --endpoint <path> --pairing <id>)
  pairing confirm <invite> <confirm_token>
                              guest accepts: releases blob, closes session
  log create <name> [--lan]   hosted opaque log: host-sequenced
                              append/read for scoped members, no
                              terminal access; entries + member
                              tokens survive a core restart
  log member <log> --label L  issue a member token once (that log
                              only; --token-out F writes it to a
                              new 0600 file, --source-ip, --ttl)
  log member-revoke <log> <member>
                              revoke one member token
  log append <log> --payload-file F
                              host append (member: --invite <invite>
                              --token-file <file>, or --endpoint
                              <path> --log-id <id> --token-file F)
  log read <log> [--cursor N] read after cursor, 0 = full history
                              (member forms as append)
  log status|delete <log>     members + current invite / delete log

No terminal
  exec [--on m] <cmd>         run it, print exactly what it wrote, exit with its code
                              (-i: feed it what is piped in)
  file read|write|edit [--on m] <path>
                              a file here or there: print it, write what is piped
                              in, or replace exact text (--old X --new Y)

More
  templates                   list templates
  events                      follow changes live
  server start|stop|status|restart
                              stop parks kept terminals; next start resumes them or opens shells
  update [--version X|--from <file>]   latest release, at least X, or a build
  connect                     the API over stdin/stdout (ssh box hc connect)
  schema                      the API as JSON Schema, for app builders

<t> is an address like t7 or t1b, or a name. In a terminal, attach, read, get,
kill, rm, wait and interrupt pick one when it's left out.
Options: --json (default when piped; run and read print text), -V --version,
--licenses (what hc includes, and their licenses).
Per command: hc <command> --help
Settings: ~/.config/herdr-core/config.toml. notes = false: hc types nothing
on its own (no notes to parent agents, no <hc> tags on messages).
shell = ["nu"] overrides the shell for new terminals and keep recovery.
draft_wait = 60: seconds a draft holds sends and notes after your last key;
0 keeps only the quiet pause. Changes apply to the next delivery.

Examples
  hc run --on vps "cd app && npm test"     like ssh, in a terminal that stays
  hc run --bg claude                       Claude Code in a new terminal
  hc attach t3                             take it over
  hc run reviewer "review src/x.rs"        a template with a task

Agent? Run: hc --skill
```

## hc attach

```text
Put this terminal on a core terminal (detach: ctrl+\)

Usage: hc attach [OPTIONS] [TERMINAL]

Arguments:
  [TERMINAL]  The terminal: `t7`, a name, or `machine/t7`

Options:
      --json               JSON output even in a terminal
      --observe            Watch only: never type or resize
      --history <HISTORY>  Scrollback lines to show first (main screen only) [default: 0]
  -h, --help               Print help
```

## hc connect

```text
Speak the protocol over stdin/stdout (`ssh box hc connect`)

Usage: hc connect [OPTIONS]

Options:
      --json               JSON output even in a terminal
      --session <SESSION>  The hc session to reach, like HC_SESSION (one command that reads the same in sh, cmd and PowerShell)
  -h, --help               Print help
```

## hc events

```text
Follow fact changes as they happen (one JSON line each when piped)

Usage: hc events [OPTIONS]

Options:
      --json                       JSON output even in a terminal
      --terminal <TERMINAL>        Only this terminal
      --children-of <CHILDREN_OF>  Only children of this terminal
      --label <K=V>                Only terminals carrying all of these labels (repeatable)
      --doc <NAME>                 Documents by name (repeatable); a name ending in `*` is a prefix. Naming narrows, so documents alone hear only them — name a terminal for both
  -h, --help                       Print help
```

## hc exec

```text
Run one program without a terminal, here or on a machine: exactly what it wrote, and its exit code

Usage: hc exec [OPTIONS] <ARGV>...

Arguments:
  <ARGV>...  Program and arguments, run as given (no shell)

Options:
      --json               JSON output even in a terminal
      --on <MACHINE>       Run it on another machine (see `hc machine ls`)
      --cwd <CWD>          Working directory (default: where hc runs; through the API, the core's; with --on, that machine's home)
      --env <K=V>          Set on top of the core's environment, key=value (repeatable)
      --timeout <TIMEOUT>  Seconds before it and everything it started are ended (default 60, at most 600)
  -i, --stdin              Feed what is piped into hc to its stdin
  -h, --help               Print help
```

## hc file

```text
Read, write or edit a file here or on a machine: an agent's hands there

Usage: hc file [OPTIONS] <COMMAND>

Commands:
  read   Print a text file, or lines of it (--offset, --limit)
  write  Write what is piped in as the file, making missing folders
  edit   Replace exact text found once (--old X --new Y, repeatable); all or none
  help   Print this message or the help of the given subcommand(s)

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc file edit

```text
Replace exact text found once (--old X --new Y, repeatable); all or none

Usage: hc file edit [OPTIONS] --old <OLD> --new <NEW> <PATH>

Arguments:
  <PATH>  The file: absolute, or from `cwd`

Options:
      --json          JSON output even in a terminal
      --on <MACHINE>  On another machine (see `hc machine ls`)
      --cwd <CWD>     Where a relative path starts (default: where hc runs; through the API, the core's; with --on, that machine's home)
      --old <OLD>     Exact text found once in the file (repeatable, paired with --new in order)
      --new <NEW>     What replaces it
  -h, --help          Print help
```

## hc file read

```text
Print a text file, or lines of it (--offset, --limit)

Usage: hc file read [OPTIONS] <PATH>

Arguments:
  <PATH>  The file: absolute, or from `cwd`

Options:
      --json             JSON output even in a terminal
      --on <MACHINE>     On another machine (see `hc machine ls`)
      --cwd <CWD>        Where a relative path starts (default: where hc runs; through the API, the core's; with --on, that machine's home)
      --offset <OFFSET>  The first line to give, from 1
      --limit <LIMIT>    At most this many lines (default: all, up to 8 MB)
  -h, --help             Print help
```

## hc file write

```text
Write what is piped in as the file, making missing folders

Usage: hc file write [OPTIONS] <PATH>

Arguments:
  <PATH>  The file: absolute, or from `cwd`

Options:
      --json          JSON output even in a terminal
      --on <MACHINE>  On another machine (see `hc machine ls`)
      --cwd <CWD>     Where a relative path starts (default: where hc runs; through the API, the core's; with --on, that machine's home)
  -h, --help          Print help
```

## hc get

```text
Show one terminal

Usage: hc get [OPTIONS] [TERMINAL]

Arguments:
  [TERMINAL]  The terminal: `t7`, a name, or `machine/t7`

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc interrupt

```text
Press the stop key and report what happened

Usage: hc interrupt [OPTIONS] [TERMINAL]

Arguments:
  [TERMINAL]  The terminal: `t7`, a name, or `machine/t7`

Options:
      --json               JSON output even in a terminal
      --timeout <TIMEOUT>  Seconds to watch for an effect (default 10)
  -h, --help               Print help
```

## hc keep

```text
Keep a live terminal after loss (--off disables)

Usage: hc keep [OPTIONS] <TERMINAL>

Arguments:
  <TERMINAL>  The terminal: `t7`, a name, or `machine/t7`

Options:
      --json  JSON output even in a terminal
      --off   Keep this live terminal after loss. Existing streams end with the loss reason; reattach after `restarted`
  -h, --help  Print help
```

## hc keys

```text
Press named keys (enter, esc, up, ctrl+c, alt+x, f5, a...)

Usage: hc keys [OPTIONS] <TERMINAL> <KEYS>...

Arguments:
  <TERMINAL>  The terminal: `t7`, a name, or `machine/t7`
  <KEYS>...   Key names: enter, esc, tab, up, ctrl+c, alt+x, f5, a, ...

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc kill

```text
End a terminal's program (hangup, then escalate)

Usage: hc kill [OPTIONS] [TERMINAL]

Arguments:
  [TERMINAL]  The terminal: `t7`, a name, or `machine/t7`

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc label

```text
Set labels (key=value; key= removes)

Usage: hc label [OPTIONS] <TERMINAL> <K=V>...

Arguments:
  <TERMINAL>  The terminal: `t7`, a name, or `machine/t7`
  <K=V>...    Labels to set, key=value; `key=` removes one

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc log

```text
Hosted opaque log: host-sequenced append/read for scoped members, no terminal access. Entries and member tokens survive a core restart

Usage: hc log [OPTIONS] <COMMAND>

Commands:
  create         Create a hosted log. With --lan members join over LAN TLS via the printed invite; without it the log is local-endpoint only. Entries and member tokens survive a core restart
  member         Issue a member token for one named member of a log: prints the token once, or writes it to a new 0600 file with --token-out (never printed). The token appends and reads that log only
  member-revoke  Revoke one member token. The log and other members stay up
  append         Append one opaque payload file. Host form names the log; member form uses --invite with --token-file (LAN) or --endpoint/--log-id with --token-file (local)
  read           Read entries after a cursor (0 = full history). Host form names the log; member form uses --invite with --token-file (LAN) or --endpoint/--log-id with --token-file (local)
  status         Show a hosted log: endpoint, current LAN invite, entry count, members. Never tokens
  delete         Delete a hosted log, its members and its history
  help           Print this message or the help of the given subcommand(s)

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc log append

```text
Append one opaque payload file. Host form names the log; member form uses --invite with --token-file (LAN) or --endpoint/--log-id with --token-file (local)

Usage: hc log append [OPTIONS] --payload-file <PAYLOAD_FILE> [LOG]

Arguments:
  [LOG]  Host form: the log id, prefix, or exact name

Options:
      --json                         JSON output even in a terminal
      --payload-file <PAYLOAD_FILE>  Your opaque payload file (at most 16 KiB; core never parses it)
      --invite <INVITE>              Member LAN invite (hc-log://…, no secret)
      --token <TOKEN>                Member token (a secret; visible in the process list, so prefer --token-file), with --invite or --endpoint
      --token-file <TOKEN_FILE>      File holding the member token (0600; keeps the secret out of the process list), with --invite or --endpoint
      --endpoint <ENDPOINT>          Local log endpoint socket (instead of a LAN invite)
      --log-id <LOG_ID>              Log id (with --endpoint)
  -h, --help                         Print help
```

## hc log create

```text
Create a hosted log. With --lan members join over LAN TLS via the printed invite; without it the log is local-endpoint only. Entries and member tokens survive a core restart

Usage: hc log create [OPTIONS] <NAME>

Arguments:
  <NAME>  Log name, unique on this core

Options:
      --json         JSON output even in a terminal
      --lan          Also listen for members over LAN TLS
      --bind <BIND>  Interface IP for the LAN TLS listener (only with --lan; default: a private LAN IPv4 address of this host; never 0.0.0.0)
  -h, --help         Print help
```

## hc log delete

```text
Delete a hosted log, its members and its history

Usage: hc log delete [OPTIONS] <LOG>

Arguments:
  <LOG>  The log id, prefix, or exact name

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc log member

```text
Issue a member token for one named member of a log: prints the token once, or writes it to a new 0600 file with --token-out (never printed). The token appends and reads that log only

Usage: hc log member [OPTIONS] <LOG>

Arguments:
  <LOG>  The log id, prefix, or exact name

Options:
      --json                   JSON output even in a terminal
      --label <LABEL>          Member label, named in entries and audit [default: member]
      --source-ip <SOURCE_IP>  Bind the token to this source IP
      --ttl <TTL>              Token lifetime in seconds (default: no expiry; host may set one)
      --token-out <TOKEN_OUT>  Write the new member token to this new 0600 file instead of printing it, so it stays out of scrollback and argv
  -h, --help                   Print help
```

## hc log member-revoke

```text
Revoke one member token. The log and other members stay up

Usage: hc log member-revoke [OPTIONS] <LOG> <MEMBER>

Arguments:
  <LOG>     The log id, prefix, or exact name
  <MEMBER>  The member id, or an unambiguous prefix

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc log read

```text
Read entries after a cursor (0 = full history). Host form names the log; member form uses --invite with --token-file (LAN) or --endpoint/--log-id with --token-file (local)

Usage: hc log read [OPTIONS] [LOG]

Arguments:
  [LOG]  Host form: the log id, prefix, or exact name

Options:
      --cursor <CURSOR>          Return entries after this sequence (0 = full history) [default: 0]
      --json                     JSON output even in a terminal
      --limit <LIMIT>            At most this many entries (default 100, capped at 500)
      --invite <INVITE>          Member LAN invite (hc-log://…, no secret)
      --token <TOKEN>            Member token (a secret; visible in the process list, so prefer --token-file), with --invite or --endpoint
      --token-file <TOKEN_FILE>  File holding the member token (0600; keeps the secret out of the process list), with --invite or --endpoint
      --endpoint <ENDPOINT>      Local log endpoint socket (instead of a LAN invite)
      --log-id <LOG_ID>          Log id (with --endpoint)
  -h, --help                     Print help
```

## hc log status

```text
Show a hosted log: endpoint, current LAN invite, entry count, members. Never tokens

Usage: hc log status [OPTIONS] <LOG>

Arguments:
  <LOG>  The log id, prefix, or exact name

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc ls

```text
List live terminals

Usage: hc ls [OPTIONS]

Options:
      --all           Include finished terminals
      --json          JSON output even in a terminal
      --on <MACHINE>  List terminals on another machine (see `hc machine ls`)
      --label <K=V>   Only terminals carrying all of these labels (repeatable)
      --table         Print a table even when output is piped
  -h, --help          Print help
```

## hc machine

```text
Other machines

Usage: hc machine [OPTIONS] <COMMAND>

Commands:
  add     Add a machine you reach with ssh: hc machine add vps
  ls      List machines
  login   Log in again (a password or code) after the machine says it needs one. On Windows: reconnect once its SSH keys work
  update  Copy this hc there and restart hc there (its terminals keep running)
  rename  Give a machine a new name here
  rm      Forget a machine
  help    Print this message or the help of the given subcommand(s)

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc machine add

```text
Add a machine you reach with ssh: hc machine add vps

Usage: hc machine add [OPTIONS] [TARGET]

Arguments:
  [TARGET]  How ssh reaches it: `vps`, `can@10.0.0.7`, `can@10.0.0.7:2222`, a Host from ~/.ssh/config

Options:
      --json               JSON output even in a terminal
      --via <COMMAND>      Reach it with this command instead of ssh: it is given a shell line to run there as its last argument, like ssh (`ssh -p 2222 -i key user@ip`, `fly ssh console -a app --pty=false -C`). It must pass bytes both ways untouched and ask nothing. Needs --name. On Windows, a program and its arguments (CommandLineToArgvW split, no shell), with the remote line appended as one argument, no console window; Unix stays an sh line. WSL: --via 'wsl.exe -d Ubuntu -e sh -c' --name wsl
      --tailscale <HOST>   Reach it over Tailscale instead of ssh: the peer's MagicDNS name or tailnet IP, where its hc has `hc tailscale enable` on. This core dials TCP there (on a phone, through the Tailscale app VPN); the peer checks this device's tailnet identity against its allowlist
      --port <PORT>        The peer's tailscale listener port (default 7420)
      --pair <CODE>        One-time pairing code from `hc tailscale pair` there. Design-only: pairing is not implemented yet, and this is refused plainly rather than silently ignored. No password auth exists
      --hidden             Hide from interactive pickers and client sidebars (e.g. short-lived sandboxes). hc treats it like any other machine; remove it with `hc machine rm`
      --install            Copy this hc there when it has none or one too old, without asking (for scripts; in a terminal you are asked)
      --name <NAME>        What to call it here (default: the target's host)
      --session <SESSION>  The hc session on that machine (default: its default)
  -h, --help               Print help
```

## hc machine login

```text
Log in again (a password or code) after the machine says it needs one. On Windows: reconnect once its SSH keys work

Usage: hc machine login [OPTIONS] <MACHINE>

Arguments:
  <MACHINE>  The machine's name

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc machine ls

```text
List machines

Usage: hc machine ls [OPTIONS]

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc machine rename

```text
Give a machine a new name here

Usage: hc machine rename [OPTIONS] <MACHINE> <NEW_NAME>

Arguments:
  <MACHINE>   The machine's name now
  <NEW_NAME>  Its new name. Addresses with the old one stop working

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc machine rm

```text
Forget a machine

Usage: hc machine rm [OPTIONS] <MACHINE>

Arguments:
  <MACHINE>  The machine's name

Options:
      --json  JSON output even in a terminal
      --ssh   Remove only the SSH entry, even when a network device has the same name
  -h, --help  Print help
```

## hc machine update

```text
Copy this hc there and restart hc there (its terminals keep running)

Usage: hc machine update [OPTIONS] <MACHINE>

Arguments:
  <MACHINE>  The machine's name

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc pairing

```text
Pair with another side: opaque blob exchange under human consent, no terminal access, no guest token

Usage: hc pairing [OPTIONS] <COMMAND>

Commands:
  create    Create a pairing session with your blob file: prints the 4-digit code once (5 minutes, one-time). With --source-ip the guest joins over LAN TLS from that IP via the printed invite; without it the session is local-endpoint only
  status    Show a pairing session: pending, exchanged-unconfirmed, confirmed (guest blob released), expired or revoked
  revoke    Revoke a live pairing session: listeners close, any exchanged guest blob is dropped unreleased
  exchange  Exchange the code plus your blob file for the host blob and a confirm token. LAN: fingerprint verified before the code is sent. Nothing is released to the host until you confirm
  confirm   Confirm after accepting the host blob: releases your blob to the host and closes the session
  help      Print this message or the help of the given subcommand(s)

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc pairing confirm

```text
Confirm after accepting the host blob: releases your blob to the host and closes the session

Usage: hc pairing confirm [OPTIONS] <INVITE> [CONFIRM_TOKEN]

Arguments:
  <INVITE>         The hc-pair://… invite — or, with --endpoint/--pairing for a local session, the confirm token itself
  [CONFIRM_TOKEN]  The confirm token from exchange (a secret, one-time). Omit only in the --endpoint form, where it comes first

Options:
      --endpoint <ENDPOINT>  Local pairing endpoint socket (instead of a LAN invite)
      --json                 JSON output even in a terminal
      --pairing <PAIRING>    Pairing id (with --endpoint)
  -h, --help                 Print help
```

## hc pairing create

```text
Create a pairing session with your blob file: prints the 4-digit code once (5 minutes, one-time). With --source-ip the guest joins over LAN TLS from that IP via the printed invite; without it the session is local-endpoint only

Usage: hc pairing create [OPTIONS] --blob-file <BLOB_FILE>

Options:
      --json                   JSON output even in a terminal
      --label <LABEL>          Label for the session, named in audit [default: guest]
      --blob-file <BLOB_FILE>  Your opaque blob file (at most 16 KiB; core never parses it)
      --source-ip <SOURCE_IP>  Guest source IP the session is bound to (LAN). Omit to bind the local endpoint only
      --bind <BIND>            Interface IP for the LAN TLS listener (only with --source-ip; default: loopback source binds itself, else a private LAN IPv4 address of this host; never 0.0.0.0)
      --ttl <TTL>              Session lifetime in seconds, at most 300 (default 300)
  -h, --help                   Print help
```

## hc pairing exchange

```text
Exchange the code plus your blob file for the host blob and a confirm token. LAN: fingerprint verified before the code is sent. Nothing is released to the host until you confirm

Usage: hc pairing exchange [OPTIONS] --blob-file <BLOB_FILE> <INVITE> [CODE]

Arguments:
  <INVITE>  The hc-pair://… invite (no secret) — or, with --endpoint/--pairing for a local session, the code itself
  [CODE]    The 4-digit code the host gave you (a secret, one-time). Omit only in the --endpoint form, where it comes first

Options:
      --blob-file <BLOB_FILE>  Your opaque blob file (at most 16 KiB; core never parses it)
      --json                   JSON output even in a terminal
      --blob-out <BLOB_OUT>    Write the host blob (raw bytes) to this file
      --endpoint <ENDPOINT>    Local pairing endpoint socket (instead of a LAN invite)
      --pairing <PAIRING>      Pairing id (with --endpoint)
  -h, --help                   Print help
```

## hc pairing revoke

```text
Revoke a live pairing session: listeners close, any exchanged guest blob is dropped unreleased

Usage: hc pairing revoke [OPTIONS] <ID>

Arguments:
  <ID>  The pairing id, or an unambiguous prefix

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc pairing status

```text
Show a pairing session: pending, exchanged-unconfirmed, confirmed (guest blob released), expired or revoked

Usage: hc pairing status [OPTIONS] <ID>

Arguments:
  <ID>  The pairing id, or an unambiguous prefix

Options:
      --blob-out <BLOB_OUT>  Write the released guest blob (raw bytes) to this file
      --json                 JSON output even in a terminal
  -h, --help                 Print help
```

## hc put

```text
Send a local file beside a terminal (on its machine); prints where it landed

Usage: hc put [OPTIONS] <TERMINAL> <FILE>

Arguments:
  <TERMINAL>  The terminal: `t7`, a name, or `machine/t7`
  <FILE>      The file's name, kept so `.png` stays `.png` (CLI: the local file to send)

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc read

```text
Print a terminal's screen and history

Usage: hc read [OPTIONS] [TERMINAL]

Arguments:
  [TERMINAL]  The terminal: `t7`, a name, or `machine/t7`

Options:
      --json           JSON output even in a terminal
      --lines <LINES>  Lines of history above the screen [default: 0]
  -h, --help           Print help
```

## hc rm

```text
Remove a finished terminal

Usage: hc rm [OPTIONS] [TERMINAL]

Arguments:
  [TERMINAL]  The terminal: `t7`, a name, or `machine/t7`

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc run

```text
Start a program, or a template by name with its task: hc run reviewer "review src/x.rs"

Usage: hc run [OPTIONS] [ARGV]...

Arguments:
  [ARGV]...  Program and arguments, or a template name and its task. With neither argv nor line: that machine's own shell

Options:
      --json               JSON output even in a terminal
      --name <NAME>        Name, unique among live terminals: 1-32 of a-z 0-9 - _ 
      --cwd <CWD>          Working directory (default: where hc runs; through the API, the core's; with --on, that machine's home)
      --on <MACHINE>       Run it on another machine (see `hc machine ls`); its address is `machine/t7`
      --label <K=V>        Labels, key=value (repeatable)
      --parent <PARENT>    Parent terminal (default: the terminal it is started from)
      --no-parent          No parent, even when started from a terminal
      --no-notify          Don't type notes about it into its parent
      --outlive-parent     Keep it running when its parent's program ends (by default it ends too)
      --rm                 Remove it right after it exits (once a waiting parent has the exit code)
      --keep               Recover a lost terminal in place using its OSC 7577 resume command, if available, or a shell
      --bg                 Start it and come back at once (a server, several workers)
      --timeout <TIMEOUT>  Seconds before a wait checks in, leaving it running (default: config `wait_timeout`, else 180)
  -h, --help               Print help
```

## hc schema

```text
Every API method with its JSON Schema, for app builders

Usage: hc schema [OPTIONS]

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc send

```text
Paste text into a terminal and press Enter (waits for a person's unfinished draft)

Usage: hc send [OPTIONS] <TERMINAL> <TEXT>

Arguments:
  <TERMINAL>  The terminal: `t7`, a name, or `machine/t7`
  <TEXT>      Pasted, then submitted with Enter

Options:
      --force              Type even if the program is blocked (it may answer its dialog)
      --json               JSON output even in a terminal
      --if <STATUS>        Only type if the status is exactly this [possible values: idle, working]
      --wait               Then wait for the turn this send started
      --timeout <TIMEOUT>  With wait: seconds before it checks in (default: config, else 180)
  -h, --help               Print help
```

## hc server

```text
Start, stop or inspect the core

Usage: hc server [OPTIONS] <COMMAND>

Commands:
  start    Start a stopped core using this shell's environment
  stop     
  status   
  restart  Restart the core with its existing environment. Running programs stay alive
  help     Print this message or the help of the given subcommand(s)

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc server restart

```text
Restart the core with its existing environment. Running programs stay alive.

If the core is stopped, it starts with the platform's default environment. Use --fresh to take this shell's environment.

Usage: hc server restart [OPTIONS]

Options:
      --fresh
          Take this shell's environment for new terminals; run from a terminal outside Herdr

      --json
          JSON output even in a terminal

  -h, --help
          Print help (see a summary with '-h')
```

## hc server start

```text
Start a stopped core using this shell's environment

Usage: hc server start [OPTIONS]

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc server status

```text
Usage: hc server status [OPTIONS]

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc server stop

```text
Usage: hc server stop [OPTIONS]

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc share

```text
Share a terminal observe-only: a scoped endpoint guests join with a token

Usage: hc share [OPTIONS] <COMMAND>

Commands:
  create          Share one terminal observe-only: prints the endpoint and the guest token (shown once)
  ls              List live shares, their guests and time left
  revoke          Revoke a share: its endpoint closes and its guests are cut. Other shares are uninterrupted
  join            Join a LAN share from its invite: verifies the certificate fingerprint, then shows the grant and the shared terminal
  pointer         Publish the host pointer on a share (presence only, never input to the program). Not publishing is the opt-out; --clear removes it
  pairing         Create a 4-digit pairing code for a live share: bound to the share, guest source IP, mode and 5 minutes, one-time. Prints the code once; the guest exchanges it for a normal token
  pairing-revoke  Cancel a live pairing code. The share stays up
  pair            Pair with a 4-digit code: exchange it (LAN invite, fingerprint verified first, or local endpoint) for a guest token and join
  extend          Extend a live share's expiry (before it expires; expired is dead)
  help            Print this message or the help of the given subcommand(s)

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc share create

```text
Share one terminal observe-only: prints the endpoint and the guest token (shown once)

Usage: hc share create [OPTIONS] <TERMINAL>

Arguments:
  <TERMINAL>  The terminal to share (t7 or a name)

Options:
      --json           JSON output even in a terminal
      --mode <MODE>    view (default) or pointer [default: view]
      --ttl <TTL>      How long the share lives: 15m, 1h (default), 8h, 7d, or plain seconds. "until-stopped" is no expiry, an explicit choice [default: 1h]
      --label <LABEL>  Label for the guest token, named in audit [default: guest]
      --lan            Also open a LAN TLS listener and print a one-time invite + QR. Same LAN/VLAN/VPN only; no NAT traversal
      --bind <BIND>    Interface IP for the LAN listener (default: a private LAN IPv4 address of this host; never 0.0.0.0)
  -h, --help           Print help
```

## hc share extend

```text
Extend a live share's expiry (before it expires; expired is dead)

Usage: hc share extend [OPTIONS] <ID>

Arguments:
  <ID>  The share id, or an unambiguous prefix

Options:
      --by <BY>  How much longer: 15m, 1h, 8h, 7d, or plain seconds [default: 1h]
      --json     JSON output even in a terminal
  -h, --help     Print help
```

## hc share join

```text
Join a LAN share from its invite: verifies the certificate fingerprint, then shows the grant and the shared terminal

Usage: hc share join [OPTIONS] <INVITE>

Arguments:
  <INVITE>  The hc-share://… invite the host gave you (a secret)

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc share ls

```text
List live shares, their guests and time left

Usage: hc share ls [OPTIONS]

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc share pair

```text
Pair with a 4-digit code: exchange it (LAN invite, fingerprint verified first, or local endpoint) for a guest token and join

Usage: hc share pair [OPTIONS] <INVITE> [CODE]

Arguments:
  <INVITE>  The hc-share-pair://… invite (no secret) — or, with --endpoint/--pairing for a local share, the code itself
  [CODE]    The 4-digit code the host gave you (a secret, one-time). Omit only in the --endpoint form, where it comes first

Options:
      --endpoint <ENDPOINT>  Local share endpoint socket (instead of a LAN invite)
      --json                 JSON output even in a terminal
      --pairing <PAIRING>    Pairing id (with --endpoint)
  -h, --help                 Print help
```

## hc share pairing

```text
Create a 4-digit pairing code for a live share: bound to the share, guest source IP, mode and 5 minutes, one-time. Prints the code once; the guest exchanges it for a normal token

Usage: hc share pairing [OPTIONS] <ID>

Arguments:
  <ID>  The share id, or an unambiguous prefix

Options:
      --json                   JSON output even in a terminal
      --label <LABEL>          Label for the minted guest token [default: guest]
      --mode <MODE>            view or pointer (default: the share's mode, never above it)
      --source-ip <SOURCE_IP>  Guest source IP the code is bound to (LAN). Omit to bind the local endpoint only
  -h, --help                   Print help
```

## hc share pairing-revoke

```text
Cancel a live pairing code. The share stays up

Usage: hc share pairing-revoke [OPTIONS] <PAIRING>

Arguments:
  <PAIRING>  The pairing id, or an unambiguous prefix

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc share pointer

```text
Publish the host pointer on a share (presence only, never input to the program). Not publishing is the opt-out; --clear removes it

Usage: hc share pointer [OPTIONS] <ID> [X] [Y]

Arguments:
  <ID>  The share id, or an unambiguous prefix
  [X]   Cell column
  [Y]   Cell row

Options:
      --json     JSON output even in a terminal
      --ping     Ping (click) instead of move
      --to <TO>  Highlight range end as x,y
      --clear    Clear the host pointer
  -h, --help     Print help
```

## hc share revoke

```text
Revoke a share: its endpoint closes and its guests are cut. Other shares are uninterrupted

Usage: hc share revoke [OPTIONS] <ID>

Arguments:
  <ID>  The share id, or an unambiguous prefix

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc tailscale

```text
Opt-in Tailscale listener on this machine (peer side)

Usage: hc tailscale [OPTIONS] <COMMAND>

Commands:
  enable  Enable the listener: set [tailscale] bind + enabled, validated
  status  Show listener state: disabled, degraded + reason, or configured
  allow   Allow a WhoIs identity dimension (or --remove it: revocation)
  pair    Pairing bootstrap (design only, not implemented)
  help    Print this message or the help of the given subcommand(s)

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc tailscale allow

```text
Allow a WhoIs identity dimension (or --remove it: revocation)

Usage: hc tailscale allow [OPTIONS] <KIND> <VALUE>

Arguments:
  <KIND>   user | device | tag | capability
  <VALUE>  

Options:
      --json    JSON output even in a terminal
      --remove  
  -h, --help    Print help
```

## hc tailscale enable

```text
Enable the listener: set [tailscale] bind + enabled, validated

Usage: hc tailscale enable [OPTIONS]

Options:
      --bind <BIND>  This machine's tailnet IP (`tailscale ip -4`), optionally :port
      --json         JSON output even in a terminal
      --port <PORT>  
  -h, --help         Print help
```

## hc tailscale pair

```text
Pairing bootstrap (design only, not implemented)

Usage: hc tailscale pair [OPTIONS]

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc tailscale status

```text
Show listener state: disabled, degraded + reason, or configured

Usage: hc tailscale status [OPTIONS]

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc templates

```text
Templates you can run by name (~/.config/herdr-core/templates)

Usage: hc templates [OPTIONS]

Options:
      --json  JSON output even in a terminal
  -h, --help  Print help
```

## hc update

```text
Swap this hc for another build and restart (terminals keep running)

Usage: hc update [OPTIONS]

Options:
      --from <FILE>      A herdr-core binary to use (default: download the latest release)
      --json             JSON output even in a terminal
      --version <X.Y.Z>  At least this release (`0.1.4`): nothing changes when this hc is already that or newer
      --force            Allow an older version (saved state only moves forward), or a release of another protocol generation
  -h, --help             Print help
```

## hc wait

```text
Wait for your children (--children any) or one terminal; a message to you also ends it

Usage: hc wait [OPTIONS] [TERMINAL]

Arguments:
  [TERMINAL]
          The terminal; with `children`, whose children (default: the caller)

Options:
      --children <CHILDREN>
          Wait on children. Use all until none is working, or any for news or a message to you.
          
          `all`: until none of the children is working (one that hasn't reported yet counts as working). `any`: the parent's unseen news (a turn ended, it blocked, it hit an error, it exited), else the next child to stop working. For the parent itself, a message typed into it while it worked also ends the wait (reason `message`). With no news, message, or working child, `any` returns immediately. A child with a sent launch task counts as working until its turn advances past delivery, or it reports done, blocked, error, or exits. Startup idle does not complete that task in either mode. Without a launch task, idle still counts as stopped.
          
          [possible values: any, all]

      --json
          JSON output even in a terminal

      --output <OUTPUT>
          For programs, not agents: end when output printed after the wait started contains this text (plain text, escape sequences stripped). Blocked, error or exit end it too

      --timeout <TIMEOUT>
          Seconds before it checks in (default: config `wait_timeout`, else 180)

  -h, --help
          Print help (see a summary with '-h')
```
