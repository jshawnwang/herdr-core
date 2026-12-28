//! The method table: every method's description, errors and handler. Its
//! params and results are in `api/types.rs`; `run` and the waits have their
//! own files.

use crate::holder_proto as proto;
use crate::rpc::{RpcError, methods};
use crate::runtime::{Core, now_ms};
use crate::terminals::{NewTerminal, Public, Terminal};
use crate::wait::{WaitResult, WaitSpec};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::Arc;
use std::time::Duration;

pub const GENERATION: u32 = 1;
pub const FEATURES: &[&str] = &[
    "framed",
    "attach",
    "events",
    "status",
    "shell",
    "resize_notifications",
    "automatic_input",
    "size_control",
    "restart_environment",
    "put_chunks",
    crate::network::FEATURE,
    crate::share::FEATURE,
    crate::share::POINTER_FEATURE,
    crate::share::PAIRING_FEATURE,
    crate::pairing::FEATURE,
    crate::hosted_log::FEATURE,
    "reach_events",
];

pub const FINISHED_LINES: usize = 1000;
/// Terminal identity variables replaced by the core's defaults unless explicitly overridden.
pub const IDENTITY_VARS: &[&str] = &["TERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION", "COLORTERM"];

mod doc;
mod put;
mod run;
mod types;
use doc::*;
use put::*;
pub use put::{begin_read, forget_puts};
mod waiting;
use run::*;
pub(crate) use run::{child_env, not_stopping, tail, terminal_env, terminal_identity};
pub use types::*;
use waiting::*;

/// The API as an OpenRPC document.
pub fn openrpc() -> serde_json::Value {
    let (methods, defs) = discover();
    crate::rpc::openrpc(methods, defs, &version(), GENERATION)
}

/// One call: the core plus the connection it came on.
pub struct Call<'a> {
    pub core: &'a Arc<Core>,
    /// The framed connection, if any.
    pub conn: Option<&'a Arc<crate::wire::Conn>>,
    /// The authenticated network peer for this connection, if it came over a network line.
    pub(crate) peer: Option<&'a crate::network::Peer>,
    /// The authenticated Tailscale caller, if this came over the tailscale line.
    /// Read by dispatch authorization/audit in server::handle; handlers may use it later.
    #[allow(dead_code)]
    pub(crate) tailscale: Option<&'a crate::tailscale::Caller>,
    /// Where a plain connection receives its subscription.
    pub plain: Option<&'a std::sync::Mutex<Option<PlainSub>>>,
    /// Whether this caller is allowed to call `terminal.wait` (and therefore
    /// should retain `last_send` wait bookkeeping).
    pub can_wait: bool,
    /// Who this connection is: local full access, a machine callback, or a
    /// share guest with an observe-only grant.
    pub principal: crate::share::Principal,
    /// The share endpoint this connection arrived on, if any, and its
    /// source IP (LAN peer; None = local socket). Pairing exchange is
    /// bound to both; params cannot widen either.
    pub share_endpoint: Option<(String, Option<std::net::IpAddr>)>,
    /// The pairing-session endpoint this connection arrived on, if
    /// any, and its source IP (LAN peer; None = local socket).
    /// Exchange and confirm are bound to both.
    pub pairing_endpoint: Option<(String, Option<std::net::IpAddr>)>,
    /// The hosted log endpoint this connection arrived on, if any,
    /// and its source IP (LAN peer; None = local socket). Member
    /// tokens are bound to both.
    pub log_endpoint: Option<(String, Option<std::net::IpAddr>)>,
}

impl std::ops::Deref for Call<'_> {
    type Target = Arc<Core>;
    fn deref(&self) -> &Arc<Core> {
        self.core
    }
}

type Ctx<'a> = &'a Call<'a>;

methods! { Ctx<'_>;
    "hello" => hello, HelloParams => HelloResult,
        "Handshake: protocol generation, core identity, methods and features. `framed: true` switches the connection to framed mode.",
        errors ["unsupported_generation", "denied"];
    "server.status" => server_status, Empty => StatusResult,
        "This core's identity, version, pid, uptime, holder and terminal counts.",
        errors [];
    "server.stop" => server_stop, Empty => StopResult,
        "Stop the core and its programs. Kept terminals remain pending and get new shells when the core next starts.",
        errors [];
    "server.restart" => server_restart, RestartParams => StopResult,
        "Planned restart (e.g. after an update): screens are saved, programs keep running, the next core adopts them.",
        errors ["invalid_params"];
    "network.status" => network_status, Empty => NetworkStatusResult,
        "This core's network membership, relays, sync state, members, and local blocks.",
        errors ["denied", "internal"];
    "network.leave" => network_leave, Empty => NetworkLeaveResult,
        "Forget this core's local network credentials and disconnect network peers. Local terminals keep running.",
        errors ["denied", "unavailable", "internal"];
    "network.login.start" => network_login_start, NetworkLoginStartParams => NetworkLoginStartResult,
        "Start a hosted login and return the browser approval URL and code. Local only.",
        errors ["denied", "invalid_params", "config", "conflict", "unavailable", "cancelled"];
    "network.login.wait" => network_login_wait, Empty => NetworkLoginWaitResult,
        "Wait for hosted login approval and enroll this device. Local only.",
        errors ["denied", "not_found", "conflict", "unavailable", "cancelled", "internal"];
    "network.login.cancel" => network_login_cancel, Empty => NetworkLoginCancelResult,
        "Cancel this core's pending hosted login. Local only.",
        errors ["denied"];
    "network.invite.create" => network_invite_create, NetworkInviteCreateParams => NetworkInviteResult,
        "Create a 10-minute single-use invitation for another device to join this network.",
        errors ["denied", "invalid_params", "conflict", "unavailable", "internal"];
    "network.invite.list" => network_invite_list, Empty => NetworkInviteListResult,
        "List active pending invitations held by this admin core.",
        errors ["denied", "unavailable"];
    "network.invite.cancel" => network_invite_cancel, NetworkInviteCancelParams => NetworkInviteCancelResult,
        "Cancel one pending invitation by id prefix, or all pending invitations.",
        errors ["denied", "unavailable"];
    "network.relays" => network_relays, NetworkRelaysParams => NetworkRelaysResult,
        "Update the self-hosted relay endpoint for this network.",
        errors ["denied", "invalid_params", "unavailable", "internal"];
    "terminal.run" => terminal_run, RunParams => RunResult,
        "Start a program in a new terminal; or, when argv[0] names a template, start its command and send its body plus the rest of argv as the first message once the agent is ready. Returns once it runs (and the first message is sent or not).",
        errors ["invalid_params", "name_taken", "spawn_failed", "unavailable", "invalid_template", "not_found", "machine_unknown", "config", "denied"];
    "templates.list" => templates_list, Empty => TemplatesResult,
        "Templates by name and description, so you can pick a role without knowing its command.",
        errors [];
    "terminal.list" => terminal_list, ListParams => ListResult,
        "Live terminals (all with `all`), optionally filtered by labels or scoped to one machine.",
        errors ["invalid_params", "machine_unknown", "unavailable", "needs_update", "denied"];
    "terminal.get" => terminal_get, TerminalParams => Public,
        "One terminal's facts, live or finished.",
        errors ["not_found", "machine_unknown", "denied"];
    "terminal.kill" => terminal_kill, TerminalParams => Public,
        "End the program: hangup, then terminate, then kill. Returns the observed result.",
        errors ["not_found", "machine_unknown", "unavailable", "denied"];
    "terminal.rm" => terminal_rm, TerminalParams => RemoveResult,
        "Remove a finished terminal.",
        errors ["not_found", "machine_unknown", "live", "unavailable", "denied"];
    "terminal.keep" => terminal_keep, KeepParams => Public,
        "Set whether a live terminal restarts as a shell after loss, including death by signal without an exit code. Exit with a code and explicit kill close it. Recovery runs on every OS after a grace delay, except while the core stops/restarts or Windows reports session shutdown. Streams end on loss; reattach after restarted.", errors ["not_found", "invalid_params", "unavailable", "denied"];
    "terminal.label" => terminal_label, LabelParams => Public,
        "Set or remove labels (free-form `key=value`, never interpreted).",
        errors ["not_found", "machine_unknown", "invalid_params", "unavailable", "denied"];
    "terminal.read" => terminal_read, ReadParams => ReadResult,
        "The screen plus `lines` of history as text, live or finished.",
        errors ["not_found", "machine_unknown", "denied"];
    "terminal.attach" => terminal_attach, AttachParams => AttachResult,
        "Open a raw stream to a live terminal on this framed connection (see `hello` with `framed`). Loss ends the stream even when kept; reattach after the restarted event.",
        errors ["not_found", "machine_unknown", "finished", "unavailable", "needs_framed", "denied"];
    "terminal.send" => terminal_send, SendParams => SendResult,
        "Paste text and press Enter after a person sends or clears their draft (at most 60 s since their last key), otherwise after ~3 s of quiet. Keys pressed during delivery are held, then delivered. Refuses a blocked program unless `force`.",
        errors ["not_found", "machine_unknown", "finished", "unavailable", "blocked", "status_mismatch", "invalid_params", "config", "cancelled", "denied"];
    "terminal.wait" => terminal_wait, WaitParams => crate::wait::WaitResult,
        "Wait until the program is not working (any word but working, or it exited/was lost); already not working returns at once. A program that never reported status is working until it exits. After a send from the same caller, waits for the turn that send started. A message to the caller also ends it: ended false, reason message, from = sender. A timeout is a check-in: ended false, current status.",
        errors ["not_found", "machine_unknown", "invalid_params", "needs_target", "config", "unavailable", "denied"];
    "terminal.keys" => terminal_keys, KeysParams => KeysResult,
        "Press named keys, encoded for the program's current keyboard modes, after ~3 s of quiet. Does not wait for an unsent draft.",
        errors ["not_found", "machine_unknown", "finished", "unavailable", "invalid_params", "denied"];
    "terminal.interrupt" => terminal_interrupt, InterruptParams => InterruptResult,
        "Press the stop key (esc if it reports status, else ctrl+c), then report what was observed. Never escalates.",
        errors ["not_found", "machine_unknown", "finished", "unavailable", "invalid_params", "denied"];
    "terminal.put" => terminal_put, PutParams => PutResult,
        "Write bytes to a file beside a live terminal, on its machine, for its program to read (a pasted image). Lands in a folder of its own, removed with the terminal; the name is kept (a suffix when taken). On a direct route with chunk support, the timeout applies to each piece. A core sending the whole file to a relay applies its machine timeout to that call. Types nothing: paste the path yourself.",
        errors ["not_found", "machine_unknown", "finished", "invalid_params", "unavailable", "internal", "denied"];
    "terminal.put_begin" => terminal_put_begin, PutBeginParams => PutBeginResult,
        "Between cores: begin a put that comes in pieces, so a big file never holds up a line. The file appears only once finished.",
        errors ["not_found", "finished", "invalid_params", "unavailable", "internal", "needs_framed"];
    "terminal.put_chunk" => terminal_put_chunk, PutPieceParams => PutPieceResult,
        "Between cores: the next piece of a put, at exactly the offset received so far. Answers once written.",
        errors ["not_found", "finished", "invalid_params", "internal", "needs_framed"];
    "terminal.put_finish" => terminal_put_finish, PutTransferParams => PutResult,
        "Between cores: the put is whole: the file lands as terminal.put lands it, never replacing another.",
        errors ["not_found", "finished", "invalid_params", "internal", "needs_framed"];
    "terminal.put_abort" => terminal_put_abort, PutTransferParams => Empty,
        "Between cores: give up a put; what came is removed. Also happens when its connection or terminal goes.",
        errors ["invalid_params", "unavailable", "needs_framed"];
    "machine.exec" => machine_exec, ExecParams => ExecResult,
        "Run one program here or on a machine (`on`) without a terminal; return its exit code and exactly what it wrote (base64). `argv` runs as given, `line` in that machine's shell. Everything it started ends with it: at its exit, at `timeout` (default 60 s), or when the caller goes away. A nonzero exit or a timeout is a result, not an error.",
        errors ["invalid_params", "spawn_failed", "machine_unknown", "unavailable", "needs_update", "denied"];
    "file.read" => file_read, FileReadParams => FileReadResult,
        "Read a text file here or on a machine (`on`): lines from `offset`, at most `limit` and 8 MB, and how many it has.",
        errors ["invalid_params", "not_found", "not_text", "io", "machine_unknown", "unavailable", "needs_update", "denied"];
    "file.write" => file_write, FileWriteParams => FileResult,
        "Write a file here or on a machine (`on`), making missing folders. Swapped in whole: a reader sees old or new, never half. An existing file keeps its mode; a symlink is followed.",
        errors ["invalid_params", "io", "machine_unknown", "unavailable", "needs_update", "denied"];
    "file.edit" => file_edit, FileEditParams => FileResult,
        "Edit a text file here or on a machine (`on`): each `old` must be found exactly once in the file as it was, edits must not overlap; all are made or none. Written like file.write.",
        errors ["invalid_params", "edit_failed", "not_found", "not_text", "io", "machine_unknown", "unavailable", "needs_update", "denied"];
    "doc.get" => doc_get, DocGetParams => DocGetResult,
        "Read an opaque JSON document and its version (zero when never written). Optional on selects another machine.",
        errors ["invalid_params", "machine_unknown", "unavailable", "needs_update", "denied"];
    "doc.set" => doc_set, DocSetParams => DocSetResult,
        "Write an opaque JSON document (at most 1 MiB) if its version still matches. Null deletes the value but retains its version. Persists atomically and emits a doc event.",
        errors ["invalid_params", "conflict", "internal", "machine_unknown", "unavailable", "needs_update", "denied"];
    "events.subscribe" => events_subscribe, SubscribeParams => SubscribeResult,
        "Snapshot of matching terminals, then every matching fact change in order (created, lost, restarted, keep, finished, removed, status, turn, title, labels, size, doc) as `event` notifications, `heartbeat` every 15 s, and `missed` + fresh snapshot for a subscriber that fell behind. Document-only subscriptions receive empty terminal snapshots.",
        errors ["not_found", "machine_unknown"];
    "machine.add" => machine_add, MachineAddParams => crate::machines::Machine,
        "Add another machine: dial it over ssh, check that hc answers there, and keep it under a name.",
        errors ["invalid_params", "name_taken", "already_added", "unreachable", "hc_missing", "incompatible", "denied"];
    "machine.list" => machine_list, Empty => MachineListResult,
        "The machines this core has added.",
        errors ["denied"];
    "machine.connect" => machine_connect, MachineParams => crate::remote::MachineView,
        "Dial a machine now instead of at its next retry (after a login), and report its line.",
        errors ["machine_unknown", "denied"];
    "machine.rename" => machine_rename, MachineRenameParams => crate::machines::Machine,
        "Give a machine a new name here. Only this core's name for it changes.",
        errors ["invalid_params", "name_taken", "machine_unknown", "denied"];
    "machine.rm" => machine_rm, MachineRmParams => RemoveResult,
        "Forget an SSH machine or revoke a network device (admins only). Its terminals keep running there.",
        errors ["machine_unknown", "invalid_params", "denied", "unavailable"];
    "machine.access" => machine_access, MachineAccessParams => NetworkAccessResult,
        "Update a network device's inbound/outbound scope, admin role, or expiry (admins only).",
        errors ["denied", "invalid_params", "unavailable", "internal"];
    "machine.block" => machine_block, MachineBlockParams => NetworkBlockResult,
        "Block or unblock a network device locally on this core.",
        errors ["denied", "invalid_params", "unavailable", "internal"];
    "share.create" => share_create, ShareCreateParams => ShareCreateResult,
        "Create a scoped share: a new observe-only endpoint for one terminal, view or pointer mode, expiring after ttl_seconds. Returns the endpoint and the guest capability token once; core keeps only its hash. Local only.",
        errors ["invalid_params", "not_found", "denied", "unavailable"];
    "share.list" => share_list, Empty => ShareListResult,
        "Live shares on this core: scope, mode, endpoint, expiry, joins. Never tokens. Local only.",
        errors ["denied"];
    "share.revoke" => share_revoke, ShareRevokeParams => ShareRevokeResult,
        "Revoke a share by id or prefix: its endpoint closes and its guests are cut. Local only.",
        errors ["invalid_params", "not_found", "denied"];
    "share.extend" => share_extend, ShareExtendParams => ShareExtendResult,
        "Extend a live share's expiry by by_seconds, before it expires. An expired share is dead forever and cannot be extended. Local only.",
        errors ["invalid_params", "not_found", "denied"];
    "share.pairing_create" => share_pairing_create, SharePairingCreateParams => SharePairingCreateResult,
        "Create a 4-digit pairing code for a live share: bound to the share, source IP (or local endpoint), mode and 5-minute expiry, one-time, 5 wrong codes invalidate. Returns the code once; core keeps only a salted verifier. Local only.",
        errors ["invalid_params", "not_found", "denied"];
    "share.pairing_revoke" => share_pairing_revoke, SharePairingRevokeParams => SharePairingRevokeResult,
        "Cancel a live pairing code by id or prefix. The share and its guests stay up. Local only.",
        errors ["invalid_params", "not_found", "denied"];
    "share.pairing_exchange" => share_pairing_exchange, SharePairingExchangeParams => SharePairingExchangeResult,
        "On a share endpoint only: exchange a 4-digit pairing code once for a normal per-guest token. Bound to that share and the connection source; the code alone cannot attach, list or point. Cross-share/cross-source/expired/used codes are denied.",
        errors ["invalid_params", "denied"];
    "share.pointer" => share_pointer, SharePointerParams => SharePointerResult,
        "Pointer presence on a share: move/ping/highlight/clear in cell coordinates, relayed as pointer events to that share's guests and the host. Presence only, never program input. Pointer-mode guests and the host (naming the share) may publish; view guests are denied.",
        errors ["invalid_params", "not_found", "denied", "unavailable"];
    "pairing.create" => pairing_create, PairingCreateParams => PairingCreateResult,
        "Create a generic pairing session: opaque blob exchange (base64, 16 KiB cap, never parsed or logged) under human consent, no terminal scope, no guest token. Bound to a source IP (LAN TLS invite) or the local endpoint, 5-minute expiry, one-time 4-digit code shown once. Local only.",
        errors ["invalid_params", "denied", "unavailable"];
    "pairing.status" => pairing_status, PairingStatusParams => PairingStatusResult,
        "One pairing session as the host sees it: pending, exchanged-unconfirmed, confirmed (guest blob released), expired or revoked. Never the code, confirm token or an unconfirmed guest blob. Local only.",
        errors ["invalid_params", "not_found", "denied"];
    "pairing.revoke" => pairing_revoke, PairingRevokeParams => PairingRevokeResult,
        "Revoke a live pairing session: its listeners close and any exchanged guest blob is dropped unreleased. Local only.",
        errors ["invalid_params", "not_found", "denied"];
    "pairing.exchange" => pairing_exchange, PairingExchangeParams => PairingExchangeResult,
        "On a pairing-session endpoint only: exchange the 4-digit code once, with the guest blob, for the host blob plus a one-time confirm token. Bound to that session and the connection source; grants no terminal access and mints no token. Cross-session/cross-source/expired/used codes are denied.",
        errors ["invalid_params", "denied"];
    "pairing.confirm" => pairing_confirm, PairingConfirmParams => PairingConfirmResult,
        "On a pairing-session endpoint only: confirm after accepting the host blob. Releases the guest blob to the host and closes the session. The confirm token is one-time and source-bound.",
        errors ["invalid_params", "denied"];
    "log.create" => log_create, LogCreateParams => LogCreateResult,
        "Create a hosted opaque log: a host-owned, host-sequenced append/read log for scoped members, no terminal/pane/layout/core access. Local endpoint always; lan adds a TLS listener with an hc-log invite (no secret). Entries and member token hashes persist across a core restart. Local only.",
        errors ["invalid_params", "name_taken", "denied", "unavailable"];
    "log.member_issue" => log_member_issue, LogMemberIssueParams => LogMemberIssueResult,
        "Issue a member token for one named member of one hosted log: at least 256 bits, shown once, hash-only at rest, revocable, no expiry by default (host may set ttl_seconds, at most 365 days), optionally bound to a source IP. The token appends and reads that one log only. Local only.",
        errors ["invalid_params", "not_found", "denied", "unavailable"];
    "log.member_revoke" => log_member_revoke, LogMemberRevokeParams => LogMemberRevokeResult,
        "Revoke one hosted log member token by member id or prefix. The log and other members stay up. Local only.",
        errors ["invalid_params", "not_found", "denied", "unavailable"];
    "log.append" => log_append, LogAppendParams => LogAppendResult,
        "Append one opaque payload (base64, 16 KiB cap, never parsed or logged) to a hosted log; core assigns the host sequence. On the log endpoint a member token authenticates; on the main endpoint the local host appends with no token.",
        errors ["invalid_params", "not_found", "denied", "unavailable"];
    "log.read" => log_read, LogReadParams => LogReadResult,
        "Read hosted log entries after a cursor in host order, plus the next cursor; cursor 0 is the full log. On the log endpoint a member token authenticates; on the main endpoint the local host reads with no token.",
        errors ["invalid_params", "not_found", "denied"];
    "log.status" => log_status, LogStatusParams => LogStatusResult,
        "One hosted log as the host sees it: endpoint, current LAN invite, entry count, members (never tokens or hashes). Local only.",
        errors ["invalid_params", "not_found", "denied"];
    "log.delete" => log_delete, LogDeleteParams => LogDeleteResult,
        "Delete a hosted log, its members and its history; its listeners close. Local only.",
        errors ["invalid_params", "not_found", "denied", "unavailable"];
    "rpc.discover" => rpc_discover, Empty => serde_json::Value,
        "The whole API as an OpenRPC document: every method with its params, result and errors in JSON Schema.",
        errors [];
}

fn version() -> String {
    env!("CARGO_PKG_VERSION").into()
}

fn resolve(core: &Core, address: &str) -> Result<u32, RpcError> {
    let local = crate::addr::local(address, &core.info.id, &core.info.name)?;
    core.lock().reg.resolve(local)
}

fn record(core: &Core, id: u32) -> Result<Terminal, RpcError> {
    core.lock().reg.terminals.get(&id).cloned().ok_or_else(|| {
        RpcError::new("not_found", format!("{} was removed", crate::terminals::address(id)), "see `hc ls --all`")
    })
}

async fn hello(core: Ctx<'_>, p: HelloParams) -> Result<HelloResult, RpcError> {
    if let Some(g) = p.generation.filter(|g| *g != GENERATION) {
        return Err(RpcError::new(
            "unsupported_generation",
            format!("protocol generation {g} not supported"),
            format!("this core speaks generation {GENERATION}"),
        ));
    }
    let (keeps_running_after_logout, logout_linger_user) = crate::platform::logout_linger();
    // A share guest hears only its own surface: the guest method allowlist,
    // observe features, and its grant. No login-session facts.
    if let Some(grant) = core.principal.grant() {
        return Ok(HelloResult {
            generation: GENERATION,
            version: version(),
            core: core.info.clone(),
            framed: p.framed,
            methods: crate::share::GUEST_METHODS.iter().map(|m| m.to_string()).collect(),
            features: [
                "framed",
                "attach",
                "events",
                "status",
                "resize_notifications",
                crate::share::FEATURE,
                crate::share::POINTER_FEATURE,
                crate::share::PAIRING_FEATURE,
                crate::pairing::FEATURE,
                crate::hosted_log::FEATURE,
            ]
            .iter()
            .map(|m| m.to_string())
            .collect(),
            login_session: None,
            keeps_running_after_logout: None,
            logout_linger_user: None,
            share: Some(grant_info(core, grant)),
        });
    }
    Ok(HelloResult {
        generation: GENERATION,
        version: version(),
        core: core.info.clone(),
        framed: p.framed,
        methods: METHOD_NAMES.iter().map(|m| m.to_string()).collect(),
        features: FEATURES.iter().map(|m| m.to_string()).collect(),
        login_session: core.login_session,
        keeps_running_after_logout,
        logout_linger_user,
        share: None,
    })
}

async fn server_status(core: Ctx<'_>, _: Empty) -> Result<StatusResult, RpcError> {
    let (keeps_running_after_logout, logout_linger_user) = crate::platform::logout_linger();
    let st = core.lock();
    let live = st.reg.terminals.values().filter(|t| t.is_live()).count();
    let holders: Vec<HolderInfo> = st
        .holders
        .iter()
        .map(|l| HolderInfo {
            pid: l.pid,
            instance: l.instance.clone(),
            current: l.current,
            terminals: st
                .reg
                .terminals
                .values()
                .filter(|t| t.is_live() && t.holder.as_ref() == Some(&l.instance))
                .count(),
        })
        .collect();
    Ok(StatusResult {
        core: core.info.clone(),
        version: version(),
        pid: std::process::id(),
        uptime_ms: core.started.elapsed().as_millis() as u64,
        holder: holders.iter().find(|h| h.current).cloned(),
        holders,
        live,
        finished: st.reg.terminals.len() - live,
        installed_by: crate::client::installed_by().map(String::from),
        keeps_running_after_logout,
        logout_linger_user,
    })
}

async fn server_stop(core: Ctx<'_>, _: Empty) -> Result<StopResult, RpcError> {
    if core.restart.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(RpcError::new("unavailable", "the core is restarting", "run it again once it has restarted"));
    }
    crate::restart::discard(&core.paths);
    if let Err(e) = core.shutdown().await {
        let _ = writeln!(io::stderr(), "core: shutdown registry flush failed: {}", e.message);
    }
    Ok(StopResult { stopped: true })
}

async fn server_restart(core: Ctx<'_>, p: RestartParams) -> Result<StopResult, RpcError> {
    crate::restart::prepare(core, p.environment).map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidInput {
            RpcError::invalid_params(e.to_string())
        } else {
            RpcError::internal(e.to_string())
        }
    })?;
    Ok(StopResult { stopped: true })
}

async fn templates_list(core: Ctx<'_>, _: Empty) -> Result<TemplatesResult, RpcError> {
    Ok(TemplatesResult { templates: crate::templates::list(&core.paths) })
}

async fn terminal_list(core: Ctx<'_>, p: ListParams) -> Result<ListResult, RpcError> {
    // Asked from another machine: only ours. Two machines that added each
    // other would otherwise ask each other back until the timeout.
    let afar = from_afar(core);
    let guest = core.principal.grant().cloned();
    let (mut terminals, mut hidden_finished, machines) = {
        let mut st = core.lock();
        core.prune(&mut st);
        let matching: Vec<&Terminal> = st
            .reg
            .terminals
            .values()
            .filter(|t| guest.as_ref().is_none_or(|g| g.scope.includes(t)))
            .filter(|t| p.labels.iter().all(|Label(k, v)| t.labels.get(k) == Some(v)))
            .collect();
        let hidden = if p.all { 0 } else { matching.iter().filter(|t| !t.is_live()).count() };
        let terminals: Vec<serde_json::Value> =
            matching.into_iter().filter(|t| p.all || t.is_live()).cloned().map(|t| json!(Public(t))).collect();
        let machines = if afar || guest.is_some() || p.on.is_some() { Vec::new() } else { st.machines.clone() };
        (terminals, hidden, machines)
    };
    // Each machine at once, each given a moment: a slow one never holds up the list.
    let asks: Vec<_> = machines
        .iter()
        .map(|m| {
            let (core, m, params) = (core.core.clone(), m.clone(), serde_json::to_value(&p).unwrap_or_default());
            tokio::spawn(async move {
                let ask = crate::remote::forward(&core, &m, "terminal.list", params);
                tokio::time::timeout(Duration::from_secs(3), ask).await.ok().and_then(Result::ok)
            })
        })
        .collect();
    for ask in asks {
        if let Ok(Some(r)) = ask.await {
            terminals.extend(r["terminals"].as_array().cloned().unwrap_or_default());
            hidden_finished += r["hidden_finished"].as_u64().unwrap_or(0) as usize;
        }
    }
    let machines = {
        let st = core.lock();
        machines.iter().map(|m| crate::remote::view(&st, m)).collect()
    };
    core.flush_observed().await?;
    if guest.is_some() {
        terminals.iter_mut().for_each(crate::share::scrub_record);
        hidden_finished = 0;
    }
    Ok(ListResult { terminals, hidden_finished, machines })
}

async fn terminal_get(core: Ctx<'_>, p: TerminalParams) -> Result<Public, RpcError> {
    let id = resolve(core, &p.terminal)?;
    core.principal.authorize_terminal(&record(core, id)?)?;
    core.saw(p.caller.as_deref(), id);
    let result = record(core, id).map(|mut t| {
        if core.principal.is_guest() {
            crate::share::scrub_terminal(&mut t);
        }
        Public(t)
    });
    core.flush_observed().await?;
    result
}

async fn terminal_kill(core: Ctx<'_>, p: TerminalParams) -> Result<Public, RpcError> {
    let id = resolve(core, &p.terminal)?;
    if core.lock().reg.terminals.get(&id).is_some_and(|t| t.is_live()) {
        core.lock().killing.insert(id);
        core.kill(&[id]).await;
    }
    core.saw(p.caller.as_deref(), id); // covers the exit it caused
    let result = record(core, id).map(Public);
    core.flush_saved().await?;
    result
}

async fn terminal_rm(core: Ctx<'_>, p: TerminalParams) -> Result<RemoveResult, RpcError> {
    let id = resolve(core, &p.terminal)?;
    {
        let mut st = core.lock();
        if st.reg.terminals.get(&id).is_some_and(|t| t.is_live()) {
            return Err(RpcError::new(
                "live",
                format!("{} is still running", crate::terminals::address(id)),
                format!("kill it first: hc kill {}", crate::terminals::address(id)),
            ));
        }
        core.remove(&mut st, id);
    }
    core.flush_saved().await?;
    Ok(RemoveResult { removed: crate::terminals::address(id) })
}

async fn terminal_keep(core: Ctx<'_>, p: KeepParams) -> Result<Public, RpcError> {
    let id = resolve(core, &p.terminal)?;
    {
        let mut st = core.lock();
        let t = st.reg.terminals.get_mut(&id).expect("resolved");
        if !t.is_live() {
            return Err(RpcError::invalid_params("only live terminals can be kept"));
        }
        t.keep = p.keep;
        let lost = (!p.keep && t.holder.is_none()).then(|| t.reason.clone().unwrap_or_else(|| "holder_lost".into()));
        core.emit(&mut st, "keep", id, json!({"keep": p.keep}));
        if let Some(reason) = lost {
            core.record_finish(&mut st, id, proto::Exit { code: None, signal: None }, &reason);
            core.changed.notify_waiters();
        }
        core.save(&st);
    }
    let result = record(core, id).map(Public);
    core.flush_saved().await?;
    result
}

async fn terminal_label(core: Ctx<'_>, p: LabelParams) -> Result<Public, RpcError> {
    let id = resolve(core, &p.terminal)?;
    {
        let mut st = core.lock();
        let was = st.reg.terminals.get(&id).cloned();
        st.reg.label(id, &labels(&p.labels))?;
        core.save(&st);
        let labels = serde_json::to_value(&st.reg.terminals[&id].labels).unwrap_or_default();
        core.emit_from(&mut st, "labels", id, json!({"labels": labels}), was.as_ref());
    }
    let result = record(core, id).map(Public);
    core.flush_saved().await?;
    result
}

async fn terminal_read(core: Ctx<'_>, mut p: ReadParams) -> Result<ReadResult, RpcError> {
    let id = resolve(core, &p.terminal)?;
    core.principal.authorize_terminal(&record(core, id)?)?;
    if core.principal.is_guest() {
        // Capped history, and never scroll a full-screen app for a guest:
        // stitching types into it, which a share must never do.
        p.lines = p.lines.min(crate::share::HISTORY_CAP);
    }
    core.saw(p.caller.as_deref(), id);
    core.reach(p.caller.as_deref(), id, false);
    // A full-screen app keeps its history to itself: scroll it to read it.
    let full_screen = core.lock().screens.get(&id).is_some_and(|s| s.alt_screen());
    if full_screen && p.lines > 0 && !core.principal.is_guest() {
        let lines = p.lines.min(FINISHED_LINES);
        let result = match core.stitch(id, lines).await {
            Some((text, complete, why)) => {
                ReadResult { text, complete, how: "stitched".into(), why: why.map(Into::into) }
            }
            None => {
                let st = core.lock();
                let text = st.screens.get(&id).map(|s| crate::stitch::text(&s.screen_rows())).unwrap_or_default();
                let why = st
                    .reg
                    .terminals
                    .get(&id)
                    .and_then(crate::status::state)
                    .filter(|w| matches!(*w, "working" | "blocked" | "error"))
                    .map(String::from);
                ReadResult { text, complete: false, how: "screen".into(), why }
            }
        };
        core.flush_observed().await?;
        return Ok(result);
    }
    let result = {
        let st = core.lock();
        let t = st.reg.terminals.get(&id).expect("resolved");
        let lines = if t.is_live() { p.lines } else { p.lines.min(FINISHED_LINES) };
        let rows = t.rows as usize;
        let exact = t.screen == "exact";
        let text = core.screen_text(&st, id);
        let mut complete = exact && text.is_some();
        let text = text.unwrap_or_default();
        let all: Vec<&str> = text.trim_end_matches('\n').lines().collect();
        let start = all.len().saturating_sub(rows + lines);
        // Asked for more than is kept, and more was printed than is kept: some is gone.
        let kept = all.len().saturating_sub(rows).min(lines);
        if p.lines > kept && t.printed > (kept + rows) as u64 {
            complete = false;
        }
        if p.lines > 0 && !t.is_live() && t.full_screen {
            complete = false;
        }
        ReadResult {
            text: all[start..].join("\n"),
            complete,
            how: if p.lines == 0 { "screen" } else { "history" }.into(),
            why: None,
        }
    };
    core.flush_observed().await?;
    Ok(result)
}

async fn terminal_attach(core: Ctx<'_>, p: AttachParams) -> Result<AttachResult, RpcError> {
    let Some(conn) = core.conn else {
        return Err(RpcError::new(
            "needs_framed",
            "attach needs a framed connection",
            "send hello with framed: true first, or use `hc attach`",
        ));
    };
    let id = resolve(core, &p.terminal)?;
    core.principal.authorize_terminal(&record(core, id)?)?;
    if p.caller.as_deref().and_then(crate::terminals::parse_id) == Some(id) {
        return Err(RpcError::new(
            "refused",
            format!(
                "{} is the terminal you are in: attached to itself, it would show its own output forever",
                crate::terminals::address(id)
            ),
            "attach from another terminal",
        ));
    }
    // A share guest observes, whatever it asked for: forced here as well as
    // at dispatch, so no path can hand a guest a typing viewer.
    let guest = core.principal.is_guest();
    let req = crate::viewers::AttachRequest {
        observe: p.observe || guest,
        resize_notifications: guest || p.resize_notifications,
        size_control: !guest && p.size_control,
        history: if guest { p.history.min(crate::share::HISTORY_CAP) } else { p.history },
        size: (p.cols, p.rows),
        display: if guest { Default::default() } else { p.display },
        resumed: !guest && p.resumed,
    };
    let observe = req.observe;
    let channel = core.attach(conn, id, req)?;
    core.reach(p.caller.as_deref(), id, !observe);
    let mut shared = record(core, id)?;
    if guest {
        crate::share::scrub_terminal(&mut shared);
    }
    Ok(AttachResult {
        channel,
        terminal: Public(shared),
        resize_notifications: guest || (p.observe && p.resize_notifications && !p.size_control),
        size_control: !guest && p.size_control,
        automatic_input: !guest,
        share: core.principal.grant().map(|grant| grant_info(core, grant)),
    })
}

async fn terminal_send(core: Ctx<'_>, p: SendParams) -> Result<SendResult, RpcError> {
    let timeout = wait_timeout(core, p.timeout)?; // checked before anything is typed
    let id = resolve(core, &p.terminal)?;
    let text = core.tagged(p.caller.as_deref(), id, &p.text, false);
    let only_if = p.only_if.map(|w| word(&w));
    let sent = core.send(id, &text, p.force, only_if.as_deref()).await?;
    if let Some(child) = p.caller.as_deref().and_then(crate::terminals::parse_id) {
        let mut st = core.lock();
        if let Some(c) = st
            .reg
            .terminals
            .get_mut(&child)
            .filter(|c| c.parent.as_deref() == Some(crate::terminals::address(id).as_str()))
        {
            c.told_parent = true;
        }
    }
    if sent.status.as_deref() == Some("working") {
        let mut st = core.lock();
        let from = p
            .caller
            .as_deref()
            .and_then(crate::terminals::parse_id)
            .and_then(|c| st.reg.terminals.get(&c))
            .map(|t| t.address.clone())
            .or_else(|| p.caller.clone().filter(|c| c.contains('/')));
        st.messages.insert(id, from);
        drop(st);
        core.changed.notify_waiters();
    }
    core.saw(p.caller.as_deref(), id);
    core.reach(p.caller.as_deref(), id, true);
    if core.can_wait
        && let Some(caller) = &p.caller
    {
        core.lock().last_send.insert((caller.clone(), id), sent.turn);
    }
    let wait = if p.wait && sent.started == Some(false) {
        Ok(Some(core.wait_result(id, false, "not_started", None)))
    } else if p.wait {
        let spec = WaitSpec { output: None, timeout, after_turn: Some(sent.turn) };
        tokio::select! {
            biased;
            () = crate::server::request_cancelled() => Err(crate::server::cancelled()),
            result = watched(core, p.caller.clone(), id, spec) => Ok(Some(result)),
        }
    } else {
        Ok(None)
    };
    core.flush_observed().await?;
    Ok(SendResult { status: sent.status, turn: sent.turn, started: sent.started, wait: wait? })
}

async fn machine_exec(core: Ctx<'_>, p: ExecParams) -> Result<ExecResult, RpcError> {
    crate::exec::run(core, p, from_afar(core)).await
}

fn from_afar(core: Ctx<'_>) -> bool {
    core.conn.is_some_and(|conn| conn.network || crate::remote::is_peer(core, conn))
}

async fn file_read(core: Ctx<'_>, p: FileReadParams) -> Result<FileReadResult, RpcError> {
    let afar = from_afar(core);
    blocking(move || crate::files::read(p, afar)).await
}

async fn file_write(core: Ctx<'_>, p: FileWriteParams) -> Result<FileResult, RpcError> {
    let afar = from_afar(core);
    blocking(move || crate::files::write(p, afar)).await
}

async fn file_edit(core: Ctx<'_>, p: FileEditParams) -> Result<FileResult, RpcError> {
    let afar = from_afar(core);
    blocking(move || crate::files::edit(p, afar)).await
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, RpcError> + Send + 'static) -> Result<T, RpcError> {
    tokio::task::spawn_blocking(f).await.map_err(|e| RpcError::internal(e.to_string()))?
}

async fn terminal_keys(core: Ctx<'_>, p: KeysParams) -> Result<KeysResult, RpcError> {
    let id = resolve(core, &p.terminal)?;
    let (status, turn) = core.keys(id, &p.keys).await?;
    core.saw(p.caller.as_deref(), id);
    core.reach(p.caller.as_deref(), id, true);
    core.flush_observed().await?;
    Ok(KeysResult { status, turn })
}

async fn terminal_interrupt(core: Ctx<'_>, p: InterruptParams) -> Result<InterruptResult, RpcError> {
    use crate::input::Interrupted;
    let timeout = seconds(p.timeout)?.unwrap_or(Duration::from_secs(10));
    let id = resolve(core, &p.terminal)?;
    let (outcome, key) = core.interrupt(id, timeout).await?;
    let outcome = match outcome {
        Interrupted::Stopped => "stopped",
        Interrupted::Exited => "exited",
        Interrupted::StillWorking => "still_working",
        Interrupted::Unknown => "unknown",
    };
    core.flush_observed().await?;
    Ok(InterruptResult { outcome: outcome.into(), key })
}

async fn events_subscribe(core: Ctx<'_>, p: SubscribeParams) -> Result<SubscribeResult, RpcError> {
    use crate::events::{Filter, Sink};
    // A terminal on a machine is named as it is here; one here, by its id.
    let address = |t: &str| match t.split_once('/').filter(|(m, _)| core.lock().machines.iter().any(|x| x.name == *m)) {
        Some(_) => Ok(t.to_string()),
        None => resolve(core, t).map(crate::terminals::address),
    };
    let guest = core.principal.grant().cloned();
    // A guest's subscription is its scope, whatever it asked for: no docs,
    // no children, no labels, no machine mirrors.
    let (terminal, children_of, filter_labels, docs) = match &guest {
        Some(grant) => (grant.scope.terminal_address().map(String::from), None, Default::default(), Vec::new()),
        None => (
            p.terminal.as_deref().map(address).transpose()?,
            p.children_of.as_deref().map(address).transpose()?,
            labels(&p.labels),
            p.docs,
        ),
    };
    let filter = Filter {
        terminal,
        children_of,
        labels: filter_labels,
        docs,
        here_only: from_afar(core) || guest.is_some(),
        share: guest.clone(),
    };
    let (sink, channel) = match (core.conn, core.plain) {
        (Some(conn), _) => {
            let channel = conn.new_channel();
            conn.with(|out| out.open(channel));
            (Sink::Framed { conn: conn.clone(), channel }, Some(channel))
        }
        (None, Some(slot)) => {
            let (tx, rx) = tokio::sync::mpsc::channel(crate::events::PLAIN_QUEUE);
            let behind = Arc::new(std::sync::atomic::AtomicBool::new(false));
            *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(PlainSub {
                rx,
                behind: behind.clone(),
                filter: filter.clone(),
                share_id: guest.as_ref().map(|g| g.share_id.clone()),
                token_id: guest.as_ref().map(|g| g.token_id.clone()),
            });
            (
                Sink::Plain {
                    tx,
                    behind,
                    share_id: guest.as_ref().map(|g| g.share_id.clone()),
                    token_id: guest.as_ref().map(|g| g.token_id.clone()),
                },
                None,
            )
        }
        (None, None) => return Err(RpcError::internal("no connection to deliver events on")),
    };
    let (seq, terminals, presence) = {
        let mut st = core.lock();
        let terminals = core.matching(&st, &filter);
        // Presence snapshot in the subscriber's scope: a guest only its
        // share's, the host every share's.
        let presence = match &guest {
            Some(grant) => st.shares.presence_for(&grant.share_id),
            None => st.shares.all_presence(),
        }
        .iter()
        .map(|p| p.to_json())
        .collect();
        core.subscribe(&mut st, filter, sink);
        (st.events.seq, terminals, presence)
    };
    if let (Some(channel), Some(conn)) = (channel, core.conn)
        && !conn.network
    {
        crate::server::heartbeat(core.core.clone(), conn.clone(), channel);
    }
    Ok(SubscribeResult { seq, terminals, channel, presence })
}

/// A machine name that is free: valid, not another machine's, not this core's own.
fn free_name(core: &Core, st: &crate::runtime::State, name: &str) -> Result<(), RpcError> {
    crate::addr::check_name(name)?;
    if name == core.info.name || name == core.info.id || st.machines.iter().any(|m| m.name == name) {
        return Err(RpcError::new(
            "name_taken",
            format!("{name:?} is already a machine here"),
            "pick another with --name",
        ));
    }
    Ok(())
}

async fn machine_add(core: Ctx<'_>, p: MachineAddParams) -> Result<crate::machines::Machine, RpcError> {
    if p.pair.is_some() {
        return Err(RpcError::new(
            "unavailable",
            "pairing is design-only, not implemented yet",
            "ask the peer to `hc tailscale allow` this device/user, then add without --pair",
        ));
    }
    if p.port.is_some() && p.tailscale.is_none() {
        return Err(RpcError::invalid_params("--port needs --tailscale"));
    }
    let (target, via, port) = match (p.target, p.via, p.tailscale) {
        (Some(target), None, None) => (crate::machines::ssh_target(target), false, None),
        (None, Some(command), None) => (command, true, None),
        (None, None, Some(host)) => (host, false, Some(p.port.unwrap_or(crate::tailscale::DEFAULT_PORT))),
        _ => return Err(RpcError::invalid_params("give a target, --via, or --tailscale")),
    };
    let to = crate::machines::Reach { target: &target, via, port };
    crate::machines::check_target(to)?;
    crate::machines::check_dial_session(to, p.session.as_deref())?;
    if let Some(session) = &p.session {
        crate::addr::check_name(session)?;
    }
    let name = |st: &crate::runtime::State| match &p.name {
        Some(name) => free_name(core, st, name).map(|_| name.clone()),
        None => (!via)
            .then(|| crate::machines::default_name(&target, |name| free_name(core, st, name).is_err()))
            .flatten()
            .ok_or_else(|| {
                RpcError::invalid_params(format!("can't make a name from {target:?}")).with_hint("give one with --name")
            }),
    };
    name(&core.lock())?;
    let hello = crate::machines::hello(&core.paths, to, p.session.as_deref()).await?;
    let text = |k: &str| hello["core"][k].as_str().unwrap_or_default().to_string();
    let id = text("id");
    if core.network().is_some_and(|net| net.has_core(&id)) {
        return Err(RpcError::new("already_added", "that core already belongs to this network", "hc machine ls"));
    }
    let mut st = core.lock();
    let machine = crate::machines::Machine {
        name: name(&st)?,
        target,
        via,
        route: port.map(|_| "tailscale".to_string()),
        port,
        temporary: p.temporary,
        session: p.session,
        id,
        host: text("name"),
        version: hello["version"].as_str().unwrap_or_default().into(),
        keeps_running_after_logout: hello["keeps_running_after_logout"].as_bool(),
        logout_linger_user: hello["logout_linger_user"].as_str().map(String::from),
    };
    if machine.id == core.info.id {
        return Err(RpcError::invalid_params(format!("{} is this core", machine.target))
            .with_hint("add another machine, or another --session"));
    }
    if let Some(m) = st.machines.iter().find(|m| m.id == machine.id) {
        // Reached another way yet the same core: a copy of that machine's disk
        // whose system kept its machine id (some container images).
        if (m.target.as_str(), m.via, m.route_kind()) != (machine.target.as_str(), machine.via, machine.route_kind()) {
            // Same core by two routes (e.g. ssh and tailscale): one entry
            // per core for now; switching routes = rm, then add. A
            // shadowed-peer/fallback-route model is a follow-up.
            return Err(RpcError::new(
                "already_added",
                format!(
                    "{} answers as {}'s core (already added via {}): one route per core for now",
                    machine.target,
                    m.name,
                    m.route_kind()
                ),
                format!("to switch routes: hc machine rm {}, then add it again", m.name),
            ));
        }
        return Err(RpcError::new(
            "already_added",
            format!("that core is already added as {}", m.name),
            format!("rename it: hc machine rename {} <name>", m.name),
        ));
    }
    st.machines.push(machine.clone());
    crate::machines::save(&core.paths.state, &st.machines);
    drop(st);
    crate::remote::keep_up(core.core, machine.id.clone());
    if let Some(net) = core.network() {
        net.sync_machines(core.core);
    }
    Ok(machine)
}

fn require_local_network(core: Ctx<'_>, action: &str) -> Result<Arc<crate::network::Network>, RpcError> {
    if from_afar(core) {
        return Err(RpcError::new("denied", format!("{action} from this core's console"), ""));
    }
    core.network().ok_or_else(|| {
        RpcError::new("unavailable", "this core is not connected to a network", "hc login, hc join, or hc network new")
    })
}

fn require_invite_network(
    core: Ctx<'_>,
    action: &str,
) -> Result<(Arc<crate::network::Network>, Option<iroh::EndpointId>), RpcError> {
    let denied = || RpcError::new("denied", format!("{action} from this core's console or a live network admin"), "");
    let peer = if from_afar(core) { Some(core.peer.filter(|p| p.is_live_admin()).ok_or_else(denied)?) } else { None };
    let net = core.network().ok_or_else(|| {
        RpcError::new("unavailable", "this core is not connected to a network", "hc login, hc join, or hc network new")
    })?;
    if peer.is_some_and(|p| !p.same_network(&net)) {
        return Err(denied());
    }
    Ok((net, peer.map(crate::network::Peer::remote_id)))
}

async fn network_status(core: Ctx<'_>, _: Empty) -> Result<NetworkStatusResult, RpcError> {
    if from_afar(core) {
        return Err(RpcError::new("denied", "inspect network status from this core's console", ""));
    }
    crate::network::status(core.core)
}

async fn network_leave(core: Ctx<'_>, _: Empty) -> Result<NetworkLeaveResult, RpcError> {
    if from_afar(core) {
        return Err(RpcError::new("denied", "leave a network from this core's console", ""));
    }
    core.network_login.cancel();
    crate::network::leave(core.core).await
}

fn require_local_login(core: Ctx<'_>) -> Result<(), RpcError> {
    if from_afar(core) {
        return Err(RpcError::new("denied", "manage login from this core's console", ""));
    }
    Ok(())
}

async fn network_login_start(
    core: Ctx<'_>,
    params: NetworkLoginStartParams,
) -> Result<NetworkLoginStartResult, RpcError> {
    require_local_login(core)?;
    core.network_login.start(core, params).await
}

async fn network_login_wait(core: Ctx<'_>, _: Empty) -> Result<NetworkLoginWaitResult, RpcError> {
    require_local_login(core)?;
    core.network_login.wait(core).await
}

async fn network_login_cancel(core: Ctx<'_>, _: Empty) -> Result<NetworkLoginCancelResult, RpcError> {
    require_local_login(core)?;
    Ok(core.network_login.cancel())
}

async fn network_invite_create(core: Ctx<'_>, p: NetworkInviteCreateParams) -> Result<NetworkInviteResult, RpcError> {
    let (net, requester) = require_invite_network(core, "create invites")?;
    net.create_invite_rpc(p, requester).await
}

async fn network_invite_list(core: Ctx<'_>, _: Empty) -> Result<NetworkInviteListResult, RpcError> {
    let (net, requester) = require_invite_network(core, "list invites")?;
    Ok(NetworkInviteListResult { invites: net.list_invites(requester) })
}

async fn network_invite_cancel(
    core: Ctx<'_>,
    p: NetworkInviteCancelParams,
) -> Result<NetworkInviteCancelResult, RpcError> {
    let (net, requester) = require_invite_network(core, "cancel invites")?;
    Ok(net.cancel_invite_rpc(p.id.as_deref(), requester))
}

async fn network_relays(core: Ctx<'_>, p: NetworkRelaysParams) -> Result<NetworkRelaysResult, RpcError> {
    let net = require_local_network(core, "update relays")?;
    net.set_relays_rpc(core.core, p.relays, p.claim_token).await
}

async fn machine_access(core: Ctx<'_>, p: MachineAccessParams) -> Result<NetworkAccessResult, RpcError> {
    let net = require_local_network(core, "change member access")?;
    net.set_access_rpc(core.core, p).await
}

async fn machine_block(core: Ctx<'_>, p: MachineBlockParams) -> Result<NetworkBlockResult, RpcError> {
    let net = require_local_network(core, "change blocks")?;
    net.block(core.core, &p.machine, p.off)
}

async fn machine_list(core: Ctx<'_>, _: Empty) -> Result<MachineListResult, RpcError> {
    let mut machines: Vec<_> = {
        let st = core.lock();
        st.machines.iter().map(|m| crate::remote::view(&st, m)).collect()
    };
    if let Some(net) = core.network() {
        net.merge_machine_views(&mut machines);
    }
    Ok(MachineListResult { machines })
}

async fn machine_connect(core: Ctx<'_>, p: MachineParams) -> Result<crate::remote::MachineView, RpcError> {
    let m = {
        let st = core.lock();
        st.machines
            .iter()
            .find(|m| m.name == p.machine)
            .cloned()
            .ok_or_else(|| crate::machines::unknown(&st.machines, &p.machine))?
    };
    let connected = matches!(core.lock().lines.get(&m.id), Some(crate::remote::LineState::Connected(_)));
    if !connected {
        crate::remote::keep_up(core.core, m.id.clone());
        crate::remote::dialed(core, &m.id).await;
    }
    Ok(crate::remote::view(&core.lock(), &m))
}

async fn machine_rename(core: Ctx<'_>, p: MachineRenameParams) -> Result<crate::machines::Machine, RpcError> {
    let mut st = core.lock();
    let i = st
        .machines
        .iter()
        .position(|m| m.name == p.machine)
        .ok_or_else(|| crate::machines::unknown(&st.machines, &p.machine))?;
    if st.machines[i].is_network() {
        return Err(RpcError::new("denied", "this machine's name comes from the network", "hc network status"));
    }
    if p.new_name != p.machine {
        free_name(core, &st, &p.new_name)?;
    }
    let id = st.machines[i].id.clone();
    st.machines[i].name = p.new_name.clone();
    if p.new_name != p.machine {
        crate::remote::rename_mirror(core, &mut st, &id, &p.machine, &p.new_name);
    }
    crate::machines::save(&core.paths.state, &st.machines);
    Ok(st.machines[i].clone())
}

async fn machine_rm(core: Ctx<'_>, p: MachineRmParams) -> Result<RemoveResult, RpcError> {
    let net = core.network();
    let net_member = match net.as_ref().filter(|_| !p.ssh_only) {
        Some(net) => match net.match_member(&p.machine) {
            Ok(found) => found,
            Err(msg) => return Err(RpcError::invalid_params(msg).with_hint("see `hc machine ls`")),
        },
        None => None,
    };

    let (ssh_match, net_machine_key) = {
        let st = core.lock();
        let ssh_match = st.machines.iter().any(|m| !m.is_network() && m.name == p.machine);
        let net_machine_key = st
            .machines
            .iter()
            .find(|m| !p.ssh_only && m.is_network() && m.name == p.machine)
            .and_then(|m| m.target.strip_prefix(crate::network::TARGET).map(str::to_string));
        (ssh_match, net_machine_key)
    };

    let network_target = net_machine_key.or_else(|| net_member.map(|k| k.to_string()));
    if ssh_match && network_target.is_some() {
        return Err(RpcError::invalid_params(format!(
            "{:?} matches both an SSH machine and a network device",
            p.machine
        ))
        .with_hint(
            "pass a key prefix to revoke the network device, or use `hc machine rm --ssh` to remove the SSH entry",
        ));
    }

    if ssh_match {
        let mut st = core.lock();
        let i = st
            .machines
            .iter()
            .position(|m| !m.is_network() && m.name == p.machine)
            .ok_or_else(|| crate::machines::unknown(&st.machines, &p.machine))?;
        let gone = st.machines.remove(i);
        crate::remote::forget(core, &mut st, &gone.id);
        crate::machines::save(&core.paths.state, &st.machines);
        let last_on_target = !gone.is_tailscale() && !st.machines.iter().any(|m| m.target == gone.target);
        drop(st);
        if last_on_target {
            crate::machines::logout(&core.paths, gone.reach());
        }
        if let Some(net) = net {
            net.sync_machines(core.core);
        }
        return Ok(RemoveResult { removed: gone.name });
    }

    if let (Some(net), Some(target)) = (net, network_target) {
        if from_afar(core) {
            return Err(RpcError::new("denied", "revoke network devices from this core's console", ""));
        }
        let revoked = net.revoke_member_rpc(core.core, &target).await?;
        return Ok(RemoveResult { removed: revoked.name });
    }

    Err(crate::machines::unknown(&core.lock().machines, &p.machine))
}

fn grant_info(core: Ctx<'_>, grant: &crate::share::Grant) -> ShareGrantInfo {
    let remaining_ms = {
        let st = core.lock();
        st.shares.get(&grant.share_id).and_then(|share| {
            let guest = share.guests.iter().find(|g| g.id == grant.token_id);
            match (share.remaining_ms(), guest.and_then(|g| g.remaining_ms())) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        })
    };
    ShareGrantInfo {
        id: grant.share_id.clone(),
        token_id: grant.token_id.clone(),
        label: grant.label.clone(),
        color: crate::share::presence_color(&grant.share_id, &grant.token_id).into(),
        scope: grant.scope.as_str().into(),
        terminal: grant.scope.terminal_address().map(String::from),
        mode: grant.mode.as_str().into(),
        expires_ms: grant.expires_ms,
        remaining_ms,
    }
}

/// Share management is the host's alone: local endpoint, never a guest,
/// never a peer or network line.
fn require_share_host(core: Ctx<'_>) -> Result<(), RpcError> {
    require_local_host(core, "shares")
}

/// Pairing-session management is the host's alone, like share
/// management: local endpoint, never a guest, peer or network line.
fn require_pairing_host(core: Ctx<'_>) -> Result<(), RpcError> {
    require_local_host(core, "pairing sessions")
}

/// Hosted log management is the host's alone, like share management:
/// local endpoint, never a member, peer or network line.
fn require_log_host(core: Ctx<'_>) -> Result<(), RpcError> {
    require_local_host(core, "hosted logs")
}

fn require_local_host(core: Ctx<'_>, what: &str) -> Result<(), RpcError> {
    if !matches!(core.principal, crate::access::Principal::Local) || from_afar(core) {
        return Err(RpcError::new("denied", format!("manage {what} from this core's console"), ""));
    }
    Ok(())
}

fn share_info(core: &Core, share: &crate::share::Share) -> ShareInfo {
    let (endpoint, lan) = {
        let st = core.lock();
        let endpoint =
            st.share_endpoints.get(&share.id).map(|(path, _)| path.display().to_string()).unwrap_or_default();
        let lan = st.share_lan.get(&share.id).map(|(addr, fingerprint, _)| ShareLanInfo {
            addr: addr.to_string(),
            fingerprint: crate::share_lan::fingerprint_hex(fingerprint),
        });
        (endpoint, lan)
    };
    ShareInfo {
        id: share.id.clone(),
        scope: share.scope.as_str().into(),
        terminal: share.scope.terminal_address().map(String::from),
        mode: share.mode.as_str().into(),
        endpoint,
        lan,
        created_ms: share.created_ms,
        expires_ms: share.expires_ms,
        remaining_ms: share.remaining_ms(),
        joins: share.joins,
        guests: share
            .guests
            .iter()
            .filter(|g| !g.expired())
            .map(|g| ShareGuestInfo {
                id: g.id.clone(),
                label: g.label.clone(),
                mode: g.mode.as_str().into(),
                expires_ms: g.expires_ms,
                remaining_ms: g.remaining_ms(),
                joins: g.joins,
            })
            .collect(),
        pairings: core.lock().shares.pairings_for(&share.id).iter().map(pairing_info).collect(),
    }
}

fn pairing_info(pairing: &crate::share::Pairing) -> SharePairingInfo {
    SharePairingInfo {
        id: pairing.id.clone(),
        share: pairing.share_id.clone(),
        label: pairing.label.clone(),
        mode: pairing.mode.as_str().into(),
        source_ip: pairing.source_ip.map(|ip| ip.to_string()),
        expires_ms: pairing.expires_ms,
        remaining_ms: pairing.remaining_ms(),
        attempts_left: pairing.attempts_left(),
    }
}

fn ttl(ttl_seconds: Option<u64>, default: Option<u64>) -> Result<Option<u64>, RpcError> {
    match ttl_seconds {
        None => Ok(default),
        Some(0) => Ok(None), // explicit "until stopped"
        Some(secs) if secs <= 604_800 => Ok(Some(secs)),
        Some(secs) => Err(RpcError::invalid_params(format!("ttl_seconds must be at most 604800, not {secs}"))),
    }
}

async fn share_create(core: Ctx<'_>, p: ShareCreateParams) -> Result<ShareCreateResult, RpcError> {
    require_share_host(core)?;
    let mode = crate::share::Mode::parse(p.mode.as_deref().unwrap_or("view"))?;
    // Single pane only in v1: all-scope is a later, wider scope on the
    // same principal and is refused here, never silently widened.
    let scope = match (p.scope.as_deref(), &p.terminal) {
        (None | Some("one"), Some(terminal)) => {
            let id = resolve(core, terminal)?;
            let t = record(core, id)?;
            if !t.is_live() {
                return Err(RpcError::new(
                    "finished",
                    format!("{} has finished; only a live terminal can be shared", t.address),
                    "hc ls shows live terminals",
                ));
            }
            crate::share::Scope::One { terminal: id, address: t.address.clone(), created_ms: t.created_ms }
        }
        (None | Some("one"), None) => return Err(RpcError::invalid_params("a share needs a terminal")),
        (Some("all"), _) => {
            return Err(RpcError::invalid_params("scope all is not available yet; share one terminal"));
        }
        (Some(other), _) => return Err(RpcError::invalid_params(format!("scope must be one, not {other:?}"))),
    };
    let label = p.label.as_deref().unwrap_or("guest");
    if label.is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
        return Err(RpcError::invalid_params("label must be 1-64 printable characters"));
    }
    // LAN is opt-in per share and binds one chosen interface IP, never
    // 0.0.0.0 by default. Resolve it before creating anything, so a bad
    // bind leaves no share behind.
    let lan_bind = if p.lan == Some(true) {
        let bind = match &p.bind {
            Some(text) => text.parse::<std::net::IpAddr>().map_err(|_| {
                RpcError::invalid_params(format!("bind must be an IP address, not {text:?}"))
                    .with_hint("hc share create <t> --lan --bind 192.168.1.20")
            })?,
            None => crate::share_lan::pick_lan_ip().await.ok_or_else(|| {
                RpcError::new(
                    "unavailable",
                    "no private LAN IPv4 address found to bind",
                    "name one explicitly: hc share create <t> --lan --bind <ip>",
                )
            })?,
        };
        if bind.is_unspecified() {
            return Err(RpcError::invalid_params(
                "bind must name one interface IP, not 0.0.0.0/:: (a share listener serves one network)",
            ));
        }
        Some(bind)
    } else {
        if p.bind.is_some() {
            return Err(RpcError::invalid_params("bind only applies with lan"));
        }
        None
    };
    let (share, guest, token) = {
        let mut st = core.lock();
        st.shares.create(scope, mode, ttl(p.ttl_seconds, Some(3600))?, label, now_ms())
    };
    // The endpoint is the share: if it cannot listen, there is no share.
    if let Err(e) = crate::server::spawn_share_endpoint(core.core.clone(), &share.id) {
        core.lock().shares.remove(&share.id);
        return Err(RpcError::new("unavailable", format!("share endpoint could not listen: {e}"), ""));
    }
    let invite = match lan_bind {
        Some(bind) => match crate::server::spawn_share_lan(core.core.clone(), &share.id, bind) {
            Ok((addr, fingerprint)) => Some(crate::share_lan::invite_string(addr, &share.id, &fingerprint, &token)),
            Err(e) => {
                crate::server::close_share(core.core, &share.id, "share LAN listener could not start");
                core.lock().shares.remove(&share.id);
                return Err(RpcError::new(
                    "unavailable",
                    format!("share LAN listener could not listen on {bind}: {e}"),
                    "",
                ));
            }
        },
        None => None,
    };
    eprintln!(
        "core: share {} created scope={} mode={} terminal={} expires_ms={:?}",
        share.id,
        share.scope.as_str(),
        share.mode.as_str(),
        share.scope.terminal_address().unwrap_or("-"),
        share.expires_ms
    );
    Ok(ShareCreateResult { share: share_info(core, &share), token_id: guest.id, label: guest.label, token, invite })
}

async fn share_list(core: Ctx<'_>, _: Empty) -> Result<ShareListResult, RpcError> {
    require_share_host(core)?;
    crate::server::sweep_shares(core.core);
    let shares = core.lock().shares.list(now_ms());
    Ok(ShareListResult { shares: shares.iter().map(|s| share_info(core, s)).collect() })
}

async fn share_revoke(core: Ctx<'_>, p: ShareRevokeParams) -> Result<ShareRevokeResult, RpcError> {
    require_share_host(core)?;
    let share = core.lock().shares.revoke(&p.id)?;
    crate::server::close_share(core.core, &share.id, "share revoked by host");
    eprintln!("core: share {} revoked by host", share.id);
    Ok(ShareRevokeResult { revoked: share_info(core, &share) })
}

async fn share_extend(core: Ctx<'_>, p: ShareExtendParams) -> Result<ShareExtendResult, RpcError> {
    require_share_host(core)?;
    if p.by_seconds == 0 || p.by_seconds > 604_800 {
        return Err(RpcError::invalid_params("by_seconds must be 1..=604800"));
    }
    let share = core.lock().shares.extend(&p.id, p.by_seconds, now_ms())?;
    Ok(ShareExtendResult { share: share_info(core, &share) })
}

/// Pointer presence publish. A pointer-mode guest publishes to its own
/// share; the host publishes to a named share (not publishing is the
/// opt-out). View guests are denied honestly. The event relays to that
/// share's guests and host subscribers only, and never reaches the
/// program: no input path is touched here.
async fn share_pairing_create(
    core: Ctx<'_>,
    p: SharePairingCreateParams,
) -> Result<SharePairingCreateResult, RpcError> {
    require_share_host(core)?;
    let label = p.label.as_deref().unwrap_or("guest");
    if label.is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
        return Err(RpcError::invalid_params("label must be 1-64 printable characters"));
    }
    let mode = p.mode.as_deref().map(crate::share::Mode::parse).transpose()?;
    let source_ip = p
        .source_ip
        .as_deref()
        .map(|text| {
            text.parse::<std::net::IpAddr>()
                .map_err(|_| RpcError::invalid_params(format!("source_ip must be an IP address, not {text:?}")))
        })
        .transpose()?;
    if source_ip.is_some_and(|ip| ip.is_unspecified()) {
        return Err(RpcError::invalid_params("source_ip must name the guest's IP, not 0.0.0.0/::"));
    }
    if p.guest_ttl_seconds.is_some_and(|secs| secs == 0 || secs > 604_800) {
        return Err(RpcError::invalid_params("guest_ttl_seconds must be 1..=604800"));
    }
    // The shared terminal must still be live; a code for a dead pane
    // would mint a token for nothing.
    {
        let st = core.lock();
        let share = st
            .shares
            .list_peek()
            .into_iter()
            .find(|s| s.id == p.share || s.id.starts_with(&p.share))
            .ok_or_else(|| RpcError::new("not_found", format!("no share {:?}", p.share), "hc share ls"))?;
        let crate::share::Scope::One { terminal: id, created_ms, .. } = &share.scope;
        if !st.reg.terminals.get(id).is_some_and(|t| t.is_live() && t.created_ms == *created_ms) {
            return Err(RpcError::new("denied", "the shared terminal has ended; this share is over", ""));
        }
    }
    let (share, pairing, code) = core.lock().shares.pairing_create(
        &p.share,
        label,
        mode,
        source_ip,
        p.guest_ttl_seconds,
        p.ttl_seconds,
        now_ms(),
    )?;
    let info = share_info(core, &share);
    let invite = info
        .lan
        .as_ref()
        .map(|lan| format!("hc-share-pair://{}/{}?fp={}&pairing={}", lan.addr, share.id, lan.fingerprint, pairing.id));
    Ok(SharePairingCreateResult { pairing: pairing_info(&pairing), code, invite, endpoint: info.endpoint })
}

async fn share_pairing_revoke(
    core: Ctx<'_>,
    p: SharePairingRevokeParams,
) -> Result<SharePairingRevokeResult, RpcError> {
    require_share_host(core)?;
    let pairing = core.lock().shares.pairing_revoke(&p.pairing)?;
    Ok(SharePairingRevokeResult { revoked: pairing_info(&pairing) })
}

/// Pairing exchange: only on that share's endpoint, only as the
/// `Pairing` principal (code alone), bound to the connection source.
/// Success mints a normal per-guest token; this connection stays
/// unauthenticated until hello with that token.
async fn share_pairing_exchange(
    core: Ctx<'_>,
    p: SharePairingExchangeParams,
) -> Result<SharePairingExchangeResult, RpcError> {
    let (endpoint_share, source_ip) = core.share_endpoint.clone().ok_or_else(|| {
        RpcError::new("denied", "pairing codes exchange on the share endpoint, not the main endpoint", "")
    })?;
    if !matches!(core.principal, crate::access::Principal::Pairing { .. }) {
        return Err(RpcError::new("denied", "already joined this share", ""));
    }
    // Pane-exit closes the code even before the sweep runs.
    {
        let st = core.lock();
        if let Some(share) = st.shares.get(&endpoint_share) {
            let crate::share::Scope::One { terminal: id, created_ms, .. } = &share.scope;
            if !st.reg.terminals.get(id).is_some_and(|t| t.is_live() && t.created_ms == *created_ms) {
                drop(st);
                core.lock().shares.remove(&endpoint_share);
                crate::server::close_share(core.core, &endpoint_share, "shared terminal ended");
                return Err(RpcError::new("denied", "the shared terminal has ended; this share is over", ""));
            }
        }
    }
    let (share, guest, token) =
        core.lock().shares.pairing_exchange(&endpoint_share, &p.pairing, &p.code, source_ip, now_ms())?;
    let grant = crate::share::Grant {
        share_id: share.id.clone(),
        token_id: guest.id.clone(),
        label: guest.label.clone(),
        scope: share.scope.clone(),
        mode: guest.mode,
        expires_ms: match (share.expires_ms, guest.expires_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        },
        whois: None,
    };
    Ok(SharePairingExchangeResult { share: grant_info(core, &grant), token })
}

async fn share_pointer(core: Ctx<'_>, p: SharePointerParams) -> Result<SharePointerResult, RpcError> {
    let (share_id, token_id, label, host) = match core.principal.grant() {
        Some(grant) => {
            if grant.mode != crate::share::Mode::Pointer {
                return Err(RpcError::new(
                    "denied",
                    "this share is view-only; pointer presence needs a pointer share",
                    "ask the host for a pointer share",
                ));
            }
            if p.share.as_deref().is_some_and(|id| id != grant.share_id) {
                return Err(crate::share::denied("share.pointer"));
            }
            (grant.share_id.clone(), grant.token_id.clone(), grant.label.clone(), false)
        }
        None => {
            require_share_host(core)?;
            let named = p.share.as_deref().ok_or_else(|| {
                RpcError::invalid_params("the host names the share: share.pointer {share, kind, x, y}")
            })?;
            let st = core.lock();
            let matches: Vec<crate::share::Share> =
                st.shares.list_peek().into_iter().filter(|s| s.id == named || s.id.starts_with(named)).collect();
            match matches.as_slice() {
                [share] => (share.id.clone(), "host".to_string(), "host".to_string(), true),
                [] => return Err(RpcError::new("not_found", format!("no share {named:?}"), "hc share ls")),
                _ => {
                    return Err(RpcError::invalid_params(format!("share prefix {named:?} is ambiguous"))
                        .with_hint("hc share ls"));
                }
            }
        }
    };
    let (presence, emitted, terminal) = {
        let mut st = core.lock();
        let share = st
            .shares
            .get(&share_id)
            .ok_or_else(|| RpcError::new("denied", "this share has ended", "ask the host for a new share"))?
            .clone();
        let crate::share::Scope::One { terminal: id, address, .. } = &share.scope;
        let t = st.reg.terminals.get(id).cloned().ok_or_else(|| {
            RpcError::new("denied", "the shared terminal has ended; this share is over", "ask the host for a new share")
        })?;
        let (presence, emitted) = st.shares.pointer(
            &share_id,
            address,
            &token_id,
            &label,
            host,
            &p.kind,
            p.x.unwrap_or(0),
            p.y.unwrap_or(0),
            p.x2,
            p.y2,
            t.cols,
            t.rows,
        )?;
        if emitted {
            let data = presence.to_json();
            core.pointer_event(&mut st, &share_id, address, data);
        }
        (presence, emitted, address.clone())
    };
    let _ = terminal;
    Ok(SharePointerResult {
        share: share_id,
        kind: presence.kind.clone(),
        emitted,
        label: presence.label.clone(),
        color: presence.color.into(),
        x: presence.x,
        y: presence.y,
        x2: presence.x2,
        y2: presence.y2,
    })
}

fn blob_b64(blob: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(blob)
}

fn blob_unb64(text: &str, whose: &str) -> Result<Vec<u8>, RpcError> {
    use base64::Engine;
    // Cap the encoded length too, so a huge string is refused before
    // it is decoded into memory.
    if text.len() > crate::pairing::BLOB_CAP.div_ceil(3) * 4 + 4 {
        return Err(RpcError::invalid_params(format!(
            "{whose} blob is over the {}-byte cap",
            crate::pairing::BLOB_CAP
        )));
    }
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| RpcError::invalid_params(format!("{whose} blob must be base64")))
}

fn pairing_session_info(core: &Core, session: &crate::pairing::Session) -> PairingSessionInfo {
    let endpoint =
        core.lock().pairing_endpoints.get(&session.id).map(|(path, _)| path.display().to_string()).unwrap_or_default();
    PairingSessionInfo {
        id: session.id.clone(),
        label: session.label.clone(),
        state: session.state.as_str().into(),
        source_ip: session.source_ip.map(|ip| ip.to_string()),
        endpoint,
        created_ms: session.created_ms,
        expires_ms: session.expires_ms,
        remaining_ms: session.remaining_ms(),
        attempts_left: session.attempts_left(),
        guest_blob: session.released_guest_blob().map(blob_b64),
        guest_source: (session.state == crate::pairing::State::Confirmed)
            .then(|| session.guest_source.map(|ip| ip.to_string()))
            .flatten(),
    }
}

async fn pairing_create(core: Ctx<'_>, p: PairingCreateParams) -> Result<PairingCreateResult, RpcError> {
    require_pairing_host(core)?;
    let label = p.label.as_deref().unwrap_or("guest");
    if label.is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
        return Err(RpcError::invalid_params("label must be 1-64 printable characters"));
    }
    let host_blob = blob_unb64(&p.host_blob, "host")?;
    let parse_ip = |text: &str, what: &str| {
        text.parse::<std::net::IpAddr>()
            .map_err(|_| RpcError::invalid_params(format!("{what} must be an IP address, not {text:?}")))
    };
    let source_ip = p.source_ip.as_deref().map(|t| parse_ip(t, "source_ip")).transpose()?;
    if source_ip.is_some_and(|ip| ip.is_unspecified()) {
        return Err(RpcError::invalid_params("source_ip must name the guest's IP, not 0.0.0.0/::"));
    }
    // LAN is opt-in by naming the guest source; resolve the bind
    // before creating anything, so a bad bind leaves no session.
    let lan_bind = match source_ip {
        Some(source) => {
            let bind = match &p.bind {
                Some(text) => parse_ip(text, "bind")?,
                None if source.is_loopback() => source,
                None => crate::share_lan::pick_lan_ip().await.ok_or_else(|| {
                    RpcError::new(
                        "unavailable",
                        "no private LAN IPv4 address found to bind",
                        "name one explicitly: hc pairing create --bind <ip>",
                    )
                })?,
            };
            if bind.is_unspecified() {
                return Err(RpcError::invalid_params(
                    "bind must name one interface IP, not 0.0.0.0/:: (a pairing listener serves one network)",
                ));
            }
            Some(bind)
        }
        None => {
            if p.bind.is_some() {
                return Err(RpcError::invalid_params("bind only applies with source_ip"));
            }
            None
        }
    };
    let (session, code) = core.lock().pairings.create(label, host_blob, source_ip, p.ttl_seconds, now_ms())?;
    // The endpoint is the session: if it cannot listen, there is none.
    if let Err(e) = crate::server::spawn_pairing_endpoint(core.core.clone(), &session.id) {
        core.lock().pairings.remove(&session.id);
        return Err(RpcError::new("unavailable", format!("pairing endpoint could not listen: {e}"), ""));
    }
    let invite = match lan_bind {
        Some(bind) => match crate::server::spawn_pairing_lan(core.core.clone(), &session.id, bind) {
            Ok((addr, fingerprint)) => Some(crate::share_lan::session_invite_string(addr, &session.id, &fingerprint)),
            Err(e) => {
                crate::server::close_pairing(core.core, &session.id, "pairing LAN listener could not start");
                core.lock().pairings.remove(&session.id);
                return Err(RpcError::new(
                    "unavailable",
                    format!("pairing LAN listener could not listen on {bind}: {e}"),
                    "",
                ));
            }
        },
        None => None,
    };
    let info = pairing_session_info(core, &session);
    Ok(PairingCreateResult {
        endpoint: info.endpoint.clone(),
        expires_ms: session.expires_ms,
        pairing: info,
        code,
        invite,
    })
}

async fn pairing_status(core: Ctx<'_>, p: PairingStatusParams) -> Result<PairingStatusResult, RpcError> {
    require_pairing_host(core)?;
    let session = core.lock().pairings.status(&p.pairing)?;
    if matches!(session.state, crate::pairing::State::Expired | crate::pairing::State::Revoked) {
        crate::server::close_pairing(core.core, &session.id, "pairing ended");
    }
    Ok(PairingStatusResult { pairing: pairing_session_info(core, &session) })
}

async fn pairing_revoke(core: Ctx<'_>, p: PairingRevokeParams) -> Result<PairingRevokeResult, RpcError> {
    require_pairing_host(core)?;
    let session = core.lock().pairings.revoke(&p.pairing)?;
    crate::server::close_pairing(core.core, &session.id, "pairing revoked by host");
    Ok(PairingRevokeResult { revoked: pairing_session_info(core, &session) })
}

/// The session endpoint this connection arrived on, or a plain deny:
/// exchange/confirm exist nowhere else, and params cannot widen it.
fn pairing_endpoint_of(core: Ctx<'_>) -> Result<(String, Option<std::net::IpAddr>), RpcError> {
    if !matches!(core.principal, crate::access::Principal::PairingSession { .. }) {
        return Err(RpcError::new("denied", "pairing exchange and confirm happen on the pairing endpoint", ""));
    }
    core.pairing_endpoint
        .clone()
        .ok_or_else(|| RpcError::new("denied", "pairing exchange and confirm happen on the pairing endpoint", ""))
}

async fn pairing_exchange(core: Ctx<'_>, p: PairingExchangeParams) -> Result<PairingExchangeResult, RpcError> {
    let (endpoint_id, source_ip) = pairing_endpoint_of(core)?;
    let guest_blob = blob_unb64(&p.guest_blob, "guest")?;
    let exchanged = core.lock().pairings.exchange(&endpoint_id, &p.pairing, &p.code, guest_blob, source_ip, now_ms());
    if exchanged.is_err() {
        close_ended_pairing(core, &endpoint_id);
    }
    let (host_blob, confirm_token) = exchanged?;
    let expires_ms = core.lock().pairings.status(&endpoint_id).map(|s| s.expires_ms).unwrap_or(0);
    Ok(PairingExchangeResult { pairing: endpoint_id, host_blob: blob_b64(&host_blob), confirm_token, expires_ms })
}

/// Invalidation/expiry inside exchange or confirm ends the session;
/// its listeners close with it, not at the next sweep.
fn close_ended_pairing(core: Ctx<'_>, pairing_id: &str) {
    if let Ok(session) = core.lock().pairings.status(pairing_id)
        && matches!(session.state, crate::pairing::State::Expired | crate::pairing::State::Revoked)
    {
        crate::server::close_pairing(core.core, pairing_id, "pairing ended");
    }
}

async fn pairing_confirm(core: Ctx<'_>, p: PairingConfirmParams) -> Result<PairingConfirmResult, RpcError> {
    let (endpoint_id, source_ip) = pairing_endpoint_of(core)?;
    let confirmed = core.lock().pairings.confirm(&endpoint_id, &p.pairing, &p.confirm_token, source_ip, now_ms());
    if confirmed.is_err() {
        close_ended_pairing(core, &endpoint_id);
    }
    let session = confirmed?;
    // Confirmed: the session is over and its listeners close. This
    // connection keeps only the exchange/confirm allowlist, and the
    // ended session denies both.
    crate::server::close_pairing(core.core, &session.id, "pairing confirmed");
    Ok(PairingConfirmResult { pairing: session.id, state: session.state.as_str().into() })
}

fn payload_unb64(text: &str) -> Result<Vec<u8>, RpcError> {
    use base64::Engine;
    if text.len() > crate::hosted_log::PAYLOAD_CAP.div_ceil(3) * 4 + 4 {
        return Err(RpcError::invalid_params(format!(
            "payload is over the {}-byte cap",
            crate::hosted_log::PAYLOAD_CAP
        )));
    }
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| RpcError::invalid_params("payload must be base64"))
}

fn log_member_info(member: &crate::hosted_log::Member) -> LogMemberInfo {
    LogMemberInfo {
        id: member.id.clone(),
        label: member.label.clone(),
        source_ip: member.source_ip.map(|ip| ip.to_string()),
        created_ms: member.created_ms,
        expires_ms: member.expires_ms,
        revoked: member.revoked,
    }
}

fn log_info(core: &Core, log: &crate::hosted_log::Log) -> LogInfo {
    let (endpoint, lan) = {
        let st = core.lock();
        let endpoint = st.log_endpoints.get(&log.id).map(|(path, _)| path.display().to_string()).unwrap_or_default();
        let lan = st.log_lan.get(&log.id).map(|(addr, fingerprint, _)| (*addr, *fingerprint));
        (endpoint, lan)
    };
    LogInfo {
        id: log.id.clone(),
        name: log.name.clone(),
        endpoint,
        invite: lan.map(|(addr, fingerprint)| crate::share_lan::log_invite_string(addr, &log.id, &fingerprint)),
        lan: lan.map(|(addr, fingerprint)| LogLanInfo {
            addr: addr.to_string(),
            fingerprint: crate::share_lan::fingerprint_hex(&fingerprint),
        }),
        created_ms: log.created_ms,
        entries: log.entries.len() as u64,
        next_seq: log.next_seq,
        members: log.members.iter().map(log_member_info).collect(),
    }
}

fn check_label(label: &str, what: &str) -> Result<(), RpcError> {
    if label.is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
        return Err(RpcError::invalid_params(format!("{what} must be 1-64 printable characters")));
    }
    Ok(())
}

async fn log_create(core: Ctx<'_>, p: LogCreateParams) -> Result<LogCreateResult, RpcError> {
    require_log_host(core)?;
    check_label(&p.name, "name")?;
    // LAN is opt-in per log and binds one chosen interface IP, never
    // 0.0.0.0. Resolve it before creating anything, so a bad bind
    // leaves no log behind.
    let lan_bind = if p.lan == Some(true) {
        let bind = match &p.bind {
            Some(text) => text.parse::<std::net::IpAddr>().map_err(|_| {
                RpcError::invalid_params(format!("bind must be an IP address, not {text:?}"))
                    .with_hint("hc log create <name> --lan --bind 192.168.1.20")
            })?,
            None => crate::share_lan::pick_lan_ip().await.ok_or_else(|| {
                RpcError::new(
                    "unavailable",
                    "no private LAN IPv4 address found to bind",
                    "name one explicitly: hc log create <name> --lan --bind <ip>",
                )
            })?,
        };
        if bind.is_unspecified() {
            return Err(RpcError::invalid_params(
                "bind must name one interface IP, not 0.0.0.0/:: (a hosted log listener serves one network)",
            ));
        }
        Some(bind)
    } else {
        if p.bind.is_some() {
            return Err(RpcError::invalid_params("bind only applies with lan"));
        }
        None
    };
    let log = core.lock().logs.create(&p.name, lan_bind, now_ms())?;
    // The endpoint is the log: if it cannot listen, there is none.
    if let Err(e) = crate::server::spawn_log_endpoint(core.core.clone(), &log.id) {
        core.lock().logs.remove(&log.id);
        return Err(RpcError::new("unavailable", format!("hosted log endpoint could not listen: {e}"), ""));
    }
    if let Some(bind) = lan_bind
        && let Err(e) = crate::server::spawn_log_lan(core.core.clone(), &log.id, bind)
    {
        crate::server::close_log(core.core, &log.id, "hosted log LAN listener could not start");
        core.lock().logs.remove(&log.id);
        return Err(RpcError::new(
            "unavailable",
            format!("hosted log LAN listener could not listen on {bind}: {e}"),
            "",
        ));
    }
    let info = log_info(core, &log);
    Ok(LogCreateResult { endpoint: info.endpoint.clone(), invite: info.invite.clone(), log: info })
}

async fn log_member_issue(core: Ctx<'_>, p: LogMemberIssueParams) -> Result<LogMemberIssueResult, RpcError> {
    require_log_host(core)?;
    let label = p.label.as_deref().unwrap_or("member");
    check_label(label, "label")?;
    let source_ip = match &p.source_ip {
        Some(text) => Some(
            text.parse::<std::net::IpAddr>()
                .map_err(|_| RpcError::invalid_params(format!("source_ip must be an IP address, not {text:?}")))?,
        ),
        None => None,
    };
    if source_ip.is_some_and(|ip| ip.is_unspecified()) {
        return Err(RpcError::invalid_params("source_ip must name the member's IP, not 0.0.0.0/::"));
    }
    let (log, member, token) = core.lock().logs.member_issue(&p.log, label, source_ip, p.ttl_seconds, now_ms())?;
    let info = log_info(core, &log);
    Ok(LogMemberIssueResult {
        log: log.id,
        member: log_member_info(&member),
        token,
        invite: info.invite,
        endpoint: info.endpoint,
    })
}

async fn log_member_revoke(core: Ctx<'_>, p: LogMemberRevokeParams) -> Result<LogMemberRevokeResult, RpcError> {
    require_log_host(core)?;
    let (log, member) = core.lock().logs.member_revoke(&p.log, &p.member)?;
    Ok(LogMemberRevokeResult { log: log.id, revoked: log_member_info(&member) })
}

/// Where a log append/read came from: the log endpoint with a member
/// token, or the main endpoint as the local host with no token.
/// Anything else — a token on the main endpoint, no token on the log
/// endpoint, a guest/peer principal — is denied, and params cannot
/// widen it.
enum LogCaller {
    Host,
    Member { endpoint_id: String, source_ip: Option<std::net::IpAddr>, token: String },
}

fn log_caller(core: Ctx<'_>, token: Option<String>) -> Result<LogCaller, RpcError> {
    match (&core.principal, &core.log_endpoint, token) {
        (crate::access::Principal::HostedLog { .. }, Some((endpoint_id, source_ip)), Some(token)) => {
            Ok(LogCaller::Member { endpoint_id: endpoint_id.clone(), source_ip: *source_ip, token })
        }
        (crate::access::Principal::HostedLog { .. }, _, None) => Err(RpcError::new(
            "denied",
            "this hosted log endpoint needs a member token",
            "append/read with the token the host issued you",
        )),
        (crate::access::Principal::Local, None, None) if !from_afar(core) => Ok(LogCaller::Host),
        (crate::access::Principal::Local, None, Some(_)) => Err(RpcError::new(
            "denied",
            "member tokens append and read on the hosted log endpoint, not the main endpoint",
            "connect to the log endpoint or invite the host gave you",
        )),
        _ => Err(RpcError::new("denied", "hosted log append/read is for its members and its host", "")),
    }
}

async fn log_append(core: Ctx<'_>, p: LogAppendParams) -> Result<LogAppendResult, RpcError> {
    let payload = payload_unb64(&p.payload)?;
    let (log_id, entry) = match log_caller(core, p.token)? {
        LogCaller::Host => core.lock().logs.append_host(&p.log, &payload, now_ms())?,
        LogCaller::Member { endpoint_id, source_ip, token } => {
            let entry = core.lock().logs.append_member(&endpoint_id, &p.log, &token, &payload, source_ip, now_ms())?;
            (endpoint_id, entry)
        }
    };
    Ok(LogAppendResult { log: log_id, seq: entry.seq, member_id: entry.member_id, label: entry.label })
}

async fn log_read(core: Ctx<'_>, p: LogReadParams) -> Result<LogReadResult, RpcError> {
    let cursor = p.cursor.unwrap_or(0);
    let (log_id, entries, next_cursor) = match log_caller(core, p.token)? {
        LogCaller::Host => {
            let (log, entries, next) = core.lock().logs.read_host(&p.log, cursor, p.limit)?;
            (log.id, entries, next)
        }
        LogCaller::Member { endpoint_id, source_ip, token } => {
            let (entries, next) =
                core.lock().logs.read_member(&endpoint_id, &p.log, &token, cursor, p.limit, source_ip, now_ms())?;
            (endpoint_id, entries, next)
        }
    };
    Ok(LogReadResult {
        log: log_id,
        entries: entries
            .into_iter()
            .map(|e| LogEntryInfo {
                seq: e.seq,
                member_id: e.member_id,
                label: e.label,
                at_ms: e.at_ms,
                payload: e.payload,
            })
            .collect(),
        next_cursor,
    })
}

async fn log_status(core: Ctx<'_>, p: LogStatusParams) -> Result<LogStatusResult, RpcError> {
    require_log_host(core)?;
    let log = core.lock().logs.status(&p.log)?;
    Ok(LogStatusResult { log: log_info(core, &log) })
}

async fn log_delete(core: Ctx<'_>, p: LogDeleteParams) -> Result<LogDeleteResult, RpcError> {
    require_log_host(core)?;
    let log = core.lock().logs.delete(&p.log)?;
    crate::server::close_log(core.core, &log.id, "hosted log deleted by host");
    Ok(LogDeleteResult { deleted: log_info(core, &log) })
}

async fn rpc_discover(_: Ctx<'_>, _: Empty) -> Result<serde_json::Value, RpcError> {
    Ok(openrpc())
}
