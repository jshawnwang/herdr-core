//! `hc log …`: hosted opaque logs — a host-owned, host-sequenced
//! append/read log for scoped members, no terminal access. The host
//! creates a log and issues member tokens; members append and read
//! by cursor with their token, over LAN TLS (invite fingerprint
//! verified before the token is sent) or the log's local endpoint.
//! The host appends and reads locally with no token. Core never
//! parses payloads.

use super::*;
use clap::Args;

#[derive(Subcommand)]
pub(super) enum LogCmd {
    /// Create a hosted log. With --lan members join over LAN TLS via
    /// the printed invite; without it the log is local-endpoint only.
    /// Entries and member tokens survive a core restart.
    Create(LogCreateArgs),
    /// Issue a member token for one named member of a log: prints
    /// the token once. The token appends and reads that log only.
    Member(LogMemberArgs),
    /// Revoke one member token. The log and other members stay up.
    MemberRevoke {
        /// The log id, prefix, or exact name.
        log: String,
        /// The member id, or an unambiguous prefix.
        member: String,
    },
    /// Append one opaque payload file. Host form names the log;
    /// member form uses --invite/--token (LAN) or
    /// --endpoint/--log/--token (local).
    Append(LogAppendArgs),
    /// Read entries after a cursor (0 = full history). Host form
    /// names the log; member form uses --invite/--token (LAN) or
    /// --endpoint/--log/--token (local).
    Read(LogReadArgs),
    /// Show a hosted log: endpoint, current LAN invite, entry
    /// count, members. Never tokens.
    Status {
        /// The log id, prefix, or exact name.
        log: String,
    },
    /// Delete a hosted log, its members and its history.
    Delete {
        /// The log id, prefix, or exact name.
        log: String,
    },
}

#[derive(Args)]
pub(super) struct LogCreateArgs {
    /// Log name, unique on this core.
    pub name: String,
    /// Also listen for members over LAN TLS.
    #[arg(long)]
    pub lan: bool,
    /// Interface IP for the LAN TLS listener (only with --lan;
    /// default: a private LAN IPv4 address of this host; never
    /// 0.0.0.0).
    #[arg(long)]
    pub bind: Option<String>,
}

#[derive(Args)]
pub(super) struct LogMemberArgs {
    /// The log id, prefix, or exact name.
    pub log: String,
    /// Member label, named in entries and audit.
    #[arg(long, default_value = "member")]
    pub label: String,
    /// Bind the token to this source IP.
    #[arg(long)]
    pub source_ip: Option<String>,
    /// Token lifetime in seconds (default: no expiry; host may set one).
    #[arg(long)]
    pub ttl: Option<u64>,
}

#[derive(Args)]
pub(super) struct LogAppendArgs {
    /// Host form: the log id, prefix, or exact name.
    pub log: Option<String>,
    /// Your opaque payload file (at most 16 KiB; core never parses it).
    #[arg(long)]
    pub payload_file: String,
    /// Member LAN invite (hc-log://…, no secret).
    #[arg(long)]
    pub invite: Option<String>,
    /// Member token (a secret), with --invite or --endpoint.
    #[arg(long)]
    pub token: Option<String>,
    /// Local log endpoint socket (instead of a LAN invite).
    #[arg(long)]
    pub endpoint: Option<String>,
    /// Log id (with --endpoint).
    #[arg(long = "log-id")]
    pub log_id: Option<String>,
}

#[derive(Args)]
pub(super) struct LogReadArgs {
    /// Host form: the log id, prefix, or exact name.
    pub log: Option<String>,
    /// Return entries after this sequence (0 = full history).
    #[arg(long, default_value_t = 0)]
    pub cursor: u64,
    /// At most this many entries (default 100, capped at 500).
    #[arg(long)]
    pub limit: Option<usize>,
    /// Member LAN invite (hc-log://…, no secret).
    #[arg(long)]
    pub invite: Option<String>,
    /// Member token (a secret), with --invite or --endpoint.
    #[arg(long)]
    pub token: Option<String>,
    /// Local log endpoint socket (instead of a LAN invite).
    #[arg(long)]
    pub endpoint: Option<String>,
    /// Log id (with --endpoint).
    #[arg(long = "log-id")]
    pub log_id: Option<String>,
}

fn read_payload(path: &str) -> Result<String, RpcError> {
    use base64::Engine;
    let bytes =
        std::fs::read(path).map_err(|e| RpcError::new("usage", format!("cannot read payload file {path}: {e}"), ""))?;
    if bytes.len() > crate::hosted_log::PAYLOAD_CAP {
        return Err(RpcError::new(
            "usage",
            format!("payload file {path} is {} bytes; the cap is {}", bytes.len(), crate::hosted_log::PAYLOAD_CAP),
            "",
        ));
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// Which form an append/read takes: host (named log, local call),
/// member over LAN (invite + token), or member local (endpoint +
/// log id + token). Anything mixed is a usage error, never a guess.
enum Form {
    Host(String),
    Lan(crate::share_lan::LogInvite, String),
    Local(String, String, String),
}

fn form(
    log: Option<String>,
    invite: Option<String>,
    token: Option<String>,
    endpoint: Option<String>,
    log_id: Option<String>,
    verb: &str,
) -> Result<Form, RpcError> {
    match (log, invite, token, endpoint, log_id) {
        (Some(log), None, None, None, None) => Ok(Form::Host(log)),
        (None, Some(invite), Some(token), None, None) => {
            Ok(Form::Lan(crate::share_lan::parse_log_invite(&invite)?, token))
        }
        (None, None, Some(token), Some(endpoint), Some(log_id)) => Ok(Form::Local(endpoint, log_id, token)),
        _ => Err(RpcError::new(
            "usage",
            format!(
                "{verb} needs a log name (host), --invite with --token (member LAN), or --endpoint with --log-id and --token (member local)"
            ),
            format!("hc log {verb} <log> | hc log {verb} --invite '<hc-log://…>' --token <token>"),
        )),
    }
}

fn describe(info: &Value) -> String {
    let members = info["members"].as_array().map_or(0, Vec::len);
    format!(
        "log {} {:?}: {} entries, next seq {}, {} members, endpoint {}",
        info["id"].as_str().unwrap_or("?"),
        info["name"].as_str().unwrap_or("?"),
        info["entries"].as_u64().unwrap_or(0),
        info["next_seq"].as_u64().unwrap_or(0),
        members,
        info["endpoint"].as_str().unwrap_or("?"),
    )
}

fn member_lines(info: &Value) -> String {
    let mut out = String::new();
    if let Some(members) = info["members"].as_array() {
        for m in members {
            out.push_str(&format!(
                "\n  member {} {:?} source={}{}",
                m["id"].as_str().unwrap_or("?"),
                m["label"].as_str().unwrap_or("?"),
                m["source_ip"].as_str().unwrap_or("any"),
                if m["revoked"] == true { " revoked" } else { "" },
            ));
        }
    }
    out
}

pub(super) fn log(action: LogCmd, call: impl Fn(&str, Value) -> Result<Value, RpcError>) -> Result<Out, RpcError> {
    Ok(match action {
        LogCmd::Create(args) => {
            let r = call("log.create", json!({"name": args.name, "lan": args.lan, "bind": args.bind}))?;
            let mut human = describe(&r["log"]);
            if let Some(invite) = r["invite"].as_str() {
                human.push_str(&format!("\nlog invite (no secret; member tokens travel separately): {invite}"));
            }
            human.push_str("\nissue a member: hc log member <log> --label <name>");
            Out { json: r, human }
        }
        LogCmd::Member(args) => {
            let r = call(
                "log.member_issue",
                json!({"log": args.log, "label": args.label, "source_ip": args.source_ip, "ttl_seconds": args.ttl}),
            )?;
            let mut human = format!(
                "member {} {:?} on log {}\nmember token (shown once): {}",
                r["member"]["id"].as_str().unwrap_or("?"),
                r["member"]["label"].as_str().unwrap_or("?"),
                r["log"].as_str().unwrap_or("?"),
                r["token"].as_str().unwrap_or("?"),
            );
            if let Some(invite) = r["invite"].as_str() {
                human.push_str(&format!("\nlog invite (no secret; send the token separately): {invite}"));
            } else {
                human.push_str(&format!(
                    "\nlocal endpoint: {} (member: hc log append --endpoint {} --log-id {} --token <token> --payload-file <file>)",
                    r["endpoint"].as_str().unwrap_or("?"),
                    r["endpoint"].as_str().unwrap_or("?"),
                    r["log"].as_str().unwrap_or("?"),
                ));
            }
            Out { json: r, human }
        }
        LogCmd::MemberRevoke { log, member } => {
            let r = call("log.member_revoke", json!({"log": log, "member": member}))?;
            let human = format!(
                "revoked member {} {:?} on log {}",
                r["revoked"]["id"].as_str().unwrap_or("?"),
                r["revoked"]["label"].as_str().unwrap_or("?"),
                r["log"].as_str().unwrap_or("?"),
            );
            Out { json: r, human }
        }
        LogCmd::Append(args) => {
            let payload = read_payload(&args.payload_file)?;
            let r = match form(args.log, args.invite, args.token, args.endpoint, args.log_id, "append")? {
                Form::Host(log) => call("log.append", json!({"log": log, "payload": payload}))?,
                Form::Lan(invite, token) => crate::share_lan::log_rpc_lan(
                    &invite,
                    "log.append",
                    json!({"log": invite.log_id, "token": token, "payload": payload}),
                )?,
                Form::Local(endpoint, log_id, token) => crate::share_lan::log_rpc_local(
                    std::path::Path::new(&endpoint),
                    "log.append",
                    json!({"log": log_id, "token": token, "payload": payload}),
                )?,
            };
            let human = format!(
                "appended seq {} to log {} as {:?}",
                r["seq"].as_u64().unwrap_or(0),
                r["log"].as_str().unwrap_or("?"),
                r["label"].as_str().unwrap_or("?"),
            );
            Out { json: r, human }
        }
        LogCmd::Read(args) => {
            let r = match form(args.log, args.invite, args.token, args.endpoint, args.log_id, "read")? {
                Form::Host(log) => call("log.read", json!({"log": log, "cursor": args.cursor, "limit": args.limit}))?,
                Form::Lan(invite, token) => crate::share_lan::log_rpc_lan(
                    &invite,
                    "log.read",
                    json!({"log": invite.log_id, "token": token, "cursor": args.cursor, "limit": args.limit}),
                )?,
                Form::Local(endpoint, log_id, token) => crate::share_lan::log_rpc_local(
                    std::path::Path::new(&endpoint),
                    "log.read",
                    json!({"log": log_id, "token": token, "cursor": args.cursor, "limit": args.limit}),
                )?,
            };
            use base64::Engine;
            let mut lines = Vec::new();
            if let Some(entries) = r["entries"].as_array() {
                for e in entries {
                    let payload = e["payload"].as_str().unwrap_or_default();
                    let bytes = base64::engine::general_purpose::STANDARD.decode(payload).unwrap_or_default();
                    // Opaque bytes: show text when it is text, else
                    // its size. JSON output always carries base64.
                    let shown = match std::str::from_utf8(&bytes) {
                        Ok(text) if !text.chars().any(|c| c.is_control() && c != '\n' && c != '\t') => text.to_string(),
                        _ => format!("<{} bytes>", bytes.len()),
                    };
                    lines.push(format!(
                        "#{} {:?}: {}",
                        e["seq"].as_u64().unwrap_or(0),
                        e["label"].as_str().unwrap_or("?"),
                        shown
                    ));
                }
            }
            lines.push(format!("next cursor {}", r["next_cursor"].as_u64().unwrap_or(0)));
            Out { json: r, human: lines.join("\n") }
        }
        LogCmd::Status { log } => {
            let r = call("log.status", json!({"log": log}))?;
            let mut human = describe(&r["log"]);
            human.push_str(&member_lines(&r["log"]));
            if let Some(invite) = r["log"]["invite"].as_str() {
                human.push_str(&format!("\nlog invite (no secret): {invite}"));
            }
            Out { json: r, human }
        }
        LogCmd::Delete { log } => {
            let r = call("log.delete", json!({"log": log}))?;
            let human = format!("deleted {}", describe(&r["deleted"]));
            Out { json: r, human }
        }
    })
}
