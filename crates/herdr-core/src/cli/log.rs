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
    /// the token once, or writes it to a new 0600 file with
    /// --token-out (never printed). The token appends and reads
    /// that log only.
    Member(LogMemberArgs),
    /// Revoke one member token. The log and other members stay up.
    MemberRevoke {
        /// The log id, prefix, or exact name.
        log: String,
        /// The member id, or an unambiguous prefix.
        member: String,
    },
    /// Append one opaque payload file. Host form names the log;
    /// member form uses --invite with --token-file (LAN) or
    /// --endpoint/--log-id with --token-file (local).
    Append(LogAppendArgs),
    /// Read entries after a cursor (0 = full history). Host form
    /// names the log; member form uses --invite with --token-file
    /// (LAN) or --endpoint/--log-id with --token-file (local).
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
    /// Write the new member token to this new 0600 file instead of
    /// printing it, so it stays out of scrollback and argv.
    #[arg(long)]
    pub token_out: Option<String>,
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
    /// Member token (a secret; visible in the process list, so
    /// prefer --token-file), with --invite or --endpoint.
    #[arg(long)]
    pub token: Option<String>,
    /// File holding the member token (0600; keeps the secret out
    /// of the process list), with --invite or --endpoint.
    #[arg(long, conflicts_with = "token")]
    pub token_file: Option<String>,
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
    /// Member token (a secret; visible in the process list, so
    /// prefer --token-file), with --invite or --endpoint.
    #[arg(long)]
    pub token: Option<String>,
    /// File holding the member token (0600; keeps the secret out
    /// of the process list), with --invite or --endpoint.
    #[arg(long, conflicts_with = "token")]
    pub token_file: Option<String>,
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

/// Longest token file accepted. A member token is under 64 bytes;
/// anything far larger is the wrong file, not a token.
const TOKEN_FILE_CAP: usize = 1024;

/// Read a member token from its 0600 file: trailing newline
/// trimmed, empty or oversize contents rejected, and (where the
/// platform has file modes) a file other users can read refused
/// rather than silently trusted.
fn read_token_file(path: &str) -> Result<String, RpcError> {
    let usage = |msg: String| RpcError::new("usage", msg, "hc log member <log> --label <name> --token-out <file>");
    match crate::platform::file_is_private(std::path::Path::new(path)) {
        Ok(true) => {}
        Ok(false) => {
            return Err(usage(format!("token file {path} is readable by other users; chmod 600 {path} first")));
        }
        Err(e) => return Err(usage(format!("cannot read token file {path}: {e}"))),
    }
    let bytes = std::fs::read(path).map_err(|e| usage(format!("cannot read token file {path}: {e}")))?;
    if bytes.len() > TOKEN_FILE_CAP {
        return Err(usage(format!(
            "token file {path} is {} bytes; a member token file is at most {TOKEN_FILE_CAP}",
            bytes.len()
        )));
    }
    let text = String::from_utf8(bytes).map_err(|_| usage(format!("token file {path} is not text")))?;
    let token = text.trim_end_matches(['\r', '\n']);
    if token.is_empty() {
        return Err(usage(format!("token file {path} is empty")));
    }
    if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(usage(format!("token file {path} does not hold one token")));
    }
    Ok(token.to_string())
}

/// The member token from --token or --token-file, never both
/// (clap already refuses the pair; this keeps the rule if the
/// args ever arrive another way).
fn resolve_token(token: Option<String>, token_file: Option<String>) -> Result<Option<String>, RpcError> {
    match (token, token_file) {
        (Some(_), Some(_)) => Err(RpcError::new(
            "usage",
            "--token and --token-file are mutually exclusive",
            "pass the token one way: --token-file <file> keeps it out of the process list",
        )),
        (Some(token), None) => Ok(Some(token)),
        (None, Some(path)) => Ok(Some(read_token_file(&path)?)),
        (None, None) => Ok(None),
    }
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
                "{verb} needs a log name (host), --invite with --token-file (member LAN), or --endpoint with --log-id and --token-file (member local)"
            ),
            format!("hc log {verb} <log> | hc log {verb} --invite '<hc-log://…>' --token-file <file>"),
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
            // Open the token file before issuing: a path that
            // cannot be created (exists, unwritable) fails here,
            // before a token exists that could only be printed.
            let token_out = match &args.token_out {
                Some(path) => Some((
                    path.clone(),
                    crate::platform::private_file(std::path::Path::new(path)).map_err(|e| {
                        RpcError::new(
                            "usage",
                            format!("cannot create token file {path}: {e} (it must not already exist)"),
                            "pick a new path for --token-out",
                        )
                    })?,
                )),
                None => None,
            };
            let issued = call(
                "log.member_issue",
                json!({"log": args.log, "label": args.label, "source_ip": args.source_ip, "ttl_seconds": args.ttl}),
            );
            let mut r = match issued {
                Ok(r) => r,
                Err(e) => {
                    if let Some((path, _)) = &token_out {
                        let _ = std::fs::remove_file(path);
                    }
                    return Err(e);
                }
            };
            let mut human = format!(
                "member {} {:?} on log {}",
                r["member"]["id"].as_str().unwrap_or("?"),
                r["member"]["label"].as_str().unwrap_or("?"),
                r["log"].as_str().unwrap_or("?"),
            );
            if let Some((path, mut file)) = token_out {
                use std::io::Write;
                let token = r["token"].as_str().unwrap_or_default().to_string();
                file.write_all(token.as_bytes()).and_then(|()| file.write_all(b"\n")).map_err(|e| {
                    RpcError::new(
                        "io",
                        format!(
                            "member {} was issued but its token could not be written to {path}: {e}; revoke it and reissue",
                            r["member"]["id"].as_str().unwrap_or("?")
                        ),
                        "hc log member-revoke <log> <member>",
                    )
                })?;
                // The token lives in the file only: not in the
                // human output, not in --json.
                if let Some(obj) = r.as_object_mut() {
                    obj.remove("token");
                    obj.insert("token_file".to_string(), json!(path));
                }
                human.push_str(&format!("\nmember token written to {path} (0600, not shown)"));
            } else {
                human.push_str(&format!("\nmember token (shown once): {}", r["token"].as_str().unwrap_or("?")));
            }
            if let Some(invite) = r["invite"].as_str() {
                human.push_str(&format!("\nlog invite (no secret; send the token separately): {invite}"));
            } else {
                human.push_str(&format!(
                    "\nlocal endpoint: {} (member: hc log append --endpoint {} --log-id {} --token-file <file> --payload-file <file>)",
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
            let token = resolve_token(args.token, args.token_file)?;
            let r = match form(args.log, args.invite, token, args.endpoint, args.log_id, "append")? {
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
            let token = resolve_token(args.token, args.token_file)?;
            let r = match form(args.log, args.invite, token, args.endpoint, args.log_id, "read")? {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("hc-log-token-file-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn token_file_trims_newline_and_rejects_empty_oversize_and_junk() {
        let dir = scratch("read");
        let path = dir.join("token");
        let mut file = crate::platform::private_file(&path).unwrap();
        use std::io::Write;
        file.write_all(b"hcl_example\n").unwrap();
        drop(file);
        assert_eq!(read_token_file(path.to_str().unwrap()).unwrap(), "hcl_example");

        let empty = dir.join("empty");
        drop(crate::platform::private_file(&empty).unwrap());
        assert!(read_token_file(empty.to_str().unwrap()).is_err(), "empty");

        let big = dir.join("big");
        let mut file = crate::platform::private_file(&big).unwrap();
        file.write_all(&vec![b'x'; TOKEN_FILE_CAP + 1]).unwrap();
        drop(file);
        assert!(read_token_file(big.to_str().unwrap()).is_err(), "oversize");

        let junk = dir.join("junk");
        let mut file = crate::platform::private_file(&junk).unwrap();
        file.write_all(b"two tokens\n").unwrap();
        drop(file);
        assert!(read_token_file(junk.to_str().unwrap()).is_err(), "not one token");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn token_file_readable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("perms");
        let path = dir.join("token");
        std::fs::write(&path, "hcl_example\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_token_file(path.to_str().unwrap()).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_token_file(path.to_str().unwrap()).unwrap(), "hcl_example");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn token_and_token_file_are_mutually_exclusive() {
        assert!(resolve_token(Some("hcl_x".into()), Some("/nope".into())).is_err());
        assert_eq!(resolve_token(Some("hcl_x".into()), None).unwrap().as_deref(), Some("hcl_x"));
        assert_eq!(resolve_token(None, None).unwrap(), None);
    }
}
