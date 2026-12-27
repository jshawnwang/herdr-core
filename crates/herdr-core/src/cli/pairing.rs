//! `hc pairing …`: generic pairing sessions — opaque blob exchange
//! under human consent, no terminal scope, no guest token. The host
//! creates a session with its blob; the guest exchanges a 4-digit
//! code plus its blob, inspects the host blob, then confirms; only
//! then does the host receive the guest blob.

use super::*;
use clap::Args;

#[derive(Subcommand)]
pub(super) enum PairingCmd {
    /// Create a pairing session with your blob file: prints the
    /// 4-digit code once (5 minutes, one-time). With --source-ip the
    /// guest joins over LAN TLS from that IP via the printed invite;
    /// without it the session is local-endpoint only.
    Create(PairingCreateArgs),
    /// Show a pairing session: pending, exchanged-unconfirmed,
    /// confirmed (guest blob released), expired or revoked.
    Status {
        /// The pairing id, or an unambiguous prefix.
        id: String,
        /// Write the released guest blob (raw bytes) to this file.
        #[arg(long)]
        blob_out: Option<String>,
    },
    /// Revoke a live pairing session: listeners close, any exchanged
    /// guest blob is dropped unreleased.
    Revoke {
        /// The pairing id, or an unambiguous prefix.
        id: String,
    },
    /// Exchange the code plus your blob file for the host blob and a
    /// confirm token. LAN: fingerprint verified before the code is
    /// sent. Nothing is released to the host until you confirm.
    Exchange {
        /// The hc-pair://… invite (no secret) — or, with
        /// --endpoint/--pairing for a local session, the code itself.
        invite: String,
        /// The 4-digit code the host gave you (a secret, one-time).
        /// Omit only in the --endpoint form, where it comes first.
        code: Option<String>,
        /// Your opaque blob file (at most 16 KiB; core never parses it).
        #[arg(long)]
        blob_file: String,
        /// Write the host blob (raw bytes) to this file.
        #[arg(long)]
        blob_out: Option<String>,
        /// Local pairing endpoint socket (instead of a LAN invite).
        #[arg(long)]
        endpoint: Option<String>,
        /// Pairing id (with --endpoint).
        #[arg(long)]
        pairing: Option<String>,
    },
    /// Confirm after accepting the host blob: releases your blob to
    /// the host and closes the session.
    Confirm {
        /// The hc-pair://… invite — or, with --endpoint/--pairing for
        /// a local session, the confirm token itself.
        invite: String,
        /// The confirm token from exchange (a secret, one-time). Omit
        /// only in the --endpoint form, where it comes first.
        confirm_token: Option<String>,
        /// Local pairing endpoint socket (instead of a LAN invite).
        #[arg(long)]
        endpoint: Option<String>,
        /// Pairing id (with --endpoint).
        #[arg(long)]
        pairing: Option<String>,
    },
}

#[derive(Args)]
pub(super) struct PairingCreateArgs {
    /// Label for the session, named in audit.
    #[arg(long, default_value = "guest")]
    pub label: String,
    /// Your opaque blob file (at most 16 KiB; core never parses it).
    #[arg(long)]
    pub blob_file: String,
    /// Guest source IP the session is bound to (LAN). Omit to bind
    /// the local endpoint only.
    #[arg(long)]
    pub source_ip: Option<String>,
    /// Interface IP for the LAN TLS listener (only with --source-ip;
    /// default: loopback source binds itself, else a private LAN IPv4
    /// address of this host; never 0.0.0.0).
    #[arg(long)]
    pub bind: Option<String>,
    /// Session lifetime in seconds, at most 300 (default 300).
    #[arg(long)]
    pub ttl: Option<u64>,
}

fn read_blob(path: &str) -> Result<String, RpcError> {
    use base64::Engine;
    let bytes =
        std::fs::read(path).map_err(|e| RpcError::new("usage", format!("cannot read blob file {path}: {e}"), ""))?;
    if bytes.len() > crate::pairing::BLOB_CAP {
        return Err(RpcError::new(
            "usage",
            format!("blob file {path} is {} bytes; the cap is {}", bytes.len(), crate::pairing::BLOB_CAP),
            "",
        ));
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

fn write_blob(path: &str, blob_b64: &str) -> Result<usize, RpcError> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(blob_b64)
        .map_err(|_| RpcError::new("unavailable", "the pairing sent an unreadable blob", ""))?;
    std::fs::write(path, &bytes)
        .map_err(|e| RpcError::new("usage", format!("cannot write blob file {path}: {e}"), ""))?;
    Ok(bytes.len())
}

fn describe(info: &Value) -> String {
    format!(
        "pairing {} for {}: {} (source {}, {}s left, {} attempts left)",
        info["id"].as_str().unwrap_or("?"),
        info["label"].as_str().unwrap_or("?"),
        info["state"].as_str().unwrap_or("?"),
        info["source_ip"].as_str().unwrap_or("local endpoint"),
        info["remaining_ms"].as_u64().unwrap_or(0) / 1000,
        info["attempts_left"].as_u64().unwrap_or(0),
    )
}

pub(super) fn pairing(
    action: PairingCmd,
    call: impl Fn(&str, Value) -> Result<Value, RpcError>,
) -> Result<Out, RpcError> {
    Ok(match action {
        PairingCmd::Create(args) => {
            let r = call(
                "pairing.create",
                json!({
                    "label": args.label,
                    "host_blob": read_blob(&args.blob_file)?,
                    "source_ip": args.source_ip,
                    "bind": args.bind,
                    "ttl_seconds": args.ttl,
                }),
            )?;
            let mut human = format!(
                "{}\npairing code (shown once, 5 minutes, one-time): {}",
                describe(&r["pairing"]),
                r["code"].as_str().unwrap_or("????"),
            );
            if let Some(invite) = r["invite"].as_str() {
                human.push_str(&format!(
                    "\npairing invite (no secret; send the code separately): {invite}\nguest: hc pairing exchange '<invite>' <code> --blob-file <file>"
                ));
            } else {
                human.push_str(&format!(
                    "\nguest: hc pairing exchange --endpoint {} --pairing {} <code> --blob-file <file>",
                    r["endpoint"].as_str().unwrap_or("?"),
                    r["pairing"]["id"].as_str().unwrap_or("?"),
                ));
            }
            Out { json: r, human }
        }
        PairingCmd::Status { id, blob_out } => {
            let r = call("pairing.status", json!({"pairing": id}))?;
            let info = &r["pairing"];
            let mut human = describe(info);
            if let Some(blob) = info["guest_blob"].as_str() {
                human.push_str(&format!(
                    "\nguest blob released (source {})",
                    info["guest_source"].as_str().unwrap_or("local endpoint")
                ));
                if let Some(path) = &blob_out {
                    let n = write_blob(path, blob)?;
                    human.push_str(&format!(": {n} bytes written to {path}"));
                }
            } else if blob_out.is_some() {
                return Err(RpcError::new(
                    "denied",
                    "no guest blob released yet",
                    "it is released only when the guest confirms",
                ));
            }
            Out { json: r, human }
        }
        PairingCmd::Revoke { id } => {
            let r = call("pairing.revoke", json!({"pairing": id}))?;
            let human = format!("revoked {}", describe(&r["revoked"]));
            Out { json: r, human }
        }
        PairingCmd::Exchange { invite, code, blob_file, blob_out, endpoint, pairing } => {
            // Client-side only: fingerprint verified before the code
            // is sent (LAN); the exchange grants no terminal access.
            let guest_blob = read_blob(&blob_file)?;
            let r = match (endpoint, pairing, code) {
                (None, None, Some(code)) => {
                    let parsed = crate::share_lan::parse_session_invite(&invite)?;
                    crate::share_lan::session_exchange_lan(&parsed, &code, &guest_blob)?
                }
                (Some(endpoint), Some(pairing), None) => crate::share_lan::session_exchange_local(
                    std::path::Path::new(&endpoint),
                    &pairing,
                    &invite,
                    &guest_blob,
                )?,
                _ => {
                    return Err(RpcError::new(
                        "usage",
                        "exchange needs a pairing invite, or --endpoint with --pairing",
                        "hc pairing exchange '<hc-pair://…>' <code> --blob-file <file>",
                    ));
                }
            };
            let mut human = format!(
                "exchanged with pairing {}: inspect the host blob, then confirm to release yours\nconfirm token (shown once): {}",
                r["pairing"].as_str().unwrap_or("?"),
                r["confirm_token"].as_str().unwrap_or("?"),
            );
            if let Some(path) = &blob_out {
                let n = write_blob(path, r["host_blob"].as_str().unwrap_or_default())?;
                human.push_str(&format!("\nhost blob: {n} bytes written to {path}"));
            }
            Out { json: r, human }
        }
        PairingCmd::Confirm { invite, confirm_token, endpoint, pairing } => {
            let r = match (endpoint, pairing, confirm_token) {
                (None, None, Some(token)) => {
                    let parsed = crate::share_lan::parse_session_invite(&invite)?;
                    crate::share_lan::session_confirm_lan(&parsed, &token)?
                }
                (Some(endpoint), Some(pairing), None) => {
                    crate::share_lan::session_confirm_local(std::path::Path::new(&endpoint), &pairing, &invite)?
                }
                _ => {
                    return Err(RpcError::new(
                        "usage",
                        "confirm needs a pairing invite, or --endpoint with --pairing",
                        "hc pairing confirm '<hc-pair://…>' <confirm_token>",
                    ));
                }
            };
            let human = format!(
                "pairing {} confirmed: your blob is released to the host, session closed",
                r["pairing"].as_str().unwrap_or("?")
            );
            Out { json: r, human }
        }
    })
}
