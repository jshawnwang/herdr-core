//! `hc share …`: create, list, extend and revoke single-pane share
//! endpoints. Many shares may run at once — different panes to different
//! people, or the same pane to several guests — each with its own
//! endpoint, token, mode and expiry.

use super::*;
use clap::Args;

#[derive(Subcommand)]
pub(super) enum ShareCmd {
    /// Share one terminal observe-only: prints the endpoint and the guest
    /// token (shown once).
    Create(ShareCreateArgs),
    /// List live shares, their guests and time left.
    Ls,
    /// Revoke a share: its endpoint closes and its guests are cut. Other
    /// shares are uninterrupted.
    Revoke {
        /// The share id, or an unambiguous prefix.
        id: String,
    },
    /// Join a LAN share from its invite: verifies the certificate
    /// fingerprint, then shows the grant and the shared terminal.
    Join {
        /// The hc-share://… invite the host gave you (a secret).
        invite: String,
    },
    /// Publish the host pointer on a share (presence only, never input
    /// to the program). Not publishing is the opt-out; --clear removes it.
    Pointer {
        /// The share id, or an unambiguous prefix.
        id: String,
        /// Cell column.
        x: Option<i64>,
        /// Cell row.
        y: Option<i64>,
        /// Ping (click) instead of move.
        #[arg(long)]
        ping: bool,
        /// Highlight range end as x,y.
        #[arg(long)]
        to: Option<String>,
        /// Clear the host pointer.
        #[arg(long)]
        clear: bool,
    },
    /// Create a 4-digit pairing code for a live share: bound to the
    /// share, guest source IP, mode and 5 minutes, one-time. Prints
    /// the code once; the guest exchanges it for a normal token.
    Pairing {
        /// The share id, or an unambiguous prefix.
        id: String,
        /// Label for the minted guest token.
        #[arg(long, default_value = "guest")]
        label: String,
        /// view or pointer (default: the share's mode, never above it).
        #[arg(long)]
        mode: Option<String>,
        /// Guest source IP the code is bound to (LAN). Omit to bind
        /// the local endpoint only.
        #[arg(long)]
        source_ip: Option<String>,
    },
    /// Cancel a live pairing code. The share stays up.
    PairingRevoke {
        /// The pairing id, or an unambiguous prefix.
        pairing: String,
    },
    /// Pair with a 4-digit code: exchange it (LAN invite, fingerprint
    /// verified first, or local endpoint) for a guest token and join.
    Pair {
        /// The hc-share-pair://… invite (no secret) — or, with
        /// --endpoint/--pairing for a local share, the code itself.
        invite: String,
        /// The 4-digit code the host gave you (a secret, one-time).
        /// Omit only in the --endpoint form, where it comes first.
        code: Option<String>,
        /// Local share endpoint socket (instead of a LAN invite).
        #[arg(long)]
        endpoint: Option<String>,
        /// Pairing id (with --endpoint).
        #[arg(long)]
        pairing: Option<String>,
    },
    /// Extend a live share's expiry (before it expires; expired is dead).
    Extend {
        /// The share id, or an unambiguous prefix.
        id: String,
        /// How much longer: 15m, 1h, 8h, 7d, or plain seconds.
        #[arg(long, default_value = "1h")]
        by: String,
    },
}

#[derive(Args)]
pub(super) struct ShareCreateArgs {
    /// The terminal to share (t7 or a name).
    pub terminal: String,
    /// view (default) or pointer.
    #[arg(long, default_value = "view")]
    pub mode: String,
    /// How long the share lives: 15m, 1h (default), 8h, 7d, or plain
    /// seconds. "until-stopped" is no expiry, an explicit choice.
    #[arg(long, default_value = "1h")]
    pub ttl: String,
    /// Label for the guest token, named in audit.
    #[arg(long, default_value = "guest")]
    pub label: String,
    /// Also open a LAN TLS listener and print a one-time invite + QR.
    /// Same LAN/VLAN/VPN only; no NAT traversal.
    #[arg(long)]
    pub lan: bool,
    /// Interface IP for the LAN listener (default: a private LAN IPv4
    /// address of this host; never 0.0.0.0).
    #[arg(long)]
    pub bind: Option<String>,
}

/// "15m" / "1h" / "8h" / "7d" / plain seconds / "until-stopped" (0).
fn duration_seconds(text: &str) -> Result<u64, RpcError> {
    if text == "until-stopped" {
        return Ok(0);
    }
    let (digits, mult) = match text.chars().last() {
        Some('s') => (&text[..text.len() - 1], 1),
        Some('m') => (&text[..text.len() - 1], 60),
        Some('h') => (&text[..text.len() - 1], 3600),
        Some('d') => (&text[..text.len() - 1], 86_400),
        _ => (text, 1),
    };
    digits
        .parse::<u64>()
        .map(|n| n.saturating_mul(mult))
        .map_err(|_| RpcError::new("usage", format!("bad duration {text:?}"), "use 15m, 1h, 8h, 7d, or seconds"))
}

fn remaining(share: &Value) -> String {
    match share["remaining_ms"].as_u64() {
        None => "until stopped".into(),
        Some(ms) => {
            let secs = ms / 1000;
            if secs >= 3600 {
                format!("{}h{}m left", secs / 3600, (secs % 3600) / 60)
            } else if secs >= 60 {
                format!("{}m left", secs / 60)
            } else {
                format!("{secs}s left")
            }
        }
    }
}

fn describe_share(share: &Value) -> String {
    let guests: Vec<String> = share["guests"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|g| format!("{}({})", g["label"].as_str().unwrap_or("?"), g["id"].as_str().unwrap_or("?")))
        .collect();
    let lan = match share["lan"]["addr"].as_str() {
        Some(addr) => format!("  lan {addr}"),
        None => String::new(),
    };
    let pairings: Vec<String> = share["pairings"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            format!(
                "{}:{}@{}",
                p["label"].as_str().unwrap_or("?"),
                p["id"].as_str().unwrap_or("?"),
                p["source_ip"].as_str().unwrap_or("local")
            )
        })
        .collect();
    format!(
        "{}  one {}  {}  {}  endpoint {}{}  guests {}{}",
        share["id"].as_str().unwrap_or("?"),
        share["terminal"].as_str().unwrap_or("?"),
        share["mode"].as_str().unwrap_or("?"),
        remaining(share),
        share["endpoint"].as_str().unwrap_or("?"),
        lan,
        if guests.is_empty() { "-".into() } else { guests.join(",") },
        if pairings.is_empty() { String::new() } else { format!("  pairings {}", pairings.join(",")) }
    )
}

pub(super) fn share(action: ShareCmd, call: impl Fn(&str, Value) -> Result<Value, RpcError>) -> Result<Out, RpcError> {
    Ok(match action {
        ShareCmd::Create(args) => {
            let r = call(
                "share.create",
                json!({
                    "terminal": args.terminal,
                    "mode": args.mode,
                    "ttl_seconds": duration_seconds(&args.ttl)?,
                    "label": args.label,
                    "lan": args.lan,
                    "bind": args.bind,
                }),
            )?;
            let mut human = format!(
                "{}\ntoken for {} (shown once): {}",
                describe_share(&r["share"]),
                r["label"].as_str().unwrap_or("guest"),
                r["token"].as_str().unwrap_or("?")
            );
            if let Some(invite) = r["invite"].as_str() {
                human.push_str(&format!(
                    "\ninvite for {} (secret, shown once; same LAN/VLAN/VPN only): {invite}",
                    r["label"].as_str().unwrap_or("guest")
                ));
                if let Some(qr) = render_qr(invite) {
                    human.push('\n');
                    human.push_str(&qr.text);
                }
            }
            Out { json: r, human }
        }
        ShareCmd::Ls => {
            let r = call("share.list", json!({}))?;
            let rows: Vec<String> = r["shares"].as_array().into_iter().flatten().map(describe_share).collect();
            Out { json: r, human: if rows.is_empty() { "no shares".into() } else { rows.join("\n") } }
        }
        ShareCmd::Revoke { id } => {
            let r = call("share.revoke", json!({"id": id}))?;
            let human = format!("revoked {}", describe_share(&r["revoked"]));
            Out { json: r, human }
        }
        ShareCmd::Join { invite } => {
            // Client-side only: no local core is involved. The token is
            // sent inside TLS, after the invite fingerprint verifies.
            let parsed = crate::share_lan::parse_invite(&invite)?;
            let joined = crate::share_lan::join(&parsed)?;
            let grant = &joined.hello["share"];
            let rows: Vec<String> = joined.terminals["terminals"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|t| {
                    format!(
                        "{}  {}  {}",
                        t["address"].as_str().unwrap_or("?"),
                        t["state"].as_str().unwrap_or("?"),
                        t["title"].as_str().unwrap_or("")
                    )
                })
                .collect();
            let human = format!(
                "joined share {} ({} mode, terminal {})\n{}",
                grant["id"].as_str().unwrap_or("?"),
                grant["mode"].as_str().unwrap_or("?"),
                grant["terminal"].as_str().unwrap_or("?"),
                if rows.is_empty() { "no terminals visible".into() } else { rows.join("\n") }
            );
            Out { json: json!({"hello": joined.hello, "terminals": joined.terminals}), human }
        }
        ShareCmd::Pointer { id, x, y, ping, to, clear } => {
            let (kind, x2, y2) = if clear {
                ("clear", None, None)
            } else if let Some(to) = &to {
                let (a, b) = to
                    .split_once(',')
                    .ok_or_else(|| RpcError::new("usage", format!("bad --to {to:?}"), "use --to x,y"))?;
                let parse = |v: &str| {
                    v.parse::<i64>().map_err(|_| RpcError::new("usage", format!("bad --to {to:?}"), "use --to x,y"))
                };
                ("highlight", Some(parse(a)?), Some(parse(b)?))
            } else if ping {
                ("ping", None, None)
            } else {
                ("move", None, None)
            };
            if !clear && (x.is_none() || y.is_none()) {
                return Err(RpcError::new("usage", "share pointer needs x and y", "hc share pointer <id> <x> <y>"));
            }
            let r = call("share.pointer", json!({"share": id, "kind": kind, "x": x, "y": y, "x2": x2, "y2": y2}))?;
            let human = format!(
                "pointer {} on share {} at {},{}{}",
                r["kind"].as_str().unwrap_or("?"),
                r["share"].as_str().unwrap_or("?"),
                r["x"],
                r["y"],
                if r["emitted"] == false { " (coalesced)" } else { "" }
            );
            Out { json: r, human }
        }
        ShareCmd::Pairing { id, label, mode, source_ip } => {
            let r = call(
                "share.pairing_create",
                json!({"share": id, "label": label, "mode": mode, "source_ip": source_ip}),
            )?;
            let pairing = &r["pairing"];
            let mut human = format!(
                "pairing code for {} (shown once, 5 minutes, one-time): {}\nbound to share {} mode {} source {}",
                pairing["label"].as_str().unwrap_or("guest"),
                r["code"].as_str().unwrap_or("????"),
                pairing["share"].as_str().unwrap_or("?"),
                pairing["mode"].as_str().unwrap_or("?"),
                pairing["source_ip"].as_str().unwrap_or("local endpoint"),
            );
            if let Some(invite) = r["invite"].as_str() {
                human.push_str(&format!(
                    "\npairing invite (no secret; send the code separately): {invite}\nguest: hc share pair '<invite>' <code>"
                ));
            } else {
                human.push_str(&format!(
                    "\nguest: hc share pair --endpoint {} --pairing {} <code>",
                    r["endpoint"].as_str().unwrap_or("?"),
                    pairing["id"].as_str().unwrap_or("?")
                ));
            }
            Out { json: r, human }
        }
        ShareCmd::PairingRevoke { pairing } => {
            let r = call("share.pairing_revoke", json!({"pairing": pairing}))?;
            let human = format!("pairing {} cancelled", r["revoked"]["id"].as_str().unwrap_or("?"));
            Out { json: r, human }
        }
        ShareCmd::Pair { invite, code, endpoint, pairing } => {
            // Client-side only: fingerprint verified before the code
            // is sent (LAN); the code alone joins nothing.
            let paired = match (endpoint, pairing, code) {
                (None, None, Some(code)) => {
                    let parsed = crate::share_lan::parse_pairing_invite(&invite)?;
                    crate::share_lan::pair_lan(&parsed, &code)?
                }
                (Some(endpoint), Some(pairing), None) => {
                    crate::share_lan::pair_local(std::path::Path::new(&endpoint), &pairing, &invite)?
                }
                _ => {
                    return Err(RpcError::new(
                        "usage",
                        "pair needs a pairing invite, or --endpoint with --pairing",
                        "hc share pair '<hc-share-pair://…>' <code>",
                    ));
                }
            };
            let grant = &paired.joined.hello["share"];
            let rows: Vec<String> = paired.joined.terminals["terminals"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|t| {
                    format!(
                        "{}  {}  {}",
                        t["address"].as_str().unwrap_or("?"),
                        t["state"].as_str().unwrap_or("?"),
                        t["title"].as_str().unwrap_or("")
                    )
                })
                .collect();
            let human = format!(
                "paired and joined share {} ({} mode, terminal {})\ntoken (shown once): {}\n{}",
                grant["id"].as_str().unwrap_or("?"),
                grant["mode"].as_str().unwrap_or("?"),
                grant["terminal"].as_str().unwrap_or("?"),
                paired.token,
                if rows.is_empty() { "no terminals visible".into() } else { rows.join("\n") }
            );
            Out {
                json: json!({"token": paired.token, "hello": paired.joined.hello, "terminals": paired.joined.terminals}),
                human,
            }
        }
        ShareCmd::Extend { id, by } => {
            let r = call("share.extend", json!({"id": id, "by_seconds": duration_seconds(&by)?}))?;
            let human = describe_share(&r["share"]);
            Out { json: r, human }
        }
    })
}
