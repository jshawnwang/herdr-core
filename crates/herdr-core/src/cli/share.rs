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
    format!(
        "{}  one {}  {}  {}  endpoint {}  guests {}",
        share["id"].as_str().unwrap_or("?"),
        share["terminal"].as_str().unwrap_or("?"),
        share["mode"].as_str().unwrap_or("?"),
        remaining(share),
        share["endpoint"].as_str().unwrap_or("?"),
        if guests.is_empty() { "-".into() } else { guests.join(",") }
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
                }),
            )?;
            let human = format!(
                "{}\ntoken for {} (shown once): {}",
                describe_share(&r["share"]),
                r["label"].as_str().unwrap_or("guest"),
                r["token"].as_str().unwrap_or("?")
            );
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
        ShareCmd::Extend { id, by } => {
            let r = call("share.extend", json!({"id": id, "by_seconds": duration_seconds(&by)?}))?;
            let human = describe_share(&r["share"]);
            Out { json: r, human }
        }
    })
}
