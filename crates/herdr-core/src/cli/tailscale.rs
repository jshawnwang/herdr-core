//! `hc tailscale …`: opt-in tailnet listener admin (peer side).
//! Config edits only; restart the core to apply. See docs/tailscale.md.

use super::*;
use crate::tailscale::{Status, TailscaleConfig};

#[derive(Subcommand)]
pub(super) enum TailscaleCmd {
    /// Enable the listener: set [tailscale] bind + enabled, validated.
    Enable {
        /// This machine's tailnet IP (`tailscale ip -4`), optionally :port.
        #[arg(long)]
        bind: Option<String>,
        #[arg(long)]
        port: Option<u16>,
    },
    /// Show listener state: disabled, degraded + reason, or configured.
    Status,
    /// Allow a WhoIs identity dimension (or --remove it: revocation).
    Allow {
        /// user | device | tag | capability
        kind: String,
        value: String,
        #[arg(long)]
        remove: bool,
    },
    /// Pairing bootstrap (design only, not implemented).
    Pair,
}

fn load(paths: &Paths) -> Result<(String, TailscaleConfig), RpcError> {
    let text = match std::fs::read_to_string(&paths.config) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(RpcError::new("config", format!("{}: {e}", paths.config.display()), "fix the file")),
    };
    let cfg = crate::config::load(&paths.config)?.tailscale.unwrap_or_default();
    Ok((text, cfg))
}

fn save(paths: &Paths, text: &str, cfg: &TailscaleConfig) -> Result<(), RpcError> {
    if let Some(dir) = paths.config.parent() {
        std::fs::create_dir_all(dir).map_err(|e| RpcError::internal(e.to_string()))?;
    }
    crate::paths::write_atomic(&paths.config, crate::tailscale::edit_config_text(text, cfg).as_bytes())
        .map_err(|e| RpcError::internal(e.to_string()))
}

fn describe(cfg: &TailscaleConfig) -> (Value, String) {
    let (state, reason, addr, warnings) = match crate::tailscale::status(cfg) {
        Status::Disabled => ("disabled", None, None, Vec::new()),
        Status::Degraded(r) => ("degraded", Some(r), None, Vec::new()),
        Status::Configured(a, w) => ("configured", None, Some(a.to_string()), w),
    };
    let whois = cfg.whois_endpoint();
    let (whois_label, whois_present) = match &whois {
        Ok(crate::tailscale::WhoisEndpoint::Unix(p)) => (p.display().to_string(), json!(p.exists())),
        // No filesystem probe for vsock; presence is unknown until
        // a connection actually asks.
        Ok(e) => (e.label(), Value::Null),
        Err(_) => (cfg.whois_socket.clone().unwrap_or_default(), json!(false)),
    };
    let json = json!({
        "state": state, "reason": reason, "bind": addr, "port": cfg.port,
        // Config state only: a running core may or may not be
        // listening with this config yet.
        "listening": "unknown",
        "allow_users": cfg.allow_users, "allow_devices": cfg.allow_devices,
        "allow_tags": cfg.allow_tags, "allow_capabilities": cfg.allow_capabilities,
        "whois_socket": whois_label,
        "whois_socket_present": whois_present,
        "warnings": warnings,
        "apply": "restart the core to apply config changes",
    });
    let mut human = match state {
        "disabled" => "tailscale listener disabled (hc tailscale enable --bind <tailnet-ip>)".to_string(),
        "degraded" => format!("tailscale listener DOWN (degraded): {}", reason.as_deref().unwrap_or("")),
        _ => format!(
            "tailscale listener configured on {} (restart core to apply; status is config state, listening unknown)",
            addr.as_deref().unwrap_or("")
        ),
    };
    for w in &warnings {
        human.push_str(&format!("\n{w}"));
    }
    (json, human)
}

pub(super) fn tailscale(paths: &Paths, action: TailscaleCmd) -> Result<Out, RpcError> {
    let (text, mut cfg) = load(paths)?;
    match action {
        TailscaleCmd::Status => {
            let (json, human) = describe(&cfg);
            Ok(Out { json, human })
        }
        TailscaleCmd::Pair => Err(RpcError::new(
            "unavailable",
            "pairing is design-only: WhoIs allowlist is the auth; use `hc tailscale allow user <login>`",
            "see docs/tailscale.md",
        )),
        TailscaleCmd::Enable { bind, port } => {
            if let Some(bind) = bind {
                cfg.bind = Some(bind);
            }
            if let Some(port) = port {
                cfg.port = port;
            }
            cfg.enabled = true;
            // Bind safety first: a bad bind is never staged.
            if let Err(e) = cfg.listen_addr() {
                return Err(RpcError::new("config", e, "fix [tailscale] and retry; nothing was written"));
            }
            // Validate plainly at enable time; never write a config
            // that would only degrade at serve time. An empty
            // allowlist is the one staged step: enable writes it and
            // says degraded until `allow` adds someone.
            match cfg.check_serve() {
                Ok(_) => {}
                Err(e) if cfg.allowlist_is_empty() && e.contains("allowlist is empty") => {
                    save(paths, &text, &cfg)?;
                    return Ok(Out {
                        json: json!({"state": "degraded", "reason": e}),
                        human: format!("enabled in config, listener DOWN (degraded): {e}"),
                    });
                }
                Err(e) => return Err(RpcError::new("config", e, "fix [tailscale] and retry; nothing was written")),
            }
            save(paths, &text, &cfg)?;
            let (json, human) = describe(&cfg);
            Ok(Out { json, human: format!("{human}\nrestart the core to start listening") })
        }
        TailscaleCmd::Allow { kind, value, remove } => {
            let list = match kind.as_str() {
                "user" => &mut cfg.allow_users,
                "device" => &mut cfg.allow_devices,
                "tag" => &mut cfg.allow_tags,
                "capability" => &mut cfg.allow_capabilities,
                other => {
                    return Err(RpcError::new(
                        "usage",
                        format!("allow kind {other:?}: use user, device, tag or capability"),
                        "hc tailscale allow user <login>",
                    ));
                }
            };
            if remove {
                list.retain(|v| v != &value);
            } else if !list.contains(&value) {
                list.push(value.clone());
            }
            save(paths, &text, &cfg)?;
            let (json, human) = describe(&cfg);
            let verb = if remove { "removed" } else { "allowed" };
            Ok(Out { json, human: format!("{verb} {kind} {value}\n{human}") })
        }
    }
}
