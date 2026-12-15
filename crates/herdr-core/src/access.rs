//! Common access seam shared by Tailscale peer access and (later)
//! scoped sharing: primitives, not policies. Listener/WhoIs/allowlist
//! and pairing policy stay in `tailscale`; share policy stays out.
//! Most-restrictive-wins: a principal only gets what its variant
//! allows, and reserved variants allow nothing until implemented.

use crate::tailscale::Identity;
use serde_json::Value;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};

/// Who is calling. `Local` is the same-account socket (today's trust).
/// `ShareGuest`/`MachinePeer` are reserved for the sharing slice
/// (single-pane grant over Tailscale = Slice C on A/B): not
/// implemented, authorize denies them everything.
#[derive(Debug, Clone)]
pub enum Principal {
    Local,
    TailscalePeer {
        peer: SocketAddr,
        identity: Identity,
        via: String,
    },
    #[allow(dead_code)]
    ShareGuest {
        scope: ShareScope,
        mode: ShareMode,
        expiry: Option<u64>,
        token_id: String,
        whois: Option<Identity>,
    },
    #[allow(dead_code)]
    MachinePeer {
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)]
pub enum ShareScope {
    OnePane(String),
    AllPanes,
}

#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)]
pub enum ShareMode {
    View,
    Pointer,
    Control,
}

/// Pairing codes and share tokens are distinct secrets with distinct
/// stores/params; never interchangeable. Both design-only here:
/// generation/hash-only storage/constant-time compare/expiry/
/// single-use/rate-limit land with the slice that implements each.
/// Debug is redacted: audit logs must never contain a secret.
#[allow(dead_code)]
pub struct PairingCode(String);
#[allow(dead_code)]
pub struct ShareToken(String);
impl std::fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingCode(<redacted>)")
    }
}
impl std::fmt::Debug for ShareToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShareToken(<redacted>)")
    }
}

/// Per-method authorization, per-pane capable via `params`.
/// v1 TailscalePeer: full access to THIS core minus admin/lifecycle
/// and minus routing onwards (transitive reach). Roles/grants later.
pub fn authorize(principal: &Principal, method: &str, _params: &Value, routed: bool) -> Result<(), String> {
    match principal {
        Principal::Local => Ok(()),
        Principal::TailscalePeer { .. } => {
            if routed {
                return Err("a tailscale line can only reach this core".into());
            }
            let denied = method == "server.stop"
                || method == "server.restart"
                || method.starts_with("network.")
                || (method.starts_with("machine.") && method != "machine.exec" && method != "machine.list");
            if denied {
                return Err(format!("{method} is unavailable over a tailscale line"));
            }
            Ok(())
        }
        Principal::ShareGuest { .. } | Principal::MachinePeer { .. } => {
            Err(format!("{method} is unavailable: this principal is not implemented yet"))
        }
    }
}

/// Live-connection cut registry, keyed by identity + grant, for
/// later expiry/revoke. Slice A checks it at dispatch; nothing cuts
/// yet (allowlist edits apply at core restart, no hot reload), so
/// removal today = restart, stated plainly in docs.
#[derive(Default)]
pub struct CutRegistry {
    cut: Mutex<HashMap<String, ()>>,
}

impl CutRegistry {
    pub fn key(identity: &Identity, grant: Option<&str>) -> String {
        format!("{} grant={}", identity.describe(), grant.unwrap_or("-"))
    }
    pub fn cut(&self, key: &str) {
        self.cut.lock().unwrap_or_else(|p| p.into_inner()).insert(key.to_string(), ());
    }
    pub fn is_cut(&self, key: &str) -> bool {
        self.cut.lock().unwrap_or_else(|p| p.into_inner()).contains_key(key)
    }
}

pub fn cut_registry() -> &'static CutRegistry {
    static REGISTRY: OnceLock<CutRegistry> = OnceLock::new();
    REGISTRY.get_or_init(CutRegistry::default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn authorize_most_restrictive_wins() {
        let peer = Principal::TailscalePeer {
            peer: "100.64.0.2:1".parse().unwrap(),
            identity: Identity::default(),
            via: "user a@example.com".into(),
        };
        for ok in ["hello", "terminal.list", "terminal.send", "machine.exec", "machine.list", "events.subscribe"] {
            assert!(authorize(&peer, ok, &json!({}), false).is_ok(), "{ok}");
            assert!(authorize(&Principal::Local, ok, &json!({}), false).is_ok(), "{ok}");
        }
        for no in ["server.stop", "server.restart", "network.reload", "machine.add", "machine.rm"] {
            assert!(authorize(&peer, no, &json!({}), false).is_err(), "{no}");
        }
        assert!(authorize(&peer, "terminal.list", &json!({}), true).is_err(), "routed denied");
        let guest = Principal::ShareGuest {
            scope: ShareScope::OnePane("t1".into()),
            mode: ShareMode::View,
            expiry: None,
            token_id: "reserved".into(),
            whois: None,
        };
        assert!(authorize(&guest, "terminal.list", &json!({}), false).is_err(), "reserved denies all");
    }

    #[test]
    fn cut_registry_and_secret_redaction() {
        let r = CutRegistry::default();
        let id = Identity { user: Some("a@example.com".into()), ..Default::default() };
        let key = CutRegistry::key(&id, None);
        assert!(!r.is_cut(&key));
        r.cut(&key);
        assert!(r.is_cut(&key));
        assert!(!format!("{:?}", PairingCode("secret".into())).contains("secret"));
        assert!(!format!("{:?}", ShareToken("secret".into())).contains("secret"));
    }
}
