//! Access primitives shared by every front door that can reach core
//! dispatch: who a connection is (`Principal`), what a scoped grant covers
//! (`Scope`, `Mode`, `Grant`), the one default-deny `authorize` seam, and
//! the secret primitives underneath the capability types.
//!
//! Policies stay with their features: sharing owns its endpoint facade,
//! scope filtering and CLI; the tailnet route owns its listener, WhoIs
//! and allowlist. (The tailnet slice landed first and created this seam;
//! sharing extends it — no parallel `authorize()`.) This module is the common seam both extend — there is
//! no parallel `authorize()` per feature. Most-restrictive wins: a scoped
//! principal never gains a method or terminal its grant does not cover.
//!
//! Secret primitives are shared, parameters are not. `ShareToken` carries
//! at least 256 bits, so a fast hash at rest is fine. `PairingCode` is a low-entropy human code: it needs
//! minutes-scale expiry, single use, strict rate-limit/lockout and an
//! in-memory verifier, never a persisted fast hash of a small space. The
//! two are incompatible newtypes with distinct stores, so a secret from
//! one front door can never be presented at the other. Audit events name
//! the guest/endpoint/identity, never the secret.

use crate::rpc::RpcError;
use crate::tailscale::Identity;
use crate::terminals::Terminal;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};

/// The whole guest surface. Everything else is denied, including share
/// management, machines, files, exec and every terminal mutation.
pub const GUEST_METHODS: &[&str] = &[
    "hello",
    "terminal.list",
    "terminal.get",
    "terminal.read",
    "terminal.attach",
    "events.subscribe",
    // Presence only, and only for pointer-mode guests: the handler
    // denies view guests. Never program input.
    "share.pointer",
];

/// History a guest may ask for in one read or attach, however much it asks.
pub const HISTORY_CAP: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    View,
    /// Presence (cursor/ping/highlight) on top of view. A view guest
    /// can never send presence; pointer is never program input.
    Pointer,
}

impl Mode {
    pub fn parse(s: &str) -> Result<Mode, RpcError> {
        match s {
            "view" => Ok(Mode::View),
            "pointer" => Ok(Mode::Pointer),
            other => Err(RpcError::invalid_params(format!("mode must be view or pointer, not {other:?}"))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::View => "view",
            Mode::Pointer => "pointer",
        }
    }
}

/// What a grant covers. Scope-one binds to the terminal's identity (its id
/// and creation time), not just its address: terminal ids are never reused
/// on a core, and if that terminal exits the share ends instead of silently
/// retargeting whatever later holds its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    One { terminal: u32, address: String, created_ms: u64 },
    // Later: All — every session terminal, as a wider scope on this same
    // principal. Deliberately not implemented in v1 (single pane only).
}

impl Scope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Scope::One { .. } => "one",
        }
    }

    pub fn terminal_address(&self) -> Option<&str> {
        match self {
            Scope::One { address, .. } => Some(address),
        }
    }

    /// Whether this terminal may be listed, read or attached by the guest.
    /// Live terminals only: a finished shared terminal ends the share, and
    /// finished history is not part of a share.
    pub fn includes(&self, t: &Terminal) -> bool {
        if !t.is_live() {
            return false;
        }
        match self {
            Scope::One { terminal, created_ms, .. } => t.id() == *terminal && t.created_ms == *created_ms,
        }
    }

    /// Whether a list/events record (a terminal as JSON) is in scope.
    pub fn includes_record(&self, record: &serde_json::Value) -> bool {
        if record["state"] != "live" {
            return false;
        }
        match self {
            Scope::One { address, created_ms, .. } => {
                record["address"] == address.as_str() && record["created_ms"].as_u64() == Some(*created_ms)
            }
        }
    }

    /// Whether an event about `record` may reach the guest. Lifecycle kinds
    /// are included so the guest learns the shared terminal ended or came
    /// back; labels, turns, docs and machine events never are.
    pub fn includes_event(&self, kind: &str, record: &serde_json::Value) -> bool {
        if !matches!(kind, "created" | "finished" | "lost" | "restarted" | "status" | "title" | "size") {
            return false;
        }
        match self {
            Scope::One { address, created_ms, .. } => {
                record["address"] == address.as_str() && record["created_ms"].as_u64() == Some(*created_ms)
            }
        }
    }
}

/// The grant a scoped principal carries, whichever front door issued it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub share_id: String,
    /// The per-guest token that authenticated this connection. A token is
    /// always mandatory; a machine-peer identity, when bound later, is an
    /// additional check, never a substitute for the token.
    pub token_id: String,
    pub label: String,
    pub scope: Scope,
    pub mode: Mode,
    /// Wall-clock expiry for display; `None` is an explicit host choice of
    /// "until stopped", never a default. Enforcement uses the share's
    /// monotonic deadline, not this clock.
    pub expires_ms: Option<u64>,
    /// Tailnet WhoIs identity, when a later route binds one. Additional
    /// binding only: the token stays mandatory.
    pub whois: Option<String>,
}

/// Who a connection is, for authorization. `Local` is the main endpoint's
/// full access; scoped principals share the one allowlist below.
/// Most-restrictive-wins: a principal only gets what its variant allows,
/// and reserved variants allow nothing until implemented.
#[derive(Clone, Debug)]
pub enum Principal {
    Local,
    /// A machine calling back to the parent terminal that started its work.
    /// Already gated to that parent and to send/get/read/wait before
    /// dispatch; named so it is never mistaken for local full access.
    Callback,
    /// An allowlisted tailnet peer: full access to THIS core minus
    /// admin/lifecycle and minus routing onwards. Grants later.
    TailscalePeer {
        peer: SocketAddr,
        identity: Identity,
        via: String,
    },
    /// A share guest: mandatory token authenticated, grant bound to
    /// {endpoint, scope, mode, expiry}; observe-only allowlist.
    ShareGuest {
        grant: Grant,
    },
    /// Reserved: a known machine peer granted a scope/mode/ttl, enforced
    /// by this same allowlist. Not constructed yet; denied everything.
    #[allow(dead_code)]
    MachinePeer {
        name: String,
    },
    /// An unauthenticated connection on a share endpoint presenting a
    /// pairing code. The code alone grants nothing: the only method is
    /// the one-time exchange for a normal guest token; attach, list and
    /// pointer all stay denied until hello with that token.
    Pairing {
        share_id: String,
    },
    /// An unauthenticated connection on a generic pairing-session
    /// endpoint. It may call exactly `pairing.exchange` then
    /// `pairing.confirm` on that session; everything else — terminal
    /// list/attach/read, share methods, token hello — is denied, and
    /// no token is ever minted for it.
    PairingSession {
        pairing_id: String,
    },
    /// A connection on a hosted opaque log's endpoint, not yet
    /// authenticated: the member token is presented per call and
    /// checked against that one log. It may call exactly
    /// `log.append` and `log.read`; management, terminal, pane,
    /// layout and core methods are all denied.
    HostedLog {
        log_id: String,
    },
}

impl Principal {
    pub fn grant(&self) -> Option<&Grant> {
        match self {
            Principal::ShareGuest { grant } => Some(grant),
            _ => None,
        }
    }

    pub fn is_guest(&self) -> bool {
        self.grant().is_some()
    }

    /// Default-deny method allowlist for scoped principals.
    pub fn authorize_method(&self, method: &str) -> Result<(), RpcError> {
        authorize(self, method, &Value::Null, false).map_err(|_| denied(method))
    }

    /// Whether this principal may see/read/attach `terminal`.
    pub fn authorize_terminal(&self, terminal: &Terminal) -> Result<(), RpcError> {
        match self.grant() {
            None => Ok(()),
            Some(grant) if grant.scope.includes(terminal) => Ok(()),
            Some(_) => Err(RpcError::new(
                "denied",
                "that terminal is not part of this share",
                "terminal.list shows what this share covers",
            )),
        }
    }
}

pub fn denied(method: &str) -> RpcError {
    RpcError::new("denied", format!("{method} is not available on a share endpoint"), "this share is observe-only")
}

/// Hash of a presented secret, for hash-only storage. Only suitable for
/// high-entropy secrets (`ShareToken`); see the module note on
/// `PairingCode`.
pub fn hash_secret(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

/// Constant-time equality for secret hashes.
pub fn secret_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A guest capability token: 256-bit, base64url, prefixed so a leaked
/// string is recognisable. Shown once at issue; core stores only its hash.
/// Bound by the share store to {endpoint, scope, mode, expiry} — the type
/// alone grants nothing outside that binding.
pub struct ShareToken(String);

impl std::fmt::Debug for ShareToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShareToken(<redacted>)")
    }
}

impl ShareToken {
    pub fn generate() -> ShareToken {
        use base64::Engine;
        let hex = format!("{}{}", crate::platform::random_hex(), crate::platform::random_hex());
        let bytes: Vec<u8> =
            (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        ShareToken(format!("hcs_{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn hash(&self) -> [u8; 32] {
        hash_secret(&self.0)
    }
}

/// A hosted-log member token: 256-bit, base64url, prefixed so a
/// leaked string is recognisable. Shown once at issue; core stores
/// only its hash. Bound by the log store to one member of one log —
/// it is not a `ShareToken` and cannot join a share, and a share
/// token cannot append to or read a log.
pub struct LogToken(String);

impl std::fmt::Debug for LogToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LogToken(<redacted>)")
    }
}

impl LogToken {
    pub fn generate() -> LogToken {
        use base64::Engine;
        let hex = format!("{}{}", crate::platform::random_hex(), crate::platform::random_hex());
        let bytes: Vec<u8> =
            (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        LogToken(format!("hcl_{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn hash(&self) -> [u8; 32] {
        hash_secret(&self.0)
    }
}

/// A short human pairing code (4 digits): a low-entropy bootstrap that
/// exchanges, once, for a normal `ShareToken` under strict binding
/// (share, source IP, mode, 5-minute expiry, 5 wrong attempts). It is
/// not a `ShareToken`: it cannot attach, list or point, a share token
/// cannot pair, and the code alone grants nothing. Only a salted
/// verifier is kept, in memory only, compared in constant time; the
/// code is never logged or listed.
pub struct PairingCode(String);

impl std::fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingCode(<redacted>)")
    }
}

impl PairingCode {
    /// Uniform over 0000-9999 (rejection sampling, no modulo bias).
    pub fn generate() -> PairingCode {
        loop {
            let hex = crate::platform::random_hex();
            let n = u32::from_str_radix(&hex[..8], 16).unwrap();
            if n < 4_294_960_000 {
                return PairingCode(format!("{:04}", n % 10_000));
            }
        }
    }

    /// Exactly 4 ASCII digits; anything else is not a pairing code
    /// (in particular a share token presented here is refused).
    pub fn parse(text: &str) -> Option<PairingCode> {
        (text.len() == 4 && text.bytes().all(|b| b.is_ascii_digit())).then(|| PairingCode(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Salted verifier bound to one share: the same digits on another
    /// share verify differently, and the small code space is never
    /// stored as a bare fast hash.
    pub fn verifier(&self, salt: &[u8; 32], share_id: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(salt);
        hasher.update(share_id.as_bytes());
        hasher.update(self.0.as_bytes());
        hasher.finalize().into()
    }
}

/// Fresh per-pairing salt for the verifier above.
pub fn pairing_salt() -> [u8; 32] {
    hash_secret(&crate::platform::random_hex())
}

/// Per-method authorization, per-pane capable via `params` (the share
/// scope check itself is on the resolved terminal identity).
/// TailscalePeer: full access to THIS core minus admin/lifecycle/share
/// management and minus routing onwards (transitive reach).
/// ShareGuest: the guest allowlist only, never routed.
pub fn authorize(principal: &Principal, method: &str, _params: &Value, routed: bool) -> Result<(), String> {
    match principal {
        Principal::Local => Ok(()),
        Principal::Callback => {
            if matches!(method, "terminal.send" | "terminal.get" | "terminal.read" | "terminal.wait") {
                Ok(())
            } else {
                Err(format!("{method} is unavailable to a machine callback"))
            }
        }
        Principal::TailscalePeer { .. } => {
            if routed {
                return Err("a tailscale line can only reach this core".into());
            }
            let denied = method == "server.stop"
                || method == "server.restart"
                || method.starts_with("network.")
                || method.starts_with("share.")
                || method.starts_with("pairing.")
                || method.starts_with("log.")
                || (method.starts_with("machine.") && method != "machine.exec" && method != "machine.list");
            if denied {
                return Err(format!("{method} is unavailable over a tailscale line"));
            }
            Ok(())
        }
        Principal::ShareGuest { .. } => {
            if routed {
                return Err("a share guest can only reach the shared terminal".into());
            }
            if GUEST_METHODS.contains(&method) {
                Ok(())
            } else {
                Err(format!("{method} is not available on a share endpoint"))
            }
        }
        Principal::MachinePeer { .. } => Err(format!("{method} is unavailable: this principal is not implemented yet")),
        Principal::Pairing { .. } => {
            if !routed && method == "share.pairing_exchange" {
                Ok(())
            } else {
                Err(format!("{method} needs a guest token; a pairing code only exchanges for one"))
            }
        }
        Principal::PairingSession { .. } => {
            if !routed && matches!(method, "pairing.exchange" | "pairing.confirm") {
                Ok(())
            } else {
                Err(format!("{method} is not available on a pairing endpoint; it only exchanges blobs"))
            }
        }
        Principal::HostedLog { .. } => {
            if !routed && matches!(method, "log.append" | "log.read") {
                Ok(())
            } else {
                Err(format!("{method} is not available on a hosted log endpoint; it only appends and reads"))
            }
        }
    }
}

/// Live-connection cut registry, keyed by identity + grant, for
/// expiry/revoke. Dispatch checks it; share guests are cut through the
/// share endpoint's connection registry in `server`.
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
        for no in ["server.stop", "server.restart", "network.reload", "machine.add", "machine.rm", "share.create"] {
            assert!(authorize(&peer, no, &json!({}), false).is_err(), "{no}");
        }
        assert!(authorize(&peer, "terminal.list", &json!({}), true).is_err(), "routed denied");
        let guest = Principal::ShareGuest {
            grant: Grant {
                share_id: "s1".into(),
                token_id: "t1".into(),
                label: "alice".into(),
                scope: Scope::One { terminal: 1, address: "t1".into(), created_ms: 100 },
                mode: Mode::View,
                expires_ms: None,
                whois: None,
            },
        };
        for ok in GUEST_METHODS {
            assert!(authorize(&guest, ok, &json!({}), false).is_ok(), "{ok}");
        }
        for no in ["terminal.send", "terminal.run", "share.create", "machine.exec", "server.stop"] {
            assert!(authorize(&guest, no, &json!({}), false).is_err(), "{no}");
        }
        // A pairing code alone: exchange only, never attach/list/pointer.
        let pairing = Principal::Pairing { share_id: "s1".into() };
        assert!(authorize(&pairing, "share.pairing_exchange", &json!({}), false).is_ok());
        for no in ["hello", "terminal.list", "terminal.attach", "terminal.read", "events.subscribe", "share.pointer"] {
            assert!(authorize(&pairing, no, &json!({}), false).is_err(), "{no}");
        }
        assert!(authorize(&pairing, "share.pairing_exchange", &json!({}), true).is_err(), "never routed");
        // A pairing session: exchange + confirm only, nothing else, and
        // share pairing cannot cross into it (or it into share pairing).
        let session = Principal::PairingSession { pairing_id: "p1".into() };
        for ok in ["pairing.exchange", "pairing.confirm"] {
            assert!(authorize(&session, ok, &json!({}), false).is_ok(), "{ok}");
            assert!(authorize(&session, ok, &json!({}), true).is_err(), "{ok} never routed");
            assert!(authorize(&pairing, ok, &json!({}), false).is_err(), "share pairing cannot {ok}");
            assert!(authorize(&guest, ok, &json!({}), false).is_err(), "guest cannot {ok}");
        }
        for no in [
            "hello",
            "terminal.list",
            "terminal.get",
            "terminal.attach",
            "terminal.read",
            "events.subscribe",
            "share.pointer",
            "share.create",
            "share.pairing_exchange",
            "pairing.create",
            "pairing.status",
            "pairing.revoke",
            "machine.exec",
            "server.stop",
        ] {
            assert!(authorize(&session, no, &json!({}), false).is_err(), "{no}");
        }
        assert!(authorize(&peer, "pairing.create", &json!({}), false).is_err(), "pairing management is local only");
        // A hosted log endpoint: append + read only, never routed,
        // and no other principal crosses into it.
        let log = Principal::HostedLog { log_id: "l1".into() };
        for ok in ["log.append", "log.read"] {
            assert!(authorize(&log, ok, &json!({}), false).is_ok(), "{ok}");
            assert!(authorize(&log, ok, &json!({}), true).is_err(), "{ok} never routed");
            assert!(authorize(&guest, ok, &json!({}), false).is_err(), "guest cannot {ok}");
            assert!(authorize(&session, ok, &json!({}), false).is_err(), "pairing cannot {ok}");
            assert!(authorize(&peer, ok, &json!({}), false).is_err(), "tailscale cannot {ok}");
        }
        for no in [
            "hello",
            "terminal.list",
            "terminal.attach",
            "terminal.send",
            "events.subscribe",
            "share.create",
            "pairing.create",
            "log.create",
            "log.status",
            "log.delete",
            "log.member_issue",
            "log.member_revoke",
            "machine.exec",
            "server.stop",
        ] {
            assert!(authorize(&log, no, &json!({}), false).is_err(), "{no}");
        }
        assert!(authorize(&peer, "log.create", &json!({}), false).is_err(), "log management is local only");
        assert!(PairingCode::parse("0123").is_some());
        assert!(PairingCode::parse("hcs_token").is_none(), "a token is not a code");
        assert!(PairingCode::parse("123").is_none() && PairingCode::parse("12345").is_none());
        assert!(authorize(&guest, "terminal.list", &json!({}), true).is_err(), "guest never routed");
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
