//! Scoped shares: a share is a new endpoint whose principal may only observe
//! one terminal, never control anything. (All-scope is a later, wider
//! scope on the same principal; it is not implemented here.)
//!
//! One enforcement core serves every front door. A connection's principal is
//! `Local` (full access, the main endpoint as it always was), `ShareToken`
//! (this slice: a guest who authenticated to a share endpoint with the
//! share's capability token), and later a machine-peer grant, where a known
//! peer identity carries the same `Grant`. The allowlist, the terminal
//! check and the list/events filtering below are shared by all of them;
//! there is no second system.
//!
//! Shares live in memory only: a core restart ends every share, and a
//! leftover endpoint socket file never resurrects one.
//!
//! Many shares may run at once — different panes to different people, or
//! the same pane to several guests — each fully isolated: its own id,
//! endpoint, token, mode, expiry and audit label, and an independent
//! lifecycle. Pointer presence is scoped per share the same way:
//! guests of two shares of the same pane do not see each other's
//! pointer; only the host sees every share's presence. Pointer is
//! presence only (move/ping/highlight in cell coordinates), relayed
//! as events; it is never forwarded to the program as mouse input. There is
//! no concurrent-share cap in v1; each guest connection is one observer
//! stream, and any future cap must fail with an explicit error.

use crate::access::{PairingCode, ShareToken, hash_secret, pairing_salt, secret_eq};
use crate::rpc::RpcError;
use crate::terminals::Terminal;

pub use crate::access::{GUEST_METHODS, Grant, HISTORY_CAP, Mode, Principal, Scope, denied};

/// Hello feature name for share endpoints.
pub const FEATURE: &str = "share";

/// Hello feature name for pointer presence on a share.
pub const POINTER_FEATURE: &str = "share-pointer";

/// Hello feature name for 4-digit pairing-code exchange on a share.
pub const PAIRING_FEATURE: &str = "share-pairing";

/// A pairing code lives at most this long, one-time, then it is dead.
pub const PAIRING_TTL_SECONDS: u64 = 300;
/// Wrong codes from the bound source that invalidate a pairing code.
pub const PAIRING_MAX_WRONG: u8 = 5;
/// Failed pairing exchanges allowed in a minute, across all shares,
/// before further exchanges are refused for a while (on top of the
/// per-code wrong-attempt limit).
const PAIRING_FAILURES_PER_MINUTE: usize = 20;

/// Move events closer than this from one guest are coalesced (the
/// stored position still updates; subscribers hear at most ~30/s).
const MOVE_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_millis(33);
/// Ping/highlight events closer than this from one guest are dropped.
const PING_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
/// Presence older than this is stale and leaves snapshots.
const PRESENCE_FRESH: std::time::Duration = std::time::Duration::from_secs(15);

/// Deterministic presence colours, picked by share+guest identity so a
/// guest keeps its colour across reconnects with the same token.
const PRESENCE_COLORS: &[&str] = &["red", "orange", "yellow", "green", "teal", "blue", "purple", "pink"];

pub fn presence_color(share_id: &str, token_id: &str) -> &'static str {
    let hash = hash_secret(&format!("{share_id}:{token_id}"));
    PRESENCE_COLORS[hash[0] as usize % PRESENCE_COLORS.len()]
}

/// One participant's pointer presence on one share. Cell coordinates in
/// the shared terminal's grid, already clamped to it.
#[derive(Clone, Debug)]
pub struct Presence {
    pub share_id: String,
    /// Shared terminal address at publish time (the share may already
    /// be gone when the final clear is emitted).
    pub terminal: String,
    /// Guest token id, or "host" for the host's own pointer.
    pub token_id: String,
    pub label: String,
    pub host: bool,
    pub color: &'static str,
    /// "move" | "ping" | "highlight" | "clear".
    pub kind: String,
    pub x: u16,
    pub y: u16,
    /// Highlight range end, when kind is "highlight".
    pub x2: Option<u16>,
    pub y2: Option<u16>,
    updated: std::time::Instant,
}

impl Presence {
    pub fn fresh(&self) -> bool {
        self.updated.elapsed() < PRESENCE_FRESH
    }

    /// The event/snapshot shape subscribers see.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "share": self.share_id,
            "terminal": self.terminal,
            "guest": {"label": self.label, "color": self.color, "host": self.host},
            "kind": self.kind,
            "x": self.x,
            "y": self.y,
            "x2": self.x2,
            "y2": self.y2,
        })
    }
}

/// Failed token attempts allowed in a minute, across all share endpoints,
/// before further attempts are refused for a while.
const AUTH_FAILURES_PER_MINUTE: usize = 20;

/// One guest's token under a share endpoint. The host issues a token per
/// guest (labelled), so one guest can be revoked or expire without killing
/// the share or the other guests, and the audit log names who joined.
/// Only the token's hash is kept, never the token.
#[derive(Clone, Debug)]
pub struct GuestToken {
    pub id: String,
    pub label: String,
    token_hash: [u8; 32],
    /// Never above the share's mode: a view token cannot become pointer.
    pub mode: Mode,
    pub created_ms: u64,
    /// Its own expiry, if any; the token dies at whichever comes first,
    /// its own or the share's.
    pub expires_ms: Option<u64>,
    deadline: Option<std::time::Instant>,
    pub joins: u64,
}

impl GuestToken {
    pub fn expired(&self) -> bool {
        self.deadline.is_some_and(|d| std::time::Instant::now() >= d)
    }

    pub fn remaining_ms(&self) -> Option<u64> {
        self.deadline.map(|d| d.saturating_duration_since(std::time::Instant::now()).as_millis() as u64)
    }
}

/// One live share endpoint with its guest tokens.
#[derive(Clone, Debug)]
pub struct Share {
    pub id: String,
    pub scope: Scope,
    pub mode: Mode,
    pub created_ms: u64,
    pub expires_ms: Option<u64>,
    /// Monotonic expiry deadline: the one expiry function every front door
    /// (endpoint, token, later machine-peer grant) is judged by.
    deadline: Option<std::time::Instant>,
    pub guests: Vec<GuestToken>,
    pub joins: u64,
}

impl Share {
    fn grant(&self, guest: &GuestToken) -> Grant {
        // The guest's effective expiry is whichever deadline comes first.
        let expires_ms = match (self.expires_ms, guest.expires_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Grant {
            share_id: self.id.clone(),
            token_id: guest.id.clone(),
            label: guest.label.clone(),
            scope: self.scope.clone(),
            mode: guest.mode,
            expires_ms,
            whois: None,
        }
    }

    pub fn expired(&self) -> bool {
        self.deadline.is_some_and(|d| std::time::Instant::now() >= d)
    }

    /// Milliseconds until expiry, for host/guest countdowns. `None` when
    /// the host explicitly chose "until stopped".
    pub fn remaining_ms(&self) -> Option<u64> {
        self.deadline.map(|d| d.saturating_duration_since(std::time::Instant::now()).as_millis() as u64)
    }
}

/// One live pairing code: a 4-digit bootstrap bound to one share, one
/// source (a LAN source IP, or `None` = the local endpoint only), one
/// mode (never above the share's) and a 5-minute expiry. One-time: a
/// successful exchange mints a normal per-guest token and kills the
/// code; 5 wrong codes from the bound source kill it too. Only a
/// salted verifier is kept, in memory; the code is shown once to the
/// host, never logged or listed. Concurrent codes (same or different
/// shares) are isolated by pairing id.
#[derive(Clone, Debug)]
pub struct Pairing {
    pub id: String,
    pub share_id: String,
    pub label: String,
    pub mode: Mode,
    /// Bound source IP for LAN exchange; `None` binds to the local
    /// share endpoint (no IP), and LAN sources are then denied.
    pub source_ip: Option<std::net::IpAddr>,
    salt: [u8; 32],
    verifier: [u8; 32],
    pub created_ms: u64,
    pub expires_ms: u64,
    deadline: std::time::Instant,
    pub wrong: u8,
    /// Own expiry for the minted guest token, if the host set one.
    guest_ttl_seconds: Option<u64>,
}

impl Pairing {
    pub fn expired(&self) -> bool {
        std::time::Instant::now() >= self.deadline
    }
    pub fn remaining_ms(&self) -> u64 {
        self.deadline.saturating_duration_since(std::time::Instant::now()).as_millis() as u64
    }
    pub fn attempts_left(&self) -> u8 {
        PAIRING_MAX_WRONG.saturating_sub(self.wrong)
    }
}

/// Every share on this core, plus the token-auth failure window.
#[derive(Default)]
pub struct Shares {
    shares: Vec<Share>,
    /// Every id ever issued on this core: endpoint ids are never reused,
    /// so a dead share's endpoint can never come back as another share.
    used_ids: std::collections::HashSet<String>,
    /// Why each dead share ended, so a cut guest hears the honest reason
    /// (expired vs revoked vs pane-exit) even after the sweep removed it.
    ended: std::collections::HashMap<String, &'static str>,
    auth_failures: std::collections::VecDeque<u64>,
    pairings: Vec<Pairing>,
    pairing_failures: std::collections::VecDeque<u64>,
    /// Live pointer presence, scoped per share (see module note).
    presence: Vec<Presence>,
    /// Last emitted pointer event per (share, guest), for flood control.
    pointer_emitted: std::collections::HashMap<(String, String), std::time::Instant>,
}

impl Shares {
    /// Creates a share plus its first guest token, returned once.
    /// `ttl_seconds: None` is "until stopped" — only ever an explicit host
    /// choice; the API and CLI default to one hour.
    pub fn create(
        &mut self,
        scope: Scope,
        mode: Mode,
        ttl_seconds: Option<u64>,
        label: &str,
        now_ms: u64,
    ) -> (Share, GuestToken, String) {
        let id = loop {
            let id = crate::platform::random_hex()[..12].to_string();
            if self.used_ids.insert(id.clone()) {
                break id;
            }
        };
        let mut share = Share {
            id,
            scope,
            mode,
            created_ms: now_ms,
            expires_ms: ttl_seconds.map(|ttl| now_ms.saturating_add(ttl.saturating_mul(1000))),
            deadline: ttl_seconds.map(|ttl| std::time::Instant::now() + std::time::Duration::from_secs(ttl)),
            guests: Vec::new(),
            joins: 0,
        };
        let (guest, token) = Self::issue(&mut share, label, mode, None, now_ms);
        self.shares.push(share.clone());
        (share, guest, token)
    }

    fn issue(
        share: &mut Share,
        label: &str,
        mode: Mode,
        ttl_seconds: Option<u64>,
        now_ms: u64,
    ) -> (GuestToken, String) {
        let token = ShareToken::generate();
        let guest = GuestToken {
            id: crate::platform::random_hex()[..12].to_string(),
            label: label.to_string(),
            token_hash: token.hash(),
            mode,
            created_ms: now_ms,
            expires_ms: ttl_seconds.map(|ttl| now_ms.saturating_add(ttl.saturating_mul(1000))),
            deadline: ttl_seconds.map(|ttl| std::time::Instant::now() + std::time::Duration::from_secs(ttl)),
            joins: 0,
        };
        share.guests.push(guest.clone());
        (guest, token.as_str().to_string())
    }

    /// Issues another guest token under a live share. The token is bound to
    /// this endpoint, scope and mode: it cannot be replayed on another
    /// share, and its mode cannot exceed the share's.
    pub fn token_create(
        &mut self,
        share_id: &str,
        label: &str,
        mode: Option<Mode>,
        ttl_seconds: Option<u64>,
        now_ms: u64,
    ) -> Result<(Share, GuestToken, String), RpcError> {
        let share = self
            .shares
            .iter_mut()
            .find(|s| s.id == share_id || s.id.starts_with(share_id))
            .ok_or_else(|| RpcError::new("not_found", format!("no share {share_id:?}"), "hc share ls"))?;
        if share.expired() {
            return Err(RpcError::new("denied", "this share has expired", "create a new share: hc share create"));
        }
        let mode = mode.unwrap_or(share.mode);
        if mode == Mode::Pointer && share.mode == Mode::View {
            return Err(RpcError::invalid_params("a view share cannot issue a pointer token"));
        }
        let (guest, token) = Self::issue(share, label, mode, ttl_seconds, now_ms);
        eprintln!("core: share {} guest token issued for {:?}", share.id, guest.label);
        Ok((share.clone(), guest, token))
    }

    /// Revokes one guest token; the share and other guests stay up. The
    /// caller cuts that guest's live connections.
    pub fn token_revoke(&mut self, share_id: &str, token_id: &str) -> Result<(Share, GuestToken), RpcError> {
        let share = self
            .shares
            .iter_mut()
            .find(|s| s.id == share_id || s.id.starts_with(share_id))
            .ok_or_else(|| RpcError::new("not_found", format!("no share {share_id:?}"), "hc share ls"))?;
        let matches: Vec<usize> = share
            .guests
            .iter()
            .enumerate()
            .filter(|(_, g)| g.id == token_id || g.id.starts_with(token_id) || g.label == token_id)
            .map(|(i, _)| i)
            .collect();
        match matches.as_slice() {
            [i] => {
                let guest = share.guests.remove(*i);
                eprintln!("core: share {} guest token revoked for {:?}", share.id, guest.label);
                Ok((share.clone(), guest))
            }
            [] => Err(RpcError::new("not_found", format!("no guest token {token_id:?} on this share"), "hc share ls")),
            _ => {
                Err(RpcError::invalid_params(format!("guest token {token_id:?} is ambiguous")).with_hint("hc share ls"))
            }
        }
    }

    /// Creates a pairing code for a live share, returned once. Bound to
    /// this share, `source_ip` (None = local endpoint only), `mode`
    /// (never above the share's) and a 5-minute expiry (shorter if the
    /// share itself expires sooner). The code is never stored, logged
    /// or listed — only its salted verifier, in memory.
    #[allow(clippy::too_many_arguments)]
    pub fn pairing_create(
        &mut self,
        share_id: &str,
        label: &str,
        mode: Option<Mode>,
        source_ip: Option<std::net::IpAddr>,
        guest_ttl_seconds: Option<u64>,
        ttl_seconds: Option<u64>,
        now_ms: u64,
    ) -> Result<(Share, Pairing, String), RpcError> {
        let share = self
            .shares
            .iter()
            .find(|s| s.id == share_id || s.id.starts_with(share_id))
            .cloned()
            .ok_or_else(|| RpcError::new("not_found", format!("no share {share_id:?}"), "hc share ls"))?;
        if share.expired() {
            return Err(RpcError::new("denied", "this share has expired", "create a new share: hc share create"));
        }
        let mode = mode.unwrap_or(share.mode);
        if mode == Mode::Pointer && share.mode == Mode::View {
            return Err(RpcError::invalid_params("a view share cannot pair a pointer guest"));
        }
        let ttl = ttl_seconds.unwrap_or(PAIRING_TTL_SECONDS);
        if ttl == 0 || ttl > PAIRING_TTL_SECONDS {
            return Err(RpcError::invalid_params("pairing ttl_seconds must be 1..=300"));
        }
        // Bound expiry: the code dies with the share at the latest.
        let mut expires_ms = now_ms.saturating_add(ttl.saturating_mul(1000));
        if let Some(share_expires) = share.expires_ms {
            expires_ms = expires_ms.min(share_expires);
        }
        let code = PairingCode::generate();
        let salt = pairing_salt();
        let pairing = Pairing {
            id: crate::platform::random_hex()[..12].to_string(),
            share_id: share.id.clone(),
            label: label.to_string(),
            mode,
            source_ip,
            salt,
            verifier: code.verifier(&salt, &share.id),
            created_ms: now_ms,
            expires_ms,
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(ttl),
            wrong: 0,
            guest_ttl_seconds,
        };
        eprintln!(
            "core: share {} pairing {} created for {:?} mode={} source={}",
            share.id,
            pairing.id,
            pairing.label,
            mode.as_str(),
            source_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "local".into())
        );
        self.pairings.push(pairing.clone());
        Ok((share, pairing, code.as_str().to_string()))
    }

    /// Live pairing codes on a share (metadata only, never the code).
    pub fn pairings_for(&self, share_id: &str) -> Vec<Pairing> {
        self.pairings.iter().filter(|p| p.share_id == share_id && !p.expired()).cloned().collect()
    }

    /// Cancels one pairing code (host). The share and guests stay up.
    pub fn pairing_revoke(&mut self, pairing_id: &str) -> Result<Pairing, RpcError> {
        let matches: Vec<usize> = self
            .pairings
            .iter()
            .enumerate()
            .filter(|(_, p)| p.id == pairing_id || p.id.starts_with(pairing_id))
            .map(|(i, _)| i)
            .collect();
        match matches.as_slice() {
            [i] => {
                let pairing = self.pairings.remove(*i);
                eprintln!("core: share {} pairing {} cancelled by host", pairing.share_id, pairing.id);
                Ok(pairing)
            }
            [] => Err(RpcError::new("not_found", format!("no pairing {pairing_id:?}"), "hc share ls")),
            _ => Err(RpcError::invalid_params(format!("pairing prefix {pairing_id:?} is ambiguous"))
                .with_hint("hc share ls")),
        }
    }

    /// Exchanges a pairing code for a normal per-guest token. Judged on
    /// the share endpoint the connection arrived on (`endpoint_share`)
    /// and its source (`source_ip`: LAN peer IP, None = local socket):
    /// cross-share, cross-IP, expired, used, revoked and 5-wrong codes
    /// are all denied, and a correct code from the wrong source is not
    /// consumed. Success is one-time and mints a token bound to the
    /// pairing's label/mode/guest expiry under that share.
    pub fn pairing_exchange(
        &mut self,
        endpoint_share: &str,
        pairing_id: &str,
        code_text: &str,
        source_ip: Option<std::net::IpAddr>,
        now_ms: u64,
    ) -> Result<(Share, GuestToken, String), RpcError> {
        while self.pairing_failures.front().is_some_and(|at| now_ms.saturating_sub(*at) >= 60_000) {
            self.pairing_failures.pop_front();
        }
        if self.pairing_failures.len() >= PAIRING_FAILURES_PER_MINUTE {
            eprintln!("core: share {endpoint_share} pairing refused: too many failed exchanges");
            return Err(RpcError::new("denied", "too many failed pairing attempts", "wait a minute and retry"));
        }
        let denied = |shares: &mut Shares, why: &str| {
            shares.pairing_failures.push_back(now_ms);
            eprintln!("core: share {endpoint_share} pairing denied: {why}");
            RpcError::new("denied", "pairing code refused", "check the code, share and source with the host")
        };
        let Some(code) = PairingCode::parse(code_text) else {
            return Err(denied(self, "not a 4-digit code"));
        };
        let Some(at) = self.pairings.iter().position(|p| p.id == pairing_id) else {
            return Err(denied(self, "no such pairing (used, expired or cancelled)"));
        };
        let pairing = self.pairings[at].clone();
        if pairing.share_id != endpoint_share {
            return Err(denied(self, "cross-share pairing"));
        }
        if pairing.expired() {
            self.pairings.remove(at);
            return Err(denied(self, "pairing expired"));
        }
        if pairing.source_ip != source_ip {
            // Not consumed and no attempt burned: only the bound source
            // can spend this code's attempts.
            return Err(denied(self, "cross-source pairing"));
        }
        let presented = code.verifier(&pairing.salt, &pairing.share_id);
        if !secret_eq(&presented, &pairing.verifier) {
            let wrong = {
                let live = &mut self.pairings[at];
                live.wrong += 1;
                live.wrong
            };
            if wrong >= PAIRING_MAX_WRONG {
                self.pairings.remove(at);
                return Err(denied(self, "too many wrong codes; pairing invalidated"));
            }
            return Err(denied(self, "wrong code"));
        }
        // Correct, bound, live: one-time. The share must still be live;
        // revoke/expiry/pane-exit remove pairings with the share, and
        // this check closes the gap before the sweep.
        let Some(share_at) = self.shares.iter().position(|s| s.id == pairing.share_id) else {
            self.pairings.remove(at);
            return Err(denied(self, "share ended"));
        };
        if self.shares[share_at].expired() {
            self.pairings.remove(at);
            return Err(denied(self, "share expired"));
        }
        self.pairings.remove(at);
        let (guest, token) =
            Self::issue(&mut self.shares[share_at], &pairing.label, pairing.mode, pairing.guest_ttl_seconds, now_ms);
        let share = self.shares[share_at].clone();
        eprintln!(
            "core: share {} pairing {} exchanged; guest token issued for {:?} mode={}",
            share.id,
            pairing.id,
            guest.label,
            guest.mode.as_str()
        );
        Ok((share, guest, token))
    }

    /// Live shares without pruning (read-only peek for prefix lookup).
    pub fn list_peek(&self) -> Vec<Share> {
        self.shares.iter().filter(|s| !s.expired()).cloned().collect()
    }

    pub fn get(&self, id: &str) -> Option<&Share> {
        self.shares.iter().find(|s| s.id == id)
    }

    /// Live shares, expired ones pruned. Metadata only; never tokens.
    pub fn list(&mut self, now_ms: u64) -> Vec<Share> {
        let _ = now_ms;
        self.shares.retain(|s| !s.expired());
        for share in &mut self.shares {
            share.guests.retain(|g| !g.expired());
        }
        let live: std::collections::HashSet<&str> = self.shares.iter().map(|s| s.id.as_str()).collect();
        self.pairings.retain(|p| !p.expired() && live.contains(p.share_id.as_str()));
        self.shares.clone()
    }

    /// Authenticates a guest to share `id`'s endpoint. A token is always
    /// mandatory: the endpoint id is not the secret, and attempts are
    /// rate-limited with audit on failure (never the token itself).
    pub fn authenticate(&mut self, id: &str, token: &str, now_ms: u64) -> Result<Grant, RpcError> {
        while self.auth_failures.front().is_some_and(|at| now_ms.saturating_sub(*at) >= 60_000) {
            self.auth_failures.pop_front();
        }
        if self.auth_failures.len() >= AUTH_FAILURES_PER_MINUTE {
            eprintln!("core: share {id} auth refused: too many failed attempts");
            return Err(RpcError::new("denied", "too many failed share token attempts", "wait a minute and retry"));
        }
        let presented = hash_secret(token);
        let Some(share) = self.shares.iter_mut().find(|s| s.id == id) else {
            self.auth_failures.push_back(now_ms);
            eprintln!("core: share {id} auth denied: no such share");
            return Err(RpcError::new("denied", "bad share token", "check the token the host gave you"));
        };
        if share.expired() {
            eprintln!("core: share {} auth denied: share expired", share.id);
            return Err(RpcError::new("denied", "this share has expired", "ask the host for a new share"));
        }
        let found = share.guests.iter_mut().find(|g| secret_eq(&g.token_hash, &presented));
        match found {
            Some(guest) if !guest.expired() => {
                guest.joins += 1;
                share.joins += 1;
                eprintln!("core: share {} guest {:?} joined ({} joins)", share.id, guest.label, guest.joins);
                let guest = guest.clone();
                Ok(share.grant(&guest))
            }
            Some(guest) => {
                eprintln!("core: share {} auth denied: guest {:?} token expired", share.id, guest.label);
                Err(RpcError::new("denied", "this guest token has expired", "ask the host for a new token"))
            }
            None => {
                self.auth_failures.push_back(now_ms);
                eprintln!("core: share {id} auth denied: bad token");
                Err(RpcError::new("denied", "bad share token", "check the token the host gave you"))
            }
        }
    }

    /// Whether a grant is still good: the share and the guest token exist
    /// (not revoked), neither has expired, and a scope-one terminal is
    /// still that same live terminal. Checked on every guest call, so
    /// revoke/expiry/pane-exit deny the next call even before the endpoint
    /// sweep cuts streams. Reasons stay distinct for the guest and audit.
    pub fn validate(
        &self,
        grant: &Grant,
        now_ms: u64,
        terminal: impl Fn(u32) -> Option<Terminal>,
    ) -> Result<(), RpcError> {
        let _ = now_ms;
        let Some(share) = self.get(&grant.share_id) else {
            let message = match self.ended.get(&grant.share_id) {
                Some(&"share expired") => "this share has expired",
                Some(&"shared terminal ended") => "the shared terminal has ended; this share is over",
                _ => "this share was revoked by the host",
            };
            return Err(RpcError::new("denied", message, "ask the host for a new share"));
        };
        if share.expired() {
            return Err(RpcError::new("denied", "this share has expired", "ask the host for a new share"));
        }
        let Some(guest) = share.guests.iter().find(|g| g.id == grant.token_id) else {
            return Err(RpcError::new(
                "denied",
                "this guest token was revoked by the host",
                "ask the host for a new token",
            ));
        };
        if guest.expired() {
            return Err(RpcError::new("denied", "this guest token has expired", "ask the host for a new token"));
        }
        let Scope::One { terminal: id, created_ms, .. } = &share.scope;
        {
            let alive = terminal(*id).is_some_and(|t| t.is_live() && t.created_ms == *created_ms);
            if !alive {
                return Err(RpcError::new(
                    "denied",
                    "the shared terminal has ended; this share is over",
                    "ask the host for a new share",
                ));
            }
        }
        Ok(())
    }

    /// Extends a live share's expiry by `by_seconds`. Only before expiry:
    /// an expired endpoint, token and id are dead forever and are never
    /// resurrected — the host creates a new share instead. Guest tokens
    /// with their own earlier expiry keep it.
    pub fn extend(&mut self, id: &str, by_seconds: u64, now_ms: u64) -> Result<Share, RpcError> {
        let _ = now_ms;
        let share = self
            .shares
            .iter_mut()
            .find(|s| s.id == id || s.id.starts_with(id))
            .ok_or_else(|| RpcError::new("not_found", format!("no share {id:?}"), "hc share ls"))?;
        if share.expired() {
            return Err(RpcError::new(
                "denied",
                "this share has expired and cannot be extended",
                "create a new share: hc share create",
            ));
        }
        let (Some(deadline), Some(expires_ms)) = (share.deadline, share.expires_ms) else {
            return Err(RpcError::invalid_params("this share runs until stopped; it has no expiry to extend"));
        };
        share.deadline = Some(deadline + std::time::Duration::from_secs(by_seconds));
        share.expires_ms = Some(expires_ms.saturating_add(by_seconds.saturating_mul(1000)));
        eprintln!("core: share {} extended by {by_seconds}s", share.id);
        Ok(share.clone())
    }

    /// Removes a share by id or unambiguous id prefix.
    pub fn revoke(&mut self, id: &str) -> Result<Share, RpcError> {
        let matches: Vec<usize> = self
            .shares
            .iter()
            .enumerate()
            .filter(|(_, s)| s.id == id || s.id.starts_with(id))
            .map(|(i, _)| i)
            .collect();
        match matches.as_slice() {
            [i] => {
                let share = self.shares.remove(*i);
                self.pairings.retain(|p| p.share_id != share.id);
                self.ended.insert(share.id.clone(), "share revoked");
                Ok(share)
            }
            [] => Err(RpcError::new("not_found", format!("no share {id:?}"), "hc share ls")),
            _ => Err(RpcError::invalid_params(format!("share prefix {id:?} is ambiguous")).with_hint("hc share ls")),
        }
    }

    pub fn remove(&mut self, id: &str) -> Option<Share> {
        self.pairings.retain(|p| p.share_id != id);
        self.shares.iter().position(|s| s.id == id).map(|i| self.shares.remove(i))
    }

    /// Records one pointer event and says whether subscribers should
    /// hear it now. Moves inside the coalesce window update the stored
    /// position without emitting; ping/highlight floods are dropped the
    /// same way. Coordinates are clamped to the pane grid. Presence
    /// never touches the program: this only stores and relays.
    #[allow(clippy::too_many_arguments)]
    pub fn pointer(
        &mut self,
        share_id: &str,
        terminal: &str,
        token_id: &str,
        label: &str,
        host: bool,
        kind: &str,
        x: i64,
        y: i64,
        x2: Option<i64>,
        y2: Option<i64>,
        cols: u16,
        rows: u16,
    ) -> Result<(Presence, bool), RpcError> {
        if !matches!(kind, "move" | "ping" | "highlight" | "clear") {
            return Err(RpcError::invalid_params(format!(
                "pointer kind must be move, ping, highlight or clear, not {kind:?}"
            )));
        }
        if cols == 0 || rows == 0 {
            return Err(RpcError::new("unavailable", "the shared terminal has no grid yet", ""));
        }
        let clamp = |v: i64, max: u16| v.clamp(0, i64::from(max - 1)) as u16;
        let mut presence = Presence {
            share_id: share_id.to_string(),
            terminal: terminal.to_string(),
            token_id: token_id.to_string(),
            label: label.to_string(),
            host,
            color: presence_color(share_id, token_id),
            kind: kind.to_string(),
            x: clamp(x, cols),
            y: clamp(y, rows),
            x2: x2.map(|v| clamp(v, cols)),
            y2: y2.map(|v| clamp(v, rows)),
            updated: std::time::Instant::now(),
        };
        if kind == "highlight" && (presence.x2.is_none() || presence.y2.is_none()) {
            return Err(RpcError::invalid_params("highlight needs x2 and y2 (the range end)"));
        }
        self.presence.retain(|p| !(p.share_id == share_id && p.token_id == token_id));
        if kind == "clear" {
            self.pointer_emitted.remove(&(share_id.to_string(), token_id.to_string()));
            return Ok((presence, true));
        }
        let key = (share_id.to_string(), token_id.to_string());
        let min = if kind == "move" { MOVE_MIN_INTERVAL } else { PING_MIN_INTERVAL };
        let emit = self.pointer_emitted.get(&key).is_none_or(|at| at.elapsed() >= min);
        if emit {
            self.pointer_emitted.insert(key, std::time::Instant::now());
        }
        presence.updated = std::time::Instant::now();
        self.presence.push(presence.clone());
        Ok((presence, emit))
    }

    /// Fresh presence on one share (its guests plus the host).
    pub fn presence_for(&self, share_id: &str) -> Vec<Presence> {
        self.presence.iter().filter(|p| p.share_id == share_id && p.fresh()).cloned().collect()
    }

    /// Fresh presence on every share: the host's view.
    pub fn all_presence(&self) -> Vec<Presence> {
        self.presence.iter().filter(|p| p.fresh()).cloned().collect()
    }

    /// Removes presence (share ended, or one guest cut) and returns it
    /// so the caller can emit a final clear to whoever was watching.
    pub fn take_presence(&mut self, share_id: &str, token_id: Option<&str>) -> Vec<Presence> {
        let (taken, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.presence)
            .into_iter()
            .partition(|p| p.share_id == share_id && token_id.is_none_or(|t| p.token_id == t));
        self.presence = kept;
        for p in &taken {
            self.pointer_emitted.remove(&(p.share_id.clone(), p.token_id.clone()));
        }
        taken
    }

    /// Shares that are over (expired, or their one terminal ended): removed
    /// and returned with the reason so the caller can close their endpoints
    /// and cut guests with an honest message.
    pub fn take_ended(
        &mut self,
        now_ms: u64,
        terminal: impl Fn(u32) -> Option<Terminal>,
    ) -> Vec<(Share, &'static str)> {
        let _ = now_ms;
        let mut ended = Vec::new();
        let mut kept = Vec::new();
        for share in std::mem::take(&mut self.shares) {
            let pane_gone = match &share.scope {
                Scope::One { terminal: id, created_ms, .. } => {
                    !terminal(*id).is_some_and(|t| t.is_live() && t.created_ms == *created_ms)
                }
            };
            if share.expired() {
                ended.push((share, "share expired"));
            } else if pane_gone {
                ended.push((share, "shared terminal ended"));
            } else {
                kept.push(share);
            }
        }
        self.shares = kept;
        for (share, reason) in &ended {
            self.pairings.retain(|p| p.share_id != share.id);
            self.ended.insert(share.id.clone(), reason);
        }
        ended
    }
}

/// Terminal record fields a guest may see. The full record carries argv,
/// cwd, labels, parent and foreground process details; a share guest gets
/// what an observer needs and no more.
const GUEST_FIELDS: &[&str] = &[
    "address",
    "name",
    "state",
    "cols",
    "rows",
    "title",
    "status",
    "status_ms",
    "created_ms",
    "finished_ms",
    "exit_code",
    "signal",
    "reason",
    "turn",
];

/// Strips a terminal record (as JSON) down to the guest field set.
pub fn scrub_record(record: &mut serde_json::Value) {
    if let Some(fields) = record.as_object_mut() {
        fields.retain(|k, _| GUEST_FIELDS.contains(&k.as_str()));
    }
}

/// The same scrubbing for a terminal record itself (get/attach results):
/// argv, cwd, labels, parent, pid, template and bookkeeping never reach a
/// share guest.
pub fn scrub_terminal(t: &mut Terminal) {
    t.labels.clear();
    t.argv.clear();
    t.cwd.clear();
    t.keep = false;
    t.last_cwd = None;
    t.restart_env.clear();
    t.pid = None;
    t.identity.clear();
    t.records.clear();
    t.parent = None;
    t.notify = false;
    t.die_with_parent = false;
    t.rm = false;
    t.scope = None;
    t.seen_ms = None;
    t.template = None;
    t.first_message = None;
    t.holder = None;
    t.submit = None;
    t.stop = None;
    t.foreground = None;
    t.afar.clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn terminal(id: u32, created_ms: u64, live: bool) -> Terminal {
        let mut reg = crate::terminals::Registry { next_id: id, ..Default::default() };
        let made = reg
            .create(
                crate::terminals::NewTerminal { argv: vec!["true".into()], cwd: "/".into(), ..Default::default() },
                created_ms,
            )
            .unwrap();
        let mut t = reg.terminals.remove(&made).unwrap();
        if !live {
            t.state = "finished".into();
        }
        t
    }

    fn one(id: u32, created_ms: u64) -> Scope {
        Scope::One { terminal: id, address: crate::terminals::address(id), created_ms }
    }

    #[test]
    fn guest_allowlist_is_default_deny() {
        let (mut shares, _) = (Shares::default(), ());
        let (share, _guest, token) = shares.create(one(3, 100), Mode::View, Some(3600), "alice", 1000);
        let grant = shares.authenticate(&share.id, &token, 1000).unwrap();
        let guest = Principal::ShareGuest { grant };
        for method in GUEST_METHODS {
            assert!(guest.authorize_method(method).is_ok(), "{method}");
        }
        for method in [
            "terminal.run",
            "terminal.send",
            "terminal.kill",
            "terminal.rm",
            "terminal.label",
            "terminal.keys",
            "terminal.interrupt",
            "terminal.wait",
            "terminal.put",
            "machine.exec",
            "machine.list",
            "machine.add",
            "file.read",
            "file.write",
            "doc.get",
            "doc.set",
            "share.create",
            "share.list",
            "share.revoke",
            "server.stop",
            "server.status",
            "network.status",
            "rpc.discover",
            "templates.list",
            "$/orphaned",
        ] {
            assert_eq!(guest.authorize_method(method).unwrap_err().kind, "denied", "{method}");
        }
        assert!(Principal::Local.authorize_method("terminal.kill").is_ok());
    }

    #[test]
    fn scope_one_binds_identity_not_name_or_address_alone() {
        let scope = one(3, 100);
        assert!(scope.includes(&terminal(3, 100, true)));
        assert!(!scope.includes(&terminal(3, 200, true)), "same address, another terminal");
        assert!(!scope.includes(&terminal(4, 100, true)), "another terminal");
        assert!(!scope.includes(&terminal(3, 100, false)), "finished ends it");
        let record = json!({"address": "t3", "state": "live", "created_ms": 100});
        assert!(scope.includes_record(&record));
        assert!(!scope.includes_record(&json!({"address": "t3", "state": "live", "created_ms": 200})));
        assert!(scope.includes_event("status", &record));
        assert!(scope.includes_event("finished", &json!({"address": "t3", "state": "finished", "created_ms": 100})));
        assert!(!scope.includes_event("labels", &record));
        assert!(!scope.includes_event("doc", &record));
    }

    #[test]
    fn token_auth_expiry_revoke_and_rate_limit() {
        let mut shares = Shares::default();
        let (share, _guest, token) = shares.create(one(3, 100), Mode::Pointer, Some(3600), "alice", 1000);
        assert!(token.starts_with("hcs_") && token.len() >= 47, "256-bit base64url token: {token}");
        assert_eq!(shares.authenticate(&share.id, "hcs_wrong", 1000).unwrap_err().kind, "denied");
        assert_eq!(shares.authenticate("nope", &token, 1000).unwrap_err().kind, "denied");
        let grant = shares.authenticate(&share.id, &token, 1000).unwrap();
        assert_eq!(grant.mode, Mode::Pointer);
        // Expiry (ttl 0 at the store layer): auth is refused and
        // extend-after-expiry is denied — dead forever, never resurrected.
        let (short, _sg, short_token) = shares.create(one(3, 100), Mode::View, Some(0), "short", 1000);
        assert!(shares.authenticate(&short.id, &short_token, 1000).is_err());
        assert_eq!(shares.extend(&short.id, 3600, 1000).unwrap_err().kind, "denied");
        assert!(shares.list(1000).iter().all(|s| s.id != short.id), "expired pruned from list");
        let _ = grant;
        // Revoke by prefix; the grant is denied on its next call.
        let (share2, _g2, token2) = shares.create(one(3, 100), Mode::View, Some(3600), "bob", 2000);
        let grant2 = shares.authenticate(&share2.id, &token2, 2000).unwrap();
        shares.revoke(&share2.id[..6]).unwrap();
        assert!(shares.validate(&grant2, 2000, |_| None).is_err());
        assert!(shares.authenticate(&share2.id, &token2, 2000).is_err());
        // Extend before expiry moves the deadline; no-expiry is explicit
        // and labelled by expires_ms/remaining_ms being None.
        let (share4, _, _) = shares.create(one(3, 100), Mode::View, Some(3600), "dan", 2000);
        let before = share4.remaining_ms().unwrap();
        let extended = shares.extend(&share4.id, 3600, 2000).unwrap();
        assert!(extended.remaining_ms().unwrap() > before + 3_500_000);
        let (forever, _, forever_token) = shares.create(one(3, 100), Mode::View, None, "erin", 2000);
        assert!(forever.expires_ms.is_none() && forever.remaining_ms().is_none() && !forever.expired());
        assert!(shares.extend(&forever.id, 60, 2000).is_err(), "until-stopped has nothing to extend");
        assert!(shares.authenticate(&forever.id, &forever_token, 2000).is_ok());
        // Rate limit: 20 failures in a minute refuse even the right token.
        let (share3, _g3, token3) = shares.create(one(3, 100), Mode::View, Some(3600), "carol", 3000);
        for _ in 0..AUTH_FAILURES_PER_MINUTE {
            let _ = shares.authenticate(&share3.id, "hcs_wrong", 3000);
        }
        assert!(shares.authenticate(&share3.id, &token3, 3000).is_err(), "rate limited");
        assert!(shares.authenticate(&share3.id, &token3, 63_001).is_ok(), "window passes");
    }

    #[test]
    fn per_guest_tokens_are_bound_and_independently_revocable() {
        let mut shares = Shares::default();
        let (a, alice, alice_token) = shares.create(one(3, 100), Mode::View, Some(3600), "alice", 1000);
        let (b, _bob, bob_token) = shares.create(one(4, 100), Mode::Pointer, Some(3600), "bob", 1000);
        // Token from share A is denied on share B, and vice versa.
        assert!(shares.authenticate(&b.id, &alice_token, 1000).is_err());
        assert!(shares.authenticate(&a.id, &bob_token, 1000).is_err());
        // A view share cannot issue a pointer token (no upgrade).
        assert!(shares.token_create(&a.id, "mallory", Some(Mode::Pointer), None, 1000).is_err());
        // Second guest on A with its own short expiry: dies while A lives.
        let (_a2, short, short_token) = shares.token_create(&a.id, "short", None, Some(0), 1000).unwrap();
        assert!(shares.authenticate(&a.id, &short_token, 1000).is_err(), "per-guest expiry");
        let _ = short;
        // Revoking alice leaves the share and other guests working.
        let (_a3, carol, carol_token) = shares.token_create(&a.id, "carol", None, None, 1000).unwrap();
        let alice_grant = shares.authenticate(&a.id, &alice_token, 1000).unwrap();
        shares.token_revoke(&a.id, &alice.id).unwrap();
        assert!(shares.validate(&alice_grant, 1000, |_| Some(terminal(3, 100, true))).is_err(), "revoked guest cut");
        assert!(shares.authenticate(&a.id, &alice_token, 1000).is_err());
        let carol_grant = shares.authenticate(&a.id, &carol_token, 1000).unwrap();
        assert_eq!(carol_grant.label, "carol");
        assert!(shares.validate(&carol_grant, 1000, |_| Some(terminal(3, 100, true))).is_ok(), "other guest stays");
        let _ = carol;
    }

    #[test]
    fn concurrent_shares_are_isolated_and_independent() {
        // Pane A -> person 1 (view, 1h), pane B -> person 2 (pointer,
        // 15m), and pane A again -> person 3: same-pane multi-share too.
        let mut shares = Shares::default();
        let (a, _, token_a) = shares.create(one(3, 100), Mode::View, Some(3600), "person1", 1000);
        let (b, _, token_b) = shares.create(one(4, 100), Mode::Pointer, Some(900), "person2", 1000);
        let (a2, _, token_a2) = shares.create(one(3, 100), Mode::Pointer, Some(900), "person3", 1000);
        assert_ne!(a.id, b.id);
        assert_ne!(a.id, a2.id);
        // Cross-share tokens never enter another share's endpoint.
        assert!(shares.authenticate(&b.id, &token_a, 1000).is_err());
        assert!(shares.authenticate(&a.id, &token_b, 1000).is_err());
        assert!(shares.authenticate(&a.id, &token_a2, 1000).is_err(), "same pane, different share");
        let grant_a = shares.authenticate(&a.id, &token_a, 1000).unwrap();
        let grant_b = shares.authenticate(&b.id, &token_b, 1000).unwrap();
        // Each guest's scope covers only its own pane.
        assert!(grant_a.scope.includes(&terminal(3, 100, true)));
        assert!(!grant_a.scope.includes(&terminal(4, 100, true)));
        assert!(grant_b.scope.includes(&terminal(4, 100, true)));
        assert!(!grant_b.scope.includes(&terminal(3, 100, true)));
        assert_eq!(grant_a.mode, Mode::View);
        assert_eq!(grant_b.mode, Mode::Pointer);
        // share.list shows all concurrent shares with pane/mode/remaining.
        let listed = shares.list(1000);
        assert_eq!(listed.len(), 3);
        // Revoking A cuts only A; B and A2 stay live and joinable.
        shares.revoke(&a.id).unwrap();
        assert!(shares.validate(&grant_a, 1000, |_| Some(terminal(3, 100, true))).is_err());
        assert!(shares.validate(&grant_b, 1000, |_| Some(terminal(4, 100, true))).is_ok());
        assert!(shares.authenticate(&b.id, &token_b, 1000).is_ok());
        assert!(shares.authenticate(&a2.id, &token_a2, 1000).is_ok());
        // Pane B ending ends only B's share.
        let ended = shares.take_ended(1000, |id| Some(terminal(id, 100, id != 4)));
        assert_eq!(ended.iter().map(|(s, _)| &s.id).collect::<Vec<_>>(), vec![&b.id]);
        assert_eq!(shares.list(1000).len(), 1, "same-pane second share survives");
    }

    #[test]
    fn ended_shares_are_taken_for_endpoint_close() {
        let mut shares = Shares::default();
        let (one_share, _, _) = shares.create(one(3, 100), Mode::View, Some(3600), "alice", 1000);
        let (other, _, _) = shares.create(one(4, 100), Mode::View, Some(3600), "bob", 1000);
        let live = |id: u32| Some(terminal(id, 100, true));
        assert!(shares.take_ended(2000, live).is_empty(), "both live");
        let ended = shares.take_ended(2000, |id| Some(terminal(id, 100, id != 3)));
        assert_eq!(
            ended.iter().map(|(s, _)| &s.id).collect::<Vec<_>>(),
            vec![&one_share.id],
            "pane exit ends only its share"
        );
        assert_eq!(ended[0].1, "shared terminal ended");
        assert_eq!(shares.list(2000).len(), 1, "other share survives");
        let _ = other;
        // Expiry (ttl 0 at the store layer) ends the share with its own
        // honest reason, distinct from pane exit.
        let (short, _, _) = shares.create(one(4, 100), Mode::View, Some(0), "carol", 2000);
        let ended = shares.take_ended(2000, live);
        assert_eq!(ended.iter().map(|(s, _)| &s.id).collect::<Vec<_>>(), vec![&short.id]);
        assert_eq!(ended[0].1, "share expired");
    }

    #[test]
    fn pointer_presence_scoped_clamped_and_flood_coalesced() {
        let mut shares = Shares::default();
        let (a, _, _) = shares.create(one(3, 100), Mode::Pointer, Some(3600), "alice", 1000);
        let (b, _, _) = shares.create(one(3, 100), Mode::Pointer, Some(3600), "bob", 1000);
        // Out-of-bounds clamps to the grid; colour is deterministic.
        let (p, emit) =
            shares.pointer(&a.id, "t3", "tok-a", "alice", false, "move", 999, -5, None, None, 80, 24).unwrap();
        assert!(emit && p.x == 79 && p.y == 0, "{p:?}");
        assert_eq!(p.color, presence_color(&a.id, "tok-a"));
        // Flood: immediate moves coalesce, position still updates.
        let mut emitted = 0;
        for i in 0..50 {
            let (_, emit) =
                shares.pointer(&a.id, "t3", "tok-a", "alice", false, "move", i, 1, None, None, 80, 24).unwrap();
            emitted += usize::from(emit);
        }
        assert!(emitted <= 2, "flood coalesced, emitted {emitted}");
        assert_eq!(shares.presence_for(&a.id)[0].x, 49, "latest position kept");
        // Same pane, other share: presence is scoped per share.
        shares.pointer(&b.id, "t3", "tok-b", "bob", false, "ping", 1, 1, None, None, 80, 24).unwrap();
        assert_eq!(shares.presence_for(&a.id).len(), 1);
        assert_eq!(shares.presence_for(&b.id)[0].label, "bob");
        assert_eq!(shares.all_presence().len(), 2, "host sees all");
        // Highlight needs its range end; bad kinds are refused.
        assert!(shares.pointer(&a.id, "t3", "tok-a", "alice", false, "highlight", 0, 0, None, None, 80, 24).is_err());
        assert!(shares.pointer(&a.id, "t3", "tok-a", "alice", false, "click", 0, 0, None, None, 80, 24).is_err());
        // Clear + take_presence (revoke/expiry path) empty the scope.
        shares.pointer(&a.id, "t3", "tok-a", "alice", false, "clear", 0, 0, None, None, 80, 24).unwrap();
        assert!(shares.presence_for(&a.id).is_empty());
        assert_eq!(shares.take_presence(&b.id, None).len(), 1);
        assert!(shares.all_presence().is_empty());
    }
    #[test]
    fn pairing_code_bound_one_time_and_attack_resistant() {
        use std::net::IpAddr;
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        let other_ip: IpAddr = "192.168.1.51".parse().unwrap();
        let mut shares = Shares::default();
        let (a, _, _) = shares.create(one(3, 100), Mode::Pointer, Some(3600), "host-a", 1000);
        let (b, _, _) = shares.create(one(4, 100), Mode::View, Some(3600), "host-b", 1000);
        // View share cannot pair pointer (no mode upgrade).
        assert!(shares.pairing_create(&b.id, "mallory", Some(Mode::Pointer), Some(ip), None, None, 1000).is_err());
        let (_, pairing, code) =
            shares.pairing_create(&a.id, "alice", Some(Mode::Pointer), Some(ip), None, None, 1000).unwrap();
        assert_eq!(code.len(), 4);
        assert!(code.bytes().all(|c| c.is_ascii_digit()));
        assert_eq!(pairing.expires_ms, 1000 + 300_000, "5-minute bound expiry");
        // Cross-share, cross-IP and local-source presentations denied;
        // the correct code is not consumed by the wrong source.
        assert!(shares.pairing_exchange(&b.id, &pairing.id, &code, Some(ip), 1000).is_err(), "cross-share");
        assert!(shares.pairing_exchange(&a.id, &pairing.id, &code, Some(other_ip), 1000).is_err(), "cross-IP");
        assert!(shares.pairing_exchange(&a.id, &pairing.id, &code, None, 1000).is_err(), "LAN code on local");
        // A share token is not a code; junk is not a code.
        assert!(shares.pairing_exchange(&a.id, &pairing.id, "hcs_whatever", Some(ip), 1000).is_err());
        // Success mints a normal per-guest token bound to label/mode.
        let (share, guest, token) = shares.pairing_exchange(&a.id, &pairing.id, &code, Some(ip), 1000).unwrap();
        assert_eq!(share.id, a.id);
        assert_eq!(guest.label, "alice");
        assert_eq!(guest.mode, Mode::Pointer);
        assert!(token.starts_with("hcs_") && token.len() >= 47);
        assert_eq!(shares.authenticate(&a.id, &token, 1000).unwrap().label, "alice");
        assert!(shares.authenticate(&b.id, &token, 1000).is_err(), "minted token bound to share");
        // Replay of the used code is denied.
        assert!(shares.pairing_exchange(&a.id, &pairing.id, &code, Some(ip), 1000).is_err(), "replay");
        // 5 wrong codes from the bound source invalidate; the 6th (even
        // correct) is denied. Cross-IP wrong codes burn no attempts.
        let (_, p2, code2) = shares.pairing_create(&a.id, "bob", None, Some(ip), None, None, 2000).unwrap();
        let wrong = if code2 == "0000" { "0001" } else { "0000" };
        for _ in 0..5 {
            assert!(shares.pairing_exchange(&a.id, &p2.id, wrong, Some(other_ip), 2000).is_err());
        }
        assert_eq!(shares.pairings_for(&a.id)[0].attempts_left(), 5, "cross-IP burns nothing");
        for _ in 0..5 {
            assert!(shares.pairing_exchange(&a.id, &p2.id, wrong, Some(ip), 2000).is_err());
        }
        assert!(shares.pairing_exchange(&a.id, &p2.id, &code2, Some(ip), 2000).is_err(), "invalidated");
        // Expired code (ttl forced short at the store layer) denied.
        assert!(shares.pairing_create(&a.id, "carol", None, Some(ip), None, Some(0), 3000).is_err(), "ttl 0 refused");
        let (_, p3, code3) = shares.pairing_create(&a.id, "carol", None, Some(ip), None, Some(1), 3000).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(shares.pairing_exchange(&a.id, &p3.id, &code3, Some(ip), 3000).is_err(), "expired code");
        // Revoke kills live codes; concurrent codes stay isolated.
        let (_, p4, code4) = shares.pairing_create(&a.id, "dan", None, None, None, None, 4000).unwrap();
        let (_, p5, code5) = shares.pairing_create(&b.id, "erin", None, None, None, None, 4000).unwrap();
        shares.revoke(&a.id).unwrap();
        assert!(shares.pairing_exchange(&a.id, &p4.id, &code4, None, 4000).is_err(), "revoked share kills code");
        let (_, guest5, _) = shares.pairing_exchange(&b.id, &p5.id, &code5, None, 4000).unwrap();
        assert_eq!(guest5.label, "erin", "concurrent other share unaffected");
        // Pairing cancel kills only that code.
        let (_, p6, code6) = shares.pairing_create(&b.id, "fred", None, None, None, None, 5000).unwrap();
        shares.pairing_revoke(&p6.id).unwrap();
        assert!(shares.pairing_exchange(&b.id, &p6.id, &code6, None, 5000).is_err(), "cancelled");
        // Rate limit: 20 failed exchanges in a minute refuse even a
        // correct code; the window passes.
        let (_, p7, code7) = shares.pairing_create(&b.id, "gina", None, None, None, None, 100_000).unwrap();
        for _ in 0..PAIRING_FAILURES_PER_MINUTE {
            let _ = shares.pairing_exchange(&b.id, "nope", "0000", None, 100_000);
        }
        assert!(shares.pairing_exchange(&b.id, &p7.id, &code7, None, 100_000).is_err(), "rate limited");
        assert!(shares.pairing_exchange(&b.id, &p7.id, &code7, None, 160_001).is_ok(), "window passes");
    }
}
