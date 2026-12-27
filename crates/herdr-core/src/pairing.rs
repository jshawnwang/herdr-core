//! Generic pairing sessions: a short-lived endpoint that exchanges two
//! opaque blobs between a host and one guest under human consent, and
//! grants nothing else. A session is not a share: no scope, mode or
//! terminal, and no guest token is ever minted. Core never parses or
//! logs the blobs; it only caps their size and carries them.
//!
//! The handshake reuses share pairing's machinery and rules: a 4-digit
//! code with a salted in-memory verifier, bound to one session and one
//! source (a LAN source IP, or `None` = the local endpoint only),
//! 5-minute expiry, one-time, 5 wrong codes invalidate, failed
//! exchanges rate-limited, and over LAN the code is sent only inside
//! TLS after the invite fingerprint verifies.
//!
//! Two phases gate both sides. `exchange` (guest, code) returns the
//! host blob plus a one-time confirm token and parks the guest blob
//! where the host cannot see it. Only `confirm` (guest, after its
//! human accepts the host blob) releases the guest blob to the host
//! and closes the session. Decline (never confirm), expiry and host
//! revoke all mean the host receives nothing. Sessions live in memory
//! only; a core restart ends every one.

use crate::access::{PairingCode, hash_secret, pairing_salt, secret_eq};
use crate::rpc::RpcError;
use std::net::IpAddr;

/// Hello feature name for generic pairing sessions.
pub const FEATURE: &str = "pairing-session";

/// A pairing session lives at most this long, then it is dead.
pub const TTL_SECONDS: u64 = 300;
/// Wrong codes from the bound source that invalidate a session.
pub const MAX_WRONG: u8 = 5;
/// Failed exchanges/confirms allowed in a minute, across all sessions,
/// before further attempts are refused for a while.
const FAILURES_PER_MINUTE: usize = 20;
/// Largest blob either side may present. Core carries, never parses.
pub const BLOB_CAP: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    Exchanged,
    Confirmed,
    Expired,
    Revoked,
}

impl State {
    pub fn as_str(&self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Exchanged => "exchanged-unconfirmed",
            State::Confirmed => "confirmed",
            State::Expired => "expired",
            State::Revoked => "revoked",
        }
    }
    fn live(&self) -> bool {
        matches!(self, State::Pending | State::Exchanged)
    }
}

/// One pairing session. Blobs are opaque bytes; the guest blob is
/// released to the host only in `Confirmed`. The code and the confirm
/// token are never stored — only a salted verifier and a hash.
#[derive(Clone, Debug)]
pub struct Session {
    pub id: String,
    pub label: String,
    /// Bound source IP for LAN exchange; `None` binds to the local
    /// endpoint only, and LAN sources are then denied.
    pub source_ip: Option<IpAddr>,
    pub created_ms: u64,
    pub expires_ms: u64,
    deadline: std::time::Instant,
    pub state: State,
    pub wrong: u8,
    salt: [u8; 32],
    verifier: [u8; 32],
    host_blob: Vec<u8>,
    guest_blob: Option<Vec<u8>>,
    /// Where the guest actually exchanged from (LAN peer IP, or `None`
    /// for the local endpoint), reported to the host on confirm.
    pub guest_source: Option<IpAddr>,
    confirm_hash: Option<[u8; 32]>,
}

impl Session {
    pub fn expired(&self) -> bool {
        std::time::Instant::now() >= self.deadline
    }
    pub fn remaining_ms(&self) -> u64 {
        self.deadline.saturating_duration_since(std::time::Instant::now()).as_millis() as u64
    }
    pub fn attempts_left(&self) -> u8 {
        MAX_WRONG.saturating_sub(self.wrong)
    }
    /// The guest blob, host-visible only after confirm.
    pub fn released_guest_blob(&self) -> Option<&[u8]> {
        (self.state == State::Confirmed).then_some(self.guest_blob.as_deref()).flatten()
    }
    fn end(&mut self, state: State) {
        self.state = state;
        self.confirm_hash = None;
        if state != State::Confirmed {
            // Decline/expiry/revoke: the host receives nothing, and
            // nothing is kept to receive later.
            self.guest_blob = None;
            self.host_blob = Vec::new();
        }
    }
}

/// Every pairing session on this core, plus the failure window.
#[derive(Default)]
pub struct Sessions {
    sessions: Vec<Session>,
    used_ids: std::collections::HashSet<String>,
    failures: std::collections::VecDeque<u64>,
}

fn check_blob(blob: &[u8], whose: &str) -> Result<(), RpcError> {
    if blob.len() > BLOB_CAP {
        return Err(RpcError::invalid_params(format!("{whose} blob is {} bytes; the cap is {BLOB_CAP}", blob.len())));
    }
    Ok(())
}

impl Sessions {
    /// Creates a session and its 4-digit code, returned once. Bound to
    /// `source_ip` (`None` = local endpoint only) and a 5-minute expiry
    /// (shorter only). Only a salted verifier is kept, in memory.
    pub fn create(
        &mut self,
        label: &str,
        host_blob: Vec<u8>,
        source_ip: Option<IpAddr>,
        ttl_seconds: Option<u64>,
        now_ms: u64,
    ) -> Result<(Session, String), RpcError> {
        check_blob(&host_blob, "host")?;
        let ttl = ttl_seconds.unwrap_or(TTL_SECONDS);
        if ttl == 0 || ttl > TTL_SECONDS {
            return Err(RpcError::invalid_params("pairing ttl_seconds must be 1..=300"));
        }
        let id = loop {
            let id = crate::platform::random_hex()[..12].to_string();
            if self.used_ids.insert(id.clone()) {
                break id;
            }
        };
        let code = PairingCode::generate();
        let salt = pairing_salt();
        let session = Session {
            verifier: code.verifier(&salt, &id),
            id,
            label: label.to_string(),
            source_ip,
            created_ms: now_ms,
            expires_ms: now_ms.saturating_add(ttl.saturating_mul(1000)),
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(ttl),
            state: State::Pending,
            wrong: 0,
            salt,
            host_blob,
            guest_blob: None,
            guest_source: None,
            confirm_hash: None,
        };
        eprintln!(
            "core: pairing {} created for {:?} source={}",
            session.id,
            session.label,
            source_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "local".into())
        );
        self.sessions.push(session.clone());
        Ok((session, code.as_str().to_string()))
    }

    fn find(&mut self, id: &str) -> Option<usize> {
        self.sessions.iter().position(|s| s.id == id)
    }

    /// Host lookup by id or unambiguous prefix, with lazy expiry: a
    /// live session past its deadline is expired on first sight, and
    /// the caller tears its listener down.
    pub fn status(&mut self, id: &str) -> Result<Session, RpcError> {
        let matches: Vec<usize> = self
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| s.id == id || s.id.starts_with(id))
            .map(|(i, _)| i)
            .collect();
        match matches.as_slice() {
            [i] => {
                let session = &mut self.sessions[*i];
                if session.state.live() && session.expired() {
                    session.end(State::Expired);
                    eprintln!("core: pairing {} expired", session.id);
                }
                Ok(session.clone())
            }
            [] => Err(RpcError::new("not_found", format!("no pairing {id:?}"), "create one: hc pairing create")),
            _ => Err(RpcError::invalid_params(format!("pairing prefix {id:?} is ambiguous"))),
        }
    }

    /// Host revoke: a live session ends, its listener closes and the
    /// guest blob (if exchanged) is dropped unreleased.
    pub fn revoke(&mut self, id: &str) -> Result<Session, RpcError> {
        let session = self.status(id)?;
        if session.state == State::Confirmed {
            return Err(RpcError::new("denied", "this pairing already confirmed", "nothing left to revoke"));
        }
        let at = self.find(&session.id).expect("status found it");
        let session = &mut self.sessions[at];
        if session.state.live() {
            session.end(State::Revoked);
            eprintln!("core: pairing {} revoked by host", session.id);
        }
        Ok(session.clone())
    }

    fn rate_limited(&mut self, now_ms: u64) -> bool {
        while self.failures.front().is_some_and(|at| now_ms.saturating_sub(*at) >= 60_000) {
            self.failures.pop_front();
        }
        self.failures.len() >= FAILURES_PER_MINUTE
    }

    fn denied(&mut self, endpoint: &str, why: &str, now_ms: u64) -> RpcError {
        self.failures.push_back(now_ms);
        eprintln!("core: pairing {endpoint} denied: {why}");
        RpcError::new("denied", "pairing refused", "check the code, invite and source with the host")
    }

    /// Guest exchange on the session endpoint it arrived on
    /// (`endpoint_id`) from `source_ip` (LAN peer, `None` = local
    /// socket). Success consumes the code once, parks the guest blob
    /// unreleased, and returns the host blob plus a one-time,
    /// source-bound confirm token. Cross-session, cross-source,
    /// expired, used and 5-wrong codes are all denied; a correct code
    /// from the wrong source is not consumed and burns no attempt.
    /// No token for anything else is minted, ever.
    pub fn exchange(
        &mut self,
        endpoint_id: &str,
        pairing_id: &str,
        code_text: &str,
        guest_blob: Vec<u8>,
        source_ip: Option<IpAddr>,
        now_ms: u64,
    ) -> Result<(Vec<u8>, String), RpcError> {
        check_blob(&guest_blob, "guest")?;
        if self.rate_limited(now_ms) {
            eprintln!("core: pairing {endpoint_id} refused: too many failed attempts");
            return Err(RpcError::new("denied", "too many failed pairing attempts", "wait a minute and retry"));
        }
        let Some(code) = PairingCode::parse(code_text) else {
            return Err(self.denied(endpoint_id, "not a 4-digit code", now_ms));
        };
        if pairing_id != endpoint_id {
            return Err(self.denied(endpoint_id, "cross-session pairing", now_ms));
        }
        let Some(at) = self.find(pairing_id) else {
            return Err(self.denied(endpoint_id, "no such pairing", now_ms));
        };
        let session = self.sessions[at].clone();
        if session.state != State::Pending {
            return Err(self.denied(endpoint_id, "code already used or session ended", now_ms));
        }
        if session.expired() {
            self.sessions[at].end(State::Expired);
            return Err(self.denied(endpoint_id, "pairing expired", now_ms));
        }
        if session.source_ip != source_ip {
            return Err(self.denied(endpoint_id, "cross-source pairing", now_ms));
        }
        if !secret_eq(&code.verifier(&session.salt, &session.id), &session.verifier) {
            let live = &mut self.sessions[at];
            live.wrong += 1;
            if live.wrong >= MAX_WRONG {
                live.end(State::Revoked);
                return Err(self.denied(endpoint_id, "too many wrong codes; pairing invalidated", now_ms));
            }
            return Err(self.denied(endpoint_id, "wrong code", now_ms));
        }
        let confirm = confirm_token();
        let live = &mut self.sessions[at];
        live.state = State::Exchanged;
        live.guest_blob = Some(guest_blob);
        live.guest_source = source_ip;
        live.confirm_hash = Some(hash_secret(&confirm));
        eprintln!("core: pairing {} exchanged for {:?}; awaiting guest confirm", live.id, live.label);
        Ok((session.host_blob, confirm))
    }

    /// Guest confirm: the one-time token from exchange, from the same
    /// source, on the same session endpoint, before expiry. Success
    /// releases the guest blob to the host and ends the session; the
    /// caller tears the listener down. Replay and cross-source or
    /// cross-session confirms are denied.
    pub fn confirm(
        &mut self,
        endpoint_id: &str,
        pairing_id: &str,
        confirm_token: &str,
        source_ip: Option<IpAddr>,
        now_ms: u64,
    ) -> Result<Session, RpcError> {
        if self.rate_limited(now_ms) {
            eprintln!("core: pairing {endpoint_id} refused: too many failed attempts");
            return Err(RpcError::new("denied", "too many failed pairing attempts", "wait a minute and retry"));
        }
        if pairing_id != endpoint_id {
            return Err(self.denied(endpoint_id, "cross-session confirm", now_ms));
        }
        let Some(at) = self.find(pairing_id) else {
            return Err(self.denied(endpoint_id, "no such pairing", now_ms));
        };
        let session = self.sessions[at].clone();
        if session.state != State::Exchanged {
            return Err(self.denied(endpoint_id, "nothing to confirm (not exchanged, or already ended)", now_ms));
        }
        if session.expired() {
            self.sessions[at].end(State::Expired);
            return Err(self.denied(endpoint_id, "pairing expired before confirm", now_ms));
        }
        if session.guest_source != source_ip {
            return Err(self.denied(endpoint_id, "cross-source confirm", now_ms));
        }
        let presented = hash_secret(confirm_token);
        if !session.confirm_hash.is_some_and(|hash| secret_eq(&presented, &hash)) {
            return Err(self.denied(endpoint_id, "wrong confirm token", now_ms));
        }
        let live = &mut self.sessions[at];
        live.end(State::Confirmed);
        eprintln!("core: pairing {} confirmed for {:?}", live.id, live.label);
        Ok(live.clone())
    }

    /// Live sessions past their deadline, ended here; the caller
    /// closes their listeners. Confirmed/expired/revoked records stay
    /// for host status.
    pub fn take_expired(&mut self) -> Vec<String> {
        let mut ended = Vec::new();
        for session in &mut self.sessions {
            if session.state.live() && session.expired() {
                session.end(State::Expired);
                eprintln!("core: pairing {} expired", session.id);
                ended.push(session.id.clone());
            }
        }
        ended
    }

    /// Drops a session record entirely (create rollback when its
    /// endpoint cannot listen: no endpoint, no session).
    pub fn remove(&mut self, id: &str) {
        self.sessions.retain(|s| s.id != id);
    }
}

/// A confirm token: 256-bit, base64url, prefixed so a leaked string is
/// recognisable. Shown once at exchange; core stores only its hash.
/// It confirms one pairing and grants nothing else.
fn confirm_token() -> String {
    use base64::Engine;
    let hex = format!("{}{}", crate::platform::random_hex(), crate::platform::random_hex());
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    format!("hcp_{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    fn wrong_code(code: &str) -> String {
        if code == "0000" { "0001".into() } else { "0000".into() }
    }

    #[test]
    fn happy_path_releases_guest_blob_only_after_confirm() {
        let mut sessions = Sessions::default();
        let (s, code) = sessions.create("alice", b"host-blob".to_vec(), ip("192.168.1.50"), None, 1_000).unwrap();
        assert_eq!(sessions.status(&s.id).unwrap().state, State::Pending);
        let (host_blob, confirm) =
            sessions.exchange(&s.id, &s.id, &code, b"guest-blob".to_vec(), ip("192.168.1.50"), 1_001).unwrap();
        assert_eq!(host_blob, b"host-blob");
        assert!(confirm.starts_with("hcp_"));
        // Exchanged but unconfirmed: the host sees no guest blob.
        let status = sessions.status(&s.id).unwrap();
        assert_eq!(status.state, State::Exchanged);
        assert_eq!(status.released_guest_blob(), None);
        // Code replay is denied: one-time.
        assert!(sessions.exchange(&s.id, &s.id, &code, b"x".to_vec(), ip("192.168.1.50"), 1_002).is_err());
        let done = sessions.confirm(&s.id, &s.id, &confirm, ip("192.168.1.50"), 1_003).unwrap();
        assert_eq!(done.state, State::Confirmed);
        assert_eq!(done.released_guest_blob(), Some(b"guest-blob".as_slice()));
        assert_eq!(done.guest_source, ip("192.168.1.50"));
        // Confirm replay is denied, and revoke after confirm is refused.
        assert!(sessions.confirm(&s.id, &s.id, &confirm, ip("192.168.1.50"), 1_004).is_err());
        assert!(sessions.revoke(&s.id).is_err());
    }

    #[test]
    fn cross_session_cross_source_and_wrong_codes_are_denied() {
        let mut sessions = Sessions::default();
        let (a, code_a) = sessions.create("alice", b"a".to_vec(), ip("192.168.1.50"), None, 0).unwrap();
        let (b, _code_b) = sessions.create("bob", b"b".to_vec(), ip("192.168.1.51"), None, 0).unwrap();
        // Cross-session: a's code on b's endpoint, and naming a on b.
        assert!(sessions.exchange(&b.id, &b.id, &code_a, b"g".to_vec(), ip("192.168.1.51"), 1).is_err());
        assert!(sessions.exchange(&b.id, &a.id, &code_a, b"g".to_vec(), ip("192.168.1.50"), 2).is_err());
        // Cross-source: correct code, wrong IP — not consumed, no attempt burned.
        assert!(sessions.exchange(&a.id, &a.id, &code_a, b"g".to_vec(), ip("192.168.1.99"), 3).is_err());
        assert!(sessions.exchange(&a.id, &a.id, &code_a, b"g".to_vec(), None, 4).is_err(), "LAN code on local socket");
        assert_eq!(sessions.status(&a.id).unwrap().attempts_left(), MAX_WRONG);
        // A share token is not a code.
        assert!(sessions.exchange(&a.id, &a.id, "hcs_token", b"g".to_vec(), ip("192.168.1.50"), 5).is_err());
        // The bound source still succeeds after all that.
        let (_, confirm) = sessions.exchange(&a.id, &a.id, &code_a, b"g".to_vec(), ip("192.168.1.50"), 6).unwrap();
        // Cross-source and cross-session confirms are denied; wrong token too.
        assert!(sessions.confirm(&a.id, &a.id, &confirm, ip("192.168.1.99"), 7).is_err());
        assert!(sessions.confirm(&b.id, &a.id, &confirm, ip("192.168.1.50"), 8).is_err());
        assert!(sessions.confirm(&a.id, &a.id, "hcp_wrong", ip("192.168.1.50"), 9).is_err());
        assert_eq!(sessions.status(&a.id).unwrap().released_guest_blob(), None);
        assert!(sessions.confirm(&a.id, &a.id, &confirm, ip("192.168.1.50"), 10).is_ok());
    }

    #[test]
    fn five_wrong_codes_invalidate_and_revoke_drops_the_guest_blob() {
        let mut sessions = Sessions::default();
        let (s, code) = sessions.create("alice", b"h".to_vec(), None, None, 0).unwrap();
        for i in 0..MAX_WRONG {
            assert!(sessions.exchange(&s.id, &s.id, &wrong_code(&code), b"g".to_vec(), None, i as u64).is_err());
        }
        assert_eq!(sessions.status(&s.id).unwrap().state, State::Revoked);
        assert!(sessions.exchange(&s.id, &s.id, &code, b"g".to_vec(), None, 99).is_err(), "even the right code now");

        // Decline path: exchanged, then host revokes before confirm.
        let (s2, code2) = sessions.create("bob", b"h".to_vec(), None, None, 0).unwrap();
        let (_, confirm) = sessions.exchange(&s2.id, &s2.id, &code2, b"guest".to_vec(), None, 1).unwrap();
        let revoked = sessions.revoke(&s2.id).unwrap();
        assert_eq!(revoked.state, State::Revoked);
        assert_eq!(revoked.released_guest_blob(), None);
        assert!(sessions.confirm(&s2.id, &s2.id, &confirm, None, 2).is_err(), "confirm token dies with the session");
    }

    #[test]
    fn expiry_and_blob_cap_and_ttl_are_enforced() {
        let mut sessions = Sessions::default();
        assert!(sessions.create("alice", vec![0; BLOB_CAP + 1], None, None, 0).is_err(), "oversize host blob");
        assert!(sessions.create("alice", b"h".to_vec(), None, Some(301), 0).is_err(), "ttl above 300");
        assert!(sessions.create("alice", b"h".to_vec(), None, Some(0), 0).is_err(), "ttl zero");
        let (s, code) = sessions.create("alice", vec![7; BLOB_CAP], None, Some(1), 0).unwrap();
        assert!(sessions.exchange(&s.id, &s.id, &code, vec![0; BLOB_CAP + 1], None, 1).is_err(), "oversize guest blob");
        // Force the deadline past: expiry ends it, host gets nothing.
        sessions.sessions[0].deadline = std::time::Instant::now() - std::time::Duration::from_secs(1);
        assert_eq!(sessions.take_expired(), vec![s.id.clone()]);
        assert_eq!(sessions.status(&s.id).unwrap().state, State::Expired);
        assert!(sessions.exchange(&s.id, &s.id, &code, b"g".to_vec(), None, 2).is_err());
    }

    #[test]
    fn failure_rate_limit_refuses_further_attempts() {
        let mut sessions = Sessions::default();
        let (s, code) = sessions.create("alice", b"h".to_vec(), None, None, 0).unwrap();
        // Burn the window with cross-session attempts (no attempt spent
        // on the real session), then even the right code is refused.
        for i in 0..FAILURES_PER_MINUTE {
            assert!(sessions.exchange("other", "other", "1234", b"g".to_vec(), None, i as u64).is_err());
        }
        let err = sessions.exchange(&s.id, &s.id, &code, b"g".to_vec(), None, 100).unwrap_err();
        assert!(err.message.contains("too many"), "{err:?}");
        // A minute later the window has drained.
        assert!(sessions.exchange(&s.id, &s.id, &code, b"g".to_vec(), None, 61_000).is_ok());
    }
}
