//! Generic hosted opaque logs: a host-owned, host-sequenced append/read
//! log that scoped members may append to and read from, and nothing
//! else. A log is not a share and not a pairing session: no terminal,
//! pane, layout or core access rides along with a member token, and
//! management verbs stay with the local host. Core never parses or
//! logs payloads; it caps their size, sequences them and carries them.
//!
//! The transport reuses share/pairing machinery and rules: a per-log
//! endpoint (local socket, plus an opt-in LAN TLS listener whose
//! invite pins the certificate fingerprint), per-member tokens of at
//! least 256 bits kept hash-only at rest, optional source-IP binding
//! at issue, and failed authentication rate-limited. Unlike shares
//! and pairing sessions, a log persists: entries and token hashes
//! survive a core restart, and its endpoints listen again on start.
//! The LAN invite's address and fingerprint are per-run, so after a
//! restart the host reads the current invite from `log.status` and
//! redistributes it; tokens and history are unchanged.

use crate::access::{LogToken, hash_secret, secret_eq};
use crate::rpc::RpcError;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;

/// Hello feature name for hosted opaque logs.
pub const FEATURE: &str = "hosted-log";

/// Largest payload one append may carry. Core carries, never parses.
/// Mirrors the pairing blob cap.
pub const PAYLOAD_CAP: usize = 16 * 1024;
/// Failed member authentications allowed in a minute, across all
/// logs, before further attempts are refused for a while.
const FAILURES_PER_MINUTE: usize = 20;
/// Member token lifetime when the host does not name one: no
/// expiry by default (owner pick); the host may set a ttl at issue
/// and revoke anytime.
pub const MEMBER_TTL_DEFAULT_SECONDS: u64 = 0;
/// Longest member token lifetime the host may name (0 = no expiry).
pub const MEMBER_TTL_MAX_SECONDS: u64 = 365 * 24 * 3600;
/// Entries one read returns when the caller does not name a limit,
/// and the most it may ask for.
pub const READ_LIMIT_DEFAULT: usize = 100;
pub const READ_LIMIT_MAX: usize = 500;

/// One member of one log. Only the token's hash is kept, ever.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Member {
    pub id: String,
    pub label: String,
    /// Hex SHA-256 of the member token. The token itself is shown
    /// once at issue and never stored, listed or logged.
    token_hash: String,
    /// Bound source IP; `None` means the token alone authenticates
    /// from any source that reaches the log endpoint.
    pub source_ip: Option<IpAddr>,
    pub created_ms: u64,
    /// `None` is an explicit host choice of no expiry.
    pub expires_ms: Option<u64>,
    pub revoked: bool,
}

impl Member {
    pub fn expired(&self, now_ms: u64) -> bool {
        self.expires_ms.is_some_and(|at| now_ms >= at)
    }
}

/// One appended entry. The payload is opaque bytes, base64 in JSON;
/// core assigns `seq` and never interprets what it carries.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub member_id: String,
    pub label: String,
    pub at_ms: u64,
    pub payload: String,
}

/// One hosted log: its members and its full history. Entries persist
/// in their own append-only file; the metadata file carries the rest.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Log {
    pub id: String,
    pub name: String,
    pub created_ms: u64,
    /// LAN interface IP chosen at create; `None` is local-endpoint
    /// only. Persisted so a restart listens on the same network.
    pub bind: Option<IpAddr>,
    pub members: Vec<Member>,
    #[serde(skip)]
    pub entries: Vec<Entry>,
    pub next_seq: u64,
}

impl Log {
    pub fn member(&self, id: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.id == id)
    }
}

/// Every hosted log on this core, plus the failure window. With a
/// state directory, mutations persist before they are acknowledged:
/// metadata (logs, members, token hashes) in `hosted-logs.json`
/// written as a secret, entries appended line by line to
/// `hosted-log-<id>.jsonl` and synced. Without one (tests), the
/// store is memory only.
#[derive(Default)]
pub struct Logs {
    logs: Vec<Log>,
    failures: std::collections::VecDeque<u64>,
    dir: Option<PathBuf>,
}

fn check_payload(payload: &[u8]) -> Result<(), RpcError> {
    if payload.len() > PAYLOAD_CAP {
        return Err(RpcError::invalid_params(format!("payload is {} bytes; the cap is {PAYLOAD_CAP}", payload.len())));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in text.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

impl Logs {
    /// Loads persisted logs from the core state directory. A missing
    /// file is a fresh core; a broken one is an error, never silently
    /// replaced — history must not vanish quietly.
    pub fn load(dir: &std::path::Path) -> std::io::Result<Logs> {
        let mut logs: Vec<Log> = crate::paths::read_state(&dir.join("hosted-logs.json"))?;
        for log in &mut logs {
            let path = dir.join(format!("hosted-log-{}.jsonl", log.id));
            match std::fs::read_to_string(&path) {
                Ok(text) => {
                    for line in text.lines().filter(|l| !l.trim().is_empty()) {
                        let entry: Entry = serde_json::from_str(line)
                            .map_err(|e| std::io::Error::other(format!("{}: {e}", path.display())))?;
                        log.entries.push(entry);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            // Sequence continues after the highest persisted entry,
            // even if metadata was written before an append landed.
            if let Some(last) = log.entries.last() {
                log.next_seq = log.next_seq.max(last.seq + 1);
            }
        }
        Ok(Logs { logs, failures: Default::default(), dir: Some(dir.to_path_buf()) })
    }

    fn save_meta(&self) -> Result<(), RpcError> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let bytes = serde_json::to_vec(&self.logs).map_err(|e| RpcError::internal(e.to_string()))?;
        crate::paths::write_secret(&dir.join("hosted-logs.json"), &bytes)
            .map_err(|e| RpcError::new("unavailable", format!("cannot persist hosted logs: {e}"), ""))
    }

    fn append_entry_file(&self, log_id: &str, entry: &Entry) -> Result<(), RpcError> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let path = dir.join(format!("hosted-log-{log_id}.jsonl"));
        let mut file = crate::platform::open_secret_append(&path)
            .map_err(|e| RpcError::new("unavailable", format!("cannot persist log entry: {e}"), ""))?;
        let line = serde_json::to_string(entry).map_err(|e| RpcError::internal(e.to_string()))?;
        file.write_all(line.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all())
            .map_err(|e| RpcError::new("unavailable", format!("cannot persist log entry: {e}"), ""))
    }

    pub fn all(&self) -> &[Log] {
        &self.logs
    }

    fn find(&self, id: &str) -> Option<usize> {
        let matches: Vec<usize> = self
            .logs
            .iter()
            .enumerate()
            .filter(|(_, l)| l.id == id || l.id.starts_with(id) || l.name == id)
            .map(|(i, _)| i)
            .collect();
        match matches.as_slice() {
            [i] => Some(*i),
            _ => None,
        }
    }

    /// Host lookup by id, unambiguous id prefix, or exact name.
    pub fn status(&self, id: &str) -> Result<Log, RpcError> {
        let matches: Vec<&Log> =
            self.logs.iter().filter(|l| l.id == id || l.id.starts_with(id) || l.name == id).collect();
        match matches.as_slice() {
            [log] => Ok((*log).clone()),
            [] => Err(RpcError::new("not_found", format!("no hosted log {id:?}"), "create one: hc log create <name>")),
            _ => Err(RpcError::invalid_params(format!("hosted log {id:?} is ambiguous"))),
        }
    }

    /// Creates a log. Host (local principal) only; the caller checks.
    /// `bind` names the LAN interface to listen on, or `None` for the
    /// local endpoint only.
    pub fn create(&mut self, name: &str, bind: Option<IpAddr>, now_ms: u64) -> Result<Log, RpcError> {
        if self.logs.iter().any(|l| l.name == name) {
            return Err(RpcError::new("name_taken", format!("a hosted log named {name:?} already exists"), ""));
        }
        let id = loop {
            let id = crate::platform::random_hex()[..12].to_string();
            if !self.logs.iter().any(|l| l.id == id) {
                break id;
            }
        };
        let log = Log {
            id,
            name: name.to_string(),
            created_ms: now_ms,
            bind,
            members: Vec::new(),
            entries: Vec::new(),
            next_seq: 1,
        };
        self.logs.push(log.clone());
        if let Err(e) = self.save_meta() {
            self.logs.retain(|l| l.id != log.id);
            return Err(e);
        }
        eprintln!(
            "core: hosted log {} {:?} created bind={}",
            log.id,
            log.name,
            bind.map(|ip| ip.to_string()).unwrap_or_else(|| "local".into())
        );
        Ok(log)
    }

    /// Drops a log record entirely (create rollback when its endpoint
    /// cannot listen: no endpoint, no log).
    pub fn remove(&mut self, id: &str) {
        self.logs.retain(|l| l.id != id);
        let _ = self.save_meta();
    }

    /// Host delete: the log, its members and its history go. The
    /// caller closes its listeners.
    pub fn delete(&mut self, id: &str) -> Result<Log, RpcError> {
        let log = self.status(id)?;
        self.logs.retain(|l| l.id != log.id);
        if let Err(e) = self.save_meta() {
            self.logs.push(log);
            return Err(e);
        }
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_file(dir.join(format!("hosted-log-{}.jsonl", log.id)));
        }
        eprintln!("core: hosted log {} {:?} deleted by host", log.id, log.name);
        Ok(log)
    }

    /// Issues a member token for one named member of one log, shown
    /// once. Only its hash is kept. Host only; the caller checks.
    pub fn member_issue(
        &mut self,
        log_id: &str,
        label: &str,
        source_ip: Option<IpAddr>,
        ttl_seconds: Option<u64>,
        now_ms: u64,
    ) -> Result<(Log, Member, String), RpcError> {
        let ttl = ttl_seconds.unwrap_or(MEMBER_TTL_DEFAULT_SECONDS);
        if ttl > MEMBER_TTL_MAX_SECONDS {
            return Err(RpcError::invalid_params(format!(
                "ttl_seconds must be at most {MEMBER_TTL_MAX_SECONDS} (0 = no expiry)"
            )));
        }
        let at = self.find(log_id).ok_or_else(|| self.status(log_id).unwrap_err())?;
        let token = LogToken::generate();
        let member = Member {
            id: loop {
                let id = crate::platform::random_hex()[..12].to_string();
                if !self.logs[at].members.iter().any(|m| m.id == id) {
                    break id;
                }
            },
            label: label.to_string(),
            token_hash: hex(&token.hash()),
            source_ip,
            created_ms: now_ms,
            expires_ms: (ttl > 0).then(|| now_ms.saturating_add(ttl.saturating_mul(1000))),
            revoked: false,
        };
        self.logs[at].members.push(member.clone());
        if let Err(e) = self.save_meta() {
            self.logs[at].members.retain(|m| m.id != member.id);
            return Err(e);
        }
        eprintln!(
            "core: hosted log {} member {} {:?} issued source={}",
            self.logs[at].id,
            member.id,
            member.label,
            source_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "any".into())
        );
        Ok((self.logs[at].clone(), member, token.as_str().to_string()))
    }

    /// Host revoke of one member token. The log and other members
    /// stay up; the revoked token is denied from the next call.
    pub fn member_revoke(&mut self, log_id: &str, member_id: &str) -> Result<(Log, Member), RpcError> {
        let at = self.find(log_id).ok_or_else(|| self.status(log_id).unwrap_err())?;
        let matches: Vec<usize> = self.logs[at]
            .members
            .iter()
            .enumerate()
            .filter(|(_, m)| m.id == member_id || m.id.starts_with(member_id))
            .map(|(i, _)| i)
            .collect();
        let member_at = match matches.as_slice() {
            [i] => *i,
            [] => {
                return Err(RpcError::new(
                    "not_found",
                    format!("no member {member_id:?} on this log"),
                    "hc log status <log> lists members",
                ));
            }
            _ => return Err(RpcError::invalid_params(format!("member prefix {member_id:?} is ambiguous"))),
        };
        self.logs[at].members[member_at].revoked = true;
        if let Err(e) = self.save_meta() {
            self.logs[at].members[member_at].revoked = false;
            return Err(e);
        }
        let member = self.logs[at].members[member_at].clone();
        eprintln!("core: hosted log {} member {} {:?} revoked by host", self.logs[at].id, member.id, member.label);
        Ok((self.logs[at].clone(), member))
    }

    fn rate_limited(&mut self, now_ms: u64) -> bool {
        while self.failures.front().is_some_and(|at| now_ms.saturating_sub(*at) >= 60_000) {
            self.failures.pop_front();
        }
        self.failures.len() >= FAILURES_PER_MINUTE
    }

    fn denied(&mut self, log_id: &str, why: &str, now_ms: u64) -> RpcError {
        self.failures.push_back(now_ms);
        eprintln!("core: hosted log {log_id} denied: {why}");
        // One deny shape: wrong, expired, revoked, cross-log and
        // non-member tokens are indistinguishable, and no payload or
        // history leaks with the refusal.
        RpcError::new("denied", "hosted log refused", "check the invite and token with the host")
    }

    /// Authenticates a member token on the log endpoint it arrived
    /// on. The endpoint, the named log, the token binding, expiry,
    /// revocation and any source binding must all agree.
    fn authenticate(
        &mut self,
        endpoint_id: &str,
        log_id: &str,
        token: &str,
        source_ip: Option<IpAddr>,
        now_ms: u64,
    ) -> Result<(usize, Member), RpcError> {
        if self.rate_limited(now_ms) {
            eprintln!("core: hosted log {endpoint_id} refused: too many failed attempts");
            return Err(RpcError::new("denied", "too many failed hosted log attempts", "wait a minute and retry"));
        }
        if log_id != endpoint_id {
            return Err(self.denied(endpoint_id, "cross-log token", now_ms));
        }
        let Some(at) = self.logs.iter().position(|l| l.id == endpoint_id) else {
            return Err(self.denied(endpoint_id, "no such log", now_ms));
        };
        let presented = hash_secret(token);
        let member = self.logs[at]
            .members
            .iter()
            .find(|m| unhex(&m.token_hash).is_some_and(|hash| secret_eq(&presented, &hash)))
            .cloned();
        let Some(member) = member else {
            return Err(self.denied(endpoint_id, "wrong or non-member token", now_ms));
        };
        if member.revoked {
            return Err(self.denied(endpoint_id, "revoked token", now_ms));
        }
        if member.expired(now_ms) {
            return Err(self.denied(endpoint_id, "expired token", now_ms));
        }
        if let Some(bound) = member.source_ip
            && source_ip != Some(bound)
        {
            return Err(self.denied(endpoint_id, "cross-source token", now_ms));
        }
        Ok((at, member))
    }

    fn append_at(
        &mut self,
        at: usize,
        member_id: &str,
        label: &str,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Entry, RpcError> {
        use base64::Engine;
        check_payload(payload)?;
        let entry = Entry {
            seq: self.logs[at].next_seq,
            member_id: member_id.to_string(),
            label: label.to_string(),
            at_ms: now_ms,
            payload: base64::engine::general_purpose::STANDARD.encode(payload),
        };
        // Persist before acknowledging: an acknowledged append is in
        // the history a restart reads back.
        self.append_entry_file(&self.logs[at].id.clone(), &entry)?;
        self.logs[at].next_seq += 1;
        self.logs[at].entries.push(entry.clone());
        Ok(entry)
    }

    /// Member append on the log endpoint. Core assigns the host
    /// sequence; the payload is stored unparsed and unlogged.
    pub fn append_member(
        &mut self,
        endpoint_id: &str,
        log_id: &str,
        token: &str,
        payload: &[u8],
        source_ip: Option<IpAddr>,
        now_ms: u64,
    ) -> Result<Entry, RpcError> {
        check_payload(payload)?;
        let (at, member) = self.authenticate(endpoint_id, log_id, token, source_ip, now_ms)?;
        self.append_at(at, &member.id, &member.label, payload, now_ms)
    }

    /// Host append from the local principal. The host owns the log;
    /// no token is presented or needed.
    pub fn append_host(&mut self, log_id: &str, payload: &[u8], now_ms: u64) -> Result<(String, Entry), RpcError> {
        check_payload(payload)?;
        let at = self.find(log_id).ok_or_else(|| self.status(log_id).unwrap_err())?;
        let id = self.logs[at].id.clone();
        Ok((id, self.append_at(at, "host", "host", payload, now_ms)?))
    }

    fn read_at(&self, at: usize, cursor: u64, limit: Option<usize>) -> (Vec<Entry>, u64) {
        let limit = limit.unwrap_or(READ_LIMIT_DEFAULT).clamp(1, READ_LIMIT_MAX);
        let entries: Vec<Entry> =
            self.logs[at].entries.iter().filter(|e| e.seq > cursor).take(limit).cloned().collect();
        let next = entries.last().map_or(cursor, |e| e.seq);
        (entries, next)
    }

    /// Member read by cursor: entries after `cursor` in host order,
    /// plus the next cursor. Cursor 0 is the full log.
    #[allow(clippy::too_many_arguments)]
    pub fn read_member(
        &mut self,
        endpoint_id: &str,
        log_id: &str,
        token: &str,
        cursor: u64,
        limit: Option<usize>,
        source_ip: Option<IpAddr>,
        now_ms: u64,
    ) -> Result<(Vec<Entry>, u64), RpcError> {
        let (at, _) = self.authenticate(endpoint_id, log_id, token, source_ip, now_ms)?;
        Ok(self.read_at(at, cursor, limit))
    }

    /// Host read by cursor from the local principal.
    pub fn read_host(
        &self,
        log_id: &str,
        cursor: u64,
        limit: Option<usize>,
    ) -> Result<(Log, Vec<Entry>, u64), RpcError> {
        let at = self.find(log_id).ok_or_else(|| self.status(log_id).unwrap_err())?;
        let (entries, next) = self.read_at(at, cursor, limit);
        Ok((self.logs[at].clone(), entries, next))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    #[test]
    fn interleaved_appends_read_back_in_host_order_by_cursor() {
        let mut logs = Logs::default();
        let log = logs.create("room", None, 1_000).unwrap();
        let (_, alice, alice_token) = logs.member_issue(&log.id, "alice", None, None, 1_001).unwrap();
        let (_, _bob, bob_token) = logs.member_issue(&log.id, "bob", None, None, 1_002).unwrap();
        assert!(alice_token.starts_with("hcl_"));
        assert_ne!(alice_token, bob_token);
        let a1 = logs.append_member(&log.id, &log.id, &alice_token, b"a1", None, 1_003).unwrap();
        let b1 = logs.append_member(&log.id, &log.id, &bob_token, b"b1", None, 1_004).unwrap();
        let (_, host) = logs.append_host(&log.id, b"host", 1_005).unwrap();
        assert_eq!((a1.seq, b1.seq, host.seq), (1, 2, 3));
        // Full history from cursor 0, then resume mid-cursor.
        let (all, next) = logs.read_member(&log.id, &log.id, &bob_token, 0, None, None, 1_006).unwrap();
        assert_eq!(all.iter().map(|e| e.seq).collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(next, 3);
        let (rest, next) = logs.read_member(&log.id, &log.id, &alice_token, 1, Some(1), None, 1_007).unwrap();
        assert_eq!(rest.iter().map(|e| e.seq).collect::<Vec<_>>(), [2]);
        assert_eq!(next, 2);
        let (none, next) = logs.read_host(&log.id, 3, None).map(|(_, e, n)| (e, n)).unwrap();
        assert!(none.is_empty() && next == 3);
        assert_eq!(logs.status(&log.id).unwrap().member(&alice.id).unwrap().label, "alice");
        // Duplicate name refused; lookup by name works.
        assert!(logs.create("room", None, 1_008).is_err());
        assert_eq!(logs.status("room").unwrap().id, log.id);
    }

    #[test]
    fn wrong_expired_revoked_cross_log_and_non_member_tokens_are_denied() {
        let mut logs = Logs::default();
        let a = logs.create("a", None, 0).unwrap();
        let b = logs.create("b", None, 0).unwrap();
        let (_, alice, alice_token) = logs.member_issue(&a.id, "alice", ip("192.168.1.50"), Some(60), 0).unwrap();
        logs.append_host(&a.id, b"secret-history", 1).unwrap();
        // Wrong token, non-member token shape, cross-log, cross-source.
        assert!(logs.read_member(&a.id, &a.id, "hcl_wrong", 0, None, ip("192.168.1.50"), 2).is_err());
        assert!(logs.read_member(&b.id, &b.id, &alice_token, 0, None, ip("192.168.1.50"), 3).is_err(), "cross-log");
        assert!(
            logs.read_member(&a.id, &b.id, &alice_token, 0, None, ip("192.168.1.50"), 4).is_err(),
            "named other log"
        );
        assert!(logs.read_member(&a.id, &a.id, &alice_token, 0, None, ip("192.168.1.99"), 5).is_err(), "cross-source");
        assert!(logs.read_member(&a.id, &a.id, &alice_token, 0, None, None, 6).is_err(), "LAN-bound on local socket");
        assert!(logs.append_member(&a.id, &a.id, "hcl_wrong", b"x", ip("192.168.1.50"), 7).is_err());
        // The bound source works, then expiry and revoke each cut it.
        assert!(logs.read_member(&a.id, &a.id, &alice_token, 0, None, ip("192.168.1.50"), 8).is_ok());
        assert!(logs.read_member(&a.id, &a.id, &alice_token, 0, None, ip("192.168.1.50"), 60_000).is_err(), "expired");
        let (_, carol, carol_token) = logs.member_issue(&a.id, "carol", None, Some(0), 0).unwrap();
        assert!(carol.expires_ms.is_none(), "ttl 0 is no expiry");
        logs.member_revoke(&a.id, &carol.id).unwrap();
        assert!(logs.read_member(&a.id, &a.id, &carol_token, 0, None, None, 9).is_err(), "revoked");
        assert!(logs.append_member(&a.id, &a.id, &carol_token, b"x", None, 10).is_err(), "revoked append");
        // Oversize payload refused for member and host alike.
        let (_, dave, dave_token) = logs.member_issue(&a.id, "dave", None, None, 0).unwrap();
        assert!(dave.expires_ms.is_none(), "no expiry by default");
        assert!(logs.append_member(&a.id, &a.id, &dave_token, &vec![0; PAYLOAD_CAP + 1], None, 11).is_err());
        assert!(logs.append_host(&a.id, &vec![0; PAYLOAD_CAP + 1], 12).is_err());
        assert!(logs.append_member(&a.id, &a.id, &dave_token, &vec![0; PAYLOAD_CAP], None, 13).is_ok());
        let _ = alice;
    }

    #[test]
    fn history_and_token_hashes_survive_a_reload() {
        let dir = std::env::temp_dir().join(format!("hc-hosted-log-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (log_id, token) = {
            let mut logs = Logs { dir: Some(dir.clone()), ..Default::default() };
            let log = logs.create("room", ip("127.0.0.1"), 100).unwrap();
            let (_, _, token) = logs.member_issue(&log.id, "alice", None, None, 101).unwrap();
            logs.append_member(&log.id, &log.id, &token, b"before-restart", None, 102).unwrap();
            (log.id, token)
        };
        // The token itself is nowhere on disk; only its hash is.
        let meta = std::fs::read_to_string(dir.join("hosted-logs.json")).unwrap();
        assert!(!meta.contains(&token), "token must not persist");
        let mut logs = Logs::load(&dir).unwrap();
        let (entries, next) = logs.read_member(&log_id, &log_id, &token, 0, None, None, 200).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(next, 1);
        // Sequence continues, never restarts or duplicates.
        let after = logs.append_member(&log_id, &log_id, &token, b"after-restart", None, 201).unwrap();
        assert_eq!(after.seq, 2);
        // Delete removes metadata and history.
        logs.delete(&log_id).unwrap();
        assert!(logs.status(&log_id).is_err());
        assert!(!dir.join(format!("hosted-log-{log_id}.jsonl")).exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failure_rate_limit_refuses_further_attempts() {
        let mut logs = Logs::default();
        let log = logs.create("room", None, 0).unwrap();
        let (_, _, token) = logs.member_issue(&log.id, "alice", None, None, 0).unwrap();
        for i in 0..FAILURES_PER_MINUTE {
            assert!(logs.read_member(&log.id, &log.id, "hcl_wrong", 0, None, None, i as u64).is_err());
        }
        let err = logs.read_member(&log.id, &log.id, &token, 0, None, None, 100).unwrap_err();
        assert!(err.message.contains("too many"), "{err:?}");
        assert!(logs.read_member(&log.id, &log.id, &token, 0, None, None, 61_000).is_ok());
    }
}
