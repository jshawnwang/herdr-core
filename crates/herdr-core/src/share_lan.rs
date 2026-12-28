//! LAN transport for scoped shares (slice 1b): an opt-in TLS listener per
//! share, on top of the slice 1a endpoint enforcement. Nothing here widens
//! what a guest may do — the same `Endpoint::Share` dispatch, allowlist,
//! token auth and lifecycle judge every connection; this module only
//! carries those bytes over TLS instead of a local socket.
//!
//! Each LAN share gets its own listener (chosen interface IP, ephemeral
//! port), its own self-signed certificate and its own invite:
//! `hc-share://<ip>:<port>/<share-id>?fp=<sha256-hex>&token=<guest-token>`.
//! The invite is a secret: it carries the token, which is only ever sent
//! inside TLS, and only after the guest has verified the certificate
//! fingerprint from the invite (a mismatch is a hard deny before any
//! token leaves the guest). Plain LAN TCP with a bearer token stays
//! rejected: sniffable, replayable, screen in plaintext.
//!
//! Honest limits: guest and host must share a LAN/VLAN/VPN; there is no
//! NAT traversal and no discovery (mDNS is a later slice); AP client
//! isolation may block guest-to-host traffic; if the host IP changes the
//! invite is stale; the OS firewall may prompt on first listen.

use crate::access::secret_eq;
use crate::rpc::RpcError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

/// A parsed `hc-share://` invite. Carries the guest token: treat the whole
/// string as a secret, never log it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub addr: SocketAddr,
    pub share_id: String,
    /// SHA-256 of the share's self-signed certificate (DER), pinned.
    pub fingerprint: [u8; 32],
    pub token: String,
}

pub fn fingerprint_hex(fingerprint: &[u8; 32]) -> String {
    fingerprint.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_fingerprint(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in text.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

pub fn invite_string(addr: SocketAddr, share_id: &str, fingerprint: &[u8; 32], token: &str) -> String {
    format!("hc-share://{addr}/{share_id}?fp={}&token={token}", fingerprint_hex(fingerprint))
}

pub fn parse_invite(text: &str) -> Result<Invite, RpcError> {
    let bad =
        || RpcError::new("usage", "not an hc-share invite", "paste the whole hc-share://… invite the host gave you");
    let rest = text.trim().strip_prefix("hc-share://").ok_or_else(bad)?;
    let (authority, rest) = rest.split_once('/').ok_or_else(bad)?;
    let addr: SocketAddr = authority.parse().map_err(|_| bad())?;
    let (share_id, query) = rest.split_once('?').ok_or_else(bad)?;
    if share_id.is_empty() || share_id.len() > 64 || !share_id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(bad());
    }
    let (mut fp, mut token) = (None, None);
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("fp", value)) => fp = parse_fingerprint(value),
            Some(("token", value)) if !value.is_empty() => token = Some(value.to_string()),
            _ => return Err(bad()),
        }
    }
    Ok(Invite { addr, share_id: share_id.to_string(), fingerprint: fp.ok_or_else(bad)?, token: token.ok_or_else(bad)? })
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A fresh self-signed certificate for one share: returns the rustls
/// server config and the certificate fingerprint the invite pins. A new
/// key per share means one share's invite can never authenticate another
/// share's listener.
pub fn server_config(bind: IpAddr) -> io::Result<(Arc<rustls::ServerConfig>, [u8; 32])> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(io::Error::other)?;
    let mut params = rcgen::CertificateParams::new(vec![bind.to_string()]).map_err(io::Error::other)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).map_err(io::Error::other)?;
    let fingerprint: [u8; 32] = Sha256::digest(cert.der().as_ref()).into();
    let config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::try_from(key.serialize_der()).map_err(io::Error::other)?,
        )
        .map_err(io::Error::other)?;
    Ok((Arc::new(config), fingerprint))
}

/// Guest-side verifier: the leaf must hash to the invite's fingerprint.
/// No CA, no hostname trust — the invite is the trust anchor, so a LAN
/// MITM with its own certificate fails the handshake before the token
/// is sent. Same shape as network/net.rs's pinning verifier.
#[derive(Debug)]
struct PinnedVerifier {
    fingerprint: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _chain: &[CertificateDer<'_>],
        _server: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let presented: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
        if secret_eq(&presented, &self.fingerprint) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("share invites require TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(msg, cert, signature, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

pub fn client_config(fingerprint: [u8; 32]) -> io::Result<Arc<rustls::ClientConfig>> {
    let provider = provider();
    let verifier = Arc::new(PinnedVerifier { fingerprint, provider: provider.clone() });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Picks the LAN address to bind when the host did not name one: the first
/// up, non-loopback private IPv4 interface address. Never 0.0.0.0 — a
/// share listener is reachable from one network, not every network the
/// host happens to be on. `None` means the host must pass `--bind`.
pub async fn pick_lan_ip() -> Option<IpAddr> {
    let state = netwatch::interfaces::State::new().await;
    let mut candidates: Vec<IpAddr> = state
        .interfaces
        .iter()
        .filter(|(name, iface)| iface.is_up() && !["docker", "br-", "veth"].iter().any(|p| name.starts_with(p)))
        .flat_map(|(_, iface)| iface.addrs().map(|net| net.addr()))
        .filter(|ip| match ip {
            IpAddr::V4(v4) => v4.is_private() && !v4.is_loopback(),
            IpAddr::V6(_) => false,
        })
        .collect();
    candidates.sort();
    candidates.dedup();
    candidates.into_iter().next()
}

/// What a successful join observed: the hello grant and the (scrubbed,
/// filtered) terminal list the guest is allowed to see.
pub struct Joined {
    pub hello: serde_json::Value,
    pub terminals: serde_json::Value,
}

/// `hc share join`: connect over TLS, pin the fingerprint, then — and only
/// then — present the token in hello and list what the guest may see.
/// A fingerprint mismatch fails the TLS handshake, so the token never
/// leaves this process toward the wrong listener.
pub fn join(invite: &Invite) -> Result<Joined, RpcError> {
    let mut reader = tls_reader(invite.addr, invite.fingerprint)?;
    let hello = rpc(&mut reader, 1, "hello", serde_json::json!({"share_token": invite.token, "framed": false}))?;
    let terminals = rpc(&mut reader, 2, "terminal.list", serde_json::json!({}))?;
    reader.get_mut().conn.send_close_notify();
    let mut sink = [0u8; 64];
    let _ = reader.read(&mut sink);
    Ok(Joined { hello, terminals })
}

/// A parsed `hc-share-pair://` pairing invite. No secret inside: it
/// names the listener, share, pairing and certificate fingerprint.
/// The 4-digit code is the secret and travels separately (spoken,
/// shown on the host screen), never inside this string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingInvite {
    pub addr: SocketAddr,
    pub share_id: String,
    pub fingerprint: [u8; 32],
    pub pairing_id: String,
}

pub fn pairing_invite_string(addr: SocketAddr, share_id: &str, fingerprint: &[u8; 32], pairing_id: &str) -> String {
    format!("hc-share-pair://{addr}/{share_id}?fp={}&pairing={pairing_id}", fingerprint_hex(fingerprint))
}

pub fn parse_pairing_invite(text: &str) -> Result<PairingInvite, RpcError> {
    let bad = || {
        RpcError::new(
            "usage",
            "not an hc-share-pair invite",
            "paste the whole hc-share-pair://… invite the host gave you, then the 4-digit code",
        )
    };
    let rest = text.trim().strip_prefix("hc-share-pair://").ok_or_else(bad)?;
    let (authority, rest) = rest.split_once('/').ok_or_else(bad)?;
    let addr: SocketAddr = authority.parse().map_err(|_| bad())?;
    let (share_id, query) = rest.split_once('?').ok_or_else(bad)?;
    let valid_id = |id: &str| !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric());
    if !valid_id(share_id) {
        return Err(bad());
    }
    let (mut fp, mut pairing) = (None, None);
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("fp", value)) => fp = parse_fingerprint(value),
            Some(("pairing", value)) if valid_id(value) => pairing = Some(value.to_string()),
            _ => return Err(bad()),
        }
    }
    Ok(PairingInvite {
        addr,
        share_id: share_id.to_string(),
        fingerprint: fp.ok_or_else(bad)?,
        pairing_id: pairing.ok_or_else(bad)?,
    })
}

fn rpc<S: Read + Write>(
    reader: &mut BufReader<S>,
    id: u64,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let unavailable = |e: io::Error| RpcError::new("unavailable", format!("share connection failed: {e}"), "");
    let request = serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    reader.get_mut().write_all(format!("{request}\n").as_bytes()).map_err(unavailable)?;
    reader.get_mut().flush().map_err(unavailable)?;
    let mut line = String::new();
    if reader.read_line(&mut line).map_err(unavailable)? == 0 {
        return Err(RpcError::new(
            "unavailable",
            "the share closed the connection",
            "it may have expired or been revoked",
        ));
    }
    let reply: serde_json::Value = serde_json::from_str(&line)
        .map_err(|_| RpcError::new("unavailable", "the share sent an unreadable reply", ""))?;
    if let Some(error) = reply.get("error").filter(|e| !e.is_null()) {
        return Err(RpcError::new(
            "denied",
            error["message"].as_str().unwrap_or("denied").to_string(),
            error["hint"].as_str().unwrap_or_default().to_string(),
        ));
    }
    Ok(reply["result"].clone())
}

/// TLS to a share listener with the invite fingerprint pinned; the
/// handshake completes (and the fingerprint verifies) before the
/// caller writes anything — token or pairing code alike.
fn tls_reader(
    addr: SocketAddr,
    fingerprint: [u8; 32],
) -> Result<BufReader<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>, RpcError> {
    let unreachable = |e: io::Error| {
        RpcError::new(
            "unavailable",
            format!("cannot reach the share at {addr}: {e}"),
            "same LAN/VLAN/VPN as the host? AP client isolation and firewalls can block this; the invite goes stale if the host IP changed",
        )
    };
    let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(unreachable)?;
    sock.set_read_timeout(Some(Duration::from_secs(10))).map_err(unreachable)?;
    sock.set_write_timeout(Some(Duration::from_secs(10))).map_err(unreachable)?;
    let server_name = ServerName::IpAddress(addr.ip().into());
    let conn = rustls::ClientConnection::new(client_config(fingerprint).map_err(unreachable)?, server_name)
        .map_err(|e| RpcError::new("unavailable", format!("TLS setup failed: {e}"), ""))?;
    let mut tls = rustls::StreamOwned::new(conn, sock);
    tls.conn.complete_io(&mut tls.sock).map_err(|e| {
        RpcError::new(
            "denied",
            format!("TLS handshake with {addr} failed: {e}"),
            "the listener's certificate does not match the invite fingerprint (wrong share, or someone in the middle); no secret was sent",
        )
    })?;
    Ok(BufReader::new(tls))
}

/// What a successful pairing exchange observed, plus the minted token.
pub struct Paired {
    pub token: String,
    pub joined: Joined,
}

/// `hc share pair` (LAN): verify the fingerprint in the TLS handshake,
/// then exchange the 4-digit code for a normal guest token and join
/// with it on the same connection. The code never leaves this process
/// toward an unverified listener.
pub fn pair_lan(invite: &PairingInvite, code: &str) -> Result<Paired, RpcError> {
    let mut reader = tls_reader(invite.addr, invite.fingerprint)?;
    let exchanged =
        rpc(&mut reader, 1, "share.pairing_exchange", serde_json::json!({"pairing": invite.pairing_id, "code": code}))?;
    let token = exchanged["token"].as_str().unwrap_or_default().to_string();
    let hello = rpc(&mut reader, 2, "hello", serde_json::json!({"share_token": token, "framed": false}))?;
    let terminals = rpc(&mut reader, 3, "terminal.list", serde_json::json!({}))?;
    reader.get_mut().conn.send_close_notify();
    Ok(Paired { token, joined: Joined { hello, terminals } })
}

/// `hc share pair` (local endpoint): exchange on the share's local
/// socket, where the binding source is the local endpoint itself.
pub fn pair_local(endpoint: &std::path::Path, pairing_id: &str, code: &str) -> Result<Paired, RpcError> {
    let stream = crate::platform::connect(endpoint).map_err(|e| {
        RpcError::new("unavailable", format!("cannot reach the share endpoint {}: {e}", endpoint.display()), "")
    })?;
    let mut reader = BufReader::new(stream);
    let exchanged =
        rpc(&mut reader, 1, "share.pairing_exchange", serde_json::json!({"pairing": pairing_id, "code": code}))?;
    let token = exchanged["token"].as_str().unwrap_or_default().to_string();
    let hello = rpc(&mut reader, 2, "hello", serde_json::json!({"share_token": token, "framed": false}))?;
    let terminals = rpc(&mut reader, 3, "terminal.list", serde_json::json!({}))?;
    Ok(Paired { token, joined: Joined { hello, terminals } })
}

/// A parsed `hc-pair://` generic pairing invite. No secret inside: it
/// names the listener, pairing session and certificate fingerprint.
/// The 4-digit code is the secret and travels separately, never
/// inside this string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInvite {
    pub addr: SocketAddr,
    pub pairing_id: String,
    pub fingerprint: [u8; 32],
}

pub fn session_invite_string(addr: SocketAddr, pairing_id: &str, fingerprint: &[u8; 32]) -> String {
    format!("hc-pair://{addr}/{pairing_id}?fp={}", fingerprint_hex(fingerprint))
}

pub fn parse_session_invite(text: &str) -> Result<SessionInvite, RpcError> {
    let bad = || {
        RpcError::new(
            "usage",
            "not an hc-pair invite",
            "paste the whole hc-pair://… invite the host gave you, then the 4-digit code",
        )
    };
    let rest = text.trim().strip_prefix("hc-pair://").ok_or_else(bad)?;
    let (authority, rest) = rest.split_once('/').ok_or_else(bad)?;
    let addr: SocketAddr = authority.parse().map_err(|_| bad())?;
    let (pairing_id, query) = rest.split_once('?').ok_or_else(bad)?;
    if pairing_id.is_empty() || pairing_id.len() > 64 || !pairing_id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(bad());
    }
    let mut fp = None;
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("fp", value)) => fp = parse_fingerprint(value),
            _ => return Err(bad()),
        }
    }
    Ok(SessionInvite { addr, pairing_id: pairing_id.to_string(), fingerprint: fp.ok_or_else(bad)? })
}

/// `hc pairing exchange` (LAN): verify the fingerprint in the TLS
/// handshake, then — and only then — send the code and guest blob.
/// Returns the exchange result (host blob + confirm token).
pub fn session_exchange_lan(
    invite: &SessionInvite,
    code: &str,
    guest_blob_b64: &str,
) -> Result<serde_json::Value, RpcError> {
    let mut reader = tls_reader(invite.addr, invite.fingerprint)?;
    let result = rpc(
        &mut reader,
        1,
        "pairing.exchange",
        serde_json::json!({"pairing": invite.pairing_id, "code": code, "guest_blob": guest_blob_b64}),
    )?;
    reader.get_mut().conn.send_close_notify();
    Ok(result)
}

/// `hc pairing confirm` (LAN): same fingerprint pinning; the confirm
/// token is sent only inside verified TLS.
pub fn session_confirm_lan(invite: &SessionInvite, confirm_token: &str) -> Result<serde_json::Value, RpcError> {
    let mut reader = tls_reader(invite.addr, invite.fingerprint)?;
    let result = rpc(
        &mut reader,
        1,
        "pairing.confirm",
        serde_json::json!({"pairing": invite.pairing_id, "confirm_token": confirm_token}),
    )?;
    reader.get_mut().conn.send_close_notify();
    Ok(result)
}

/// `hc pairing exchange` (local endpoint): exchange on the session's
/// local socket, where the binding source is the local endpoint itself.
pub fn session_exchange_local(
    endpoint: &std::path::Path,
    pairing_id: &str,
    code: &str,
    guest_blob_b64: &str,
) -> Result<serde_json::Value, RpcError> {
    let stream = crate::platform::connect(endpoint).map_err(|e| {
        RpcError::new("unavailable", format!("cannot reach the pairing endpoint {}: {e}", endpoint.display()), "")
    })?;
    let mut reader = BufReader::new(stream);
    rpc(
        &mut reader,
        1,
        "pairing.exchange",
        serde_json::json!({"pairing": pairing_id, "code": code, "guest_blob": guest_blob_b64}),
    )
}

/// `hc pairing confirm` (local endpoint).
pub fn session_confirm_local(
    endpoint: &std::path::Path,
    pairing_id: &str,
    confirm_token: &str,
) -> Result<serde_json::Value, RpcError> {
    let stream = crate::platform::connect(endpoint).map_err(|e| {
        RpcError::new("unavailable", format!("cannot reach the pairing endpoint {}: {e}", endpoint.display()), "")
    })?;
    let mut reader = BufReader::new(stream);
    rpc(&mut reader, 1, "pairing.confirm", serde_json::json!({"pairing": pairing_id, "confirm_token": confirm_token}))
}

/// A parsed `hc-log://` hosted log invite. No secret inside: it
/// names the listener, log and certificate fingerprint. The member
/// token is the secret and travels separately, never inside this
/// string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogInvite {
    pub addr: SocketAddr,
    pub log_id: String,
    pub fingerprint: [u8; 32],
}

pub fn log_invite_string(addr: SocketAddr, log_id: &str, fingerprint: &[u8; 32]) -> String {
    format!("hc-log://{addr}/{log_id}?fp={}", fingerprint_hex(fingerprint))
}

pub fn parse_log_invite(text: &str) -> Result<LogInvite, RpcError> {
    let bad = || {
        RpcError::new(
            "usage",
            "not an hc-log invite",
            "paste the whole hc-log://… invite the host gave you, then your member token",
        )
    };
    let rest = text.trim().strip_prefix("hc-log://").ok_or_else(bad)?;
    let (authority, rest) = rest.split_once('/').ok_or_else(bad)?;
    let addr: SocketAddr = authority.parse().map_err(|_| bad())?;
    let (log_id, query) = rest.split_once('?').ok_or_else(bad)?;
    if log_id.is_empty() || log_id.len() > 64 || !log_id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(bad());
    }
    let mut fp = None;
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("fp", value)) => fp = parse_fingerprint(value),
            _ => return Err(bad()),
        }
    }
    Ok(LogInvite { addr, log_id: log_id.to_string(), fingerprint: fp.ok_or_else(bad)? })
}

/// Member append/read over LAN: verify the fingerprint in the TLS
/// handshake, then — and only then — send the member token.
pub fn log_rpc_lan(invite: &LogInvite, method: &str, params: serde_json::Value) -> Result<serde_json::Value, RpcError> {
    let mut reader = tls_reader(invite.addr, invite.fingerprint)?;
    let result = rpc(&mut reader, 1, method, params)?;
    reader.get_mut().conn.send_close_notify();
    Ok(result)
}

/// Member append/read on the log's local socket, where the binding
/// source is the local endpoint itself.
pub fn log_rpc_local(
    endpoint: &std::path::Path,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let stream = crate::platform::connect(endpoint).map_err(|e| {
        RpcError::new("unavailable", format!("cannot reach the hosted log endpoint {}: {e}", endpoint.display()), "")
    })?;
    let mut reader = BufReader::new(stream);
    rpc(&mut reader, 1, method, params)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_invite_round_trips_without_a_secret() {
        let fp = [3u8; 32];
        let text = log_invite_string("192.168.1.20:51234".parse().unwrap(), "log42", &fp);
        assert_eq!(text, format!("hc-log://192.168.1.20:51234/log42?fp={}", "03".repeat(32)));
        let parsed = parse_log_invite(&text).unwrap();
        assert_eq!(parsed.log_id, "log42");
        assert_eq!(parsed.fingerprint, fp);
        for junk in [
            "",
            "hc-pair://192.168.1.20:51234/log42?fp=00",
            "hc-log://192.168.1.20:51234/log42?fp=00&token=x",
            "hc-log://192.168.1.20:51234/../etc?fp=00",
        ] {
            assert!(parse_log_invite(junk).is_err(), "{junk}");
        }
    }

    #[test]
    fn invite_round_trips_and_rejects_junk() {
        let fp = [7u8; 32];
        let text = invite_string("192.168.1.20:51234".parse().unwrap(), "abc123", &fp, "hcs_token");
        assert_eq!(text, format!("hc-share://192.168.1.20:51234/abc123?fp={}&token=hcs_token", "07".repeat(32)));
        let parsed = parse_invite(&text).unwrap();
        assert_eq!(parsed.share_id, "abc123");
        assert_eq!(parsed.fingerprint, fp);
        assert_eq!(parsed.token, "hcs_token");
        for junk in [
            "",
            "https://192.168.1.20:51234/abc123?fp=00&token=x",
            "hc-share://192.168.1.20/abc123?fp=00&token=x",
            "hc-share://192.168.1.20:51234/abc123?token=x",
            "hc-share://192.168.1.20:51234/abc123?fp=zz&token=x",
            "hc-share://192.168.1.20:51234/abc123?fp=00&token=",
            "hc-share://192.168.1.20:51234/../etc?fp=00&token=x",
        ] {
            assert!(parse_invite(junk).is_err(), "{junk}");
        }
    }

    #[test]
    fn pairing_invite_round_trips_without_a_secret() {
        let fp = [9u8; 32];
        let text = pairing_invite_string("192.168.1.20:51234".parse().unwrap(), "abc123", &fp, "pair42");
        assert!(!text.contains("token"), "no secret in a pairing invite: {text}");
        let parsed = parse_pairing_invite(&text).unwrap();
        assert_eq!(parsed.share_id, "abc123");
        assert_eq!(parsed.pairing_id, "pair42");
        assert_eq!(parsed.fingerprint, fp);
        for junk in [
            "",
            "hc-share://192.168.1.20:51234/abc123?fp=00&token=x",
            "hc-share-pair://192.168.1.20:51234/abc123?fp=00",
            "hc-share-pair://192.168.1.20:51234/abc123?fp=00&pairing=x&token=y",
        ] {
            assert!(parse_pairing_invite(junk).is_err(), "{junk}");
        }
    }

    #[test]
    fn session_invite_round_trips_without_a_secret() {
        let fp = [5u8; 32];
        let text = session_invite_string("192.168.1.20:51234".parse().unwrap(), "pair42", &fp);
        assert_eq!(text, format!("hc-pair://192.168.1.20:51234/pair42?fp={}", "05".repeat(32)));
        let parsed = parse_session_invite(&text).unwrap();
        assert_eq!(parsed.pairing_id, "pair42");
        assert_eq!(parsed.fingerprint, fp);
        for junk in [
            "",
            "hc-share-pair://192.168.1.20:51234/abc123?fp=00&pairing=x",
            "hc-pair://192.168.1.20:51234/pair42?fp=00&token=y",
            "hc-pair://192.168.1.20:51234/../etc?fp=00",
        ] {
            assert!(parse_session_invite(junk).is_err(), "{junk}");
        }
    }

    #[test]
    fn each_share_gets_its_own_certificate() {
        let (_, a) = server_config("127.0.0.1".parse().unwrap()).unwrap();
        let (_, b) = server_config("127.0.0.1".parse().unwrap()).unwrap();
        assert_ne!(a, b, "one share's invite must not authenticate another share");
    }
}
