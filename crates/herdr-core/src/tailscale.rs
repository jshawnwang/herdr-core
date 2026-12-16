//! Opt-in Tailscale listener (peer side): WhoIs identity + allowlist
//! checked before any RPC, identity attached at dispatch. Deciding
//! code (config checks, allowlist, authorize, WhoIs parse, config
//! edit) is IO-free; the listener and LocalAPI call are the IO edge.
//! Design: docs/tailscale.md. Pairing/roles are later slices.

use serde::Deserialize;
use serde_json::Value;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_PORT: u16 = 7420;
pub const DEFAULT_WHOIS_SOCKET: &str = "/var/run/tailscale/tailscaled.sock";

/// `[tailscale]` in config.toml. Unknown keys error (deny_unknown_fields
/// inside the table only; the top level stays tolerant like today).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TailscaleConfig {
    pub enabled: bool,
    /// Tailnet IP to listen on (`tailscale ip -4`), optionally `:port`.
    /// Required to serve; `0.0.0.0`/`::` are always refused — no env,
    /// flag or config override exists in the shipped binary.
    pub bind: Option<String>,
    pub port: u16,
    /// WhoIs endpoint: tailscaled LocalAPI Unix socket path
    /// (default; macOS path may differ, unverified), or
    /// `vsock:2:<port>` for a host WhoIs shim when tailscale is a
    /// wasm/tsnet host node and no tailscaled runs in the guest.
    pub whois_socket: Option<String>,
    pub allow_users: Vec<String>,
    pub allow_devices: Vec<String>,
    pub allow_tags: Vec<String>,
    pub allow_capabilities: Vec<String>,
    /// Reserved pairing schema (design only): setting either refuses
    /// to serve rather than imply an unimplemented check.
    pub allow_public_keys: Vec<String>,
    pub pairing: PairingConfig,
    /// Reserved scoped grants (sharing Slice C): a DISTINCT table
    /// from the full allowlist, never parseable as a full allow
    /// entry. Non-empty refuses to serve in Slice A, like pairing;
    /// status must not imply grant enforcement.
    pub grants: Vec<GrantConfig>,
}

/// Reserved `[[tailscale.grants]]` entry (design only, Slice C).
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GrantConfig {
    pub user: Option<String>,
    pub device: Option<String>,
    pub tag: Option<String>,
    pub capability: Option<String>,
    pub scope: Option<String>,
    pub mode: Option<String>,
    pub expiry: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PairingConfig {
    pub enabled: bool,
}

impl Default for TailscaleConfig {
    fn default() -> Self {
        TailscaleConfig {
            enabled: false,
            bind: None,
            port: DEFAULT_PORT,
            whois_socket: None,
            allow_users: Vec::new(),
            allow_devices: Vec::new(),
            allow_tags: Vec::new(),
            allow_capabilities: Vec::new(),
            allow_public_keys: Vec::new(),
            pairing: PairingConfig::default(),
            grants: Vec::new(),
        }
    }
}

/// Where WhoIs answers come from. Both forms speak the same
/// LocalAPI HTTP request/response; only the transport differs.
#[derive(Debug, Clone, PartialEq)]
pub enum WhoisEndpoint {
    Unix(PathBuf),
    /// AF_VSOCK to the host (CID 2 only): the whois source is the
    /// allowlist's trust root, so it must be the machine hosting
    /// this guest, never another guest or a network peer. Vsock is
    /// a local VM channel, not tailnet-reachable.
    Vsock {
        cid: u32,
        port: u32,
    },
}

impl WhoisEndpoint {
    pub fn label(&self) -> String {
        match self {
            WhoisEndpoint::Unix(p) => p.display().to_string(),
            WhoisEndpoint::Vsock { cid, port } => format!("vsock:{cid}:{port}"),
        }
    }
}

impl TailscaleConfig {
    /// Parse `whois_socket`: a Unix path, or `vsock:2:<port>`.
    /// A malformed `vsock:` value is an error, never a fallback to
    /// treating it as a path (that would silently deny everyone
    /// with a confusing missing-socket reason, or worse, connect
    /// to an unintended file).
    pub fn whois_endpoint(&self) -> Result<WhoisEndpoint, String> {
        let Some(raw) = self.whois_socket.as_deref().filter(|s| !s.is_empty()) else {
            return Ok(WhoisEndpoint::Unix(PathBuf::from(DEFAULT_WHOIS_SOCKET)));
        };
        let Some(rest) = raw.strip_prefix("vsock:") else {
            return Ok(WhoisEndpoint::Unix(PathBuf::from(raw)));
        };
        let bad = || format!("whois_socket {raw:?}: use a Unix socket path or \"vsock:2:<port>\" (host WhoIs shim)");
        let (cid, port) = rest.split_once(':').ok_or_else(bad)?;
        let num =
            |s: &str| (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<u32>().ok()).flatten();
        let (Some(cid), Some(port)) = (num(cid), num(port)) else {
            return Err(bad());
        };
        if cid != 2 {
            return Err(format!(
                "whois_socket {raw:?}: vsock CID must be 2 (the host); the WhoIs source is the allowlist trust root, so another guest cannot answer it"
            ));
        }
        if !(1..=65535).contains(&port) {
            return Err(format!("whois_socket {raw:?}: vsock port must be 1-65535"));
        }
        Ok(WhoisEndpoint::Vsock { cid, port })
    }

    pub fn allowlist_is_empty(&self) -> bool {
        self.allow_users.is_empty()
            && self.allow_devices.is_empty()
            && self.allow_tags.is_empty()
            && self.allow_capabilities.is_empty()
    }

    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        let bind = self.bind.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
            "no bind address: set [tailscale] bind to this machine's tailnet IP (see `tailscale ip -4`)".to_string()
        })?;
        let addr = if let Ok(addr) = bind.parse::<SocketAddr>() {
            addr
        } else if let Ok(ip) = bind.parse::<IpAddr>() {
            SocketAddr::new(ip, self.port)
        } else {
            return Err(format!("bind {bind:?}: use a tailnet IP, like \"100.64.0.1\""));
        };
        if addr.ip().is_unspecified() {
            return Err(format!(
                "refusing to bind {addr}: hc RPC is shell-equivalent, so the listener must be one tailnet IP, never every interface"
            ));
        }
        Ok(addr)
    }

    pub fn bind_warnings(&self, addr: SocketAddr) -> Vec<String> {
        match classify(addr.ip()) {
            BindClass::Tailnet => Vec::new(),
            BindClass::Loopback => {
                vec![format!("WARNING: binding loopback {addr} — partial/test only, no tailnet peer can reach this")]
            }
            // check_serve refuses Other before this can be Configured;
            // keep the warning as defense if called directly.
            BindClass::Other => vec![format!(
                "WARNING: bind {addr} is not a tailnet address (100.64.0.0/10 or fd7a:115c:a1e0::/48); refusing to serve on it"
            )],
        }
    }

    /// Fail-closed checks before listening. Err = listener stays DOWN
    /// (degraded), local core unaffected.
    pub fn check_serve(&self) -> Result<SocketAddr, String> {
        if !self.enabled {
            return Err("disabled: run `hc tailscale enable`".into());
        }
        if !self.grants.is_empty() {
            return Err(
                "scoped grants are reserved ([[tailscale.grants]] is not implemented in this slice): refusing to serve rather than imply grant enforcement"
                    .into(),
            );
        }
        if self.pairing.enabled || !self.allow_public_keys.is_empty() {
            return Err(
                "pairing is design-only ([tailscale.pairing] / allow_public_keys are reserved, unimplemented): refusing to serve rather than imply a check that does not happen"
                    .into(),
            );
        }
        // Bind safety before the allowlist: `enable` stages an
        // empty allowlist as degraded, and that staging must never
        // write a LAN/public bind.
        let addr = self.listen_addr()?;
        if classify(addr.ip()) == BindClass::Other {
            return Err(format!(
                "refusing to bind {addr}: not a tailnet address (100.64.0.0/10 or fd7a:115c:a1e0::/48) and not loopback; LAN/public binds would expose shell-equivalent RPC beyond the tailnet — set bind to this machine's tailnet IP (see `tailscale ip -4`)"
            ));
        }
        // Malformed whois endpoint refuses before the allowlist
        // staging step, so `enable` never writes it.
        self.whois_endpoint()?;
        if self.allowlist_is_empty() {
            return Err(
                "allowlist is empty, refusing to start: add at least one of allow_users / allow_devices / allow_tags / allow_capabilities (`hc tailscale allow user <login>`)"
                    .into(),
            );
        }
        Ok(addr)
    }

    /// Render the `[tailscale]` table (config edits; comments inside
    /// the table are lost, everything outside is preserved).
    pub fn render(&self) -> String {
        fn list(values: &[String]) -> String {
            format!("[{}]", values.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>().join(", "))
        }
        let mut out = String::from("[tailscale]\n");
        out.push_str(&format!("enabled = {}\n", self.enabled));
        if let Some(bind) = &self.bind {
            out.push_str(&format!("bind = {bind:?}\n"));
        }
        out.push_str(&format!("port = {}\n", self.port));
        if let Some(whois) = &self.whois_socket {
            out.push_str(&format!("whois_socket = {whois:?}\n"));
        }
        out.push_str(&format!("allow_users = {}\n", list(&self.allow_users)));
        out.push_str(&format!("allow_devices = {}\n", list(&self.allow_devices)));
        out.push_str(&format!("allow_tags = {}\n", list(&self.allow_tags)));
        out.push_str(&format!("allow_capabilities = {}\n", list(&self.allow_capabilities)));
        if !self.allow_public_keys.is_empty() {
            out.push_str(&format!("allow_public_keys = {}\n", list(&self.allow_public_keys)));
        }
        if self.pairing.enabled {
            out.push_str("\n[tailscale.pairing]\nenabled = true\n");
        }
        for g in &self.grants {
            out.push_str("\n[[tailscale.grants]]\n");
            for (k, v) in [
                ("user", &g.user),
                ("device", &g.device),
                ("tag", &g.tag),
                ("capability", &g.capability),
                ("scope", &g.scope),
                ("mode", &g.mode),
            ] {
                if let Some(v) = v {
                    out.push_str(&format!("{k} = {v:?}\n"));
                }
            }
            if let Some(expiry) = g.expiry {
                out.push_str(&format!("expiry = {expiry}\n"));
            }
        }
        out
    }
}

#[derive(Debug, PartialEq)]
pub enum BindClass {
    Tailnet,
    Loopback,
    Other,
}

/// Tailscale addresses: 100.64.0.0/10 and fd7a:115c:a1e0::/48.
pub fn classify(ip: IpAddr) -> BindClass {
    if ip.is_loopback() {
        return BindClass::Loopback;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 100 && (64..128).contains(&o[1]) { BindClass::Tailnet } else { BindClass::Other }
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0 { BindClass::Tailnet } else { BindClass::Other }
        }
    }
}

/// Table header? `Some(true)` for `[tailscale]` / `[tailscale.*]`
/// / `[[tailscale.*]]` (known or unknown subtable), `Some(false)`
/// for any other table, `None` for a non-header line (so a
/// multi-line array value inside a table cannot flip the state).
fn table_header(line: &str) -> Option<bool> {
    let t = line.trim();
    let (inner, rest) = if let Some(rest) = t.strip_prefix("[[") {
        rest.split_once("]]")?
    } else if let Some(rest) = t.strip_prefix('[') {
        rest.split_once(']')?
    } else {
        return None;
    };
    let rest = rest.trim();
    if !rest.is_empty() && !rest.starts_with('#') {
        return None;
    }
    let mut keys = inner.split('.').map(|k| k.trim().trim_matches(['"', '\'']));
    let first = keys.next()?;
    let bare = |k: &str| !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !bare(first) || !keys.all(bare) {
        return None;
    }
    Some(first == "tailscale")
}

/// Replace/append the `[tailscale]` table and ALL its subtables
/// (`[tailscale.pairing]`, `[[tailscale.grants]]`, unknown
/// `[tailscale.*]`) in config text, preserving everything else
/// byte-for-byte. Stripping only some subtables would duplicate
/// the rest on every edit (grants especially: array-of-tables).
pub fn edit_config_text(text: &str, cfg: &TailscaleConfig) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut in_table = false;
    for line in text.lines() {
        if let Some(is_tailscale) = table_header(line) {
            in_table = is_tailscale;
        }
        if !in_table {
            kept.push(line);
        }
    }
    let mut out = kept.join("\n");
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&cfg.render());
    out
}

/// Who a peer is, from tailscaled WhoIs. No secrets in here.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Identity {
    pub user: Option<String>,
    /// MagicDNS name (`Node.Name`) ONLY: the one device value
    /// `allow_devices` may match.
    pub device: Option<String>,
    /// `Node.Hostinfo.Hostname`: audit detail only, NEVER an
    /// allowlist match (a hostname is not a tailnet identity).
    pub hostname: Option<String>,
    pub tags: Vec<String>,
    pub capabilities: Vec<String>,
}

impl Identity {
    /// No auth-bearing field (hostname alone does not count).
    pub fn is_empty(&self) -> bool {
        self.user.is_none() && self.device.is_none() && self.tags.is_empty() && self.capabilities.is_empty()
    }
    pub fn describe(&self) -> String {
        format!(
            "user={} device={} hostname={} tags=[{}] capabilities=[{}]",
            self.user.as_deref().unwrap_or("-"),
            self.device.as_deref().unwrap_or("-"),
            self.hostname.as_deref().unwrap_or("-"),
            self.tags.join(","),
            self.capabilities.join(",")
        )
    }
}

/// The authenticated Tailscale caller on a connection.
#[derive(Debug, Clone)]
pub struct Caller {
    pub peer: SocketAddr,
    pub identity: Identity,
    /// Allowlist dimension that admitted it, e.g. "user a@example.com".
    pub via: String,
}

impl TailscaleConfig {
    /// `Some("user …")` naming the matched dimension, or None to deny.
    /// Exact match; device names also match without a trailing dot.
    pub fn check_identity(&self, id: &Identity) -> Option<String> {
        if let Some(user) = &id.user
            && self.allow_users.iter().any(|u| u == user)
        {
            return Some(format!("user {user}"));
        }
        if let Some(device) = &id.device {
            let bare = device.trim_end_matches('.');
            if self.allow_devices.iter().any(|d| d.trim_end_matches('.') == bare) {
                return Some(format!("device {device}"));
            }
        }
        for tag in &id.tags {
            if self.allow_tags.iter().any(|t| t == tag) {
                return Some(format!("tag {tag}"));
            }
        }
        for cap in &id.capabilities {
            if self.allow_capabilities.iter().any(|c| c == cap) {
                return Some(format!("capability {cap}"));
            }
        }
        None
    }
}

/// Per-method authorization seam: common `access::authorize`.
pub fn authorize(method: &str, routed: bool) -> Result<(), String> {
    let principal = crate::access::Principal::TailscalePeer {
        peer: "0.0.0.0:0".parse().unwrap(),
        identity: Identity::default(),
        via: String::new(),
    };
    crate::access::authorize(&principal, method, &Value::Null, routed)
}

pub fn method_class(method: &str) -> &'static str {
    match method.split('.').next().unwrap_or("") {
        "terminal" => "terminal",
        "machine" => "machine",
        "events" => "events",
        "hello" => "hello",
        "server" => "server",
        "network" => "network",
        _ => "other",
    }
}

/// Tolerant parse of the LocalAPI whois response (`Node.Name/Tags/
/// CapMap`, `UserProfile.LoginName`, top-level `CapMap`). Missing
/// fields are absent from the identity and cannot match; an entirely
/// empty identity is an error, and errors deny.
pub fn parse_whois(body: &str) -> Result<Identity, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("whois: bad LocalAPI JSON: {e}"))?;
    let node = v.get("Node");
    let str_at = |v: Option<&Value>| v.and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    let user = str_at(v.pointer("/UserProfile/LoginName"));
    // Device match is Node.Name (MagicDNS) only. Hostinfo.Hostname
    // is kept for audit detail and must never satisfy allow_devices.
    let device = str_at(node.and_then(|n| n.get("Name")));
    let hostname = str_at(node.and_then(|n| n.pointer("/Hostinfo/Hostname")));
    let tags = node
        .and_then(|n| n.get("Tags"))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    let mut capabilities: Vec<String> = Vec::new();
    for map in [node.and_then(|n| n.get("CapMap")), v.get("CapMap")] {
        if let Some(obj) = map.and_then(Value::as_object) {
            for key in obj.keys() {
                if !capabilities.contains(key) {
                    capabilities.push(key.clone());
                }
            }
        }
    }
    let id = Identity { user, device, hostname, tags, capabilities };
    if id.is_empty() {
        return Err("whois: LocalAPI returned no identity for this peer".into());
    }
    Ok(id)
}

/// LocalAPI whois request target. The peer `SocketAddr` is
/// percent-encoded: an IPv6 peer (`[fd7a:…]:7420`) raw in a query
/// string is malformed and tailscaled would not parse it back.
pub fn whois_request_target(peer: SocketAddr) -> String {
    let mut out = String::from("/localapi/v0/whois?addr=");
    for b in peer.to_string().bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn audit_line(peer: SocketAddr, identity: Option<&Identity>, decision: &str, detail: &str) -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!(
        "core: tailscale audit time={secs} peer={peer} {} decision={decision} {detail}",
        identity.map(|i| i.describe()).unwrap_or_else(|| "user=- device=- hostname=- tags=[] capabilities=[]".into())
    )
}

pub fn audit(peer: SocketAddr, identity: Option<&Identity>, decision: &str, detail: &str) {
    let _ = writeln!(std::io::stderr(), "{}", audit_line(peer, identity, decision, detail));
}

/// Listener state as `hc tailscale status` reports it: never looks
/// enabled when it is not listening.
#[derive(Debug, PartialEq)]
pub enum Status {
    Disabled,
    Degraded(String),
    /// Config would serve; whether a core is actually listening
    /// right now is unknown from config state alone.
    Configured(SocketAddr, Vec<String>),
}

pub fn status(cfg: &TailscaleConfig) -> Status {
    if !cfg.enabled {
        return Status::Disabled;
    }
    match cfg.check_serve() {
        Ok(addr) => Status::Configured(addr, cfg.bind_warnings(addr)),
        Err(reason) => Status::Degraded(reason),
    }
}

/// Start the listener beside remote/network in `server::serve`.
/// Broken config: loud log, listener DOWN, local core unaffected.
pub fn start(core: &Arc<crate::runtime::Core>) {
    let cfg = match crate::config::load(&core.paths.config) {
        Ok(c) => c.tailscale.unwrap_or_default(),
        Err(e) => {
            // A broken config file must not brick local hc, and must
            // never silently look enabled: no listener, loud log.
            eprintln!("core: tailscale listener DOWN (degraded): config unreadable: {}", e.message);
            return;
        }
    };
    match status(&cfg) {
        Status::Disabled => {}
        Status::Degraded(reason) => {
            eprintln!(
                "core: tailscale listener DOWN (degraded): {reason}; fix [tailscale] in config.toml and restart the core"
            );
        }
        Status::Configured(addr, warnings) => {
            for w in &warnings {
                eprintln!("core: tailscale {w}");
            }
            let core = core.clone();
            tokio::spawn(async move {
                match tokio::net::TcpListener::bind(addr).await {
                    Ok(listener) => {
                        eprintln!("core: tailscale listening on {addr} (WhoIs allowlist, audit on)");
                        accept_loop(core, listener, Arc::new(cfg)).await;
                    }
                    Err(e) => {
                        eprintln!("core: tailscale listener DOWN (degraded): bind {addr} failed: {e}");
                    }
                }
            });
        }
    }
}

async fn accept_loop(core: Arc<crate::runtime::Core>, listener: tokio::net::TcpListener, cfg: Arc<TailscaleConfig>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let (core, cfg) = (core.clone(), cfg.clone());
                tokio::spawn(async move { serve_peer(core, stream, peer, cfg).await });
            }
            Err(e) => {
                eprintln!("core: tailscale accept failed: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        }
    }
}

/// WhoIs first; deny = one JSON-RPC error line + close + audit.
async fn serve_peer(
    core: Arc<crate::runtime::Core>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    cfg: Arc<TailscaleConfig>,
) {
    use tokio::io::AsyncWriteExt;
    // check_serve validated this; a parse error here still denies.
    let endpoint = cfg.whois_endpoint();
    let whois =
        tokio::task::spawn_blocking(move || endpoint.and_then(|e| crate::platform::tailscale_whois(&e, peer))).await;
    let identity = match whois {
        Ok(Ok(body)) => parse_whois(&body),
        Ok(Err(e)) => Err(e),
        Err(e) => Err(format!("whois: {e}")),
    };
    let (read, mut write) = crate::platform::tailscale_split(stream);
    let deny = |kind: &str, message: String| {
        let err = crate::rpc::RpcError::new(kind, message, "see `hc tailscale status` on that machine");
        format!("{}\n", serde_json::json!({"jsonrpc": "2.0", "id": null, "error": err.to_json()}))
    };
    let caller = match identity {
        Err(e) => {
            audit(peer, None, "deny", &format!("reason={e:?}"));
            let _ =
                write.write_all(deny("unavailable", format!("tailscale identity unavailable: {e}")).as_bytes()).await;
            return;
        }
        Ok(id) => match cfg.check_identity(&id) {
            None => {
                audit(peer, Some(&id), "deny", "reason=\"not on the allowlist\"");
                let _ = write
                    .write_all(deny("denied", "this tailscale identity is not on the allowlist".into()).as_bytes())
                    .await;
                return;
            }
            Some(via) => {
                audit(peer, Some(&id), "allow", &format!("via={via:?}"));
                Caller { peer, identity: id, via }
            }
        },
    };
    let _ =
        crate::server::connection_as(core, read, write, Some(Arc::new(caller)), crate::server::Endpoint::Main).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(text: &str) -> TailscaleConfig {
        #[derive(Deserialize, Default)]
        struct F {
            tailscale: Option<TailscaleConfig>,
        }
        toml::from_str::<F>(text).unwrap().tailscale.unwrap_or_default()
    }

    #[test]
    fn config_parse_and_refusals() {
        let c = cfg("[tailscale]\nenabled = true\nbind = \"100.64.0.1\"\nallow_users = [\"a@example.com\"]\n");
        assert_eq!(c.check_serve().unwrap(), "100.64.0.1:7420".parse::<SocketAddr>().unwrap());
        assert!(toml::from_str::<crate::config::Config>("[tailscale]\nallow_everyone = true\n").is_err());
        for (text, needle) in [
            ("[tailscale]\nbind = \"100.64.0.1\"\nallow_users = [\"a\"]\n", "disabled"),
            ("[tailscale]\nenabled = true\nbind = \"100.64.0.1\"\n", "allowlist is empty"),
            ("[tailscale]\nenabled = true\nbind = \"0.0.0.0\"\nallow_users = [\"a\"]\n", "refusing to bind"),
            ("[tailscale]\nenabled = true\nbind = \"::\"\nallow_users = [\"a\"]\n", "refusing to bind"),
            ("[tailscale]\nenabled = true\nallow_users = [\"a\"]\n", "no bind"),
            (
                "[tailscale]\nenabled = true\nbind = \"100.64.0.1\"\nallow_users = [\"a\"]\n[tailscale.pairing]\nenabled = true\n",
                "design-only",
            ),
            (
                "[tailscale]\nenabled = true\nbind = \"100.64.0.1\"\nallow_users = [\"a\"]\nallow_public_keys = [\"k\"]\n",
                "design-only",
            ),
            // LAN / public / non-tailnet v6 binds refuse, not warn.
            ("[tailscale]\nenabled = true\nbind = \"192.168.1.2\"\nallow_users = [\"a\"]\n", "not a tailnet address"),
            ("[tailscale]\nenabled = true\nbind = \"203.0.113.9\"\nallow_users = [\"a\"]\n", "not a tailnet address"),
            ("[tailscale]\nenabled = true\nbind = \"fd00::1\"\nallow_users = [\"a\"]\n", "not a tailnet address"),
            (
                "[tailscale]\nenabled = true\nbind = \"100.64.0.1\"\nallow_users = [\"a\"]\n[[tailscale.grants]]\nuser = \"g@example.com\"\nscope = \"t1\"\nmode = \"view\"\n",
                "reserved",
            ),
        ] {
            assert!(cfg(text).check_serve().unwrap_err().contains(needle), "{text}");
        }
        // Degraded, never looks enabled; disabled is its own state.
        assert_eq!(status(&cfg("")), Status::Disabled);
        assert!(matches!(status(&cfg("[tailscale]\nenabled = true\n")), Status::Degraded(_)));
        assert_eq!(classify("100.127.0.1".parse().unwrap()), BindClass::Tailnet);
        assert_eq!(classify("192.168.1.2".parse().unwrap()), BindClass::Other);
        // Other bind = degraded with the refusal as reason, never Ready.
        let lan = cfg("[tailscale]\nenabled = true\nbind = \"192.168.1.2\"\nallow_users = [\"a\"]\n");
        // Even with an empty allowlist (enable's staged step), the
        // LAN refusal wins so enable never stages that bind.
        let lan_empty = cfg("[tailscale]\nenabled = true\nbind = \"192.168.1.2\"\n");
        assert!(lan_empty.check_serve().unwrap_err().contains("not a tailnet address"));
        assert!(matches!(status(&lan), Status::Degraded(r) if r.contains("not a tailnet address")));
        // Tailnet v6 and loopback (warning only) still serve.
        assert!(
            cfg("[tailscale]\nenabled = true\nbind = \"fd7a:115c:a1e0::1\"\nallow_users = [\"a\"]\n")
                .check_serve()
                .is_ok()
        );
        assert!(
            cfg("[tailscale]\nenabled = true\nbind = \"127.0.0.1\"\nallow_users = [\"a\"]\n").check_serve().is_ok()
        );
        assert!(
            cfg("[tailscale]\nbind = \"127.0.0.1\"\n").bind_warnings("127.0.0.1:7420".parse().unwrap())[0]
                .contains("partial/test")
        );
    }

    #[test]
    fn allowlist_dimensions_and_whois_parse() {
        let id = parse_whois(
            r#"{"Node":{"Name":"phone.example.ts.net.","Tags":["tag:phone"],"CapMap":{"example.com/cap/hc":[]}},"UserProfile":{"LoginName":"a@example.com"}}"#,
        )
        .unwrap();
        for (text, dim) in [
            ("allow_users = [\"a@example.com\"]", "user"),
            ("allow_devices = [\"phone.example.ts.net\"]", "device"),
            ("allow_tags = [\"tag:phone\"]", "tag"),
            ("allow_capabilities = [\"example.com/cap/hc\"]", "capability"),
        ] {
            let c = cfg(&format!("[tailscale]\n{text}\n"));
            assert!(c.check_identity(&id).unwrap().starts_with(dim), "{dim}");
        }
        assert_eq!(cfg("[tailscale]\nallow_users = [\"b@example.com\"]\n").check_identity(&id), None);
        // Hostname is audit detail only: Node.Name absent, Hostinfo
        // hostname present -> no device, allow_devices cannot match
        // it, and with no other identity field WhoIs denies.
        let host_only = parse_whois(r#"{"Node":{"Hostinfo":{"Hostname":"phone"}}}"#);
        assert!(host_only.is_err(), "hostname alone is no identity: {host_only:?}");
        let with_host = parse_whois(
            r#"{"Node":{"Name":"phone.example.ts.net.","Hostinfo":{"Hostname":"phone"}},"UserProfile":{"LoginName":"b@example.com"}}"#,
        )
        .unwrap();
        assert_eq!(with_host.hostname.as_deref(), Some("phone"));
        assert!(with_host.describe().contains("hostname=phone"));
        assert_eq!(cfg("[tailscale]\nallow_devices = [\"phone\"]\n").check_identity(&with_host), None);
        assert!(cfg("[tailscale]\nallow_devices = [\"phone.example.ts.net\"]\n").check_identity(&with_host).is_some());
        assert!(parse_whois("{}").is_err());
        assert!(parse_whois("not json").is_err());
    }

    #[test]
    fn authorize_v1_full_minus_admin() {
        for ok in
            ["hello", "terminal.list", "terminal.send", "machine.exec", "machine.list", "events.subscribe", "file.read"]
        {
            assert!(authorize(ok, false).is_ok(), "{ok}");
        }
        for no in [
            "server.stop",
            "server.restart",
            "network.reload",
            "network.invite.create",
            "machine.add",
            "machine.rm",
            "machine.rename",
        ] {
            assert!(authorize(no, false).is_err(), "{no}");
        }
        assert!(authorize("terminal.list", true).is_err(), "routed/transitive denied");
    }

    #[test]
    fn config_edit_preserves_the_rest() {
        let before = "# mine\nshell = [\"nu\"]\n\n[tailscale]\nenabled = false\n# inside comment\n\n[other]\nx = 1\n";
        let mut c = cfg("[tailscale]\nenabled = true\nbind = \"100.64.0.1\"\nallow_users = [\"a\"]\n");
        let after = edit_config_text(before, &c);
        assert!(after.contains("# mine\nshell = [\"nu\"]"));
        assert!(after.contains("[other]\nx = 1"));
        assert!(!after.contains("inside comment"));
        let reparsed: crate::config::Config = toml::from_str(&after).unwrap();
        assert!(reparsed.tailscale.unwrap().enabled);
        c.enabled = false;
        assert!(edit_config_text("", &c).starts_with("[tailscale]"));
    }

    #[test]
    fn config_edit_strips_all_subtables_no_duplication() {
        // Grants + pairing present: one edit keeps exactly one copy
        // of each, reparses to the same config, second edit is a
        // no-op (array-of-tables must not grow per edit).
        let before = "# mine\nshell = [\"nu\"]\n\n[tailscale]\nenabled = true\nbind = \"100.64.0.1\"\nallow_users = [\"a@example.com\"]\n\n[[tailscale.grants]]\nuser = \"g@example.com\"\nscope = \"t1\"\nmode = \"view\"\n\n[tailscale.pairing]\nenabled = true\n\n[other]\nx = 1\n";
        let c = cfg(before);
        let after = edit_config_text(before, &c);
        assert_eq!(after.matches("[[tailscale.grants]]").count(), 1, "{after}");
        assert_eq!(after.matches("[tailscale.pairing]").count(), 1, "{after}");
        assert!(after.contains("# mine") && after.contains("[other]\nx = 1"));
        let reparsed: crate::config::Config = toml::from_str(&after).unwrap();
        assert_eq!(reparsed.tailscale.as_ref(), Some(&c));
        let again = edit_config_text(&after, reparsed.tailscale.as_ref().unwrap());
        assert_eq!(again, after, "second edit must not duplicate subtables");
        // Unknown [tailscale.*] subtables are stripped consistently,
        // not left behind to collide with the rendered table.
        let with_unknown = format!("{before}\n[tailscale.future]\nx = 1\n\n[[tailscale.future_list]]\ny = 2\n");
        let cleaned = edit_config_text(&with_unknown, &c);
        assert!(!cleaned.contains("future"), "{cleaned}");
        assert_eq!(cleaned.matches("[[tailscale.grants]]").count(), 1);
        let reparsed: crate::config::Config = toml::from_str(&cleaned).unwrap();
        assert_eq!(reparsed.tailscale.as_ref(), Some(&c));
    }

    #[test]
    fn whois_endpoint_unix_default_and_vsock() {
        assert_eq!(cfg("").whois_endpoint().unwrap(), WhoisEndpoint::Unix(PathBuf::from(DEFAULT_WHOIS_SOCKET)));
        assert_eq!(
            cfg("[tailscale]\nwhois_socket = \"/run/ts.sock\"\n").whois_endpoint().unwrap(),
            WhoisEndpoint::Unix(PathBuf::from("/run/ts.sock"))
        );
        let vsock = cfg("[tailscale]\nwhois_socket = \"vsock:2:7421\"\n");
        assert_eq!(vsock.whois_endpoint().unwrap(), WhoisEndpoint::Vsock { cid: 2, port: 7421 });
        assert_eq!(vsock.whois_endpoint().unwrap().label(), "vsock:2:7421");
        // Malformed vsock never falls back to a path; non-host CID
        // and bad ports refuse plainly, and check_serve degrades
        // (enable writes nothing) instead of serving.
        for (raw, needle) in [
            ("vsock:2", "vsock:2:<port>"),
            ("vsock:2:7421:9", "vsock:2:<port>"),
            ("vsock:host:7421", "vsock:2:<port>"),
            ("vsock:2:http", "vsock:2:<port>"),
            ("vsock:2:-1", "vsock:2:<port>"),
            ("vsock:0:7421", "CID must be 2"),
            ("vsock:1:7421", "CID must be 2"),
            ("vsock:3:7421", "CID must be 2"),
            ("vsock:2:0", "port must be 1-65535"),
            ("vsock:2:65536", "port must be 1-65535"),
        ] {
            let c = cfg(&format!(
                "[tailscale]\nenabled = true\nbind = \"100.64.0.1\"\nallow_devices = [\"phone.example.ts.net\"]\nwhois_socket = {raw:?}\n"
            ));
            assert!(c.whois_endpoint().unwrap_err().contains(needle), "{raw}");
            assert!(c.check_serve().unwrap_err().contains(needle), "{raw}");
            assert!(matches!(status(&c), Status::Degraded(_)), "{raw}");
        }
        // Valid vsock serves (allow_devices: a host shim answers
        // device name only) and round-trips through config edits.
        let ok = cfg(
            "[tailscale]\nenabled = true\nbind = \"100.64.0.1\"\nallow_devices = [\"phone.example.ts.net\"]\nwhois_socket = \"vsock:2:7421\"\n",
        );
        assert!(ok.check_serve().is_ok());
        let edited = edit_config_text("# mine\n", &ok);
        assert!(edited.contains("whois_socket = \"vsock:2:7421\""), "{edited}");
        let reparsed: crate::config::Config = toml::from_str(&edited).unwrap();
        assert_eq!(reparsed.tailscale.as_ref(), Some(&ok));
        assert_eq!(edit_config_text(&edited, &ok), edited);
    }

    #[test]
    fn vsock_whois_failure_is_plain_deny() {
        // No host shim in the test environment: connect must fail
        // plainly (deny upstream), never hang or fabricate. If a
        // shim ever answers here, the shape is still checked.
        let endpoint = WhoisEndpoint::Vsock { cid: 2, port: 7421 };
        match crate::platform::tailscale_whois(&endpoint, "100.64.0.2:1234".parse().unwrap()) {
            Err(e) => assert!(e.contains("whois"), "{e}"),
            Ok(_) => {} // a real shim answered; guest leg is the verify
        }
    }

    #[test]
    fn whois_target_percent_encodes_peer() {
        assert_eq!(
            whois_request_target("[fd7a:115c:a1e0::1]:7420".parse().unwrap()),
            "/localapi/v0/whois?addr=%5Bfd7a%3A115c%3Aa1e0%3A%3A1%5D%3A7420"
        );
        assert_eq!(
            whois_request_target("100.64.0.2:1234".parse().unwrap()),
            "/localapi/v0/whois?addr=100.64.0.2%3A1234"
        );
    }
}
