//! The core daemon: one per session, guarded by a lock, serving a local socket
//! (a named pipe on Windows).

use crate::api::{self, CoreInfo};
use crate::paths::Paths;
use crate::platform::{self, AsyncListener};
use crate::rpc::{self, RpcError};
use crate::runtime::Core;
use crate::wire::{self, Conn};
use serde_json::Value;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

tokio::task_local! {
    static CANCEL_ON_DISCONNECT: Arc<Cancellation>;
}

struct Cancellation {
    send: bool,
    cancelled: tokio::sync::watch::Sender<bool>,
}

impl Cancellation {
    fn for_request(request: &Value) -> Option<Arc<Self>> {
        let send = request["method"] == "terminal.send";
        (send || (request["method"] == "terminal.run" && request["params"]["wait"] == true))
            .then(|| Arc::new(Self { send, cancelled: tokio::sync::watch::Sender::new(false) }))
    }

    fn cancel(&self) {
        self.cancelled.send_replace(true);
    }
}

pub(crate) fn check_cancelled() -> Result<(), RpcError> {
    if CANCEL_ON_DISCONNECT.try_with(|c| c.send && *c.cancelled.borrow()).unwrap_or(false) {
        Err(RpcError::new("cancelled", "send cancelled before typing", "send again if still needed"))
    } else {
        Ok(())
    }
}

pub(crate) fn cancelled() -> RpcError {
    RpcError::new("cancelled", "caller cancelled the request", "check the terminal before retrying")
}

pub(crate) async fn request_cancelled() {
    let Ok(mut cancelled) = CANCEL_ON_DISCONNECT.try_with(|c| c.cancelled.subscribe()) else {
        return std::future::pending().await;
    };
    let _ = cancelled.wait_for(|&cancelled| cancelled).await;
}

type Reader = BufReader<platform::AsyncRead>;
type Writer = platform::AsyncWrite;

pub fn serve() -> io::Result<()> {
    platform::raise_nofile_limit();
    let paths = Paths::from_env().map_err(|e| io::Error::other(e.message))?;
    paths.create_dirs()?;
    let mut lock =
        std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(paths.state.join("core.lock"))?;
    // Someone else holds the lock: they serve (or are handing over to whoever
    // starts the next core). Waiting here would start an unwanted core after a stop.
    if !platform::try_lock(&lock) {
        eprintln!("core: not serving: core.lock is held by another process");
        return Ok(());
    }
    // A core of another state on this socket (another HOME or XDG_STATE_HOME):
    // adopting would take its holders and end their programs.
    if crate::client::connect_existing(&paths).is_some() {
        return Err(io::Error::other(format!("another core already listens at {}", paths.socket.display())));
    }
    // Where we listen, for clients whose env points elsewhere.
    lock.set_len(0)?;
    io::Write::write_all(&mut lock, paths.socket.as_os_str().as_encoded_bytes())?;
    // The winning serve is still single-threaded, including when launched by an old holder.
    let _ = platform::login_session();
    unsafe { crate::restart::restore(&paths) };
    // Shares are in memory only: a leftover share socket from a previous
    // core must never resurrect one. Clean them before anyone connects.
    if let Some(dir) = paths.socket.parent() {
        let stem = paths.socket.file_stem().and_then(|s| s.to_str()).unwrap_or("core");
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if (name.starts_with(&format!("{stem}.share-"))
                    || name.starts_with(&format!("{stem}.pair-"))
                    || name.starts_with(&format!("{stem}.log-")))
                    && name.ends_with(".sock")
                {
                    platform::remove_endpoint(&entry.path());
                }
            }
        }
    }
    let info = load_identity(&paths.state, platform::machine_id())?;
    let socket = paths.socket.clone();
    let _shutdown_watch = platform::monitor_host_shutdown();
    // Adopt the holder's terminals before anyone can talk to us.
    let core = Core::start(paths, info)?;
    let bound = AsyncListener::bind(&socket)?;

    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        let mut listener = AsyncListener::serve(bound)?;
        platform::start_logout_linger();
        crate::restart::discard(&core.paths);
        let kept = core.clone();
        tokio::spawn(async move {
            kept.clone().recover_kept(true).await;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                kept.clone().recover_kept(false).await;
                sweep_shares(&kept);
            }
        });
        if let Some(jobs) = core.jobs_rx.lock().unwrap_or_else(|p| p.into_inner()).take() {
            tokio::spawn(core.clone().run_jobs(jobs));
        }
        start_hosted_logs(&core);
        crate::remote::start_all(&core);
        crate::tailscale::start(&core);
        if let Err(err) = crate::network::reload(&core) {
            eprintln!("core: network unavailable: {err}");
        }
        tokio::spawn(core.clone().watch_foreground());
        tokio::spawn(core.clone().save_when_due());
        tokio::spawn(core.clone().expire_image_answers());
        tokio::spawn(core.clone().expire_reaches());
        let term = platform::termination();
        tokio::pin!(term);
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((read, write)) => {
                            tokio::spawn(connection(core.clone(), read, write, Endpoint::Main));
                        }
                        Err(err) => {
                            eprintln!("core: accept failed: {err}");
                            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        }
                    }
                }
                _ = core.stop.notified() => break,
                // Keep programs/screens, but only an explicit restart preserves environment.
                _ = &mut term => {
                    crate::restart::on_sigterm(&core);
                    break;
                }
            }
        }
        platform::remove_endpoint(&socket);
        let share_paths: Vec<_> = core.lock().share_endpoints.drain().map(|(_, (path, task))| (path, task)).collect();
        for (path, task) in share_paths {
            task.abort();
            platform::remove_endpoint(&path);
        }
        for (_, (_, _, task)) in core.lock().share_lan.drain() {
            task.abort();
        }
        let pairing_paths: Vec<_> =
            core.lock().pairing_endpoints.drain().map(|(_, (path, task))| (path, task)).collect();
        for (path, task) in pairing_paths {
            task.abort();
            platform::remove_endpoint(&path);
        }
        for (_, (_, _, task)) in core.lock().pairing_lan.drain() {
            task.abort();
        }
        let log_paths: Vec<_> = core.lock().log_endpoints.drain().map(|(_, (path, task))| (path, task)).collect();
        for (path, task) in log_paths {
            task.abort();
            platform::remove_endpoint(&path);
        }
        for (_, (_, _, task)) in core.lock().log_lan.drain() {
            task.abort();
        }
        finish(&core).await
    })
}

/// Finish queued registry work before the runtime cancels its tasks (which still own Core).
pub(crate) async fn finish(core: &Core) -> io::Result<()> {
    if core.restart.load(std::sync::atomic::Ordering::SeqCst) {
        core.handover().await?;
    }
    if let Err(e) = core.flush_saved().await {
        let _ = writeln!(io::stderr(), "core: final registry flush failed: {}", e.message);
    }
    Ok(())
}

/// core.json: the identity, and the system's machine id it was made on.
#[derive(serde::Serialize, serde::Deserialize)]
struct Identity {
    #[serde(flatten)]
    info: CoreInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_id: Option<String>,
}

/// What a copy of another machine's disk must not bring along: that
/// machine's terminals, screens, files, execs and the cores that dialed it.
/// Kept: the machines it reaches and the clients' docs (settings, not life).
const CLONE_FORGETS: &[&str] = &["terminals.json", "peers.json", "screens", "files", "execs"];

/// Permanent core identity: created on first start, kept until state is
/// wiped, or until the disk turns up under another machine id (a snapshot,
/// an image): then this is a new machine, with a new id and none of the
/// old one's life. A hostname change is no clone: people rename machines.
/// A file from before machine ids adopts the current one; with none
/// readable, the id stays.
fn load_identity(state: &Path, machine_id: Option<String>) -> io::Result<CoreInfo> {
    let path = state.join("core.json");
    let saved: Option<Identity> = crate::paths::read_state(&path)?;
    let info = match saved {
        Some(saved) if saved.machine_id.is_some() && machine_id.is_some() && saved.machine_id != machine_id => {
            let _ = writeln!(
                io::stderr(),
                "core: this disk came from another machine: a new identity, its terminals forgotten"
            );
            // All gone before the new identity is written, or the next start tries again.
            for name in CLONE_FORGETS {
                let p = state.join(name);
                let gone = if p.is_dir() { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
                if let Err(e) = gone.or_else(|e| if e.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(e) }) {
                    return Err(io::Error::new(e.kind(), format!("forgetting the copied {name}: {e}")));
                }
            }
            CoreInfo { id: platform::random_hex(), name: hostname() }
        }
        Some(saved) if saved.machine_id == machine_id || machine_id.is_none() => return Ok(saved.info),
        Some(saved) => saved.info,
        None => CoreInfo { id: platform::random_hex(), name: hostname() },
    };
    let identity = Identity { info, machine_id };
    crate::paths::write_atomic(&path, &serde_json::to_vec_pretty(&identity).map_err(io::Error::other)?)?;
    Ok(identity.info)
}

pub(crate) fn hostname() -> String {
    let name = platform::hostname();
    crate::addr::clean_name(name.split('.').next().unwrap_or_default())
}

/// Which endpoint a connection arrived on. A share is its own endpoint: a
/// filtered facade whose principal is that share. The main endpoint's
/// full-access local dispatch is unchanged and refuses guest tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Main,
    /// A share endpoint plus the connection source: LAN peer IP, or
    /// `None` for the local socket. Pairing exchange binds to both.
    Share {
        id: String,
        peer: Option<std::net::IpAddr>,
    },
    /// A generic pairing session's endpoint plus the connection
    /// source: LAN peer IP, or `None` for the local socket. Exchange
    /// and confirm bind to both; nothing else is available here.
    Pairing {
        id: String,
        peer: Option<std::net::IpAddr>,
    },
    /// A hosted opaque log's endpoint plus the connection source:
    /// LAN peer IP, or `None` for the local socket. Member tokens
    /// bind to both; nothing but append/read is available here.
    HostedLog {
        id: String,
        peer: Option<std::net::IpAddr>,
    },
}

/// A share endpoint's socket, beside the core socket in the same private
/// runtime directory (a named pipe beside the core pipe on Windows).
pub fn share_endpoint_path(core: &Core, share_id: &str) -> std::path::PathBuf {
    let socket = &core.paths.socket;
    let stem = socket.file_stem().and_then(|s| s.to_str()).unwrap_or("core");
    socket.with_file_name(format!("{stem}.share-{share_id}.sock"))
}

/// Starts a share's endpoint listener. Locally a real listener; remotely
/// (later slices) the share id is routed over the existing peer line, not
/// a physical listener per share.
pub fn spawn_share_endpoint(core: Arc<Core>, share_id: &str) -> io::Result<()> {
    let path = share_endpoint_path(&core, share_id);
    if path.as_os_str().len() > platform::MAX_SOCKET_PATH {
        return Err(io::Error::other(format!("share endpoint path too long: {}", path.display())));
    }
    let bound = AsyncListener::bind(&path)?;
    let mut listener = AsyncListener::serve(bound)?;
    let id = share_id.to_string();
    let accept_core = core.clone();
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((read, write)) => {
                    tokio::spawn(connection(
                        accept_core.clone(),
                        read,
                        write,
                        Endpoint::Share { id: id.clone(), peer: None },
                    ));
                }
                Err(err) => {
                    eprintln!("core: share {id} accept failed: {err}");
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }
        }
    });
    core.lock().share_endpoints.insert(share_id.to_string(), (path, task.abort_handle()));
    Ok(())
}

/// Starts a share's LAN TLS listener (slice 1b): one listener, one
/// self-signed certificate and one invite per share, bound to the chosen
/// interface IP on an ephemeral port. Connections land on the same
/// `Endpoint::Share` dispatch as the local socket, so enforcement,
/// token auth (rate-limited, audited) and lifecycle are identical;
/// only the transport differs. Returns the bound address and the
/// certificate fingerprint for the invite.
pub fn spawn_share_lan(
    core: Arc<Core>,
    share_id: &str,
    bind: std::net::IpAddr,
) -> io::Result<(std::net::SocketAddr, [u8; 32])> {
    let (config, fingerprint) = crate::share_lan::server_config(bind)?;
    // Bind synchronously so a bad address fails the create, not a task.
    let bound = std::net::TcpListener::bind((bind, 0))?;
    bound.set_nonblocking(true)?;
    let addr = bound.local_addr()?;
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let id = share_id.to_string();
    let accept_core = core.clone();
    let task = tokio::spawn(async move {
        let listener = match tokio::net::TcpListener::from_std(bound) {
            Ok(listener) => listener,
            Err(err) => {
                eprintln!("core: share {id} LAN listener failed: {err}");
                return;
            }
        };
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let acceptor = acceptor.clone();
                    let conn_core = accept_core.clone();
                    let conn_id = id.clone();
                    tokio::spawn(async move {
                        // A plaintext probe or a wrong-fingerprint guest
                        // dies here, in the handshake, having learned
                        // nothing and sent no token. Audit the source,
                        // never any secret.
                        match tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(stream)).await {
                            Ok(Ok(tls)) => {
                                eprintln!("core: share {conn_id} LAN connection from {peer}");
                                let (read, write) = platform::tls_split(tls);
                                let _ = connection(
                                    conn_core,
                                    read,
                                    write,
                                    Endpoint::Share { id: conn_id, peer: Some(peer.ip()) },
                                )
                                .await;
                            }
                            Ok(Err(err)) => {
                                eprintln!("core: share {conn_id} LAN TLS handshake from {peer} failed: {err}");
                            }
                            Err(_) => {
                                eprintln!("core: share {conn_id} LAN TLS handshake from {peer} timed out");
                            }
                        }
                    });
                }
                Err(err) => {
                    eprintln!("core: share {id} LAN accept failed: {err}");
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }
        }
    });
    core.lock().share_lan.insert(share_id.to_string(), (addr, fingerprint, task.abort_handle()));
    eprintln!("core: share {share_id} LAN TLS listening on {addr}");
    Ok((addr, fingerprint))
}

/// A pairing session's local socket, beside the core socket like a
/// share endpoint's.
pub fn pairing_endpoint_path(core: &Core, pairing_id: &str) -> std::path::PathBuf {
    let socket = &core.paths.socket;
    let stem = socket.file_stem().and_then(|s| s.to_str()).unwrap_or("core");
    socket.with_file_name(format!("{stem}.pair-{pairing_id}.sock"))
}

/// Starts a pairing session's local endpoint listener. The endpoint is
/// the session: if it cannot listen, there is no session.
pub fn spawn_pairing_endpoint(core: Arc<Core>, pairing_id: &str) -> io::Result<()> {
    let path = pairing_endpoint_path(&core, pairing_id);
    if path.as_os_str().len() > platform::MAX_SOCKET_PATH {
        return Err(io::Error::other(format!("pairing endpoint path too long: {}", path.display())));
    }
    let bound = AsyncListener::bind(&path)?;
    let mut listener = AsyncListener::serve(bound)?;
    let id = pairing_id.to_string();
    let accept_core = core.clone();
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((read, write)) => {
                    tokio::spawn(connection(
                        accept_core.clone(),
                        read,
                        write,
                        Endpoint::Pairing { id: id.clone(), peer: None },
                    ));
                }
                Err(err) => {
                    eprintln!("core: pairing {id} accept failed: {err}");
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }
        }
    });
    core.lock().pairing_endpoints.insert(pairing_id.to_string(), (path, task.abort_handle()));
    Ok(())
}

/// Starts a pairing session's LAN TLS listener: one listener, one
/// self-signed certificate and one invite per session, bound to the
/// chosen interface IP on an ephemeral port. Connections land on the
/// same `Endpoint::Pairing` dispatch as the local socket, so the code
/// and confirm token are only ever sent inside fingerprint-verified
/// TLS. Returns the bound address and certificate fingerprint.
pub fn spawn_pairing_lan(
    core: Arc<Core>,
    pairing_id: &str,
    bind: std::net::IpAddr,
) -> io::Result<(std::net::SocketAddr, [u8; 32])> {
    let (config, fingerprint) = crate::share_lan::server_config(bind)?;
    let bound = std::net::TcpListener::bind((bind, 0))?;
    bound.set_nonblocking(true)?;
    let addr = bound.local_addr()?;
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let id = pairing_id.to_string();
    let accept_core = core.clone();
    let task = tokio::spawn(async move {
        let listener = match tokio::net::TcpListener::from_std(bound) {
            Ok(listener) => listener,
            Err(err) => {
                eprintln!("core: pairing {id} LAN listener failed: {err}");
                return;
            }
        };
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let acceptor = acceptor.clone();
                    let conn_core = accept_core.clone();
                    let conn_id = id.clone();
                    tokio::spawn(async move {
                        match tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(stream)).await {
                            Ok(Ok(tls)) => {
                                eprintln!("core: pairing {conn_id} LAN connection from {peer}");
                                let (read, write) = platform::tls_split(tls);
                                let _ = connection(
                                    conn_core,
                                    read,
                                    write,
                                    Endpoint::Pairing { id: conn_id, peer: Some(peer.ip()) },
                                )
                                .await;
                            }
                            Ok(Err(err)) => {
                                eprintln!("core: pairing {conn_id} LAN TLS handshake from {peer} failed: {err}");
                            }
                            Err(_) => {
                                eprintln!("core: pairing {conn_id} LAN TLS handshake from {peer} timed out");
                            }
                        }
                    });
                }
                Err(err) => {
                    eprintln!("core: pairing {id} LAN accept failed: {err}");
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }
        }
    });
    core.lock().pairing_lan.insert(pairing_id.to_string(), (addr, fingerprint, task.abort_handle()));
    eprintln!("core: pairing {pairing_id} LAN TLS listening on {addr}");
    Ok((addr, fingerprint))
}

/// Closes a pairing session's listeners (confirm, revoke, expiry or
/// invalidation). Existing connections keep only the exchange/confirm
/// allowlist, and the ended session denies both.
pub fn close_pairing(core: &Arc<Core>, pairing_id: &str, reason: &str) {
    let (endpoint, lan) = {
        let mut st = core.lock();
        (st.pairing_endpoints.remove(pairing_id), st.pairing_lan.remove(pairing_id))
    };
    if endpoint.is_none() && lan.is_none() {
        return;
    }
    if let Some((path, task)) = endpoint {
        task.abort();
        platform::remove_endpoint(&path);
    }
    if let Some((_, _, task)) = lan {
        task.abort();
    }
    eprintln!("core: pairing {pairing_id} endpoint closed: {reason}");
}

/// A hosted log's local socket, beside the core socket like a share
/// endpoint's.
pub fn log_endpoint_path(core: &Core, log_id: &str) -> std::path::PathBuf {
    let socket = &core.paths.socket;
    let stem = socket.file_stem().and_then(|s| s.to_str()).unwrap_or("core");
    socket.with_file_name(format!("{stem}.log-{log_id}.sock"))
}

/// Starts a hosted log's local endpoint listener. The endpoint is
/// the log: if it cannot listen at create, there is no log.
pub fn spawn_log_endpoint(core: Arc<Core>, log_id: &str) -> io::Result<()> {
    let path = log_endpoint_path(&core, log_id);
    if path.as_os_str().len() > platform::MAX_SOCKET_PATH {
        return Err(io::Error::other(format!("hosted log endpoint path too long: {}", path.display())));
    }
    let bound = AsyncListener::bind(&path)?;
    let mut listener = AsyncListener::serve(bound)?;
    let id = log_id.to_string();
    let accept_core = core.clone();
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((read, write)) => {
                    tokio::spawn(connection(
                        accept_core.clone(),
                        read,
                        write,
                        Endpoint::HostedLog { id: id.clone(), peer: None },
                    ));
                }
                Err(err) => {
                    eprintln!("core: hosted log {id} accept failed: {err}");
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }
        }
    });
    core.lock().log_endpoints.insert(log_id.to_string(), (path, task.abort_handle()));
    Ok(())
}

/// Starts a hosted log's LAN TLS listener: one listener, one
/// self-signed certificate and one invite per log per run, bound to
/// the chosen interface IP on an ephemeral port. Connections land
/// on the same `Endpoint::HostedLog` dispatch as the local socket,
/// so member tokens are only ever sent inside fingerprint-verified
/// TLS. Returns the bound address and certificate fingerprint.
pub fn spawn_log_lan(
    core: Arc<Core>,
    log_id: &str,
    bind: std::net::IpAddr,
) -> io::Result<(std::net::SocketAddr, [u8; 32])> {
    let (config, fingerprint) = crate::share_lan::server_config(bind)?;
    let bound = std::net::TcpListener::bind((bind, 0))?;
    bound.set_nonblocking(true)?;
    let addr = bound.local_addr()?;
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let id = log_id.to_string();
    let accept_core = core.clone();
    let task = tokio::spawn(async move {
        let listener = match tokio::net::TcpListener::from_std(bound) {
            Ok(listener) => listener,
            Err(err) => {
                eprintln!("core: hosted log {id} LAN listener failed: {err}");
                return;
            }
        };
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let acceptor = acceptor.clone();
                    let conn_core = accept_core.clone();
                    let conn_id = id.clone();
                    tokio::spawn(async move {
                        match tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(stream)).await {
                            Ok(Ok(tls)) => {
                                eprintln!("core: hosted log {conn_id} LAN connection from {peer}");
                                let (read, write) = platform::tls_split(tls);
                                let _ = connection(
                                    conn_core,
                                    read,
                                    write,
                                    Endpoint::HostedLog { id: conn_id, peer: Some(peer.ip()) },
                                )
                                .await;
                            }
                            Ok(Err(err)) => {
                                eprintln!("core: hosted log {conn_id} LAN TLS handshake from {peer} failed: {err}");
                            }
                            Err(_) => {
                                eprintln!("core: hosted log {conn_id} LAN TLS handshake from {peer} timed out");
                            }
                        }
                    });
                }
                Err(err) => {
                    eprintln!("core: hosted log {id} LAN accept failed: {err}");
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }
        }
    });
    core.lock().log_lan.insert(log_id.to_string(), (addr, fingerprint, task.abort_handle()));
    eprintln!("core: hosted log {log_id} LAN TLS listening on {addr}");
    Ok((addr, fingerprint))
}

/// Closes a hosted log's listeners (host delete). Existing
/// connections keep only the append/read allowlist, and the deleted
/// log denies both.
pub fn close_log(core: &Arc<Core>, log_id: &str, reason: &str) {
    let (endpoint, lan) = {
        let mut st = core.lock();
        (st.log_endpoints.remove(log_id), st.log_lan.remove(log_id))
    };
    if endpoint.is_none() && lan.is_none() {
        return;
    }
    if let Some((path, task)) = endpoint {
        task.abort();
        platform::remove_endpoint(&path);
    }
    if let Some((_, _, task)) = lan {
        task.abort();
    }
    eprintln!("core: hosted log {log_id} endpoint closed: {reason}");
}

/// Persisted logs listen again on core start: local endpoint
/// always, LAN on the bind chosen at create. A listener that cannot
/// start is reported and left down — the log, its history and its
/// tokens remain, and `log.status` shows no invite until it is up.
fn start_hosted_logs(core: &Arc<Core>) {
    let logs: Vec<(String, Option<std::net::IpAddr>)> =
        core.lock().logs.all().iter().map(|l| (l.id.clone(), l.bind)).collect();
    for (id, bind) in logs {
        if let Err(e) = spawn_log_endpoint(core.clone(), &id) {
            eprintln!("core: hosted log {id} endpoint could not listen: {e}");
            continue;
        }
        if let Some(bind) = bind
            && let Err(e) = spawn_log_lan(core.clone(), &id, bind)
        {
            eprintln!("core: hosted log {id} LAN listener could not listen on {bind}: {e}");
        }
    }
}

/// Closes a share's endpoint and cuts its guests, with the honest reason
/// (host revoke, expiry and pane-exit stay distinct in guest message and
/// audit). New joins are refused because the listener is gone.
/// Emits a final pointer clear for removed presence, so watchers do
/// not keep a ghost cursor after revoke/expiry/pane-exit.
fn clear_presence(core: &Arc<Core>, st: &mut crate::runtime::State, share_id: &str, token_id: Option<&str>) {
    for mut presence in st.shares.take_presence(share_id, token_id) {
        presence.kind = "clear".into();
        let terminal = presence.terminal.clone();
        let data = presence.to_json();
        core.pointer_event(st, share_id, &terminal, data);
    }
}

pub fn close_share(core: &Arc<Core>, share_id: &str, reason: &str) {
    let (endpoint, lan, conns) = {
        let mut st = core.lock();
        clear_presence(core, &mut st, share_id, None);
        let endpoint = st.share_endpoints.remove(share_id);
        let lan = st.share_lan.remove(share_id);
        let conns: Vec<_> =
            st.share_conns.iter().filter(|(id, _)| id == share_id).map(|(_, conn)| conn.clone()).collect();
        st.share_conns.retain(|(id, _)| id != share_id);
        core.cut_share_subs(&mut st, share_id, None, reason);
        (endpoint, lan, conns)
    };
    if let Some((path, task)) = endpoint {
        task.abort();
        platform::remove_endpoint(&path);
    }
    if let Some((_, _, task)) = lan {
        task.abort();
    }
    for conn in conns {
        cut_conn(core, &conn, reason);
    }
    eprintln!("core: share {share_id} endpoint closed: {reason}");
}

/// Cuts one guest's connections (its token was revoked or expired); the
/// share and other guests stay up.
pub fn cut_guest(core: &Arc<Core>, share_id: &str, token_id: &str, reason: &str) {
    let conns: Vec<_> = {
        let mut st = core.lock();
        clear_presence(core, &mut st, share_id, Some(token_id));
        let conns: Vec<_> = st
            .share_conns
            .iter()
            .filter(|(id, conn)| {
                id == share_id
                    && conn
                        .principal
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .as_ref()
                        .and_then(|p| p.grant())
                        .is_some_and(|g| g.token_id == token_id)
            })
            .map(|(_, conn)| conn.clone())
            .collect();
        core.cut_share_subs(&mut st, share_id, Some(token_id), reason);
        conns
    };
    for conn in conns {
        cut_conn(core, &conn, reason);
    }
}

fn cut_conn(core: &Arc<Core>, conn: &Arc<Conn>, reason: &str) {
    let note = serde_json::json!({"jsonrpc": "2.0", "method": "share.ended", "params": {"reason": reason}});
    conn.with(|out| out.control(wire::encode(0, wire::DATA, note.to_string().as_bytes())));
    core.detach(conn, None);
    let conn = conn.clone();
    tokio::spawn(async move {
        // Let the writer put the reason on the wire before the end.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        conn.end.notify_one();
    });
}

/// Ends shares that are over (expiry on the monotonic clock, or the shared
/// terminal ended) and cuts guests whose own token expired.
pub fn sweep_shares(core: &Arc<Core>) {
    let ended = {
        let mut st = core.lock();
        let terminals: std::collections::HashMap<u32, crate::terminals::Terminal> =
            st.reg.terminals.iter().map(|(id, t)| (*id, t.clone())).collect();
        st.shares.take_ended(crate::runtime::now_ms(), |id| terminals.get(&id).cloned())
    };
    for (share, reason) in ended {
        close_share(core, &share.id, reason);
    }
    // Per-guest token expiry cuts that guest while the share lives on.
    let stale: Vec<(String, String, String)> = {
        let st = core.lock();
        st.share_conns
            .iter()
            .filter_map(|(share_id, conn)| {
                let principal = conn.principal.lock().unwrap_or_else(|p| p.into_inner()).clone()?;
                let grant = principal.grant()?;
                let terminals = &st.reg.terminals;
                st.shares
                    .validate(grant, crate::runtime::now_ms(), |id| terminals.get(&id).cloned())
                    .err()
                    .map(|e| (share_id.clone(), grant.token_id.clone(), e.message))
            })
            .collect()
    };
    for (share_id, token_id, reason) in stale {
        // Share-level endings were closed above; this is the token's own.
        if core.lock().shares.get(&share_id).is_some() {
            cut_guest(core, &share_id, &token_id, &reason);
        }
    }
    core.lock().share_conns.retain(|(_, conn)| !conn.gone.load(std::sync::atomic::Ordering::SeqCst));
    let expired_pairings = core.lock().pairings.take_expired();
    for pairing_id in expired_pairings {
        close_pairing(core, &pairing_id, "pairing expired");
    }
}

/// A connection starts in plain mode (one JSON-RPC message per line);
/// a successful `hello` with `framed: true` switches it to frames.
async fn connection(core: Arc<Core>, read: platform::AsyncRead, write: Writer, endpoint: Endpoint) -> io::Result<()> {
    connection_as(core, read, write, None, endpoint).await
}

/// A connection with an authenticated Tailscale caller (None = local),
/// on the main endpoint or a share endpoint.
pub(crate) async fn connection_as(
    core: Arc<Core>,
    read: platform::AsyncRead,
    mut write: Writer,
    tailscale: Option<Arc<crate::tailscale::Caller>>,
    endpoint: Endpoint,
) -> io::Result<()> {
    let mut read = BufReader::new(read);
    let mut line = String::new();
    let plain = std::sync::Mutex::new(None);
    // A share guest's principal, set by token auth at hello and immutable
    // for the connection's life.
    let slot = std::sync::Mutex::new(None);
    let mut ahead = Vec::new(); // what came while an exec ran
    loop {
        line.clear();
        match ahead.iter().position(|b| *b == b'\n') {
            Some(at) => line = String::from_utf8_lossy(&ahead.drain(..=at).collect::<Vec<u8>>()).into_owned(),
            None => {
                if read.read_line(&mut line).await? == 0 && ahead.is_empty() {
                    return Ok(());
                }
                line.insert_str(0, &String::from_utf8_lossy(&std::mem::take(&mut ahead)));
            }
        }
        if line.trim().is_empty() {
            continue;
        }
        let handling = handle(&core, None, None, tailscale.as_deref(), Some(&plain), &endpoint, &slot, line.as_bytes());
        // An exec ends when its caller goes away.
        let request = serde_json::from_str::<Value>(&line).unwrap_or_default();
        let handled = match request["method"].as_str() {
            Some("machine.exec") => tokio::select! {
                handled = handling => handled,
                () = closed(&mut read, &mut ahead) => return Ok(()),
            },
            Some("terminal.put" | "terminal.wait" | "network.login.start" | "network.login.wait") => tokio::select! {
                biased;
                () = disconnected(&mut read, &mut ahead) => return Ok(()),
                handled = handling => handled,
            },
            _ => match Cancellation::for_request(&request) {
                Some(cancelled) => {
                    let handling = CANCEL_ON_DISCONNECT.scope(cancelled.clone(), handling);
                    tokio::pin!(handling);
                    tokio::select! {
                        biased;
                        () = disconnected(&mut read, &mut ahead) => {
                            cancelled.cancel();
                            handling.await;
                            return Ok(());
                        }
                        handled = &mut handling => handled,
                    }
                }
                None => handling.await,
            },
        };
        let wrote = match &handled.reply {
            Some(reply) => write.write_all(format!("{reply}\n").as_bytes()).await,
            None => Ok(()),
        };
        // Even if the caller is gone: `hc server stop` typed in one of our
        // terminals ends its own caller before the reply.
        handled.after(&core);
        wrote?;
        let sub = plain.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(sub) = sub {
            return plain_events(&core, sub, read, write).await;
        }
        if handled.framed {
            break;
        }
    }
    // Another core dialing in says who it is in its hello. A share guest
    // never registers as a peer: its principal travels instead.
    let hello: Value = serde_json::from_str(&line).unwrap_or_default();
    let principal = slot.lock().unwrap_or_else(|p| p.into_inner()).clone();
    framed_connection(core, None, tailscale, hello["params"].clone(), endpoint, principal, read, write).await
}

pub(crate) async fn serve_network_peer(
    core: Arc<Core>,
    peer: &crate::network::Peer,
    identity: Option<&CoreInfo>,
    rx: iroh::endpoint::RecvStream,
    mut tx: iroh::endpoint::SendStream,
) -> io::Result<()> {
    use tokio::io::AsyncReadExt;
    let mut read = BufReader::new(rx);
    let mut line = String::new();
    let mut bounded = (&mut read).take(65_536);
    tokio::select! {
        read = tokio::time::timeout(std::time::Duration::from_secs(5), bounded.read_line(&mut line)) => { read??; }
        () = peer.closed() => return Ok(()),
    }
    let message: Value = serde_json::from_str(&line)?;
    let mut params = message["params"].clone();
    if !peer.trusted() || message["method"] != "hello" || params["framed"] != true {
        return Err(io::Error::other("invalid network hello"));
    }
    let verified_identity = if params["core"].is_null() {
        if identity.is_some() {
            return Err(io::Error::other("network hello missing core identity"));
        }
        None
    } else {
        let incoming: CoreInfo = serde_json::from_value(params["core"].clone())
            .map_err(|_| io::Error::other("invalid network peer core identity"))?;
        if let Some(ssh_name) = crate::network::colliding_ssh_machine(&core, &incoming.id) {
            let err = crate::rpc::RpcError::new(
                "denied",
                format!(
                    "network member shares a core with SSH machine {ssh_name} on {}; run `hc machine rm --ssh {ssh_name}` on {} to switch",
                    core.info.name, core.info.name
                ),
                format!("hc machine rm --ssh {ssh_name}"),
            );
            let reply = serde_json::json!({"jsonrpc": "2.0", "id": message["id"], "error": err.to_json()});
            let _ = tx.write_all(format!("{reply}\n").as_bytes()).await;
            return Ok(());
        }
        if let Some(known) = identity
            && known.id != incoming.id
        {
            return Err(io::Error::other("network peer core identity changed"));
        }
        peer.verify_incoming_core(&core, &incoming).map_err(io::Error::other)?;
        Some(incoming)
    };
    let slot = std::sync::Mutex::new(None);
    let handled = handle(&core, None, None, None, None, &Endpoint::Main, &slot, line.as_bytes()).await;
    if let Some(reply) = &handled.reply {
        tx.write_all(format!("{reply}\n").as_bytes()).await?;
    }
    if !handled.framed
        || !peer.trusted()
        || verified_identity.as_ref().is_some_and(|id| !crate::network::identity_available(&core, id))
    {
        return Ok(());
    }
    if let Some(identity) = verified_identity {
        params["core"] = serde_json::to_value(identity)?;
    }
    framed_connection(core, Some(peer), None, params, Endpoint::Main, None, read, tx).await
}

#[allow(clippy::too_many_arguments)]
async fn framed_connection(
    core: Arc<Core>,
    network: Option<&crate::network::Peer>,
    tailscale: Option<Arc<crate::tailscale::Caller>>,
    hello: Value,
    endpoint: Endpoint,
    principal: Option<crate::share::Principal>,
    mut read: impl tokio::io::AsyncRead + Unpin,
    write: impl tokio::io::AsyncWrite + Send + Unpin + 'static,
) -> io::Result<()> {
    let conn = Arc::new(if network.is_some() { Conn::for_network() } else { Conn::default() });
    *conn.principal.lock().unwrap_or_else(|p| p.into_inner()) = principal.clone();
    if let Some(grant) = principal.as_ref().and_then(|p| p.grant()) {
        core.lock().share_conns.push((grant.share_id.clone(), conn.clone()));
    }
    // A share guest is never a peer core, whatever its hello claimed.
    let register =
        || principal.as_ref().is_some_and(|p| p.is_guest()) || crate::remote::peer_joined(&core, &conn, &hello);
    if !network.map_or_else(register, |peer| peer.while_trusted(register).unwrap_or(false)) {
        return Ok(());
    }
    let mut writer = tokio::spawn(write_frames(core.clone(), conn.clone(), write));
    // It ends when it closes, can't be written to, or stopped reading so long
    // that its replies passed `MAX_CONTROL`.
    let result = tokio::select! {
        result = read_frames(&core, &conn, &mut read, network, tailscale.as_deref(), &endpoint) => result,
        () = crate::network::peer_closed(network) => Ok(()),
        _ = &mut writer => Ok(()),
        () = conn.end.notified() => Ok(()),
        () = conn.overflowed.notified() => {
            let _ = writeln!(io::stderr(), "core: a client stopped reading its replies: disconnected");
            Ok(())
        }
    };
    core.detach(&conn, None);
    core.lock().share_conns.retain(|(_, c)| !Arc::ptr_eq(c, &conn));
    crate::remote::conn_gone(&core, &conn);
    crate::remote::peer_left(&core, &conn);
    conn.gone.store(true, std::sync::atomic::Ordering::SeqCst);
    let key = crate::remote::conn_key(&conn);
    crate::api::forget_puts(&mut core.lock(), |t| t.conn == key);
    writer.abort();
    result
}

/// A plain caller can finish sending while still waiting for its reply.
async fn disconnected(read: &mut Reader, ahead: &mut Vec<u8>) {
    closed(read, ahead).await;
    platform::reply_closed(read.get_ref()).await;
}

/// Returns once a plain connection is closed; what it sends meanwhile is
/// kept in `ahead` (up to a frame's worth, then it stops looking).
async fn closed(read: &mut Reader, ahead: &mut Vec<u8>) {
    while ahead.len() <= wire::MAX_PAYLOAD {
        let n = match read.fill_buf().await {
            Ok([]) | Err(_) => return,
            Ok(bytes) => {
                ahead.extend_from_slice(bytes);
                bytes.len()
            }
        };
        read.consume(n);
    }
    std::future::pending().await
}

pub fn heartbeat_every() -> std::time::Duration {
    let ms = std::env::var("HC_HEARTBEAT_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(15_000);
    std::time::Duration::from_millis(ms)
}

/// A plain connection after `events.subscribe`: notifications only, until it closes.
async fn plain_events(core: &Arc<Core>, mut sub: api::PlainSub, mut read: Reader, mut write: Writer) -> io::Result<()> {
    use std::sync::atomic::Ordering;
    let stuck = std::time::Duration::from_secs(30);
    let mut tick = tokio::time::interval(heartbeat_every());
    tick.tick().await;
    let mut ignored = String::new();
    loop {
        let line = tokio::select! {
            line = sub.rx.recv() => match line {
                Some(line) => line,
                None => return Ok(()),
            },
            _ = tick.tick() => {
                if let Some(share_id) = &sub.share_id {
                    let alive = {
                        let st = core.lock();
                        st.shares.get(share_id).is_some_and(|share| {
                            !share.expired()
                                && sub.token_id.as_ref().is_none_or(|t| {
                                    share.guests.iter().any(|g| &g.id == t && !g.expired())
                                })
                        })
                    };
                    if !alive {
                        return Ok(());
                    }
                }
                crate::events::heartbeat_line(core.lock().events.seq)
            }
            n = read.read_line(&mut ignored) => {
                ignored.clear();
                if n? == 0 { return Ok(()) }
                continue;
            }
        };
        let mut lines = vec![line];
        if sub.behind.swap(false, Ordering::SeqCst) {
            while sub.rx.try_recv().is_ok() {}
            lines = vec![core.missed_line(&sub.filter)];
        }
        for line in lines {
            // A client that stops reading for this long is dropped.
            match tokio::time::timeout(stuck, write.write_all(line.as_bytes())).await {
                Ok(result) => result?,
                Err(_) => return Ok(()),
            }
        }
    }
}

/// Heartbeats on a framed event channel until it is gone.
pub fn heartbeat(core: Arc<Core>, conn: Arc<Conn>, channel: u32) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(heartbeat_every()).await;
            let st = core.lock();
            if !core.subscribed(&st, &conn, channel) {
                return;
            }
            let line = crate::events::heartbeat_line(st.events.seq);
            // Only into an empty queue: queued events already say it's alive, and a
            // full queue must overflow on an event (which brings `missed`).
            conn.with(|out| {
                if out.queued(channel) == 0 {
                    out.data(channel, line.as_bytes());
                }
            });
        }
    });
}

/// Sends whatever the outbox hands out: control first, then streams by credit.
async fn write_frames(
    core: Arc<Core>,
    conn: Arc<Conn>,
    mut write: impl tokio::io::AsyncWrite + Unpin,
) -> io::Result<()> {
    loop {
        conn.wake.notified().await;
        core.prepare_repaints(&conn);
        loop {
            let next = conn.outbox().next_frame();
            match next {
                Some(frame) => write.write_all(&frame).await?,
                None => break,
            }
        }
    }
}

async fn read_frames(
    core: &Arc<Core>,
    conn: &Arc<Conn>,
    read: &mut (impl tokio::io::AsyncRead + Unpin),
    network: Option<&crate::network::Peer>,
    tailscale: Option<&crate::tailscale::Caller>,
    endpoint: &Endpoint,
) -> io::Result<()> {
    let u16_at = |p: &[u8], i: usize| u16::from_le_bytes([p[i], p[i + 1]]);
    let mut inflight = Inflight::default();
    while let Some((channel, kind, payload)) = wire::read_frame(read).await? {
        if network.is_some_and(|peer| !peer.trusted()) {
            break;
        }
        let guest = conn.principal.lock().unwrap_or_else(|p| p.into_inner()).as_ref().is_some_and(|p| p.is_guest());
        // A guest has no relayed streams and never types, answers queries,
        // resizes, focuses or claims display facts: only CREDIT and CLOSE
        // may come back on a stream channel.
        if guest && channel != 0 && !matches!(kind, wire::CREDIT | wire::CLOSE) {
            continue;
        }
        if channel != 0 && crate::remote::relay_in(core, conn, channel, kind, &payload) {
            continue;
        }
        match (channel, kind) {
            // Calls run side by side so a slow one (kill, wait) never holds up typing.
            (0, wire::DATA) => {
                // A peer's reply to a call of ours, not a call.
                if let Ok(reply) = serde_json::from_slice::<Value>(&payload)
                    && reply.get("method").is_none()
                    && crate::remote::reply_in(core, conn, reply)
                {
                    continue;
                }
                let request = serde_json::from_slice::<Value>(&payload).unwrap_or_default();
                if request["method"] == "$/cancelRequest" {
                    let id = request["params"]["id"].to_string();
                    inflight.cancel(Some(&id));
                    continue;
                }
                let pending = crate::api::begin_read(conn, &request);
                let (core, conn, endpoint) = (core.clone(), conn.clone(), endpoint.clone());
                let call_peer = network.cloned();
                let call_tailscale = tailscale.cloned();
                let lifecycle = matches!(request["method"].as_str(), Some("server.stop" | "server.restart"));
                let call = async move {
                    if lifecycle && call_peer.as_ref().is_some_and(|peer| !peer.trusted()) {
                        return;
                    }
                    let handled = handle(
                        &core,
                        Some(&conn),
                        call_peer.as_ref(),
                        call_tailscale.as_ref(),
                        None,
                        &endpoint,
                        &conn.principal,
                        &payload,
                    )
                    .await;
                    drop(pending);
                    finish_handled(
                        &core,
                        &conn,
                        handled,
                        call_peer.as_ref().is_some_and(crate::network::Peer::is_ended),
                    )
                    .await;
                };
                // Abort only affects begins already read on this connection. Its
                // local handler never waits for a piece or for the network.
                if request["method"] == "terminal.put_abort" {
                    call.await;
                    continue;
                }
                // Once an authorized stop/restart starts, finish it locally even if the network peer leaves.
                let peer_closed = (!lifecycle).then_some(network).flatten().map(crate::network::Peer::closed);
                inflight.spawn(request, |_| async move {
                    if let Some(peer_closed) = peer_closed {
                        tokio::select! { biased; () = peer_closed => {}, () = call => {} }
                    } else {
                        call.await;
                    }
                });
            }
            (0, _) => {}
            (ch, wire::DATA) => core.viewer_input(conn, ch, &payload, false),
            (ch, wire::AUTOMATIC_INPUT) => core.viewer_input(conn, ch, &payload, true),
            (ch, wire::CREDIT) if payload.len() == 4 => {
                let n = u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize;
                conn.with(|out| out.credit(ch, n));
            }
            (ch, wire::RESIZE) if payload.len() == 4 => {
                core.viewer_resize(conn, ch, u16_at(&payload, 0), u16_at(&payload, 2))
            }
            (ch, wire::FOCUS) => core.viewer_focus(conn, ch, payload.first() == Some(&1)),
            (ch, wire::FACTS) => {
                if let Ok(facts) = serde_json::from_slice(&payload) {
                    core.viewer_facts(conn, ch, facts);
                }
            }
            (ch, wire::CLOSE) => {
                core.detach(conn, Some(ch));
                conn.with(|out| out.close(ch, b""));
            }
            _ => {}
        }
    }
    Ok(())
}

enum Pending {
    Abort(tokio::task::AbortHandle),
    // Program startup and input already being typed must finish.
    Cooperative(std::sync::Weak<Cancellation>),
}

/// Requests that observe explicit cancellation or the end of their connection.
#[derive(Default)]
pub(crate) struct Inflight(Vec<(String, Pending)>);

impl Inflight {
    pub(crate) fn spawn<F>(&mut self, request: Value, call: impl FnOnce(Value) -> F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let (id, pending) = if let Some(cancelled) = Cancellation::for_request(&request) {
            let id = request["id"].to_string();
            let pending = Pending::Cooperative(Arc::downgrade(&cancelled));
            tokio::spawn(CANCEL_ON_DISCONNECT.scope(cancelled, call(request)));
            (id, pending)
        } else if matches!(
            request["method"].as_str(),
            Some("machine.exec" | "terminal.put" | "terminal.wait" | "network.login.start" | "network.login.wait")
        ) {
            let id = request["id"].to_string();
            (id, Pending::Abort(tokio::spawn(call(request)).abort_handle()))
        } else {
            tokio::spawn(call(request));
            return;
        };
        self.0.retain(|(_, pending)| match pending {
            Pending::Abort(task) => !task.is_finished(),
            Pending::Cooperative(flag) => flag.strong_count() > 0,
        });
        self.0.push((id, pending));
    }

    pub(crate) fn cancel(&self, id: Option<&str>) {
        for (_, pending) in self.0.iter().filter(|(of, _)| id.is_none_or(|id| id == of)) {
            match pending {
                Pending::Abort(task) => task.abort(),
                Pending::Cooperative(flag) => {
                    if let Some(flag) = flag.upgrade() {
                        flag.cancel();
                    }
                }
            }
        }
    }
}

impl Drop for Inflight {
    fn drop(&mut self) {
        self.cancel(None);
    }
}

struct Handled {
    reply: Option<Value>,
    framed: bool,
    stop: bool,
}

impl Handled {
    /// Effects that must follow the reply on the wire.
    fn after(&self, core: &Core) {
        if self.stop {
            core.stop.notify_one();
        }
    }
}

async fn finish_handled(core: &Core, conn: &Conn, handled: Handled, peer_ended: bool) {
    if !peer_ended && let Some(reply) = &handled.reply {
        conn.with(|out| {
            out.control(wire::encode(0, wire::DATA, reply.to_string().as_bytes()));
            if let Some(channel) = reply["result"]["channel"].as_u64() {
                out.resume(channel as u32);
            }
        });
    }
    if handled.stop && !peer_ended {
        // Give the writer a moment to put the reply on the wire before we exit.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    handled.after(core);
}

#[allow(clippy::too_many_arguments)]
async fn handle(
    core: &Arc<Core>,
    conn: Option<&Arc<Conn>>,
    peer: Option<&crate::network::Peer>,
    tailscale: Option<&crate::tailscale::Caller>,
    plain: Option<&std::sync::Mutex<Option<api::PlainSub>>>,
    endpoint: &Endpoint,
    slot: &std::sync::Mutex<Option<crate::share::Principal>>,
    message: &[u8],
) -> Handled {
    let reply = |reply| Handled { reply: Some(reply), framed: false, stop: false };
    let request: Value = match serde_json::from_slice(message) {
        Ok(v) => v,
        Err(e) => return reply(rpc::response(Value::Null, Err(RpcError::parse_error(e.to_string())))),
    };
    let Some(method) = request["method"].as_str() else {
        let err = RpcError::invalid_request("missing method");
        return reply(rpc::response(request["id"].clone(), Err(err)));
    };
    let method = method.to_string();
    let mut params = request["params"].clone();

    // Share endpoint auth and authorization, before any routing: a guest
    // can never reach a machine route, a peer callback or a mutation.
    let principal = slot.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let auth = (|| -> Result<crate::share::Principal, RpcError> {
        match endpoint {
            Endpoint::Main => {
                if params["share_token"].is_string() {
                    return Err(RpcError::new(
                        "denied",
                        "share tokens join the share endpoint, not the main endpoint",
                        "connect to the share endpoint the host gave you",
                    ));
                }
                Ok(match tailscale {
                    Some(caller) => crate::access::Principal::TailscalePeer {
                        peer: caller.peer,
                        identity: caller.identity.clone(),
                        via: caller.via.clone(),
                    },
                    None => crate::share::Principal::Local,
                })
            }
            Endpoint::Share { id: share_id, .. } => {
                if method == "hello" {
                    if principal.as_ref().is_some_and(|p| p.is_guest()) {
                        if params["share_token"].is_string() {
                            return Err(RpcError::new("denied", "already joined this share", ""));
                        }
                        return Ok(principal.clone().unwrap());
                    }
                    if params["core"].is_object() {
                        return Err(RpcError::new("denied", "a share guest is not a peer core", ""));
                    }
                    // A token is always mandatory to enter a share endpoint.
                    let Some(token) = params["share_token"].as_str() else {
                        eprintln!("core: share {share_id} auth denied: no token");
                        return Err(RpcError::new(
                            "denied",
                            "this share endpoint needs a guest token",
                            "hello with share_token first",
                        ));
                    };
                    let grant = core.lock().shares.authenticate(share_id, token, crate::runtime::now_ms())?;
                    let guest = crate::share::Principal::ShareGuest { grant };
                    *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(guest.clone());
                    return Ok(guest);
                }
                if method == "share.pairing_exchange" {
                    if principal.as_ref().is_some_and(|p| p.is_guest()) {
                        return Err(RpcError::new("denied", "already joined this share", ""));
                    }
                    // The code alone: exchange only, nothing else.
                    return Ok(crate::access::Principal::Pairing { share_id: share_id.clone() });
                }
                let Some(guest) = principal.clone().filter(|p| p.is_guest()) else {
                    return Err(RpcError::new(
                        "denied",
                        "hello with a guest token first",
                        "this endpoint is a share; it needs share_token in hello",
                    ));
                };
                let grant = guest.grant().expect("guest grant");
                {
                    let st = core.lock();
                    st.shares.validate(grant, crate::runtime::now_ms(), |id| st.reg.terminals.get(&id).cloned())?;
                }
                guest.authorize_method(&method).inspect_err(|_| {
                    eprintln!("core: share {} guest {:?} denied {method}", grant.share_id, grant.label);
                })?;
                // Guest params are rewritten to the share's terms, never
                // widened by what the guest asked for.
                if let Some(obj) = params.as_object_mut() {
                    obj.remove("caller");
                    match method.as_str() {
                        "terminal.list" => {
                            obj.remove("on");
                            obj.remove("labels");
                            obj.insert("all".into(), false.into());
                        }
                        "events.subscribe" => {
                            obj.remove("docs");
                            obj.remove("children_of");
                            obj.remove("labels");
                            obj.remove("terminal");
                        }
                        "terminal.attach" => {
                            obj.insert("observe".into(), true.into());
                            obj.insert("size_control".into(), false.into());
                            obj.insert("resumed".into(), false.into());
                            obj.remove("display");
                        }
                        _ => {}
                    }
                }
                if matches!(method.as_str(), "terminal.get" | "terminal.read" | "terminal.attach") {
                    // Another machine's terminal is denied here, before
                    // routing could forward it; the scope check itself is
                    // in the handler, on the resolved terminal identity.
                    if let Some((prefix, _)) = params["terminal"].as_str().and_then(|t| t.split_once('/'))
                        && prefix != core.info.id
                        && prefix != core.info.name
                    {
                        return Err(crate::share::denied(&method));
                    }
                }
                Ok(guest)
            }
            Endpoint::Pairing { id: pairing_id, .. } => {
                // Exactly two methods, no hello, no token: the session
                // principal can only exchange blobs and confirm.
                if matches!(method.as_str(), "pairing.exchange" | "pairing.confirm") {
                    return Ok(crate::access::Principal::PairingSession { pairing_id: pairing_id.clone() });
                }
                Err(RpcError::new(
                    "denied",
                    format!("{method} is not available on a pairing endpoint"),
                    "a pairing session only exchanges blobs; it grants no terminal access",
                ))
            }
            Endpoint::HostedLog { id: log_id, .. } => {
                // Exactly two methods; the member token is presented
                // per call and checked against this one log in the
                // handler. Management and terminal methods never land.
                if matches!(method.as_str(), "log.append" | "log.read") {
                    return Ok(crate::access::Principal::HostedLog { log_id: log_id.clone() });
                }
                Err(RpcError::new(
                    "denied",
                    format!("{method} is not available on a hosted log endpoint"),
                    "a hosted log only appends and reads; it grants no terminal access",
                ))
            }
        }
    })();
    let principal = match auth {
        Ok(principal) => principal,
        Err(e) => return reply(rpc::response(request["id"].clone(), Err(e))),
    };
    let guest = principal.is_guest()
        || matches!(
            principal,
            crate::access::Principal::Pairing { .. }
                | crate::access::Principal::PairingSession { .. }
                | crate::access::Principal::HostedLog { .. }
        );

    let share_endpoint = match endpoint {
        Endpoint::Share { id, peer } => Some((id.clone(), *peer)),
        _ => None,
    };
    let pairing_endpoint = match endpoint {
        Endpoint::Pairing { id, peer } => Some((id.clone(), *peer)),
        _ => None,
    };
    let log_endpoint = match endpoint {
        Endpoint::HostedLog { id, peer } => Some((id.clone(), *peer)),
        _ => None,
    };
    let call = api::Call {
        core,
        conn,
        peer,
        tailscale,
        plain,
        can_wait: true,
        principal,
        share_endpoint,
        pairing_endpoint,
        log_endpoint,
    };
    let params = if guest { params } else { crate::remote::from_peer(core, conn, params) };
    let network = conn.is_some_and(|conn| conn.network);
    let admin_invite =
        matches!(method.as_str(), "network.invite.create" | "network.invite.list" | "network.invite.cancel");
    let route = if guest { Ok(None) } else { crate::remote::route(core, &method, &params) };
    // Tailscale identity at dispatch: audit every method, authorize
    // before routing/dispatch (full minus admin, this core only).
    let tailscale_denied = tailscale.and_then(|caller| {
        crate::tailscale::audit(
            caller.peer,
            Some(&caller.identity),
            "method",
            &format!("method={method} class={}", crate::tailscale::method_class(&method)),
        );
        let routed = matches!(route, Ok(Some(_)));
        let again_hello = conn.is_some() && method == "hello";
        let cut_key = crate::access::CutRegistry::key(&caller.identity, None);
        if crate::access::cut_registry().is_cut(&cut_key) {
            Some("this tailscale identity was revoked".to_string())
        } else if again_hello {
            Some("hello is unavailable over a tailscale line".to_string())
        } else {
            crate::access::authorize(&call.principal, &method, &params, routed).err()
        }
    });
    let result = match route {
        _ if tailscale_denied.is_some() => {
            Err(RpcError::new("denied", tailscale_denied.unwrap(), "this core only; admin stays local"))
        }
        _ if method == "network.reload" => match plain {
            Some(_) => {
                crate::network::reload(core).map(|()| Value::Null).map_err(|e| RpcError::internal(e.to_string()))
            }
            None => Err(RpcError::new("denied", "network reload requires the local control socket", "")),
        },
        Ok(Some(_)) if network => Err(RpcError::new("denied", "a network line can only reach this core", "")),
        _ if network
            && !admin_invite
            && (method == "hello"
                || method.starts_with("network.")
                || (method.starts_with("machine.") && method != "machine.exec")) =>
        {
            Err(RpcError::new("denied", "this method is unavailable over a network line", ""))
        }
        _ if method == "$/orphaned" && !guest => crate::remote::orphaned(core, conn, &params).await,
        Ok(Some((crate::remote::To::Machine(machine), params))) if method == "terminal.attach" => match conn {
            Some(conn) => crate::remote::attach(core, conn, &machine, params).await,
            None => Err(RpcError::new(
                "needs_framed",
                "attach needs a framed connection",
                "send hello with framed: true first, or use `hc attach`",
            )),
        },
        Ok(Some((to, params))) => crate::remote::forward_to(core, &to, &method, params).await,
        Ok(None) => api::dispatch(&call, &method, params).await,
        Err(e) => Err(e),
    };
    // Guest terminal records are scrubbed to the observer field set.
    let mut result = result;
    if guest && let Ok(value) = &mut result {
        match method.as_str() {
            "terminal.get" => crate::share::scrub_record(value),
            "terminal.attach" => crate::share::scrub_record(&mut value["terminal"]),
            _ => {}
        }
    }
    let ok = result.is_ok();
    let framed = ok && method == "hello" && result.as_ref().is_ok_and(|r| r["framed"] == true);
    let stop = ok && (method == "server.stop" || method == "server.restart");
    // Requests without an id are notifications: no reply.
    let reply = request.get("id").map(|id| rpc::response(id.clone(), result));
    Handled { reply, framed, stop }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[tokio::test]
    async fn startup_skips_core_sockets_with_holder_names() -> io::Result<()> {
        let id = platform::random_hex();
        let root = std::env::temp_dir().join(format!("hc-holder-alias-{id}"));
        let stem = format!(r"\\.\pipe\hc-holder-alias-{id}");
        let paths = |suffix: &str| Paths {
            socket: format!("{stem}{suffix}.sock").into(),
            holder_socket: format!("{stem}{suffix}.holder.sock").into(),
            state: root.join(format!("core{suffix}")),
            config: root.join("config.toml"),
        };
        let mut servers = Vec::new();
        for suffix in [".holder", ".holder.01234567"] {
            let alias = paths(suffix);
            alias.create_dirs()?;
            let mut listener = AsyncListener::serve(alias.socket.clone())?;
            let core = Core::start(alias, api::CoreInfo { id: id.clone(), name: suffix.into() })?;
            servers.push(tokio::spawn(async move {
                let (read, write) = listener.accept().await?;
                connection(core, read, write, Endpoint::Main).await
            }));
        }
        let own = paths("");
        own.create_dirs()?;
        let starter = tokio::task::spawn_blocking(move || Core::start(own, api::CoreInfo { id, name: "test".into() }));
        let started = tokio::time::timeout(std::time::Duration::from_secs(5), starter).await;
        for server in servers {
            server.abort(); // Release the client read before reporting a timeout.
            let _ = server.await;
        }
        drop(started.expect("a core endpoint must not hold up holder discovery").unwrap()?);
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn a_disk_under_another_machine_id_is_a_new_machine_without_the_old_ones_life() {
        let dir = std::env::temp_dir().join(format!("hc-identity-{}", platform::random_hex()));
        std::fs::create_dir_all(dir.join("screens")).unwrap();
        let id = |m: Option<&str>| load_identity(&dir, m.map(String::from)).unwrap().id;
        let first = id(Some("a"));
        assert_eq!(id(Some("a")), first, "the same machine keeps its id");
        assert_eq!(id(None), first, "none readable: kept");

        for f in ["terminals.json", "peers.json", "machines.json", "docs.json"] {
            std::fs::write(dir.join(f), "{}").unwrap();
        }
        let copy = id(Some("b"));
        assert_ne!(copy, first, "a copy is another machine");
        assert_eq!(id(Some("b")), copy);
        let left = |f: &str| dir.join(f).exists();
        assert!(!left("terminals.json") && !left("peers.json") && !left("screens"), "its life forgotten");
        assert!(left("machines.json") && left("docs.json"), "its settings kept");

        // A core.json from before machine ids adopts the current one, same id.
        std::fs::write(dir.join("core.json"), r#"{"id":"old","name":"x"}"#).unwrap();
        assert_eq!(id(Some("c")), "old");
        assert_eq!(id(Some("c")), "old");
        assert_ne!(id(Some("d")), "old", "and from then on a copy is told apart");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn committed_lifecycle_stop_still_signals_shutdown_after_peer_ends() {
        let dir = crate::test_tmp().join(format!("hc-lifecycle-{}", platform::random_hex()));
        let paths = Paths {
            socket: dir.join("core.sock"),
            holder_socket: dir.join("holder.sock"),
            state: dir.join("state"),
            config: dir.join("config.toml"),
        };
        paths.create_dirs().unwrap();
        let core = Core::start(paths, api::CoreInfo { id: "0".repeat(32), name: "test".into() }).unwrap();
        let conn = Arc::new(Conn::default());
        {
            let stopped = core.stop.notified();
            tokio::pin!(stopped);
            stopped.as_mut().enable();
            let handled = Handled {
                reply: Some(serde_json::json!({"id": 1, "result": {"stopped": true}})),
                framed: false,
                stop: true,
            };
            finish_handled(&core, &conn, handled, true).await;
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(200), stopped).await.is_ok(),
                "committed stop/restart must still signal core.stop when peer ended"
            );
        }
        assert!(conn.outbox().next_frame().is_none(), "reply must be suppressed when peer already ended");
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
