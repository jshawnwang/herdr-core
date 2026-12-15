#![cfg(unix)]
//! Tailscale peer listener, PARTIAL: loopback bind + mock WhoIs
//! LocalAPI. The real tailnet leg needs a real tailnet host.

mod common;

use common::*;
use herdr_core::wire;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Mock tailscaled LocalAPI: mode = "allow" | "deny" | "unknown".
fn mock_whois(path: std::path::PathBuf, mode: Arc<Mutex<&'static str>>) {
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mode = mode.lock().unwrap().to_string();
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let (status, body) = match mode.as_str() {
                    "allow" => (
                        "200 OK",
                        r#"{"Node":{"Name":"phone.example.ts.net.","Tags":["tag:phone"]},"UserProfile":{"LoginName":"a@example.com"}}"#,
                    ),
                    "deny" => (
                        "200 OK",
                        r#"{"Node":{"Name":"other.example.ts.net."},"UserProfile":{"LoginName":"b@example.com"}}"#,
                    ),
                    _ => ("404 Not Found", "{}"),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
}

fn rpc(stream: &TcpStream, id: u64, method: &str, params: Value) -> Value {
    let mut w = stream.try_clone().unwrap();
    writeln!(w, "{}", json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})).unwrap();
    let mut line = String::new();
    BufReader::new(stream.try_clone().unwrap()).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap_or_else(|_| panic!("bad reply line: {line}"))
}

#[test]
fn tailscale_listener_allow_deny_unknown_framed_events_admin() {
    let s = Session::new();
    let mode = Arc::new(Mutex::new("allow"));
    let whois = s.root.join("whois.sock");
    mock_whois(whois.clone(), mode.clone());
    // Free loopback port (partial/test bind, labelled as such).
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let config_dir = s.root.join("config/herdr-core");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        format!(
            "[tailscale]\nenabled = true\nbind = \"127.0.0.1\"\nport = {port}\nwhois_socket = {:?}\nallow_users = [\"a@example.com\"]\n",
            whois.display().to_string()
        ),
    )
    .unwrap();
    let status = s.json(&["tailscale", "status"]);
    assert_eq!(status["state"], "configured", "{status}");
    assert_eq!(status["listening"], "unknown", "{status}");
    s.json(&["server", "start"]);
    let addr = format!("127.0.0.1:{port}");
    let connect = || {
        let stream = TcpStream::connect(&addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        stream
    };

    // Allow: plain RPC reaches this core; admin/lifecycle denied.
    let stream = connect();
    let r = rpc(&stream, 1, "terminal.list", json!({}));
    assert!(r["result"].is_object(), "{r}");
    for (id, method) in [(2, "server.stop"), (3, "network.reload"), (4, "machine.add")] {
        let r = rpc(&stream, id, method, json!({}));
        assert_eq!(r["error"]["data"]["kind"], "denied", "{method}: {r}");
    }
    drop(stream);

    // Events on a second connection.
    let stream = connect();
    let r = rpc(&stream, 1, "events.subscribe", json!({}));
    assert!(r["result"].is_object(), "{r}");
    drop(stream);

    // Framed hello, then a framed call + framed admin denial.
    let stream = connect();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream.try_clone().unwrap();
    writeln!(writer, r#"{{"jsonrpc":"2.0","id":0,"method":"hello","params":{{"framed":true}}}}"#).unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let hello: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(hello["result"]["framed"], true, "{hello}");
    for (id, method, ok) in [(1, "terminal.list", true), (2, "server.restart", false)] {
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": {}});
        writer.write_all(&wire::encode(0, wire::DATA, req.to_string().as_bytes())).unwrap();
        loop {
            let mut header = [0u8; wire::HEADER];
            reader.read_exact(&mut header).unwrap();
            let (channel, kind, len) = wire::decode_header(&header).unwrap();
            let mut payload = vec![0u8; len];
            reader.read_exact(&mut payload).unwrap();
            if channel != 0 || kind != wire::DATA {
                continue;
            }
            let reply: Value = serde_json::from_slice(&payload).unwrap();
            if reply["id"] != id {
                continue;
            }
            if ok {
                assert!(reply["result"].is_object(), "{method}: {reply}");
            } else {
                assert_eq!(reply["error"]["data"]["kind"], "denied", "{method}: {reply}");
            }
            break;
        }
    }
    drop(stream);

    // Deny: identity known, not allowlisted -> one error line + close.
    *mode.lock().unwrap() = "deny";
    let stream = connect();
    let mut line = String::new();
    BufReader::new(stream.try_clone().unwrap()).read_line(&mut line).unwrap();
    let r: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(r["error"]["data"]["kind"], "denied", "{r}");

    // Unknown peer: WhoIs 404 -> unavailable + close.
    *mode.lock().unwrap() = "unknown";
    let stream = connect();
    let mut line = String::new();
    BufReader::new(stream.try_clone().unwrap()).read_line(&mut line).unwrap();
    let r: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(r["error"]["data"]["kind"], "unavailable", "{r}");

    // Local core still fine throughout.
    s.json(&["server", "status"]);
    s.hc(&["server", "stop"]);
}

#[test]
fn tailscale_cli_enable_status_allow_and_degraded() {
    let s = Session::new();
    let status = s.json(&["tailscale", "status"]);
    assert_eq!(status["state"], "disabled");
    // Enable validates plainly: unspecified bind writes nothing.
    let out = s.hc(&["tailscale", "enable", "--bind", "0.0.0.0"]);
    assert!(!out.status.success());
    assert_eq!(s.json(&["tailscale", "status"])["state"], "disabled");
    // LAN/public bind refuses at enable, writes nothing.
    for bind in ["192.168.1.2", "203.0.113.9"] {
        let out = s.hc(&["tailscale", "enable", "--bind", bind]);
        assert!(!out.status.success(), "{bind}");
        assert_eq!(s.json(&["tailscale", "status"])["state"], "disabled", "{bind}");
    }
    // Enable with empty allowlist: staged, degraded, never "configured".
    let out = s.hc(&["tailscale", "enable", "--bind", "100.64.0.1"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let status = s.json(&["tailscale", "status"]);
    assert_eq!(status["state"], "degraded", "{status}");
    s.hc(&["tailscale", "allow", "user", "a@example.com"]);
    assert_eq!(s.json(&["tailscale", "status"])["state"], "configured");
    // Revocation.
    s.hc(&["tailscale", "allow", "user", "a@example.com", "--remove"]);
    assert_eq!(s.json(&["tailscale", "status"])["state"], "degraded");
    // Pair is design-only.
    assert!(!s.hc(&["tailscale", "pair"]).status.success());
}

/// Slice B dial side, PARTIAL: two isolated cores, peer listener on
/// loopback with mock WhoIs; local hc adds it over "tailscale" (TCP).
/// Real tailnet + phone VPN leg is UNVERIFIED here.
#[test]
fn tailscale_dial_add_list_exec_run_events_attach_deny_mismatch() {
    let peer = Session::new();
    let local = Session::new();
    let mode = Arc::new(Mutex::new("allow"));
    let whois = peer.root.join("whois.sock");
    mock_whois(whois.clone(), mode.clone());
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let config_dir = peer.root.join("config/herdr-core");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        format!(
            "[tailscale]\nenabled = true\nbind = \"127.0.0.1\"\nport = {port}\nwhois_socket = {:?}\nallow_users = [\"a@example.com\"]\n",
            whois.display().to_string()
        ),
    )
    .unwrap();
    peer.json(&["server", "start"]);
    let port_s = port.to_string();

    // Pairing is design-only: refused plainly, nothing added.
    let (_, err) = local.err(&[
        "--json",
        "machine",
        "add",
        "--tailscale",
        "127.0.0.1",
        "--port",
        &port_s,
        "--name",
        "box",
        "--pair",
        "123456",
    ]);
    assert_eq!(err["error"]["kind"], "unavailable", "{err}");

    // --session with --tailscale is refused, never silently ignored:
    // the listener serves its core's session.
    let (_, err) = local.err(&[
        "--json",
        "machine",
        "add",
        "--tailscale",
        "127.0.0.1",
        "--port",
        &port_s,
        "--name",
        "box",
        "--session",
        "other",
    ]);
    assert_eq!(err["error"]["kind"], "invalid_params", "{err}");
    assert!(err.to_string().contains("--session does not apply"), "{err}");
    assert_eq!(local.json(&["machine", "ls"])["machines"].as_array().unwrap().len(), 0);

    // Deny surfaces plainly at add time (peer allowlist), nothing saved.
    *mode.lock().unwrap() = "deny";
    let (_, err) =
        local.err(&["--json", "machine", "add", "--tailscale", "127.0.0.1", "--port", &port_s, "--name", "box"]);
    assert_eq!(err["error"]["kind"], "denied", "{err}");
    assert_eq!(local.json(&["machine", "ls"])["machines"].as_array().unwrap().len(), 0);

    // Allow: add pins the peer core id; ls shows route=tailscale.
    *mode.lock().unwrap() = "allow";
    let added = local.json(&["machine", "add", "--tailscale", "127.0.0.1", "--port", &port_s, "--name", "box"]);
    assert_eq!(added["route"], "tailscale", "{added}");
    assert_eq!(added["port"], port, "{added}");
    assert!(!added["id"].as_str().unwrap().is_empty(), "{added}");
    wait_until("connected", || local.json(&["machine", "ls"])["machines"][0]["state"] == "connected");
    let listed = local.json(&["machine", "ls"])["machines"][0].clone();
    assert_eq!(listed["route"], "tailscale", "{listed}");

    // exec + run through the local core to the peer.
    let out = local.hc(&["exec", "--on", "box", "echo", "hi-tailscale"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "hi-tailscale\n", "{}", String::from_utf8_lossy(&out.stderr));
    let out = local.hc(&["run", "--on", "box", "sh", "-c", "echo ran-on-box"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("ran-on-box"), "{}", String::from_utf8_lossy(&out.stdout));

    // Peer terminal visible through local; events subscribe; framed attach.
    let tid = run(&local, &["--on", "box", "sleep", "100"]);
    assert!(tid.starts_with("box/"), "{tid}");
    wait_until("box terminal listed", || local.json(&["ls"]).to_string().contains(&tid));
    let mut conn = local.connect();
    let r = conn.call(1, "events.subscribe", json!({}));
    assert!(r["result"].is_object(), "{r}");
    let list = conn.call(2, "terminal.list", json!({}));
    assert!(list.to_string().contains(&tid), "{list}");
    let mut framed = common::framed::Framed::open(&local);
    let r = framed.call("terminal.attach", json!({"terminal": tid, "cols": 80, "rows": 24}));
    assert!(r["result"].is_object() || r["error"]["data"]["kind"] != "denied", "{r}");

    // Deny after add: plain unreachable state with the peer kind, no storm
    // (slow backoff in supervise; here just the surfaced state).
    *mode.lock().unwrap() = "deny";
    local.hc(&["server", "restart"]);
    wait_until("denied state", || {
        let m = local.json(&["machine", "ls"])["machines"][0].clone();
        m["state"] == "unreachable" && m["why"].as_str().is_some_and(|w| w.contains("denied"))
    });
    // login = reconnect; once allowed again it reconnects.
    *mode.lock().unwrap() = "allow";
    local.json(&["machine", "login", "box"]);
    wait_until("reconnected", || local.json(&["machine", "ls"])["machines"][0]["state"] == "connected");

    // Core-id mismatch refused: point the record at a different core
    // (second peer on another port) by editing machines.json's port; the
    // pinned id no longer matches who answers.
    let other = Session::new();
    let whois2 = other.root.join("whois.sock");
    mock_whois(whois2.clone(), Arc::new(Mutex::new("allow")));
    let port2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let cfg2 = other.root.join("config/herdr-core");
    std::fs::create_dir_all(&cfg2).unwrap();
    std::fs::write(
        cfg2.join("config.toml"),
        format!(
            "[tailscale]\nenabled = true\nbind = \"127.0.0.1\"\nport = {port2}\nwhois_socket = {:?}\nallow_users = [\"a@example.com\"]\n",
            whois2.display().to_string()
        ),
    )
    .unwrap();
    other.json(&["server", "start"]);
    local.hc(&["server", "stop"]);
    let state = local.root.join("state/herdr-core/test/machines.json");
    let saved = std::fs::read_to_string(&state).unwrap_or_else(|_| {
        // Find machines.json wherever this session keeps it.
        let mut found = String::new();
        for e in walk(&local.root) {
            if e.ends_with("machines.json") {
                found = e;
            }
        }
        std::fs::read_to_string(found).unwrap()
    });
    assert!(saved.contains("\"route\": \"tailscale\""), "{saved}");
    let edited = saved.replace(&format!("\"port\": {port}"), &format!("\"port\": {port2}"));
    assert_ne!(edited, saved);
    // Write back to the same file we read.
    let path = if state.exists() {
        state
    } else {
        walk(&local.root).into_iter().find(|e| e.ends_with("machines.json")).unwrap().into()
    };
    std::fs::write(&path, edited).unwrap();
    local.json(&["server", "start"]);
    wait_until("mismatch refused", || {
        let m = local.json(&["machine", "ls"])["machines"][0].clone();
        m["state"] == "unreachable" && m["why"].as_str().is_some_and(|w| w.contains("different core"))
    });

    // rename + rm like other routes.
    local.json(&["machine", "rename", "box", "box2"]);
    assert_eq!(local.json(&["machine", "ls"])["machines"][0]["name"], "box2");
    local.json(&["machine", "rm", "box2"]);
    assert_eq!(local.json(&["machine", "ls"])["machines"].as_array().unwrap().len(), 0);
}

fn walk(root: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p.display().to_string());
                }
            }
        }
    }
    out
}
