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
