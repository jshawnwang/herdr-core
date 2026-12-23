#![cfg(unix)]

//! Reach events (refs jshawnwang/herdr-rtui#592 slice 2):
//! who is reading/writing another terminal, lease-coalesced.

mod common;

use common::*;
use serde_json::json;

#[test]
fn reach_start_upgrade_unknown_self_and_end() {
    let s = Session::new();
    let actor = run(&s, &["sleep", "100"]);
    let target = run(&s, &["sleep", "100"]);
    let mut events = s.connect();
    events.call(1, "events.subscribe", json!({}));
    let mut c = s.connect();
    // hello advertises the feature.
    let hello = c.call(2, "hello", json!({}));
    assert!(hello["result"]["features"].as_array().unwrap().iter().any(|f| f == "reach_events"), "{hello}");
    // First read: start, actor named. Repeat read: silent.
    c.call(3, "terminal.read", json!({"terminal": target, "caller": actor}));
    let e = next_event(&mut events, |m| m["params"]["type"] == "reach");
    assert_eq!(e["params"]["terminal"], target);
    assert_eq!(e["params"]["data"]["actor"], actor);
    assert_eq!(e["params"]["data"]["op"], "read");
    assert_eq!(e["params"]["data"]["phase"], "start");
    c.call(4, "terminal.read", json!({"terminal": target, "caller": actor}));
    // Read -> write upgrade emits again.
    c.call(5, "terminal.keys", json!({"terminal": target, "keys": ["enter"], "caller": actor}));
    let e = next_event(&mut events, |m| m["params"]["type"] == "reach");
    assert_eq!(e["params"]["data"]["op"], "write", "repeat read was silent, upgrade spoke: {e}");
    assert_eq!(e["params"]["data"]["phase"], "start");
    // Unknown caller: actor null, never guessed.
    c.call(6, "terminal.read", json!({"terminal": target, "caller": "ppid:4242"}));
    let e = next_event(&mut events, |m| m["params"]["type"] == "reach" && m["params"]["data"]["actor"].is_null());
    assert_eq!(e["params"]["data"]["op"], "read");
    // Human client caller suppressed too.
    c.call(8, "terminal.read", json!({"terminal": target, "caller": "client:herdr-rtui"}));
    // Self-reach suppressed: next reach event is the lease end.
    c.call(7, "terminal.read", json!({"terminal": target, "caller": target}));
    let e = next_event(&mut events, |m| m["params"]["type"] == "reach" && m["params"]["data"]["phase"] == "end");
    assert!(e["params"]["data"]["at_ms"].is_number());
}
