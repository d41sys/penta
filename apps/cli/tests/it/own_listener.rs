//! A proof that names this workspace's own listener goes to the target itself: paced once, with
//! no hooks, and recorded once.

use std::io::Write as _;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, thread};

use serde_json::{Value, json};

use crate::several_writers::{Bench, Mcp, Proxy, TestResult, read_request};

/// A web server that notes the head of every request. A path under `/open` shows the secret.
struct Site {
    addr: SocketAddr,
    heads: Arc<Mutex<Vec<String>>>,
}

impl Site {
    fn at(addr: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let listener = TcpListener::bind(addr)?;
        let site = Self {
            addr: listener.local_addr()?,
            heads: Arc::default(),
        };
        let heads = Arc::clone(&site.heads);
        thread::spawn(move || {
            for mut socket in listener.incoming().map_while(Result::ok) {
                let Ok((head, _)) = read_request(&mut socket) else {
                    continue;
                };
                // A proxy is asked in the absolute form.
                let target = head.split_whitespace().nth(1).unwrap_or_default();
                let (status, body) = match target.contains("/open") {
                    true => ("200 OK", "SECRET"),
                    false => ("200 OK", "no"),
                };
                heads
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(head);
                let _ = write!(
                    socket,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Ok(site)
    }

    fn heads(&self) -> Vec<String> {
        self.heads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The evidence a proof of `/open{n}` has to name, sent as `send_http` sends.
fn evidence(
    server: &mut Mcp,
    site: SocketAddr,
    n: usize,
) -> Result<[i64; 2], Box<dyn std::error::Error>> {
    let mut ids = [0; 2];
    for (id, path) in ids.iter_mut().zip([format!("open{n}"), format!("gone{n}")]) {
        let (error, text) = server.call(
            "send_http",
            json!({ "url": format!("http://{site}/{path}") }),
        )?;
        assert!(!error, "{text}");
        *id = serde_json::from_str::<Value>(&text)?["traffic_id"]
            .as_i64()
            .ok_or(text)?;
    }
    Ok(ids)
}

fn proof(site: SocketAddr, n: usize, [attack, control]: [i64; 2]) -> Value {
    json!({ "name": "verify_poc", "arguments": {
        "finding_id": format!("F-{n}"),
        "title": format!("Page {n} is open to anyone"),
        "cwe": "CWE-116",
        "summary": "s",
        "cvss_metrics": {
            "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P",
            "VC": "N", "VI": "N", "VA": "N", "SC": "L", "SI": "L", "SA": "N"
        },
        "attack": { "method": "GET", "url": format!("http://{site}/open{n}") },
        "control": { "method": "GET", "url": format!("http://{site}/gone{n}") },
        "oracle": { "type": "body_regex", "pattern": "SECRET" },
        "evidence": { "traffic_ids": [attack] },
        "counterevidence": { "control_traffic_id": control, "note": "n" }
    }})
}

fn verified(reply: &Value) -> TestResult {
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .ok_or_else(|| reply.to_string())?;
    let verdict: Value = serde_json::from_str(text).map_err(|e| format!("{e}: {text}"))?;
    assert_eq!(verdict["stage"], "verified", "{text}");
    Ok(())
}

/// The one file of `ws` that holds what its processes know of the target.
fn pace_state(ws: &std::path::Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    for entry in fs::read_dir(ws.join(".penta-pace"))? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "state") {
            return Ok(path);
        }
    }
    Err("no shared pace".into())
}

#[test]
fn proofs_through_the_workspaces_own_listener_are_paced_once_and_sent_unhooked() -> TestResult {
    let site = Site::at("127.0.0.1:0")?;
    let bench = Bench::new()?;
    bench.store()?.set_kv("noise_profile", "quiet", 1)?;
    let hook = bench.file(
        "signin.luau",
        "function on_request(req) if string.find(req.path, \"/open\") then \
         req.headers[\"Authorization\"] = \"Bearer in\" end return req end",
    )?;
    bench.succeeds(&[
        "hook", "save", "--name", "signin", "--phase", "request", "--file", &hook,
    ])?;
    bench.succeeds(&["hook", "on", "signin"])?;
    let listener = Proxy::start(&bench)?;
    // Any spelling of the address is the same listener.
    let url = format!("HTTP://localhost:{}/", listener.addr.port());
    let mut servers = Vec::new();
    for _ in 0..3 {
        servers.push(Mcp::start_with(&bench, &["--proxy-url", &url])?);
    }
    let mut recorded = Vec::new();
    for (n, server) in servers.iter_mut().enumerate() {
        recorded.push(evidence(server, site.addr, n)?);
    }
    let before = site.heads().len();
    for (n, (server, ids)) in servers.iter_mut().zip(&recorded).enumerate() {
        server.send("tools/call", proof(site.addr, n, *ids))?;
    }
    for server in &mut servers {
        verified(&server.reply()?)?;
    }

    let heads = site.heads();
    for head in &heads[before..] {
        assert!(
            !head.to_ascii_lowercase().contains("authorization"),
            "{head}"
        );
    }
    // Every request the target got was counted once against the shared pace.
    let state: Value = serde_json::from_slice(&fs::read(pace_state(&bench.ws)?)?)?;
    let counted = state["window"].as_array().map_or(0, Vec::len);
    assert_eq!(counted, heads.len(), "{state}");
    // And History holds each of them once.
    assert_eq!(bench.store()?.list_traffic(1000)?.len(), heads.len());
    for server in servers {
        server.end()?;
    }
    Ok(())
}

#[test]
fn a_proof_through_the_own_listener_recovers_a_tripped_circuit() -> TestResult {
    let site = Site::at("127.0.0.1:0")?;
    let bench = Bench::new()?;
    let listener = Proxy::start(&bench)?;
    let url = format!("http://{}", listener.addr);
    let mut server = Mcp::start_with(&bench, &["--proxy-url", &url])?;
    let ids = evidence(&mut server, site.addr, 0)?;
    // Tripped, and about to let one trial request through.
    let until = SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros() + 500_000;
    fs::write(
        pace_state(&bench.ws)?,
        json!({ "circuit_state": "open", "circuit_open_until": u64::try_from(until)?,
                "consecutive_trips": 1 })
        .to_string(),
    )?;
    let reply = server.request("tools/call", proof(site.addr, 0, ids))?;
    verified(&reply)?;
    server.end()
}

#[test]
fn a_listener_that_is_gone_is_not_believed_and_its_address_is_a_proxy_like_any_other() -> TestResult
{
    let site = Site::at("127.0.0.1:0")?;
    let bench = Bench::new()?;
    let listener = Proxy::start(&bench)?;
    let addr = listener.addr;
    drop(listener);
    // Another proxy at the address it left.
    let other = Site::at(&addr.to_string())?;
    let url = format!("http://{addr}");
    let mut server = Mcp::start_with(&bench, &["--proxy-url", &url])?;
    let ids = evidence(&mut server, site.addr, 0)?;
    let before = site.heads().len();
    let reply = server.request("tools/call", proof(site.addr, 0, ids))?;
    verified(&reply)?;
    assert!(!other.heads().is_empty(), "{reply}");
    assert_eq!(site.heads().len(), before, "{reply}");
    server.end()
}
