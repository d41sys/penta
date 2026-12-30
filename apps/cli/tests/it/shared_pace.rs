//! The processes of one workspace share one pace and one lease: rate, requests in flight,
//! back-off, circuit and host lease, and `mcp serve` keeps to the saved traffic settings.
//! Everything is judged by what the server saw and by what was answered.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::several_writers::{
    Bench, DEADLINE, Mcp, Model, Proxy, TestResult, ask, done, get, http_request, read_request,
    wait_for,
};

/// The quiet profile: requests a second, burst, requests in flight and the most a send is held
/// back at random.
const QUIET_RPS: f64 = 1.5;
const QUIET_BURST: f64 = 3.0;
const QUIET_JITTER: Duration = Duration::from_millis(350);

/// Most requests one sender makes in a window: far more than a quiet process may.
const CAP: usize = 60;

/// Long enough for what is not held back to have arrived, also on a loaded machine.
const SETTLE: Duration = Duration::from_secs(2);

/// The most requests a quiet pace lets arrive within `window` of the first one, and two for
/// arrivals bunched by a busy machine. Two paces of their own let twice as many through.
fn quiet_most(window: Duration) -> usize {
    (QUIET_BURST + QUIET_RPS * (window + QUIET_JITTER).as_secs_f64()) as usize + 2
}

#[derive(Debug, Clone)]
struct Seen {
    head: String,
    path: String,
    arrived: Instant,
    ended: Option<Instant>,
}

/// A web server that notes when each request arrived and when its answer was written. A path
/// starting with `/429` or `/503` is answered so with `Retry-After: 2`, `/502` so; one starting
/// with `/hang` or `/probe` only after [`Server::release`].
struct Server {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    released: Arc<(Mutex<bool>, Condvar)>,
}

impl Server {
    fn start() -> Result<Server, Box<dyn Error>> {
        Server::at("127.0.0.1:0")
    }

    fn at(address: &str) -> Result<Server, Box<dyn Error>> {
        let listener = TcpListener::bind(address)?;
        let server = Server {
            addr: listener.local_addr()?,
            seen: Arc::default(),
            released: Arc::default(),
        };
        let (seen, released) = (Arc::clone(&server.seen), Arc::clone(&server.released));
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten() {
                let (seen, released) = (Arc::clone(&seen), Arc::clone(&released));
                std::thread::spawn(move || answer(&mut socket, &seen, &released));
            }
        });
        Ok(server)
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn paths(&self) -> Vec<String> {
        self.seen().into_iter().map(|s| s.path).collect()
    }

    fn matching(&self, prefix: &str) -> Vec<Seen> {
        let mut found = self.seen();
        found.retain(|s| s.path.starts_with(prefix));
        found
    }

    /// The request for `path`, once it arrived.
    fn arrival(&self, path: &str) -> Result<Seen, Box<dyn Error>> {
        wait_for(&format!("{path} to arrive"), || {
            Ok(self.seen().into_iter().find(|s| s.path == path))
        })
    }

    /// When the answer to `path` had been written.
    fn answered(&self, path: &str) -> Result<Instant, Box<dyn Error>> {
        wait_for(&format!("{path} to be answered"), || {
            Ok(self
                .seen()
                .into_iter()
                .find(|s| s.path == path)
                .and_then(|s| s.ended))
        })
    }

    /// How many requests arrived within `window` of the first of those under `prefix`.
    fn within(&self, prefix: &str, window: Duration) -> usize {
        let found = self.matching(prefix);
        let Some(first) = found.iter().map(|s| s.arrived).min() else {
            return 0;
        };
        found.iter().filter(|s| s.arrived <= first + window).count()
    }

    fn release(&self) {
        let (done, wake) = &*self.released;
        *done.lock().unwrap_or_else(PoisonError::into_inner) = true;
        wake.notify_all();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.release();
    }
}

fn answer(socket: &mut TcpStream, seen: &Mutex<Vec<Seen>>, released: &(Mutex<bool>, Condvar)) {
    let Ok((head, _)) = read_request(socket) else {
        return;
    };
    let arrived = Instant::now();
    let target = head.split_whitespace().nth(1).unwrap_or_default();
    // A proxy may forward the absolute form.
    let path = match target.strip_prefix("http://") {
        Some(rest) => rest.find('/').map_or("/", |at| &rest[at..]),
        None => target,
    }
    .to_string();
    let at = {
        let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.push(Seen {
            head: head.clone(),
            path: path.clone(),
            arrived,
            ended: None,
        });
        seen.len() - 1
    };
    if path.starts_with("/hang") || path.starts_with("/probe") {
        let (done, wake) = released;
        let done = done.lock().unwrap_or_else(PoisonError::into_inner);
        drop(wake.wait_timeout_while(done, DEADLINE, |done| !*done));
    }
    let status = match &path {
        p if p.starts_with("/429") => "429 Too Many Requests\r\nRetry-After: 2",
        p if p.starts_with("/503") => "503 Service Unavailable\r\nRetry-After: 2",
        p if p.starts_with("/502") => "502 Bad Gateway",
        _ => "200 OK",
    };
    // Noted before it is written: nobody can have read it any earlier.
    seen.lock().unwrap_or_else(PoisonError::into_inner)[at].ended = Some(Instant::now());
    let _ = socket.write_all(
        format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").as_bytes(),
    );
}

/// Save the noise profile as the desktop does.
fn noise(bench: &Bench, profile: &str) -> TestResult {
    bench.store()?.set_kv("noise_profile", profile, 1)?;
    Ok(())
}

/// `send_http`, which has to succeed.
fn sends(server: &mut Mcp, url: &str) -> Result<Value, Box<dyn Error>> {
    let (error, text) = server.call("send_http", json!({ "url": url }))?;
    assert!(!error, "{url}: {text}");
    Ok(serde_json::from_str(&text)?)
}

/// Start a tool call without waiting for its answer.
fn starts(server: &mut Mcp, name: &str, arguments: Value) -> TestResult {
    server.send(
        "tools/call",
        json!({ "name": name, "arguments": arguments }),
    )
}

fn starts_send(server: &mut Mcp, method: &str, url: &str) -> TestResult {
    starts(server, "send_http", json!({ "method": method, "url": url }))
}

/// The answer of a call [`starts`] began, which has to be a success.
fn succeeded(server: &mut Mcp) -> TestResult {
    let reply = server.reply()?;
    assert!(
        reply["error"].is_null() && reply["result"]["isError"] != true,
        "{reply}"
    );
    Ok(())
}

/// GETs one after another until `until`; with `repeating`, every second one is a
/// `repeat_request` of the one before.
fn spray(
    server: &mut Mcp,
    target: &Server,
    tag: &str,
    until: Instant,
    repeating: bool,
) -> Result<(), String> {
    let mut last = None;
    for n in 0..CAP {
        if Instant::now() >= until {
            break;
        }
        let (name, arguments) = match last.take() {
            Some(id) => (
                "repeat_request",
                json!({ "traffic_id": id, "edits": { "url": target.url(&format!("{tag}-{n}")) } }),
            ),
            None => (
                "send_http",
                json!({ "url": target.url(&format!("{tag}-{n}")) }),
            ),
        };
        let (error, text) = server.call(name, arguments).map_err(|e| e.to_string())?;
        if error {
            return Err(format!("{tag}-{n}: {text}"));
        }
        if repeating && name == "send_http" {
            let sent: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            last = sent["traffic_id"].as_i64();
        }
    }
    Ok(())
}

/// Run `one` and `two` at the same time.
fn together(
    one: impl FnOnce() -> Result<(), String> + Send,
    two: impl FnOnce() -> Result<(), String> + Send,
) -> TestResult {
    let start = Barrier::new(2);
    std::thread::scope(|scope| -> TestResult {
        let other = scope.spawn(|| {
            start.wait();
            two()
        });
        start.wait();
        let mine = one();
        other.join().map_err(|_| "a sender panicked")??;
        Ok(mine?)
    })
}

/// Both senders got through, and together no faster than one quiet process.
fn one_quiet_rate(target: &Server, prefix: &str, window: Duration, one: &str, two: &str) {
    let found = target.matching(prefix);
    for tag in [one, two] {
        assert!(
            found.iter().any(|s| s.path.starts_with(tag)),
            "nothing under {tag}: {:?}",
            target.paths()
        );
    }
    let count = target.within(prefix, window);
    assert!(
        count <= quiet_most(window),
        "{count} requests within {window:?}, one process may send {}",
        quiet_most(window)
    );
}

const WINDOW: Duration = Duration::from_secs(8);

#[test]
fn two_mcp_servers_share_one_rate() -> TestResult {
    let bench = Bench::new()?;
    let target = Server::start()?;
    noise(&bench, "quiet")?;
    let mut one = Mcp::start(&bench)?;
    let mut two = Mcp::start(&bench)?;
    let until = Instant::now() + WINDOW;
    together(
        || spray(&mut one, &target, "/r-one", until, false),
        || spray(&mut two, &target, "/r-two", until, true),
    )?;
    one_quiet_rate(&target, "/r-", WINDOW, "/r-one", "/r-two");
    Ok(())
}

#[test]
fn a_proxy_and_an_mcp_server_share_one_rate() -> TestResult {
    let bench = Bench::new()?;
    let target = Server::start()?;
    noise(&bench, "quiet")?;
    let proxy = Proxy::start(&bench)?;
    let mut server = Mcp::start(&bench)?;
    let (address, to) = (proxy.addr, target.addr);
    let until = Instant::now() + WINDOW;
    together(
        || spray(&mut server, &target, "/r-mcp", until, false),
        move || {
            for n in 0..CAP {
                if Instant::now() >= until {
                    break;
                }
                get(address, to, &format!("/r-proxy-{n}")).map_err(|e| e.to_string())?;
            }
            Ok(())
        },
    )?;
    one_quiet_rate(&target, "/r-", WINDOW, "/r-mcp", "/r-proxy");
    Ok(())
}

#[test]
fn an_agent_and_an_mcp_server_share_one_rate() -> TestResult {
    let bench = Bench::new()?;
    let target = Server::start()?;
    noise(&bench, "quiet")?;
    let model = Model::start()?;
    let mut server = Mcp::start(&bench)?;
    let mut agent = model.agent(&bench, &[])?;
    let until = Instant::now() + WINDOW;
    // An agent run has few turns, so one of them asks for all its requests.
    let batch = gets(&target, "/r-agent", 14);
    together(
        || spray(&mut server, &target, "/r-mcp", until, false),
        move || {
            model.turn(&batch).map_err(|e| e.to_string())?;
            model.turn(&done()).map_err(|e| e.to_string())
        },
    )?;
    let status = agent.exited()?;
    assert!(status.success(), "{}", agent.stderr());
    one_quiet_rate(&target, "/r-", WINDOW, "/r-mcp", "/r-agent");
    Ok(())
}

/// One turn of the agent that asks for `count` GETs.
fn gets(target: &Server, tag: &str, count: usize) -> Value {
    let calls: Vec<Value> = (0..count)
        .map(|n| http_request("GET", &target.url(&format!("{tag}-{n}")))["tool_calls"][0].take())
        .collect();
    json!({ "role": "assistant", "content": "", "tool_calls": calls })
}

/// A second host of this machine, so that one host's back-off can be told from all.
fn two_hosts() -> Result<(Bench, Server, Server), Box<dyn Error>> {
    Ok((
        Bench::scoped(&["127.0.0.1", "::1"])?,
        Server::start()?,
        Server::at("[::1]:0")?,
    ))
}

/// The least a `Retry-After: 2` has to hold the next request back.
const HELD_AT_LEAST: Duration = Duration::from_millis(1800);

#[test]
fn a_retry_after_one_mcp_server_got_holds_the_others_back_for_that_host_only() -> TestResult {
    let (bench, target, other) = two_hosts()?;
    let mut limited = Mcp::start(&bench)?;
    let mut same = Mcp::start(&bench)?;
    let mut elsewhere = Mcp::start(&bench)?;
    let answer = sends(&mut limited, &target.url("/429"))?;
    assert_eq!(answer["status_code"], 429, "{answer}");
    let told = target.answered("/429")?;
    starts_send(&mut same, "GET", &target.url("/same-host"))?;
    sends(&mut elsewhere, &other.url("/other-host"))?;
    succeeded(&mut same)?;
    let held = target.arrival("/same-host")?.arrived;
    assert!(
        held.duration_since(told) >= HELD_AT_LEAST,
        "sent {:?} after the 429",
        held.duration_since(told)
    );
    assert!(
        other.arrival("/other-host")?.arrived < held,
        "the other host was held back too"
    );
    Ok(())
}

#[test]
fn a_retry_after_the_proxy_got_holds_an_mcp_server_back() -> TestResult {
    let bench = Bench::new()?;
    let target = Server::start()?;
    let proxy = Proxy::start(&bench)?;
    let mut server = Mcp::start(&bench)?;
    let mut reply = [0_u8; 12];
    ask(proxy.addr, target.addr, "/503")?.read_exact(&mut reply)?;
    assert_eq!(&reply, b"HTTP/1.1 503");
    let told = target.answered("/503")?;
    sends(&mut server, &target.url("/after"))?;
    let held = target.arrival("/after")?.arrived.duration_since(told);
    assert!(held >= HELD_AT_LEAST, "sent {held:?} after the 503");
    Ok(())
}

#[test]
fn a_circuit_one_server_opened_holds_the_others_and_lets_one_probe_through() -> TestResult {
    let bench = Bench::new()?;
    let target = Server::start()?;
    // Quiet opens the circuit at the fourth sample when they are distress, for four seconds.
    noise(&bench, "quiet")?;
    let mut failing = Mcp::start(&bench)?;
    let mut one = Mcp::start(&bench)?;
    let mut two = Mcp::start(&bench)?;
    for n in 0..4 {
        sends(&mut failing, &target.url(&format!("/502-{n}")))?;
    }
    let tripped = target.answered("/502-3")?;
    starts_send(&mut one, "GET", &target.url("/probe-one"))?;
    starts_send(&mut two, "GET", &target.url("/probe-two"))?;
    let first = wait_for("a probe", || {
        Ok(target.matching("/probe").first().map(|s| s.arrived))
    })?;
    assert!(
        first.duration_since(tripped) >= Duration::from_millis(3500),
        "sent {:?} after the circuit opened",
        first.duration_since(tripped)
    );
    // Nothing to poll for: what is watched is that no second probe comes.
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(target.matching("/probe").len(), 1, "{:?}", target.paths());
    target.release();
    succeeded(&mut one)?;
    succeeded(&mut two)?;
    assert_eq!(target.matching("/probe").len(), 2);
    Ok(())
}

#[test]
fn requests_in_flight_never_exceed_the_profile_over_all_processes() -> TestResult {
    let bench = Bench::new()?;
    let target = Server::start()?;
    noise(&bench, "quiet")?;
    let proxy = Proxy::start(&bench)?;
    let mut one = Mcp::start(&bench)?;
    let mut two = Mcp::start(&bench)?;
    let mut clients = [
        ask(proxy.addr, target.addr, "/hang-proxy-1")?,
        ask(proxy.addr, target.addr, "/hang-proxy-2")?,
    ];
    starts_send(&mut one, "GET", &target.url("/hang-one"))?;
    starts_send(&mut two, "GET", &target.url("/hang-two"))?;
    wait_for("two requests in flight", || {
        Ok((target.seen().len() >= 2).then_some(()))
    })?;
    std::thread::sleep(SETTLE);
    assert_eq!(target.seen().len(), 2, "{:?}", target.paths());
    target.release();
    for client in &mut clients {
        let mut reply = [0_u8; 12];
        client.read_exact(&mut reply)?;
        assert_eq!(&reply, b"HTTP/1.1 200");
    }
    succeeded(&mut one)?;
    succeeded(&mut two)?;
    assert_eq!(target.seen().len(), 4);
    Ok(())
}

/// The longest what a dead process held may stay held here.
const FREED_WITHIN: Duration = Duration::from_secs(15);

#[test]
fn the_slots_of_killed_processes_are_free_again() -> TestResult {
    let bench = Bench::new()?;
    let target = Server::start()?;
    noise(&bench, "quiet")?;
    let mut one = Mcp::start(&bench)?;
    let mut two = Mcp::start(&bench)?;
    let mut next = Mcp::start(&bench)?;
    starts_send(&mut one, "GET", &target.url("/hang-one"))?;
    target.arrival("/hang-one")?;
    starts_send(&mut two, "GET", &target.url("/hang-two"))?;
    target.arrival("/hang-two")?;
    starts_send(&mut next, "GET", &target.url("/next"))?;
    std::thread::sleep(SETTLE);
    assert_eq!(
        target.seen().len(),
        2,
        "a third request while both slots were taken: {:?}",
        target.paths()
    );
    drop(one);
    drop(two);
    let killed = Instant::now();
    // The server still holds the dead processes' requests: only their death frees the slots.
    let arrived = target.arrival("/next")?.arrived;
    assert!(arrived.duration_since(killed) < FREED_WITHIN);
    succeeded(&mut next)
}

/// Words of the refusal of a change while another worker holds the host.
const LEASED: &str = "another worker is changing things";

fn writer(bench: &Bench, target: &Server) -> Result<Mcp, Box<dyn Error>> {
    Mcp::start_with(bench, &["--allow-write", &target.addr.to_string()])
}

fn post(server: &mut Mcp, url: &str) -> Result<(bool, String), Box<dyn Error>> {
    server.call("send_http", json!({ "method": "POST", "url": url }))
}

#[test]
fn a_change_is_refused_while_another_process_holds_the_host_and_a_read_is_not() -> TestResult {
    let bench = Bench::new()?;
    let target = Server::start()?;
    let mut holder = writer(&bench, &target)?;
    let mut other = writer(&bench, &target)?;
    starts_send(&mut holder, "POST", &target.url("/hang-change"))?;
    target.arrival("/hang-change")?;
    let (error, text) = post(&mut other, &target.url("/refused"))?;
    assert!(error && text.contains(LEASED), "{text}");
    sends(&mut other, &target.url("/read"))?;
    target.release();
    succeeded(&mut holder)?;
    let (error, text) = post(&mut other, &target.url("/later"))?;
    assert!(!error, "{text}");
    assert_eq!(target.paths(), ["/hang-change", "/read", "/later"]);
    Ok(())
}

#[test]
fn a_change_the_proxy_forwards_holds_the_host_against_an_mcp_server() -> TestResult {
    let bench = Bench::new()?;
    let target = Server::start()?;
    let proxy = Proxy::start(&bench)?;
    let mut server = writer(&bench, &target)?;
    let mut client = TcpStream::connect(proxy.addr)?;
    client.set_read_timeout(Some(DEADLINE))?;
    write!(
        client,
        "POST http://{0}/hang-change HTTP/1.1\r\nHost: {0}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        target.addr
    )?;
    target.arrival("/hang-change")?;
    let (error, text) = post(&mut server, &target.url("/refused"))?;
    assert!(error && text.contains(LEASED), "{text}");
    target.release();
    let mut reply = [0_u8; 12];
    client.read_exact(&mut reply)?;
    assert_eq!(&reply, b"HTTP/1.1 200");
    let (error, text) = post(&mut server, &target.url("/later"))?;
    assert!(!error, "{text}");
    assert_eq!(target.paths(), ["/hang-change", "/later"]);
    Ok(())
}

#[test]
fn the_lease_of_a_killed_process_is_free_again() -> TestResult {
    let bench = Bench::new()?;
    let target = Server::start()?;
    let mut holder = writer(&bench, &target)?;
    let mut other = writer(&bench, &target)?;
    starts_send(&mut holder, "POST", &target.url("/hang-change"))?;
    target.arrival("/hang-change")?;
    let (error, text) = post(&mut other, &target.url("/refused"))?;
    assert!(error && text.contains(LEASED), "{text}");
    drop(holder);
    let killed = Instant::now();
    wait_for("the dead process's lease to be free", || {
        let (error, text) = post(&mut other, &target.url("/after"))?;
        assert!(!error || text.contains(LEASED), "{text}");
        Ok((!error).then_some(()))
    })?;
    assert!(killed.elapsed() < FREED_WITHIN);
    assert_eq!(target.paths(), ["/hang-change", "/after"]);
    Ok(())
}

#[test]
fn saved_host_rules_act_on_every_send_of_a_running_mcp_server() -> TestResult {
    let bench = Bench::new()?;
    let target = Server::start()?;
    let block = [
        "host-rule",
        "add",
        "--name",
        "block",
        "--kind",
        "ip",
        "--pattern",
        "127.0.0.1",
    ];
    fs::write(bench.src.join("proof.js"), "respondWithEverything();\n")?;
    let mut server = Mcp::start(&bench)?;
    let attack = sends(&mut server, &target.url("/evidence"))?["traffic_id"].clone();
    let control = sends(&mut server, &target.url("/control"))?["traffic_id"].clone();
    let proof = json!({
        "finding_id": "F-1",
        "title": "Echo",
        "cwe": "CWE-200",
        "summary": "s",
        "cvss_metrics": {
            "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
            "VC": "L", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"
        },
        "attack": { "method": "GET", "url": target.url("/attack") },
        "control": { "method": "GET", "url": target.url("/control") },
        "oracle": { "type": "body_regex", "pattern": "ok" },
        "evidence": {
            "traffic_ids": [attack],
            "code_refs": [{
                "path": "proof.js", "line_start": 1, "line_end": 1,
                "excerpt": "respondWithEverything();"
            }]
        },
        "counterevidence": { "control_traffic_id": control, "note": "none" }
    });

    bench.succeeds(&block)?;
    let before = target.seen().len();
    let (error, text) = server.call("send_http", json!({ "url": target.url("/blocked") }))?;
    assert!(error, "send_http: {text}");
    let (error, text) = server.call("repeat_request", json!({ "traffic_id": attack }))?;
    assert!(error, "repeat_request: {text}");
    let (_, text) = server.call("verify_poc", proof.clone())?;
    assert_eq!(
        target.seen().len(),
        before,
        "sent past a host rule ({text}): {:?}",
        target.paths()
    );

    // Saved before the server started.
    let mut late = Mcp::start(&bench)?;
    let (error, text) = late.call("send_http", json!({ "url": target.url("/blocked-late") }))?;
    assert!(error, "{text}");

    // Off again: the same proof sends, so it was the rule that stopped it.
    bench.succeeds(&["host-rule", "off", "block"])?;
    sends(&mut server, &target.url("/unblocked"))?;
    let before = target.seen().len();
    let (error, text) = server.call("verify_poc", proof)?;
    assert!(!error, "{text}");
    assert!(target.seen().len() > before, "{text}");
    Ok(())
}

#[test]
fn a_hook_saved_in_the_workspace_acts_on_send_http() -> TestResult {
    let bench = Bench::new()?;
    let target = Server::start()?;
    let script = bench.file(
        "tag.luau",
        "function on_request(req) req.headers[\"X-Tag\"] = \"mine\" return req end",
    )?;
    let mut server = Mcp::start(&bench)?;
    sends(&mut server, &target.url("/before"))?;
    bench.succeeds(&[
        "hook", "save", "--name", "tag", "--phase", "request", "--file", &script,
    ])?;
    bench.succeeds(&["hook", "on", "tag"])?;
    sends(&mut server, &target.url("/added"))?;
    let mut late = Mcp::start(&bench)?;
    sends(&mut late, &target.url("/at-start"))?;
    let tagged: Vec<bool> = target
        .seen()
        .iter()
        .map(|s| s.head.to_ascii_lowercase().contains("x-tag: mine"))
        .collect();
    assert_eq!(tagged, [false, true, true], "{:?}", target.paths());
    Ok(())
}

#[test]
fn a_changed_noise_profile_is_used_by_the_next_request_of_each_mcp_server() -> TestResult {
    const AFTER: Duration = Duration::from_secs(6);
    let bench = Bench::new()?;
    let target = Server::start()?;
    noise(&bench, "off")?;
    let mut one = Mcp::start(&bench)?;
    let mut two = Mcp::start(&bench)?;
    for n in 0..2 {
        sends(&mut one, &target.url(&format!("/off-one-{n}")))?;
        sends(&mut two, &target.url(&format!("/off-two-{n}")))?;
    }

    noise(&bench, "quiet")?;
    let until = Instant::now() + AFTER;
    together(
        || spray(&mut one, &target, "/r-one", until, false),
        || spray(&mut two, &target, "/r-two", until, false),
    )?;
    one_quiet_rate(&target, "/r-", AFTER, "/r-one", "/r-two");

    // And looser again: twelve requests take quiet more than six seconds.
    noise(&bench, "off")?;
    let started = Instant::now();
    for n in 0..12 {
        sends(&mut one, &target.url(&format!("/loose-{n}")))?;
    }
    let took = started.elapsed();
    assert!(took < Duration::from_secs(6), "still held: {took:?}");
    Ok(())
}

#[test]
fn a_changed_noise_profile_is_used_by_a_running_agent() -> TestResult {
    const AFTER: Duration = Duration::from_secs(5);
    let bench = Bench::new()?;
    let target = Server::start()?;
    noise(&bench, "off")?;
    let model = Model::start()?;
    let mut agent = model.agent(&bench, &[])?;
    model.turn(&http_request("GET", &target.url("/off")))?;
    target.arrival("/off")?;
    noise(&bench, "quiet")?;
    model.turn(&gets(&target, "/r", 20))?;
    model.turn(&done())?;
    let status = agent.exited()?;
    assert!(status.success(), "{}", agent.stderr());
    let count = target.within("/r-", AFTER);
    assert!(count >= 1, "{:?}", target.paths());
    assert!(count <= quiet_most(AFTER), "{count} within {AFTER:?}");
    Ok(())
}

// ---------------------------------------------------------------------------
// The shared state on disk: whatever new files a run leaves in the workspace folder
// ---------------------------------------------------------------------------

/// The entries of the workspace folder.
fn entries(ws: &Path) -> Result<BTreeSet<PathBuf>, Box<dyn Error>> {
    fs::read_dir(ws)?.map(|entry| Ok(entry?.path())).collect()
}

/// What appeared since `before`, leaving out the database, its blobs, backups and the two
/// workspace locks.
fn new_entries(ws: &Path, before: &BTreeSet<PathBuf>) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    Ok(entries(ws)?
        .into_iter()
        .filter(|path| !before.contains(path))
        .filter(|path| {
            path.file_name().is_some_and(|name| {
                let name = name.to_string_lossy();
                !name.starts_with("workspace.sqlite")
                    && ![
                        "blobs",
                        "backups",
                        ".penta-writer.lock",
                        ".penta-guests.lock",
                    ]
                    .contains(&name.as_ref())
            })
        })
        .collect())
}

/// Every file at or under `path`.
fn files_of(path: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    if !path.is_dir() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(path)? {
        found.extend(files_of(&entry?.path())?);
    }
    Ok(found)
}

/// A quiet bench where a server has sent, been told to slow down and changed something: what is
/// new in its folder, and how many lines such a run says.
struct Shared {
    bench: Bench,
    target: Server,
    state: Vec<PathBuf>,
    said: usize,
}

fn shared_state() -> Result<Shared, Box<dyn Error>> {
    let bench = Bench::new()?;
    let target = Server::start()?;
    noise(&bench, "quiet")?;
    let before = entries(&bench.ws)?;
    let mut server = writer(&bench, &target)?;
    sends(&mut server, &target.url("/seed"))?;
    let (error, text) = post(&mut server, &target.url("/seed-change"))?;
    assert!(!error, "{text}");
    let said = server.proc.stderr().lines().count();
    server.end()?;
    let state = new_entries(&bench.ws, &before)?;
    assert!(
        !state.is_empty(),
        "the run left no shared state in the workspace folder"
    );
    Ok(Shared {
        bench,
        target,
        state,
        said,
    })
}

/// A server that cannot share keeps to its own quiet pace, and says so once.
fn keeps_its_own_pace(server: &mut Mcp, target: &Server, healthy_lines: usize) -> TestResult {
    const BROKEN: Duration = Duration::from_secs(4);
    spray(server, target, "/r-broken", Instant::now() + BROKEN, false)?;
    let count = target.within("/r-broken", BROKEN);
    assert!(count >= 1, "{:?}", target.paths());
    assert!(
        count <= quiet_most(BROKEN),
        "{count} within {BROKEN:?} with sharing broken"
    );
    let said = wait_for("it to say that it cannot share", || {
        let said = server.proc.stderr();
        Ok((said.lines().count() > healthy_lines).then_some(said))
    })?;
    for n in 0..3 {
        sends(server, &target.url(&format!("/again-{n}")))?;
    }
    assert_eq!(server.proc.stderr(), said, "said again");
    Ok(())
}

#[test]
fn garbage_in_the_shared_state_never_loosens_the_pace() -> TestResult {
    let shared = shared_state()?;
    for entry in &shared.state {
        for file in files_of(entry)? {
            fs::write(file, b"\xff\x00not a state\x7b".repeat(64))?;
        }
    }
    let mut server = Mcp::start(&shared.bench)?;
    keeps_its_own_pace(&mut server, &shared.target, shared.said)
}

#[test]
fn shared_state_that_cannot_be_opened_keeps_the_pace_and_refuses_changes() -> TestResult {
    let shared = shared_state()?;
    // Each file gives way to a folder and each folder to a file: neither reads nor writes.
    for entry in &shared.state {
        if entry.is_dir() {
            fs::remove_dir_all(entry)?;
            fs::write(entry, b"in the way")?;
        } else {
            fs::remove_file(entry)?;
            fs::create_dir(entry)?;
            fs::write(entry.join("in-the-way"), b"")?;
        }
    }
    let mut server = writer(&shared.bench, &shared.target)?;
    keeps_its_own_pace(&mut server, &shared.target, shared.said)?;
    let (error, text) = post(&mut server, &shared.target.url("/unleased"))?;
    assert!(error && !text.is_empty(), "{text}");
    assert!(
        !shared.target.paths().contains(&"/unleased".to_string()),
        "a change was sent with no lease to be had"
    );
    Ok(())
}

/// Permissions taken away, given back when dropped so that the folder can be removed.
struct ReadOnly(Vec<(PathBuf, fs::Permissions)>);

impl ReadOnly {
    fn new(paths: impl IntoIterator<Item = PathBuf>) -> Result<Self, Box<dyn Error>> {
        use std::os::unix::fs::PermissionsExt as _;
        let mut this = ReadOnly(Vec::new());
        for path in paths {
            let was = fs::metadata(&path)?.permissions();
            let mode = if path.is_dir() { 0o500 } else { 0o400 };
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            this.0.push((path, was));
        }
        Ok(this)
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        for (path, was) in self.0.drain(..).rev() {
            let _ = fs::set_permissions(path, was);
        }
    }
}

#[test]
fn a_read_only_workspace_folder_never_loosens_the_pace() -> TestResult {
    let shared = shared_state()?;
    // Holds the database open, so the next one can still read and write it.
    let _open = Mcp::start(&shared.bench)?;
    let mut locked = Vec::new();
    for entry in &shared.state {
        if entry.is_dir() {
            locked.extend(files_of(entry)?);
        }
        locked.push(entry.clone());
    }
    locked.push(shared.bench.ws.clone());
    let _read_only = ReadOnly::new(locked)?;
    let mut server = Mcp::start(&shared.bench)?;
    keeps_its_own_pace(&mut server, &shared.target, shared.said)
}

#[test]
fn the_shared_state_holds_no_url_or_secret_is_private_and_is_not_copied() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;
    const SECRET: &str = "q7Zr2LkV9mXc4TbN8sWd3HyF6gJp1AaE";
    let bench = Bench::new()?;
    let target = Server::start()?;
    noise(&bench, "quiet")?;
    let before = entries(&bench.ws)?;
    let mut server = writer(&bench, &target)?;
    let secret = json!({
        "url": target.url(&format!("/429-private-path?token={SECRET}")),
        "headers": { "Authorization": format!("Bearer {SECRET}") },
    });
    let (error, text) = server.call("send_http", secret)?;
    assert!(!error, "{text}");
    starts_send(
        &mut server,
        "POST",
        &target.url(&format!("/hang-private-path?token={SECRET}")),
    )?;
    wait_for("the change to be on its way", || {
        Ok((!target.matching("/hang").is_empty()).then_some(()))
    })?;

    // Read while a request is in flight and the host is leased.
    let state = new_entries(&bench.ws, &before)?;
    assert!(
        !state.is_empty(),
        "no shared state in the workspace folder while a change is in flight"
    );
    for entry in &state {
        let mode = fs::metadata(entry)?.permissions().mode();
        assert_eq!(mode & 0o077, 0, "{entry:?} has mode {mode:o}");
        for file in files_of(entry)? {
            let mode = fs::metadata(&file)?.permissions().mode();
            assert_eq!(mode & 0o077, 0, "{file:?} has mode {mode:o}");
            let text = format!(
                "{} {}",
                file.display(),
                String::from_utf8_lossy(&fs::read(&file)?)
            );
            for word in [SECRET, "private-path", "http://", "token="] {
                assert!(!text.contains(word), "{file:?} holds {word:?}");
            }
        }
    }
    target.release();
    succeeded(&mut server)?;
    server.end()?;

    let names: Vec<String> = state
        .iter()
        .filter_map(|p| Some(p.file_name()?.to_string_lossy().into_owned()))
        .collect();
    let holds = |path: &Path| {
        path.components()
            .any(|part| names.iter().any(|n| part.as_os_str() == n.as_str()))
    };
    let archive = bench.dir.path().join("ws.tar.gz");
    bench.succeeds(&["archive", "export", "--out", &archive.to_string_lossy()])?;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(fs::File::open(archive)?));
    let mut listed = 0;
    for entry in tar.entries()? {
        let path = entry?.path()?.into_owned();
        assert!(!holds(&path), "the archive holds {path:?}");
        listed += 1;
    }
    assert!(listed > 0, "an empty archive");
    bench.succeeds(&["storage", "backup"])?;
    let backups = bench.ws.join("backups");
    if backups.is_dir() {
        for file in files_of(&backups)? {
            assert!(!holds(&file), "a backup holds {file:?}");
        }
    }
    Ok(())
}
