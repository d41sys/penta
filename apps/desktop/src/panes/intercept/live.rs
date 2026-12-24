//! The pane over a live proxy: a local server, the proxy on a free loopback port, clients in
//! background threads, and the app driven by weft script steps between them. A `.weft` file run
//! by the binary cannot wait for traffic that arrives on the wall clock, so the steps live here.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use domain::{WorkspaceStore, init_workspace};
use weft::Runtime;
use weft::script::{Options, run};

use crate::App;

/// A server that answers `hello <path>` and keeps the request line of each request.
fn server() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let log = Arc::clone(&log);
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut chunk = [0_u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head);
                let line = head.lines().next().unwrap_or_default().to_string();
                let path = line.split(' ').nth(1).unwrap_or_default().to_string();
                log.lock().unwrap().push(line);
                let body = format!("hello {path}");
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    (addr, seen)
}

/// A fresh workspace whose proxy listens on a free loopback port and whose scope is the
/// server.
fn workspace(server: SocketAddr, name: &str) -> PathBuf {
    let folder = std::env::temp_dir()
        .join("penta-weft-intercept-live")
        .join(name);
    if folder.exists() {
        std::fs::remove_dir_all(&folder).unwrap();
    }
    let layout = init_workspace(&folder.join(".penta/workspace"), "lab", &[]).unwrap();
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    // Every member of the Proxy group: these tests visit WebSockets, which WebApi hides.
    store.set_kv("weft_profile", "all", 0).unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    store
        .set_kv(
            "proxy_listener_json",
            &format!(r#"{{"bind_address":"127.0.0.1","port":{port}}}"#),
            0,
        )
        .unwrap();
    store
        .set_kv(
            "desktop_scope",
            &format!(r#"{{"allow":["{server}"],"deny":[],"allow_loopback_lab":true}}"#),
            0,
        )
        .unwrap();
    folder
}

/// One GET through the proxy from its own thread; the receiver gets the raw response.
fn get(proxy: SocketAddr, server: SocketAddr, path: &str) -> Receiver<String> {
    let (tx, rx) = channel();
    let request = format!(
        "GET http://{server}{path} HTTP/1.1\r\nHost: {server}\r\nConnection: close\r\n\r\n"
    );
    thread::spawn(move || {
        let mut stream = TcpStream::connect(proxy).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = stream.read_to_string(&mut out);
        let _ = tx.send(out);
    });
    rx
}

fn reply(rx: &Receiver<String>) -> String {
    rx.recv_timeout(Duration::from_secs(10)).unwrap()
}

fn still_waiting(rx: &Receiver<String>) {
    thread::sleep(Duration::from_millis(100));
    assert!(rx.try_recv().is_err(), "the client was answered while held");
}

/// Deliver what the proxy and the bus sent the app until `done` holds.
fn until(rt: &mut Runtime<App>, what: &str, done: impl Fn(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        rt.run_proxied();
        if done(rt.state()) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn step(rt: &mut Runtime<App>, shots: &Path, source: &str) {
    let mut opts = Options::new("intercept-live", shots);
    opts.pictures = std::env::var_os("WEFT_NO_GPU").is_none();
    if let Err(e) = run(rt, source, &opts) {
        panic!("{e}\nin:\n{source}");
    }
}

/// Steps that look at the pane in its state `name`: alone at 1512x949, 1280x800 and 900x600,
/// then split beside Repeater at 1280x800 and 900x600, dark and light each. Each look writes a
/// picture and a tree (`trees/<name>[-split]-<W>x<H>-<theme>.json`, for the layout lint's
/// `trees` test); the pane is back alone at 1512x949 in light after.
fn shots_of(shots: &Path, name: &str) -> String {
    let trees = shots.join("trees");
    let look = |state: &str, sizes: &[(u32, u32)]| {
        let mut s = String::new();
        for (w, h) in sizes {
            for theme in ["dark", "light"] {
                let on = if theme == "dark" { "on" } else { "off" };
                s.push_str(&format!(
                    "size {w} {h}\ndark {on}\ntick 300\nsettle\ntree {}\nshot {}\n",
                    trees
                        .join(format!("{state}-{w}x{h}-{theme}.json"))
                        .display(),
                    shots
                        .join(format!("intercept-{state}-{w}x{h}-{theme}.png"))
                        .display(),
                ));
            }
        }
        s
    };
    if name.contains("dialog") {
        return format!(
            "{}size 1512 949\ndark off\ntick 300\nsettle",
            look(name, &[(1512, 949), (1280, 800), (900, 600)])
        );
    }
    format!(
        "{}press shell-add\ntick 100\nsettle\npress shell-add:right-repeater\ntick 100\nsettle\n\
         {}press shell-island-repeater-close\ntick 100\nsettle\n\
         size 1512 949\ndark off\ntick 300\nsettle",
        look(name, &[(1512, 949), (1280, 800), (900, 600)]),
        look(&format!("{name}-split"), &[(1280, 800), (900, 600)]),
    )
}

fn saved_rules(folder: &Path) -> String {
    std::fs::read_to_string(folder.join(".penta/workspace/intercept-rules.json"))
        .unwrap_or_default()
}

#[test]
fn the_queue_over_a_live_proxy() {
    let (server, seen) = server();
    let folder = workspace(server, "queue");
    let shots = folder.parent().unwrap().join("shots");
    std::fs::create_dir_all(shots.join("trees")).unwrap();
    let mut rt = Runtime::new(
        App::new(&folder, true),
        crate::view,
        (1512.0, 949.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);

    // Proxy off: the queue says so; the header starts it.
    step(
        &mut rt,
        &shots,
        "size 1512 949\na11y on\nkey 2 cmd\ntick 100\nsettle\n\
         expect intercept-empty label = The proxy is not running\n\
         expect intercept-enabled-label text = Intercept off\n\
         press shell-proxy\ntick 100\nsettle\npress shell-proxy:menu:0\ntick 100\nsettle\n\
         expect intercept-empty label = Intercept is off\n\
         press intercept-rules-open\ntick 100\nsettle\n\
         expect intercept-requests checked = true\n\
         expect intercept-responses checked = false\n\
         expect intercept-in-scope checked = true\n\
         expect intercept-rule-1-match w > 10\n\
         expect-missing intercept-rule-2\n\
         key Escape\ntick 100\nsettle\n\
         expect-missing intercept-rules-panel\n\
         press intercept-enabled\ntick 100\nsettle\n\
         expect intercept-enabled checked = true\n\
         expect intercept-enabled-label text = Intercept on\n\
         expect intercept-empty label = Waiting for matching messages",
    );
    let proxy: SocketAddr = rt.state().proxy_addr.clone().unwrap().parse().unwrap();
    assert_ne!(proxy.port(), 8788);

    // Items appear; the first is selected and stays selected while more arrive.
    let a = get(proxy, server, "/a");
    until(&mut rt, "one held", |app| app.intercept.held == 1);
    step(
        &mut rt,
        &shots,
        &format!(
            "settle\nexpect intercept-queue:r1-url text = http://{server}/a\n\
             expect intercept-queue:r1-direction text = Request\n\
             expect intercept-queue:r1-type text = HTTP\n\
             expect-a11y intercept-queue:r1 states contains selected"
        ),
    );
    let b = get(proxy, server, "/b");
    until(&mut rt, "two held", |app| app.intercept.held == 2);
    let c = get(proxy, server, "/c.json");
    until(&mut rt, "three held", |app| app.intercept.held == 3);
    still_waiting(&a);
    step(
        &mut rt,
        &shots,
        &format!(
            "settle\nexpect intercept-queue:r3-url text = http://{server}/c.json\n\
             expect intercept-queue:r2-method text = GET\n\
             expect intercept-target text = Request to http://{server}/a\n\
             expect-a11y intercept-queue:r1 states contains selected\n\
             press intercept-request-copy\n\
             expect-clipboard GET /a HTTP/1.1\\nhost: {server}\\nconnection: close\\n\\n\n\
             focus intercept-queue\nkey ArrowDown\ntick 100\nsettle\n\
             expect-a11y intercept-queue:r2 states contains selected\n\
             key End\ntick 100\nsettle\n\
             expect-a11y intercept-queue:r3 states contains selected\n\
             press intercept-toolbar-more\ntick 100\nsettle\n\
             expect intercept-toolbar-more:menu:4 label = Skip this host (the path is /)\n\
             expect intercept-toolbar-more:menu:5 label = Skip .json\n\
             key Escape\ntick 100\nsettle\n\
             press intercept-action\ntick 100\nsettle\n\
             key Escape\ntick 100\nsettle\n\
             focus intercept-queue\n\
             key Home\ntick 100\nsettle\n\
             expect-a11y intercept-queue:r1 states contains selected\n\
             {}",
            shots_of(&shots, "queue")
        ),
    );

    // Forward releases exactly the selected one; the next becomes selected.
    step(&mut rt, &shots, "press intercept-forward\ntick 100\nsettle");
    assert!(reply(&a).ends_with("hello /a"));
    until(&mut rt, "two left", |app| app.intercept.held == 2);
    still_waiting(&b);
    still_waiting(&c);
    assert_eq!(*seen.lock().unwrap(), ["GET /a HTTP/1.1"]);
    step(
        &mut rt,
        &shots,
        "settle\nexpect-missing intercept-queue:r1\n\
         expect-a11y intercept-queue:r2 states contains selected",
    );

    // An edited path reaches the server edited; ⌘⇧F forwards from inside the editor.
    step(
        &mut rt,
        &shots,
        "focus intercept-request-edit:input\nclick-letter 0 left\nkey End shift\n\
         type GET /b-edited HTTP/1.1\ntick 100\nsettle\n\
         expect intercept-request-edit:input value contains GET /b-edited HTTP/1.1\n\
         key f cmd shift\ntick 100\nsettle",
    );
    assert!(reply(&b).ends_with("hello /b-edited"));
    until(&mut rt, "one left", |app| app.intercept.held == 1);
    assert_eq!(
        seen.lock().unwrap().last().unwrap(),
        "GET /b-edited HTTP/1.1"
    );

    // An edit aimed at another host is named under the editor and cannot be forwarded.
    step(
        &mut rt,
        &shots,
        "settle\nexpect-a11y intercept-queue:r3 states contains selected\n\
         focus intercept-request-edit:input\nclick-letter 0 left\nkey End shift\n\
         type GET http://elsewhere.example/ HTTP/1.1\ntick 100\nsettle\n\
         expect intercept-forward disabled = true\n\
         expect intercept-target-error w > 10\n\
         key f cmd shift\ntick 100\nsettle\n\
         expect-a11y intercept-queue:r3 states contains selected",
    );
    still_waiting(&c);
    let tree = format!("{:?}", rt.tree());
    assert!(
        tree.contains("the edit points it at http://elsewhere.example/"),
        "no target error"
    );

    // Drop (⌘⇧X) answers the client with an error.
    step(
        &mut rt,
        &shots,
        "focus intercept-queue\nkey x cmd shift\ntick 100\nsettle",
    );
    let dropped = reply(&c);
    assert!(dropped.starts_with("HTTP/1.1 502"), "{dropped}");
    until(&mut rt, "none left", |app| app.intercept.held == 0);
    assert_eq!(seen.lock().unwrap().len(), 2);

    // "Forward, hold response" holds the response while Responses is off; the held response
    // shows the request it answers.
    let pair = get(proxy, server, "/pair");
    until(&mut rt, "the request held", |app| app.intercept.held == 1);
    step(
        &mut rt,
        &shots,
        "settle\npress intercept-toolbar-more\ntick 100\nsettle\n\
         expect intercept-toolbar-more:menu:0 label = Forward and hold response\n\
         press intercept-toolbar-more:menu:0\ntick 100\nsettle",
    );
    until(&mut rt, "the response held", |app| {
        app.intercept
            .queue
            .items
            .first()
            .is_some_and(|h| h.item.request.is_some())
    });
    step(
        &mut rt,
        &shots,
        &format!(
            "settle\nexpect intercept-queue:r5-direction text = Response\n\
             expect intercept-queue:r5-status text = 200\n\
             press intercept-request-copy\n\
             expect-clipboard GET /pair HTTP/1.1\\nhost: {server}\\nconnection: close\\n\\n\n\
             press intercept-response-copy\n\
             expect-clipboard HTTP/1.1 200 OK\\ncontent-type: text/plain\\ncontent-length: 11\\nconnection: close\\n\\nhello /pair\n\
             {}\n\
             press intercept-response-mode\ntick 100\nsettle\n\
             press intercept-response-mode:menu:1\ntick 100\nsettle\n\
             expect intercept-response-inspector-resp-headers-0-value:input value = text/plain\n\
             scroll-to-end intercept-response-inspector-scroll\ntick 100\n\
             focus intercept-response-inspector-resp-headers-new-name:input\ntype X-Frame-Options\ntick 100\n\
             focus intercept-response-inspector-resp-headers-new-value:input\ntype DENY\ntick 100\n\
             press intercept-response-inspector-resp-headers-add\ntick 100\nsettle\n\
             expect intercept-response-inspector-resp-headers-3-name:input value = X-Frame-Options\n\
             {}\n\
             press intercept-forward\ntick 100\nsettle",
            shots_of(&shots, "pair"),
            shots_of(&shots, "pair-inspector")
        ),
    );
    let answered = reply(&pair);
    assert!(answered.ends_with("hello /pair"), "{answered}");
    assert!(
        answered
            .to_ascii_lowercase()
            .contains("x-frame-options: deny"),
        "the header added in the Inspector went to the client: {answered}"
    );
    until(&mut rt, "the queue empty", |app| app.intercept.held == 0);

    // Forward all releases every held message unchanged; Drop all answers each with a 502.
    let f = get(proxy, server, "/f");
    let g = get(proxy, server, "/g");
    until(&mut rt, "two held", |app| app.intercept.held == 2);
    step(
        &mut rt,
        &shots,
        "settle\npress intercept-forward-all\ntick 100\nsettle",
    );
    assert!(reply(&f).ends_with("hello /f"));
    assert!(reply(&g).ends_with("hello /g"));
    until(&mut rt, "the queue empty", |app| app.intercept.held == 0);
    let h = get(proxy, server, "/h");
    let i = get(proxy, server, "/i");
    until(&mut rt, "two held", |app| app.intercept.held == 2);
    step(
        &mut rt,
        &shots,
        "settle\npress intercept-toolbar-more\ntick 100\nsettle\n\
         expect intercept-toolbar-more:menu:1 label = Drop all\n\
         press intercept-toolbar-more:menu:1\ntick 100\nsettle",
    );
    assert!(reply(&h).starts_with("HTTP/1.1 502"));
    assert!(reply(&i).starts_with("HTTP/1.1 502"));
    until(&mut rt, "the queue empty", |app| app.intercept.held == 0);

    // "Skip .json" adds an exclude rule on top, saves it and forwards; the next .json passes.
    let j = get(proxy, server, "/j.json");
    until(&mut rt, "j held", |app| app.intercept.held == 1);
    step(
        &mut rt,
        &shots,
        "settle\npress intercept-toolbar-more\ntick 100\nsettle\n\
         press intercept-toolbar-more:menu:5\ntick 100\nsettle",
    );
    assert!(reply(&j).ends_with("hello /j.json"));
    assert!(reply(&get(proxy, server, "/k.json")).ends_with("hello /k.json"));
    until(&mut rt, "the queue empty", |app| app.intercept.held == 0);
    assert!(
        saved_rules(&folder).contains("\"json\""),
        "{}",
        saved_rules(&folder)
    );

    // The Rules dialog lists it first; deleting it saves the list without it.
    step(
        &mut rt,
        &shots,
        &format!(
            "press intercept-rules-open\ntick 100\nsettle\n\
             expect intercept-rule-1-match text = .json\n\
             expect intercept-rule-2-match text = .gif .jpg .jpeg .png .svg .ico .webp .css .js .mjs .map .woff .woff2 .ttf .otf .eot .mp4 .webm\n\
             {}\n\
             press intercept-rule-1-delete\ntick 100\nsettle\n\
             expect-missing intercept-rule-2\n\
             key Escape\ntick 100\nsettle",
            shots_of(&shots, "rules-dialog")
        ),
    );
    assert!(!saved_rules(&folder).contains("\"json\""));

    // Handled lists every decision, newest first.
    step(
        &mut rt,
        &shots,
        &format!(
            "press intercept-mode:1\ntick 100\nsettle\n\
             expect intercept-decision-0-outcome text = Forwarded\n\
             expect intercept-decision-0-url text = {server}/j.json\n\
             expect intercept-decision-1-outcome text = Dropped\n\
             {}\n\
             press intercept-mode:0\ntick 100\nsettle",
            shots_of(&shots, "history")
        ),
    );

    // Switching intercept off releases everything still held.
    let d = get(proxy, server, "/d");
    let e = get(proxy, server, "/e");
    until(&mut rt, "two held again", |app| app.intercept.held == 2);
    step(
        &mut rt,
        &shots,
        "settle\npress intercept-enabled\ntick 100\nsettle",
    );
    assert!(reply(&d).ends_with("hello /d"));
    assert!(reply(&e).ends_with("hello /e"));
    until(&mut rt, "the queue empty", |app| app.intercept.held == 0);
    step(
        &mut rt,
        &shots,
        "settle\nexpect-missing shell-held\n\
         expect intercept-empty label = Intercept is off\n\
         press shell-proxy\ntick 100\nsettle\npress shell-proxy:menu:0\ntick 100\nsettle\n\
         expect intercept-empty label = The proxy is not running",
    );
}

/// Frames, events and a hook as the proxy and the Penta app leave them in the store.
fn seed_captures(folder: &Path) {
    use domain::{LuauHookRecord, SseEventRecord, WebSocketFrameRecord};
    let store = WorkspaceStore::open(folder.join(".penta/workspace/workspace.sqlite")).unwrap();
    for (direction, opcode, payload) in [
        ("client", "text", r#"{"op":"subscribe","topic":"orders"}"#),
        ("server", "text", r#"{"op":"ack","id":7}"#),
        ("server", "binary", "00 01 02 03"),
    ] {
        store
            .record_ws_frame(&WebSocketFrameRecord {
                id: 0,
                traffic_id: None,
                timestamp_ms: 1_700_000_000_000,
                direction: direction.to_string(),
                opcode: opcode.to_string(),
                payload_preview: payload.to_string(),
                payload_blob_hash: None,
                connection_id: None,
                payload_len: Some(payload.len() as i64),
                compressed_len: None,
                edited: false,
            })
            .unwrap();
    }
    for (kind, id, data) in [("message", "1", "tick 1"), ("update", "2", r#"{"n":2}"#)] {
        store
            .record_sse_event(&SseEventRecord {
                id: 0,
                traffic_id: None,
                timestamp_ms: 1_700_000_000_000,
                event_type: kind.to_string(),
                event_id: id.to_string(),
                data_preview: data.to_string(),
            })
            .unwrap();
    }
    store
        .upsert_luau_hook(&LuauHookRecord {
            id: "tag-requests".to_string(),
            name: "Tag requests".to_string(),
            phase: "request".to_string(),
            enabled: false,
            version: 1,
            script:
                "function on_request(req)\n  req.headers[\"x-tag\"] = \"penta\"\n  return req\nend"
                    .to_string(),
            updated_at_ms: 1_700_000_000_000,
        })
        .unwrap();
}

#[test]
fn match_and_replace_applies_through_the_proxy_and_the_capture_views_read_the_store() {
    let (server, seen) = server();
    let folder = workspace(server, "tabs");
    seed_captures(&folder);
    let shots = folder.parent().unwrap().join("shots");
    std::fs::create_dir_all(shots.join("trees")).unwrap();
    let mut rt = Runtime::new(
        App::new(&folder, true),
        crate::view,
        (1512.0, 949.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);

    // A variable from More, then a rule that uses it, both in Match and replace.
    step(
        &mut rt,
        &shots,
        "size 1512 949\na11y on\nkey 2 cmd\ntick 100\nsettle\n\
         press shell-proxy\ntick 100\nsettle\npress shell-proxy:menu:0\ntick 100\nsettle\n\
         press shell-island-proxy-tabs:3\ntick 100\nsettle\n\
         expect intercept-rewrite-empty label = No match and replace rules\n\
         press match-replace-toolbar-more\ntick 100\nsettle\n\
         expect match-replace-toolbar-more:menu:0 label = Variables…\n\
         press match-replace-toolbar-more:menu:0\ntick 100\nsettle\n\
         expect intercept-var-save disabled = true\n\
         press intercept-var-add\ntick 50\nsettle\n\
         focus intercept-var-1-name:input\ntype token\n\
         focus intercept-var-1-value:input\ntype abc\ntick 50\nsettle\n\
         press intercept-var-save\ntick 100\nsettle\n\
         expect intercept-var-save disabled = true\n\
         key Escape\ntick 100\nsettle\n\
         expect-missing intercept-vars-dialog\n\
         press match-replace-add\ntick 100\nsettle\n\
         focus intercept-rewrite-name:input\ntype Rename path\n\
         press intercept-rewrite-kind\ntick 50\nsettle\n\
         press intercept-rewrite-kind:list:4\ntick 50\nsettle\n\
         focus intercept-rewrite-target:input\ntype ^/before\n\
         focus intercept-rewrite-value:input\ntype /after-{{token}}\ntick 50\nsettle\n\
         press intercept-rewrite-save\ntick 100\nsettle\n\
         expect intercept-rewrite-1-name text = Rename path\n\
         expect intercept-rewrite-1-match text = any\n\
         expect intercept-rewrite-1-action text = Replace path (regex) ^/before → /after-{{token}}",
    );
    until(&mut rt, "the rule stored", |app| {
        app.match_replace.http.rules.len() == 1
    });
    let proxy: SocketAddr = rt.state().proxy_addr.clone().unwrap().parse().unwrap();
    assert!(reply(&get(proxy, server, "/before?q=1")).ends_with("hello /after-abc?q=1"));
    assert_eq!(
        seen.lock().unwrap().last().unwrap(),
        "GET /after-abc?q=1 HTTP/1.1"
    );

    // A second rule; moving it up renumbers both; switching it off and deleting it is saved.
    step(
        &mut rt,
        &shots,
        "press match-replace-add\ntick 100\nsettle\n\
         focus intercept-rewrite-name:input\ntype Tag\n\
         focus intercept-rewrite-target:input\ntype X-Tag\n\
         focus intercept-rewrite-value:input\ntype penta\ntick 50\nsettle\n\
         press intercept-rewrite-save\ntick 100\nsettle",
    );
    until(&mut rt, "both rules stored", |app| {
        app.match_replace.http.rules.len() == 2
    });
    step(
        &mut rt,
        &shots,
        &format!(
            "tick 100\nsettle\n\
             expect intercept-rewrite-2-name text = Tag\n\
             press intercept-rewrite-up\ntick 100\nsettle\n\
             expect intercept-rewrite-1-name text = Tag\n\
             expect intercept-rewrite-1-action text = Set X-Tag: penta\n\
             expect intercept-rewrite-2-name text = Rename path\n\
             {}\n\
             press intercept-rewrite-2\ntick 100\nsettle\n\
             expect intercept-rewrite-target:input value = ^/before\n\
             press intercept-rewrite-cancel\ntick 100\nsettle\n\
             expect intercept-rewrite-editor-empty w > 10\n\
             press intercept-rewrite-1-on\ntick 100\nsettle\n\
             expect intercept-rewrite-1-on checked = false\n\
             press intercept-rewrite-1\ntick 100\nsettle\n\
             press intercept-rewrite-delete\ntick 100\nsettle\n\
             expect-missing intercept-rewrite-2\n\
             expect intercept-rewrite-1-name text = Rename path\n\
             press match-replace-toolbar-more\ntick 100\nsettle\n\
             press match-replace-toolbar-more:menu:0\ntick 100\nsettle\n\
             {}\n\
             key Escape\ntick 100\nsettle",
            shots_of(&shots, "rewrite"),
            shots_of(&shots, "vars-dialog"),
        ),
    );
    until(&mut rt, "the delete stored", |app| {
        app.match_replace.http.rules.len() == 1
    });

    // Server-sent events in the WebSockets pane, then the saved hook in Script, read only.
    step(
        &mut rt,
        &shots,
        &format!(
            "press shell-island-proxy-tabs:2\ntick 100\nsettle\n\
             press websockets-mode:1\ntick 100\nsettle\n\
             expect intercept-sse-2-type text = update\n\
             {}\n\
             press shell-island-proxy-tabs:3\ntick 100\nsettle\n\
             press match-replace-mode:2\ntick 100\nsettle\n\
             expect intercept-hook-tag-requests w > 10\n\
             expect intercept-hooks-note w > 10\n\
             expect intercept-hook-script w > 10\n\
             {}",
            shots_of(&shots, "sse"),
            shots_of(&shots, "luau"),
        ),
    );
    step(
        &mut rt,
        &shots,
        "press shell-proxy\ntick 100\nsettle\npress shell-proxy:menu:0\ntick 100\nsettle",
    );
}

/// A server that reads each request whole, head and body, and keeps its bytes.
fn upload_server() -> (SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let log = Arc::clone(&log);
            thread::spawn(move || {
                let mut got = Vec::new();
                let mut chunk = [0_u8; 65536];
                let need = loop {
                    let Some(head_end) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
                        match conn.read(&mut chunk) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                got.extend_from_slice(&chunk[..n]);
                                continue;
                            }
                        }
                    };
                    let head = String::from_utf8_lossy(&got[..head_end]).to_ascii_lowercase();
                    let length = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    break head_end + 4 + length;
                };
                while got.len() < need {
                    match conn.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&chunk[..n]),
                    }
                }
                log.lock().unwrap().push(got);
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
            });
        }
    });
    (addr, seen)
}

/// A 1 MiB request held by the queue, edited in the head of the editor and forwarded, reaches
/// the server byte for byte: the headers with the edit, then the body as it was. Copy all and
/// Find's Replace all act on the whole of it.
#[test]
fn a_large_held_request_is_forwarded_exactly() {
    let (server, seen) = upload_server();
    let folder = workspace(server, "large");
    let shots = folder.parent().unwrap().join("shots");
    std::fs::create_dir_all(shots.join("trees")).unwrap();
    let mut rt = Runtime::new(
        App::new(&folder, true),
        crate::view,
        (1512.0, 949.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    step(
        &mut rt,
        &shots,
        "size 1512 949\na11y on\nkey 2 cmd\ntick 100\nsettle\n\
         press shell-proxy\ntick 100\nsettle\npress shell-proxy:menu:0\ntick 100\nsettle\n\
         press intercept-enabled\ntick 100\nsettle\n\
         expect intercept-enabled checked = true",
    );
    let proxy: SocketAddr = rt.state().proxy_addr.clone().unwrap().parse().unwrap();
    let mut body = String::new();
    let mut n = 0;
    while body.len() < 1 << 20 {
        body.push_str(&format!("{{\"row\":{n},\"v\":\"caf\u{e9} \u{20ac}\"}}\n"));
        n += 1;
    }
    // A tail with a bare CR and a CRLF: the editor cannot carry them, the server must still get them.
    body.push_str("tail\rbare\r\nmixed\rend\r");
    let sent = format!(
        "POST http://{server}/up HTTP/1.1\r\nHost: {server}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let (tx, rx) = channel();
    let proxy_in = proxy;
    thread::spawn(move || {
        let mut stream = TcpStream::connect(proxy_in).unwrap();
        stream.write_all(sent.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = stream.read_to_string(&mut out);
        let _ = tx.send(out);
    });
    until(&mut rt, "the upload held", |app| app.intercept.held == 1);
    step(
        &mut rt,
        &shots,
        "settle\nexpect intercept-request-edit-capped w > 10",
    );

    // The editor's header stays where it is while a long body scrolls to its end.
    let head_y = rt.rect_of("intercept-request-strip").unwrap().y;
    step(
        &mut rt,
        &shots,
        "scroll-to-end intercept-request-edit-scroll\ntick 100\nsettle",
    );
    assert_eq!(
        rt.rect_of("intercept-request-strip").unwrap().y,
        head_y,
        "the header moved with the body"
    );
    step(
        &mut rt,
        &shots,
        "scroll intercept-request-edit-scroll -1000000\ntick 100\nsettle",
    );

    // The views keep their width whichever is chosen.
    let mut widths = Vec::new();
    for i in 0..4 {
        assert!(rt.press_key(&format!("intercept-request-mode:{i}")));
        step(&mut rt, &shots, "tick 50\nsettle");
        widths.push(rt.rect_of("intercept-request-mode").unwrap().w);
    }
    assert!(
        widths.windows(2).all(|w| (w[0] - w[1]).abs() < 0.01),
        "{widths:?}"
    );
    assert!(rt.press_key("intercept-request-mode:2"));
    step(&mut rt, &shots, "tick 50\nsettle");

    // Edit a header at the top of the editor.
    assert!(rt.focus("intercept-request-edit:input"));
    for key in [
        weft::KeyEvent::new("ArrowUp").cmd(),
        weft::KeyEvent::new("ArrowDown"),
    ] {
        rt.key_down(&key);
        rt.run_proxied();
        rt.frame();
    }
    assert!(rt.ime_insert("X-Edit: 1\n", None));
    rt.run_proxied();
    rt.frame();
    step(&mut rt, &shots, "tick 100\nsettle");

    // Copy all puts the whole message on the clipboard.
    assert!(rt.press_key("intercept-request-copy"));
    step(&mut rt, &shots, "tick 100\nsettle");
    let copied = rt.clipboard().unwrap_or_default();
    assert!(
        copied.contains("X-Edit: 1")
            && copied.ends_with(&body.replace("\r\n", "\n").replace('\r', "\n"))
    );

    // Only a header was edited: the held body goes as it is, and nothing is said of line ends.
    assert!(rt.rect_of("intercept-eol-note").is_none());

    // Replace all reaches the part the editor does not show.
    let held = crate::panes::intercept::queue::find_held(rt.state())
        .unwrap()
        .to_string();
    let lines = body.replace("\r\n", "\n").replace('\r', "\n");
    assert!(held.len() > 1 << 20 && held.ends_with(&lines));
    let (all, count) = crate::shell::find::matching::Finder::new(
        "row",
        crate::shell::find::matching::Options::default(),
    )
    .unwrap()
    .unwrap()
    .replace_all(&held, "ROW");
    assert_eq!(count, n);
    rt.update(|app, _| crate::panes::intercept::queue::find_set_held(app, &all));
    step(&mut rt, &shots, "tick 100\nsettle");
    let held = crate::panes::intercept::queue::find_held(rt.state())
        .unwrap()
        .to_string();
    assert_eq!(held, all, "the replaced text is the message");
    // One byte of the body's head changes; its tail, bare CRs and CRLFs, must go out as held.
    let edited = copied.replacen("\"row\":0,", "\"row\":7,", 1);
    assert_ne!(edited, copied);
    rt.update(|app, _| crate::panes::intercept::queue::find_set_held(app, &edited));
    step(&mut rt, &shots, "tick 100\nsettle");
    assert!(
        rt.rect_of("intercept-eol-note").is_some(),
        "the edited body keeps held line ends: the editor says so"
    );

    // Forward: the server reads the head with the edit, the body's edited byte and the rest as it was.
    assert!(rt.press_key("intercept-forward"));
    step(&mut rt, &shots, "tick 100\nsettle");
    let _ = rx.recv_timeout(Duration::from_secs(20)).unwrap();
    let got = seen.lock().unwrap()[0].clone();
    let head_end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8_lossy(&got[..head_end]).to_ascii_lowercase();
    assert!(head.contains("x-edit: 1"), "{head}");
    let want = body.replacen("\"row\":0,", "\"row\":7,", 1);
    assert_eq!(got.len() - head_end, want.len(), "the body's length");
    assert!(got[head_end..] == *want.as_bytes(), "the body's bytes");
}
