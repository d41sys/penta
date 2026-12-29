//! An authorized engagement against a lab on this machine, driven through the app as a person
//! would, in one new workspace: scope, capture through the proxy, Authz per identity, intercept
//! and replay, a proven finding, Retest while the lab is unpatched, broken in three ways and
//! patched, a masked screenshot, the Vietnamese PDF report and Stop all. The sockets, the proxy,
//! the shell and the files are real.
//!
//! One step is not a person's: the finding is submitted to the proof gate here, as the agent's
//! `verify_poc` does with a model. A browser is not driven either: the captured requests are
//! sent through the proxy by this test.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use domain::{TrafficRecord, TrafficTool, WorkspaceStore, init_workspace};
use weft::Runtime;
use weft::script::{Options, run};

use crate::App;

const TITLE: &str = "Lộ hóa đơn giữa các khách hàng";
const INVOICE: &str = "/api/invoices/101";

/// How the lab answers Bob when he asks for Alice's invoice, and Bob himself.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lab {
    /// Anyone signed in reads any invoice.
    Unpatched,
    Patched,
    /// Bob's session is over.
    SignedOut,
    /// Bob's own invoice reads differently from when the finding was proven.
    Changed,
    /// Alice's invoice gets no answer: the connection is closed.
    Broken,
    /// Alice's invoice is never answered.
    Silent,
}

struct Server {
    addr: SocketAddr,
    mode: Arc<Mutex<Lab>>,
    /// The request line and the Authorization value of every request.
    seen: Arc<Mutex<Vec<(String, String)>>>,
}

impl Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mode = Arc::new(Mutex::new(Lab::Unpatched));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (state, log) = (Arc::clone(&mode), Arc::clone(&seen));
        thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(conn) = conn else { continue };
                let (state, log) = (Arc::clone(&state), Arc::clone(&log));
                thread::spawn(move || answer(conn, &state, &log));
            }
        });
        Self { addr, mode, seen }
    }

    fn set(&self, mode: Lab) {
        *self.mode.lock().unwrap() = mode;
    }

    /// How many requests for Alice's invoice carried Bob's token.
    fn bob_asked_for_alices(&self) -> usize {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|(line, token)| line.contains(INVOICE) && token == "Bearer bob")
            .count()
    }
}

fn answer(mut conn: TcpStream, mode: &Mutex<Lab>, log: &Mutex<Vec<(String, String)>>) {
    let mut head = Vec::new();
    let mut chunk = [0_u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
        }
    }
    let head = String::from_utf8_lossy(&head);
    let line = head.lines().next().unwrap_or_default().to_string();
    let token = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.trim().to_string())
        .unwrap_or_default();
    log.lock().unwrap().push((line.clone(), token.clone()));
    let mode = *mode.lock().unwrap();
    let path = line.split(' ').nth(1).unwrap_or_default();
    let alices = path.ends_with(INVOICE);
    let bob = token == "Bearer bob" && mode != Lab::SignedOut;
    let (status, body) = match (token.as_str(), bob) {
        ("Bearer alice", _) if alices => ("200 OK", r#"{"invoice":101,"owner":"alice"}"#),
        (_, true) if alices => match mode {
            Lab::Patched => ("403 Forbidden", r#"{"error":"forbidden"}"#),
            Lab::Broken => return,
            Lab::Silent => {
                // Held until the other side gives up.
                let _ = conn.read(&mut chunk);
                return;
            }
            _ => ("200 OK", r#"{"invoice":101,"owner":"alice"}"#),
        },
        (_, true) if mode == Lab::Changed => ("200 OK", r#"{"moved":"/v2/invoices"}"#),
        (_, true) => ("200 OK", r#"{"invoice":202,"owner":"bob"}"#),
        _ => ("401 Unauthorized", r#"{"error":"sign in"}"#),
    };
    let _ = write!(
        conn,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
}

/// One GET through the proxy as `token`, on its own thread.
fn get(proxy: SocketAddr, lab: SocketAddr, path: &str, token: &str) -> thread::JoinHandle<String> {
    let request = format!(
        "GET http://{lab}{path} HTTP/1.1\r\nHost: {lab}\r\nAuthorization: Bearer {token}\r\n\
         Connection: close\r\n\r\n"
    );
    thread::spawn(move || {
        let mut stream = TcpStream::connect(proxy).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).unwrap();
        out
    })
}

/// Deliver what the app's work sends back until `done` holds. The limit only ends a run that
/// will never get there.
fn until(rt: &mut Runtime<App>, what: &str, mut done: impl FnMut(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        rt.run_proxied();
        if done(rt.state()) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn step(rt: &mut Runtime<App>, folder: &Path, source: &str) {
    let mut opts = Options::new("walkthrough", folder);
    opts.pictures = false;
    if let Err(e) = run(rt, source, &opts) {
        panic!("{e}\nin:\n{source}");
    }
}

/// The steps that open `pane` from the command palette.
fn open(pane: &str) -> String {
    format!("key k cmd\ntick 100\nsettle\ntype {pane}\ntick 100\nkey Enter\ntick 300\nsettle\n")
}

/// The newest recorded exchange `tool` made for `path` with `token`.
fn exchange(
    store: &WorkspaceStore,
    tool: TrafficTool,
    path: &str,
    token: &str,
) -> Option<TrafficRecord> {
    (1..200)
        .rev()
        .filter_map(|id| store.get_traffic_by_id(id).unwrap())
        .find(|row| {
            row.tool == tool
                && row.path == path
                && row.status_code != 0
                && row.request_headers_json.contains(token)
        })
}

/// The finding, proven by the harness against the lab as it is now, from the two exchanges
/// History recorded.
fn prove(app: &App, lab: SocketAddr, attack_id: i64, control_id: i64) {
    let host = app.host.as_ref().unwrap();
    let request = |path: &str| {
        serde_json::json!({
            "method": "GET",
            "url": format!("http://{lab}{path}"),
            "headers": BTreeMap::from([("Authorization", "Bearer bob")]),
        })
    };
    let mut submission = agent::parse_submission(&serde_json::json!({
        "finding_id": "F-invoice",
        "title": TITLE,
        "cwe": "CWE-639",
        "summary": "Bob đọc được hóa đơn của Alice bằng phiên đăng nhập của mình.",
        "cvss_metrics": {
            "AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
            "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"
        },
        "counterevidence": {
            "control_traffic_id": control_id,
            "note": "Bob reading his own invoice does not show Alice's."
        },
        "attack": request(INVOICE),
        "control": request("/api/invoices/202"),
        "oracle": { "type": "body_regex", "pattern": "\"owner\":\"alice\"" },
        "victim_role": "Alice",
        "evidence": { "traffic_ids": [attack_id] }
    }))
    .unwrap();
    // No vault here: Alice's login is given as it is, like Bob's.
    let victim = submission.proof.victim.as_mut().unwrap();
    victim
        .headers
        .insert("Authorization".into(), "Bearer alice".into());
    let outcome = host.runtime.block_on(async {
        let policy = host.scope.lock().await.for_operator();
        let ctx = agent::GateContext {
            logins: &agent::RunLogins::default(),
            policy: &policy,
            store: &host.store,
            blobs: Some(&host.blobs),
            repo_root: None,
            proxy: Some(agent::ProxyRoute::History {
                store: &host.store,
                blobs: Some(&host.blobs),
            }),
            vault: None,
            now_ms: crate::host::now_ms(),
        };
        agent::submit_finding(
            &ctx,
            &submission.draft,
            &submission.proof,
            &submission.evidence,
        )
        .await
    });
    assert!(
        matches!(outcome, Ok(agent::GateOutcome::Verified { .. })),
        "{outcome:?}"
    );
}

/// Press Retest and wait for the verdict it records.
fn retest(rt: &mut Runtime<App>, folder: &Path, store: &WorkspaceStore) -> String {
    let before = store.list_finding_retests(Some("F-invoice")).unwrap().len();
    step(rt, folder, "press findings-retest-btn\ntick 100\n");
    until(rt, "the retest", |app| !app.findings.retest_busy);
    let retests = store.list_finding_retests(Some("F-invoice")).unwrap();
    assert_eq!(retests.len(), before + 1, "{retests:?}");
    retests
        .iter()
        .max_by_key(|r| r.id)
        .map(|r| r.verdict.clone())
        .unwrap()
}

/// The pixels of an 8-bit RGB PNG and how wide it is.
fn pixels(png: &[u8]) -> (Vec<u8>, usize) {
    let mut reader = png::Decoder::new(std::io::Cursor::new(png))
        .read_info()
        .unwrap();
    let mut rgb = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut rgb).unwrap();
    assert_eq!(info.color_type, png::ColorType::Rgb);
    (rgb, info.width as usize)
}

fn alive(pid: &str) -> bool {
    std::process::Command::new("kill")
        .args(["-0", pid])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// The app on the workspace in `folder`, its scope set to `addr` alone with loopback allowed, and
/// its proxy running.
fn start_with_scope(folder: &Path, store: &WorkspaceStore, addr: SocketAddr) -> Runtime<App> {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let listener = format!(r#"{{"bind_address":"127.0.0.1","port":{port}}}"#);
    store.set_kv("proxy_listener_json", &listener, 0).unwrap();
    let mut rt = Runtime::new(
        App::new(folder, true),
        crate::view,
        (1512.0, 949.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    step(
        &mut rt,
        folder,
        &format!(
            "size 1512 949\na11y on\nsettle\nkey , cmd\ntick 100\nsettle\n\
             press settings-nav-scope\ntick 100\nsettle\n\
             focus settings-scope-allow:input\ntype {addr}\ntick 100\n\
             press settings-scope-loopback\ntick 100\n\
             press settings-scope-save\ntick 200\nsettle\n\
             expect settings-scope-count text = 1 allowed, 0 denied\n\
             key Escape\ntick 100\nsettle\n\
             key 2 cmd\ntick 100\nsettle\n\
             press shell-proxy\ntick 100\nsettle\npress shell-proxy:menu:0\ntick 200\nsettle"
        ),
    );
    until(&mut rt, "the proxy", |app| app.proxy_addr.is_some());
    rt
}

#[test]
fn an_authorized_engagement_from_scope_to_stop_all() {
    let lab = Server::start();
    let dir = tempfile::tempdir().unwrap();
    let folder: PathBuf = dir.path().join("engagement");
    let layout = init_workspace(&folder.join(".penta/workspace"), "lab", &[]).unwrap();
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    store
        .set_kv("weft_terminal_prefs", r#"{"shell":"/bin/sh"}"#, 0)
        .unwrap();
    let addr = lab.addr;

    // Scope: the lab alone, loopback allowed. Then the proxy.
    let mut rt = start_with_scope(&folder, &store, addr);
    assert_eq!(
        rt.state().shell.profile,
        settings::profile::WorkspaceProfile::WebApi
    );

    let proxy: SocketAddr = rt.state().proxy_addr.clone().unwrap().parse().unwrap();

    // Capture: Alice reads her invoice through the proxy.
    let reply = get(proxy, addr, INVOICE, "alice").join().unwrap();
    assert!(reply.ends_with(r#""owner":"alice"}"#), "{reply}");
    until(&mut rt, "Alice's exchange in History", |_| {
        exchange(&store, TrafficTool::Proxy, INVOICE, "alice").is_some()
    });

    // Authz: the same request as Bob and as a session that is over.
    step(
        &mut rt,
        &folder,
        &format!(
            "{}press authz-add-identity\n\
             focus authz-id-0-name:input\ntype Bob\n\
             focus authz-id-0-token:input\ntype Bearer bob\n\
             press authz-add-identity\n\
             focus authz-id-1-name:input\ntype Mallory\n\
             focus authz-id-1-token:input\ntype Bearer revoked\n\
             tick 100\nsettle\npress authz-save-settings\ntick 300\nsettle\n\
             press authz-run-batch\ntick 1000\nsettle\npress authz-tab:0\ntick 300\nsettle",
            open("Authorization")
        ),
    );
    until(&mut rt, "both identities replayed", |app| {
        !app.authz.running()
    });
    step(
        &mut rt,
        &folder,
        "tick 300\nsettle\n\
         expect authz-cell-0-0-words text = 200 Bypassed\n\
         expect authz-cell-0-1-words text = 401 Unknown",
    );

    // Bob reads his own invoice: the control.
    get(proxy, addr, "/api/invoices/202", "bob").join().unwrap();

    // Intercept: Bob's request for Alice's invoice waits until it is forwarded.
    step(
        &mut rt,
        &folder,
        "key 2 cmd\ntick 100\nsettle\npress shell-island-proxy-tabs:0\ntick 100\nsettle\n\
         press intercept-enabled\ntick 200\nsettle\n\
         expect intercept-enabled checked = true",
    );
    let before = lab.bob_asked_for_alices();
    let held = get(proxy, addr, INVOICE, "bob");
    until(&mut rt, "the request held", |app| app.intercept.held == 1);
    assert_eq!(lab.bob_asked_for_alices(), before, "sent while held");
    step(
        &mut rt,
        &folder,
        "settle\npress intercept-forward\ntick 100\nsettle",
    );
    assert!(held.join().unwrap().ends_with(r#""owner":"alice"}"#));
    step(
        &mut rt,
        &folder,
        "press intercept-enabled\ntick 200\nsettle\nexpect intercept-enabled checked = false",
    );

    // Replay: the same request from History through Repeater.
    until(&mut rt, "Bob's exchange in History", |_| {
        exchange(&store, TrafficTool::Proxy, INVOICE, "bob").is_some()
    });
    let attack = exchange(&store, TrafficTool::Proxy, INVOICE, "bob")
        .unwrap()
        .id;
    let control = exchange(&store, TrafficTool::Proxy, "/api/invoices/202", "bob")
        .unwrap()
        .id;
    let before = lab.bob_asked_for_alices();
    step(
        &mut rt,
        &folder,
        &format!(
            "{}press history-grid:r{attack}\ntick 300\nsettle\n\
             press history-to-repeater\ntick 300\nsettle\n\
             press repeater-send\ntick 300\nsettle",
            open("History")
        ),
    );
    until(&mut rt, "the replay", |_| {
        lab.bob_asked_for_alices() > before
    });

    // The finding: proven by the harness, listed, and retested against the lab as it changes.
    prove(rt.state(), addr, attack, control);
    step(
        &mut rt,
        &folder,
        &format!(
            "{}expect findings-row-F-invoice w > 100\n\
             press findings-row-F-invoice\ntick 300\nsettle",
            open("Findings")
        ),
    );
    for (mode, verdict) in [
        (Lab::Unpatched, "still_vulnerable"),
        (Lab::SignedOut, "auth_failed"),
        (Lab::Changed, "inconclusive"),
        (Lab::Broken, "execution_failed"),
        (Lab::Patched, "fixed"),
    ] {
        lab.set(mode);
        assert_eq!(retest(&mut rt, &folder, &store), verdict);
        step(&mut rt, &folder, "tick 300\nsettle");
    }

    // A screenshot with a mask over its middle.
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/screenshot.png");
    step(
        &mut rt,
        &folder,
        &format!(
            "press findings-shot-attach\ntick 100\n\
             expect-panel open findings-attach:F-invoice\npanel-pick {}\ntick 800\nsettle\n\
             press findings-shot-add-mask\ntick 500\nsettle\n\
             expect findings-shot-mask-0 w > 20",
            fixture.display()
        ),
    );
    until(&mut rt, "the mask stored", |_| {
        store
            .list_finding_attachments(Some("F-invoice"))
            .unwrap()
            .first()
            .is_some_and(|shot| shot.masks.len() == 1)
    });
    let mask = store
        .list_finding_attachments(Some("F-invoice"))
        .unwrap()
        .remove(0)
        .masks[0];

    // The reports, saved in the workspace: HTML holds the masked picture, the PDF the Vietnamese.
    step(
        &mut rt,
        &folder,
        "press findings-tabs:4\ntick 1000\nsettle\npress findings-export-save\ntick 1000\nsettle\n\
         press findings-export-format\ntick 100\npress findings-export-format:list:1\n\
         tick 1000\nsettle\npress findings-export-save\ntick 1000\nsettle",
    );
    let reports = folder.join(".penta/workspace/reports");
    let saved = |extension: &str| {
        std::fs::read_dir(&reports)
            .ok()?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|e| e == extension))
    };
    until(&mut rt, "both reports", |_| {
        saved("html").is_some() && saved("pdf").is_some()
    });
    let html = std::fs::read_to_string(saved("html").unwrap()).unwrap();
    assert!(html.contains(TITLE), "{html}");
    let picture = html
        .split("data:image/png;base64,")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the picture is in the report");
    let (masked, width) = pixels(&STANDARD.decode(picture).unwrap());
    let (original, _) = pixels(&std::fs::read(&fixture).unwrap());
    let at = |rgb: &[u8], x: u32, y: u32| {
        let start = (y as usize * width + x as usize) * 3;
        rgb[start..start + 3].to_vec()
    };
    for y in mask.y..mask.y + mask.height {
        for x in mask.x..mask.x + mask.width {
            assert_eq!(at(&masked, x, y), [0, 0, 0], "under the mask at {x},{y}");
        }
    }
    assert_eq!(at(&masked, 0, 0), at(&original, 0, 0), "outside the mask");
    let pdf = pdf_extract::extract_text(saved("pdf").unwrap()).unwrap();
    assert!(pdf.contains(TITLE), "{pdf}");

    // Stop all ends a program running in the terminal and a retest the lab never answers.
    let pid_file = dir.path().join("pid");
    step(
        &mut rt,
        &folder,
        &format!(
            "{}focus {}\ntype sh -c 'echo $$ > {}; exec sleep 600'\nkey Enter\n",
            open("Terminal"),
            "terminal-console:input:input",
            pid_file.display()
        ),
    );
    until(&mut rt, "the program", |_| {
        std::fs::read_to_string(&pid_file).is_ok_and(|pid| pid.ends_with('\n'))
    });
    let pid = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .to_string();
    assert!(alive(&pid));
    lab.set(Lab::Silent);
    step(
        &mut rt,
        &folder,
        &format!(
            "{}press findings-tabs:0\ntick 200\nsettle",
            open("Findings")
        ),
    );
    let before = lab.bob_asked_for_alices();
    let retests = store.list_finding_retests(Some("F-invoice")).unwrap().len();
    // From here work runs beside the window, as in a real one: headless, the app waits for each
    // piece of it, and there would be nothing left to stop.
    let ui = rt.state().ui.clone().unwrap();
    ui.send(|app: &mut App, _| app.inline = false);
    rt.run_proxied();
    assert!(rt.press_key("findings-retest-btn"));
    until(&mut rt, "the retest waiting on the lab", |_| {
        lab.bob_asked_for_alices() > before
    });
    assert!(rt.state().findings.retest_busy);
    assert!(rt.press_key("shell-footer-stop-all"));
    until(&mut rt, "everything stopped", |app| {
        !app.findings.retest_busy && !alive(&pid)
    });
    // Stopped, not run out: a retest the lab's silence ended would have recorded a verdict.
    let after = store.list_finding_retests(Some("F-invoice")).unwrap().len();
    assert_eq!(after, retests);
}

/// A two-page site; what it was asked, whole request heads, is in the second value.
fn site() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&heads);
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let log = Arc::clone(&log);
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut chunk = [0_u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let body = match head.split(' ').nth(1).unwrap_or_default() {
                    path if path.starts_with("/two") => "<title>Two</title>",
                    path if path.starts_with("/api") => "{}",
                    _ => "<a href='/two'>two</a><script>fetch('/api/data')</script>",
                };
                log.lock().unwrap().push(head);
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    (addr, heads)
}

/// A Browser crawl started from Scans, while Intercept holds what comes to the proxy's own port.
#[test]
fn a_browser_crawl_is_the_crawlers_and_is_not_held() {
    if proxy::browser::find_chromium().is_none() {
        return;
    }
    let (addr, heads) = site();
    let dir = tempfile::tempdir().unwrap();
    let folder: PathBuf = dir.path().join("crawl");
    let layout = init_workspace(&folder.join(".penta/workspace"), "lab", &[]).unwrap();
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let mut rt = start_with_scope(&folder, &store, addr);
    let proxy: SocketAddr = rt.state().proxy_addr.clone().unwrap().parse().unwrap();

    step(
        &mut rt,
        &folder,
        "key 2 cmd\ntick 100\nsettle\npress shell-island-proxy-tabs:0\ntick 100\nsettle\n\
         press intercept-enabled\ntick 200\nsettle\nexpect intercept-enabled checked = true",
    );
    let held = get(proxy, addr, "/held", "me");
    until(&mut rt, "the held request", |app| app.intercept.held == 1);

    step(
        &mut rt,
        &folder,
        &format!(
            "{}press scans-new\ntick 300\nsettle\n\
             press scans-wizard-kind\ntick 200\nsettle\n\
             press scans-wizard-kind:list:6\ntick 200\nsettle\n\
             focus scans-wizard-seeds:area\ntype http://{addr}/\ntick 200\nsettle\n\
             press scans-wizard-start\ntick 300\nsettle",
            open("Scans")
        ),
    );
    let mut most_held = 0;
    until(&mut rt, "the crawl", |app| {
        most_held = most_held.max(app.intercept.held);
        app.scans.tasks.iter().any(|t| t.finished_at_ms.is_some())
    });
    let task = &rt.state().scans.tasks[0];
    assert_eq!((task.pages_crawled, &task.error), (2, &None));
    assert_eq!(most_held, 1);

    let rows: Vec<TrafficRecord> = (1..200)
        .filter_map(|id| store.get_traffic_by_id(id).unwrap())
        .collect();
    for row in &rows {
        let own = row.path.starts_with("/held");
        assert_eq!(row.tool == TrafficTool::Proxy, own, "{}", row.path);
        assert_eq!(row.tool == TrafficTool::Crawler, !own, "{}", row.path);
    }
    for path in ["/two", "/api/data"] {
        assert!(rows.iter().any(|r| r.path.starts_with(path)), "{path}");
    }
    for head in heads.lock().unwrap().iter() {
        let head = head.to_lowercase();
        assert!(!head.contains("penta") && !head.contains("pnt"), "{head}");
    }

    step(
        &mut rt,
        &folder,
        "key 2 cmd\ntick 100\nsettle\npress shell-island-proxy-tabs:0\ntick 100\nsettle\n\
         press intercept-forward\ntick 100\nsettle",
    );
    assert!(held.join().unwrap().starts_with("HTTP/1.1 200"));
}
