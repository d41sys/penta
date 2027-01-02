//! The scans that guess names, run as tasks and driven by the pane's own controls against a
//! server in this process: what is found and hidden, another filter without a request, a run
//! that goes on, and the question before data may change.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::calibrate::{AnswerFilter, Conditions};
use proxy::scan_report::Halt;
use proxy::wordlists::WordSource;
use weft::Runtime;
use weft::kit::Tone;

use super::guess_form::{Agree, FilterText};
use super::guess_run::filter_answers;
use super::host::{ScanDeps, ScanRegistry, request_from_traffic, run_task_in_registry};
use super::model::{ScanKind, ScanState, ScanTaskDetail, ScanTaskSpec, ending_toast};
use super::tests::test_deps;
use super::wizard::WizardState;
use crate::backend::rest_api::{HostBackend, RestBackend as _};
use crate::{App, Pane};

/// A request as it arrived: its method, its target and its `Host`.
type Asked = (String, String, String);
type Answer = dyn Fn(usize, &Asked) -> (u16, String) + Send + Sync;

/// Answers each request by its number and what it asks, and keeps what arrived.
struct Server {
    addr: String,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl Server {
    fn new(answer: impl Fn(usize, &Asked) -> (u16, String) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let asked: Arc<Mutex<Vec<Asked>>> = Arc::default();
        let answer: Arc<Answer> = Arc::new(answer);
        let log = Arc::clone(&asked);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (log, answer) = (Arc::clone(&log), Arc::clone(&answer));
                std::thread::spawn(move || serve(stream, &log, &*answer));
            }
        });
        Self { addr, asked }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn count(&self) -> usize {
        self.asked.lock().unwrap().len()
    }

    fn times(&self, target: &str) -> usize {
        let asked = self.asked.lock().unwrap();
        asked.iter().filter(|asked| asked.1 == target).count()
    }
}

fn serve(mut stream: std::net::TcpStream, log: &Mutex<Vec<Asked>>, answer: &Answer) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut first = String::new();
    if reader.read_line(&mut first).is_err() || first.is_empty() {
        return;
    }
    let mut words = first.split_whitespace().map(str::to_string);
    let (method, target) = (words.next().unwrap(), words.next().unwrap());
    let (mut host, mut length) = (String::new(), 0);
    let mut line = String::new();
    while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
        let (name, value) = line.split_once(':').unwrap_or_default();
        match name.to_ascii_lowercase().as_str() {
            "host" => host = value.trim().to_string(),
            "content-length" => length = value.trim().parse().unwrap(),
            _ => {}
        }
        line.clear();
    }
    let mut body = vec![0; length];
    let _ = reader.read_exact(&mut body);
    let asked = (method, target, host);
    let number = {
        let mut log = log.lock().unwrap();
        log.push(asked.clone());
        log.len()
    };
    let (status, body) = answer(number, &asked);
    // No answer: the connection is closed.
    if status == 0 {
        return;
    }
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

/// Answers 200 to everything, naming what was asked for; `/admin` and `/help` are there.
fn catch_all(asked: &Asked) -> (u16, String) {
    let body = match asked.1.as_str() {
        "/admin" => "<h1>Administration</h1> sign in with your staff account".to_string(),
        "/help" => "<h1>Help</h1> how orders, returns and invoices work\n\nread on".to_string(),
        other => format!("<p>Sorry, we could not find {other} in this shop</p>"),
    };
    (200, body)
}

fn names(names: &[&str]) -> WordSource {
    WordSource::Words(names.iter().map(ToString::to_string).collect())
}

fn paths(server: &Server, words: &[&str]) -> ScanTaskSpec {
    let mut spec = ScanTaskSpec::default_for(ScanKind::Discovery);
    spec.seeds = vec![server.url("/")];
    spec.discovery.wordlist = names(words);
    spec.discovery.concurrency = 1;
    spec.discovery.max_depth = 0;
    spec
}

struct Tasks {
    registry: Arc<ScanRegistry>,
    deps: ScanDeps,
    dir: std::path::PathBuf,
}

impl Drop for Tasks {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Tasks {
    fn new() -> Self {
        let allow = vec!["127.0.0.1".into(), "*.shop.test".into()];
        let (mut deps, dir) = test_deps(ScopePolicy::new(allow, vec![], true));
        deps.pacer = Arc::new(tokio::sync::Mutex::new(EgressPacer::from_profile(
            NoiseProfile::Off,
        )));
        Self {
            registry: Arc::new(ScanRegistry::new()),
            deps,
            dir,
        }
    }

    async fn run(&self, spec: ScanTaskSpec) -> ScanTaskDetail {
        let (id, _, control) = self.registry.insert_task(spec.clone()).unwrap();
        self.drive(id, spec, control).await
    }

    async fn go_on(&self, id: u64) -> ScanTaskDetail {
        let (spec, summary, control) = self.registry.go_on(id).unwrap();
        assert!(summary.state.is_running());
        self.drive(id, spec, control).await
    }

    async fn drive(
        &self,
        id: u64,
        spec: ScanTaskSpec,
        control: Arc<proxy::intruder::AttackControl>,
    ) -> ScanTaskDetail {
        let (registry, deps) = (Arc::clone(&self.registry), self.deps.clone());
        run_task_in_registry(registry, None, deps, id, spec, Vec::new(), control).await;
        self.registry.get(id).unwrap()
    }

    async fn filter(&self, id: u64, filter: AnswerFilter) -> ScanTaskDetail {
        assert_eq!(self.filter_gone(id, filter).await, 0);
        self.registry.get(id).unwrap()
    }

    /// Filters, and gives how many answers History does not hold any more.
    async fn filter_gone(&self, id: u64, filter: AnswerFilter) -> usize {
        let (registry, deps) = (Arc::clone(&self.registry), self.deps.clone());
        filter_answers(registry, deps, id, filter, None)
            .await
            .unwrap()
    }
}

fn shown(detail: &ScanTaskDetail) -> Vec<String> {
    let shown = detail.discovered.iter().filter(|p| p.hidden.is_none());
    shown
        .map(|p| p.url.rsplit('/').next().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn another_filter_shows_other_results_and_sends_nothing() {
    let server = Server::new(|_, asked| catch_all(asked));
    let tasks = Tasks::new();
    let words = ["admin", "nope", "help", "nothere", "missing"];
    let detail = tasks.run(paths(&server, &words)).await;
    let id = detail.summary.id;
    assert_eq!(detail.summary.state, ScanState::Finished);
    assert_eq!(shown(&detail), ["admin", "help"]);
    assert_eq!((detail.summary.paths_found, detail.summary.hidden), (2, 3));
    assert_eq!(detail.nothing.len(), 3);
    assert!(detail.learned[0].repeats, "{:?}", detail.learned);
    assert_eq!(
        ending_toast(&detail.summary),
        Some((Tone::Success, "2 found, 3 hidden as not there.".into()))
    );

    let sent = server.count();
    assert_eq!(detail.summary.requests_sent, sent);
    // By the body, which is read from History.
    let detail = tasks
        .filter(
            id,
            AnswerFilter {
                hide: Conditions {
                    regex: "(?i)STAFF account".into(),
                    ..Conditions::default()
                },
                ..AnswerFilter::default()
            },
        )
        .await;
    assert_eq!(shown(&detail), ["help"]);
    assert_eq!((detail.summary.paths_found, detail.summary.hidden), (1, 3));
    // By the lines, which are kept with the answer.
    let detail = tasks
        .filter(
            id,
            AnswerFilter {
                only: Conditions {
                    lines: "1".parse().unwrap(),
                    ..Conditions::default()
                },
                ..AnswerFilter::default()
            },
        )
        .await;
    assert_eq!(shown(&detail), ["admin"]);
    let detail = tasks.filter(id, AnswerFilter::default()).await;
    assert_eq!(shown(&detail), ["admin", "help"]);
    assert_eq!(server.count(), sent, "nothing was sent again");

    // An answer deleted from History cannot be read, which is said, and it stays.
    let gone = detail.discovered[0].traffic_id;
    let (store, blobs) = (&tasks.deps.store, &tasks.deps.blobs);
    store.delete_traffic(&[gone], blobs).unwrap();
    let only = Conditions {
        regex: "no page has this".into(),
        ..Conditions::default()
    };
    let filter = AnswerFilter {
        only,
        ..AnswerFilter::default()
    };
    assert_eq!(tasks.filter_gone(id, filter).await, 1);
    assert_eq!(shown(&tasks.registry.get(id).unwrap()), ["admin"]);
}

#[tokio::test]
async fn names_without_an_answer_leave_the_scan_incomplete_until_they_get_one() {
    let down = Arc::new(AtomicUsize::new(1));
    let is_down = Arc::clone(&down);
    let server = Server::new(move |_, asked| {
        if is_down.load(Ordering::SeqCst) == 1 && asked.1 == "/admin" {
            return (0, String::new());
        }
        catch_all(asked)
    });
    let tasks = Tasks::new();
    let first = tasks
        .run(paths(&server, &["one", "admin", "two", "help", "three"]))
        .await;
    assert_eq!(first.summary.state, ScanState::Incomplete);
    assert!(first.summary.can_go_on);
    assert_eq!(first.summary.untested, 1);
    assert_eq!(shown(&first), ["help"]);
    assert_eq!(
        ending_toast(&first.summary),
        Some((
            Tone::Warning,
            "Incomplete: 1 found, 3 hidden as not there. 1 not tested.".into()
        ))
    );

    down.store(0, Ordering::SeqCst);
    let last = tasks.go_on(first.summary.id).await;
    assert_eq!(last.summary.state, ScanState::Finished);
    assert_eq!(last.summary.untested, 0);
    assert_eq!(shown(&last), ["help", "admin"]);
    assert_eq!(server.times("/help"), 1);
}

#[tokio::test]
async fn a_request_deleted_from_history_is_named_when_mining_goes_on() {
    // `one` does something for the first request, and finding out takes more requests.
    let server = Server::new(|_, asked| {
        let differs = asked.1.starts_with("/first") && asked.1.contains("one=");
        let status = if differs { 500 } else { 200 };
        (status, format!("<p>page of {}</p>", asked.2))
    });
    let tasks = Tasks::new();
    let ids = ["/first?a=1", "/second?a=1"].map(|path| {
        let row = domain::TrafficRecord {
            id: 0,
            timestamp_ms: 1,
            method: "GET".into(),
            host: server.addr.clone(),
            path: path.into(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "[]".into(),
            response_headers_json: "[]".into(),
            scheme: domain::TrafficScheme::Http,
            tool: domain::TrafficTool::Proxy,
            http_version: String::new(),
            state: domain::TrafficState::Complete,
            state_reason: String::new(),
            request_body_missing: false,
        };
        tasks.deps.store.record_traffic(&row).unwrap()
    });
    let mut spec = ScanTaskSpec::default_for(ScanKind::ParamDiscovery);
    spec.traffic_ids = ids.to_vec();
    spec.params.headers = false;
    spec.params.wordlist = Some(names(&["one", "two", "three"]));
    // What a request without such a name takes: four to learn from, and one for the names.
    spec.params.max_requests = 5;
    let first = tasks.run(spec).await;
    assert!(first.summary.can_go_on);
    assert_eq!(first.summary.state, ScanState::Incomplete);

    let (store, blobs) = (&tasks.deps.store, &tasks.deps.blobs);
    store.delete_traffic(&ids[..1], blobs).unwrap();
    let sent = server.count();
    let last = tasks.go_on(first.summary.id).await;
    let warned = last
        .log
        .iter()
        .any(|line| line.level == "warn" && line.message.contains("no longer in History"));
    assert!(warned, "{:?}", last.log);
    assert!(!last.summary.can_go_on);
    assert_eq!(last.summary.untested, 1);
    let asked = server.asked.lock().unwrap();
    assert!(asked.len() > sent);
    assert!(asked[sent..].iter().all(|a| a.1.starts_with("/second")));
}

#[tokio::test]
async fn a_target_that_could_not_begin_keeps_the_scan_from_finishing() {
    let page = |_, asked: &Asked| (404, format!("no {}", asked.1));
    let (closed, open) = (Server::new(page), Server::new(page));
    let tasks = Tasks::new();
    let scope = |deny: Vec<String>| ScopePolicy::new(vec!["127.0.0.1".into()], deny, true);
    *tasks.deps.scope.lock().await = scope(vec![closed.addr.clone()]);
    let mut spec = paths(&open, &["one", "two", "three", "four"]);
    spec.seeds.insert(0, closed.url("/"));
    spec.discovery.max_requests = 5;
    let first = tasks.run(spec).await;
    assert_eq!(first.summary.state, ScanState::Failed);
    assert_eq!(first.summary.items_done, 0);

    // The other target gets to its end, and the scan does not.
    let second = tasks.go_on(first.summary.id).await;
    assert_eq!(open.times("/four"), 1);
    assert_eq!(second.summary.items_done, 1);
    assert_eq!(second.summary.state, ScanState::Failed);
    assert!(second.summary.can_go_on);
    assert_eq!(closed.count(), 0);

    *tasks.deps.scope.lock().await = scope(vec![]);
    let mut last = tasks.go_on(first.summary.id).await;
    if last.summary.can_go_on {
        last = tasks.go_on(first.summary.id).await;
    }
    assert_eq!(last.summary.state, ScanState::Finished);
    assert_eq!(last.summary.items_done, 2);
    assert_eq!(closed.times("/four"), 1);
}

/// The application on an empty workspace in `folder`.
fn window(folder: &std::path::Path) -> Runtime<App> {
    let folder =
        crate::backend::workspace_catalog::create_workspace_dir(&folder.join("w"), "W").unwrap();
    let mut rt = Runtime::new(
        App::new(&folder, true),
        crate::view,
        (1280.0, 1600.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    rt
}

#[test]
fn the_rest_api_starts_only_what_needs_no_person() {
    let temp = tempfile::tempdir().unwrap();
    let rt = window(temp.path());
    let host = rt.state().host.clone().unwrap();
    let api = HostBackend {
        host: Arc::clone(&host),
    };
    let wordlist = |spec: serde_json::Value| {
        let id = api.start_scan(spec).unwrap();
        host.scan_tasks.spec_of(id).unwrap().discovery.wordlist
    };
    let with = |kind, change: &dyn Fn(&mut ScanTaskSpec)| {
        let mut spec = ScanTaskSpec::default_for(kind);
        spec.seeds = vec!["http://127.0.0.1:9/".into()];
        change(&mut spec);
        serde_json::to_value(spec).unwrap()
    };
    let plain = with(ScanKind::Discovery, &|s| {
        s.discovery.wordlist = names(&["admin"]);
    });
    assert_eq!(wordlist(plain.clone()), names(&["admin"]));
    // The list as it was given before there were other kinds.
    let mut old = plain;
    old["discovery"]["wordlist"] = serde_json::json!(["admin"]);
    assert_eq!(wordlist(old.clone()), names(&["admin"]));
    old["discovery"]["wordlist"] = serde_json::json!([]);
    assert_eq!(wordlist(old), WordSource::default());
    let started = host.list_scan_tasks().len();

    let file = || WordSource::File("/etc/passwd".into());
    let post = proxy::active::AuditRequest {
        method: "POST".into(),
        url: "http://127.0.0.1:9/".into(),
        headers: domain::HeaderList::new(),
        body: Vec::new(),
    };
    for (spec, says) in [
        (
            with(ScanKind::Discovery, &|s| s.discovery.wordlist = file()),
            "wordlist files",
        ),
        (
            with(ScanKind::ParamDiscovery, &|s| {
                s.params.wordlist = Some(file());
            }),
            "wordlist files",
        ),
        (
            with(ScanKind::Discovery, &|s| {
                s.discovery.method = "DELETE".into();
                s.discovery.confirmed = true;
            }),
            "cannot confirm",
        ),
        (
            with(ScanKind::ParamDiscovery, &|s| s.params.confirmed = true),
            "cannot confirm",
        ),
        (
            with(ScanKind::Discovery, &|s| {
                s.discovery.method = "DELETE".into();
            }),
            "a person has to start it",
        ),
        (
            with(ScanKind::ParamDiscovery, &|s| {
                s.requests = vec![post.clone()];
            }),
            "a person has to start it",
        ),
    ] {
        let why = api.start_scan(spec).unwrap_err();
        assert!(why.contains(says), "{why}");
    }
    assert_eq!(host.list_scan_tasks().len(), started);
}

#[tokio::test]
async fn a_run_that_spent_its_requests_goes_on_where_it_was() {
    let server = Server::new(|_, asked| catch_all(asked));
    let tasks = Tasks::new();
    let words = ["one", "admin", "two", "three", "help", "four"];
    let mut spec = paths(&server, &words);
    spec.seeds.push(server.url("/shop/"));
    spec.discovery.max_requests = 7;
    let first = tasks.run(spec).await;
    let id = first.summary.id;
    assert_eq!(first.summary.state, ScanState::Incomplete);
    assert!(first.summary.can_go_on);
    assert_eq!(first.summary.items_done, 0);
    assert_eq!(first.summary.requests_sent, server.count());

    let mut last = first;
    for _ in 0..6 {
        if !last.summary.can_go_on {
            break;
        }
        last = tasks.go_on(id).await;
    }
    assert_eq!(last.summary.state, ScanState::Finished);
    assert!(!last.summary.can_go_on);
    assert_eq!(last.summary.items_done, 2);
    assert_eq!(last.summary.requests_sent, server.count());
    assert_eq!(shown(&last), ["admin", "help"]);
    for word in words {
        for folder in ["/", "/shop/"] {
            let target = format!("{folder}{word}");
            assert_eq!(server.times(&target), 1, "{target}");
        }
    }
    assert!(tasks.registry.go_on(id).is_none(), "nothing is left");
}

#[tokio::test]
async fn a_rate_limit_ends_the_run_with_its_reason_and_it_goes_on_later() {
    let limited = Arc::new(AtomicUsize::new(1));
    let limit = Arc::clone(&limited);
    let server = Server::new(move |number, asked| {
        if limit.load(Ordering::SeqCst) == 1 && number > 8 {
            return (429, "slow down".into());
        }
        catch_all(asked)
    });
    let down = Arc::clone(&limited);
    let silent = Server::new(move |_, asked| match down.load(Ordering::SeqCst) {
        1 => (0, String::new()),
        _ => (404, format!("no {}", asked.1)),
    });
    let tasks = Tasks::new();
    let many: Vec<String> = (0..40).map(|n| format!("name{n}")).collect();
    let mut words: Vec<&str> = many.iter().map(String::as_str).collect();
    words.push("admin");
    let mut spec = paths(&server, &words);
    spec.seeds.push(server.url("/shop/"));
    spec.seeds.insert(0, silent.url("/"));
    let first = tasks.run(spec).await;
    for (base, why) in [
        (silent.url("/"), "the server does not answer"),
        (server.url("/"), "the server is limiting requests"),
    ] {
        let told = format!("{base}: Ended early: {why}");
        let found = first.log.iter().any(|line| line.message == told);
        assert!(found, "{told}: {:?}", first.log);
    }
    {
        let asked = server.asked.lock().unwrap();
        let other = asked.iter().any(|a| a.1.starts_with("/shop/"));
        assert!(!other, "the other seed of the server waits");
    }
    assert_eq!(first.summary.state, ScanState::Incomplete);
    assert_eq!(first.summary.halt, Some(Halt::RateLimited));
    assert_eq!(first.summary.paths_found, 0);
    assert!(server.count() < 16, "{} arrived", server.count());
    let (tone, words) = ending_toast(&first.summary).unwrap();
    assert_eq!(tone, Tone::Warning);
    assert!(words.contains("too many requests"), "{words}");

    limited.store(0, Ordering::SeqCst);
    let last = tasks.go_on(first.summary.id).await;
    assert_eq!(last.summary.state, ScanState::Finished);
    assert_eq!(last.summary.halt, None);
    assert_eq!(last.summary.items_done, 3);
    assert_eq!(silent.times("/admin"), 1);
    assert_eq!(server.times("/shop/admin"), 1);
    assert_eq!(shown(&last), ["admin"]);
}

#[tokio::test]
async fn a_virtual_host_found_is_audited_by_its_name() {
    let server = Server::new(|_, asked| match asked.2.split(':').next().unwrap() {
        "admin.shop.test" => (
            200,
            "<h1>Back office</h1> orders waiting for approval".into(),
        ),
        _ => (200, "<h1>Shop</h1> welcome to the front page".into()),
    });
    let tasks = Tasks::new();
    let mut spec = paths(&server, &["www", "admin", "mail"]);
    spec.kind = ScanKind::VirtualHosts;
    spec.discovery.hosts = Some("FUZZ.shop.test".into());
    let detail = tasks.run(spec).await;
    assert_eq!(detail.summary.error, None);
    assert_eq!(detail.discovered.len(), 1);
    let found = &detail.discovered[0];
    assert!(
        found
            .host
            .as_deref()
            .unwrap()
            .starts_with("admin.shop.test")
    );

    let request = request_from_traffic(&tasks.deps.store, &tasks.deps.blobs, found.traffic_id)
        .ok()
        .unwrap();
    let port = server.addr.rsplit(':').next().unwrap();
    assert_eq!(
        request.headers.get_joined("host").as_deref(),
        Some(format!("admin.shop.test:{port}").as_str())
    );
    let mut audit = ScanTaskSpec::default_for(ScanKind::Audit);
    audit.traffic_ids = vec![found.traffic_id];
    audit.audit.test_headers = vec!["Referer".into()];
    audit.audit.max_requests = 5;
    let before = server.count();
    tasks.run(audit).await;
    let asked = server.asked.lock().unwrap();
    assert!(asked.len() > before);
    for (_, _, host) in &asked[before..] {
        assert!(host.starts_with("admin.shop.test"), "{host}");
    }
}

#[test]
fn a_filter_is_read_as_typed_and_shown_again() {
    let filter = AnswerFilter {
        only: Conditions {
            status: "200, 5xx".parse().unwrap(),
            ..Conditions::default()
        },
        hide: Conditions {
            length: "<50, >900".parse().unwrap(),
            regex: "not found".into(),
            ..Conditions::default()
        },
    };
    let typed = FilterText::of(&filter);
    assert_eq!(typed.count(), 3);
    assert_eq!(typed.parse().unwrap(), filter);

    let w = WizardState {
        kind: ScanKind::VirtualHosts,
        seeds_text: "http://127.0.0.1:9/".into(),
        ..WizardState::default()
    };
    assert!(w.build_spec().unwrap_err().contains("FUZZ"));
    let mut w = WizardState {
        host_pattern: " FUZZ.shop.test ".into(),
        ..w
    };
    let spec = w.build_spec().unwrap();
    assert_eq!(spec.discovery.hosts.as_deref(), Some("FUZZ.shop.test"));
    assert_eq!(
        spec.discovery.wordlist,
        WordSource::Builtin("subdomains".into())
    );
    // A list to type and a file each need to be given.
    w.host_words.at = 1;
    assert!(w.build_spec().is_err());
    w.host_words.at = 2;
    assert!(w.build_spec().is_err());
    w.host_words.file = "/lists/hosts.txt".into();
    assert_eq!(
        w.build_spec().unwrap().discovery.wordlist,
        WordSource::File("/lists/hosts.txt".into())
    );
}

fn until(rt: &mut Runtime<App>, what: &str, done: impl Fn(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done(rt.state()) {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        rt.run_proxied();
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn said(rt: &mut Runtime<App>) -> String {
    rt.run_proxied();
    rt.advance(0.3);
    rt.a11y_tree_update();
    rt.a11y_json().expect("the tree").to_string()
}

/// Opens the message menu over the row `key` and chooses the entry that is `from_last` from its
/// end.
fn choose(rt: &mut Runtime<App>, key: &str, from_last: usize) {
    rt.advance(0.3);
    let row = rt.rect_of(key).unwrap();
    assert!(rt.context_click(row.x + 20.0, row.y + row.h / 2.0));
    rt.advance(0.3);
    let entries: Vec<String> = (0..60)
        .map(|at| format!("scans-message-menu:menu:{at}"))
        .filter(|key| rt.rect_of(key).is_some())
        .collect();
    let entry = &entries[entries.len() - 1 - from_last];
    assert!(rt.press_key(entry), "{entry}");
    rt.run_proxied();
}

fn ended(app: &App) -> bool {
    let detail = app.scans.detail.as_ref();
    detail.is_some_and(|d| !d.summary.state.is_running())
}

#[test]
fn a_method_that_changes_data_is_asked_about_and_results_are_shown_and_filtered() {
    let temp = tempfile::tempdir().unwrap();
    let mut rt = window(temp.path());
    let server = Server::new(|_, asked| catch_all(asked));
    let host = rt.state().host.clone().unwrap();
    host.runtime()
        .block_on(host.update_scope(vec![server.addr.clone()], vec![], true))
        .unwrap();
    rt.update(|app, act| app.open_pane(act, Pane::Scans));
    rt.update(|app, _| super::open_wizard(app));
    let url = server.url("/");
    rt.update(move |app, _| {
        let w = &mut app.scans.wizard;
        w.kind = ScanKind::Discovery;
        w.seeds_text = url;
        w.method = 6;
        w.path_words.at = 4;
        w.path_words.typed = "admin\nnope\nhelp\nnothere\nmissing".into();
        w.discovery_concurrency = "1".into();
    });

    // DELETE waits for an answer; backing out sends nothing, and so does the task by itself.
    assert!(rt.press_key("scans-wizard-start"));
    assert_eq!(rt.state().scans.agree, Some(Agree::Start));
    let words = said(&mut rt);
    assert!(words.contains("DELETE") && words.contains("requests"));
    let spec = rt.state().scans.wizard.build_spec().unwrap();
    assert!(host.start_scan_task(spec, None).is_err());
    rt.update(|app, _| app.scans.agree = None);
    assert_eq!(server.count(), 0);
    assert!(rt.state().scans.tasks.is_empty());

    assert!(rt.press_key("scans-wizard-start"));
    rt.update(|app, _| super::agreed(app));
    until(&mut rt, "the run", ended);
    assert!(server.asked.lock().unwrap().iter().all(|a| a.0 == "DELETE"));
    let sent = server.count();

    // Running it again asks again.
    assert!(rt.press_key("scans-task-rerun"));
    assert!(matches!(rt.state().scans.agree, Some(Agree::Rerun(_))));
    rt.update(|app, _| app.scans.agree = None);

    // What was hidden is listed when asked for.
    let words = said(&mut rt);
    assert!(words.contains("2 found, 3 hidden"), "{words}");
    assert!(words.contains("/admin") && !words.contains("/nothere"));
    assert!(rt.press_key("scans-show-hidden"));
    assert!(said(&mut rt).contains("/nothere"));

    // A filter typed in the popover works on what is in.
    assert!(rt.press_key("scans-answers-filter"));
    assert!(rt.focus("scans-answers-hide-regex:input"));
    rt.type_text("staff");
    assert!(rt.press_key("scans-answers-apply"));
    until(&mut rt, "the filter", |app| {
        let detail = app.scans.detail.as_ref().unwrap();
        detail.summary.paths_found == 1
    });
    assert!(said(&mut rt).contains("The filter hides 1."));
    assert_eq!(server.count(), sent);

    // An audit starts from what the filter left.
    let (at, id) = {
        let found = &rt.state().scans.detail.as_ref().unwrap().discovered;
        let at = found.iter().position(|p| p.hidden.is_none()).unwrap();
        (at, found[at].traffic_id)
    };
    let row = format!("scans-guessed-path-{at}");
    choose(&mut rt, &row, 0);
    assert!(rt.state().scans.wizard_open);
    let w = &rt.state().scans.wizard;
    assert_eq!(w.kind, ScanKind::Audit);
    assert_eq!(w.traffic_ids_text, id.to_string());

    // Its parameters are guessed once a person agrees: the request it was found by deletes.
    rt.update(|app, _| app.scans.wizard.kind = ScanKind::ParamDiscovery);
    assert!(rt.press_key("scans-wizard-start"));
    until(&mut rt, "the question", |app| app.scans.agree.is_some());
    assert!(said(&mut rt).contains("1 request can change data"));
    assert_eq!(server.count(), sent, "nothing is sent before the answer");
    rt.update(|app, _| {
        app.scans.agree = None;
        app.scans.wizard_open = false;
    });

    // The site map is read for it the first time, and has it the second.
    for _ in 0..2 {
        choose(&mut rt, &row, 1);
        until(&mut rt, "the site map", |app| {
            app.sitemap.chosen_exchange() == Some(id)
        });
        rt.update(|app, act| app.open_pane(act, Pane::Scans));
    }
}
