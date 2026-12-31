//! Crawl and scan as an account that stays signed in (S18, part B3), told by what the server saw
//! and what the workspace holds.
//!
//! The API these cases use:
//! - `proxy::crawler::CrawlOptions.account: Option<proxy::crawler::CrawlAccount>`, where
//!   `CrawlAccount { name: String, store: WorkspaceStore, sessions: Arc<SessionRegistry>,
//!   blobs: Option<BlobStore>, bus: Option<EventBus>, budget: Arc<LoginBudget>,
//!   vault_broker: Option<_> }`;
//! - `CrawlReport.signed_out: Option<_ { account: String, why: String }>`;
//! - `CrawlReport.not_visited: Vec<_ { url: String, why: String }>` (at most 100) and
//!   `CrawlReport.not_visited_count: usize`;
//! - `CrawlReport.left_out: Vec<_ { url: String, why: proxy::crawler::LeftOutWhy }>` (at most
//!   100) and `CrawlReport.left_out_count: usize`, with `LeftOutWhy::{AnotherHost,
//!   MaySignOutOrDelete}`;
//! - `proxy::active::ActiveAuditConfig.account: Option<proxy::active::AuditAccount>`, where
//!   `AuditAccount { name: String, budget: Arc<LoginBudget> }`, sent with the store, blobs, bus
//!   and registry of the `AttackContext`;
//! - `proxy::scan_report::UntestedReason::UnsafeAsAccount`.
//!
//! Sections are those of the contract.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use domain::{BlobStore, EventBus, HeaderList, TrafficRecord, TrafficTool, WorkspaceStore};
use http_body_util::{BodyExt as _, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::{
    ActiveAuditConfig, AuditAccount, AuditReport, AuditRequest, CheckId, run_active_audit,
};
use proxy::audit_config::RelocationPlace;
use proxy::crawler::{CrawlAccount, CrawlConfig, CrawlOptions, CrawlReport, Crawler, LeftOutWhy};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::scan_report::UntestedReason;
use proxy::session_rules::{SessionRule, save_session_rules};
use proxy::suite::{SiteMapTree, SuiteLogger, ToolSource};
use proxy::{
    AccountSend, Caller, LoginBudget, LoginContext, ReplayOptions, ReplayRequest, SessionRegistry,
    SignInMode, Upstream, account_login, recorded_account, send_as,
};
use serde_json::json;
use tokio::net::TcpListener;
use url::Url;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

/// The account's name, which no page, address or user name of the lab says.
const NAME: &str = "reviewer-one";
const USER: &str = "crawl-user";
const PASSWORD: &str = "Kestrel7-Qm2-never-stored";
const SECRETS_FILE: &str = ".penta-vault-logins.json";
const CAPTURED_SID: &str = "CapturedSid99zz";
const CAPTURED_BEARER: &str = "CapturedAdminBearer31";
const ROTATED_SID: &str = "RotatedSidValue5k";
const HTML: &str = "text/html";

// ---------------------------------------------------------------------------------------------
// The lab site
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Text,
    /// Puts the first query value, unencoded, into its page.
    Reflect,
    /// Ends the session of a probe that holds `<`, and answers 401 with the probe in it.
    DiesOnProbe,
    /// Prints the session cookie it was sent.
    WhoAmI,
    /// Gives the session a new cookie value.
    Rotate,
    /// A create: the first one ends the session and answers 303 to the sign-in form.
    CreateThenEnd,
    /// The first value with `' AND SLEEP(2)` ends the session; every later one is answered slowly.
    SlowOnce,
    /// A cache that leaves `X-Forwarded-Host` out of its key.
    Cached,
}

#[derive(Debug, Clone)]
struct Route {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
    public: bool,
    kind: Kind,
}

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    /// Path and query.
    target: String,
    cookie: String,
    authorization: String,
    /// Sorted, `host` aside.
    headers: Vec<(String, String)>,
    body: String,
}

impl Seen {
    fn path(&self) -> &str {
        self.target.split_once('?').map_or(&self.target, |(p, _)| p)
    }

    fn sid(&self) -> Option<&str> {
        self.cookie
            .split(';')
            .filter_map(|pair| pair.trim().split_once('='))
            .find_map(|(name, value)| (name == "sid").then_some(value))
    }

    fn raw(&self, addr: &str) -> String {
        let mut raw = format!("{} {}", self.method, self.target);
        for (name, value) in &self.headers {
            raw.push_str(&format!("\n{name}: {value}"));
        }
        if !self.body.is_empty() {
            raw.push_str(&format!("\n\n{}", self.body));
        }
        raw.replace(addr, "LAB")
    }
}

#[derive(Debug, Default)]
struct State {
    routes: HashMap<String, Route>,
    live: HashSet<String>,
    issued: Vec<String>,
    seen: Vec<Seen>,
    password: String,
    /// The next signed-in request to such a path ends its session and is refused.
    ends_once: HashSet<String>,
    /// Every signed-in request to such a path does.
    ends_always: HashSet<String>,
    check_busy: bool,
    created: bool,
    slept: bool,
    cache: HashMap<String, String>,
    sessions: usize,
}

struct Lab {
    addr: SocketAddr,
    state: Arc<Mutex<State>>,
}

fn locked(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
    delay: Duration,
}

fn reply(status: u16, body: impl Into<String>) -> Reply {
    Reply {
        status,
        headers: vec![("content-type".into(), HTML.into())],
        body: body.into(),
        delay: Duration::ZERO,
    }
}

fn first_value(text: &str) -> String {
    url::form_urlencoded::parse(text.as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

fn respond(state: &mut State, seen: &Seen) -> Reply {
    let path = seen.path().to_string();
    let query = seen.target.split_once('?').map_or("", |(_, q)| q);
    let sid = seen.sid().unwrap_or_default().to_string();
    let signed = state.live.contains(&sid);
    if seen.method == "POST" && path == "/login" {
        let right = url::form_urlencoded::parse(seen.body.as_bytes())
            .any(|(n, v)| n == "password" && v == state.password);
        if !right {
            return reply(401, "wrong password");
        }
        state.sessions += 1;
        let sid = format!("LabSidValue{}q8Zt", state.sessions);
        state.live.insert(sid.clone());
        state.issued.push(sid.clone());
        let mut answer = reply(200, "welcome");
        answer
            .headers
            .push(("set-cookie".into(), format!("sid={sid}; Path=/")));
        return answer;
    }
    if path == "/me" {
        return match (signed, state.check_busy) {
            (true, true) => reply(503, "busy"),
            (true, false) => reply(200, format!("you are signed in as {USER}")),
            (false, _) => reply(401, "Please sign in"),
        };
    }
    let route = state.routes.get(&path).cloned();
    let public = matches!(path.as_str(), "/robots.txt" | "/sitemap.xml" | "/login")
        || route.as_ref().is_some_and(|r| r.public);
    if signed && (state.ends_once.remove(&path) || state.ends_always.contains(&path)) {
        state.live.remove(&sid);
        return reply(401, r#"Please sign in <a href="/behind">behind</a>"#);
    }
    if !public && !signed {
        return reply(401, "Please sign in");
    }
    let Some(route) = route else {
        return reply(404, "no such page");
    };
    let mut answer = Reply {
        status: route.status,
        headers: route.headers.clone(),
        body: route.body.clone(),
        delay: Duration::ZERO,
    };
    match route.kind {
        Kind::Text => {}
        Kind::Reflect => answer.body = format!("<p>{}</p>", first_value(query)),
        Kind::DiesOnProbe => {
            let value = first_value(query);
            if value.contains('<') {
                state.live.remove(&sid);
                return reply(401, format!("<p>{value}</p>"));
            }
        }
        Kind::WhoAmI => answer.body = format!("<p>your cookie is {}</p>", seen.cookie),
        Kind::Rotate => {
            state.live.insert(ROTATED_SID.into());
            state.issued.push(ROTATED_SID.into());
            answer
                .headers
                .push(("set-cookie".into(), format!("sid={ROTATED_SID}; Path=/")));
        }
        Kind::CreateThenEnd => {
            if !state.created {
                state.created = true;
                state.live.remove(&sid);
                answer = reply(303, "");
                answer.headers.push(("location".into(), "/login".into()));
            }
        }
        Kind::SlowOnce => {
            if first_value(query).contains("' AND SLEEP(2)") {
                if !state.slept {
                    state.slept = true;
                    state.live.remove(&sid);
                    return reply(401, "Please sign in");
                }
                answer.delay = Duration::from_secs(2);
            }
        }
        Kind::Cached => {
            let header = seen
                .headers
                .iter()
                .find(|(n, _)| n == "x-forwarded-host")
                .map(|(_, v)| v.clone());
            let held = match header {
                Some(host) => {
                    state.cache.insert(seen.target.clone(), host.clone());
                    host
                }
                None => state.cache.get(&seen.target).cloned().unwrap_or_default(),
            };
            answer.body = format!("<a>{held}</a>");
        }
    }
    answer
}

async fn serve(
    state: Arc<Mutex<State>>,
    request: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let (parts, body) = request.into_parts();
    let body = body
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let header = |name: &str| {
        parts
            .headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join("; ")
    };
    let mut headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter(|(name, _)| name.as_str() != "host")
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    headers.sort();
    let seen = Seen {
        method: parts.method.to_string(),
        target: parts
            .uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), ToString::to_string),
        cookie: header("cookie"),
        authorization: header("authorization"),
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    let answer = {
        let mut state = locked(&state);
        let answer = respond(&mut state, &seen);
        state.seen.push(seen);
        answer
    };
    if !answer.delay.is_zero() {
        tokio::time::sleep(answer.delay).await;
    }
    let mut response = Response::builder().status(answer.status);
    for (name, value) in &answer.headers {
        response = response.header(name, value);
    }
    Ok(response
        .body(Full::new(Bytes::from(answer.body)))
        .unwrap_or_default())
}

impl Lab {
    async fn start() -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(Mutex::new(State {
            password: PASSWORD.to_string(),
            ..State::default()
        }));
        let serving = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = Arc::clone(&serving);
                tokio::spawn(async move {
                    let service = service_fn(move |request| serve(Arc::clone(&state), request));
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Ok(Self { addr, state })
    }

    fn url(&self, target: &str) -> String {
        format!("http://{}{target}", self.addr)
    }

    fn set(&self, path: &str, route: Route) {
        locked(&self.state).routes.insert(path.to_string(), route);
    }

    fn route(&self, path: &str, status: u16, body: &str, kind: Kind) {
        self.set(
            path,
            Route {
                status,
                headers: vec![("content-type".into(), HTML.into())],
                body: body.to_string(),
                public: false,
                kind,
            },
        );
    }

    /// A page only a signed-in user sees.
    fn page(&self, path: &str, body: &str) {
        self.route(path, 200, body, Kind::Text);
    }

    /// A page with a link to each of `links`.
    fn links<S: AsRef<str>>(&self, path: &str, links: &[S]) {
        let body: String = links
            .iter()
            .map(|to| format!("<a href=\"{}\">x</a>", to.as_ref()))
            .collect();
        self.page(path, &body);
    }

    /// `/` with a link to each of `pages`, which are pages of their own.
    fn site(&self, pages: &[&str]) {
        self.links("/", pages);
        for page in pages {
            self.page(page, "a page");
        }
    }

    fn redirect(&self, path: &str, to: &str) {
        self.set(
            path,
            Route {
                status: 302,
                headers: vec![("location".into(), to.to_string())],
                body: String::new(),
                public: false,
                kind: Kind::Text,
            },
        );
    }

    fn public(&self, path: &str, content_type: &str, body: &str) {
        self.set(
            path,
            Route {
                status: 200,
                headers: vec![("content-type".into(), content_type.to_string())],
                body: body.to_string(),
                public: true,
                kind: Kind::Text,
            },
        );
    }

    fn ends_once(&self, paths: &[&str]) {
        locked(&self.state)
            .ends_once
            .extend(paths.iter().map(ToString::to_string));
    }

    fn ends_always(&self, path: &str) {
        locked(&self.state).ends_always.insert(path.to_string());
    }

    fn change_password(&self) {
        locked(&self.state).password = "another-one-entirely".to_string();
    }

    fn end_sessions(&self) {
        locked(&self.state).live.clear();
    }

    fn check_busy(&self) {
        locked(&self.state).check_busy = true;
    }

    fn seen(&self) -> Vec<Seen> {
        locked(&self.state).seen.clone()
    }

    /// What was asked for, the login and its check page aside.
    fn asked(&self) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|s| !matches!(s.path(), "/login" | "/me"))
            .collect()
    }

    fn to(&self, path: &str) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|s| s.path() == path)
            .collect()
    }

    fn logins(&self) -> usize {
        self.seen()
            .iter()
            .filter(|s| s.method == "POST" && s.path() == "/login")
            .count()
    }

    fn issued(&self) -> Vec<String> {
        locked(&self.state).issued.clone()
    }
}

// ---------------------------------------------------------------------------------------------
// The workspace
// ---------------------------------------------------------------------------------------------

struct Rig {
    lab: Lab,
    dir: tempfile::TempDir,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    registry: Arc<SessionRegistry>,
    policy: ScopePolicy,
}

impl Rig {
    /// A file workspace whose login [`NAME`] signs in to the lab.
    async fn new() -> Outcome<Self> {
        let lab = Lab::start().await?;
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
        let blobs = BlobStore::open(dir.path().join("blobs"))?;
        let rule: SessionRule = serde_json::from_value(json!({
            "id": "r-lab",
            "name": "lab login",
            "enabled": true,
            "tools": ["scanner", "intruder", "repeater", "sequencer"],
            "url_scope": "",
            "actions": [{
                "kind": "login_macro",
                "steps": [{
                    "method": "POST",
                    "url": lab.url("/login"),
                    "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
                    "body": format!("user={USER}&password={PASSWORD}"),
                    "extractor": { "kind": "set_cookie_only" }
                }],
                "check": {
                    "invalid_statuses": [401],
                    "invalid_body_regex": "Please sign in",
                    "sign_in_redirect": true,
                    "page": { "url": lab.url("/me"), "holds": format!("signed in as {USER}") }
                },
                "account": NAME,
                "hosts": [format!("http://{}", lab.addr)],
                "max_per_hour": 10
            }]
        }))?;
        save_session_rules(&store, &[rule])?;
        Ok(Self {
            policy: ScopePolicy::new(vec![lab.addr.to_string()], vec![], true),
            registry: Arc::new(SessionRegistry::new()),
            bus: EventBus::new(),
            lab,
            dir,
            store,
            blobs,
        })
    }

    /// Scope takes in a second server.
    fn allow(&mut self, other: &Lab) {
        let hosts = vec![self.lab.addr.to_string(), other.addr.to_string()];
        self.policy = ScopePolicy::new(hosts, vec![], true);
    }

    /// Sign the account in before the run, so that a run's own sign-ins are all for sessions
    /// that ended.
    async fn warm(&self) -> TestResult {
        self.lab.public("/warm", HTML, "warm");
        let url = Url::parse(&self.lab.url("/warm"))?;
        let account = account_login(&self.store, NAME, &url)
            .map_err(|e| e.to_string())?
            .ok_or("no login names the account")?;
        let request = ReplayRequest {
            method: "GET".to_string(),
            url: url.to_string(),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        let send = AccountSend {
            ctx: LoginContext {
                policy: &self.policy,
                store: &self.store,
                blobs: Some(&self.blobs),
                bus: Some(&self.bus),
                vault_broker: None,
            },
            sessions: &self.registry,
            caller: Caller::Operator,
            sign_in: SignInMode::May,
            refused: &|_| false,
            tested: &[],
        };
        send_as(&account, &request, send, ReplayOptions::default()).await?;
        assert_eq!(self.lab.logins(), 1);
        Ok(())
    }

    fn account(&self, name: &str) -> CrawlAccount {
        CrawlAccount {
            name: name.to_string(),
            store: self.store.clone(),
            sessions: Arc::clone(&self.registry),
            blobs: Some(self.blobs.clone()),
            bus: Some(self.bus.clone()),
            budget: Arc::new(LoginBudget::default()),
            vault_broker: None,
        }
    }

    fn options(&self, name: &str) -> CrawlOptions {
        CrawlOptions {
            account: Some(self.account(name)),
            ..CrawlOptions::default()
        }
    }

    async fn crawl_with(
        &self,
        seeds: &[&str],
        config: CrawlConfig,
        options: CrawlOptions,
    ) -> Outcome<CrawlReport> {
        let seeds: Vec<String> = seeds.iter().map(|s| self.lab.url(s)).collect();
        Ok(Crawler::with_options(self.policy.clone(), config, options)
            .crawl(seeds, &Upstream::direct())
            .await?)
    }

    /// A crawl from `/` as the account.
    async fn crawl(&self) -> Outcome<CrawlReport> {
        self.crawl_with(&["/"], CrawlConfig::default(), self.options(NAME))
            .await
    }

    fn found(&self, report: &CrawlReport, target: &str) -> bool {
        report.discovered_urls.contains(&self.lab.url(target))
    }

    fn get(&self, target: &str) -> AuditRequest {
        audit_request("GET", &self.lab.url(target), &[], "")
    }

    async fn audit_with(&self, requests: &[AuditRequest], cfg: &ActiveAuditConfig) -> AuditReport {
        let pacer = EgressPacer::from_profile(NoiseProfile::Off);
        let ctx = AttackContext {
            policy: &self.policy,
            pacer: &pacer,
            store: &self.store,
            blobs: Some(&self.blobs),
            bus: Some(&self.bus),
            sessions: Some(&self.registry),
        };
        run_active_audit(requests, cfg, ctx, &AttackControl::default(), |_| {}).await
    }

    /// The account as an audit takes it, with a run's limit of its own.
    fn audit_account(&self, name: &str) -> Option<AuditAccount> {
        Some(AuditAccount {
            name: name.to_string(),
            budget: Arc::new(LoginBudget::default()),
        })
    }

    /// An audit as the account.
    async fn audit(&self, requests: &[AuditRequest], check: CheckId) -> AuditReport {
        let cfg = ActiveAuditConfig {
            account: self.audit_account(NAME),
            ..only(check)
        };
        self.audit_with(requests, &cfg).await
    }

    fn rows(&self) -> Outcome<Vec<TrafficRecord>> {
        Ok(self.store.list_traffic(10_000)?)
    }
}

/// One built-in check, and no header as an input.
fn only(check: CheckId) -> ActiveAuditConfig {
    ActiveAuditConfig {
        checks: vec![check],
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    }
}

fn audit_request(method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> AuditRequest {
    AuditRequest {
        method: method.to_string(),
        url: url.to_string(),
        headers: headers.iter().copied().collect(),
        body: body.as_bytes().to_vec(),
    }
}

fn holds(bytes: &[u8], needle: &str) -> bool {
    bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// Every file of the workspace directory but the one the secret values are meant to be in.
fn workspace_files(dir: &Path) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let mut files = Vec::new();
    let mut folders = vec![dir.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder)? {
            let path = entry?.path();
            if path.is_dir() {
                folders.push(path);
            } else if path.file_name().is_none_or(|n| n != SECRETS_FILE) {
                files.push((path.display().to_string(), std::fs::read(path)?));
            }
        }
    }
    Ok(files)
}

/// The requests as one text each, with the marks a run makes up replaced.
fn raws(lab: &Lab) -> Vec<String> {
    let addr = lab.addr.to_string();
    lab.seen().iter().map(|s| unmarked(&s.raw(&addr))).collect()
}

/// `x` and ten hex digits is a mark of this process: every one reads `MARK`.
fn unmarked(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let mark = c == 'x'
            && rest
                .get(1..11)
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
        if mark {
            out.push_str("MARK");
            rest = &rest[11..];
        } else {
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// No account: as today (14.1)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_crawl_without_an_account_sends_what_it_did_before() -> TestResult {
    let rig = Rig::new().await?;
    let lab = &rig.lab;
    lab.public(
        "/",
        HTML,
        r#"<a href="/a?n=1">a</a><a href="/logout">out</a>"#,
    );
    lab.public("/a", HTML, "a");
    lab.public("/logout", HTML, "bye");
    lab.public(
        "/robots.txt",
        "text/plain",
        "User-agent: *\nDisallow: /hidden\n",
    );

    rig.crawl_with(&["/"], CrawlConfig::default(), CrawlOptions::default())
        .await?;

    assert_eq!(raws(lab), CRAWL_WITHOUT_ACCOUNT);
    Ok(())
}

#[tokio::test]
async fn a_scan_without_an_account_sends_what_it_did_before() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.route("/echo", 200, "", Kind::Reflect);
    let request = audit_request(
        "GET",
        &rig.lab.url("/echo?q=1"),
        &[("Authorization", "Bearer CapturedAdminBearer31")],
        "",
    );

    rig.audit_with(&[request], &only(CheckId::XssReflected))
        .await;

    assert_eq!(raws(&rig.lab), SCAN_WITHOUT_ACCOUNT);
    Ok(())
}

const CRAWL_WITHOUT_ACCOUNT: &[&str] = &[
    "GET /robots.txt\naccept: */*\nuser-agent: Penta-Crawler/1.0",
    "GET /sitemap.xml\naccept: */*\nuser-agent: Penta-Crawler/1.0",
    "GET /\naccept: */*\nuser-agent: Penta-Crawler/1.0",
    "GET /a?n=1\naccept: */*\nuser-agent: Penta-Crawler/1.0",
    "GET /logout\naccept: */*\nuser-agent: Penta-Crawler/1.0",
];
const SCAN_WITHOUT_ACCOUNT: &[&str] = &[
    "GET /echo?q=1\nauthorization: Bearer CapturedAdminBearer31",
    "POST /login\ncontent-length: 50\ncontent-type: application/x-www-form-urlencoded\n\nuser=crawl-user&password=Kestrel7-Qm2-never-stored",
    "GET /me\ncookie: sid=LabSidValue1q8Zt",
    "GET /echo?q=1\nauthorization: Bearer CapturedAdminBearer31\ncookie: sid=LabSidValue1q8Zt",
    "GET /echo?q=1\nauthorization: Bearer CapturedAdminBearer31\ncookie: sid=LabSidValue1q8Zt",
    "GET /echo?q=1%3CMARKx%3E\nauthorization: Bearer CapturedAdminBearer31\ncookie: sid=LabSidValue1q8Zt",
    "GET /echo%3CMARKx%3E?q=1\nauthorization: Bearer CapturedAdminBearer31\ncookie: sid=LabSidValue1q8Zt",
    "GET /echo'%22-MARK-%22'?q=1\nauthorization: Bearer CapturedAdminBearer31\ncookie: sid=LabSidValue1q8Zt",
];

// ---------------------------------------------------------------------------------------------
// Which pages (14.3)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn every_fetch_of_a_crawl_goes_with_the_session() -> TestResult {
    let rig = Rig::new().await?;
    let lab = &rig.lab;
    lab.site(&["/a", "/b"]);
    lab.redirect("/moved", "/c");
    lab.page("/c", "c");
    lab.links("/a", &["/moved"]);
    lab.public(
        "/robots.txt",
        "text/plain",
        "User-agent: *\nDisallow: /hidden\n",
    );
    lab.public(
        "/sitemap.xml",
        "application/xml",
        &format!(
            "<urlset><url><loc>{}</loc></url></urlset>",
            lab.url("/mapped")
        ),
    );
    lab.page("/mapped", "mapped");

    let report = rig.crawl().await?;

    for path in [
        "/",
        "/a",
        "/b",
        "/moved",
        "/c",
        "/mapped",
        "/robots.txt",
        "/sitemap.xml",
    ] {
        let sent = lab.to(path);
        assert!(!sent.is_empty(), "{path} was not fetched");
        for seen in sent {
            assert_eq!(
                seen.sid().map(str::to_string),
                lab.issued().first().cloned(),
                "{path}: {seen:?}"
            );
        }
    }
    assert!(lab.asked().iter().all(|s| s.method == "GET"));
    assert_eq!(lab.logins(), 1);
    assert!(rig.found(&report, "/c") && rig.found(&report, "/mapped"));
    assert!(report.signed_out.is_none(), "{report:?}");
    Ok(())
}

#[tokio::test]
async fn a_sign_out_address_is_not_fetched_however_it_is_reached() -> TestResult {
    let rig = Rig::new().await?;
    let lab = &rig.lab;
    lab.links(
        "/",
        &[
            "/logout",
            "/account/sign-out",
            "/menu?action=logout",
            "/go",
            "/kept",
        ],
    );
    lab.page("/kept", "kept");
    lab.redirect("/go", "/logoff");
    lab.public(
        "/robots.txt",
        "text/plain",
        &format!("User-agent: *\nSitemap: {}\n", lab.url("/map.xml")),
    );
    lab.public(
        "/map.xml",
        "application/xml",
        &format!(
            "<urlset><url><loc>{}</loc></url></urlset>",
            lab.url("/signout")
        ),
    );
    for path in [
        "/logout",
        "/account/sign-out",
        "/menu",
        "/logoff",
        "/signout",
    ] {
        lab.page(path, "signed out");
    }

    let report = rig.crawl().await?;

    for path in [
        "/logout",
        "/account/sign-out",
        "/menu",
        "/logoff",
        "/signout",
    ] {
        assert_eq!(lab.to(path).len(), 0, "{path} was fetched");
        assert!(
            report
                .left_out
                .iter()
                .any(|l| l.url.contains(path) && l.why == LeftOutWhy::MaySignOutOrDelete),
            "{path} is not listed: {:?}",
            report.left_out
        );
    }
    assert_eq!(lab.to("/kept").len(), 1);
    assert_eq!(lab.logins(), 1);
    assert!(report.signed_out.is_none());
    Ok(())
}

#[tokio::test]
async fn a_sign_out_address_is_not_fetched_as_a_seed_or_as_the_sitemap() -> TestResult {
    let rig = Rig::new().await?;
    let lab = &rig.lab;
    lab.site(&["/a"]);
    lab.public(
        "/robots.txt",
        "text/plain",
        &format!("User-agent: *\nSitemap: {}\n", lab.url("/logout")),
    );
    lab.page("/logout", "signed out");

    let report = rig
        .crawl_with(
            &["/", "/signoff"],
            CrawlConfig::default(),
            rig.options(NAME),
        )
        .await?;

    assert_eq!(lab.to("/logout").len(), 0);
    assert_eq!(lab.to("/signoff").len(), 0);
    assert_eq!(lab.to("/a").len(), 1);
    for path in ["/logout", "/signoff"] {
        assert!(
            report
                .left_out
                .iter()
                .any(|l| l.url.contains(path) && l.why == LeftOutWhy::MaySignOutOrDelete),
            "{path}: {report:?}"
        );
    }
    assert!(report.signed_out.is_none());
    Ok(())
}

#[tokio::test]
async fn the_addresses_left_out_are_counted_and_a_hundred_listed() -> TestResult {
    let rig = Rig::new().await?;
    let mut links: Vec<String> = (0..130).map(|n| format!("/logout?n={n}")).collect();
    links.extend(["/logout?n=0".to_string(), "/logout?n=1".to_string()]);
    rig.lab.links("/", &links);

    let report = rig.crawl().await?;

    assert_eq!(rig.lab.to("/logout").len(), 0);
    assert_eq!(report.left_out.len(), 100);
    assert_eq!(report.left_out_count, 130);
    Ok(())
}

#[tokio::test]
async fn another_host_never_hears_from_a_crawl_as_the_account() -> TestResult {
    let mut rig = Rig::new().await?;
    let other = Lab::start().await?;
    for path in ["/linked", "/redirected", "/seeded"] {
        other.public(path, HTML, "elsewhere");
    }
    rig.allow(&other);
    rig.lab
        .links("/", &[other.url("/linked"), "/away".into(), "/kept".into()]);
    rig.lab.redirect("/away", &other.url("/redirected"));
    rig.lab.page("/kept", "kept");

    let seeds = [rig.lab.url("/"), other.url("/seeded")];
    let report = Crawler::with_options(
        rig.policy.clone(),
        CrawlConfig::default(),
        rig.options(NAME),
    )
    .crawl(seeds, &Upstream::direct())
    .await?;

    // Neither with the session nor without it, robots and sitemap included.
    assert!(other.seen().is_empty(), "{:?}", other.seen());
    assert_eq!(rig.lab.to("/kept").len(), 1);
    let elsewhere = other.addr.to_string();
    for path in ["/linked", "/redirected", "/seeded"] {
        assert!(
            report.left_out.iter().any(|l| {
                l.url.contains(&elsewhere)
                    && l.url.contains(path)
                    && l.why == LeftOutWhy::AnotherHost
            }),
            "{path}: {report:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn robots_rules_hold_for_a_crawl_as_the_account() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.site(&["/hidden", "/kept"]);
    rig.lab.public(
        "/robots.txt",
        "text/plain",
        "User-agent: *\nDisallow: /hidden\n",
    );

    let report = rig.crawl().await?;

    assert_eq!(rig.lab.to("/hidden").len(), 0);
    assert_eq!(rig.lab.to("/kept").len(), 1);
    assert_eq!(report.skipped_by_robots, 1);
    Ok(())
}

#[tokio::test]
async fn an_account_that_cannot_be_used_is_never_crawled_without_one() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.public("/", HTML, "<a href=\"/a\">a</a>");

    let report = rig
        .crawl_with(&["/"], CrawlConfig::default(), rig.options("nobody-knows"))
        .await?;

    assert!(rig.lab.seen().is_empty(), "{:?}", rig.lab.seen());
    let signed_out = report.signed_out.as_ref().ok_or("not signed out")?;
    assert_eq!(signed_out.account, "nobody-knows");
    assert!(!signed_out.why.is_empty());
    assert_eq!(report.pages_crawled, 0);
    Ok(())
}

#[tokio::test]
async fn a_stopped_crawl_as_the_account_sends_nothing() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.site(&["/a"]);
    let control = Arc::new(AttackControl::default());
    control.stop();

    rig.crawl_with(
        &["/"],
        CrawlConfig::default(),
        rig.options(NAME).with_control(control),
    )
    .await?;

    assert!(rig.lab.seen().is_empty(), "{:?}", rig.lab.seen());
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// What counts as a page (14.4)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_answer_from_a_dead_session_is_no_page() -> TestResult {
    let rig = Rig::new().await?;
    rig.warm().await?;
    rig.lab.site(&["/dies", "/after"]);
    rig.lab.page("/behind", "behind");
    rig.lab.ends_always("/dies");

    let report = rig.crawl().await?;

    assert_eq!(rig.lab.to("/behind").len(), 0);
    assert!(!rig.found(&report, "/dies"), "{report:?}");
    assert!(rig.found(&report, "/after"), "{report:?}");
    assert!(report.signed_out.is_none(), "{report:?}");
    assert!(rig.lab.logins() <= 3, "{}", rig.lab.logins());
    Ok(())
}

#[tokio::test]
async fn an_answer_nobody_can_judge_is_no_page_and_the_crawl_goes_on() -> TestResult {
    let rig = Rig::new().await?;
    rig.warm().await?;
    rig.lab.site(&["/unsure", "/after"]);
    rig.lab
        .route("/unsure", 401, "<a href=\"/behind\">behind</a>", Kind::Text);
    rig.lab.page("/behind", "behind");
    rig.lab.check_busy();

    let report = rig.crawl().await?;

    assert_eq!(rig.lab.to("/behind").len(), 0);
    assert!(!rig.found(&report, "/unsure"), "{report:?}");
    assert!(rig.found(&report, "/after"), "{report:?}");
    assert!(report.signed_out.is_none(), "{report:?}");
    assert_eq!(report.not_visited_count, 1, "{report:?}");
    assert!(
        report
            .not_visited
            .iter()
            .any(|n| n.url == rig.lab.url("/unsure") && !n.why.is_empty()),
        "{report:?}"
    );
    assert_eq!(rig.lab.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn a_page_the_account_may_not_see_is_recorded_and_ends_nothing() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.site(&["/forbidden", "/after"]);
    rig.lab.route("/forbidden", 403, "not for you", Kind::Text);

    let report = rig.crawl().await?;

    assert!(report.signed_out.is_none(), "{report:?}");
    assert!(rig.found(&report, "/after"));
    assert_eq!(rig.lab.logins(), 1);
    assert_eq!(rig.lab.to("/forbidden").len(), 1);
    let rows: Vec<_> = rig
        .rows()?
        .into_iter()
        .filter(|r| r.path == "/forbidden")
        .collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].status_code, 403);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Budget and the end of a run (14.5, 14.6)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn three_ended_sessions_are_signed_in_again_and_the_crawl_is_whole() -> TestResult {
    let rig = Rig::new().await?;
    rig.warm().await?;
    let pages = ["/p1", "/p2", "/p3", "/p4"];
    rig.lab.site(&pages);
    rig.lab.ends_once(&["/p1", "/p2", "/p3"]);

    let report = rig.crawl().await?;

    assert_eq!(rig.lab.logins(), 4);
    for (n, page) in pages.iter().enumerate() {
        assert!(rig.found(&report, page), "{page}: {report:?}");
        assert_eq!(rig.lab.to(page).len(), if n < 3 { 2 } else { 1 }, "{page}");
    }
    assert!(report.signed_out.is_none(), "{report:?}");
    Ok(())
}

#[tokio::test]
async fn a_crawl_that_starts_signed_out_survives_two_ended_sessions() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.site(&["/p1", "/p2", "/p3"]);
    rig.lab.ends_once(&["/p1", "/p2"]);

    let report = rig.crawl().await?;

    assert_eq!(rig.lab.logins(), 3);
    assert!(report.signed_out.is_none(), "{report:?}");
    assert!(rig.found(&report, "/p3"));
    Ok(())
}

#[tokio::test]
async fn a_fourth_ended_session_stops_the_crawl() -> TestResult {
    let rig = Rig::new().await?;
    rig.warm().await?;
    rig.lab.site(&["/p1", "/p2", "/p3", "/p4", "/p5"]);
    rig.lab.ends_once(&["/p1", "/p2", "/p3", "/p4"]);

    let report = rig.crawl().await?;

    assert_eq!(rig.lab.logins(), 4);
    assert_eq!(rig.lab.to("/p4").len(), 1);
    assert_eq!(rig.lab.to("/p5").len(), 0);
    let signed_out = report.signed_out.as_ref().ok_or("not signed out")?;
    assert_eq!(signed_out.account, NAME);
    assert!(!signed_out.why.is_empty());
    for page in ["/p4", "/p5"] {
        assert!(
            report
                .not_visited
                .iter()
                .any(|n| n.url == rig.lab.url(page) && !n.why.is_empty()),
            "{page}: {report:?}"
        );
    }
    assert_eq!(report.not_visited_count, 2, "{report:?}");
    // What was read before stays.
    assert!(rig.found(&report, "/p1") && rig.found(&report, "/p3"));
    assert!(!rig.found(&report, "/p4"));
    Ok(())
}

#[tokio::test]
async fn a_wrong_password_ends_the_crawl_with_nothing_fetched() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.public("/", HTML, "<a href=\"/a\">a</a>");
    rig.lab.change_password();

    let report = rig.crawl().await?;

    assert!((1..=3).contains(&rig.lab.logins()), "{}", rig.lab.logins());
    assert!(rig.lab.asked().is_empty(), "{:?}", rig.lab.asked());
    let signed_out = report.signed_out.as_ref().ok_or("not signed out")?;
    assert_eq!(signed_out.account, NAME);
    assert!(
        report
            .not_visited
            .iter()
            .any(|n| n.url == rig.lab.url("/") && !n.why.is_empty()),
        "{report:?}"
    );
    assert_eq!(report.pages_crawled, 0);
    Ok(())
}

#[tokio::test]
async fn nothing_is_sent_once_signing_in_again_fails() -> TestResult {
    let rig = Rig::new().await?;
    rig.warm().await?;
    rig.lab.site(&["/a", "/b", "/c"]);
    // Public, so a fetch without the account would be answered.
    rig.lab.public("/c", HTML, "c");
    rig.lab.ends_once(&["/b"]);
    rig.lab.change_password();

    let report = rig.crawl().await?;

    assert_eq!(rig.lab.to("/c").len(), 0);
    let last = rig.lab.seen().pop().ok_or("nothing seen")?;
    assert_eq!((last.method.as_str(), last.path()), ("POST", "/login"));
    assert_eq!(rig.lab.logins(), 2);
    assert!(report.signed_out.is_some(), "{report:?}");
    assert!(rig.found(&report, "/a"), "{report:?}");
    Ok(())
}

#[tokio::test]
async fn the_addresses_not_visited_are_counted_and_a_hundred_listed() -> TestResult {
    let rig = Rig::new().await?;
    rig.warm().await?;
    let pages: Vec<String> = (0..130).map(|n| format!("/p{n}")).collect();
    let pages: Vec<&str> = pages.iter().map(String::as_str).collect();
    rig.lab.site(&pages);
    rig.lab.ends_once(&["/p0"]);
    rig.lab.change_password();
    let config = CrawlConfig {
        max_pages: 200,
        ..CrawlConfig::default()
    };

    let report = rig.crawl_with(&["/"], config, rig.options(NAME)).await?;

    assert!(report.signed_out.is_some(), "{report:?}");
    assert_eq!(report.not_visited.len(), 100);
    assert_eq!(report.not_visited_count, 130);
    Ok(())
}

#[tokio::test]
async fn a_crawl_and_the_audit_after_it_share_one_limit_of_sign_ins() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.site(&["/p1"]);
    for path in ["/a1", "/a2", "/a3"] {
        rig.lab.route(path, 200, "", Kind::Reflect);
    }
    rig.lab.ends_once(&["/p1", "/a1", "/a2"]);
    let budget = Arc::new(LoginBudget::default());
    let mut account = rig.account(NAME);
    account.budget = Arc::clone(&budget);
    let options = CrawlOptions {
        account: Some(account),
        ..CrawlOptions::default()
    };

    let crawled = rig
        .crawl_with(&["/"], CrawlConfig::default(), options)
        .await?;
    assert!(crawled.signed_out.is_none(), "{crawled:?}");
    assert_eq!(rig.lab.logins(), 2);

    let cfg = ActiveAuditConfig {
        account: Some(AuditAccount {
            name: NAME.to_string(),
            budget,
        }),
        ..only(CheckId::XssReflected)
    };
    let requests = [rig.get("/a1?q=1"), rig.get("/a2?q=1"), rig.get("/a3?q=1")];
    let report = rig.audit_with(&requests, &cfg).await;

    assert_eq!(rig.lab.logins(), 3);
    assert_eq!(rig.lab.to("/a2").len(), 1);
    assert_eq!(rig.lab.to("/a3").len(), 0);
    let last = rig.lab.asked().pop().ok_or("nothing asked")?;
    assert_eq!(last.path(), "/a2", "{last:?}");
    assert!(report.untested.count(UntestedReason::SignInFailed) > 0);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The scan (14.7)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_scan_as_the_account_puts_its_session_and_nobody_elses_on_every_probe() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.route("/echo", 200, "", Kind::Reflect);
    let request = audit_request(
        "GET",
        &rig.lab.url("/echo?q=1"),
        &[
            ("Authorization", &format!("Bearer {CAPTURED_BEARER}")),
            ("Cookie", &format!("sid={CAPTURED_SID}; theme=dark")),
        ],
        "",
    );

    rig.audit(&[request], CheckId::XssReflected).await;

    let sent = rig.lab.to("/echo");
    assert!(sent.len() >= 3, "{sent:?}");
    let issued = rig.lab.issued();
    for seen in &sent {
        assert_eq!(seen.authorization, "", "{seen:?}");
        let sid = seen.sid().unwrap_or_default();
        // The session cookie as an input holds the probe's value, the rest the account's.
        assert!(
            issued.iter().any(|v| v == sid) || sid != CAPTURED_SID,
            "{seen:?}"
        );
    }
    let probed = |sid: &str| !issued.iter().any(|v| v == sid);
    assert!(
        sent.iter().any(|s| s.sid().is_some_and(probed)),
        "the session cookie was not tested: {sent:?}"
    );
    assert!(
        sent.iter()
            .any(|s| s.target.contains("%3C") && s.sid().is_some_and(|sid| !probed(sid))),
        "no probe of q went with the session: {sent:?}"
    );
    assert_eq!(rig.lab.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn a_finding_says_whose_it_is_and_a_retest_can_sign_in_as_them() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.route("/echo", 200, "", Kind::Reflect);

    let report = rig
        .audit(&[rig.get("/echo?q=1")], CheckId::XssReflected)
        .await;

    let issue = report.issues.first().ok_or("nothing found")?;
    let findings = rig.store.list_findings()?;
    assert!(!findings.is_empty());
    for finding in &findings {
        assert!(finding.summary.contains(NAME), "{}", finding.summary);
    }
    for exchange in &issue.exchanges {
        let row = rig
            .store
            .get_traffic_by_id(exchange.traffic_id)?
            .ok_or("proof row is gone")?;
        let headers = HeaderList::from_json(&row.request_headers_json)?;
        let url = Url::parse(&rig.lab.url(&row.path))?;
        let (account, _) =
            recorded_account(&rig.store, &url, &headers)?.ok_or("no account on the row")?;
        assert_eq!(account.name(), NAME);
    }
    Ok(())
}

#[tokio::test]
async fn an_unsafe_request_is_never_sent_as_the_account_and_is_listed_as_such() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.route("/echo", 200, "", Kind::Reflect);
    let requests = [
        rig.get("/logout?q=1"),
        audit_request("DELETE", &rig.lab.url("/items/1?q=1"), &[], ""),
        audit_request(
            "POST",
            &rig.lab.url("/items"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            "q=1&_method=delete",
        ),
        rig.get("/echo?q=1"),
    ];

    let report = rig.audit(&requests, CheckId::XssReflected).await;

    for seen in rig.lab.asked() {
        assert!(
            seen.method == "GET" && seen.path().starts_with("/echo"),
            "{seen:?}"
        );
    }
    assert!(!rig.lab.to("/echo").is_empty());
    assert!(
        report.untested.count(UntestedReason::UnsafeAsAccount) >= 3,
        "{:?}",
        report.untested
    );
    Ok(())
}

/// Moved out of sight of the name check, `action=delete` must not go out either.
#[tokio::test]
async fn a_moved_parameter_does_not_carry_an_unsafe_action_past_the_account_check() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.route("/echo", 200, "", Kind::Reflect);
    let cfg = ActiveAuditConfig {
        account: rig.audit_account(NAME),
        relocations: vec![
            RelocationPlace::Query,
            RelocationPlace::Form,
            RelocationPlace::Json,
            RelocationPlace::Header("X-Term".into()),
        ],
        ..only(CheckId::XssReflected)
    };
    let requests = [rig.get("/items?action=delete"), rig.get("/echo?q=1")];

    let report = rig.audit_with(&requests, &cfg).await;

    assert_eq!(rig.lab.to("/items").len(), 0, "{:?}", rig.lab.to("/items"));
    let echoed = rig.lab.to("/echo");
    let moved: Vec<_> = echoed
        .iter()
        .filter(|s| s.headers.iter().any(|(name, _)| name == "x-term"))
        .collect();
    assert!(!moved.is_empty(), "{echoed:?}");
    assert!(moved.iter().all(|s| s.method == "GET"), "{moved:?}");
    assert!(report.untested.count(UntestedReason::UnsafeAsAccount) >= 1);
    Ok(())
}

#[tokio::test]
async fn the_scanners_own_visitor_stays_without_a_session() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.set(
        "/cached",
        Route {
            status: 200,
            headers: vec![("content-type".into(), HTML.into())],
            body: String::new(),
            public: true,
            kind: Kind::Cached,
        },
    );

    let report = rig
        .audit(&[rig.get("/cached")], CheckId::CachePoisoning)
        .await;

    let sent = rig.lab.to("/cached");
    let visitors: Vec<_> = sent
        .iter()
        .filter(|s| s.cookie.is_empty() && s.authorization.is_empty())
        .collect();
    assert_eq!(visitors.len(), 1, "{sent:?}");
    assert!(
        !visitors[0]
            .headers
            .iter()
            .any(|(n, _)| n == "x-forwarded-host"),
        "{visitors:?}"
    );
    assert_eq!(report.issues.len(), 1, "{report:?}");
    Ok(())
}

#[tokio::test]
async fn a_probe_whose_session_died_is_not_a_finding() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.route("/dead", 200, "item", Kind::DiesOnProbe);

    let report = rig
        .audit(&[rig.get("/dead?q=1")], CheckId::XssReflected)
        .await;

    assert!(rig.lab.to("/dead").iter().any(|s| s.target.contains("%3C")));
    assert!(report.issues.is_empty(), "{report:?}");
    assert!(rig.store.list_findings()?.is_empty());
    assert!(report.untested.is_incomplete(), "{report:?}");
    Ok(())
}

#[tokio::test]
async fn a_probe_that_was_sent_twice_gives_no_time_verdict() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.route("/slow", 200, "item", Kind::SlowOnce);
    let cfg = ActiveAuditConfig {
        account: rig.audit_account(NAME),
        time_delay_secs: 2,
        ..only(CheckId::SqlTime)
    };

    let report = rig.audit_with(&[rig.get("/slow?id=1")], &cfg).await;

    let first: Vec<_> = rig
        .lab
        .to("/slow")
        .into_iter()
        .filter(|s| {
            s.target
                .split_once('?')
                .is_some_and(|(_, q)| first_value(q).contains("' AND SLEEP(2)"))
        })
        .collect();
    assert!(first.len() >= 2, "it was not sent again: {first:?}");
    assert!(report.issues.is_empty(), "{report:?}");
    Ok(())
}

#[tokio::test]
async fn a_create_the_server_answers_by_ending_the_session_is_not_sent_again() -> TestResult {
    let rig = Rig::new().await?;
    rig.warm().await?;
    rig.lab.route("/create", 200, "made", Kind::CreateThenEnd);
    let request = audit_request(
        "POST",
        &rig.lab.url("/create"),
        &[("Content-Type", "application/x-www-form-urlencoded")],
        "title=one",
    );

    rig.audit(&[request], CheckId::XssReflected).await;

    let as_captured = rig
        .lab
        .to("/create")
        .into_iter()
        .filter(|s| s.body == "title=one")
        .count();
    // The baseline is two sends at most; a resend after signing in would be one more.
    assert!((1..=2).contains(&as_captured), "{as_captured}");
    Ok(())
}

#[tokio::test]
async fn a_scan_signs_in_three_times_and_then_sends_nothing() -> TestResult {
    let rig = Rig::new().await?;
    rig.warm().await?;
    let paths = ["/d1", "/d2", "/d3", "/d4", "/d5"];
    let requests: Vec<_> = paths
        .iter()
        .map(|path| {
            rig.lab.route(path, 200, "item", Kind::DiesOnProbe);
            rig.get(&format!("{path}?q=1"))
        })
        .collect();

    let report = rig.audit(&requests, CheckId::XssReflected).await;

    assert_eq!(rig.lab.logins(), 4);
    assert_eq!(rig.lab.to("/d5").len(), 0);
    assert!(report.issues.is_empty(), "{report:?}");
    assert!(report.untested.count(UntestedReason::SignInFailed) > 0);
    Ok(())
}

#[tokio::test]
async fn a_scan_with_a_wrong_password_sends_no_request_at_all() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.public("/open", HTML, "open");
    rig.lab.change_password();

    let report = rig
        .audit(
            &[rig.get("/open?q=1"), rig.get("/open?r=1")],
            CheckId::XssReflected,
        )
        .await;

    assert!((1..=3).contains(&rig.lab.logins()), "{}", rig.lab.logins());
    assert!(rig.lab.asked().is_empty(), "{:?}", rig.lab.asked());
    assert!(report.untested.count(UntestedReason::SignInFailed) > 0);
    assert!(report.untested.is_incomplete());
    Ok(())
}

#[tokio::test]
async fn a_scan_as_an_account_that_cannot_be_used_sends_nothing() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.public("/open", HTML, "open");
    let cfg = ActiveAuditConfig {
        account: rig.audit_account("nobody-knows"),
        ..only(CheckId::XssReflected)
    };

    let report = rig.audit_with(&[rig.get("/open?q=1")], &cfg).await;

    assert!(rig.lab.seen().is_empty(), "{:?}", rig.lab.seen());
    assert!(report.untested.is_incomplete(), "{report:?}");
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// What is kept (14.9)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_crawl_keeps_one_history_row_a_send_and_one_log_entry_a_page() -> TestResult {
    let rig = Rig::new().await?;
    rig.lab.site(&["/a", "/b"]);
    let logger = Arc::new(Mutex::new(SuiteLogger::new(100)));
    let site_map = Arc::new(Mutex::new(SiteMapTree::new()));
    let options = rig
        .options(NAME)
        .with_suite_logger(Arc::clone(&logger))
        .with_site_map(Arc::clone(&site_map));

    rig.crawl_with(&["/"], CrawlConfig::default(), options)
        .await?;

    let rows = rig.rows()?;
    let logger = logger.lock().unwrap_or_else(PoisonError::into_inner);
    for path in ["/", "/a", "/b", "/robots.txt", "/sitemap.xml"] {
        assert_eq!(rig.lab.to(path).len(), 1, "{path}");
        let kept: Vec<_> = rows.iter().filter(|r| r.path == path).collect();
        assert_eq!(kept.len(), 1, "{path}: {kept:?}");
        assert_eq!(kept[0].tool, TrafficTool::Crawler, "{path}");
        let logged: Vec<_> = logger
            .entries_newest_first()
            .into_iter()
            .filter(|e| e.path == path)
            .collect();
        assert_eq!(logged.len(), 1, "{path}: {logged:?}");
        assert_eq!(logged[0].tool, ToolSource::Crawler);
    }
    let site_map = format!(
        "{:?}",
        site_map.lock().unwrap_or_else(PoisonError::into_inner)
    );
    assert!(site_map.contains("\"a\""), "{site_map}");
    Ok(())
}

#[tokio::test]
async fn no_password_or_session_value_is_kept_by_a_crawl_or_a_scan() -> TestResult {
    let rig = Rig::new().await?;
    let mut events = rig.bus.subscribe();
    rig.lab.site(&["/rotate", "/who", "/again"]);
    rig.lab.route("/rotate", 200, "rotated", Kind::Rotate);
    rig.lab.route("/who", 200, "", Kind::WhoAmI);
    rig.lab.route("/echo", 200, "", Kind::Reflect);
    rig.lab.ends_once(&["/again"]);
    let logger = Arc::new(Mutex::new(SuiteLogger::new(100)));
    let site_map = Arc::new(Mutex::new(SiteMapTree::new()));
    let options = rig
        .options(NAME)
        .with_suite_logger(Arc::clone(&logger))
        .with_site_map(Arc::clone(&site_map));

    let crawled = rig
        .crawl_with(&["/"], CrawlConfig::default(), options)
        .await?;
    rig.lab.end_sessions();
    let audited = rig
        .audit(&[rig.get("/echo?q=1")], CheckId::XssReflected)
        .await;

    let mut secrets = rig.lab.issued();
    secrets.push(PASSWORD.to_string());
    assert!(secrets.len() >= 5, "{secrets:?}");
    assert!(!audited.issues.is_empty(), "{audited:?}");
    let mut published = Vec::new();
    while let Ok(event) = events.try_recv() {
        published.push(event);
    }
    let mut kept = workspace_files(rig.dir.path())?;
    kept.push(("events".into(), serde_json::to_vec(&published)?));
    kept.push(("crawl report".into(), serde_json::to_vec(&crawled)?));
    kept.push(("audit report".into(), serde_json::to_vec(&audited)?));
    kept.push((
        "suite log".into(),
        format!(
            "{:?}",
            logger.lock().unwrap_or_else(PoisonError::into_inner)
        )
        .into_bytes(),
    ));
    kept.push((
        "site map".into(),
        format!(
            "{:?}",
            site_map.lock().unwrap_or_else(PoisonError::into_inner)
        )
        .into_bytes(),
    ));
    for (name, bytes) in &kept {
        for secret in &secrets {
            assert!(!holds(bytes, secret), "{secret} left in {name}");
        }
    }
    Ok(())
}
