//! Stay signed in, the cases a first review found: ways to lock an account, dead answers read
//! as clean, trust, and what a login step is not given.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use domain::{HeaderList, WorkspaceStore};
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use protect::{AccessBundle, AgentVaultBroker};
use proxy::active::{ActiveAuditConfig, AuditRequest, run_active_audit, test_custom_check};
use proxy::authz::{AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzSessions, check_authorization};
use proxy::discovery::{DiscoveryConfig, run_content_discovery};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::jwt_attack::run_jwt_attack;
use proxy::param_miner::{ParamMinerConfig, resume_param_miner, run_param_miner};
use proxy::scan_report::UntestedReason;
use proxy::session_rules::{SessionRule, load_session_rules, save_session_rules};
use proxy::suite::ToolSource;
use proxy::templates::{parse_yaml_template, sample_active_template_yaml};
use proxy::wordlists::WordSource;
use proxy::{
    AccountSend, Caller, HookHttpRequest, HookHttpResponse, LoginContext, LoginState, LoginUse,
    Proof, ProxyPipelineControls, ReplayError, ReplayOptions, ReplayRequest, ReplayResponse,
    RequestResponseHook, SessionRegistry, SignInMode, SignInWhy, Standing, account_login,
    account_state, confirm_standing, login_state, replay_with_options, seal_stored_logins, send_as,
    test_login,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PASSWORD: &str = "Right-Horse-7781";

#[derive(Default)]
struct State {
    /// How often a password reached the server.
    passwords: usize,
    live: HashSet<String>,
    issued: usize,
    /// A wrong password is answered 200 with an error page and a cookie.
    error_page: bool,
    wrong: bool,
    /// The check page answers 503.
    page_down: bool,
    /// The check page answers 503 to a live session only, or to a request without one only.
    page_down_signed_in: bool,
    page_down_anonymous: bool,
    /// A live session is answered 429, except on the check page.
    api_busy: bool,
    /// The login sets a second cookie beside the session's.
    second_cookie: bool,
    /// The login answers with a redirect that carries a token.
    token_in_location: bool,
    seen: Vec<String>,
}

#[derive(Clone, Default)]
struct Server(Arc<Mutex<State>>);

impl Server {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn passwords(&self) -> usize {
        self.state().passwords
    }

    fn seen(&self, start: &str) -> Vec<String> {
        let state = self.state();
        state
            .seen
            .iter()
            .filter(|raw| raw.starts_with(start))
            .cloned()
            .collect()
    }

    /// One more address that serves this server.
    async fn listen(&self) -> std::io::Result<SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = self.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let server = server.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 16 * 1024];
                    let read = sock.read(&mut buf).await.unwrap_or(0);
                    let raw = String::from_utf8_lossy(&buf[..read]).into_owned();
                    let answer = server.answer(&raw);
                    let _ = sock.write_all(answer.as_bytes()).await;
                });
            }
        });
        Ok(addr)
    }

    fn answer(&self, raw: &str) -> String {
        let mut state = self.state();
        state.seen.push(raw.to_string());
        let mut words = raw.split_whitespace();
        let method = words.next().unwrap_or_default();
        let path = words.next().unwrap_or_default();
        let signed_in = raw
            .split("sid=")
            .nth(1)
            .and_then(|rest| rest.split([';', '\r']).next())
            .is_some_and(|sid| state.live.contains(sid));
        let (status, extra, body) = match (method, path) {
            ("POST", "/login") => {
                state.passwords += 1;
                if state.wrong && state.error_page {
                    (
                        "200 OK",
                        "Set-Cookie: sid=junk; Path=/\r\n".to_string(),
                        "no",
                    )
                } else if state.wrong {
                    ("401 Unauthorized", String::new(), "no")
                } else {
                    state.issued += 1;
                    let sid = format!("sid{}", state.issued);
                    state.live.insert(sid.clone());
                    let mut cookie = format!("Set-Cookie: sid={sid}; Path=/\r\n");
                    if state.second_cookie {
                        cookie.push_str("Set-Cookie: lb=1; Path=/\r\n");
                    }
                    if state.token_in_location {
                        (
                            "302 Found",
                            format!("{cookie}Location: /home?access_token=LocToken55120\r\n"),
                            "",
                        )
                    } else {
                        ("200 OK", cookie, "ok")
                    }
                }
            }
            ("GET", path) if path.starts_with("/login") => {
                state.passwords += 1;
                ("401 Unauthorized", String::new(), "no")
            }
            (_, "/public") => ("200 OK", String::new(), "welcome"),
            // Refuses this account, however good its session.
            _ if path.starts_with("/forbidden") => {
                ("401 Unauthorized", String::new(), "not for you")
            }
            (_, "/me")
                if state.page_down
                    || (signed_in && state.page_down_signed_in)
                    || (!signed_in && state.page_down_anonymous) =>
            {
                ("503 Service Unavailable", String::new(), "down")
            }
            _ if signed_in && state.api_busy && path == "/api" => {
                ("429 Too Many Requests", String::new(), "slow down")
            }
            _ if signed_in && path == "/me" => ("200 OK", String::new(), "signed in"),
            _ if signed_in && path.contains("debug=") => {
                ("500 Internal Server Error", String::new(), "trace")
            }
            _ if signed_in => ("200 OK", String::new(), "items"),
            ("POST", _) => ("302 Found", "Location: /login\r\n".to_string(), ""),
            _ => ("401 Unauthorized", String::new(), "no session"),
        };
        format!(
            "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }
}

struct Rig {
    server: Server,
    addr: SocketAddr,
    policy: ScopePolicy,
    store: WorkspaceStore,
    registry: SessionRegistry,
}

impl Rig {
    /// Alice's login, its password in a field no list of secret names knows.
    async fn new(page: bool, hosts: bool) -> Result<Self, Box<dyn std::error::Error>> {
        let server = Server::default();
        let addr = server.listen().await?;
        let rig = Self {
            server,
            addr,
            policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
            store: WorkspaceStore::open_in_memory()?,
            registry: SessionRegistry::new(),
        };
        save_session_rules(&rig.store, &[rule(addr, page, hosts)?])?;
        Ok(rig)
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn options<'a>(&'a self, login: LoginUse<'a>) -> ReplayOptions<'a> {
        ReplayOptions {
            sessions: Some(&self.registry),
            login,
            tool_source: ToolSource::Scanner,
            ..ReplayOptions::default()
        }
    }

    async fn send(
        &self,
        method: &str,
        url: String,
        options: ReplayOptions<'_>,
    ) -> Result<ReplayResponse, ReplayError> {
        let request = ReplayRequest {
            method: method.to_string(),
            url,
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        replay_with_options(&request, &self.policy, &self.store, options).await
    }

    async fn as_alice(&self, path: &str) -> Result<ReplayResponse, ReplayError> {
        let options = self.options(LoginUse::Account("alice"));
        self.send("GET", self.url(path), options).await
    }

    fn failures(&self) -> Result<u32, Box<dyn std::error::Error>> {
        Ok(self
            .store
            .login_record("account:alice", 0, 10)?
            .failures_in_a_row)
    }

    fn context(&self) -> LoginContext<'_> {
        LoginContext {
            policy: &self.policy,
            store: &self.store,
            blobs: None,
            bus: None,
            vault_broker: None,
        }
    }
}

fn rule(addr: SocketAddr, page: bool, hosts: bool) -> Result<SessionRule, serde_json::Error> {
    let page: Value = if page {
        json!({"url": format!("http://{addr}/me"), "holds": "signed in"})
    } else {
        Value::Null
    };
    let hosts: Vec<String> = if hosts {
        vec![format!("http://{addr}")]
    } else {
        Vec::new()
    };
    serde_json::from_value(json!({
        "id": "r-review",
        "name": "Review",
        "enabled": true,
        "tools": ["scanner", "intruder", "repeater", "sequencer"],
        "url_scope": "",
        "actions": [{
            "kind": "login_macro",
            "steps": [{
                "method": "POST",
                "url": format!("http://{addr}/login"),
                "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
                "body": format!("user=alice&kennwort={PASSWORD}"),
                "extractor": {"kind": "set_cookie_only"}
            }],
            "check": {"invalid_statuses": [401], "invalid_body_regex": "",
                      "sign_in_redirect": true, "page": page},
            // A login with no hosts may name no account.
            "account": (!hosts.is_empty()).then_some("alice"),
            "hosts": hosts,
            "max_per_hour": 10
        }]
    }))
}

#[tokio::test]
async fn posts_sent_to_the_login_page_do_not_each_sign_in() -> TestResult {
    let mut rig = Rig::new(false, true).await?;
    rig.server.state().wrong = true;
    rig.server.state().error_page = true;
    // A POST is not sent again, so with no check page nothing could show its login failed:
    // none is made. The counts are exact, and a second process adds only what is counted.
    for (method, passwords) in [
        ("POST", 0),
        ("POST", 0),
        ("GET", 2),
        ("GET", 3),
        ("POST", 3),
    ] {
        rig.registry = SessionRegistry::new();
        for n in 0..6 {
            let options = rig.options(LoginUse::Rules);
            let url = rig.url(&format!("/api/create/{n}"));
            let _ = rig.send(method, url, options).await;
        }
        assert_eq!(rig.server.passwords(), passwords, "{method}");
    }
    assert_eq!(rig.failures()?, 3);
    Ok(())
}

#[tokio::test]
async fn a_login_left_unproven_by_a_passing_page_is_counted_before_the_next() -> TestResult {
    let mut rig = Rig::new(false, true).await?;
    rig.server.state().wrong = true;
    rig.server.state().error_page = true;
    rig.as_alice("/public").await?;
    for n in 0..6 {
        let _ = rig.as_alice(&format!("/api/{n}")).await;
    }
    rig.registry = SessionRegistry::new();
    for n in 0..6 {
        let _ = rig.as_alice(&format!("/api/{n}")).await;
    }
    assert_eq!((rig.server.passwords(), rig.failures()?), (3, 3));
    Ok(())
}

#[tokio::test]
async fn a_get_login_with_its_password_in_the_query_stops_after_three() -> TestResult {
    let rig = Rig::new(true, true).await?;
    rig.server.state().wrong = true;
    let mut rules = load_session_rules(&rig.store)?;
    let mut json = serde_json::to_value(rules.remove(0))?;
    let step = &mut json["actions"][0]["steps"][0];
    step["method"] = "GET".into();
    step["url"] = rig.url("/login?p=Right-Horse-7781").into();
    step["body"] = "".into();
    save_session_rules(&rig.store, &[serde_json::from_value(json)?])?;
    for _ in 0..6 {
        assert!(rig.as_alice("/api").await.is_err());
    }
    assert_eq!(rig.server.passwords(), 3);
    Ok(())
}

/// The Repeater's own send of a request carrying `cookie`, typed by the person when not empty.
async fn repeat(rig: &Rig, cookie: &str) -> Result<ReplayResponse, ReplayError> {
    let request = ReplayRequest {
        method: "GET".into(),
        url: rig.url("/api"),
        headers: HeaderList::from_iter((!cookie.is_empty()).then_some(("Cookie", cookie))),
        body: Vec::new(),
    };
    let options = ReplayOptions {
        tool_source: ToolSource::Repeater,
        keep_typed: true,
        ..rig.options(LoginUse::Rules)
    };
    replay_with_options(&request, &rig.policy, &rig.store, options).await
}

#[tokio::test]
async fn a_cookie_a_rule_adds_is_not_taken_for_a_typed_one() -> TestResult {
    let rig = Rig::new(true, true).await?;
    rig.as_alice("/api").await?;
    let mut rules = load_session_rules(&rig.store)?;
    rules.push(serde_json::from_value(json!({
        "id": "r-old", "name": "Old cookie", "enabled": true, "tools": ["repeater"],
        "url_scope": "",
        "actions": [{"kind": "set_header", "name": "Cookie", "value": "sid=left-over"}]
    }))?);
    save_session_rules(&rig.store, &rules)?;
    rig.server.state().live.clear();

    let answer = repeat(&rig, "").await?;

    assert_eq!(answer.status_code, 200);
    assert_eq!(rig.server.passwords(), 2);
    Ok(())
}

#[tokio::test]
async fn a_send_that_keeps_one_typed_cookie_is_not_counted_against_the_login() -> TestResult {
    let rig = Rig::new(false, true).await?;
    rig.server.state().second_cookie = true;

    // Signed in for the refusal and sent again with the typed `sid` kept beside the new `lb`.
    let answer = repeat(&rig, "sid=captured").await?;

    assert_eq!(answer.status_code, 401);
    assert_eq!((rig.server.passwords(), rig.failures()?), (1, 0));
    // Another typed send does not replace a session nothing has proven.
    repeat(&rig, "sid=other").await?;
    assert_eq!(rig.server.passwords(), 1);
    Ok(())
}

#[tokio::test]
async fn a_session_nothing_has_shown_to_work_is_not_called_proven() -> TestResult {
    let rig = Rig::new(false, true).await?;
    test_login(&rig.context(), &rig.registry, "r-review").await;
    let rules = load_session_rules(&rig.store)?;
    let rule = rules.first().ok_or("no rule")?;
    let state = || login_state(&rig.store, &rig.registry, rule);
    assert!(
        matches!(state(), LoginState::SignedIn { proven: false, .. }),
        "{:?}",
        state()
    );
    // The session ends, and the request sent again under the new one passes.
    rig.server.state().live.clear();
    rig.as_alice("/api").await?;
    assert!(
        matches!(state(), LoginState::SignedIn { proven: true, .. }),
        "{:?}",
        state()
    );
    Ok(())
}

#[tokio::test]
async fn ten_requests_at_once_send_no_fourth_password() -> TestResult {
    let rig = Rig::new(false, true).await?;
    rig.server.state().wrong = true;
    rig.server.state().error_page = true;
    let paths: Vec<String> = (0..10).map(|n| format!("/api/{n}")).collect();
    let _ = futures_util::future::join_all(paths.iter().map(|path| rig.as_alice(path))).await;
    assert!(rig.server.passwords() <= 3, "{}", rig.server.passwords());
    Ok(())
}

#[tokio::test]
async fn test_login_without_a_page_proves_nothing_and_ends_no_stop() -> TestResult {
    let rig = Rig::new(false, true).await?;
    rig.server.state().wrong = true;
    rig.server.state().error_page = true;
    for _ in 0..3 {
        rig.store.count_failed_login("account:alice", 1)?;
    }
    for _ in 0..2 {
        let report = test_login(&rig.context(), &rig.registry, "r-review").await;
        assert_eq!(report.outcome, Ok(Proof::NotProven));
    }
    let rules = load_session_rules(&rig.store)?;
    let rule = rules.first().ok_or("no rule")?;
    assert_eq!(
        login_state(&rig.store, &rig.registry, rule),
        LoginState::Stopped
    );
    assert_eq!(rig.failures()?, 3);
    Ok(())
}

#[tokio::test]
async fn a_public_page_fetched_first_is_not_taken_for_the_check() -> TestResult {
    let rig = Rig::new(false, true).await?;
    rig.as_alice("/public").await?;
    rig.as_alice("/api").await?;
    rig.server.state().live.clear();

    let answer = rig.as_alice("/api").await?;

    assert_eq!(answer.status_code, 200);
    assert_eq!(rig.server.passwords(), 2);
    Ok(())
}

#[tokio::test]
async fn a_first_send_that_passes_proves_nothing() -> TestResult {
    let rig = Rig::new(false, true).await?;
    rig.store.count_failed_login("account:alice", 1)?;
    rig.store.count_failed_login("account:alice", 1)?;
    rig.as_alice("/public").await?;
    assert_eq!(rig.failures()?, 2);
    Ok(())
}

#[tokio::test]
async fn only_the_repeaters_own_send_keeps_a_captured_cookie() -> TestResult {
    let rig = Rig::new(true, true).await?;
    rig.as_alice("/api").await?;
    let captured = ReplayRequest {
        method: "GET".into(),
        url: rig.url("/api"),
        headers: HeaderList::from_iter([("Cookie", "sid=captured")]),
        body: Vec::new(),
    };
    // A retest, a custom tool or `penta-cli replay`: the default source, and nothing was typed.
    let options = ReplayOptions {
        tool_source: ToolSource::Repeater,
        ..rig.options(LoginUse::Rules)
    };
    let answer = replay_with_options(&captured, &rig.policy, &rig.store, options).await?;
    assert_eq!(answer.status_code, 200);

    let options = ReplayOptions {
        tool_source: ToolSource::Repeater,
        keep_typed: true,
        ..rig.options(LoginUse::Rules)
    };
    let answer = replay_with_options(&captured, &rig.policy, &rig.store, options).await?;
    assert_eq!(answer.status_code, 401);
    assert_eq!(rig.server.passwords(), 1);
    assert_eq!(rig.failures()?, 0);
    Ok(())
}

#[tokio::test]
async fn a_token_in_a_redirects_address_is_not_recorded() -> TestResult {
    let rig = Rig::new(false, true).await?;
    rig.server.state().token_in_location = true;
    test_login(&rig.context(), &rig.registry, "r-review").await;

    let rows = rig.store.list_traffic(5)?;
    let login = rows.iter().find(|r| r.path == "/login").ok_or("no row")?;
    assert!(login.response_headers_json.contains("access_token="));
    assert!(
        !login.response_headers_json.contains("LocToken55120"),
        "{}",
        login.response_headers_json
    );
    Ok(())
}

#[tokio::test]
async fn two_origins_in_turn_each_sign_in_once() -> TestResult {
    let mut rig = Rig::new(false, false).await?;
    let second = rig.server.listen().await?;
    let third = rig.server.listen().await?;
    let hosts = [rig.addr, second, third].map(|addr| addr.to_string());
    rig.policy = ScopePolicy::new(hosts.to_vec(), vec![], true);
    for addr in [second, third, second, third] {
        let options = rig.options(LoginUse::Rules);
        let answer = rig
            .send("GET", format!("http://{addr}/api"), options)
            .await?;
        assert_eq!(answer.status_code, 200);
    }
    assert_eq!(rig.server.passwords(), 2);
    Ok(())
}

#[tokio::test]
async fn a_received_rule_with_a_repeated_key_gains_no_trust() -> TestResult {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("workspace.sqlite");
    drop(WorkspaceStore::open(&database)?);
    let addr: SocketAddr = "127.0.0.1:9".parse()?;
    let json = serde_json::to_string(&rule(addr, false, true)?)?;
    // A password sealing knows: held, the rule would be rewritten and allowed.
    let received = json
        .replace("kennwort=", "password=")
        .replacen('{', "{\"x\":1,\"x\":2,", 1);
    rusqlite::Connection::open(&database)?.execute(
        "INSERT INTO session_rules (position, rule_json) VALUES (0, ?1)",
        [&received],
    )?;
    let store = WorkspaceStore::open(&database)?;

    assert_eq!(seal_stored_logins(&store)?, 0);

    assert!(load_session_rules(&store)?.iter().all(|rule| !rule.enabled));
    Ok(())
}

#[derive(Debug)]
struct Stamp;

impl RequestResponseHook for Stamp {
    fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
        req.headers.push("X-Hooked", "1");
        Ok(())
    }

    fn on_response(&self, _: &mut HookHttpResponse) -> Result<(), String> {
        Ok(())
    }
}

#[tokio::test]
async fn login_steps_run_without_the_senders_hooks() -> TestResult {
    let rig = Rig::new(false, true).await?;
    let pipeline = ProxyPipelineControls {
        hooks: Some(Arc::new(Stamp)),
        ..ProxyPipelineControls::default()
    };
    let options = ReplayOptions {
        pipeline: Some(&pipeline),
        ..rig.options(LoginUse::Account("alice"))
    };
    rig.send("GET", rig.url("/api"), options).await?;

    assert!(rig.server.seen("GET /api")[0].contains("x-hooked"));
    assert!(!rig.server.seen("POST /login")[0].contains("x-hooked"));
    Ok(())
}

#[tokio::test]
async fn login_steps_get_no_vault_from_a_sender_that_is_not_the_person() -> TestResult {
    let rig = Rig::new(false, true).await?;
    let host = rig.addr.to_string();
    let broker = AgentVaultBroker::ephemeral();
    broker.put_secret(
        "operator",
        "env",
        "",
        "alice",
        PASSWORD,
        AccessBundle::for_http(vec![host], vec!["POST".into()], vec![]),
    )?;
    let mut rules = load_session_rules(&rig.store)?;
    let mut value = serde_json::to_value(rules.remove(0))?;
    value["actions"][0]["steps"][0]["body"] = json!("kennwort={{vault:env/alice}}");
    save_session_rules(&rig.store, &[serde_json::from_value(value)?])?;

    for (actor, sent) in [("agent", 0), ("operator", 1)] {
        let options = ReplayOptions {
            vault_broker: Some(&broker),
            actor_label: actor,
            ..rig.options(LoginUse::Account("alice"))
        };
        let answer = rig.send("GET", rig.url("/api"), options).await;
        if sent == 0 {
            assert!(
                matches!(
                    &answer,
                    Err(ReplayError::SignIn {
                        why: SignInWhy::Policy,
                        ..
                    })
                ),
                "{answer:?}"
            );
        }
        assert_eq!(rig.server.passwords(), sent, "{actor}");
    }
    Ok(())
}

#[tokio::test]
async fn names_tried_with_a_dead_session_are_tried_again_when_mining_goes_on() -> TestResult {
    let mut rig = Rig::new(false, true).await?;
    // The login passes and its session opens nothing.
    rig.server.state().wrong = true;
    rig.server.state().error_page = true;
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let requests = [AuditRequest {
        method: "GET".into(),
        url: rig.url("/api?a=1"),
        headers: HeaderList::new(),
        body: Vec::new(),
    }];
    let names = [
        "debug", "q", "page", "sort", "lang", "view", "mode", "next", "file", "path", "cb", "x",
    ];
    let cfg = ParamMinerConfig {
        headers: false,
        body: false,
        wordlist: Some(WordSource::Words(names.map(str::to_string).to_vec())),
        batch_size: 4,
        max_requests: 6,
        ..ParamMinerConfig::default()
    };
    let control = AttackControl::default();
    let ctx = AttackContext {
        policy: &rig.policy,
        pacer: &pacer,
        store: &rig.store,
        blobs: None,
        bus: None,
        sessions: Some(&rig.registry),
    };
    let first = run_param_miner(&requests, &cfg, ctx, &control, |_| {}).await;
    assert_eq!(first.untested.count(UntestedReason::SignInFailed), 1);
    assert_eq!(first.untested.total(), 1, "the request is listed once");
    assert!(first.warning.is_some());
    assert_eq!((first.tally.tried, first.items_done), (0, 0));
    let checkpoint = first.checkpoint.ok_or("the run cannot go on")?;

    // The password works again, and nothing holds the login back.
    rig.server.state().wrong = false;
    rig.store = WorkspaceStore::open_in_memory()?;
    save_session_rules(&rig.store, &[rule(rig.addr, false, true)?])?;
    rig.registry = SessionRegistry::new();
    let ctx = AttackContext {
        policy: &rig.policy,
        pacer: &pacer,
        store: &rig.store,
        blobs: None,
        bus: None,
        sessions: Some(&rig.registry),
    };
    let cfg = ParamMinerConfig {
        max_requests: 100,
        ..cfg
    };
    let rest = resume_param_miner(&requests, &cfg, Some(*checkpoint), ctx, &control, |_| {}).await;
    let found: Vec<&str> = rest.discovered.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(found, ["debug"]);
    assert_eq!(rest.untested.total(), 0);
    assert_eq!((rest.tally.tried, rest.items_done), (names.len(), 1));
    assert!(rest.checkpoint.is_none());
    Ok(())
}

#[tokio::test]
async fn dead_answers_leave_the_miner_and_the_audit_incomplete() -> TestResult {
    let rig = Rig::new(false, true).await?;
    // The login passes and its session opens nothing.
    rig.server.state().wrong = true;
    rig.server.state().error_page = true;
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let requests = [AuditRequest {
        method: "GET".into(),
        url: rig.url("/api?a=1"),
        headers: HeaderList::new(),
        body: Vec::new(),
    }];
    let ctx = AttackContext {
        policy: &rig.policy,
        pacer: &pacer,
        store: &rig.store,
        blobs: None,
        bus: None,
        sessions: Some(&rig.registry),
    };
    let control = AttackControl::default();

    let mined = run_param_miner(
        &requests,
        &ParamMinerConfig::default(),
        ctx,
        &control,
        |_| {},
    )
    .await;
    assert!(mined.untested.count(UntestedReason::SignInFailed) > 0);
    assert!(mined.warning.is_some());

    let audit = run_active_audit(
        &requests,
        &ActiveAuditConfig::default(),
        ctx,
        &control,
        |_| {},
    )
    .await;
    assert!(audit.untested.count(UntestedReason::SignInFailed) > 0);

    // The one-off tests have nowhere to list a request: they say the session was dead.
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2ln";
    let mut bearer = requests[0].clone();
    bearer.headers.set("Authorization", format!("Bearer {jwt}"));
    let check = parse_yaml_template(sample_active_template_yaml())?;
    for kind in ["jwt", "custom"] {
        let rig = Rig::new(false, true).await?;
        rig.server.state().wrong = true;
        rig.server.state().error_page = true;
        let ctx = AttackContext {
            policy: &rig.policy,
            store: &rig.store,
            sessions: Some(&rig.registry),
            ..ctx
        };
        let mut request = bearer.clone();
        request.url = rig.url("/api?name=ann");
        let error = if kind == "jwt" {
            run_jwt_attack(&request, jwt, &[], ctx, &control)
                .await
                .error
        } else {
            test_custom_check(&check, &request, &[], ctx, &control)
                .await
                .error
        };
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.contains("session was dead")),
            "{kind}: {error:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn senders_that_are_off_sign_in_for_nobody() -> TestResult {
    let rig = Rig::new(false, true).await?;
    let (store, policy) = (&rig.store, &rig.policy);
    let url = rig.url("/api");
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let ctx = AttackContext {
        policy,
        pacer: &pacer,
        store,
        blobs: None,
        bus: None,
        sessions: Some(&rig.registry),
    };
    let request = ReplayRequest {
        method: "GET".into(),
        url: url.clone(),
        headers: HeaderList::new(),
        body: Vec::new(),
    };

    let _ = proxy::enrich_asset_target(&url, policy, store, None, None).await;
    let _ = proxy::probe_workflow_step_skip(
        &proxy::AppFlowJourney {
            name: "j".into(),
            steps: vec![proxy::AppFlowStep {
                step_index: 0,
                label: "s".into(),
                request: request.clone(),
                expected_baseline_status: 200,
            }],
        },
        0,
        policy,
        store,
        None,
        None,
    )
    .await;
    let _ = proxy::verify_dsar_erasure(
        &proxy::DsarVerifyConfig {
            subject_id: "CASE-1".into(),
            canary_marker: "made-up-marker".into(),
            extra_canary_markers: Vec::new(),
            erasure_method: "DELETE".into(),
            erasure_url: url.clone(),
            erasure_headers: HeaderList::new(),
            erasure_body: Vec::new(),
            verify_headers: HeaderList::new(),
            verify_urls: vec![url.clone()],
            run_pre_check: true,
            case_insensitive_match: true,
        },
        policy,
        store,
        None,
        None,
    )
    .await;
    let _ = proxy::abuse_control::run_abuse_control_test_with_pacer(
        &proxy::abuse_control::AceConfig {
            target_url: url.clone(),
            method: "GET".into(),
            headers: HeaderList::new(),
            body_template: None,
            scenario: proxy::abuse_control::AceScenarioKind::RateLimit,
            max_requests: 2,
            min_delay_ms: 0,
            block_statuses: vec![429],
            block_body_markers: Vec::new(),
            stop_on_first_block: true,
        },
        policy,
        &pacer,
        store,
        None,
        None,
    )
    .await;
    let _ = run_content_discovery(
        &DiscoveryConfig {
            base_url: rig.url("/"),
            wordlist: WordSource::Words(vec!["api".into()]),
            max_depth: 0,
            max_requests: 5,
            concurrency: 1,
            ..DiscoveryConfig::default()
        },
        ctx,
        &AttackControl::default(),
        |_| {},
    )
    .await;
    let _ = check_authorization(
        AuthzOriginal {
            request: &request,
            status: 200,
            body: b"items",
            traffic_id: None,
        },
        &[AuthzIdentity {
            name: "bob".into(),
            headers: BTreeMap::from([("Cookie".into(), "sid=bob".into())]),
        }],
        None,
        &AuthzSessions::default(),
        &AuthzConfig::default(),
        ctx,
        &AttackControl::default(),
        proxy::authz::AccountUse {
            caller: proxy::Caller::Operator,
            sign_in: proxy::SignInMode::May,
        },
    )
    .await;

    assert!(rig.server.seen("GET /api").len() >= 5, "the senders sent");
    assert_eq!(rig.server.passwords(), 0);
    Ok(())
}

#[tokio::test]
async fn a_wrong_password_the_page_never_judged_is_sent_three_times_in_all() -> TestResult {
    let mut rig = Rig::new(true, true).await?;
    {
        let mut state = rig.server.state();
        (state.wrong, state.error_page, state.page_down) = (true, true, true);
    }
    // Four runs of Penta on one workspace, by the rules and as the account.
    for (run, sent) in [1, 2, 3, 3].into_iter().enumerate() {
        rig.registry = SessionRegistry::new();
        if run % 2 == 0 {
            let options = rig.options(LoginUse::Rules);
            let _ = rig.send("GET", rig.url("/api"), options).await;
        } else {
            let _ = rig.as_alice("/api").await;
        }
        assert_eq!(
            (rig.server.passwords(), rig.failures()?),
            (sent, sent as u32)
        );
    }
    Ok(())
}

#[tokio::test]
async fn the_live_session_of_a_stopped_login_is_still_used() -> TestResult {
    let rig = Rig::new(true, true).await?;
    rig.server.state().page_down = true;
    for _ in 0..2 {
        rig.store.count_failed_login("account:alice", 1)?;
    }
    // Right password, no verdict from the page: the third count, and the session works.
    rig.as_alice("/api").await?;
    assert_eq!(rig.failures()?, 3);

    assert_eq!(rig.as_alice("/api").await?.status_code, 200);
    assert_eq!(rig.server.passwords(), 1);
    assert_eq!(
        account_state(&rig.store, &rig.registry, "alice")?,
        Some(Ok(()))
    );
    Ok(())
}

#[tokio::test]
async fn a_resend_that_passes_clears_the_count_of_the_sign_in() -> TestResult {
    let rig = Rig::new(true, true).await?;
    rig.server.state().page_down = true;
    let options = rig.options(LoginUse::Rules);
    let answer = rig.send("GET", rig.url("/api"), options).await?;
    assert_eq!((answer.status_code, rig.failures()?), (200, 0));
    Ok(())
}

/// Alice signed in while the page was down, one failure counted, and the page is up again.
async fn signed_in_unconfirmed(rig: &Rig) -> TestResult {
    rig.server.state().page_down = true;
    rig.as_alice("/api").await?;
    assert_eq!(rig.failures()?, 1);
    rig.server.state().page_down = false;
    Ok(())
}

fn as_alice_get(rig: &Rig, path: &str) -> Result<ReplayRequest, url::ParseError> {
    Ok(ReplayRequest {
        method: "GET".to_string(),
        url: url::Url::parse(&rig.url(path))?.to_string(),
        headers: HeaderList::new(),
        body: Vec::new(),
    })
}

#[tokio::test]
async fn a_check_page_that_passes_after_a_refusal_clears_the_count() -> TestResult {
    // A replay, and a send as the account.
    for as_account in [false, true] {
        let rig = Rig::new(true, true).await?;
        signed_in_unconfirmed(&rig).await?;
        if as_account {
            let url = url::Url::parse(&rig.url("/forbidden"))?;
            let account = account_login(&rig.store, "alice", &url)
                .map_err(|why| why.to_string())?
                .ok_or("no login")?;
            let send = AccountSend {
                ctx: rig.context(),
                sessions: &rig.registry,
                caller: Caller::Operator,
                sign_in: SignInMode::May,
                refused: &|_| false,
                tested: &[],
            };
            let request = as_alice_get(&rig, "/forbidden")?;
            send_as(&account, &request, send, ReplayOptions::default()).await?;
        } else {
            let _ = rig.as_alice("/forbidden").await;
        }
        assert_eq!(
            (rig.failures()?, rig.server.passwords()),
            (0, 1),
            "as the account: {as_account}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_standing_confirmed_later_clears_the_count() -> TestResult {
    let rig = Rig::new(true, true).await?;
    signed_in_unconfirmed(&rig).await?;
    let url = url::Url::parse(&rig.url("/api"))?;
    let account = account_login(&rig.store, "alice", &url)
        .map_err(|why| why.to_string())?
        .ok_or("no login")?;
    let request = as_alice_get(&rig, "/api")?;
    let send = || AccountSend {
        ctx: rig.context(),
        sessions: &rig.registry,
        caller: Caller::Operator,
        sign_in: SignInMode::May,
        refused: &|_| false,
        tested: &[],
    };
    let answer = send_as(&account, &request, send(), ReplayOptions::default()).await?;
    assert_eq!(rig.failures()?, 1);

    let (standing, _) = confirm_standing(&account, answer.by, &url, &send()).await;

    assert_eq!((standing, rig.failures()?), (Standing::Alive, 0));
    Ok(())
}

#[tokio::test]
async fn a_test_login_the_page_does_not_judge_adds_no_failure() -> TestResult {
    let rig = Rig::new(true, true).await?;
    rig.server.state().page_down = true;
    let report = test_login(&rig.context(), &rig.registry, "r-review").await;
    assert!(report.outcome.is_err(), "{:?}", report.outcome);
    assert_eq!(rig.failures()?, 0);
    Ok(())
}

#[tokio::test]
async fn a_resend_answered_429_clears_no_count() -> TestResult {
    // By the rules: refused, signed in, the page gave no verdict, sent again.
    let rig = Rig::new(true, true).await?;
    {
        let mut state = rig.server.state();
        (state.page_down, state.api_busy) = (true, true);
    }
    let options = rig.options(LoginUse::Rules);
    let answer = rig.send("GET", rig.url("/api"), options).await?;
    assert_eq!((answer.status_code, rig.failures()?), (429, 1));

    // As the account: a session ends, and the next one is answered 429 when sent again.
    let rig = Rig::new(true, true).await?;
    rig.server.state().page_down_signed_in = true;
    let url = url::Url::parse(&rig.url("/api"))?;
    let account = account_login(&rig.store, "alice", &url)
        .map_err(|why| why.to_string())?
        .ok_or("no login")?;
    let send = || AccountSend {
        ctx: rig.context(),
        sessions: &rig.registry,
        caller: Caller::Operator,
        sign_in: SignInMode::May,
        refused: &|_| false,
        tested: &[],
    };
    let request = as_alice_get(&rig, "/api")?;
    send_as(&account, &request, send(), ReplayOptions::default()).await?;
    {
        let mut state = rig.server.state();
        state.live.clear();
        state.api_busy = true;
    }
    let answer = send_as(&account, &request, send(), ReplayOptions::default()).await?;
    assert_eq!((answer.sent_twice, rig.failures()?), (true, 2));
    Ok(())
}

#[tokio::test]
async fn a_page_not_seen_to_need_a_session_clears_no_count_after_a_refusal() -> TestResult {
    let rig = Rig::new(true, true).await?;
    signed_in_unconfirmed(&rig).await?;
    rig.server.state().page_down_anonymous = true;
    // A new run does not know yet what the page answers without a session.
    let url = url::Url::parse(&rig.url("/forbidden"))?;
    let account = account_login(&rig.store, "alice", &url)
        .map_err(|why| why.to_string())?
        .ok_or("no login")?;
    let sessions = SessionRegistry::new();
    let send = AccountSend {
        ctx: rig.context(),
        sessions: &sessions,
        caller: Caller::Operator,
        sign_in: SignInMode::May,
        refused: &|_| false,
        tested: &[],
    };
    rig.server.state().page_down_signed_in = true;
    let request = as_alice_get(&rig, "/api")?;
    send_as(&account, &request, send, ReplayOptions::default()).await?;
    assert_eq!(rig.failures()?, 2);
    rig.server.state().page_down_signed_in = false;
    let send = AccountSend {
        ctx: rig.context(),
        sessions: &sessions,
        caller: Caller::Operator,
        sign_in: SignInMode::May,
        refused: &|_| false,
        tested: &[],
    };
    let request = as_alice_get(&rig, "/forbidden")?;
    send_as(&account, &request, send, ReplayOptions::default()).await?;
    assert_eq!(rig.failures()?, 2);
    Ok(())
}
