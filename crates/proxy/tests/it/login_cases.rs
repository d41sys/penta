//! Stay signed in (S18, part A): what one login per account does, told by what the server saw
//! and what the workspace holds. No case sleeps: time is the clock the registry is given.
//!
//! Sections are those of the contract.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use domain::{BlobStore, EventBus, HeaderList, TrafficTool, WorkspaceStore};
use futures_util::future::{join, join_all};
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::{ActiveAuditConfig, AuditRequest, CheckId, run_active_audit};
use proxy::api_scan::{ApiScanOptions, run_api_scan};
use proxy::intruder::{
    AttackContext, AttackControl, IntruderAttack, IntruderConfig, IntruderMode, ResourcePool,
    run_intruder_attack,
};
use proxy::jwt_attack::{JwtForgeOptions, forge_jwt_variants, run_jwt_attack};
use proxy::param_miner::{ParamMinerConfig, run_param_miner};
use proxy::replay::{RedirectMode, ReplayInput, replay_following_redirects};
use proxy::scan_report::UntestedReason;
use proxy::session_rules::{SessionRule, load_session_rules, save_session_rules};
use proxy::suite::ToolSource;
use proxy::{
    CheckResult, LoginContext, LoginState, LoginUse, Next, ReplayError, ReplayOptions,
    ReplayRequest, ReplayResponse, SessionRegistry, SignInWhy, Slot, TestReport, login_state,
    replay_request, replay_with_options, seal_stored_logins, set_login_secret, test_login,
};
use serde_json::{Value, json};

use super::login_app::{App, Dead, Login, PASSWORD, Page, Seen};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// When every case starts, in milliseconds.
const START: i64 = 1_800_000_000_000;
const HOUR: i64 = 3_600_000;
const SECRETS_FILE: &str = ".penta-vault-logins.json";
/// Name of the login rule, as the marker holds it.
const NAME: &str = "Alice login";
const MARKER: &str = "[SESSION:Alice login]";

// ---------------------------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------------------------

fn form_step(app: &App) -> Value {
    json!({
        "method": "GET",
        "url": app.url("/login/form"),
        "headers": [],
        "body": "",
        "extractor": {
            "kind": "prefix_suffix",
            "prefix": "name=\"csrf\" value=\"",
            "suffix": "\"",
            "header_name": "X-CSRF-Token",
            "value_prefix": ""
        }
    })
}

fn password_step(app: &App) -> Value {
    json!({
        "method": "POST",
        "url": app.url("/login"),
        "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
        "body": format!("user=alice&password={PASSWORD}"),
        "extractor": {
            "kind": "json_pointer",
            "pointer": "/token",
            "header_name": "Authorization",
            "value_prefix": "Bearer "
        }
    })
}

/// Alice's login: form (CSRF token), password, check page; 401, 403, a sign-in page and a
/// redirect to sign-in all say the session is over.
fn login_rule(app: &App) -> Value {
    json!({
        "id": "r-alice",
        "name": NAME,
        "enabled": true,
        "tools": ["scanner", "intruder", "repeater", "sequencer"],
        "url_scope": "",
        "actions": [{
            "kind": "login_macro",
            "steps": [form_step(app), password_step(app)],
            "check": {
                "invalid_statuses": [401, 403],
                "invalid_body_regex": "Please sign in",
                "sign_in_redirect": true,
                "page": { "url": app.url("/me"), "holds": "signed in as alice" }
            },
            "account": "alice",
            "hosts": [app.origin()],
            "max_per_hour": 10
        }]
    })
}

/// The login of `rule`, to change.
fn macro_of(rule: &mut Value) -> &mut Value {
    &mut rule["actions"][0]
}

fn without_page(app: &App) -> Value {
    let mut rule = login_rule(app);
    macro_of(&mut rule)["check"]["page"] = Value::Null;
    rule
}

fn parse(rules: &[Value]) -> Result<Vec<SessionRule>, String> {
    rules
        .iter()
        .map(|rule| serde_json::from_value(rule.clone()).map_err(|e| e.to_string()))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// The workspace
// ---------------------------------------------------------------------------------------------

fn open_registry(now: &Arc<AtomicI64>) -> SessionRegistry {
    let now = Arc::clone(now);
    SessionRegistry::with_clock(move || now.load(Ordering::SeqCst))
}

struct Rig {
    app: App,
    dir: tempfile::TempDir,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    policy: ScopePolicy,
    pacer: EgressPacer,
    now: Arc<AtomicI64>,
    registry: SessionRegistry,
}

impl Rig {
    /// A file workspace with Alice's login, in front of a fresh app.
    async fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let app = App::start().await?;
        let rule = login_rule(&app);
        let rig = Self::bare(app)?;
        rig.save(&[rule])?;
        Ok(rig)
    }

    fn bare(app: App) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
        let blobs = BlobStore::open(dir.path().join("blobs"))?;
        let now = Arc::new(AtomicI64::new(START));
        Ok(Self {
            policy: ScopePolicy::new(vec![app.addr.to_string()], vec![], true),
            pacer: EgressPacer::from_profile(NoiseProfile::Off),
            registry: open_registry(&now),
            bus: EventBus::new(),
            app,
            dir,
            store,
            blobs,
            now,
        })
    }

    /// Scope takes in a second server.
    fn allow(&mut self, other: &App) {
        let hosts = vec![self.app.addr.to_string(), other.addr.to_string()];
        self.policy = ScopePolicy::new(hosts, vec![], true);
    }

    fn database(&self) -> PathBuf {
        self.dir.path().join("workspace.sqlite")
    }

    /// Penta closes and opens the workspace again.
    fn restart(&mut self) -> TestResult {
        self.registry = open_registry(&self.now);
        self.store = WorkspaceStore::open_in_memory()?;
        self.store = WorkspaceStore::open(self.database())?;
        Ok(())
    }

    fn advance(&self, millis: i64) {
        self.now.fetch_add(millis, Ordering::SeqCst);
    }

    fn clock(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }

    fn save(&self, rules: &[Value]) -> Result<(), String> {
        save_session_rules(&self.store, &parse(rules)?)
    }

    fn rules(&self) -> Result<Vec<SessionRule>, String> {
        load_session_rules(&self.store)
    }

    /// The stored rules as JSON, to change one and save it back.
    fn stored(&self) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
        Ok(self
            .rules()?
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<_, _>>()?)
    }

    fn state(&self) -> Result<LoginState, Box<dyn std::error::Error>> {
        let rules = self.rules()?;
        let rule = rules.first().ok_or("no rule")?;
        Ok(login_state(&self.store, &self.registry, rule))
    }

    fn login_context(&self) -> LoginContext<'_> {
        LoginContext {
            policy: &self.policy,
            store: &self.store,
            blobs: Some(&self.blobs),
            bus: Some(&self.bus),
            vault_broker: None,
        }
    }

    async fn test(&self) -> TestReport {
        test_login(&self.login_context(), &self.registry, "r-alice").await
    }

    fn options<'a>(
        &'a self,
        tool: ToolSource,
        login: LoginUse<'a>,
        tested: &'a [Slot],
    ) -> ReplayOptions<'a> {
        ReplayOptions {
            blobs: Some(&self.blobs),
            bus: Some(&self.bus),
            tool_source: tool,
            sessions: Some(&self.registry),
            login,
            tested,
            ..ReplayOptions::default()
        }
    }

    async fn send(
        &self,
        req: &ReplayRequest,
        tool: ToolSource,
        login: LoginUse<'_>,
        tested: &[Slot],
    ) -> Result<ReplayResponse, ReplayError> {
        replay_with_options(
            req,
            &self.policy,
            &self.store,
            self.options(tool, login, tested),
        )
        .await
    }

    /// A rule-bound tool sends `GET target` under the rules.
    async fn get(&self, target: &str) -> Result<ReplayResponse, ReplayError> {
        let req = request("GET", &self.app.url(target), &[], "");
        self.send(&req, ToolSource::Scanner, LoginUse::Rules, &[])
            .await
    }

    /// The same, acting as the account.
    async fn as_alice(&self, target: &str) -> Result<ReplayResponse, ReplayError> {
        self.acting("GET", target, "").await
    }

    async fn acting(
        &self,
        method: &str,
        target: &str,
        body: &str,
    ) -> Result<ReplayResponse, ReplayError> {
        let headers: &[(&str, &str)] = if body.is_empty() {
            &[]
        } else {
            &[("Content-Type", "application/x-www-form-urlencoded")]
        };
        let req = request(method, &self.app.url(target), headers, body);
        self.send(&req, ToolSource::Scanner, LoginUse::Account("alice"), &[])
            .await
    }

    fn attack_context(&self) -> AttackContext<'_> {
        AttackContext {
            policy: &self.policy,
            pacer: &self.pacer,
            store: &self.store,
            blobs: Some(&self.blobs),
            bus: Some(&self.bus),
            sessions: Some(&self.registry),
        }
    }

    /// Every (outcome, reason) standing in the tries of the workspace.
    fn verdicts(&self) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
        Ok(self
            .store
            .ledger(None)?
            .iter()
            .flat_map(|entry| &entry.cells)
            .map(|cell| {
                let verdict = &cell.standing.verdict;
                let why = verdict
                    .reason()
                    .map_or(String::new(), |r| r.as_str().to_string());
                (verdict.outcome().to_string(), why)
            })
            .collect())
    }
}

fn request(method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> ReplayRequest {
    ReplayRequest {
        method: method.to_string(),
        url: url.to_string(),
        headers: headers.iter().copied().collect::<HeaderList>(),
        body: body.as_bytes().to_vec(),
    }
}

fn status(sent: Result<ReplayResponse, ReplayError>) -> Result<u16, String> {
    sent.map(|r| r.status_code).map_err(|e| e.to_string())
}

/// Why the send could not sign in.
fn why(sent: Result<ReplayResponse, ReplayError>) -> Result<SignInWhy, String> {
    match sent {
        Err(ReplayError::SignIn { why, .. }) => Ok(why),
        other => Err(format!("expected a failed sign-in, got {other:?}")),
    }
}

/// Each request to `path` carried this session cookie.
fn sids(app: &App, path: &str) -> Vec<String> {
    app.seen()
        .iter()
        .filter(|s| s.path() == path)
        .map(|s| s.cookie("sid").unwrap_or_default().to_string())
        .collect()
}

fn last(app: &App, path: &str) -> Result<Seen, String> {
    app.seen()
        .into_iter()
        .rfind(|s| s.path() == path)
        .ok_or_else(|| format!("nothing reached {path}"))
}

// ---------------------------------------------------------------------------------------------
// Section 1: the login
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_second_enabled_login_for_one_account_is_refused() -> TestResult {
    let rig = Rig::new().await?;
    let mut second = login_rule(&rig.app);
    second["id"] = json!("r-second");
    second["name"] = json!("Alice again");

    assert!(
        rig.save(&[login_rule(&rig.app), second.clone()]).is_err(),
        "two enabled logins for alice"
    );
    second["enabled"] = json!(false);
    rig.save(&[login_rule(&rig.app), second])?;
    Ok(())
}

#[tokio::test]
async fn a_login_with_an_account_needs_hosts_and_a_covered_check_page() -> TestResult {
    let rig = Rig::new().await?;

    let mut no_hosts = login_rule(&rig.app);
    macro_of(&mut no_hosts)["hosts"] = json!([]);
    assert!(rig.save(&[no_hosts]).is_err(), "an account without hosts");

    let mut foreign_page = login_rule(&rig.app);
    macro_of(&mut foreign_page)["check"]["page"]["url"] = json!("http://elsewhere.test/me");
    assert!(
        rig.save(&[foreign_page]).is_err(),
        "a check page the session may not go to"
    );
    Ok(())
}

#[tokio::test]
async fn logins_per_hour_are_one_to_sixty() -> TestResult {
    let rig = Rig::new().await?;
    for (limit, ok) in [(0, false), (1, true), (60, true), (61, false)] {
        let mut rule = login_rule(&rig.app);
        macro_of(&mut rule)["max_per_hour"] = json!(limit);
        assert_eq!(rig.save(&[rule]).is_ok(), ok, "max_per_hour {limit}");
    }
    Ok(())
}

/// A rule as it was stored before there were accounts: it signs in and resends as before, and a
/// redirect to sign-in does not count as a lost session.
#[tokio::test]
async fn a_rule_saved_before_the_new_fields_still_signs_in() -> TestResult {
    let app = App::start().await?;
    let old = json!({
        "id": "r-alice",
        "name": NAME,
        "tools": ["scanner"],
        "actions": [{
            "kind": "login_macro",
            "steps": [form_step(&app), password_step(&app)],
            "check": { "invalid_statuses": [401] }
        }]
    });
    let rig = Rig::bare(app)?;
    rig.store.replace_session_rules_json(&[old.to_string()])?;

    assert_eq!(status(rig.get("/api/items").await)?, 200);
    assert_eq!(rig.app.logins(), 1);
    assert_eq!(rig.app.count("GET", "/api/items"), 2);

    rig.app.end_sessions();
    rig.app.dead(Dead::Redirect);
    assert_eq!(status(rig.get("/api/items").await)?, 302);
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn a_step_answered_401_fails_the_login() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.login(Login::Status401);

    let why = why(rig.as_alice("/api/items").await)?;
    assert!(
        matches!(why, SignInWhy::Status { status: 401, .. }),
        "{why:?}"
    );
    assert_eq!(rig.app.count("GET", "/api/items"), 0);
    Ok(())
}

#[tokio::test]
async fn a_step_that_accepts_401_signs_in_with_it() -> TestResult {
    let rig = Rig::new().await?;
    let mut rule = login_rule(&rig.app);
    macro_of(&mut rule)["steps"][1]["accept_statuses"] = json!([401]);
    rig.save(&[rule])?;
    rig.app.login(Login::Status401);

    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

/// A login without an account, told apart at the server by the query of its password step.
fn marked_rule(app: &App, mark: &str) -> Value {
    let mut rule = login_rule(app);
    rule["id"] = json!(format!("r-{mark}"));
    rule["name"] = json!(mark);
    let login = macro_of(&mut rule);
    login["steps"][1]["url"] = json!(app.url(&format!("/login?rule={mark}")));
    if let Some(fields) = login.as_object_mut() {
        fields.remove("account");
    }
    rule
}

fn login_targets(app: &App) -> Vec<String> {
    app.requests("POST", "/login")
        .into_iter()
        .map(|s| s.target)
        .collect()
}

#[tokio::test]
async fn the_first_enabled_rule_for_the_tool_and_the_url_signs_in() -> TestResult {
    let rig = Rig::new().await?;
    let mut off = marked_rule(&rig.app, "off");
    off["enabled"] = json!(false);
    let mut other_tool = marked_rule(&rig.app, "tool");
    other_tool["tools"] = json!(["intruder"]);
    let mut other_scope = marked_rule(&rig.app, "scope");
    other_scope["url_scope"] = json!("/elsewhere");
    let first = marked_rule(&rig.app, "first");
    let second = marked_rule(&rig.app, "second");
    rig.save(&[off, other_tool, other_scope, first, second])?;

    assert_eq!(status(rig.get("/api/items").await)?, 200);
    assert_eq!(login_targets(&rig.app), ["/login?rule=first"]);
    Ok(())
}

#[tokio::test]
async fn a_named_account_is_signed_in_by_its_own_login() -> TestResult {
    let rig = Rig::new().await?;
    let mut bob = marked_rule(&rig.app, "bob");
    macro_of(&mut bob)["account"] = json!("bob");
    let mut alice = marked_rule(&rig.app, "alice");
    macro_of(&mut alice)["account"] = json!("alice");
    rig.save(&[bob, alice])?;

    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    assert_eq!(login_targets(&rig.app), ["/login?rule=alice"]);
    Ok(())
}

#[tokio::test]
async fn an_account_nobody_can_sign_in_sends_nothing() -> TestResult {
    let rig = Rig::new().await?;
    let req = request("GET", &rig.app.url("/api/items"), &[], "");

    let sent = rig
        .send(&req, ToolSource::Scanner, LoginUse::Account("nobody"), &[])
        .await;
    assert!(sent.is_err(), "{sent:?}");
    assert!(rig.app.seen().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_request_to_one_of_the_logins_own_steps_gets_no_session() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    let before = rig.app.logins();

    assert_eq!(status(rig.get("/login/form").await)?, 200);
    let form = last(&rig.app, "/login/form")?;
    assert_eq!(form.cookie("sid"), None);
    assert_eq!(form.authorization, "");
    // The password step tried by hand stays the tester's own request.
    let guess = request(
        "POST",
        &rig.app.url("/login"),
        &[("Content-Type", "application/x-www-form-urlencoded")],
        "user=alice&password=guess",
    );
    rig.send(&guess, ToolSource::Repeater, LoginUse::Rules, &[])
        .await?;
    assert_eq!(last(&rig.app, "/login")?.cookie("sid"), None);
    assert_eq!(rig.app.logins(), before + 1);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 2: the session is a wire overlay, kept and held to its hosts
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_session_is_used_again() -> TestResult {
    let rig = Rig::new().await?;
    for _ in 0..5 {
        assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    }
    assert_eq!(rig.app.logins(), 1);
    assert_eq!(sids(&rig.app, "/api/items"), vec![App::sid(1); 5]);
    Ok(())
}

#[tokio::test]
async fn the_csrf_token_of_one_step_reaches_the_next() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;

    let posted = last(&rig.app, "/login")?;
    assert!(
        posted.raw.contains("x-csrf-token: CsrfValue881"),
        "{}",
        posted.raw
    );
    assert_eq!(posted.cookie("pre"), Some("PreCookie4410"));
    Ok(())
}

#[tokio::test]
async fn a_bearer_token_goes_on_the_wire_and_nowhere_else() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.needs_bearer();

    let echo = rig.as_alice("/api/echo").await?;
    assert_eq!(echo.status_code, 200);
    assert_eq!(
        last(&rig.app, "/api/echo")?.authorization,
        format!("Bearer {}", App::token(1))
    );
    // The server echoed it; what comes back to the caller does not hold it.
    assert!(
        !echo.body_utf8.contains(&App::token(1)),
        "{}",
        echo.body_utf8
    );
    assert!(!echo.body_utf8.contains(&App::sid(1)), "{}", echo.body_utf8);
    let row = rig
        .store
        .get_traffic_by_id(echo.traffic_id)?
        .ok_or("no row")?;
    assert!(row.request_headers_json.contains(MARKER), "{row:?}");
    assert!(!row.request_headers_json.contains(&App::token(1)));
    assert!(!row.request_headers_json.contains(&App::sid(1)));
    Ok(())
}

/// What a Repeat or a Scan from History sends: the recorded headers, markers and all.
async fn recorded_headers(rig: &Rig) -> Result<HeaderList, Box<dyn std::error::Error>> {
    let sent = rig.as_alice("/api/items").await?;
    let row = rig
        .store
        .get_traffic_by_id(sent.traffic_id)?
        .ok_or("no row")?;
    assert!(row.request_headers_json.contains(MARKER), "{row:?}");
    let mut headers: HeaderList = serde_json::from_str(&row.request_headers_json)?;
    headers.remove("host");
    headers.remove("content-length");
    Ok(headers)
}

#[tokio::test]
async fn a_request_from_history_signs_in_for_its_marker() -> TestResult {
    let mut rig = Rig::new().await?;
    let headers = recorded_headers(&rig).await?;
    rig.restart()?;
    rig.app.end_sessions();

    let mut again = request("GET", &rig.app.url("/api/items"), &[], "");
    again.headers = headers;
    let sent = rig
        .send(&again, ToolSource::Scanner, LoginUse::Rules, &[])
        .await;

    assert_eq!(status(sent)?, 200);
    assert_eq!(rig.app.logins(), 2);
    // Signed in before this send, so it went once and with the new session.
    assert_eq!(rig.app.count("GET", "/api/items"), 2);
    assert_eq!(
        last(&rig.app, "/api/items")?.cookie("sid"),
        Some(&*App::sid(2))
    );
    Ok(())
}

#[tokio::test]
async fn a_marker_is_removed_from_a_request_the_login_does_not_cover() -> TestResult {
    let mut rig = Rig::new().await?;
    let other = App::start().await?;
    rig.allow(&other);
    let headers = recorded_headers(&rig).await?;

    let mut moved = request("GET", &other.url("/public"), &[], "");
    moved.headers = headers;
    rig.send(&moved, ToolSource::Scanner, LoginUse::Rules, &[])
        .await?;

    let seen = last(&other, "/public")?;
    assert!(!seen.raw.contains("SidValue"), "{}", seen.raw);
    assert!(!seen.raw.contains("BearerValue"), "{}", seen.raw);
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn a_cookie_set_again_by_an_answer_is_kept_and_masked() -> TestResult {
    let rig = Rig::new().await?;

    let rotated = rig.as_alice("/api/rotate").await?;
    assert_eq!(rotated.status_code, 200);
    let fresh = App::sid(2);
    assert!(
        !rotated.headers.iter().any(|(_, v)| v.contains(&fresh)),
        "{:?}",
        rotated.headers
    );
    let row = rig
        .store
        .get_traffic_by_id(rotated.traffic_id)?
        .ok_or("no row")?;
    assert!(!row.response_headers_json.contains(&fresh), "{row:?}");

    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    assert_eq!(last(&rig.app, "/api/items")?.cookie("sid"), Some(&*fresh));
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn editing_the_login_drops_its_session() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    let mut rules = rig.stored()?;
    macro_of(&mut rules[0])["check"]["invalid_body_regex"] =
        json!("Please sign in again|Please sign in");
    rig.save(&rules)?;

    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    assert_eq!(rig.app.logins(), 2);
    Ok(())
}

#[tokio::test]
async fn without_a_registry_a_login_lasts_one_send() -> TestResult {
    let rig = Rig::new().await?;
    let req = request("GET", &rig.app.url("/api/items"), &[], "");
    for _ in 0..2 {
        let options = ReplayOptions {
            tool_source: ToolSource::Scanner,
            login: LoginUse::Rules,
            ..ReplayOptions::default()
        };
        let sent = replay_with_options(&req, &rig.policy, &rig.store, options).await;
        assert_eq!(status(sent)?, 200);
    }
    assert_eq!(rig.app.logins(), 2);
    Ok(())
}

#[tokio::test]
async fn another_port_is_not_given_the_session() -> TestResult {
    let mut rig = Rig::new().await?;
    let other = App::start().await?;
    rig.allow(&other);
    rig.as_alice("/api/items").await?;

    let elsewhere = request("GET", &other.url("/public"), &[], "");
    rig.send(&elsewhere, ToolSource::Scanner, LoginUse::Rules, &[])
        .await?;

    let seen = last(&other, "/public")?;
    assert_eq!(seen.cookie, "");
    assert_eq!(seen.authorization, "");
    Ok(())
}

#[tokio::test]
async fn the_session_cookie_keeps_to_its_path() -> TestResult {
    let rig = Rig::new().await?;
    rig.save(&[without_page(&rig.app)])?;
    rig.app.cookie_path("/api");

    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    assert_eq!(status(rig.as_alice("/public").await)?, 200);

    assert_eq!(last(&rig.app, "/public")?.cookie("sid"), None);
    Ok(())
}

#[tokio::test]
async fn every_redirect_hop_is_judged_again() -> TestResult {
    let mut rig = Rig::new().await?;
    let other = App::start().await?;
    rig.allow(&other);
    for (to, app_path) in [
        (rig.app.url("/api/items"), "/api/items"),
        (other.url("/public"), "/public"),
    ] {
        let start = request(
            "GET",
            &rig.app.url(&format!("/api/redirect?to={to}")),
            &[],
            "",
        );
        replay_following_redirects(
            ReplayInput::Framed(&start),
            &rig.policy,
            &rig.store,
            rig.options(ToolSource::Scanner, LoginUse::Account("alice"), &[]),
            RedirectMode::Always,
            3,
        )
        .await?;
        if app_path == "/api/items" {
            assert_eq!(last(&rig.app, app_path)?.cookie("sid"), Some(&*App::sid(1)));
        }
    }
    let seen = last(&other, "/public")?;
    assert!(!seen.raw.contains("SidValue"), "{}", seen.raw);
    assert!(!seen.raw.contains("BearerValue"), "{}", seen.raw);
    Ok(())
}

/// Without hosts the session goes to the origin that asked for it and the steps' own, whatever
/// the rule's scope lets through: an empty one, or one that matches anywhere in a URL.
#[tokio::test]
async fn without_hosts_the_session_stays_with_its_origins() -> TestResult {
    for scope in ["", "api"] {
        let mut rig = Rig::new().await?;
        let other = App::start().await?;
        rig.allow(&other);
        let mut rule = marked_rule(&rig.app, "loose");
        macro_of(&mut rule)["hosts"] = json!([]);
        rule["url_scope"] = json!(scope);
        rig.save(&[rule])?;
        assert_eq!(status(rig.get("/api/items").await)?, 200);

        let elsewhere = request("GET", &other.url("/public?api"), &[], "");
        let sent = rig
            .send(&elsewhere, ToolSource::Scanner, LoginUse::Rules, &[])
            .await;
        assert_eq!(status(sent)?, 200);

        let seen = last(&other, "/public")?;
        assert!(
            !seen.raw.contains("SidValue"),
            "scope '{scope}': {}",
            seen.raw
        );
        assert!(
            !seen.raw.contains("BearerValue"),
            "scope '{scope}': {}",
            seen.raw
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 2: senders outside the replay path (the lease)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_lease_puts_the_session_on_and_scrubs_it() -> TestResult {
    let rig = Rig::new().await?;
    let ctx = rig.login_context();
    let url = rig.app.url("/api/items");
    let lease = rig
        .registry
        .lease(&ctx, LoginUse::Account("alice"), &url)
        .await
        .map_err(|e| e.why.to_string())?
        .ok_or("no lease")?;
    assert_eq!(rig.app.logins(), 1);
    assert_eq!(
        rig.app.count("GET", "/api/items"),
        0,
        "the lease sends nothing"
    );

    let mut headers = HeaderList::new();
    let redactor = lease.apply(&mut headers, &[]);
    assert!(
        headers
            .get("cookie")
            .is_some_and(|c| c.contains(&App::sid(1)))
    );
    assert_eq!(
        headers.get("authorization"),
        Some(&*format!("Bearer {}", App::token(1)))
    );
    let scrubbed = redactor.redact_text(&format!("saw {} and {}", App::sid(1), App::token(1)));
    assert!(
        !scrubbed.contains(&App::sid(1)) && !scrubbed.contains(&App::token(1)),
        "{scrubbed}"
    );

    let mut tested = HeaderList::from_iter([("Authorization", "Bearer mine")]);
    let _ = lease.apply(&mut tested, &[Slot::Header("Authorization".into())]);
    assert_eq!(tested.get("authorization"), Some("Bearer mine"));

    let outside = rig
        .registry
        .lease(&ctx, LoginUse::Rules, "http://elsewhere.test/api")
        .await
        .map_err(|e| e.why.to_string())?;
    if let Some(outside) = outside {
        let mut none = HeaderList::new();
        let _ = outside.apply(&mut none, &[]);
        assert!(none.is_empty(), "{none:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_judged_answer_is_kept_or_gives_a_new_session_to_send_with() -> TestResult {
    let rig = Rig::new().await?;
    let ctx = rig.login_context();
    let sent = request("GET", &rig.app.url("/api/items"), &[], "");
    let answer = |status_code: u16| ReplayResponse {
        traffic_id: 0,
        status_code,
        headers: HeaderList::new(),
        body: Vec::new(),
        body_utf8: String::new(),
        duration_ms: 0,
        http_version: proxy::HttpVersion::default(),
        connection_reused: false,
        withheld: None,
    };
    let take = || async {
        rig.registry
            .lease(&ctx, LoginUse::Account("alice"), &sent.url)
            .await
            .map_err(|e| e.why.to_string())?
            .ok_or_else(|| "no lease".to_string())
    };

    let lease = take().await?;
    let next = rig
        .registry
        .judge(lease, &sent, &answer(200))
        .await
        .map_err(|e| e.why.to_string())?;
    assert!(matches!(next, Next::Keep));

    let lease = take().await?;
    rig.app.end_sessions();
    let next = rig
        .registry
        .judge(lease, &sent, &answer(401))
        .await
        .map_err(|e| e.why.to_string())?;
    let Next::Resend(fresh) = next else {
        return Err("a dead session is signed in again".into());
    };
    let mut headers = HeaderList::new();
    let _ = fresh.apply(&mut headers, &[]);
    assert!(
        headers
            .get("cookie")
            .is_some_and(|c| c.contains(&App::sid(2)))
    );
    assert_eq!(rig.app.logins(), 2);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 3: off unless asked, and never over what is tested
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_send_that_does_not_ask_for_a_login_gets_none() -> TestResult {
    let rig = Rig::new().await?;
    let req = request("GET", &rig.app.url("/api/items"), &[], "");

    // Probes, visitors and checks send with the default.
    let plain = replay_request(&req, &rig.policy, &rig.store, None, None).await;
    assert_eq!(status(plain)?, 401);
    assert_eq!(rig.app.logins(), 0);

    // A session already held is not put on either.
    rig.as_alice("/api/items").await?;
    let off = rig
        .send(&req, ToolSource::Repeater, LoginUse::Off, &[])
        .await;
    assert_eq!(status(off)?, 401);
    assert_eq!(last(&rig.app, "/api/items")?.cookie, "");
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn the_repeaters_auth_macro_never_runs_the_login() -> TestResult {
    let rig = Rig::new().await?;
    let auth_macro = domain::AuthMacroRecord {
        id: "m1".into(),
        name: "by hand".into(),
        login_method: "POST".into(),
        login_url: rig.app.url("/api/items"),
        login_body: "{}".into(),
        extract_kind: "header".into(),
        extract_pattern: "content-length".into(),
        inject_header: "X-Macro".into(),
        inject_prefix: String::new(),
        enabled: true,
        updated_at_ms: START,
    };
    let _ = proxy::execute_auth_macro(&auth_macro, &rig.policy, &rig.store, None, None).await;

    assert_eq!(rig.app.count("POST", "/api/items"), 1);
    assert_eq!(rig.app.logins(), 0);
    Ok(())
}

#[tokio::test]
async fn under_rules_the_first_request_goes_as_it_is() -> TestResult {
    let rig = Rig::new().await?;

    assert_eq!(status(rig.get("/api/items").await)?, 200);

    assert_eq!(sids(&rig.app, "/api/items"), [String::new(), App::sid(1)]);
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn a_named_account_signs_in_before_the_first_send() -> TestResult {
    let rig = Rig::new().await?;

    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);

    assert_eq!(sids(&rig.app, "/api/items"), [App::sid(1)]);
    Ok(())
}

#[tokio::test]
async fn a_named_account_without_a_session_sends_nothing() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();

    let sent = rig.as_alice("/api/items").await;

    let Err(ReplayError::SignIn {
        account,
        why,
        answer,
    }) = sent
    else {
        return Err("no failed sign-in".into());
    };
    assert_eq!(account, "alice");
    assert!(
        matches!(why, SignInWhy::Status { status: 401, .. }),
        "{why:?}"
    );
    assert!(answer.is_none(), "there was no first answer");
    assert_eq!(rig.app.count("GET", "/api/items"), 0);
    Ok(())
}

#[tokio::test]
async fn a_tested_header_is_not_replaced() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    let req = request(
        "GET",
        &rig.app.url("/api/items"),
        &[("Authorization", "Bearer probe")],
        "",
    );
    let tested = [Slot::Header("Authorization".into())];
    rig.send(&req, ToolSource::Scanner, LoginUse::Rules, &tested)
        .await?;

    let seen = last(&rig.app, "/api/items")?;
    assert_eq!(seen.authorization, "Bearer probe");
    assert_eq!(seen.cookie("sid"), Some(&*App::sid(1)), "the rest goes on");
    Ok(())
}

/// Also what the Sequencer asks for when the token it samples is in a slot the session fills.
#[tokio::test]
async fn a_tested_session_cookie_is_left_alone_and_causes_no_login() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    let tested = [Slot::Cookie("sid".into())];
    for tool in [ToolSource::Scanner, ToolSource::Sequencer] {
        let req = request(
            "GET",
            &rig.app.url("/api/items"),
            &[("Cookie", "sid=probe")],
            "",
        );
        let sent = rig.send(&req, tool, LoginUse::Rules, &tested).await;
        assert_eq!(status(sent)?, 401);
        assert_eq!(last(&rig.app, "/api/items")?.cookie("sid"), Some("probe"));
    }
    assert_eq!(rig.app.logins(), 1);
    assert_eq!(rig.app.count("GET", "/api/items"), 3, "never sent again");
    Ok(())
}

#[tokio::test]
async fn a_tested_query_or_body_is_sent_as_written() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    let cases = [
        (
            request("GET", &rig.app.url("/api/items?q=probe"), &[], ""),
            Slot::Query("q".into()),
        ),
        (
            request(
                "POST",
                &rig.app.url("/api/items"),
                &[("Content-Type", "application/x-www-form-urlencoded")],
                "q=probe",
            ),
            Slot::Body("q".into()),
        ),
    ];
    for (req, slot) in cases {
        rig.send(&req, ToolSource::Scanner, LoginUse::Rules, &[slot])
            .await?;
        let seen = last(&rig.app, "/api/items")?;
        assert!(seen.raw.contains("q=probe"), "{}", seen.raw);
        assert_eq!(seen.cookie("sid"), Some(&*App::sid(1)));
    }
    Ok(())
}

async fn typed(rig: &Rig, cookie: &str) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let mut req = request("GET", &rig.app.url("/api/items"), &[("Cookie", cookie)], "");
    if cookie.is_empty() {
        req.headers = HeaderList::new();
    }
    let options = ReplayOptions {
        keep_typed: true,
        ..rig.options(ToolSource::Repeater, LoginUse::Rules, &[])
    };
    replay_with_options(&req, &rig.policy, &rig.store, options).await?;
    Ok(last(&rig.app, "/api/items")?
        .cookie("sid")
        .map(str::to_string))
}

#[tokio::test]
async fn the_repeater_keeps_a_credential_the_person_typed() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;

    let seen = typed(&rig, "sid=edited-by-hand").await?;

    assert_eq!(seen.as_deref(), Some("edited-by-hand"));
    Ok(())
}

#[tokio::test]
async fn the_repeater_fills_an_empty_a_marked_and_an_outdated_slot() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    let first = App::sid(1);
    assert_eq!(typed(&rig, "").await?, Some(first.clone()));
    assert_eq!(
        typed(&rig, &format!("sid={MARKER}")).await?,
        Some(first.clone())
    );

    // A new session: the old value is one Penta put there, not one to keep.
    rig.app.end_sessions();
    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    assert_eq!(
        typed(&rig, &format!("sid={first}")).await?,
        Some(App::sid(2))
    );
    Ok(())
}

#[tokio::test]
async fn a_scanner_payload_in_one_cookie_goes_beside_the_session() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    let target = AuditRequest {
        method: "GET".into(),
        url: rig.app.url("/api/search?q=1"),
        headers: HeaderList::from_iter([("Cookie", "theme=light; sid=stale")]),
        body: Vec::new(),
    };
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::XssReflected],
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    };
    run_active_audit(
        &[target],
        &cfg,
        rig.attack_context(),
        &AttackControl::default(),
        |_| {},
    )
    .await;

    let seen = rig.app.requests("GET", "/api/search");
    let good = App::sid(1);
    assert!(
        seen.iter()
            .any(|s| s.cookie("theme").is_some_and(|t| t != "light")
                && s.cookie("sid") == Some(&*good)),
        "a payload in theme went signed in"
    );
    assert!(
        seen.iter()
            .any(|s| s.cookie("sid").is_some_and(|v| v != good && v != "stale")),
        "a payload in sid was not replaced"
    );
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn a_jwt_check_sends_its_forged_tokens_not_the_session() -> TestResult {
    use base64::Engine as _;
    let encode = |part: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(part);
    let token = format!(
        "{}.{}.{}",
        encode(r#"{"alg":"HS256","typ":"JWT"}"#),
        encode(r#"{"sub":"alice"}"#),
        encode("a-signature")
    );
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    let target = AuditRequest {
        method: "GET".into(),
        url: rig.app.url("/api/items"),
        headers: HeaderList::from_iter([("Authorization", format!("Bearer {token}"))]),
        body: Vec::new(),
    };
    let variants = forge_jwt_variants(&token, &JwtForgeOptions::default())?.variants;

    run_jwt_attack(
        &target,
        &token,
        &variants,
        rig.attack_context(),
        &AttackControl::default(),
    )
    .await;

    let seen = rig.app.requests("GET", "/api/items");
    for variant in &variants {
        let forged = format!("Bearer {}", variant.token);
        assert!(
            seen.iter().any(|s| s.authorization == forged),
            "variant {} never reached the server",
            variant.id
        );
    }
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

fn intruder(url: String, cookie: &str, payloads: &[&str], retries: u8) -> IntruderAttack {
    IntruderAttack {
        request: IntruderConfig {
            method: "GET".into(),
            url_template: url,
            headers: if cookie.is_empty() {
                HeaderList::new()
            } else {
                HeaderList::from_iter([("Cookie", cookie)])
            },
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: vec![payloads.iter().map(|p| (*p).to_string()).collect()],
            max_requests: 50,
            tags: false,
        },
        payload_sets: Vec::new(),
        grep: Default::default(),
        pool: ResourcePool {
            retries,
            ..ResourcePool::default()
        },
        send_baseline: false,
    }
}

#[tokio::test]
async fn an_intruder_position_in_the_session_cookie_keeps_its_payload() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    let attack = intruder(
        rig.app.url("/api/items"),
        "sid=§x§; theme=light",
        &["first-guess", "second-guess"],
        0,
    );

    run_intruder_attack(
        &attack,
        rig.attack_context(),
        &AttackControl::default(),
        |_| {},
    )
    .await;

    let seen = sids(&rig.app, "/api/items");
    assert_eq!(seen[1..], ["first-guess", "second-guess"]);
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn an_intruder_position_elsewhere_goes_with_the_session() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    let attack = intruder(rig.app.url("/api/items?q=§x§"), "", &["one", "two"], 0);

    let result = run_intruder_attack(
        &attack,
        rig.attack_context(),
        &AttackControl::default(),
        |_| {},
    )
    .await;

    let statuses: Vec<_> = result.rows.iter().map(|r| r.status_code).collect();
    assert_eq!(statuses, [Some(200), Some(200)]);
    assert_eq!(sids(&rig.app, "/api/items"), vec![App::sid(1); 3]);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 4: when an answer fails the check
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn ten_requests_at_once_sign_in_once() -> TestResult {
    let rig = Rig::new().await?;
    let targets: Vec<String> = (0..10).map(|n| format!("/api/items?n={n}")).collect();

    let first = join_all(targets.iter().map(|t| rig.as_alice(t))).await;
    for sent in first {
        assert_eq!(status(sent)?, 200);
    }
    assert_eq!(rig.app.logins(), 1);

    rig.app.end_sessions();
    let again = join_all(targets.iter().map(|t| rig.as_alice(t))).await;
    for sent in again {
        assert_eq!(status(sent)?, 200);
    }
    assert_eq!(rig.app.logins(), 2);
    Ok(())
}

#[tokio::test]
async fn all_who_wait_take_a_failed_login_as_well() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();

    let sent = join_all((0..10).map(|_| rig.as_alice("/api/items"))).await;

    for sent in sent {
        why(sent)?;
    }
    assert_eq!(rig.app.logins(), 1);
    assert_eq!(rig.app.count("GET", "/api/items"), 0);
    Ok(())
}

#[tokio::test]
async fn a_long_run_goes_on_across_three_ended_sessions() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.lifetime(5);

    for _ in 0..20 {
        assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    }

    assert_eq!(rig.app.logins(), 4);
    Ok(())
}

#[tokio::test]
async fn a_scan_goes_on_across_ended_sessions() -> TestResult {
    let rig = Rig::new().await?;
    let mut rule = login_rule(&rig.app);
    macro_of(&mut rule)["max_per_hour"] = json!(60);
    rig.save(&[rule])?;
    rig.as_alice("/api/items").await?;
    rig.app.lifetime(4);
    let target = AuditRequest {
        method: "GET".into(),
        url: rig.app.url("/api/search?q=1&b=2&c=3"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::XssReflected],
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    };

    let report = run_active_audit(
        &[target],
        &cfg,
        rig.attack_context(),
        &AttackControl::default(),
        |_| {},
    )
    .await;

    assert!(rig.app.logins() >= 2, "{}", rig.app.logins());
    assert!(!report.untested.is_incomplete(), "{:?}", report.untested);
    assert!(!report.issues.is_empty(), "the reflection is found");
    Ok(())
}

#[tokio::test]
async fn an_answer_to_an_older_session_is_sent_again_with_the_new_one() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    rig.app.end_sessions();
    rig.app.hold("GET", "/api/slow");

    let (slow, ()) = join(rig.as_alice("/api/slow"), async {
        rig.app.held().await;
        rig.app.stop_holding();
        // Another request signs in while the first is still out.
        assert!(rig.as_alice("/api/items").await.is_ok());
        rig.app.release();
    })
    .await;

    assert_eq!(status(slow)?, 200);
    assert_eq!(rig.app.logins(), 2);
    assert_eq!(sids(&rig.app, "/api/slow"), [App::sid(1), App::sid(2)]);
    Ok(())
}

#[tokio::test]
async fn each_way_of_saying_the_session_is_over_signs_in_again() -> TestResult {
    for dead in [
        Dead::Unauthorized,
        Dead::Forbidden,
        Dead::SignInPage,
        Dead::Redirect,
    ] {
        let rig = Rig::new().await?;
        rig.app.dead(dead);
        rig.as_alice("/api/items").await?;
        rig.app.end_sessions();

        let sent = rig.as_alice("/api/items").await?;

        assert_eq!(sent.status_code, 200, "{dead:?}");
        assert!(sent.body_utf8.contains("item list"), "{dead:?}");
        assert_eq!(rig.app.logins(), 2, "{dead:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_refusal_while_the_check_page_is_signed_in_is_returned() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;

    let sent = rig.as_alice("/forbidden").await;

    assert_eq!(status(sent)?, 403);
    assert_eq!(rig.app.logins(), 1);
    assert_eq!(rig.app.count("GET", "/forbidden"), 1);
    Ok(())
}

#[tokio::test]
async fn a_check_page_that_cannot_answer_starts_no_login_and_counts_nothing() -> TestResult {
    for page in [Page::Status(429), Page::Status(503), Page::Silent] {
        let rig = Rig::new().await?;
        rig.as_alice("/api/items").await?;
        rig.app.end_sessions();
        rig.app.page(page);

        for _ in 0..4 {
            assert_eq!(status(rig.as_alice("/api/items").await)?, 401, "{page:?}");
        }

        assert_eq!(rig.app.logins(), 1, "{page:?}");
        assert!(
            matches!(rig.state()?, LoginState::SignedIn { .. }),
            "{page:?}: {:?}",
            rig.state()?
        );
        rig.app.page(Page::Normal);
        assert_eq!(status(rig.as_alice("/api/items").await)?, 200, "{page:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_request_that_passed_when_sent_again_stands_in_for_a_check_page() -> TestResult {
    let rig = Rig::new().await?;
    rig.save(&[without_page(&rig.app)])?;
    rig.as_alice("/api/items").await?;
    // Refused, then passed under a new session: it is known to need one.
    rig.app.end_sessions();
    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    assert_eq!(rig.app.logins(), 2);
    assert_eq!(rig.app.count("GET", "/api/items"), 3);

    assert_eq!(status(rig.as_alice("/forbidden").await)?, 403);

    assert_eq!(rig.app.logins(), 2);
    assert_eq!(rig.app.count("GET", "/api/items"), 4);
    // And it says when the session is over.
    rig.app.end_sessions();
    assert_eq!(status(rig.as_alice("/api/other").await)?, 200);
    assert_eq!(rig.app.logins(), 3);
    Ok(())
}

#[tokio::test]
async fn without_any_page_forbidden_paths_do_not_sign_in_one_each() -> TestResult {
    let rig = Rig::new().await?;
    rig.save(&[without_page(&rig.app)])?;

    for n in 0..10 {
        let _ = rig.as_alice(&format!("/forbidden/{n}")).await;
    }

    assert!(rig.app.logins() <= 3, "{}", rig.app.logins());
    Ok(())
}

#[tokio::test]
async fn the_same_request_failing_twice_signs_in_no_more() -> TestResult {
    let rig = Rig::new().await?;
    rig.save(&[without_page(&rig.app)])?;

    let first = rig.as_alice("/forbidden").await;
    let after_first = rig.app.logins();
    let sent_first = rig.app.count("GET", "/forbidden");
    let _ = rig.as_alice("/forbidden").await;

    // The login to have a session; the refusal under it asks for no other.
    assert_eq!(after_first, 1, "{first:?}");
    assert_eq!(sent_first, 1);
    assert_eq!(rig.app.logins(), after_first);
    assert_eq!(rig.app.count("GET", "/forbidden"), sent_first + 1);
    Ok(())
}

#[tokio::test]
async fn a_post_refused_with_401_is_sent_again_and_creates_once() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    rig.app.end_sessions();

    let sent = rig.acting("POST", "/api/create", "title=a").await;

    assert_eq!(status(sent)?, 201);
    assert_eq!(rig.app.count("POST", "/api/create"), 2);
    assert_eq!(rig.app.created(), 1);
    Ok(())
}

#[tokio::test]
async fn a_change_answered_by_redirect_or_page_is_never_sent_twice() -> TestResult {
    let changes = [
        ("POST", "/api/create", "title=a"),
        ("GET", "/api/create?_method=DELETE", ""),
    ];
    for (method, target, body) in changes {
        for (dead, first) in [(Dead::Redirect, 302), (Dead::SignInPage, 200)] {
            let rig = Rig::new().await?;
            rig.app.dead(dead);
            rig.as_alice("/api/items").await?;
            rig.app.end_sessions();

            let sent = rig.acting(method, target, body).await;

            assert_eq!(status(sent)?, first, "{method} {target} {dead:?}");
            assert_eq!(
                rig.app.count(method, "/api/create"),
                1,
                "{method} {target} {dead:?}"
            );
            assert_eq!(rig.app.logins(), 2, "signed in for what comes next");
        }
    }
    Ok(())
}

#[tokio::test]
async fn an_intruder_never_sends_a_request_again_because_it_could_not_sign_in() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();
    let mut attack = intruder(rig.app.url("/api/create?q=§x§"), "", &["a", "b"], 3);
    attack.request.method = "POST".into();

    run_intruder_attack(
        &attack,
        rig.attack_context(),
        &AttackControl::default(),
        |_| {},
    )
    .await;

    assert!(
        rig.app.count("POST", "/api/create") <= 1,
        "{}",
        rig.app.count("POST", "/api/create")
    );
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn a_dead_answer_that_was_not_cleared_is_never_read_as_clean() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;
    rig.app.end_sessions();
    rig.app.page(Page::Status(503));
    let target = AuditRequest {
        method: "GET".into(),
        url: rig.app.url("/api/search?q=1"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::XssReflected],
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    };

    run_active_audit(
        &[target],
        &cfg,
        rig.attack_context(),
        &AttackControl::default(),
        |_| {},
    )
    .await;

    let verdicts = rig.verdicts()?;
    assert!(
        !verdicts.iter().any(|(outcome, _)| outcome == "no_issue"),
        "{verdicts:?}"
    );
    assert!(
        verdicts.contains(&("unclear".into(), "session_expired".into())),
        "{verdicts:?}"
    );
    Ok(())
}

// Section 4, what a good login is.

#[tokio::test]
async fn a_login_that_signs_in_the_cookie_already_there_is_good() -> TestResult {
    let rig = Rig::new().await?;
    let mut rule = login_rule(&rig.app);
    macro_of(&mut rule)["steps"][1]["extractor"] = json!({ "kind": "set_cookie_only" });
    rig.save(&[rule])?;
    rig.app.login(Login::UpgradesCookie);

    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    assert_eq!(
        last(&rig.app, "/api/items")?.cookie("pre"),
        Some("PreCookie4410")
    );
    Ok(())
}

#[tokio::test]
async fn steps_accepted_but_still_signed_out_is_a_failed_login() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.page(Page::NeverSignedIn);

    let why_first = why(rig.as_alice("/api/items").await)?;

    assert_eq!(why_first, SignInWhy::StillSignedOut);
    assert_eq!(rig.app.count("GET", "/api/items"), 0);
    let _ = rig.as_alice("/api/items").await;
    let _ = rig.as_alice("/api/items").await;
    assert_eq!(why(rig.as_alice("/api/items").await)?, SignInWhy::Stopped);
    assert_eq!(rig.app.logins(), 3);
    Ok(())
}

#[tokio::test]
async fn a_token_the_step_does_not_hold_fails_the_login() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.login(Login::NoToken);

    let why = why(rig.as_alice("/api/items").await)?;

    assert!(matches!(why, SignInWhy::NoToken { .. }), "{why:?}");
    assert_eq!(rig.app.count("GET", "/api/items"), 0);
    Ok(())
}

#[tokio::test]
async fn a_server_silent_after_the_password_counts_as_a_failure() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.login(Login::Silent);

    for _ in 0..3 {
        let why = why(rig.as_alice("/api/items").await)?;
        assert!(matches!(why, SignInWhy::NoAnswer { .. }), "{why:?}");
    }
    assert_eq!(why(rig.as_alice("/api/items").await)?, SignInWhy::Stopped);
    assert_eq!(rig.app.logins(), 3);
    Ok(())
}

/// Give up on a send once the server holds `method path`, as a closed tool would.
async fn cut_at(rig: &Rig, method: &str, path: &str) -> TestResult {
    rig.app.hold(method, path);
    let mut send = Box::pin(rig.as_alice("/api/items"));
    tokio::select! {
        sent = &mut send => return Err(format!("not held: {sent:?}").into()),
        () = rig.app.held() => {}
    }
    drop(send);
    rig.app.stop_holding();
    rig.app.release();
    Ok(())
}

#[tokio::test]
async fn a_login_cut_before_the_password_frees_the_next_and_counts_nothing() -> TestResult {
    let rig = Rig::new().await?;
    for _ in 0..3 {
        cut_at(&rig, "GET", "/login/form").await?;
    }

    let sent = tokio::time::timeout(Duration::from_secs(20), rig.as_alice("/api/items")).await?;

    assert_eq!(status(sent)?, 200);
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn logins_cut_after_the_password_count_as_failures() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();
    for _ in 0..3 {
        cut_at(&rig, "POST", "/login").await?;
        // Past any step's timeout, should an attempt still be open.
        rig.advance(10 * 60_000);
    }

    let sent = tokio::time::timeout(Duration::from_secs(20), rig.as_alice("/api/items")).await?;

    assert_eq!(why(sent)?, SignInWhy::Stopped);
    assert_eq!(rig.app.logins(), 3);
    Ok(())
}

// Section 4 and 8: steps need scope.

#[tokio::test]
async fn a_step_out_of_scope_is_refused_by_policy_and_counts_nothing() -> TestResult {
    let mut rig = Rig::new().await?;
    rig.policy = ScopePolicy::new(vec!["elsewhere.test".into()], vec![], true);
    let ctx = rig.login_context();
    for _ in 0..4 {
        let refused = rig
            .registry
            .lease(&ctx, LoginUse::Account("alice"), &rig.app.url("/api/items"))
            .await;
        let Err(refused) = refused else {
            return Err("a step out of scope was sent".into());
        };
        assert_eq!(refused.why, SignInWhy::Policy);
        assert_eq!(refused.account, "alice");
    }
    assert!(rig.app.seen().is_empty());

    rig.policy = ScopePolicy::new(vec![rig.app.addr.to_string()], vec![], true);
    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    Ok(())
}

#[tokio::test]
async fn a_policy_refusal_is_not_handed_to_a_caller_with_another_scope() -> TestResult {
    let rig = Rig::new().await?;
    let narrow = ScopePolicy::new(vec!["elsewhere.test".into()], vec![], true);
    let ctx = LoginContext {
        policy: &narrow,
        ..rig.login_context()
    };
    let url = rig.app.url("/api/items");

    let (refused, sent) = join(
        rig.registry.lease(&ctx, LoginUse::Account("alice"), &url),
        rig.as_alice("/api/items"),
    )
    .await;

    assert!(matches!(refused, Err(e) if e.why == SignInWhy::Policy));
    assert_eq!(status(sent)?, 200);
    Ok(())
}

#[tokio::test]
async fn the_login_is_in_history_as_login_traffic() -> TestResult {
    let rig = Rig::new().await?;
    rig.as_alice("/api/items").await?;

    let rows = rig.store.list_traffic(100)?;
    let login: Vec<_> = rows
        .iter()
        .filter(|r| r.tool == TrafficTool::Login)
        .collect();
    let paths: Vec<&str> = login.iter().map(|r| r.path.as_str()).collect();
    assert!(paths.contains(&"/login/form"), "{paths:?}");
    let posted = login
        .iter()
        .find(|r| r.method == "POST")
        .ok_or("no password step")?;
    let hash = posted.request_blob_hash.as_deref().ok_or("no body")?;
    let body = String::from_utf8(rig.blobs.get(hash)?)?;
    assert!(body.contains("{{secret:"), "{body}");
    assert!(!body.contains(PASSWORD), "{body}");
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 5: limits
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn three_wrong_passwords_stop_the_login() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();

    for _ in 0..3 {
        why(rig.as_alice("/api/items").await)?;
    }
    for _ in 0..3 {
        assert_eq!(why(rig.as_alice("/api/items").await)?, SignInWhy::Stopped);
    }

    assert_eq!(rig.app.logins(), 3);
    assert_eq!(rig.state()?, LoginState::Stopped);
    Ok(())
}

#[tokio::test]
async fn a_good_login_starts_the_failures_over() -> TestResult {
    let rig = Rig::new().await?;
    for _ in 0..2 {
        rig.app.change_password();
        why(rig.as_alice("/api/items").await)?;
        why(rig.as_alice("/api/items").await)?;
        rig.app.restore_password();
        assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
        rig.app.end_sessions();
    }
    Ok(())
}

#[tokio::test]
async fn a_stop_outlives_a_restart_and_the_days_after() -> TestResult {
    let mut rig = Rig::new().await?;
    rig.app.change_password();
    for _ in 0..3 {
        why(rig.as_alice("/api/items").await)?;
    }
    rig.app.restore_password();

    rig.restart()?;
    assert_eq!(rig.state()?, LoginState::Stopped);
    assert_eq!(why(rig.as_alice("/api/items").await)?, SignInWhy::Stopped);
    rig.advance(48 * HOUR);
    rig.restart()?;
    assert_eq!(why(rig.as_alice("/api/items").await)?, SignInWhy::Stopped);
    assert_eq!(rig.app.logins(), 3);
    Ok(())
}

#[tokio::test]
async fn saving_the_same_login_does_not_end_a_stop_but_changing_it_does() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();
    for _ in 0..3 {
        why(rig.as_alice("/api/items").await)?;
    }
    rig.app.restore_password();

    let same = rig.stored()?;
    rig.save(&same)?;
    assert_eq!(why(rig.as_alice("/api/items").await)?, SignInWhy::Stopped);

    let mut changed = rig.stored()?;
    macro_of(&mut changed[0])["check"]["page"]["holds"] = json!("signed in as");
    rig.save(&changed)?;
    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    Ok(())
}

#[tokio::test]
async fn a_successful_test_ends_a_stop_and_a_failed_one_does_not() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();
    for _ in 0..3 {
        why(rig.as_alice("/api/items").await)?;
    }

    // The server's own count starts over, as after its lockout window.
    rig.app.restore_password();
    rig.app.change_password();
    assert!(rig.test().await.outcome.is_err());
    assert_eq!(rig.state()?, LoginState::Stopped);
    assert_eq!(rig.app.logins(), 4, "a test is sent while stopped");

    rig.app.restore_password();
    assert!(rig.test().await.outcome.is_ok());
    assert!(matches!(rig.state()?, LoginState::SignedIn { .. }));
    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    Ok(())
}

#[tokio::test]
async fn the_hourly_limit_holds_until_the_hour_is_past_even_after_a_restart() -> TestResult {
    let mut rig = Rig::new().await?;
    let mut rule = login_rule(&rig.app);
    macro_of(&mut rule)["max_per_hour"] = json!(2);
    rig.save(&[rule])?;
    for _ in 0..2 {
        assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
        rig.app.end_sessions();
        rig.advance(60_000);
    }
    let sent_before = rig.app.count("GET", "/login/form");

    let SignInWhy::HourlyLimit { until_ms } = why(rig.as_alice("/api/items").await)? else {
        return Err("not the hourly limit".into());
    };
    assert_eq!(until_ms, START + HOUR);
    assert_eq!(rig.state()?, LoginState::Waiting { until_ms });
    rig.restart()?;
    assert!(matches!(
        why(rig.as_alice("/api/items").await)?,
        SignInWhy::HourlyLimit { .. }
    ));
    // A test keeps the hourly limit.
    assert!(matches!(
        rig.test().await.outcome,
        Err(SignInWhy::HourlyLimit { .. })
    ));
    assert_eq!(rig.app.count("GET", "/login/form"), sent_before);
    assert_eq!(rig.app.logins(), 2);

    rig.now.store(until_ms + 1, Ordering::SeqCst);
    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    assert_eq!(rig.app.logins(), 3);
    Ok(())
}

#[tokio::test]
async fn tests_count_toward_the_hourly_limit() -> TestResult {
    let rig = Rig::new().await?;
    let mut rule = login_rule(&rig.app);
    macro_of(&mut rule)["max_per_hour"] = json!(1);
    rig.save(&[rule])?;
    assert!(rig.test().await.outcome.is_ok());
    rig.app.end_sessions();

    assert!(matches!(
        why(rig.as_alice("/api/items").await)?,
        SignInWhy::HourlyLimit { .. }
    ));
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

/// A second Penta on the same database file: its own store and registry.
async fn beside(rig: &Rig) -> Result<SignInWhy, Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open(rig.database())?;
    let registry = open_registry(&rig.now);
    let ctx = LoginContext {
        store: &store,
        ..rig.login_context()
    };
    match registry
        .lease(&ctx, LoginUse::Account("alice"), &rig.app.url("/api/items"))
        .await
    {
        Err(failed) => Ok(failed.why),
        Ok(_) => Err("signed in with a wrong password".into()),
    }
}

#[tokio::test]
async fn two_processes_never_send_a_fourth_wrong_password() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();
    for _ in 0..2 {
        why(rig.as_alice("/api/items").await)?;
    }

    let (first, second) = join(rig.as_alice("/api/items"), beside(&rig)).await;

    why(first)?;
    second?;
    assert_eq!(rig.app.logins(), 3);
    assert_eq!(rig.state()?, LoginState::Stopped);
    Ok(())
}

#[tokio::test]
async fn a_login_in_flight_makes_another_process_wait_for_its_outcome() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();
    for _ in 0..2 {
        why(rig.as_alice("/api/items").await)?;
    }
    rig.app.hold("POST", "/login");

    let (first, second) = join(rig.as_alice("/api/items"), async {
        rig.app.held().await;
        rig.app.stop_holding();
        let (second, ()) = join(beside(&rig), async {
            // The other has been polled, and has found the attempt open.
            tokio::task::yield_now().await;
            rig.app.release();
        })
        .await;
        second
    })
    .await;

    why(first)?;
    assert_eq!(
        second?,
        SignInWhy::Stopped,
        "it read what the first one got"
    );
    assert_eq!(rig.app.logins(), 3);
    Ok(())
}

#[tokio::test]
async fn the_state_of_a_login_is_never_then_signed_in() -> TestResult {
    let rig = Rig::new().await?;
    assert_eq!(rig.state()?, LoginState::Never);

    rig.advance(5_000);
    rig.as_alice("/api/items").await?;

    assert_eq!(
        rig.state()?,
        LoginState::SignedIn {
            at_ms: rig.clock(),
            proven: true,
        }
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Sections 9 and 10: Test login
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn test_login_reports_each_step_and_the_check() -> TestResult {
    let rig = Rig::new().await?;

    let report = rig.test().await;

    assert!(report.outcome.is_ok(), "{:?}", report.outcome);
    assert_eq!(report.steps.len(), 2);
    assert!(report.steps.iter().all(|s| s.passed));
    assert_eq!(report.check, CheckResult::Passed);
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn test_login_shows_the_step_that_failed() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();

    let report = rig.test().await;

    assert!(matches!(
        report.outcome,
        Err(SignInWhy::Status { status: 401, .. })
    ));
    let passed: Vec<bool> = report.steps.iter().map(|s| s.passed).collect();
    assert_eq!(passed, [true, false]);
    assert_ne!(report.check, CheckResult::Passed);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 6: secrets
// ---------------------------------------------------------------------------------------------

/// A step that carries a secret in each place one is sealed from.
fn secretive_step(app: &App) -> Value {
    json!({
        "method": "POST",
        "url": format!(
            "http://svc:UrlSecret71@{}/login?client_secret=QuerySecret72",
            app.addr
        ),
        "headers": [
            ["Content-Type", "application/json"],
            ["Authorization", "Basic HeaderSecret73"]
        ],
        "body": r#"{"user":"alice","password":"JsonSecret74"}"#,
        "extractor": { "kind": "set_cookie_only" }
    })
}

#[tokio::test]
async fn saving_takes_the_secret_values_out_of_the_steps() -> TestResult {
    let rig = Rig::new().await?;
    let mut rule = login_rule(&rig.app);
    macro_of(&mut rule)["steps"] = json!([password_step(&rig.app), secretive_step(&rig.app)]);
    rig.save(&[rule])?;

    let stored = rig.store.session_rules_json()?.join("\n");
    for secret in [
        PASSWORD,
        "UrlSecret71",
        "QuerySecret72",
        "HeaderSecret73",
        "JsonSecret74",
    ] {
        assert!(!stored.contains(secret), "{secret} in {stored}");
    }
    assert!(stored.contains("{{secret:"), "{stored}");
    assert!(stored.contains("user=alice"), "the rest stays: {stored}");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn the_values_are_in_a_file_only_the_owner_reads() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;
    let rig = Rig::new().await?;

    let saved = proxy::secret_folder(rig.dir.path()).ok_or("no home")?;
    let file = saved.join(SECRETS_FILE);

    assert_eq!(std::fs::metadata(file)?.permissions().mode() & 0o777, 0o600);
    for entry in std::fs::read_dir(rig.dir.path())? {
        let name = entry?.file_name();
        assert!(
            !name.to_string_lossy().starts_with(".penta-vault-logins"),
            "{name:?} in the workspace folder"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_saved_login_still_signs_in_after_a_restart() -> TestResult {
    let mut rig = Rig::new().await?;
    rig.restart()?;
    // Saved back as loaded, placeholders and all, the values are kept.
    let same = rig.stored()?;
    rig.save(&same)?;

    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    assert!(last(&rig.app, "/login")?.raw.contains(PASSWORD));
    Ok(())
}

#[tokio::test]
async fn a_named_secret_is_asked_for_until_it_is_given() -> TestResult {
    let rig = Rig::new().await?;
    let mut rule = login_rule(&rig.app);
    macro_of(&mut rule)["steps"][1]["body"] = json!("user=alice&password={{secret:team-code}}");
    rig.save(&[rule])?;

    assert_eq!(rig.state()?, LoginState::NeedsSecret);
    assert_eq!(
        why(rig.as_alice("/api/items").await)?,
        SignInWhy::NeedsSecret
    );
    assert!(rig.app.seen().is_empty(), "the login does not run");

    set_login_secret(&rig.store, "r-alice", "team-code", PASSWORD)?;
    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    assert!(!rig.store.session_rules_json()?.join("").contains(PASSWORD));
    Ok(())
}

#[tokio::test]
async fn a_changed_step_asks_for_its_password_again() -> TestResult {
    let rig = Rig::new().await?;
    let edits: [(&str, Value); 2] = [
        ("url", json!(rig.app.url("/comments"))),
        (
            "headers",
            json!([
                ["Content-Type", "application/x-www-form-urlencoded"],
                ["X-Extra", "1"]
            ]),
        ),
    ];
    let saved = rig.stored()?;
    for (field, value) in edits {
        let mut rules = saved.clone();
        macro_of(&mut rules[0])["steps"][1][field] = value;
        rig.save(&rules)?;

        assert_eq!(
            why(rig.as_alice("/api/items").await)?,
            SignInWhy::NeedsSecret,
            "{field}"
        );
        assert!(rig.app.seen().is_empty(), "{field}: the login does not run");
    }
    Ok(())
}

#[tokio::test]
async fn an_old_rule_is_sealed_when_the_workspace_opens() -> TestResult {
    let app = App::start().await?;
    let old = login_rule(&app).to_string();
    let mut rig = Rig::bare(app)?;
    rig.store.replace_session_rules_json(&[old])?;
    rig.restart()?;

    seal_stored_logins(&rig.store)?;

    assert!(!rig.store.session_rules_json()?.join("").contains(PASSWORD));
    for (name, bytes) in workspace_files(rig.dir.path())? {
        assert!(!holds(&bytes, PASSWORD), "password left in {name}");
    }
    // The permission came with it.
    assert!(rig.rules()?.iter().all(|r| r.enabled));
    assert_eq!(status(rig.as_alice("/api/items").await)?, 200);
    Ok(())
}

#[tokio::test]
async fn a_received_copy_asks_for_the_password() -> TestResult {
    let Rig {
        app,
        dir,
        store,
        registry,
        ..
    } = Rig::new().await?;
    drop((registry, store));
    let mut copy = Rig::bare(app)?;
    copy.store = WorkspaceStore::open_in_memory()?;
    for name in [
        "workspace.sqlite",
        "workspace.sqlite-wal",
        "workspace.sqlite-shm",
    ] {
        let own = copy.dir.path().join(name);
        if own.exists() {
            std::fs::remove_file(own)?;
        }
    }
    for name in ["workspace.sqlite", "workspace.sqlite-wal"] {
        let from = dir.path().join(name);
        if from.exists() {
            std::fs::copy(from, copy.dir.path().join(name))?;
        }
    }
    copy.restart()?;
    assert!(copy.rules()?.iter().all(|r| !r.enabled), "not allowed here");
    for grant in copy.store.inactive_grants()? {
        copy.store.accept_grant(&grant.digest)?;
    }

    assert_eq!(copy.state()?, LoginState::NeedsSecret);
    assert_eq!(
        why(copy.as_alice("/api/items").await)?,
        SignInWhy::NeedsSecret
    );
    assert!(copy.app.seen().is_empty());
    Ok(())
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

#[tokio::test]
async fn nothing_kept_or_exported_holds_the_password_or_the_session() -> TestResult {
    use std::io::Read as _;
    let rig = Rig::new().await?;
    rig.app.needs_bearer();
    let mut events = rig.bus.subscribe();
    let mut returned = Vec::new();
    for target in ["/api/echo", "/api/rotate", "/api/echo"] {
        let sent = rig.as_alice(target).await?;
        assert_eq!(sent.status_code, 200);
        returned.push(format!("{:?} {}", sent.headers, sent.body_utf8));
    }
    rig.app.end_sessions();
    returned.push(rig.as_alice("/api/echo").await?.body_utf8);
    rig.app.change_password();
    rig.app.end_sessions();
    let failed = rig.as_alice("/api/echo").await;
    returned.push(format!("{failed:?}"));
    if let Err(err) = &failed {
        returned.push(err.to_string());
    }

    let mut secrets = rig.app.issued();
    secrets.push(PASSWORD.to_string());
    // Two sessions of three values and one rotated cookie.
    assert!(secrets.len() >= 8, "{secrets:?}");

    let mut published = Vec::new();
    while let Ok(event) = events.try_recv() {
        published.push(event);
    }
    let rows = rig.store.list_traffic(1_000)?;
    let har = domain::har::export_traffic_har(&rows, Some(&rig.blobs));
    let out = tempfile::tempdir()?;
    let archive = out.path().join("workspace.tar.gz");
    domain::archive::export_workspace_archive(rig.dir.path(), &archive, START)?;
    let mut unpacked = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&archive)?).read_to_end(&mut unpacked)?;
    assert!(!holds(&unpacked, SECRETS_FILE), "the values were packed");

    let mut kept = workspace_files(rig.dir.path())?;
    kept.push(("events".into(), serde_json::to_vec(&published)?));
    kept.push((
        "stored events".into(),
        serde_json::to_vec(&rig.store.list_events(10_000)?)?,
    ));
    kept.push(("HAR export".into(), serde_json::to_vec(&har)?));
    kept.push(("archive".into(), unpacked));
    kept.push((
        "answers and errors".into(),
        returned.join("\n").into_bytes(),
    ));
    for (name, bytes) in &kept {
        for secret in &secrets {
            assert!(!holds(bytes, secret), "{secret} found in {name}");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 7: when it cannot sign in
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_repeater_is_shown_the_first_answer_and_the_reason() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();
    let req = request("GET", &rig.app.url("/api/items"), &[], "");

    let sent = rig
        .send(&req, ToolSource::Repeater, LoginUse::Rules, &[])
        .await;

    let Err(ReplayError::SignIn {
        account,
        why,
        answer,
    }) = sent
    else {
        return Err("no failed sign-in".into());
    };
    assert_eq!(account, "alice");
    assert!(!why.to_string().is_empty());
    assert_eq!(answer.map(|a| a.status_code), Some(401));
    assert_eq!(rig.app.count("GET", "/api/items"), 1);
    Ok(())
}

fn scan_targets(app: &App) -> Vec<AuditRequest> {
    [
        "/api/a?q=1",
        "/api/b?q=1",
        "/api/c?q=1",
        "/api/d?q=1",
        "/api/e?q=1",
    ]
    .iter()
    .map(|target| AuditRequest {
        method: "GET".into(),
        url: app.url(target),
        headers: HeaderList::new(),
        body: Vec::new(),
    })
    .collect()
}

#[tokio::test]
async fn a_scan_that_cannot_sign_in_ends_incomplete() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::XssReflected],
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    };

    let report = run_active_audit(
        &scan_targets(&rig.app),
        &cfg,
        rig.attack_context(),
        &AttackControl::default(),
        |_| {},
    )
    .await;

    assert!(report.untested.is_incomplete());
    assert!(report.untested.count(UntestedReason::SignInFailed) >= 4);
    assert!(report.issues.is_empty());
    assert!(rig.app.logins() <= 3, "{}", rig.app.logins());
    assert_eq!(rig.app.count("GET", "/api/e"), 0, "the rest is not sent");
    let verdicts = rig.verdicts()?;
    assert!(
        !verdicts.iter().any(|(outcome, _)| outcome == "no_issue"),
        "{verdicts:?}"
    );
    Ok(())
}

#[tokio::test]
async fn param_mining_that_cannot_sign_in_ends_incomplete() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();

    let report = run_param_miner(
        &scan_targets(&rig.app),
        &ParamMinerConfig::default(),
        rig.attack_context(),
        &AttackControl::default(),
        |_| {},
    )
    .await;

    assert!(report.untested.count(UntestedReason::SignInFailed) >= 4);
    assert!(report.discovered.is_empty());
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn an_api_scan_that_cannot_sign_in_lists_the_rest_as_untested() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();

    let report = run_api_scan(
        &scan_targets(&rig.app),
        ApiScanOptions::default(),
        rig.attack_context(),
        &AttackControl::default(),
        |_| {},
    )
    .await;

    assert!(report.untested.is_incomplete());
    assert!(report.untested.count(UntestedReason::SignInFailed) >= 4);
    assert_eq!(rig.app.logins(), 1);
    assert_eq!(rig.app.count("GET", "/api/e"), 0, "the rest is not sent");
    Ok(())
}

#[tokio::test]
async fn an_intruder_that_cannot_sign_in_stops_keeps_its_rows_and_names_the_account() -> TestResult
{
    let rig = Rig::new().await?;
    rig.app.lifetime(2);
    rig.as_alice("/api/items").await?;
    rig.app.end_sessions();
    rig.as_alice("/api/items").await?;
    // Two answers from the next session, then the password no longer works.
    rig.app.end_sessions();
    rig.as_alice("/api/items").await?;
    rig.app.change_password();
    let attack = intruder(
        rig.app.url("/api/search?q=§x§"),
        "",
        &["1", "2", "3", "4", "5", "6", "7", "8"],
        2,
    );

    let result = run_intruder_attack(
        &attack,
        rig.attack_context(),
        &AttackControl::default(),
        |_| {},
    )
    .await;

    assert_eq!(result.rows.first().and_then(|r| r.status_code), Some(200));
    assert!(rig.app.count("GET", "/api/search") <= 3, "it went on");
    assert!(result.total_sent < 8, "{}", result.total_sent);
    let told = serde_json::to_string(&result)?;
    assert!(told.contains("alice"), "{told}");
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Ways to take the token
// ---------------------------------------------------------------------------------------------

/// Alice's two steps with `extractor` on the password step, signing in on a 401 and nothing else.
fn taking(app: &App, extractor: Value) -> Value {
    let mut rule = without_page(app);
    let login = macro_of(&mut rule);
    login["account"] = Value::Null;
    login["check"] = json!({ "invalid_statuses": [401] });
    login["steps"][1]["extractor"] = extractor;
    rule
}

fn bearer(mut extractor: Value) -> Value {
    extractor["header_name"] = json!("Authorization");
    extractor["value_prefix"] = json!("Bearer ");
    extractor
}

#[tokio::test]
async fn every_way_of_taking_the_token_signs_in_once_after_a_401() -> TestResult {
    for (extractor, login, needs_bearer) in [
        (
            bearer(json!({ "kind": "json_pointer", "pointer": "/token" })),
            Login::Normal,
            true,
        ),
        (
            bearer(json!({ "kind": "regex", "pattern": "\"token\":\"([^\"]+)\"" })),
            Login::Normal,
            true,
        ),
        (
            bearer(json!({ "kind": "header", "name": "X-Auth-Token" })),
            Login::TokenInHeader,
            true,
        ),
        (json!({ "kind": "set_cookie_only" }), Login::Normal, false),
    ] {
        let app = App::start().await?;
        let rule = taking(&app, extractor.clone());
        let rig = Rig::bare(app)?;
        rig.save(&[rule])?;
        rig.app.login(login);
        if needs_bearer {
            rig.app.needs_bearer();
        }

        let answered = rig.get("/api/echo").await?;
        assert_eq!(answered.status_code, 200, "{extractor}");
        assert_eq!(rig.app.logins(), 1, "{extractor}");
        assert_eq!(rig.app.count("GET", "/api/echo"), 2, "{extractor}");
        let sent = last(&rig.app, "/api/echo")?;
        assert_eq!(
            sent.cookie("sid"),
            Some(App::sid(1).as_str()),
            "{extractor}"
        );
        if needs_bearer {
            assert_eq!(sent.authorization, format!("Bearer {}", App::token(1)));
        }
        // The token is in no recorded answer, the header one included.
        for row in rig.store.list_traffic(100)? {
            assert!(
                !row.response_headers_json.contains(&App::token(1)),
                "{row:?}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_pattern_that_finds_nothing_says_which_step_and_does_not_loop() -> TestResult {
    for extractor in [
        bearer(json!({ "kind": "json_pointer", "pointer": "/nope" })),
        bearer(json!({ "kind": "regex", "pattern": "nope=([a-z]+)" })),
        bearer(json!({ "kind": "header", "name": "X-Nope" })),
    ] {
        let app = App::start().await?;
        let rule = taking(&app, extractor.clone());
        let rig = Rig::bare(app)?;
        rig.save(&[rule])?;
        rig.app.needs_bearer();

        let why = why(rig.get("/api/items").await)?;
        assert!(matches!(why, SignInWhy::NoToken { step: 2 }), "{why:?}");
        assert_eq!(rig.app.logins(), 1, "{extractor}");
        assert_eq!(rig.app.count("GET", "/api/items"), 1, "{extractor}");
    }
    Ok(())
}

#[tokio::test]
async fn an_extractor_that_cannot_run_is_refused_when_saved() -> TestResult {
    let rig = Rig::new().await?;
    for extractor in [
        bearer(json!({ "kind": "json_pointer", "pointer": "token" })),
        bearer(json!({ "kind": "regex", "pattern": "(" })),
        bearer(json!({ "kind": "regex", "pattern": "" })),
        bearer(json!({ "kind": "regex", "pattern": "a{1000}{1000}" })),
        bearer(json!({ "kind": "header", "name": "" })),
    ] {
        let rule = taking(&rig.app, extractor.clone());
        assert!(rig.save(&[rule]).is_err(), "{extractor}");
    }
    Ok(())
}
