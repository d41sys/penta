//! Act as an account that stays signed in (S18, part B1): `send_as` and the access check, told
//! by what the server saw, the verdict, and what the workspace holds. No case sleeps: the
//! registry is given its clock.
//!
//! Sections are those of the contract.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use futures_util::future::join_all;
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use protect::{AccessBundle, AgentVaultBroker};
use proxy::authz::{
    AccountUse, AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzResult, AuthzSessions,
    AuthzVariant, AuthzVerdict, check_authorization,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::session_rules::{SessionRule, save_session_rules};
use proxy::suite::ToolSource;
use proxy::{
    AccountAnswer, AccountLogin, AccountSend, Caller, LoginBudget, LoginContext, NotUsable,
    ReplayError, ReplayOptions, ReplayRequest, ReplayResponse, SessionRegistry, SignInMode,
    SignInWhy, Slot, Standing, account_login, replay_with_options, send_as, strip_all_sessions,
    unsafe_to_follow,
};
use serde_json::{Value, json};
use url::Url;

use AuthzVerdict::{Bypassed, Enforced, Expired, Uncertain};

use super::login_app::{
    ADMIN_BEARER, App, BOB_PASSWORD, Dead, JAR_COOKIE, Login, PASSWORD, Page, Seen,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Outcome<T> = Result<T, Box<dyn std::error::Error>>;
/// What `send_as` answered.
type Sent = Result<AccountAnswer, ReplayError>;

const HOUR: i64 = 3_600_000;
const SECRETS_FILE: &str = ".penta-vault-logins.json";
/// The session cookie of the captured request, which no replay may carry.
const CAPTURED: &str = "CapturedSid99zz";
/// Alice's object as the app answers it, which is what was captured.
const ALICE_OBJECT: &str = r#"{"object":"alice-1","email":"alice.lee@corp.test","total":975}"#;

// ---------------------------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------------------------

/// The login of `account`, which types `user` and `password`. A 403 is not in its check: that
/// is for the caller's own reading of a refusal.
fn login_rule(app: &App, account: &str, user: &str, password: &str) -> Value {
    json!({
        "id": format!("r-{account}"),
        "name": format!("{account} login"),
        "enabled": true,
        "tools": ["scanner", "intruder", "repeater", "sequencer"],
        "url_scope": "",
        "actions": [{
            "kind": "login_macro",
            "steps": [
                {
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
                },
                {
                    "method": "POST",
                    "url": app.url("/login"),
                    "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
                    "body": format!("user={user}&password={password}"),
                    "extractor": {
                        "kind": "json_pointer",
                        "pointer": "/token",
                        "header_name": "Authorization",
                        "value_prefix": "Bearer "
                    }
                }
            ],
            "check": {
                "invalid_statuses": [401],
                "invalid_body_regex": "Please sign in",
                "sign_in_redirect": true,
                "page": { "url": app.url("/me"), "holds": format!("signed in as {user}") }
            },
            "account": account,
            "hosts": [app.origin()],
            "max_per_hour": 10
        }]
    })
}

fn alice(app: &App) -> Value {
    login_rule(app, "alice", "alice", PASSWORD)
}

fn bob(app: &App) -> Value {
    login_rule(app, "bob", "bob", BOB_PASSWORD)
}

fn macro_of(rule: &mut Value) -> &mut Value {
    &mut rule["actions"][0]
}

/// The login of `account` with its check page at `url`, holding `holds`.
fn with_page(app: &App, url: &str, holds: &str) -> Value {
    let mut rule = alice(app);
    macro_of(&mut rule)["check"]["page"] = json!({ "url": url, "holds": holds });
    rule
}

/// The check page is on `other`, which the login covers too.
fn page_elsewhere(app: &App, other: &App) -> Value {
    let mut rule = with_page(app, &other.url("/me"), "signed in as alice");
    macro_of(&mut rule)["hosts"] = json!([app.origin(), other.origin()]);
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

/// The caller's own reading of a refusal.
fn forbidden(answer: &ReplayResponse) -> bool {
    answer.status_code == 403
}

fn agent() -> (Caller, Arc<LoginBudget>) {
    let budget = Arc::new(LoginBudget::default());
    (Caller::Agent(Arc::clone(&budget)), budget)
}

fn an_agent() -> Caller {
    agent().0
}

/// The person's own batch check.
fn batch() -> AccountUse {
    AccountUse {
        caller: Caller::Operator,
        sign_in: SignInMode::May,
    }
}

fn live() -> AccountUse {
    AccountUse {
        caller: Caller::Operator,
        sign_in: SignInMode::HeldOnly,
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

/// An identity with no header of its own.
fn identity(name: &str) -> AuthzIdentity {
    AuthzIdentity {
        name: name.to_string(),
        headers: BTreeMap::new(),
    }
}

fn identity_with(name: &str, headers: &[(&str, &str)]) -> AuthzIdentity {
    AuthzIdentity {
        name: name.to_string(),
        headers: headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
    }
}

fn row<'a>(result: &'a AuthzResult, name: &str) -> Result<&'a AuthzVariant, String> {
    result
        .variants
        .iter()
        .find(|v| v.identity == name)
        .ok_or_else(|| format!("no row for {name}: {:?}", result.variants))
}

fn note(variant: &AuthzVariant) -> &str {
    variant.note.as_deref().unwrap_or_default()
}

struct Rig {
    app: App,
    dir: tempfile::TempDir,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    policy: ScopePolicy,
    pacer: EgressPacer,
    /// Real time at the start, so that what reads no registry agrees on the hour.
    start: i64,
    registry: SessionRegistry,
    seen_by_check: AuthzSessions,
}

impl Rig {
    /// A file workspace with the logins of alice and bob.
    async fn new() -> Outcome<Self> {
        let app = App::two_accounts().await?;
        let rules = [alice(&app), bob(&app)];
        let rig = Self::bare(app)?;
        rig.save(&rules)?;
        Ok(rig)
    }

    fn bare(app: App) -> Outcome<Self> {
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
        let blobs = BlobStore::open(dir.path().join("blobs"))?;
        let start = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        let clock = Arc::new(AtomicI64::new(start));
        Ok(Self {
            policy: ScopePolicy::new(vec![app.addr.to_string()], vec![], true),
            pacer: EgressPacer::from_profile(NoiseProfile::Off),
            registry: SessionRegistry::with_clock(move || clock.load(Ordering::SeqCst)),
            seen_by_check: AuthzSessions::default(),
            bus: EventBus::new(),
            app,
            dir,
            store,
            blobs,
            start,
        })
    }

    /// Scope takes in a second server.
    fn allow(&mut self, other: &App) {
        let hosts = vec![self.app.addr.to_string(), other.addr.to_string()];
        self.policy = ScopePolicy::new(hosts, vec![], true);
    }

    fn save(&self, rules: &[Value]) -> Result<(), String> {
        save_session_rules(&self.store, &parse(rules)?)
    }

    fn settings(&self, config: &Value) -> TestResult {
        self.store.set_kv(
            domain::AUTHZ_SETTINGS_KEY,
            &json!({ "config": config }).to_string(),
            1,
        )?;
        Ok(())
    }

    fn login(&self, name: &str, target: &str) -> Result<Option<AccountLogin>, NotUsable> {
        match Url::parse(&self.app.url(target)) {
            Ok(url) => account_login(&self.store, name, &url),
            Err(err) => Err(NotUsable::Invalid(err.to_string())),
        }
    }

    fn login_context<'a>(&'a self, vault: Option<&'a AgentVaultBroker>) -> LoginContext<'a> {
        LoginContext {
            policy: &self.policy,
            store: &self.store,
            blobs: Some(&self.blobs),
            bus: Some(&self.bus),
            vault_broker: vault,
        }
    }

    /// `send_as` for `name`. The outer error: the account could not even be taken up.
    async fn send_by(
        &self,
        name: &str,
        req: &ReplayRequest,
        caller: Caller,
        sign_in: SignInMode,
        tested: &[Slot],
        vault: Option<&AgentVaultBroker>,
    ) -> Outcome<Sent> {
        let url = Url::parse(&req.url)?;
        let account = account_login(&self.store, name, &url)
            .map_err(|e| format!("{name} cannot be used: {e:?}"))?
            .ok_or_else(|| format!("no login names {name}"))?;
        let send = AccountSend {
            ctx: self.login_context(vault),
            sessions: &self.registry,
            caller,
            sign_in,
            refused: &forbidden,
            tested,
        };
        let options = ReplayOptions {
            blobs: Some(&self.blobs),
            bus: Some(&self.bus),
            tool_source: ToolSource::Scanner,
            ..ReplayOptions::default()
        };
        Ok(send_as(&account, req, send, options).await)
    }

    /// The person's own send.
    async fn send(&self, name: &str, req: &ReplayRequest) -> Outcome<Sent> {
        self.send_by(name, req, Caller::Operator, SignInMode::May, &[], None)
            .await
    }

    /// The person's own `GET`, which must be answered.
    async fn get(&self, name: &str, target: &str) -> Outcome<AccountAnswer> {
        let req = request("GET", &self.app.url(target), &[], "");
        Ok(self.send(name, &req).await??)
    }

    /// Alice's request for her own object, as it was captured, with an admin's bearer in it.
    fn captured(&self, method: &str, target: &str, body: &str) -> ReplayRequest {
        let cookie = format!("sid={CAPTURED}");
        let mut headers = vec![("Cookie", cookie.as_str()), ("Authorization", ADMIN_BEARER)];
        if !body.is_empty() {
            headers.push(("Content-Type", "application/x-www-form-urlencoded"));
        }
        request(method, &self.app.url(target), &headers, body)
    }

    async fn check_with(
        &self,
        original: &ReplayRequest,
        identities: &[AuthzIdentity],
        config: &AuthzConfig,
        accounts: AccountUse,
        registry: Option<&SessionRegistry>,
    ) -> Result<Option<AuthzResult>, ReplayError> {
        let ctx = AttackContext {
            policy: &self.policy,
            pacer: &self.pacer,
            store: &self.store,
            blobs: Some(&self.blobs),
            bus: Some(&self.bus),
            sessions: registry,
        };
        let status = if original.method == "GET" { 200 } else { 201 };
        check_authorization(
            AuthzOriginal {
                request: original,
                status,
                body: ALICE_OBJECT.as_bytes(),
                traffic_id: None,
            },
            identities,
            None,
            &self.seen_by_check,
            config,
            ctx,
            &AttackControl::default(),
            accounts,
        )
        .await
    }

    async fn check_request(
        &self,
        original: &ReplayRequest,
        identities: &[AuthzIdentity],
        accounts: AccountUse,
    ) -> Outcome<AuthzResult> {
        let config = AuthzConfig {
            identities: identities.to_vec(),
            include_unsafe_methods: true,
            ..AuthzConfig::default()
        };
        self.check_with(
            original,
            identities,
            &config,
            accounts,
            Some(&self.registry),
        )
        .await?
        .ok_or_else(|| "the check did not run".into())
    }

    /// The batch check of a `GET` of `target`.
    async fn check(&self, target: &str, identities: &[AuthzIdentity]) -> Outcome<AuthzResult> {
        let original = self.captured("GET", target, "");
        self.check_request(&original, identities, batch()).await
    }

    /// The batch check of alice's object with bob tested: his row.
    async fn bob_on_alices_object(&self) -> Outcome<AuthzVariant> {
        let result = self.check("/objects/alice-1", &[identity("bob")]).await?;
        Ok(row(&result, "bob")?.clone())
    }
}

/// The last request that reached `path`.
fn last(app: &App, path: &str) -> Result<Seen, String> {
    app.seen()
        .into_iter()
        .rfind(|s| s.path() == path)
        .ok_or_else(|| format!("nothing reached {path}"))
}

/// The requests to `path` that carried a session of `user`.
fn sent_as(app: &App, user: &str, path: &str) -> Vec<Seen> {
    let sids = app.sids_of(user);
    app.seen()
        .into_iter()
        .filter(|s| s.path() == path)
        .filter(|s| {
            s.cookie("sid")
                .is_some_and(|sid| sids.iter().any(|own| own == sid))
        })
        .collect()
}

/// The check page was asked after the last request to `path`.
fn page_asked_after(app: &App, path: &str) -> bool {
    let seen = app.seen();
    let sent = seen.iter().rposition(|s| s.path() == path);
    let asked = seen.iter().rposition(|s| s.path() == "/me");
    matches!((sent, asked), (Some(sent), Some(asked)) if asked > sent)
}

fn run_limit(sent: &Sent) -> bool {
    matches!(
        sent,
        Err(ReplayError::SignIn {
            why: SignInWhy::RunLimit,
            ..
        })
    )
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

// ---------------------------------------------------------------------------------------------
// Sections 1 and 2: which account can be used
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_name_no_login_names_is_not_an_account() -> TestResult {
    let rig = Rig::new().await?;

    assert!(matches!(rig.login("carol", "/objects/alice-1"), Ok(None)));
    assert!(rig.app.seen().is_empty());
    Ok(())
}

#[tokio::test]
async fn account_names_compare_without_case() -> TestResult {
    let rig = Rig::new().await?;

    assert!(matches!(
        rig.login("ALICE", "/objects/alice-1"),
        Ok(Some(_))
    ));
    let answer = rig.get("Alice", "/objects/alice-1").await?;
    assert_eq!(answer.response.status_code, 200);
    Ok(())
}

#[tokio::test]
async fn a_login_without_a_check_page_is_no_account() -> TestResult {
    let rig = Rig::new().await?;
    let mut rule = alice(&rig.app);
    macro_of(&mut rule)["check"]["page"] = Value::Null;
    rig.save(&[rule])?;

    assert!(matches!(
        rig.login("alice", "/objects/alice-1"),
        Err(NotUsable::NeedsCheckPage)
    ));
    Ok(())
}

#[tokio::test]
async fn a_check_page_with_no_text_to_find_is_no_account() -> TestResult {
    let rig = Rig::new().await?;
    // Saving may refuse such a page itself; if it keeps it, the account cannot be used.
    if rig
        .save(&[with_page(&rig.app, &rig.app.url("/me"), "")])
        .is_ok()
    {
        assert!(matches!(
            rig.login("alice", "/objects/alice-1"),
            Err(NotUsable::NeedsCheckPage)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn an_account_is_not_used_outside_its_logins_hosts() -> TestResult {
    let rig = Rig::new().await?;
    let url = Url::parse("http://elsewhere.test/objects/alice-1")?;

    assert!(matches!(
        account_login(&rig.store, "alice", &url),
        Err(NotUsable::Host)
    ));
    Ok(())
}

#[tokio::test]
async fn the_hosts_of_the_role_limit_the_account_too() -> TestResult {
    let rig = Rig::new().await?;
    rig.settings(&json!({ "roleHosts": { "alice": ["https://elsewhere.test"] } }))?;

    assert!(matches!(
        rig.login("alice", "/objects/alice-1"),
        Err(NotUsable::Host)
    ));
    assert!(rig.app.seen().is_empty());
    Ok(())
}

#[tokio::test]
async fn an_account_whose_password_is_not_saved_cannot_be_used() -> TestResult {
    let rig = Rig::new().await?;
    let rule = login_rule(&rig.app, "alice", "alice", "{{secret:team-code}}");
    rig.save(&[rule])?;

    let req = request("GET", &rig.app.url("/objects/alice-1"), &[], "");
    assert!(matches!(
        rig.send("alice", &req).await?,
        Err(ReplayError::SignIn {
            why: SignInWhy::NeedsSecret,
            ..
        })
    ));
    assert_eq!(rig.app.logins(), 0);
    assert_eq!(rig.app.count("GET", "/objects/alice-1"), 0);
    Ok(())
}

#[tokio::test]
async fn a_wrong_password_is_tried_three_times_and_the_account_is_then_stopped() -> TestResult {
    let rig = Rig::new().await?;
    // Taken up before the password stopped working.
    let req = request("GET", &rig.app.url("/objects/alice-1"), &[], "");
    rig.app.change_password();

    for _ in 0..3 {
        let sent = rig.send("alice", &req).await?;
        assert!(matches!(sent, Err(ReplayError::SignIn { .. })));
    }
    assert!(matches!(
        rig.send("alice", &req).await?,
        Err(ReplayError::SignIn {
            why: SignInWhy::Stopped,
            ..
        })
    ));
    assert_eq!(rig.app.logins(), 3, "never a fourth");
    assert_eq!(rig.app.count("GET", "/objects/alice-1"), 0);
    Ok(())
}

#[tokio::test]
async fn at_the_hourly_limit_a_live_session_is_used_and_a_dead_one_waits() -> TestResult {
    let rig = Rig::new().await?;
    let mut rule = alice(&rig.app);
    macro_of(&mut rule)["max_per_hour"] = json!(1);
    rig.save(&[rule])?;
    let req = request("GET", &rig.app.url("/objects/alice-1"), &[], "");
    assert_eq!(rig.send("alice", &req).await??.response.status_code, 200);
    assert_eq!(rig.send("alice", &req).await??.response.status_code, 200);

    rig.app.end_sessions();
    let Err(ReplayError::SignIn {
        why: SignInWhy::HourlyLimit { until_ms },
        ..
    }) = rig.send("alice", &req).await?
    else {
        return Err("the hour is used up".into());
    };
    assert_eq!(until_ms, rig.start + HOUR);
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

/// A page that everybody passes would call every refusal enforced.
#[tokio::test]
async fn a_check_page_that_passes_without_a_session_makes_the_login_unusable() -> TestResult {
    let rig = Rig::new().await?;
    rig.save(&[with_page(&rig.app, &rig.app.url("/public"), "welcome")])?;
    let req = request("GET", &rig.app.url("/objects/alice-1"), &[], "");

    assert!(rig.send("alice", &req).await?.is_err());

    assert_eq!(rig.app.count("GET", "/objects/alice-1"), 0);
    assert!(
        rig.app
            .requests("GET", "/public")
            .iter()
            .any(|s| s.cookie("sid").is_none() && s.authorization.is_empty()),
        "the page was asked without a session"
    );
    Ok(())
}

#[tokio::test]
async fn the_check_page_is_asked_once_without_a_session_and_not_again() -> TestResult {
    let rig = Rig::new().await?;
    rig.get("alice", "/objects/alice-1").await?;
    rig.get("alice", "/objects/alice-1").await?;

    let bare = rig
        .app
        .requests("GET", "/me")
        .iter()
        .filter(|s| s.cookie("sid").is_none())
        .count();
    assert_eq!(bare, 1);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 3: what `send_as` sends
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_captured_admin_bearer_and_cookie_give_way_to_the_session() -> TestResult {
    let rig = Rig::new().await?;
    let req = rig.captured("GET", "/objects/alice-1", "");

    let answer = rig.send("bob", &req).await??;

    assert_eq!(answer.response.status_code, 403, "bob, not the admin");
    let seen = last(&rig.app, "/objects/alice-1")?;
    assert!(!seen.raw.contains(ADMIN_BEARER), "{}", seen.raw);
    assert!(!seen.raw.contains(CAPTURED), "{}", seen.raw);
    assert_eq!(sent_as(&rig.app, "bob", "/objects/alice-1").len(), 1);
    Ok(())
}

#[tokio::test]
async fn an_identitys_other_headers_go_and_its_stored_credential_does_not() -> TestResult {
    let rig = Rig::new().await?;
    rig.settings(&json!({ "identities": [{ "name": "alice", "headers": {
        "X-Tenant": "tenant-7",
        "X-Api-Key": "StaleStoredKey",
        "Cookie": "old=StaleStoredCookie",
    } }] }))?;

    rig.get("alice", "/objects/alice-1").await?;

    let seen = last(&rig.app, "/objects/alice-1")?;
    assert!(seen.raw.contains("x-tenant: tenant-7"), "{}", seen.raw);
    assert!(!seen.raw.contains("StaleStored"), "{}", seen.raw);
    Ok(())
}

/// Bob's login fills `X-Bob-Token`: alice's send carries none, although the captured request
/// did.
#[tokio::test]
async fn a_header_any_login_fills_is_taken_off() -> TestResult {
    let rig = Rig::new().await?;
    let mut other = bob(&rig.app);
    macro_of(&mut other)["steps"][1]["extractor"]["header_name"] = json!("X-Bob-Token");
    rig.save(&[alice(&rig.app), other])?;
    let req = request(
        "GET",
        &rig.app.url("/objects/alice-1"),
        &[("X-Bob-Token", "Bearer LeftOverOfBob")],
        "",
    );

    rig.send("alice", &req).await??;

    let seen = last(&rig.app, "/objects/alice-1")?;
    assert!(!seen.raw.contains("LeftOverOfBob"), "{}", seen.raw);
    Ok(())
}

#[tokio::test]
async fn markers_and_role_handles_are_taken_off() -> TestResult {
    let rig = Rig::new().await?;
    let req = request(
        "GET",
        &rig.app.url("/objects/alice-1"),
        &[
            ("X-Left", "[SESSION:bob login]"),
            ("X-Handle", "{{vault:role/user_a}}"),
        ],
        "",
    );

    let answer = rig.send("alice", &req).await??;

    assert_eq!(answer.response.status_code, 200);
    let seen = last(&rig.app, "/objects/alice-1")?;
    assert!(!seen.raw.contains("vault:"), "{}", seen.raw);
    assert!(!seen.raw.contains("x-left"), "{}", seen.raw);
    Ok(())
}

#[tokio::test]
async fn anti_forgery_headers_and_cookies_stay() -> TestResult {
    let rig = Rig::new().await?;
    let req = request(
        "GET",
        &rig.app.url("/objects/alice-1"),
        &[
            ("X-XSRF-Token", "KeptFormToken"),
            ("Cookie", "XSRF-TOKEN=KeptFormCookie; other=AnotherLogin"),
        ],
        "",
    );

    rig.send("alice", &req).await??;

    let seen = last(&rig.app, "/objects/alice-1")?;
    assert!(
        seen.raw.contains("x-xsrf-token: KeptFormToken"),
        "{}",
        seen.raw
    );
    assert_eq!(seen.cookie("XSRF-TOKEN"), Some("KeptFormCookie"));
    assert_eq!(seen.cookie("other"), None, "{}", seen.cookie);
    assert!(seen.cookie("sid").is_some());
    Ok(())
}

#[tokio::test]
async fn a_slot_under_test_is_sent_as_it_is() -> TestResult {
    let rig = Rig::new().await?;
    let req = request(
        "GET",
        &rig.app.url("/objects/alice-1"),
        &[("Authorization", "Bearer under-test")],
        "",
    );
    let tested = [Slot::Header("Authorization".into())];

    rig.send_by(
        "alice",
        &req,
        Caller::Operator,
        SignInMode::May,
        &tested,
        None,
    )
    .await??;

    let seen = last(&rig.app, "/objects/alice-1")?;
    assert_eq!(seen.authorization, "Bearer under-test");
    Ok(())
}

#[tokio::test]
async fn no_cookie_jar_or_header_rule_adds_to_an_account_send() -> TestResult {
    let rig = Rig::new().await?;
    // History holds an admin cookie of this host.
    let admin = request("GET", &rig.app.url("/set-admin-cookie"), &[], "");
    let options = ReplayOptions {
        blobs: Some(&rig.blobs),
        ..ReplayOptions::default()
    };
    replay_with_options(&admin, &rig.policy, &rig.store, options).await?;
    let extra = json!({
        "id": "r-extra", "name": "extra", "enabled": true,
        "tools": ["scanner"], "url_scope": "",
        "actions": [
            { "kind": "use_cookie_jar" },
            { "kind": "set_header", "name": "X-Api-Key", "value": "RuleKey" },
            { "kind": "set_cookie", "name": "rulecookie", "value": "RuleCookie" }
        ]
    });
    rig.save(&[extra, alice(&rig.app)])?;

    rig.get("alice", "/objects/alice-1").await?;

    let seen = last(&rig.app, "/objects/alice-1")?;
    assert!(!seen.raw.contains(JAR_COOKIE), "{}", seen.raw);
    assert!(!seen.raw.contains("RuleKey"), "{}", seen.raw);
    assert!(!seen.raw.contains("RuleCookie"), "{}", seen.raw);
    Ok(())
}

#[tokio::test]
async fn an_account_send_keeps_the_identity_and_waits_for_the_host() -> TestResult {
    let rig = Rig::new().await?;
    let req = request("POST", &rig.app.url("/objects/alice-1"), &[], "a=1");
    let url = Url::parse(&req.url)?;
    let account = account_login(&rig.store, "alice", &url)
        .map_err(|e| format!("{e:?}"))?
        .ok_or("no login names alice")?;
    let leases = Arc::new(policy::StatefulLeaseRegistry::new());
    let pipeline = proxy::ProxyPipelineControls::default()
        .with_leases(Arc::clone(&leases))
        .with_identity_rules(vec![policy::AssessmentIdentity {
            enabled: true,
            engagement_ref: "job-7".to_string(),
            allowed_origins: vec![url.origin().ascii_serialization()],
        }]);
    let send = || {
        let send = AccountSend {
            ctx: rig.login_context(None),
            sessions: &rig.registry,
            caller: Caller::Operator,
            sign_in: SignInMode::May,
            refused: &forbidden,
            tested: &[],
        };
        let options = ReplayOptions {
            blobs: Some(&rig.blobs),
            tool_source: ToolSource::Scanner,
            pipeline: Some(&pipeline),
            ..ReplayOptions::default()
        };
        send_as(&account, &req, send, options)
    };

    send().await?;
    let seen = last(&rig.app, "/objects/alice-1")?;
    assert!(seen.raw.contains("job-7"), "{}", seen.raw);

    let before = sent_as(&rig.app, "alice", "/objects/alice-1").len();
    let host = url.host_str().ok_or("no host")?;
    assert!(leases.acquire(host, "someone else", std::time::Duration::from_secs(60)));
    assert!(send().await.is_err(), "sent while another held the host");
    assert_eq!(sent_as(&rig.app, "alice", "/objects/alice-1").len(), before);
    Ok(())
}

#[tokio::test]
async fn a_login_step_is_never_sent_as_the_account() -> TestResult {
    let rig = Rig::new().await?;
    let step = request(
        "POST",
        &rig.app.url("/login"),
        &[],
        "user=alice&password=guess",
    );

    let url = Url::parse(&step.url)?;
    // Refused when the account is taken up, or when it is sent.
    if account_login(&rig.store, "alice", &url).is_ok() {
        assert!(rig.send("alice", &step).await?.is_err());
    }
    assert!(
        rig.app.seen().is_empty(),
        "nothing is sent, not even signed out"
    );
    Ok(())
}

#[tokio::test]
async fn get_on_the_address_of_a_post_step_is_an_ordinary_request() -> TestResult {
    let rig = Rig::new().await?;

    let answer = rig.get("alice", "/login").await?;

    assert_eq!(answer.response.status_code, 200);
    assert_eq!(sent_as(&rig.app, "alice", "/login").len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_login_taken_up_for_one_host_does_not_reach_another() -> TestResult {
    let mut rig = Rig::new().await?;
    let other = App::two_accounts().await?;
    rig.allow(&other);
    let account = rig
        .login("alice", "/objects/alice-1")
        .map_err(|e| format!("{e:?}"))?
        .ok_or("no login")?;
    let req = request("GET", &other.url("/public"), &[], "");
    let send = AccountSend {
        ctx: rig.login_context(None),
        sessions: &rig.registry,
        caller: Caller::Operator,
        sign_in: SignInMode::May,
        refused: &forbidden,
        tested: &[],
    };

    let sent = send_as(&account, &req, send, ReplayOptions::default()).await;

    assert!(sent.is_err());
    assert!(other.seen().is_empty());
    Ok(())
}

#[tokio::test]
async fn an_agent_may_not_ask_for_a_part_of_an_account_answer() -> TestResult {
    let rig = Rig::new().await?;
    for header in ["Range", "If-Range", "Request-Range"] {
        let req = request(
            "GET",
            &rig.app.url("/api/echo"),
            &[(header, "bytes=0-20")],
            "",
        );
        let sent = rig
            .send_by("alice", &req, an_agent(), SignInMode::May, &[], None)
            .await?;
        assert!(sent.is_err(), "{header}");
    }
    assert!(rig.app.seen().is_empty());

    // The person may.
    let req = request(
        "GET",
        &rig.app.url("/api/echo"),
        &[("Range", "bytes=0-20")],
        "",
    );
    rig.send("alice", &req).await??;
    assert!(
        last(&rig.app, "/api/echo")?
            .raw
            .contains("range: bytes=0-20")
    );
    Ok(())
}

#[tokio::test]
async fn an_agent_does_not_sign_out_or_delete_as_an_account() -> TestResult {
    let rig = Rig::new().await?;
    for target in ["/logout", "/items/5/delete", "/items?action=remove"] {
        let req = request("GET", &rig.app.url(target), &[], "");
        let sent = rig
            .send_by("alice", &req, an_agent(), SignInMode::May, &[], None)
            .await?;
        assert!(sent.is_err(), "{target}");
    }
    assert!(rig.app.seen().is_empty());
    Ok(())
}

#[tokio::test]
async fn held_only_signs_nobody_in() -> TestResult {
    let rig = Rig::new().await?;
    let req = request("GET", &rig.app.url("/objects/alice-1"), &[], "");

    let sent = rig
        .send_by(
            "alice",
            &req,
            Caller::Operator,
            SignInMode::HeldOnly,
            &[],
            None,
        )
        .await?;

    assert!(matches!(sent, Err(ReplayError::SignIn { .. })));
    assert_eq!(rig.app.logins(), 0);
    assert_eq!(rig.app.count("GET", "/objects/alice-1"), 0);
    Ok(())
}

#[tokio::test]
async fn held_only_uses_a_session_that_is_already_held() -> TestResult {
    let rig = Rig::new().await?;
    rig.get("alice", "/objects/alice-1").await?;
    let req = request("GET", &rig.app.url("/objects/alice-1"), &[], "");

    let answer = rig
        .send_by(
            "alice",
            &req,
            Caller::Operator,
            SignInMode::HeldOnly,
            &[],
            None,
        )
        .await??;

    assert_eq!(answer.response.status_code, 200);
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Sections 4 and 5: what is said of an answer
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_answer_that_is_no_refusal_is_given_no_standing() -> TestResult {
    let rig = Rig::new().await?;
    rig.get("alice", "/objects/alice-1").await?;
    let asked = rig.app.count("GET", "/me");

    let answer = rig.get("alice", "/objects/alice-1").await?;

    assert_eq!(answer.standing, None);
    assert!(!answer.signed_in_again && !answer.sent_twice);
    assert_eq!(rig.app.count("GET", "/me"), asked, "the page is not asked");
    Ok(())
}

#[tokio::test]
async fn a_refusal_with_a_live_session_is_alive_and_sent_once() -> TestResult {
    let rig = Rig::new().await?;

    let answer = rig.get("bob", "/objects/alice-1").await?;

    assert_eq!(answer.response.status_code, 403);
    assert_eq!(answer.standing, Some(Standing::Alive));
    assert!(!answer.signed_in_again && !answer.sent_twice);
    assert!(page_asked_after(&rig.app, "/objects/alice-1"));
    assert_eq!(rig.app.count("GET", "/objects/alice-1"), 1);
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn a_dead_session_is_signed_in_again_and_the_request_sent_once_more() -> TestResult {
    let rig = Rig::new().await?;
    rig.get("alice", "/objects/alice-1").await?;
    rig.app.end_sessions();

    let answer = rig.get("alice", "/objects/alice-1").await?;

    assert_eq!(answer.response.status_code, 200);
    assert!(answer.signed_in_again && answer.sent_twice);
    assert!(matches!(answer.standing, None | Some(Standing::Alive)));
    assert_eq!(rig.app.logins(), 2);
    assert_eq!(rig.app.count("GET", "/objects/alice-1"), 3);
    Ok(())
}

#[tokio::test]
async fn a_refusal_of_the_second_send_is_asked_about_again() -> TestResult {
    let rig = Rig::new().await?;
    rig.get("alice", "/objects/alice-1").await?;
    rig.app.end_sessions();

    let answer = rig.get("alice", "/objects/bob-1").await?;

    assert_eq!(answer.response.status_code, 403);
    assert_eq!(answer.standing, Some(Standing::Alive));
    assert!(answer.signed_in_again);
    assert!(page_asked_after(&rig.app, "/objects/bob-1"));
    Ok(())
}

#[tokio::test]
async fn a_session_that_ends_again_on_the_second_send_is_dead() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.session_dies_after("/objects/alice-1", usize::MAX);

    let answer = rig.get("bob", "/objects/alice-1").await?;

    assert_eq!(answer.standing, Some(Standing::Dead));
    assert_eq!(rig.app.logins(), 2);
    assert_eq!(rig.app.count("GET", "/objects/alice-1"), 2);
    Ok(())
}

/// The refusal came while the session still worked, and it ended before the page was asked.
#[tokio::test]
async fn a_session_that_ends_between_the_answer_and_the_page_is_signed_in_again() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.session_dies_after("/objects/alice-1", 1);

    let answer = rig.get("bob", "/objects/alice-1").await?;

    assert_eq!(answer.standing, Some(Standing::Alive));
    assert!(answer.signed_in_again && answer.sent_twice);
    assert_eq!(rig.app.logins(), 2);
    assert_eq!(rig.app.count("GET", "/objects/alice-1"), 2);
    assert!(page_asked_after(&rig.app, "/objects/alice-1"));
    Ok(())
}

#[tokio::test]
async fn a_session_that_ends_between_two_requests_is_signed_in_again() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.lifetime(1);

    rig.get("alice", "/objects/alice-1").await?;
    let answer = rig.get("alice", "/objects/alice-1").await?;

    assert_eq!(answer.response.status_code, 200);
    assert_eq!(rig.app.logins(), 2);
    Ok(())
}

#[tokio::test]
async fn a_check_page_that_cannot_say_leaves_the_standing_unknown() -> TestResult {
    for page in [Page::Status(429), Page::Status(503), Page::Silent] {
        let rig = Rig::new().await?;
        rig.get("bob", "/objects/bob-1").await?;
        rig.app.page(page);

        let answer = rig.get("bob", "/objects/alice-1").await?;

        assert_eq!(answer.standing, Some(Standing::Unknown), "{page:?}");
        assert!(!answer.signed_in_again && !answer.sent_twice, "{page:?}");
        assert_eq!(rig.app.logins(), 1, "{page:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_check_page_of_another_origin_never_says_alive() -> TestResult {
    let mut rig = Rig::new().await?;
    let other = App::two_accounts().await?;
    other.trusts_any_cookie();
    rig.allow(&other);
    rig.save(&[page_elsewhere(&rig.app, &other)])?;

    let answer = rig.get("alice", "/objects/bob-1").await?;

    assert_eq!(answer.response.status_code, 403);
    assert_eq!(answer.standing, Some(Standing::Unknown));
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn a_check_page_of_another_origin_may_say_the_session_is_dead() -> TestResult {
    let mut rig = Rig::new().await?;
    let other = App::two_accounts().await?;
    other.trusts_any_cookie();
    rig.allow(&other);
    rig.save(&[page_elsewhere(&rig.app, &other)])?;
    rig.get("alice", "/objects/alice-1").await?;
    other.check_page_denies(App::sid(1));

    let answer = rig.get("alice", "/objects/bob-1").await?;

    assert_eq!(rig.app.logins(), 2);
    assert!(answer.signed_in_again);
    assert_ne!(answer.standing, Some(Standing::Alive));
    Ok(())
}

#[tokio::test]
async fn a_change_that_is_not_sent_again_with_a_dead_page_is_dead() -> TestResult {
    let rig = Rig::new().await?;
    rig.get("alice", "/objects/alice-1").await?;
    rig.app.end_sessions();
    rig.app.dead(Dead::SignInPage);
    let create = request("POST", &rig.app.url("/api/create"), &[], "name=x");

    let answer = rig.send("alice", &create).await??;

    assert_eq!(answer.standing, Some(Standing::Dead));
    assert!(!answer.sent_twice);
    assert_eq!(rig.app.count("POST", "/api/create"), 1);
    assert_eq!(rig.app.created(), 0);
    Ok(())
}

#[tokio::test]
async fn a_create_request_is_made_once() -> TestResult {
    let rig = Rig::new().await?;
    let create = request("POST", &rig.app.url("/api/create"), &[], "name=x");

    rig.send("alice", &create).await??;
    assert_eq!(rig.app.created(), 1);
    assert_eq!(rig.app.count("POST", "/api/create"), 1);

    // Refused 401 by a dead session, it is sent once more and made once.
    rig.app.end_sessions();
    rig.send("alice", &create).await??;
    assert_eq!(rig.app.created(), 2);
    assert_eq!(rig.app.count("POST", "/api/create"), 3);
    Ok(())
}

#[tokio::test]
async fn three_ended_sessions_cost_one_login_each() -> TestResult {
    let rig = Rig::new().await?;
    rig.get("alice", "/objects/alice-1").await?;
    for n in 1..=3 {
        rig.app.end_sessions();
        let answer = rig.get("alice", "/objects/alice-1").await?;
        assert_eq!(answer.response.status_code, 200);
        assert_eq!(rig.app.logins(), 1 + n);
    }
    Ok(())
}

#[tokio::test]
async fn ten_requests_at_once_sign_in_once() -> TestResult {
    let rig = Rig::new().await?;
    rig.get("alice", "/objects/alice-1").await?;
    rig.app.end_sessions();

    let answers = join_all((0..10).map(|_| rig.get("alice", "/objects/alice-1"))).await;

    for answer in answers {
        assert_eq!(answer?.response.status_code, 200);
    }
    assert_eq!(rig.app.logins(), 2);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 4: agents
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_agent_is_shown_no_value_of_the_session_it_sent() -> TestResult {
    let rig = Rig::new().await?;
    let req = request("GET", &rig.app.url("/api/echo"), &[], "");

    let answer = rig
        .send_by("alice", &req, an_agent(), SignInMode::May, &[], None)
        .await??;

    let seen = last(&rig.app, "/api/echo")?;
    assert!(seen.raw.contains(&App::sid(1)), "the wire has the session");
    let shown = format!(
        "{:?} {}",
        answer.response.headers, answer.response.body_utf8
    );
    for secret in [App::sid(1), App::token(1)] {
        assert!(!shown.contains(&secret), "{secret} in {shown}");
        assert!(!holds(&answer.response.body, &secret));
    }
    Ok(())
}

#[tokio::test]
async fn an_agent_is_shown_no_new_token_or_cookie_of_an_answer() -> TestResult {
    let rig = Rig::new().await?;
    let req = request("POST", &rig.app.url("/api/refresh"), &[], "");

    let answer = rig
        .send_by("alice", &req, an_agent(), SignInMode::May, &[], None)
        .await??;

    assert_eq!(answer.response.status_code, 200);
    let shown = format!(
        "{:?} {}",
        answer.response.headers, answer.response.body_utf8
    );
    for secret in ["NewAccess1Qq7Lm2", "NewCookie1Zt4Rw9"] {
        assert!(rig.app.issued().iter().any(|s| s == secret));
        assert!(!shown.contains(secret), "{secret} in {shown}");
        assert!(!holds(&answer.response.body, secret));
        for (name, bytes) in workspace_files(rig.dir.path())? {
            assert!(!holds(&bytes, secret), "{secret} left in {name}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn an_agent_run_signs_an_account_in_three_times_and_no_more() -> TestResult {
    let rig = Rig::new().await?;
    let (_, budget) = agent();
    let caller = || Caller::Agent(Arc::clone(&budget));
    let req = request("GET", &rig.app.url("/objects/alice-1"), &[], "");
    for _ in 0..3 {
        rig.app.end_sessions();
        rig.send_by("alice", &req, caller(), SignInMode::May, &[], None)
            .await??;
    }
    assert_eq!(rig.app.logins(), 3);
    rig.app.end_sessions();

    let sent = rig
        .send_by("alice", &req, caller(), SignInMode::May, &[], None)
        .await?;

    assert!(run_limit(&sent));
    assert_eq!(rig.app.logins(), 3);
    // The count is per account.
    let other = request("GET", &rig.app.url("/objects/bob-1"), &[], "");
    rig.send_by("bob", &other, caller(), SignInMode::May, &[], None)
        .await??;
    Ok(())
}

#[tokio::test]
async fn a_shared_session_that_is_alive_costs_an_agent_run_nothing() -> TestResult {
    let rig = Rig::new().await?;
    rig.get("alice", "/objects/alice-1").await?;
    let (_, budget) = agent();
    let caller = || Caller::Agent(Arc::clone(&budget));
    let req = request("GET", &rig.app.url("/objects/alice-1"), &[], "");
    for _ in 0..5 {
        rig.send_by("alice", &req, caller(), SignInMode::May, &[], None)
            .await??;
    }

    // All three of its own are still there.
    for _ in 0..3 {
        rig.app.end_sessions();
        rig.send_by("alice", &req, caller(), SignInMode::May, &[], None)
            .await??;
    }
    assert_eq!(rig.app.logins(), 4);
    Ok(())
}

#[tokio::test]
async fn an_agent_send_never_fills_a_login_step_from_the_persons_vault() -> TestResult {
    let rig = Rig::new().await?;
    let vault = AgentVaultBroker::ephemeral();
    vault.put_secret(
        "operator",
        "env",
        "",
        "key",
        PASSWORD,
        AccessBundle::for_http(vec![rig.app.addr.to_string()], vec!["POST".into()], vec![]),
    )?;
    let operator = vault.for_operator();
    rig.save(&[login_rule(&rig.app, "alice", "alice", "{{vault:env/key}}")])?;
    let req = request("GET", &rig.app.url("/objects/alice-1"), &[], "");

    let sent = rig
        .send_by(
            "alice",
            &req,
            an_agent(),
            SignInMode::May,
            &[],
            Some(&operator),
        )
        .await;
    assert!(!matches!(sent, Ok(Ok(_))));
    assert_eq!(rig.app.logins(), 0);
    assert_eq!(rig.app.count("GET", "/objects/alice-1"), 0);

    // The person's own send signs in with it.
    let answer = rig
        .send_by(
            "alice",
            &req,
            Caller::Operator,
            SignInMode::May,
            &[],
            Some(&operator),
        )
        .await??;
    assert_eq!(answer.response.status_code, 200);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The one in two places
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_session_ended_by_the_same_user_elsewhere_is_signed_in_again() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.one_session_per_user();
    rig.save(&[
        alice(&rig.app),
        login_rule(&rig.app, "alice-too", "alice", PASSWORD),
    ])?;
    rig.get("alice", "/objects/alice-1").await?;
    rig.get("alice-too", "/objects/alice-1").await?;

    let answer = rig.get("alice", "/objects/bob-1").await?;

    assert_eq!(answer.standing, Some(Standing::Alive));
    assert!(answer.signed_in_again, "the first session was dead");
    Ok(())
}

#[tokio::test]
async fn two_logins_of_one_user_are_said_to_end_each_others_session() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.one_session_per_user();
    rig.save(&[
        login_rule(&rig.app, "alice", "alice", PASSWORD),
        login_rule(&rig.app, "alice-too", "alice", PASSWORD),
    ])?;

    let result = rig
        .check(
            "/objects/bob-1",
            &[identity("alice"), identity("alice-too")],
        )
        .await?;

    assert!(
        serde_json::to_string(&result)?.contains("each other's session"),
        "{result:?}"
    );
    // Each was refused with a session that was alive after the refusal.
    for name in ["alice", "alice-too"] {
        assert_eq!(row(&result, name)?.verdict, Enforced, "{result:?}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 2: what is stripped and what is unsafe
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn stripping_all_sessions_takes_off_every_login_and_keeps_the_rest() -> TestResult {
    let rig = Rig::new().await?;
    let mut other = bob(&rig.app);
    macro_of(&mut other)["steps"][1]["extractor"]["header_name"] = json!("X-Bob-Token");
    rig.save(&[alice(&rig.app), other])?;
    rig.settings(&json!({ "identities": [
        { "name": "carol", "headers": { "X-Carol-Session": "CarolStored" } }
    ] }))?;
    let mut req = request(
        "GET",
        &rig.app.url("/objects/alice-1"),
        &[
            ("Cookie", "sid=Captured; XSRF-TOKEN=KeptFormCookie"),
            ("Authorization", "Bearer Captured"),
            ("X-Bob-Token", "Captured"),
            ("X-Carol-Session", "Captured"),
            ("X-Left", "[SESSION:alice login]"),
            ("X-XSRF-Token", "KeptFormToken"),
            ("Accept", "text/html"),
        ],
        "",
    );

    strip_all_sessions(&rig.store, &mut req)?;

    let left = format!("{:?}", req.headers);
    assert!(!left.contains("Captured"), "{left}");
    assert!(!left.contains("[SESSION"), "{left}");
    assert!(left.contains("KeptFormCookie"), "{left}");
    assert!(left.contains("KeptFormToken"), "{left}");
    assert!(left.contains("text/html"), "{left}");
    Ok(())
}

#[test]
fn signing_out_and_deleting_are_unsafe_to_follow() -> TestResult {
    let unsafe_ones = [
        ("GET", "/logout"),
        ("GET", "/account/signout"),
        ("GET", "/items/5/delete"),
        ("GET", "/items/5/remove"),
        ("POST", "/keys/destroy"),
        ("GET", "/tokens/3/revoke"),
        ("GET", "/users/3/deactivate"),
        ("GET", "/users/3/disable"),
        ("GET", "/account/reset"),
        ("GET", "/items?action=delete"),
    ];
    for (method, path) in unsafe_ones {
        let url = Url::parse(&format!("http://app.test{path}"))?;
        assert!(unsafe_to_follow(method, &url), "{method} {path}");
    }
    for path in [
        "/items",
        "/reports/deleted-items",
        "/search?q=delete",
        "/presets/5",
        "/login",
    ] {
        let url = Url::parse(&format!("http://app.test{path}"))?;
        assert!(!unsafe_to_follow("GET", &url), "{path}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 5: the access check
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_account_refused_with_a_live_session_is_enforced() -> TestResult {
    let rig = Rig::new().await?;

    let row = rig.bob_on_alices_object().await?;

    assert_eq!(row.verdict, Enforced, "{}", note(&row));
    assert_eq!(row.status, 403);
    assert_eq!(sent_as(&rig.app, "bob", "/objects/alice-1").len(), 1);
    assert!(page_asked_after(&rig.app, "/objects/alice-1"));
    Ok(())
}

#[tokio::test]
async fn an_account_that_gets_the_others_object_bypassed_the_check() -> TestResult {
    let rig = Rig::new().await?;

    let result = rig.check("/leaky/alice-1", &[identity("bob")]).await?;

    assert_eq!(row(&result, "bob")?.verdict, Bypassed, "{result:?}");
    assert_eq!(sent_as(&rig.app, "bob", "/leaky/alice-1").len(), 1);
    Ok(())
}

#[tokio::test]
async fn the_visitor_and_each_account_carry_only_their_own_login() -> TestResult {
    let rig = Rig::new().await?;

    rig.check("/objects/alice-1", &[identity("alice"), identity("bob")])
        .await?;

    let seen = rig.app.requests("GET", "/objects/alice-1");
    assert_eq!(seen.len(), 3);
    let bare: Vec<_> = seen.iter().filter(|s| s.cookie("sid").is_none()).collect();
    assert_eq!(bare.len(), 1, "the visitor");
    assert!(bare[0].authorization.is_empty());
    assert_eq!(sent_as(&rig.app, "alice", "/objects/alice-1").len(), 1);
    assert_eq!(sent_as(&rig.app, "bob", "/objects/alice-1").len(), 1);
    assert_eq!(
        (rig.app.logins_of("alice"), rig.app.logins_of("bob")),
        (1, 1)
    );
    for request in &seen {
        assert!(!request.raw.contains(ADMIN_BEARER), "{}", request.raw);
        assert!(!request.raw.contains(CAPTURED), "{}", request.raw);
    }
    Ok(())
}

/// The header alice's captured request carried is one only a login knows to be a session.
#[tokio::test]
async fn an_identity_without_a_login_gets_no_header_a_login_fills() -> TestResult {
    let rig = Rig::new().await?;
    let mut rule = alice(&rig.app);
    macro_of(&mut rule)["steps"][1]["extractor"]["header_name"] = json!("X-App-Token");
    rig.save(&[rule])?;
    let mut original = rig.captured("GET", "/objects/alice-1", "");
    original.headers.push("X-App-Token", "AlicesCapturedToken");

    rig.check_request(
        &original,
        &[identity_with("carol", &[("Cookie", "sid=CarolStored")])],
        batch(),
    )
    .await?;

    let seen = rig.app.requests("GET", "/objects/alice-1");
    assert_eq!(seen.len(), 2, "carol and the visitor");
    assert!(seen.iter().any(|s| s.cookie("sid") == Some("CarolStored")));
    for request in &seen {
        assert!(
            !request.raw.contains("AlicesCapturedToken"),
            "{}",
            request.raw
        );
    }
    assert_eq!(rig.app.logins(), 0, "no account is tried");
    Ok(())
}

#[tokio::test]
async fn an_identity_without_a_login_is_sent_and_judged_as_before() -> TestResult {
    let rig = Rig::new().await?;

    let result = rig
        .check(
            "/leaky/alice-1",
            &[
                identity_with("carol", &[("Authorization", ADMIN_BEARER)]),
                identity("dave"),
            ],
        )
        .await?;

    assert_eq!(row(&result, "carol")?.verdict, Bypassed, "{result:?}");
    assert_eq!(
        row(&result, "dave")?.verdict,
        Expired,
        "no credential stored"
    );
    assert_eq!(rig.app.logins(), 0);
    Ok(())
}

#[tokio::test]
async fn a_stale_stored_header_and_a_cookie_jar_stay_out_of_the_check() -> TestResult {
    let rig = Rig::new().await?;
    let admin = request("GET", &rig.app.url("/set-admin-cookie"), &[], "");
    replay_with_options(&admin, &rig.policy, &rig.store, ReplayOptions::default()).await?;
    rig.save(&[
        json!({
            "id": "r-jar", "name": "jar", "enabled": true,
            "tools": ["scanner", "repeater"], "url_scope": "",
            "actions": [{ "kind": "use_cookie_jar" }]
        }),
        alice(&rig.app),
        bob(&rig.app),
    ])?;

    rig.check(
        "/objects/alice-1",
        &[identity_with(
            "bob",
            &[("Authorization", ADMIN_BEARER), ("X-Tenant", "tenant-7")],
        )],
    )
    .await?;

    let sent = sent_as(&rig.app, "bob", "/objects/alice-1");
    assert_eq!(sent.len(), 1);
    assert!(!sent[0].raw.contains(ADMIN_BEARER), "{}", sent[0].raw);
    assert!(!sent[0].raw.contains(JAR_COOKIE), "{}", sent[0].raw);
    assert!(
        sent[0].raw.contains("x-tenant: tenant-7"),
        "{}",
        sent[0].raw
    );
    Ok(())
}

#[tokio::test]
async fn a_dead_session_is_signed_in_again_before_the_check_judges() -> TestResult {
    for dead in [
        Dead::Unauthorized,
        Dead::Forbidden,
        Dead::SignInPage,
        Dead::Redirect,
    ] {
        let rig = Rig::new().await?;
        rig.app.dead(dead);
        rig.bob_on_alices_object().await?;
        rig.app.end_sessions();

        let row = rig.bob_on_alices_object().await?;

        assert_eq!(row.verdict, Enforced, "{dead:?}: {}", note(&row));
        assert_eq!(rig.app.logins(), 2, "{dead:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_sign_in_page_with_200_is_judged_only_after_the_check_page() -> TestResult {
    let rig = Rig::new().await?;

    let result = rig.check("/soft/alice-1", &[identity("bob")]).await?;

    let bob = row(&result, "bob")?;
    assert_eq!(bob.verdict, Enforced, "{}", note(bob));
    assert!(page_asked_after(&rig.app, "/soft/alice-1"));
    Ok(())
}

#[tokio::test]
async fn an_account_whose_session_keeps_dying_is_expired() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.session_dies_after("/objects/alice-1", usize::MAX);
    let original = rig.captured("GET", "/objects/alice-1", "");
    // Without the visitor, so that only bob's sends end sessions.
    let config = AuthzConfig {
        identities: vec![identity("bob")],
        test_unauthenticated: false,
        ..AuthzConfig::default()
    };

    let result = rig
        .check_with(
            &original,
            &config.identities,
            &config,
            batch(),
            Some(&rig.registry),
        )
        .await?
        .ok_or("the check did not run")?;

    assert_eq!(row(&result, "bob")?.verdict, Expired, "{result:?}");
    Ok(())
}

#[tokio::test]
async fn a_session_that_dies_between_the_answer_and_the_page_is_not_judged_from_that_answer()
-> TestResult {
    let rig = Rig::new().await?;
    rig.bob_on_alices_object().await?;
    rig.app.session_dies_after("/objects/alice-1", 1);
    let original = rig.captured("GET", "/objects/alice-1", "");
    let config = AuthzConfig {
        identities: vec![identity("bob")],
        test_unauthenticated: false,
        ..AuthzConfig::default()
    };

    let result = rig
        .check_with(
            &original,
            &config.identities,
            &config,
            batch(),
            Some(&rig.registry),
        )
        .await?
        .ok_or("the check did not run")?;

    assert_eq!(row(&result, "bob")?.verdict, Enforced, "{result:?}");
    assert_eq!(rig.app.logins(), 2);
    Ok(())
}

#[tokio::test]
async fn a_check_page_that_cannot_say_leaves_the_verdict_uncertain() -> TestResult {
    for page in [Page::Status(429), Page::Status(503), Page::Silent] {
        let rig = Rig::new().await?;
        rig.bob_on_alices_object().await?;
        rig.app.page(page);

        let row = rig.bob_on_alices_object().await?;

        assert_eq!(row.verdict, Uncertain, "{page:?}: {}", note(&row));
        assert_eq!(rig.app.logins(), 1, "{page:?}");
    }
    Ok(())
}

#[tokio::test]
async fn an_account_that_cannot_sign_in_is_expired_with_the_reason_and_not_tried_again()
-> TestResult {
    let rig = Rig::new().await?;
    rig.app.change_password();

    for _ in 0..3 {
        let result = rig.check("/objects/bob-1", &[identity("alice")]).await?;
        let alice = row(&result, "alice")?;
        assert_eq!(alice.verdict, Expired);
        assert_eq!(alice.traffic_id, None);
        assert!(!note(alice).is_empty());
    }

    assert_eq!(rig.app.logins(), 1, "not again in this run");
    assert!(sent_as(&rig.app, "alice", "/objects/bob-1").is_empty());
    Ok(())
}

#[tokio::test]
async fn a_wrong_password_is_never_tried_a_fourth_time_over_many_runs() -> TestResult {
    let mut rig = Rig::new().await?;
    rig.app.change_password();
    let mut reasons = Vec::new();

    for _ in 0..6 {
        rig.seen_by_check = AuthzSessions::default();
        let result = rig.check("/objects/bob-1", &[identity("alice")]).await?;
        let alice = row(&result, "alice")?;
        assert_eq!(alice.verdict, Expired);
        reasons.push(note(alice).to_string());
    }

    assert_eq!(rig.app.logins(), 3);
    assert!(reasons.iter().all(|r| !r.is_empty()), "{reasons:?}");
    assert_ne!(
        reasons[0], reasons[5],
        "a wrong password, then a stopped login"
    );
    let req = request("GET", &rig.app.url("/objects/bob-1"), &[], "");
    assert!(matches!(
        rig.send("alice", &req).await?,
        Err(ReplayError::SignIn {
            why: SignInWhy::Stopped,
            ..
        })
    ));
    assert_eq!(rig.app.logins(), 3);
    Ok(())
}

#[tokio::test]
async fn an_account_that_cannot_be_used_is_expired_with_the_reason() -> TestResult {
    let rig = Rig::new().await?;
    let mut rule = bob(&rig.app);
    macro_of(&mut rule)["check"]["page"] = Value::Null;
    rig.save(&[rule])?;

    let row = rig.bob_on_alices_object().await?;

    assert_eq!(row.verdict, Expired);
    assert!(!note(&row).is_empty());
    assert_eq!(rig.app.logins(), 0);
    assert_eq!(
        rig.app.count("GET", "/objects/alice-1"),
        1,
        "the visitor only"
    );
    Ok(())
}

#[tokio::test]
async fn a_login_that_got_no_answer_is_tried_again() -> TestResult {
    let rig = Rig::new().await?;
    rig.app.login(Login::Silent);
    assert_eq!(rig.bob_on_alices_object().await?.verdict, Expired);
    rig.app.login(Login::Normal);

    let row = rig.bob_on_alices_object().await?;

    assert_eq!(row.verdict, Enforced, "{}", note(&row));
    assert_eq!(rig.app.logins(), 2);
    Ok(())
}

#[tokio::test]
async fn three_ended_sessions_in_one_batch_cost_one_login_each() -> TestResult {
    let rig = Rig::new().await?;
    rig.bob_on_alices_object().await?;

    for n in 1..=3 {
        rig.app.end_sessions();
        let row = rig.bob_on_alices_object().await?;
        assert_eq!(row.verdict, Enforced, "{}", note(&row));
        assert_eq!(rig.app.logins(), 1 + n);
    }
    Ok(())
}

#[tokio::test]
async fn ten_checks_at_once_sign_the_account_in_once() -> TestResult {
    let rig = Rig::new().await?;

    let rows = join_all((0..10).map(|_| rig.bob_on_alices_object())).await;

    for row in rows {
        assert_eq!(row?.verdict, Enforced);
    }
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn a_check_of_a_create_request_makes_one_for_each_account() -> TestResult {
    let rig = Rig::new().await?;
    let original = rig.captured("POST", "/api/create", "name=x");

    rig.check_request(&original, &[identity("bob")], batch())
        .await?;

    assert_eq!(rig.app.created(), 1);
    assert_eq!(sent_as(&rig.app, "bob", "/api/create").len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_sign_out_or_delete_link_is_not_tried_as_an_account() -> TestResult {
    let rig = Rig::new().await?;
    for target in ["/logout", "/items/5/delete"] {
        let result = rig.check(target, &[identity("bob")]).await?;

        let bob = row(&result, "bob")?;
        assert_eq!(bob.traffic_id, None, "{target}");
        assert!(!note(bob).is_empty(), "{target}");
        assert!(!matches!(bob.verdict, Enforced | Bypassed), "{target}");
        assert!(sent_as(&rig.app, "bob", target).is_empty(), "{target}");
    }
    Ok(())
}

#[tokio::test]
async fn a_captured_login_step_is_not_tried_as_an_account() -> TestResult {
    let rig = Rig::new().await?;
    let original = rig.captured("POST", "/login", "user=alice&password=guess");
    let config = AuthzConfig {
        identities: vec![identity("bob")],
        include_unsafe_methods: true,
        test_unauthenticated: false,
        ..AuthzConfig::default()
    };

    let result = rig
        .check_with(
            &original,
            &config.identities,
            &config,
            batch(),
            Some(&rig.registry),
        )
        .await?
        .ok_or("the check did not run")?;

    assert_eq!(row(&result, "bob")?.traffic_id, None, "{result:?}");
    assert_eq!(rig.app.count("POST", "/login"), 0);
    Ok(())
}

#[tokio::test]
async fn a_role_without_hosts_is_held_to_the_logins_hosts() -> TestResult {
    let mut rig = Rig::new().await?;
    let other = App::two_accounts().await?;
    rig.allow(&other);
    let original = request("GET", &other.url("/objects/alice-1"), &[], "");

    let result = rig
        .check_request(&original, &[identity("bob")], batch())
        .await?;

    assert_eq!(row(&result, "bob")?.traffic_id, None, "{result:?}");
    assert!(
        other
            .seen()
            .iter()
            .all(|s| s.cookie("sid").is_none() && s.authorization.is_empty())
    );
    assert_eq!(rig.app.logins(), 0);
    Ok(())
}

#[tokio::test]
async fn an_account_cannot_be_checked_without_a_registry() -> TestResult {
    let rig = Rig::new().await?;
    let original = rig.captured("GET", "/objects/alice-1", "");
    let config = AuthzConfig {
        identities: vec![identity("bob")],
        ..AuthzConfig::default()
    };

    let checked = rig
        .check_with(&original, &config.identities, &config, batch(), None)
        .await;

    assert!(checked.is_err(), "{checked:?}");
    assert_eq!(rig.app.logins(), 0);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 5: the live check
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_live_check_signs_nobody_in() -> TestResult {
    let rig = Rig::new().await?;
    let original = rig.captured("GET", "/objects/alice-1", "");

    let result = rig
        .check_request(&original, &[identity("bob")], live())
        .await?;

    let bob = row(&result, "bob")?;
    assert_eq!(bob.verdict, Expired);
    assert!(note(bob).contains("not signed in"), "{}", note(bob));
    assert_eq!(rig.app.logins(), 0);
    assert_eq!(
        rig.app.count("GET", "/objects/alice-1"),
        1,
        "the visitor only"
    );
    Ok(())
}

#[tokio::test]
async fn the_live_check_uses_the_session_the_batch_check_made() -> TestResult {
    let rig = Rig::new().await?;
    rig.bob_on_alices_object().await?;
    let original = rig.captured("GET", "/objects/alice-1", "");

    let result = rig
        .check_request(&original, &[identity("bob")], live())
        .await?;

    let bob = row(&result, "bob")?;
    assert_eq!(bob.verdict, Enforced, "{}", note(bob));
    assert_eq!(sent_as(&rig.app, "bob", "/objects/alice-1").len(), 2);
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

#[tokio::test]
async fn the_live_check_does_not_sign_a_dead_session_in_again() -> TestResult {
    let rig = Rig::new().await?;
    rig.bob_on_alices_object().await?;
    rig.app.end_sessions();
    let original = rig.captured("GET", "/objects/alice-1", "");

    let result = rig
        .check_request(&original, &[identity("bob")], live())
        .await?;

    assert_eq!(row(&result, "bob")?.verdict, Expired, "{result:?}");
    assert_eq!(rig.app.logins(), 1);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Section 8: no secret is kept
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn no_password_or_session_of_an_account_is_kept_anywhere() -> TestResult {
    let rig = Rig::new().await?;
    let mut events = rig.bus.subscribe();
    rig.get("alice", "/api/echo").await?;
    let refresh = request("POST", &rig.app.url("/api/refresh"), &[], "");
    rig.send_by("alice", &refresh, an_agent(), SignInMode::May, &[], None)
        .await??;
    rig.app.end_sessions();
    rig.get("alice", "/api/echo").await?;
    let checked = rig.check("/objects/alice-1", &[identity("bob")]).await?;
    rig.app.change_password();
    rig.app.end_sessions();
    let failed = rig
        .send("alice", &request("GET", &rig.app.url("/api/echo"), &[], ""))
        .await?;
    let error = match failed {
        Err(error) => format!("{error} {error:?}"),
        Ok(_) => return Err("the password was wrong".into()),
    };

    let mut secrets = rig.app.issued();
    secrets.extend([PASSWORD.to_string(), BOB_PASSWORD.to_string()]);
    assert!(secrets.len() >= 13, "{secrets:?}");
    let mut published = Vec::new();
    while let Ok(event) = events.try_recv() {
        published.push(event);
    }
    let mut kept = workspace_files(rig.dir.path())?;
    kept.push(("events".into(), serde_json::to_vec(&published)?));
    kept.push(("check result".into(), serde_json::to_vec(&checked)?));
    kept.push(("error".into(), error.into_bytes()));
    for (name, bytes) in &kept {
        for secret in &secrets {
            assert!(!holds(bytes, secret), "{secret} left in {name}");
        }
    }
    Ok(())
}
