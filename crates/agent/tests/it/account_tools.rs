//! The agent's `http_request` and `list_roles` with accounts that sign in by themselves (S18,
//! part B2), told by what the server saw, what the model was given and what the workspace holds.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};

use agent::{
    AgentMessage, AutonomousConfig, AutonomousContext, AutonomousRunOptions, FinishReason,
    LlmBackend, LlmError, LlmTurnResponse, ProxyRoute, ToolCall, ToolSchema, Usage,
    agent_tool_schemas, run_autonomous_loop_with_options,
};
use domain::{BlobStore, EventBus, WorkspaceStore};
use policy::ScopePolicy;
use protect::AgentVaultBroker;
use serde_json::{Value, json};

use crate::account_server::{
    CAROL, PASSWORD, SIGN_IN_PAGE, STALE, Shared, assert_no_secret, header, locked, logins_of,
    requests, seed, serve, sid,
};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// One call of the scripted model, made from what it has been told so far.
pub type Step = Box<dyn FnOnce(&[AgentMessage]) -> (&'static str, Value) + Send>;

pub fn call(name: &'static str, arguments: Value) -> Step {
    Box::new(move |_| (name, arguments))
}

/// A model that makes the calls of its script one a turn, the call of step n being `c<n>`.
struct Script {
    steps: Mutex<(usize, VecDeque<Step>)>,
    seen: Mutex<Vec<AgentMessage>>,
}

impl LlmBackend for Script {
    fn provider_label(&self) -> String {
        "script".into()
    }

    fn model_label(&self) -> String {
        "script".into()
    }

    fn complete<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        _tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
            seen.clone_from(&messages.to_vec());
            let mut steps = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
            let tool_calls = match steps.1.pop_front() {
                Some(step) => {
                    let (name, arguments) = step(messages);
                    steps.0 += 1;
                    vec![ToolCall {
                        id: format!("c{}", steps.0),
                        name: name.into(),
                        arguments,
                    }]
                }
                None => Vec::new(),
            };
            Ok(LlmTurnResponse {
                content: if tool_calls.is_empty() {
                    "done".into()
                } else {
                    String::new()
                },
                tool_calls,
                usage: Usage::Known(Default::default()),
                finish: FinishReason::Stop,
            })
        })
    }
}

/// What the model was told, to the end of one run.
pub struct Told(pub Vec<AgentMessage>);

impl Told {
    /// The result of the call of step `n`, counted from one.
    pub fn result(&self, n: usize) -> TestResult<&str> {
        result_in(&self.0, n).ok_or_else(|| format!("no result for c{n}").into())
    }

    pub fn everything(&self) -> TestResult<String> {
        Ok(serde_json::to_string(&self.0)?)
    }
}

pub fn result_in(messages: &[AgentMessage], n: usize) -> Option<&str> {
    let id = format!("c{n}");
    messages.iter().find_map(|m| match m {
        AgentMessage::ToolResult {
            tool_call_id,
            content,
            ..
        } if *tool_call_id == id => Some(content.as_str()),
        _ => None,
    })
}

pub struct Env {
    pub addr: SocketAddr,
    pub app: Shared,
    pub dir: tempfile::TempDir,
    pub store: WorkspaceStore,
    pub blobs: BlobStore,
    pub bus: EventBus,
    pub vault: AgentVaultBroker,
}

impl Env {
    pub async fn new() -> TestResult<Self> {
        let (addr, app) = serve().await?;
        let dir = tempfile::tempdir()?;
        let env = Self {
            store: WorkspaceStore::open(dir.path().join("workspace.sqlite"))?,
            blobs: BlobStore::open(dir.path().join("blobs"))?,
            bus: EventBus::new(),
            vault: AgentVaultBroker::ephemeral(),
            addr,
            app,
            dir,
        };
        seed(&env.store, addr)?;
        Ok(env)
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    pub fn policy(&self) -> ScopePolicy {
        ScopePolicy::new(vec![self.addr.to_string()], vec![], true)
    }

    /// One agent run of `steps`.
    pub async fn run(&self, steps: Vec<Step>) -> TestResult<Told> {
        self.run_through(steps, None).await
    }

    pub async fn run_through(
        &self,
        steps: Vec<Step>,
        proxy: Option<ProxyRoute<'_>>,
    ) -> TestResult<Told> {
        self.run_as(steps, proxy, &AutonomousRunOptions::default())
            .await
    }

    pub async fn run_as(
        &self,
        steps: Vec<Step>,
        proxy: Option<ProxyRoute<'_>>,
        options: &AutonomousRunOptions,
    ) -> TestResult<Told> {
        let backend = Script {
            steps: Mutex::new((0, steps.into())),
            seen: Mutex::new(Vec::new()),
        };
        let mut config = AutonomousConfig::new("accounts");
        config.max_turns = 40;
        config.stagnation_threshold = 1000;
        let ctx = AutonomousContext {
            logins: &agent::RunLogins::default(),
            policy: &self.policy(),
            store: &self.store,
            blobs: Some(&self.blobs),
            bus: &self.bus,
            vault: &self.vault,
            proxy,
        };
        run_autonomous_loop_with_options(
            &backend,
            &config,
            "work with the accounts",
            &ctx,
            options,
        )
        .await?;
        Ok(Told(
            backend
                .seen
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner),
        ))
    }

    /// `http_request` of `path` as `role`.
    pub fn get(&self, path: &str, role: &str) -> Step {
        call(
            "http_request",
            json!({ "url": self.url(path), "role": role }),
        )
    }

    /// [`Self::get`], after `user`'s sessions were ended.
    fn get_after_end(&self, path: &str, user: &'static str) -> Step {
        let step = self.get(path, user);
        let app = self.app.clone();
        Box::new(move |told| {
            locked(&app).end(user);
            step(told)
        })
    }

    pub fn no_secret(&self, told: &[&Told]) -> TestResult {
        let mut texts = vec![format!("{:?}", self.bus.snapshot())];
        for told in told {
            texts.push(told.everything()?);
        }
        assert_no_secret(&self.app, self.dir.path(), &texts)?;
        Ok(())
    }
}

/// The error of an account that cannot be used now, with nothing of the answer that showed it.
fn assert_not_signed_in(result: &str, account: &str) {
    for said in [
        format!("Not signed in as {account}:"),
        "This says nothing about the site".to_string(),
        "Stop work as this account and tell the person".to_string(),
    ] {
        assert!(result.contains(&said), "{said:?} in {result}");
    }
    assert!(!result.contains(SIGN_IN_PAGE), "{result}");
}

/// The role `name` as `list_roles` told it.
fn listed(result: &str, name: &str) -> TestResult<Value> {
    let (Some(from), Some(to)) = (result.find("[{"), result.rfind("}]")) else {
        return Err(result.to_string().into());
    };
    let roles: Vec<Value> = serde_json::from_str(&result[from..to + 2])?;
    roles
        .into_iter()
        .find(|role| role["name"] == name)
        .ok_or_else(|| format!("{name} is not listed: {result}").into())
}

#[tokio::test]
async fn an_ended_session_costs_one_login_each_time_and_the_run_has_three() -> TestResult {
    let env = Env::new().await?;

    let told = env
        .run(vec![
            env.get("/data/1", "alice"),
            env.get_after_end("/data/2", "alice"),
            env.get_after_end("/data/3", "alice"),
            env.get_after_end("/data/4", "alice"),
            env.get("/data/5", "alice"),
        ])
        .await?;

    for n in 1..=3 {
        let result = told.result(n)?;
        assert!(result.contains("data for alice"), "{result}");
    }
    assert_eq!(logins_of(&env.app, "alice"), 3);
    assert_not_signed_in(told.result(4)?, "alice");
    assert_not_signed_in(told.result(5)?, "alice");
    env.no_secret(&[&told])
}

#[tokio::test]
async fn a_live_session_costs_nothing_of_the_run_and_each_account_has_its_own_three() -> TestResult
{
    let env = Env::new().await?;
    let mut steps: Vec<Step> = (0..6)
        .map(|n| env.get(&format!("/data/1?n={n}"), "alice"))
        .collect();
    steps.push(env.get_after_end("/data/2", "alice"));
    steps.push(env.get("/data/3", "bob"));
    steps.push(env.get_after_end("/data/4", "alice"));
    steps.push(env.get_after_end("/data/5", "bob"));

    let told = env.run(steps).await?;

    assert!(told.result(9)?.contains("data for alice"));
    assert!(told.result(10)?.contains("data for bob"));
    assert_eq!(
        (logins_of(&env.app, "alice"), logins_of(&env.app, "bob")),
        (3, 2)
    );
    Ok(())
}

#[tokio::test]
async fn a_wrong_password_is_an_error_that_names_the_account_and_is_never_tried_a_fourth_time()
-> TestResult {
    let env = Env::new().await?;
    locked(&env.app).lock_out("alice");

    let first = env
        .run(
            (1..=5)
                .map(|n| env.get(&format!("/data/{n}"), "alice"))
                .collect(),
        )
        .await?;
    // Another run on the same workspace, as another process is.
    let mut steps = vec![call("list_roles", json!({}))];
    steps.extend((6..=8).map(|n| env.get(&format!("/data/{n}"), "alice")));
    let second = env.run(steps).await?;

    for n in 1..=5 {
        assert_not_signed_in(first.result(n)?, "alice");
    }
    for n in 2..=4 {
        assert_not_signed_in(second.result(n)?, "alice");
    }
    let tried = logins_of(&env.app, "alice");
    assert!((1..=3).contains(&tried), "{tried}");
    assert!(requests(&env.app, "GET /data/").is_empty());
    let role = listed(second.result(1)?, "alice")?.to_string();
    assert!(!role.contains("signs in by itself"), "{role}");
    env.no_secret(&[&first, &second])
}

#[tokio::test]
async fn a_session_that_dies_on_the_request_is_an_error_without_the_answer() -> TestResult {
    let env = Env::new().await?;

    let told = env.run(vec![env.get("/api/kill", "alice")]).await?;

    assert_not_signed_in(told.result(1)?, "alice");
    assert!(!requests(&env.app, "GET /api/kill ").is_empty());
    env.no_secret(&[&told])
}

#[tokio::test]
async fn an_identity_whose_login_cannot_be_used_is_not_sent_at_all() -> TestResult {
    let env = Env::new().await?;

    let told = env
        .run(vec![
            env.get("/data/1", "dave"),
            call("list_roles", json!({})),
        ])
        .await?;

    let result = told.result(1)?;
    assert!(
        result.contains("dave") && result.contains("check page"),
        "{result}"
    );
    assert!(locked(&env.app).seen.is_empty(), "nothing was to be sent");
    let role = listed(told.result(2)?, "dave")?.to_string();
    assert!(role.contains("check page"), "{role}");
    assert!(!role.contains("signs in by itself"), "{role}");
    Ok(())
}

#[tokio::test]
async fn an_account_keeps_its_stored_headers_and_drops_its_stored_token() -> TestResult {
    let env = Env::new().await?;

    let told = env.run(vec![env.get("/data/1", "alice")]).await?;

    assert!(told.result(1)?.contains("data for alice"));
    let sent = requests(&env.app, "GET /data/1 ");
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(header(&sent[0], "x-tenant"), Some("acme-7"), "{sent:?}");
    assert!(sid(&sent[0]).is_some(), "{sent:?}");
    assert!(
        locked(&env.app).seen.iter().all(|r| !r.contains(STALE)),
        "the stored token was sent"
    );
    Ok(())
}

#[tokio::test]
async fn a_credential_the_call_sets_never_goes_beside_the_accounts_session() -> TestResult {
    let env = Env::new().await?;
    let with = |path: &str, name: &str, value: &str| {
        call(
            "http_request",
            json!({ "url": env.url(path), "role": "alice", "headers": { name: value } }),
        )
    };

    let told = env
        .run(vec![
            with("/data/1", "Authorization", "Bearer typed-by-the-model"),
            with("/data/2", "Cookie", "sid=typed-by-the-model"),
            with("/data/3", "Cookie", "csrftoken=anti-forgery-1"),
        ])
        .await?;

    assert!(
        locked(&env.app)
            .seen
            .iter()
            .all(|r| !r.contains("typed-by-the-model"))
    );
    assert!(told.result(3)?.contains("data for alice"));
    let sent = requests(&env.app, "GET /data/3 ");
    let cookie = sent
        .first()
        .and_then(|r| header(r, "cookie"))
        .unwrap_or_default();
    assert!(
        cookie.contains("csrftoken=anti-forgery-1") && cookie.contains("sid=AgentSid"),
        "{cookie}"
    );
    Ok(())
}

#[tokio::test]
async fn a_part_of_an_answer_cannot_be_asked_for_as_an_account() -> TestResult {
    let env = Env::new().await?;
    let mut steps: Vec<Step> = ["Range", "If-Range", "Request-Range"]
        .into_iter()
        .map(|name| {
            call(
                "http_request",
                json!({ "url": env.url("/data/part"), "role": "alice",
                        "headers": { name: "bytes=0-10" } }),
            )
        })
        .collect();
    steps.push(env.get("/data/whole", "alice"));

    let told = env.run(steps).await?;

    assert!(requests(&env.app, "GET /data/part ").is_empty());
    assert!(told.result(4)?.contains("data for alice"));
    Ok(())
}

#[tokio::test]
async fn new_cookies_refreshed_tokens_and_echo_pages_are_masked_everywhere() -> TestResult {
    let env = Env::new().await?;

    let told = env
        .run(vec![
            env.get("/api/token", "alice"),
            env.get("/api/echo", "alice"),
            env.get("/api/echo", "bob"),
            call("search_traffic", json!({ "query": "api", "limit": 20 })),
        ])
        .await?;

    assert_eq!(requests(&env.app, "GET /api/token ").len(), 1);
    assert_eq!(requests(&env.app, "GET /api/echo ").len(), 2);
    assert!(
        locked(&env.app)
            .issued
            .iter()
            .any(|v| v.starts_with("AgentRefresh"))
    );
    env.no_secret(&[&told])
}

#[tokio::test]
async fn history_search_shows_a_login_step_without_its_headers_and_bodies() -> TestResult {
    let env = Env::new().await?;

    let told = env
        .run(vec![
            env.get("/data/1", "alice"),
            call("search_traffic", json!({ "query": "login", "limit": 20 })),
        ])
        .await?;

    let found = told.result(2)?;
    assert!(
        found.contains("/login") && found.contains("POST"),
        "{found}"
    );
    for hidden in [
        "user=alice",
        "password=",
        "x-www-form-urlencoded",
        "{{secret",
        "Set-Cookie",
        "set-cookie",
    ] {
        assert!(!found.contains(hidden), "{hidden} in {found}");
    }
    assert!(!found.contains(PASSWORD));
    Ok(())
}

#[tokio::test]
async fn sign_out_and_delete_addresses_are_not_sent_as_an_account() -> TestResult {
    let env = Env::new().await?;

    let told = env
        .run(vec![
            env.get("/data/1", "alice"),
            env.get("/logout", "alice"),
            env.get("/items/5/delete", "alice"),
            env.get("/data/2?action=logout", "alice"),
            env.get("/data/3", "alice"),
        ])
        .await?;

    for never in ["GET /logout", "GET /items/5/delete", "GET /data/2"] {
        assert!(requests(&env.app, never).is_empty(), "{never}");
    }
    assert!(told.result(5)?.contains("data for alice"));
    assert_eq!(logins_of(&env.app, "alice"), 1);
    Ok(())
}

#[test]
fn no_agent_tool_reads_changes_makes_tests_or_starts_a_login() {
    for tool in agent_tool_schemas() {
        let name = tool.name.to_ascii_lowercase();
        for word in ["login", "session", "macro", "rule", "secret", "sign"] {
            assert!(!name.contains(word), "{name}");
        }
    }
}

#[tokio::test]
async fn the_role_list_says_which_accounts_sign_in_by_themselves() -> TestResult {
    let env = Env::new().await?;

    let told = env.run(vec![call("list_roles", json!({}))]).await?;

    let result = told.result(1)?;
    for name in ["alice", "bob"] {
        let role = listed(result, name)?.to_string();
        assert!(role.contains("signs in by itself"), "{role}");
        assert!(!role.contains("no credential is stored"), "{role}");
    }
    let carol = listed(result, "carol")?.to_string();
    assert!(!carol.contains("signs in by itself"), "{carol}");
    assert!(
        !result.contains(STALE) && !result.contains(CAROL),
        "{result}"
    );
    assert!(locked(&env.app).seen.is_empty(), "listing signs nobody in");
    env.no_secret(&[&told])
}

#[tokio::test]
async fn a_role_without_a_login_and_the_visitor_are_sent_as_before() -> TestResult {
    let env = Env::new().await?;

    let told = env
        .run(vec![
            env.get("/data/1", "carol"),
            env.get("/data/2", "anon"),
            call("list_roles", json!({})),
        ])
        .await?;

    assert!(told.result(1)?.contains("data for carol"));
    let carols = requests(&env.app, "GET /data/1 ");
    assert_eq!(header(&carols[0], "authorization"), Some(CAROL));
    assert_eq!(header(&carols[0], "cookie"), None);
    let visitors = requests(&env.app, "GET /data/2 ");
    assert_eq!(header(&visitors[0], "authorization"), None);
    assert_eq!(header(&visitors[0], "cookie"), None);
    assert!(requests(&env.app, "POST /login ").is_empty());
    let carol = listed(told.result(3)?, "carol")?;
    assert_eq!(carol["headers"], json!(["Authorization"]), "{carol}");
    assert!(carol["unusable"].is_null(), "{carol}");
    Ok(())
}
