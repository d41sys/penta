//! The MCP tools `send_http`, `repeat_request`, `verify_poc` and `list_roles` with accounts that
//! sign in by themselves (S18, part B2), driven as an MCP client drives them.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use domain::{ApprovalRuleRecord, BlobStore, ConfinedRepo, WorkspaceStore};
use plugins::{
    JsonRpcRequest, McpWriteContext, PocFuture, PocSubmission, PocVerifier,
    handle_mcp_server_request_with_ctx,
};
use policy::ScopePolicy;
use proxy::{
    AccountSend, Caller, LoginBudget, LoginContext, ReplayOptions, ReplayRequest, SessionRegistry,
    SignInMode, ToolSource, account_login, send_as,
};
use serde_json::{Value, json};
use url::Url;

use crate::account_server::{
    CAROL, PASSWORD, SECRETS_FILE, SIGN_IN_PAGE, STALE, Shared, assert_no_secret, header, locked,
    logins_of, requests, seed, serve, sid,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The workspace folder, removed with the test. It is also the source folder.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Folder {
    fn new() -> TestResult<Self> {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "penta-mcp-account-{}-{nanos}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self(std::fs::canonicalize(dir)?))
    }
}

/// One MCP server: its registry and budget live as long as it does.
struct Mcp {
    addr: SocketAddr,
    app: Shared,
    dir: Folder,
    store: WorkspaceStore,
    blobs: BlobStore,
    sessions: Arc<SessionRegistry>,
    budget: Arc<LoginBudget>,
}

impl Mcp {
    async fn new() -> TestResult<Self> {
        let (addr, app) = serve().await?;
        let dir = Folder::new()?;
        let server = Self {
            store: WorkspaceStore::open(dir.0.join("workspace.sqlite"))?,
            blobs: BlobStore::open(dir.0.join("blobs"))?,
            sessions: Arc::new(SessionRegistry::new()),
            budget: Arc::new(LoginBudget::default()),
            addr,
            app,
            dir,
        };
        seed(&server.store, addr)?;
        Ok(server)
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn policy(&self) -> ScopePolicy {
        ScopePolicy::new(vec![self.addr.to_string()], vec![], true)
    }

    /// The server's context. The one place that names what part B2 adds to it.
    fn ctx<'a>(&'a self, verifier: Option<&'a dyn PocVerifier>) -> TestResult<McpWriteContext<'a>> {
        let scope = self.policy();
        Ok(McpWriteContext {
            scope: Box::new(move || Ok(scope.clone())),
            store: &self.store,
            blobs: Some(&self.blobs),
            repo: Some(ConfinedRepo::open(&self.dir.0)?),
            workspace: self.dir.0.clone(),
            proxy_url: None,
            verifier,
            grants: Default::default(),
            docker: None,
            view: plugins::workspace_view(&self.dir.0),
            sessions: Arc::clone(&self.sessions),
            budget: Arc::clone(&self.budget),
            traffic: Default::default(),
        })
    }

    async fn rpc(&self, method: &str, params: Value) -> TestResult<Value> {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: json!(1),
            method: method.to_string(),
            params,
        };
        let ctx = self.ctx(None)?;
        let resp = handle_mcp_server_request_with_ctx(&req, None, &ctx).await;
        Ok(serde_json::to_value(resp)?)
    }

    /// `(is_error, text)` of one `tools/call`.
    async fn tool(&self, name: &str, arguments: Value) -> TestResult<(bool, String)> {
        let resp = self
            .rpc(
                "tools/call",
                json!({ "name": name, "arguments": arguments }),
            )
            .await?;
        Ok(outcome(&resp))
    }

    async fn get(&self, path: &str, role: &str) -> TestResult<(bool, String)> {
        self.tool("send_http", json!({ "url": self.url(path), "role": role }))
            .await
    }

    fn end(&self, user: &str) {
        locked(&self.app).end(user);
    }

    fn no_secret(&self, texts: &[String]) -> TestResult {
        assert_no_secret(&self.app, &self.dir.0, texts)?;
        Ok(())
    }
}

fn outcome(resp: &Value) -> (bool, String) {
    let result = &resp["result"];
    let text = result["content"][0]["text"]
        .as_str()
        .map_or_else(|| resp.to_string(), std::string::ToString::to_string);
    let failed = result["isError"].as_bool().unwrap_or(false) || !resp["error"].is_null();
    (failed, text)
}

/// The History id in a tool's answer.
fn traffic_id(text: &str) -> TestResult<i64> {
    serde_json::from_str::<Value>(text)?["traffic_id"]
        .as_i64()
        .ok_or_else(|| format!("no traffic_id in {text}").into())
}

fn assert_not_signed_in((failed, text): &(bool, String), account: &str) {
    assert!(failed, "{text}");
    for said in [
        format!("Not signed in as {account}:"),
        "This says nothing about the site".to_string(),
        "Stop work as this account and tell the person".to_string(),
    ] {
        assert!(text.contains(&said), "{said:?} in {text}");
    }
    assert!(!text.contains(SIGN_IN_PAGE), "{text}");
}

/// The role `name` as `list_roles` told it.
fn listed(text: &str, name: &str) -> TestResult<Value> {
    let (Some(from), Some(to)) = (text.find("[{"), text.rfind("}]")) else {
        return Err(text.to_string().into());
    };
    let roles: Vec<Value> = serde_json::from_str(&text[from..to + 2])?;
    roles
        .into_iter()
        .find(|role| role["name"] == name)
        .ok_or_else(|| format!("{name} is not listed: {text}").into())
}

#[tokio::test]
async fn send_http_signs_in_once_for_each_ended_session_and_three_times_in_all() -> TestResult {
    let mcp = Mcp::new().await?;
    let mut said = Vec::new();

    for n in 1..=3 {
        let (failed, text) = mcp.get("/data/1", "alice").await?;
        assert!(!failed && text.contains("data for alice"), "{text}");
        // A live session costs nothing.
        let (failed, text) = mcp.get("/data/1", "alice").await?;
        assert!(!failed, "{text}");
        assert_eq!(logins_of(&mcp.app, "alice"), n);
        said.push(text);
        mcp.end("alice");
    }
    let fourth = mcp.get("/data/2", "alice").await?;

    assert_not_signed_in(&fourth, "alice");
    assert_eq!(logins_of(&mcp.app, "alice"), 3);
    said.push(fourth.1);
    mcp.no_secret(&said)
}

#[tokio::test]
async fn repeat_request_signs_in_once_for_each_ended_session_and_three_times_in_all() -> TestResult
{
    let mcp = Mcp::new().await?;
    let (failed, first) = mcp.get("/data/1", "alice").await?;
    assert!(!failed, "{first}");
    let repeat = json!({ "traffic_id": traffic_id(&first)?, "role": "alice" });

    for n in 2..=3 {
        mcp.end("alice");
        let (failed, text) = mcp.tool("repeat_request", repeat.clone()).await?;
        assert!(!failed && text.contains("data for alice"), "{text}");
        assert_eq!(logins_of(&mcp.app, "alice"), n);
    }
    mcp.end("alice");
    let fourth = mcp.tool("repeat_request", repeat).await?;

    assert_not_signed_in(&fourth, "alice");
    assert_eq!(logins_of(&mcp.app, "alice"), 3);
    assert!(
        locked(&mcp.app)
            .seen
            .iter()
            .all(|r| !r.contains("[SESSION"))
    );
    mcp.no_secret(&[first, fourth.1])
}

#[tokio::test]
async fn a_repeat_as_another_account_carries_nothing_of_the_first() -> TestResult {
    let mcp = Mcp::new().await?;
    let (_, first) = mcp.get("/data/1", "alice").await?;

    let (failed, text) = mcp
        .tool(
            "repeat_request",
            json!({ "traffic_id": traffic_id(&first)?, "role": "bob" }),
        )
        .await?;

    assert!(!failed && text.contains("data for bob"), "{text}");
    let sent = requests(&mcp.app, "GET /data/1 ");
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_ne!(sid(&sent[0]), sid(&sent[1]), "{sent:?}");
    assert!(!sent[1].contains("[SESSION"), "{sent:?}");
    assert_eq!(
        header(&sent[1], "x-tenant"),
        None,
        "alice's header: {sent:?}"
    );
    mcp.no_secret(&[text])
}

#[tokio::test]
async fn a_wrong_password_is_an_error_and_never_tried_a_fourth_time() -> TestResult {
    let mcp = Mcp::new().await?;
    locked(&mcp.app).lock_out("alice");

    for _ in 0..5 {
        assert_not_signed_in(&mcp.get("/data/1", "alice").await?, "alice");
    }

    let tried = logins_of(&mcp.app, "alice");
    assert!((1..=3).contains(&tried), "{tried}");
    assert!(requests(&mcp.app, "GET /data/").is_empty());
    let (_, roles) = mcp.tool("list_roles", json!({})).await?;
    let role = listed(&roles, "alice")?.to_string();
    assert!(!role.contains("signs in by itself"), "{role}");
    Ok(())
}

/// What an agent run on `mcp`'s workspace does with its own registry and budget.
async fn agent_send(mcp: &Mcp) -> TestResult {
    let url = mcp.url("/data/1");
    let account = account_login(&mcp.store, "alice", &Url::parse(&url)?)
        .map_err(|e| e.to_string())?
        .ok_or("no login")?;
    let policy = mcp.policy();
    let sessions = SessionRegistry::new();
    let sent = send_as(
        &account,
        &ReplayRequest {
            method: "GET".into(),
            url,
            headers: Default::default(),
            body: Vec::new(),
        },
        AccountSend {
            ctx: LoginContext {
                policy: &policy,
                store: &mcp.store,
                blobs: Some(&mcp.blobs),
                bus: None,
                vault_broker: None,
            },
            sessions: &sessions,
            caller: Caller::Agent(Arc::default()),
            sign_in: SignInMode::May,
            refused: &|_| false,
            tested: &[],
        },
        ReplayOptions {
            blobs: Some(&mcp.blobs),
            tool_source: ToolSource::Agent,
            ..ReplayOptions::default()
        },
    )
    .await;
    assert!(sent.is_err(), "the password is wrong");
    Ok(())
}

#[tokio::test]
async fn an_agent_and_an_mcp_server_on_one_database_never_try_a_fourth_password() -> TestResult {
    let mcp = Mcp::new().await?;
    locked(&mcp.app).lock_out("alice");

    for _ in 0..2 {
        agent_send(&mcp).await?;
        assert_not_signed_in(&mcp.get("/data/1", "alice").await?, "alice");
        agent_send(&mcp).await?;
    }

    let tried = logins_of(&mcp.app, "alice");
    assert!((1..=3).contains(&tried), "{tried}");
    Ok(())
}

#[tokio::test]
async fn a_session_that_dies_on_the_request_is_an_error_without_the_answer() -> TestResult {
    let mcp = Mcp::new().await?;

    let answered = mcp.get("/api/kill", "alice").await?;

    assert_not_signed_in(&answered, "alice");
    mcp.no_secret(&[answered.1])
}

#[tokio::test]
async fn an_identity_whose_login_cannot_be_used_is_not_sent_at_all() -> TestResult {
    let mcp = Mcp::new().await?;

    let (failed, text) = mcp.get("/data/1", "dave").await?;

    assert!(
        failed && text.contains("dave") && text.contains("check page"),
        "{text}"
    );
    assert!(locked(&mcp.app).seen.is_empty(), "{text}");
    Ok(())
}

#[tokio::test]
async fn an_account_is_sent_with_its_stored_headers_and_nobody_elses_credential() -> TestResult {
    let mcp = Mcp::new().await?;
    let with = |path: &str, headers: Value| json!({ "url": mcp.url(path), "role": "alice", "headers": headers });

    let (failed, text) = mcp.get("/data/1", "alice").await?;
    assert!(!failed, "{text}");
    mcp.tool(
        "send_http",
        with(
            "/data/2",
            json!({ "Authorization": "Bearer typed-by-the-client" }),
        ),
    )
    .await?;
    let (failed, text) = mcp
        .tool(
            "send_http",
            with("/data/3", json!({ "Cookie": "csrftoken=anti-forgery-1" })),
        )
        .await?;
    assert!(!failed, "{text}");

    let seen = locked(&mcp.app).seen.clone();
    assert!(
        seen.iter()
            .all(|r| !r.contains(STALE) && !r.contains("typed-by-the-client")),
        "{seen:?}"
    );
    let first = requests(&mcp.app, "GET /data/1 ");
    assert_eq!(header(&first[0], "x-tenant"), Some("acme-7"), "{first:?}");
    let third = requests(&mcp.app, "GET /data/3 ");
    let cookie = header(&third[0], "cookie").unwrap_or_default();
    assert!(
        cookie.contains("csrftoken=anti-forgery-1") && cookie.contains("sid=AgentSid"),
        "{cookie}"
    );
    Ok(())
}

#[tokio::test]
async fn a_part_of_an_answer_cannot_be_asked_for_as_an_account() -> TestResult {
    let mcp = Mcp::new().await?;

    for name in ["Range", "If-Range", "Request-Range"] {
        let (failed, text) = mcp
            .tool(
                "send_http",
                json!({ "url": mcp.url("/data/part"), "role": "alice",
                        "headers": { name: "bytes=0-10" } }),
            )
            .await?;
        assert!(failed, "{text}");
    }

    assert!(requests(&mcp.app, "GET /data/part ").is_empty());
    let (failed, text) = mcp.get("/data/whole", "alice").await?;
    assert!(!failed && text.contains("data for alice"), "{text}");
    Ok(())
}

#[tokio::test]
async fn new_cookies_refreshed_tokens_and_echo_pages_are_masked_everywhere() -> TestResult {
    let mcp = Mcp::new().await?;

    let (failed, token) = mcp.get("/api/token", "alice").await?;
    assert!(!failed, "{token}");
    let (failed, echo) = mcp.get("/api/echo", "alice").await?;
    assert!(!failed, "{echo}");
    let (failed, again) = mcp
        .tool(
            "repeat_request",
            json!({ "traffic_id": traffic_id(&echo)?, "role": "bob" }),
        )
        .await?;
    assert!(!failed, "{again}");
    let history = mcp
        .rpc(
            "tools/call",
            json!({ "name": "query_traffic", "arguments": { "limit": 50 } }),
        )
        .await?
        .to_string();

    assert_eq!(requests(&mcp.app, "GET /api/echo ").len(), 2);
    mcp.no_secret(&[token, echo, again, history])
}

#[tokio::test]
async fn history_shows_a_login_step_without_its_headers_and_bodies() -> TestResult {
    let mcp = Mcp::new().await?;
    let (failed, text) = mcp.get("/data/1", "alice").await?;
    assert!(!failed, "{text}");

    let (failed, history) = mcp.tool("query_traffic", json!({ "limit": 50 })).await?;

    assert!(!failed, "{history}");
    assert!(
        history.contains("/login") && history.contains("POST"),
        "{history}"
    );
    let rows: Vec<Value> = serde_json::from_str(&history)?;
    for row in rows.iter().filter(|row| row["path"] == "/login") {
        assert_eq!(row["status_code"], 200, "{row}");
        let row = row.to_string();
        for hidden in [
            "x-www-form-urlencoded",
            "Set-Cookie",
            "set-cookie",
            "user=alice",
            "{{secret",
        ] {
            assert!(!row.contains(hidden), "{hidden} in {row}");
        }
    }
    for row in rows.iter().filter(|row| row["path"] == "/login") {
        for body in ["request_blob_hash", "response_blob_hash"] {
            assert!(row[body].is_null(), "{body} in {row}");
        }
    }
    assert!(!history.contains(PASSWORD));
    Ok(())
}

#[tokio::test]
async fn a_create_request_after_an_ended_session_creates_once() -> TestResult {
    let mcp = Mcp::new().await?;
    mcp.store.upsert_approval_rule(&ApprovalRuleRecord {
        id: "allow-post".into(),
        name: "allow post".into(),
        enabled: true,
        match_kind: "string".into(),
        pattern: "POST http://127.0.0.1".into(),
        action: "allow".into(),
        created_at_ms: 0,
    })?;
    let (failed, text) = mcp.get("/data/1", "alice").await?;
    assert!(!failed, "{text}");
    mcp.end("alice");

    let (failed, text) = mcp
        .tool(
            "send_http",
            json!({ "method": "POST", "url": mcp.url("/items"), "role": "alice", "body": "n=1" }),
        )
        .await?;

    assert!(!failed, "{text}");
    assert_eq!(locked(&mcp.app).created, 1);
    assert_eq!(logins_of(&mcp.app, "alice"), 2);
    Ok(())
}

#[tokio::test]
async fn sign_out_and_delete_addresses_are_not_sent_as_an_account() -> TestResult {
    let mcp = Mcp::new().await?;
    let (failed, text) = mcp.get("/data/1", "alice").await?;
    assert!(!failed, "{text}");

    for path in ["/logout", "/items/5/delete", "/data/2?action=logout"] {
        let (failed, text) = mcp.get(path, "alice").await?;
        assert!(failed, "{path}: {text}");
    }

    for never in ["GET /logout", "GET /items/5/delete", "GET /data/2"] {
        assert!(requests(&mcp.app, never).is_empty(), "{never}");
    }
    let (failed, text) = mcp.get("/data/3", "alice").await?;
    assert!(!failed, "{text}");
    assert_eq!(logins_of(&mcp.app, "alice"), 1);
    Ok(())
}

#[tokio::test]
async fn list_roles_says_which_accounts_sign_in_by_themselves_or_why_not() -> TestResult {
    let mcp = Mcp::new().await?;

    let (failed, roles) = mcp.tool("list_roles", json!({})).await?;

    assert!(!failed, "{roles}");
    for name in ["alice", "bob"] {
        let role = listed(&roles, name)?.to_string();
        assert!(role.contains("signs in by itself"), "{role}");
        assert!(!role.contains("no credential is stored"), "{role}");
    }
    let dave = listed(&roles, "dave")?.to_string();
    assert!(
        dave.contains("check page") && !dave.contains("signs in by itself"),
        "{dave}"
    );
    let carol = listed(&roles, "carol")?;
    assert_eq!(carol["headers"], json!(["Authorization"]), "{carol}");
    assert!(carol["unusable"].is_null(), "{carol}");
    assert!(!carol.to_string().contains("signs in by itself"), "{carol}");
    assert!(!roles.contains(STALE) && !roles.contains(CAROL), "{roles}");
    assert!(locked(&mcp.app).seen.is_empty(), "listing signs nobody in");
    mcp.no_secret(&[roles])
}

#[tokio::test]
async fn no_file_tool_gives_out_the_login_secrets() -> TestResult {
    let mcp = Mcp::new().await?;
    let (failed, text) = mcp.get("/data/1", "alice").await?;
    assert!(!failed, "{text}");
    let saved = proxy::secret_folder(&mcp.dir.0).ok_or("no home")?;
    let held = std::fs::read_to_string(saved.join(SECRETS_FILE))?;
    assert!(held.contains(PASSWORD), "the file under test holds it");
    // A source folder with a file not yet moved, and one that holds Penta's own `secrets/`.
    std::fs::write(mcp.dir.0.join(SECRETS_FILE), &held)?;
    let secrets = saved.parent().ok_or("no secrets folder")?;
    let home = secrets.parent().ok_or("no home")?;
    let own = saved.strip_prefix(home)?.join(SECRETS_FILE);
    let own = own.to_str().ok_or("a path that is not text")?;

    for (source, path) in [(mcp.dir.0.as_path(), SECRETS_FILE), (home, own)] {
        let mut ctx = mcp.ctx(None)?;
        ctx.repo = Some(ConfinedRepo::open(source)?);
        let mut answers = Vec::new();
        for (name, arguments) in [
            ("source_read", json!({ "path": path })),
            ("source_read", json!({ "path": format!("./{path}") })),
            ("source_list", json!({})),
            ("source_grep", json!({ "pattern": "Hunter2" })),
        ] {
            let req = JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: json!(1),
                method: "tools/call".to_string(),
                params: json!({ "name": name, "arguments": arguments }),
            };
            let resp = handle_mcp_server_request_with_ctx(&req, None, &ctx).await;
            answers.push(outcome(&serde_json::to_value(resp)?));
        }
        let [read, dotted, list, grep] = <[_; 4]>::try_from(answers).map_err(|_| "four")?;

        assert!(read.0, "{}", read.1);
        assert!(dotted.0, "{}", dotted.1);
        assert!(!list.1.contains(SECRETS_FILE), "{}", list.1);
        assert!(!grep.1.contains(SECRETS_FILE), "{}", grep.1);
        for (_, text) in [read, dotted, list, grep] {
            assert!(!text.contains(PASSWORD), "{text}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn no_mcp_tool_reads_changes_makes_tests_or_starts_a_login() -> TestResult {
    let mcp = Mcp::new().await?;

    let listed = mcp.rpc("tools/list", json!({})).await?;

    let tools = listed["result"]["tools"].as_array().ok_or("no tools")?;
    assert!(!tools.is_empty());
    for tool in tools {
        let name = tool["name"].as_str().unwrap_or_default();
        for word in ["login", "session", "macro", "rule", "secret", "sign"] {
            assert!(!name.contains(word), "{name}");
        }
    }
    Ok(())
}

/// A proof gate that sends one request as alice with what `verify_poc` handed it.
struct SendsAsAlice(String);

impl PocVerifier for SendsAsAlice {
    fn schema(&self) -> Value {
        json!({ "type": "object" })
    }

    fn further_sends(&self, _: &Value) -> Vec<&'static str> {
        Vec::new()
    }

    fn verify<'a>(&'a self, submission: PocSubmission<'a>) -> PocFuture<'a> {
        Box::pin(async move {
            let url = Url::parse(&self.0).map_err(|e| e.to_string())?;
            let account = account_login(submission.store, "alice", &url)
                .map_err(|e| e.to_string())?
                .ok_or("no login")?;
            let sent = send_as(
                &account,
                &ReplayRequest {
                    method: "GET".into(),
                    url: self.0.clone(),
                    headers: Default::default(),
                    body: Vec::new(),
                },
                AccountSend {
                    ctx: LoginContext {
                        policy: submission.policy,
                        store: submission.store,
                        blobs: submission.blobs,
                        bus: None,
                        vault_broker: None,
                    },
                    sessions: submission.sessions,
                    caller: Caller::Agent(submission.budget.clone()),
                    sign_in: SignInMode::May,
                    refused: &|_| false,
                    tested: &[],
                },
                ReplayOptions {
                    blobs: submission.blobs,
                    tool_source: ToolSource::Agent,
                    ..ReplayOptions::default()
                },
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(json!({ "status": sent.response.status_code }))
        })
    }
}

#[tokio::test]
async fn verify_poc_shares_the_servers_sessions_and_sign_ins() -> TestResult {
    let mcp = Mcp::new().await?;
    let gate = SendsAsAlice(mcp.url("/data/proof"));
    let prove = async || -> TestResult<(bool, String)> {
        let ctx = mcp.ctx(Some(&gate))?;
        let request = json!({ "method": "GET", "url": mcp.url("/data/proof") });
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: json!(1),
            method: "tools/call".to_string(),
            params: json!({ "name": "verify_poc",
                            "arguments": { "attack": request, "control": request } }),
        };
        let resp = handle_mcp_server_request_with_ctx(&req, None, &ctx).await;
        Ok(outcome(&serde_json::to_value(resp)?))
    };

    let (failed, text) = mcp.get("/data/1", "alice").await?;
    assert!(!failed && text.contains("data for alice"), "{text}");
    let (failed, text) = prove().await?;
    assert!(!failed, "{text}");
    assert_eq!(
        logins_of(&mcp.app, "alice"),
        1,
        "one session for both tools"
    );

    mcp.end("alice");
    let (failed, text) = prove().await?;
    assert!(!failed, "{text}");
    mcp.end("alice");
    let (failed, text) = mcp.get("/data/2", "alice").await?;
    assert!(!failed && text.contains("data for alice"), "{text}");
    mcp.end("alice");
    let (failed, text) = prove().await?;

    assert!(failed, "the server's three sign-ins are used up: {text}");
    assert_eq!(logins_of(&mcp.app, "alice"), 3);
    Ok(())
}
