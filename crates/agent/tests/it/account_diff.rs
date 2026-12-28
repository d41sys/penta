//! `diff_auth_roles` between accounts that sign in by themselves (S18, part B1), told by what
//! the server saw, what the model was given and what the workspace holds.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use agent::{
    AgentMessage, AutonomousConfig, FinishReason, LlmBackend, LlmError, LlmTurnResponse, ToolCall,
    ToolSchema, Usage, run_autonomous_loop,
};
use domain::{BlobStore, EventBus, WorkspaceStore};
use policy::ScopePolicy;
use protect::{AccessBundle, AgentVaultBroker};
use proxy::session_rules::{SessionRule, save_session_rules};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PASSWORD: &str = "Agent-Hunter2-Zq9-never-stored";
const CAROL: &str = "Bearer carol-stored-token";
const SECRETS_FILE: &str = ".penta-vault-logins.json";

#[derive(Default)]
struct App {
    /// Session cookie → who it signs in.
    sessions: HashMap<String, String>,
    /// Request heads with their bodies, as they came.
    seen: Vec<String>,
    /// Every session cookie and token handed out.
    issued: Vec<String>,
}

type Shared = Arc<Mutex<App>>;

fn locked(app: &Shared) -> std::sync::MutexGuard<'_, App> {
    app.lock().unwrap_or_else(PoisonError::into_inner)
}

fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

/// `POST /login` signs alice or bob in; `/me` says who; `/objects/<user>-1` is that user's,
/// `/leaky/…` is anybody's who is signed in, `/api/echo` prints the request.
fn respond(app: &mut App, request: &str) -> (u16, String, String) {
    let mut line = request.split_whitespace();
    let method = line.next().unwrap_or_default();
    let path = line.next().unwrap_or_default();
    let sid = header(request, "cookie")
        .into_iter()
        .flat_map(|cookies| cookies.split(';'))
        .find_map(|pair| pair.trim().strip_prefix("sid="))
        .unwrap_or_default();
    let user = if header(request, "authorization") == Some(CAROL) {
        Some("carol".to_string())
    } else {
        app.sessions.get(sid).cloned()
    };
    let plain = |status: u16, body: &str| (status, String::new(), body.to_string());
    if (method, path) == ("POST", "/login") {
        let body = request.split_once("\r\n\r\n").map_or("", |(_, body)| body);
        let field = |name: &str| {
            url::form_urlencoded::parse(body.as_bytes())
                .find(|(n, _)| n == name)
                .map(|(_, value)| value.into_owned())
        };
        let Some(name) = field("user").filter(|_| field("password").as_deref() == Some(PASSWORD))
        else {
            return plain(401, "wrong password");
        };
        let n = app.issued.len() / 2 + 1;
        let (sid, token) = (format!("AgentSid{n}x7Qm"), format!("AgentBearer{n}k2Wd"));
        app.sessions.insert(sid.clone(), name);
        app.issued.extend([sid.clone(), token.clone()]);
        return (
            200,
            format!("Set-Cookie: sid={sid}; Path=/\r\n"),
            format!(r#"{{"token":"{token}"}}"#),
        );
    }
    let Some(user) = user else {
        return plain(401, "Please sign in");
    };
    let object = |name: &str| {
        let owner = name.split('-').next().unwrap_or_default();
        format!(r#"{{"object":"{name}","email":"{owner}.lee@corp.test","total":975}}"#)
    };
    if path == "/me" {
        plain(200, &format!("you are signed in as {user}"))
    } else if let Some(name) = path.strip_prefix("/objects/") {
        if name.split('-').next() == Some(user.as_str()) {
            plain(200, &object(name))
        } else {
            plain(403, "this is not yours")
        }
    } else if let Some(name) = path.strip_prefix("/leaky/") {
        plain(200, &object(name))
    } else if path == "/api/echo" {
        plain(200, request)
    } else {
        plain(404, "nothing here")
    }
}

async fn serve() -> TestResult<(SocketAddr, Shared)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let app = Shared::default();
    let serving = Arc::clone(&app);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let app = Arc::clone(&serving);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0_u8; 4096];
                loop {
                    let Ok(read @ 1..) = socket.read(&mut chunk).await else {
                        return;
                    };
                    request.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&request);
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length = header(head, "content-length")
                            .and_then(|n| n.parse::<usize>().ok())
                            .unwrap_or(0);
                        if body.len() >= length {
                            break;
                        }
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let (status, headers, body) = {
                    let mut app = locked(&app);
                    app.seen.push(request.clone());
                    respond(&mut app, &request)
                };
                let answer = format!(
                    "HTTP/1.1 {status} Status\r\n{headers}Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(answer.as_bytes()).await;
            });
        }
    });
    Ok((addr, app))
}

/// Calls the scripted tools, then answers; keeps every message of every request.
struct Recorder {
    turns: Mutex<Vec<LlmTurnResponse>>,
    seen: Mutex<Vec<Vec<AgentMessage>>>,
}

impl Recorder {
    fn new(calls: Vec<ToolCall>) -> Self {
        let turn = |tool_calls, content: &str| LlmTurnResponse {
            content: content.into(),
            tool_calls,
            usage: Usage::Known(Default::default()),
            finish: FinishReason::Stop,
        };
        Self {
            turns: Mutex::new(vec![turn(Vec::new(), "done"), turn(calls, "")]),
            seen: Mutex::new(Vec::new()),
        }
    }

    fn everything(&self) -> TestResult<String> {
        let seen = self.seen.lock().map_err(|_| "poisoned")?;
        Ok(serde_json::to_string(&*seen)?)
    }

    fn result_of(&self, call_id: &str) -> TestResult<String> {
        let seen = self.seen.lock().map_err(|_| "poisoned")?;
        seen.iter()
            .flatten()
            .find_map(|m| match m {
                AgentMessage::ToolResult {
                    tool_call_id,
                    content,
                    ..
                } if tool_call_id == call_id => Some(content.clone()),
                _ => None,
            })
            .ok_or_else(|| format!("no result for {call_id}").into())
    }

    /// The JSON a call answered.
    fn answer_of(&self, call_id: &str) -> TestResult<Value> {
        let result = self.result_of(call_id)?;
        let (from, to) = (result.find('{'), result.rfind('}'));
        let (Some(from), Some(to)) = (from, to) else {
            return Err(result.into());
        };
        Ok(serde_json::from_str(&result[from..=to])?)
    }
}

impl LlmBackend for Recorder {
    fn provider_label(&self) -> String {
        "recorder".into()
    }

    fn model_label(&self) -> String {
        "recorder".into()
    }

    fn complete<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        _tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(mut seen) = self.seen.lock() {
                seen.push(messages.to_vec());
            }
            self.turns
                .lock()
                .ok()
                .and_then(|mut t| t.pop())
                .ok_or_else(|| LlmError::InvalidResponse("script exhausted".into()))
        })
    }
}

fn diff(id: &str, url: &str, baseline: &str, test: &str) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "diff_auth_roles".into(),
        arguments: json!({ "url": url, "baseline_role": baseline, "test_role": test }),
    }
}

struct Env {
    addr: SocketAddr,
    app: Shared,
    dir: tempfile::TempDir,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    vault: AgentVaultBroker,
}

impl Env {
    /// Alice and bob sign in by themselves; carol has a stored header.
    async fn new() -> TestResult<Self> {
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
        let hosts = [format!("http://{addr}")];
        env.store.set_kv(
            domain::AUTHZ_SETTINGS_KEY,
            &json!({ "config": {
                "identities": [
                    { "name": "alice", "headers": {} },
                    { "name": "bob", "headers": {} },
                    { "name": "carol", "headers": { "Authorization": CAROL } },
                ],
                "roleHosts": { "alice": hosts, "bob": hosts, "carol": hosts },
            } })
            .to_string(),
            1,
        )?;
        env.logins(PASSWORD)?;
        Ok(env)
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// The logins of alice and bob, both typing `password`.
    fn logins(&self, password: &str) -> TestResult {
        let rules = ["alice", "bob"]
            .into_iter()
            .map(|user| {
                serde_json::from_value::<SessionRule>(json!({
                    "id": format!("r-{user}"),
                    "name": format!("{user} login"),
                    "enabled": true,
                    "tools": ["scanner"],
                    "url_scope": "",
                    "actions": [{
                        "kind": "login_macro",
                        "steps": [{
                            "method": "POST",
                            "url": self.url("/login"),
                            "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
                            "body": format!("user={user}&password={password}"),
                            "extractor": {
                                "kind": "json_pointer",
                                "pointer": "/token",
                                "header_name": "Authorization",
                                "value_prefix": "Bearer "
                            }
                        }],
                        "check": {
                            "invalid_statuses": [401],
                            "page": {
                                "url": self.url("/me"),
                                "holds": format!("signed in as {user}")
                            }
                        },
                        "account": user,
                        "hosts": [format!("http://{}", self.addr)]
                    }]
                }))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(save_session_rules(&self.store, &rules)?)
    }

    async fn run(&self, calls: Vec<ToolCall>) -> TestResult<Recorder> {
        let backend = Recorder::new(calls);
        let policy = ScopePolicy::new(vec![self.addr.to_string()], vec![], true);
        run_autonomous_loop(
            &backend,
            &AutonomousConfig::new("accounts"),
            "compare the roles",
            &policy,
            &self.store,
            Some(&self.blobs),
            &self.bus,
            &self.vault,
            None,
        )
        .await?;
        Ok(backend)
    }

    fn requests(&self, start: &str) -> Vec<String> {
        locked(&self.app)
            .seen
            .iter()
            .filter(|request| request.starts_with(start))
            .cloned()
            .collect()
    }

    fn logins_of(&self, user: &str) -> usize {
        self.requests("POST /login ")
            .iter()
            .filter(|request| request.contains(&format!("user={user}&")))
            .count()
    }

    /// Neither the model nor any file of the workspace holds a password or a session value.
    fn assert_no_secret(&self, backend: &Recorder) -> TestResult {
        let mut secrets = locked(&self.app).issued.clone();
        secrets.push(PASSWORD.to_string());
        let mut kept = vec![("the model".to_string(), backend.everything()?.into_bytes())];
        files(self.dir.path(), &mut kept)?;
        for (place, bytes) in &kept {
            for secret in &secrets {
                assert!(
                    !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                    "{secret} in {place}"
                );
            }
        }
        Ok(())
    }
}

fn files(folder: &Path, out: &mut Vec<(String, Vec<u8>)>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            files(&path, out)?;
        } else if path.file_name().is_none_or(|n| n != SECRETS_FILE) {
            out.push((path.display().to_string(), std::fs::read(path)?));
        }
    }
    Ok(())
}

#[tokio::test]
async fn two_accounts_are_compared_each_with_its_own_session() -> TestResult {
    let env = Env::new().await?;

    let backend = env
        .run(vec![diff(
            "d",
            &env.url("/objects/alice-1"),
            "alice",
            "bob",
        )])
        .await?;

    let answer = backend.answer_of("d")?;
    assert_eq!(answer["verdict"], "enforced", "{answer}");
    assert_eq!(answer["baseline_status"], 200);
    assert_eq!(answer["test_status"], 403);
    assert_eq!((env.logins_of("alice"), env.logins_of("bob")), (1, 1));
    let asked = env.requests("GET /objects/alice-1 ");
    let cookies: Vec<_> = asked.iter().filter_map(|r| header(r, "cookie")).collect();
    assert_eq!(
        cookies.len(),
        2,
        "alice and bob, not the visitor: {asked:?}"
    );
    assert_ne!(cookies[0], cookies[1]);
    env.assert_no_secret(&backend)
}

#[tokio::test]
async fn an_account_that_gets_the_others_object_is_reported_bypassed() -> TestResult {
    let env = Env::new().await?;

    let backend = env
        .run(vec![diff("d", &env.url("/leaky/alice-1"), "alice", "bob")])
        .await?;

    let answer = backend.answer_of("d")?;
    assert_eq!(answer["verdict"], "bypassed", "{answer}");
    env.assert_no_secret(&backend)
}

#[tokio::test]
async fn the_calls_of_one_run_share_each_accounts_session() -> TestResult {
    let env = Env::new().await?;
    let url = env.url("/objects/alice-1");

    env.run(vec![
        diff("a", &url, "alice", "bob"),
        diff("b", &url, "alice", "bob"),
        diff("c", &url, "alice", "bob"),
    ])
    .await?;

    assert_eq!((env.logins_of("alice"), env.logins_of("bob")), (1, 1));
    Ok(())
}

#[tokio::test]
async fn an_echoed_session_of_either_account_never_reaches_the_model() -> TestResult {
    let env = Env::new().await?;

    let backend = env
        .run(vec![diff("d", &env.url("/api/echo"), "alice", "bob")])
        .await?;

    assert_eq!(env.requests("GET /api/echo ").len(), 3);
    env.assert_no_secret(&backend)
}

#[tokio::test]
async fn an_account_and_a_stored_identity_are_compared_without_mixing_them() -> TestResult {
    let env = Env::new().await?;

    let backend = env
        .run(vec![diff(
            "d",
            &env.url("/leaky/alice-1"),
            "alice",
            "carol",
        )])
        .await?;

    let answer = backend.answer_of("d")?;
    assert_eq!(answer["verdict"], "bypassed", "{answer}");
    let carols: Vec<_> = env
        .requests("GET /leaky/alice-1 ")
        .into_iter()
        .filter(|r| header(r, "authorization") == Some(CAROL))
        .collect();
    assert_eq!(carols.len(), 1);
    assert_eq!(header(&carols[0], "cookie"), None);
    Ok(())
}

#[tokio::test]
async fn an_account_that_cannot_sign_in_gives_no_verdict_and_no_fourth_password() -> TestResult {
    let env = Env::new().await?;
    env.logins("not-the-password")?;
    let url = env.url("/objects/alice-1");
    let ids = ["a", "b", "c", "d", "e"];

    let backend = env
        .run(ids.map(|id| diff(id, &url, "alice", "bob")).to_vec())
        .await?;

    for id in ids {
        let result = backend.result_of(id)?;
        assert!(
            !result.contains("bypassed") && !result.contains("enforced"),
            "{result}"
        );
    }
    assert!(env.logins_of("alice") <= 3, "{}", env.logins_of("alice"));
    assert!(env.requests("GET /objects/alice-1 ").is_empty());
    Ok(())
}

#[tokio::test]
async fn a_login_that_needs_the_persons_vault_does_not_run_for_an_agent() -> TestResult {
    let env = Env::new().await?;
    env.vault.put_secret(
        "operator",
        "env",
        "",
        "key",
        PASSWORD,
        AccessBundle::for_http(vec![env.addr.to_string()], vec!["POST".into()], vec![]),
    )?;
    env.logins("{{vault:env/key}}")?;

    let backend = env
        .run(vec![diff(
            "d",
            &env.url("/objects/alice-1"),
            "alice",
            "bob",
        )])
        .await?;

    assert!(env.requests("POST /login ").is_empty());
    assert!(env.requests("GET /objects/alice-1 ").is_empty());
    let result = backend.result_of("d")?;
    assert!(
        !result.contains("bypassed") && !result.contains("enforced"),
        "{result}"
    );
    env.assert_no_secret(&backend)
}
