//! An MCP server's own sign-ins: three in any hour, and no credential of the caller's own
//! beside an account.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use domain::WorkspaceStore;
use plugins::{JsonRpcRequest, McpWriteContext, handle_mcp_server_request_with_ctx};
use policy::ScopePolicy;
use proxy::{LoginBudget, SessionRegistry};
use serde_json::{Value, json};

use crate::account_server::{Shared, locked, logins_of, requests, seed, serve};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Server {
    app: Shared,
    url: String,
    host: String,
    dir: PathBuf,
    store: WorkspaceStore,
    sessions: Arc<SessionRegistry>,
    budget: Arc<LoginBudget>,
    now_ms: Arc<AtomicI64>,
}

impl Server {
    async fn new() -> TestResult<Self> {
        let (addr, app) = serve().await?;
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "penta-mcp-own-{}-{}-{}",
            std::process::id(),
            addr.port(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir)?;
        let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
        seed(&store, addr)?;
        let now_ms = Arc::new(AtomicI64::new(1_800_000_000_000));
        let clock = Arc::clone(&now_ms);
        Ok(Self {
            app,
            url: format!("http://{addr}/data/1"),
            host: addr.to_string(),
            dir,
            store,
            sessions: Arc::new(SessionRegistry::with_clock(move || {
                clock.load(Ordering::SeqCst)
            })),
            budget: Arc::new(LoginBudget::hourly()),
            now_ms,
        })
    }

    /// Whether `send_http` failed, and what it said.
    async fn send(&self, arguments: Value) -> TestResult<(bool, String)> {
        let scope = ScopePolicy::new(vec![self.host.clone()], vec![], true);
        let ctx = McpWriteContext {
            scope: Box::new(move || Ok(scope.clone())),
            store: &self.store,
            blobs: None,
            repo: None,
            workspace: self.dir.clone(),
            proxy_url: None,
            verifier: None,
            grants: Default::default(),
            docker: None,
            view: plugins::workspace_view(&self.dir),
            sessions: Arc::clone(&self.sessions),
            budget: Arc::clone(&self.budget),
            traffic: Default::default(),
        };
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: json!(1),
            method: "tools/call".to_string(),
            params: json!({ "name": "send_http", "arguments": arguments }),
        };
        let response = handle_mcp_server_request_with_ctx(&request, None, &ctx).await;
        let response = serde_json::to_value(response)?;
        let failed = response["result"]["isError"].as_bool().unwrap_or(false);
        Ok((failed, response.to_string()))
    }
}

#[tokio::test]
async fn a_server_signs_an_account_in_three_times_in_an_hour_and_again_after_it() -> TestResult {
    let server = Server::new().await?;
    let send = json!({ "url": server.url, "role": "alice" });

    for n in 1..=3 {
        let (failed, said) = server.send(send.clone()).await?;
        assert!(!failed, "{said}");
        assert_eq!(logins_of(&server.app, "alice"), n);
        locked(&server.app).end("alice");
    }
    let (failed, said) = server.send(send.clone()).await?;
    assert!(failed && said.contains("Not signed in as alice"), "{said}");
    assert_eq!(logins_of(&server.app, "alice"), 3);

    server.now_ms.fetch_add(3_600_001, Ordering::SeqCst);
    let (failed, said) = server.send(send).await?;

    assert!(!failed, "{said}");
    assert_eq!(logins_of(&server.app, "alice"), 4);
    Ok(())
}

#[tokio::test]
async fn a_credential_beside_an_account_is_refused_by_name() -> TestResult {
    let server = Server::new().await?;

    let (failed, said) = server
        .send(json!({
            "url": server.url, "role": "alice", "headers": { "Cookie": "sid=my-own" }
        }))
        .await?;

    assert!(failed, "{said}");
    assert!(
        said.to_ascii_lowercase().contains("also sets 'cookie'"),
        "{said}"
    );
    assert!(requests(&server.app, "").is_empty(), "{said}");
    Ok(())
}
