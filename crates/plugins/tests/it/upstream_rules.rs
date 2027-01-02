//! The plugin host's senders leave through the workspace's saved upstream rule.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use std::collections::BTreeMap;

use domain::{ApprovalRuleRecord, CustomToolRecord, WorkspaceStore};
use plugins::mcp::{JsonRpcRequest, McpWriteContext, handle_mcp_server_request_with_ctx};
use plugins::{CustomToolTemplate, execute_custom_tool, run_tier0_http_probe};
use policy::ScopePolicy;
use proxy::{ListenerSettings, SecretChanges, Upstream, UpstreamKind, UpstreamRuleSetting};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn Error>>;

/// A fake upstream proxy, and an origin no connection may reach directly.
struct Chain {
    origin: std::net::TcpListener,
    proxy_port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Chain {
    /// The proxy answers every request with `ok` and refuses a tunnel.
    async fn new() -> Result<Self, Box<dyn Error>> {
        let origin = std::net::TcpListener::bind("127.0.0.1:0")?;
        origin.set_nonblocking(true)?;
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_port = proxy.local_addr()?.port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = proxy.accept().await {
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let mut got = Vec::new();
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&got);
                    let line = head.lines().next().unwrap_or_default().to_string();
                    let answer: &[u8] = if line.starts_with("CONNECT ") {
                        b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    } else {
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
                    };
                    if let Ok(mut log) = log.lock() {
                        log.push(line);
                    }
                    let _ = sock.write_all(answer).await;
                });
            }
        });
        Ok(Self {
            origin,
            proxy_port,
            seen,
        })
    }

    fn origin_addr(&self) -> Result<SocketAddr, Box<dyn Error>> {
        Ok(self.origin.local_addr()?)
    }

    /// Save a `*` rule through the proxy, as Settings does.
    fn save(&self, store: &WorkspaceStore) -> Result<Upstream, Box<dyn Error>> {
        let settings = ListenerSettings {
            upstream_rules: vec![UpstreamRuleSetting {
                id: "all".to_string(),
                enabled: true,
                destination: "*".to_string(),
                kind: UpstreamKind::Http,
                proxy_host: "127.0.0.1".to_string(),
                proxy_port: self.proxy_port,
                username: String::new(),
                proxy_ca: String::new(),
            }],
            ..ListenerSettings::default()
        };
        Ok(settings.save(store, SecretChanges::default())?)
    }

    /// The proxy saw a request starting with `first_line`, and the origin saw no connection.
    fn carried(&self, first_line: &str) -> TestResult {
        let seen = self.seen.lock().map_err(|_| "poisoned")?;
        assert!(
            seen.iter().any(|line| line.starts_with(first_line)),
            "{first_line}: {seen:?}"
        );
        assert!(
            matches!(&self.origin.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "the origin got a direct connection"
        );
        Ok(())
    }
}

fn lab() -> ScopePolicy {
    ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
}

#[tokio::test]
async fn the_tier0_probe_takes_the_saved_rule() -> TestResult {
    let chain = Chain::new().await?;
    let upstream = chain.save(&WorkspaceStore::open_in_memory()?)?;
    let url = format!("http://{}/probe", chain.origin_addr()?);
    let probe = run_tier0_http_probe(&lab(), &upstream, &url, None).await?;
    assert_eq!(probe.status_code, 200);
    chain.carried(&format!("GET {url} "))
}

#[tokio::test]
async fn an_http_custom_tool_takes_the_saved_rule() -> TestResult {
    let chain = Chain::new().await?;
    let upstream = chain.save(&WorkspaceStore::open_in_memory()?)?;
    let url = format!("http://{}/tool", chain.origin_addr()?);
    let tool = CustomToolRecord {
        id: "ct".to_string(),
        name: "probe".to_string(),
        description: "GET".to_string(),
        kind: "http".to_string(),
        schema_json: String::new(),
        template_json: serde_json::to_string(&CustomToolTemplate {
            method: "GET".to_string(),
            target: url.clone(),
            body: String::new(),
        })?,
        enabled: true,
        updated_at_ms: 1,
    };
    let ran = execute_custom_tool(
        &tool,
        &BTreeMap::new(),
        &lab(),
        &upstream,
        &std::env::temp_dir(),
        5_000,
    )
    .await?;
    assert_eq!(ran.stdout, "ok");
    chain.carried(&format!("GET {url} "))
}

#[tokio::test]
async fn mcp_send_http_takes_the_saved_rule() -> TestResult {
    let chain = Chain::new().await?;
    let store = WorkspaceStore::open_in_memory()?;
    chain.save(&store)?;
    store.upsert_approval_rule(&ApprovalRuleRecord {
        id: "allow".to_string(),
        name: "allow".to_string(),
        enabled: true,
        match_kind: "string".to_string(),
        pattern: "send_http".to_string(),
        action: "allow".to_string(),
        created_at_ms: 0,
    })?;
    let url = format!("http://{}/mcp", chain.origin_addr()?);
    let ctx = McpWriteContext {
        sessions: Default::default(),
        budget: Default::default(),
        traffic: Default::default(),
        scope: Box::new(|| Ok(lab())),
        store: &store,
        blobs: None,
        repo: None,
        workspace: std::env::temp_dir(),
        proxy_url: None,
        verifier: None,
        grants: Default::default(),
        docker: None,
        view: plugins::workspace_view(&std::env::temp_dir()),
    };
    let request = JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        id: json!(1),
        method: "tools/call".to_string(),
        params: json!({ "name": "send_http", "arguments": { "url": url.clone() } }),
    };
    let answer = handle_mcp_server_request_with_ctx(&request, None, &ctx).await;
    chain
        .carried(&format!("GET {url} "))
        .map_err(|e| format!("{e}: {:?}", answer.result).into())
}

#[tokio::test]
async fn the_probe_hands_a_name_only_the_named_proxy_knows_to_it() -> TestResult {
    let chain = Chain::new().await?;
    let proxy = format!("http://127.0.0.1:{}", chain.proxy_port);
    let policy = refusing_scope();
    let upstream = Upstream::direct();
    for url in REFUSED {
        let probe = run_tier0_http_probe(&policy, &upstream, url, Some(&proxy)).await;
        assert!(probe.is_err(), "{url}: {probe:?}");
    }
    assert!(chain.seen.lock().map_err(|_| "poisoned")?.is_empty());

    let url = "http://internal.penta.invalid/";
    run_tier0_http_probe(&policy, &upstream, url, Some(&proxy)).await?;
    chain.carried(&format!("GET {url} "))
}

#[tokio::test]
async fn the_probe_hands_an_overridden_name_to_no_proxy_but_pentas() -> TestResult {
    let chain = Chain::new().await?;
    let settings = ListenerSettings {
        host_overrides: vec![proxy::HostOverrideSetting {
            id: "host-1".to_string(),
            enabled: true,
            host: "internal.penta.invalid".to_string(),
            address: "127.0.0.1".to_string(),
        }],
        ..ListenerSettings::default()
    };
    let store = WorkspaceStore::open_in_memory()?;
    let upstream = settings.save(&store, SecretChanges::default())?;
    let policy = ScopePolicy::new(
        vec![
            "internal.penta.invalid".to_string(),
            "127.0.0.1".to_string(),
        ],
        vec![],
        true,
    );
    let through = format!("http://127.0.0.1:{}", chain.proxy_port);
    let url = "http://internal.penta.invalid/";
    let probe = run_tier0_http_probe(&policy, &upstream, url, Some(&through)).await;
    let why = probe.err().ok_or("handed over")?.to_string();
    assert!(why.contains("the host override"), "{why}");
    assert!(chain.seen.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}

/// Denylisted, cloud metadata, and a numeric spelling of loopback with the lab off.
const REFUSED: [&str; 3] = [
    "http://blocked.penta.invalid/",
    "http://metadata.google.internal/",
    "http://2130706433/",
];

fn refusing_scope() -> ScopePolicy {
    ScopePolicy::new(
        [
            "internal.penta.invalid",
            "blocked.penta.invalid",
            "metadata.google.internal",
            "127.0.0.1",
        ]
        .map(String::from)
        .to_vec(),
        vec!["blocked.penta.invalid".to_string()],
        false,
    )
}
