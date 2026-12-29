//! The workflow senders leave through the workspace's saved upstream rule.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use domain::{EventBus, WorkspaceStore};
use policy::ScopePolicy;
use protect::AgentVaultBroker;
use proxy::{ListenerSettings, SecretChanges, Upstream, UpstreamKind, UpstreamRuleSetting};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use workflow::{WorkflowRunContext, WorkflowSpec, probe_tls_endpoint_cbom, run_workflow};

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
async fn the_tls_probe_takes_the_saved_rule() -> TestResult {
    let chain = Chain::new().await?;
    let upstream = chain.save(&WorkspaceStore::open_in_memory()?)?;
    let origin = chain.origin_addr()?;
    // The fake proxy refuses the tunnel; only the way there matters here.
    let probe = probe_tls_endpoint_cbom("127.0.0.1", origin.port(), &lab(), &upstream).await;
    assert!(probe.is_err());
    chain.carried(&format!("CONNECT {origin} "))
}

#[tokio::test]
async fn a_tier0_node_takes_the_saved_rule() -> TestResult {
    let chain = Chain::new().await?;
    let store = WorkspaceStore::open_in_memory()?;
    chain.save(&store)?;
    let url = format!("http://{}/node", chain.origin_addr()?);
    let spec = WorkflowSpec::from_yaml(
        r"
apiVersion: penta/workflow/v1
id: probe-only
name: Probe only
suite: app-web
mode: hybrid
nodes:
  - id: lock
    kind: policy_lock
    next: [probe]
  - id: probe
    kind: tier0_probe
",
    )?;
    let ctx = WorkflowRunContext {
        target_url: Some(url.clone()),
        ..WorkflowRunContext::default()
    };
    run_workflow(
        &spec,
        &ctx,
        &lab(),
        &store,
        None,
        &EventBus::new(),
        &AgentVaultBroker::ephemeral(),
        None,
        None,
    )
    .await?;
    chain.carried(&format!("GET {url} "))
}
