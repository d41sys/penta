//! The agent's senders leave through the workspace's saved upstream rule.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use std::collections::BTreeMap;

use agent::{
    GateContext, PocRequest, SendVia, parse_submission, refresh_kev, send_once, submit_finding,
};
use domain::WorkspaceStore;
use domain::blobs::BlobStore;
use policy::ScopePolicy;
use proxy::{
    LISTENER_SETTINGS_KEY, ListenerSettings, ReplayOptions, ReplayRequest, SecretChanges, Upstream,
    UpstreamKind, UpstreamRuleSetting, replay_with_options,
};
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
async fn a_poc_with_no_named_proxy_takes_the_saved_rule() -> TestResult {
    let chain = Chain::new().await?;
    let upstream = chain.save(&WorkspaceStore::open_in_memory()?)?;
    let url = format!("http://{}/poc", chain.origin_addr()?);
    let request = PocRequest {
        account: None,
        method: "GET".to_string(),
        url: url.clone(),
        headers: BTreeMap::new(),
        body: None,
    };
    let seen = send_once(&lab(), &request, SendVia::Direct(&upstream)).await?;
    assert_eq!(seen.body, b"ok");
    chain.carried(&format!("GET {url} "))
}

#[tokio::test]
async fn a_cti_refresh_takes_the_saved_rule() -> TestResult {
    let chain = Chain::new().await?;
    let store = WorkspaceStore::open_in_memory()?;
    chain.save(&store)?;
    let url = format!("http://{}/kev", chain.origin_addr()?);
    // The proxy's `ok` is no catalog; only the way there matters here.
    assert!(refresh_kev(&lab(), &store, &url, None, 1).await.is_err());
    chain.carried(&format!("GET {url} "))
}

#[tokio::test]
async fn a_gated_proof_with_no_named_proxy_takes_the_saved_rule() -> TestResult {
    let chain = Chain::new().await?;
    let dir = std::env::temp_dir().join(format!("penta-gate-upstream-{}", chain.proxy_port));
    let blobs = BlobStore::open(&dir)?;
    let store = WorkspaceStore::open_in_memory()?;
    chain.save(&store)?;
    let origin = chain.origin_addr()?;
    let policy = lab();
    let attack = format!("http://{origin}/attack");
    let mut recorded = Vec::new();
    for url in [&attack, &format!("http://{origin}/control")] {
        let request = ReplayRequest {
            method: "GET".to_string(),
            url: url.clone(),
            headers: Default::default(),
            body: Vec::new(),
        };
        let sent = replay_with_options(&request, &policy, &store, ReplayOptions::default()).await?;
        recorded.push(sent.traffic_id);
    }
    chain.seen.lock().map_err(|_| "poisoned")?.clear();
    let submission = parse_submission(&json!({
        "finding_id": "F-UP-1",
        "title": "Reached through the saved rule",
        "cwe": "cwe-116",
        "summary": "s",
        "cvss_metrics": {
            "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P",
            "VC": "N", "VI": "N", "VA": "N", "SC": "L", "SI": "L", "SA": "N"
        },
        "attack": { "method": "GET", "url": attack },
        "control": { "method": "GET", "url": format!("http://{origin}/control") },
        "oracle": { "type": "body_regex", "pattern": "ok" },
        "evidence": { "traffic_ids": [recorded[0]] },
        "counterevidence": { "control_traffic_id": recorded[1], "note": "n" }
    }))?;
    let ctx = GateContext {
        logins: &agent::RunLogins::default(),
        policy: &policy,
        store: &store,
        blobs: Some(&blobs),
        repo_root: None,
        proxy: None,
        vault: None,
        now_ms: 1,
    };
    let outcome = submit_finding(
        &ctx,
        &submission.draft,
        &submission.proof,
        &submission.evidence,
    )
    .await?;
    chain
        .carried(&format!("GET http://{origin}/control "))
        .map_err(|e| format!("{e}: {}", outcome.to_json()))?;

    // Settings nobody can read stop the proof; nothing is sent around them.
    store.set_kv(LISTENER_SETTINGS_KEY, "{", 2)?;
    chain.seen.lock().map_err(|_| "poisoned")?.clear();
    let mut again = submission;
    again.draft.id = "F-UP-2".to_string();
    let refused = submit_finding(&ctx, &again.draft, &again.proof, &again.evidence).await;
    assert!(refused.is_err(), "{refused:?}");
    assert!(chain.seen.lock().map_err(|_| "poisoned")?.is_empty());
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

/// The listener is not sent through: its address answers nothing here.
#[tokio::test]
async fn a_proof_past_a_listener_that_forwards_goes_through_the_saved_upstream_once() -> TestResult
{
    let chain = Chain::new().await?;
    let dir = std::env::temp_dir().join(format!("penta-chained-{}", chain.proxy_port));
    let blobs = BlobStore::open(&dir)?;
    let store = WorkspaceStore::open_in_memory()?;
    chain.save(&store)?;
    let origin = chain.origin_addr()?;
    let policy = lab();
    let (attack, control) = (
        format!("http://{origin}/attack"),
        format!("http://{origin}/control"),
    );
    let mut recorded = Vec::new();
    for url in [&attack, &control] {
        let request = ReplayRequest {
            method: "GET".to_string(),
            url: url.clone(),
            headers: Default::default(),
            body: Vec::new(),
        };
        let sent = replay_with_options(&request, &policy, &store, ReplayOptions::default()).await?;
        recorded.push(sent.traffic_id);
    }
    chain.seen.lock().map_err(|_| "poisoned")?.clear();
    let submission = parse_submission(&json!({
        "finding_id": "F-UP-3",
        "title": "Reached past the listener",
        "cwe": "cwe-116",
        "summary": "s",
        "cvss_metrics": {
            "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P",
            "VC": "N", "VI": "N", "VA": "N", "SC": "L", "SI": "L", "SA": "N"
        },
        "attack": { "method": "GET", "url": attack },
        "control": { "method": "GET", "url": control },
        "oracle": { "type": "body_regex", "pattern": "ok" },
        "evidence": { "traffic_ids": [recorded[0]] },
        "counterevidence": { "control_traffic_id": recorded[1], "note": "n" }
    }))?;
    let ctx = GateContext {
        logins: &agent::RunLogins::default(),
        policy: &policy,
        store: &store,
        blobs: Some(&blobs),
        repo_root: None,
        proxy: Some(agent::ProxyRoute::Listener {
            url: "http://127.0.0.1:9",
            store: &store,
            blobs: Some(&blobs),
            chained: true,
        }),
        vault: None,
        now_ms: 1,
    };
    let outcome = submit_finding(
        &ctx,
        &submission.draft,
        &submission.proof,
        &submission.evidence,
    )
    .await?;
    let seen = chain.seen.lock().map_err(|_| "poisoned")?;
    let sent = store.list_traffic(100)?.len() - recorded.len();
    assert!(
        sent > 0 && seen.len() == sent,
        "{seen:?} {}",
        outcome.to_json()
    );
    assert!(matches!(&chain.origin.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn a_poc_hands_a_name_only_the_named_proxy_knows_to_it() -> TestResult {
    let chain = Chain::new().await?;
    let proxy = format!("http://127.0.0.1:{}", chain.proxy_port);
    let policy = ScopePolicy::new(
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
    );
    let get = |url: &str| PocRequest {
        account: None,
        method: "GET".to_string(),
        url: url.to_string(),
        headers: BTreeMap::new(),
        body: None,
    };
    // Denylisted, cloud metadata, and a numeric spelling of loopback with the lab off.
    for url in [
        "http://blocked.penta.invalid/",
        "http://metadata.google.internal/",
        "http://2130706433/",
    ] {
        let sent = send_once(&policy, &get(url), SendVia::Proxy(&proxy, None)).await;
        assert!(sent.is_err(), "{url}: {:?}", sent.map(|o| o.status));
    }
    assert!(chain.seen.lock().map_err(|_| "poisoned")?.is_empty());

    let url = "http://internal.penta.invalid/";
    let seen = send_once(&policy, &get(url), SendVia::Proxy(&proxy, None)).await?;
    assert_eq!(seen.body, b"ok");
    chain.carried(&format!("GET {url} "))
}
