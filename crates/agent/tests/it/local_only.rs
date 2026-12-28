//! A workspace whose data stays local: what reaches a model, and what the record says of it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use agent::{
    AgentMessage, BreakerRegistry, HttpLlmBackend, LlmBackend, LlmError, LlmPool, LlmPoolEntry,
    LlmProviderKind, ModelGate, ModelProfile,
};
use domain::{SendOutcome, WorkspaceStore};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A model on this machine: its URL, how often it was reached, and the last body it got.
async fn model()
-> Result<(String, Arc<AtomicUsize>, Arc<std::sync::Mutex<Vec<u8>>>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/v1/chat/completions", listener.local_addr()?);
    let hits = Arc::new(AtomicUsize::new(0));
    let last = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (counter, seen) = (Arc::clone(&hits), Arc::clone(&last));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut request = Vec::new();
            let mut buf = vec![0_u8; 8192];
            let body = loop {
                let n = sock.read(&mut buf).await.unwrap_or(0);
                request.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&request);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")?
                                .trim()
                                .parse::<usize>()
                                .ok()
                        })
                        .unwrap_or(0);
                    if body.len() >= length || n == 0 {
                        break body.as_bytes().to_vec();
                    }
                }
                if n == 0 {
                    break Vec::new();
                }
            };
            if let Ok(mut last) = seen.lock() {
                *last = body;
            }
            let reply = r#"{"choices":[{"message":{"content":"done"}}]}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            let _ = sock.write_all(response.as_bytes()).await;
        }
    });
    Ok((url, hits, last))
}

fn workspace() -> Result<(tempfile::TempDir, WorkspaceStore), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
    Ok((dir, store))
}

fn backend(url: &str, model: &str, store: &WorkspaceStore) -> HttpLlmBackend {
    HttpLlmBackend::new(
        ModelProfile {
            id: "m".into(),
            provider: LlmProviderKind::OpenAiCompatible,
            base_url: url.into(),
            model: model.into(),
            limits_override: None,
        },
        None,
        ModelGate::for_workspace(store, "agent", "run-1"),
    )
}

fn ask() -> [AgentMessage; 1] {
    [AgentMessage::User {
        content: "go".into(),
    }]
}

/// An address set aside for documentation: nothing there, and not this machine.
const ELSEWHERE: &str = "http://192.0.2.1:9/v1/chat/completions";

#[tokio::test]
async fn every_send_is_recorded_as_it_went_on_the_wire() -> TestResult {
    let (url, _, last) = model().await?;
    let (_dir, store) = workspace()?;
    let llm = backend(&url, "llama", &store);
    llm.complete(&ask(), &[]).await?;
    store.set_local_only(true)?;
    llm.complete(&ask(), &[]).await?;

    let body = last.lock().map_err(|_| "poisoned")?.clone();
    let rows = store.model_sends(10, false)?;
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert_eq!(row.outcome, SendOutcome::Attempted);
        assert_eq!((row.feature.as_str(), row.run.as_str()), ("agent", "run-1"));
        assert_eq!(row.bytes, body.len() as u64);
        assert_eq!(row.sha256, hex::encode(Sha256::digest(&body)));
    }
    assert!(rows[0].local_only && rows[0].address == "127.0.0.1");
    assert!(!rows[1].local_only && rows[1].address.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_switch_turned_on_stops_the_next_send_that_would_leave() -> TestResult {
    let (_dir, store) = workspace()?;
    let llm = backend(ELSEWHERE, "gpt", &store);
    store.set_local_only(true)?;
    let refused = llm.complete(&ask(), &[]).await;
    let Err(LlmError::LocalOnly(why)) = refused else {
        return Err(format!("sent: {refused:?}").into());
    };
    assert!(
        why.contains("192.0.2.1:9") && why.contains("Keep data local"),
        "{why}"
    );
    let rows = store.model_sends(10, true)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].reason, why);
    Ok(())
}

#[tokio::test]
async fn a_model_named_as_a_cloud_one_is_refused_by_a_server_here() -> TestResult {
    let (url, hits, _) = model().await?;
    let (_dir, store) = workspace()?;
    store.set_local_only(true)?;
    for name in ["gpt-oss:120b-cloud", "kimi:cloud"] {
        let refused = backend(&url, name, &store).complete(&ask(), &[]).await;
        assert!(matches!(refused, Err(LlmError::LocalOnly(_))), "{name}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn a_pool_passes_over_a_model_that_would_leave() -> TestResult {
    let (url, hits, _) = model().await?;
    let (_dir, store) = workspace()?;
    store.set_local_only(true)?;
    let entry = |id: &str, url: &str, priority| LlmPoolEntry {
        id: id.into(),
        name: id.into(),
        provider: LlmProviderKind::OpenAiCompatible,
        base_url: url.into(),
        model: "model".into(),
        api_key: None,
        enabled: true,
        priority,
        limits_override: None,
    };
    let breakers = BreakerRegistry::default();
    let pool = LlmPool::new(
        vec![entry("cloud", ELSEWHERE, 0), entry("here", &url, 1)],
        breakers.clone(),
        ModelGate::for_workspace(&store, "agent", "run-1"),
    );
    let (reply, _) = pool.complete_with_telemetry(&ask(), &[]).await?;
    assert_eq!(reply.content, "done");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(!breakers.is_open_at("cloud", i64::MAX / 2));
    Ok(())
}

#[tokio::test]
async fn what_cannot_be_recorded_is_not_sent_with_the_switch_off() -> TestResult {
    let (url, hits, _) = model().await?;
    let (dir, store) = workspace()?;
    rusqlite::Connection::open(dir.path().join("workspace.sqlite"))?.execute_batch(
        "CREATE TRIGGER full BEFORE INSERT ON model_sends
         BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;",
    )?;
    let refused = backend(&url, "llama", &store).complete(&ask(), &[]).await;
    let Err(LlmError::Unrecorded(why)) = refused else {
        return Err(format!("sent: {refused:?}").into());
    };
    assert!(
        why.contains("disk is full") && why.contains("Nothing was sent"),
        "{why}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn a_send_the_network_refused_reads_as_attempted_not_sent() -> TestResult {
    let (_dir, store) = workspace()?;
    // Bound and dropped, so that nothing listens there.
    let port = TcpListener::bind("127.0.0.1:0").await?.local_addr()?.port();
    let url = format!("http://127.0.0.1:{port}/v1/chat/completions");
    let refused = backend(&url, "llama", &store).complete(&ask(), &[]).await;
    assert!(matches!(refused, Err(LlmError::Http(_))), "{refused:?}");
    let rows = store.model_sends(10, false)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome.as_str(), "attempted");
    Ok(())
}

/// The environment of a process cannot be set from inside it here, so the test runs itself
/// again with a proxy in it.
#[tokio::test]
async fn with_the_switch_off_an_mcp_server_is_still_reached_through_the_proxy() -> TestResult {
    const TO: &str = "PENTA_TEST_MCP_URL";
    if let Ok(url) = std::env::var(TO) {
        let policy = policy::ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let config = agent::RemoteMcpEndpointConfig::new("notes", url);
        // The proxy answers nothing an MCP server would: only where the request went counts.
        let _ = agent::RemoteMcpRegistry::discover_remote_mcp_tools(&config, &policy).await;
        return Ok(());
    }
    let (server, reached, _) = model().await?;
    let (proxy, carried, _) = model().await?;
    let proxy = proxy.trim_end_matches("/v1/chat/completions").to_string();
    let name = "local_only::with_the_switch_off_an_mcp_server_is_still_reached_through_the_proxy";
    let status = tokio::process::Command::new(std::env::current_exe()?)
        .args([name, "--exact"])
        .env(TO, server)
        .env("http_proxy", &proxy)
        .env("HTTP_PROXY", &proxy)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .status()
        .await?;
    assert!(status.success());
    assert!(
        carried.load(Ordering::SeqCst) > 0,
        "the proxy was passed by"
    );
    assert_eq!(reached.load(Ordering::SeqCst), 0);
    Ok(())
}
