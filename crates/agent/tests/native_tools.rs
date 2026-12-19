//! The native engines as tools: each call is checked against the scope before an engine sends
//! anything, and the out-of-band catcher works end to end against a local target.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agent::tools::NativeTools;
use plugins::{ToolCx, ToolError, ToolHost};
use policy::{EffectRules, EgressPacer, NoiseProfile, ScopePolicy};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A target that answers every request and counts them.
async fn counting_target() -> Result<(u16, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0_u8; 2048];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await;
        }
    });
    Ok((port, hits))
}

struct Fixture {
    store: domain::WorkspaceStore,
    pacer: EgressPacer,
    effects: EffectRules,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            store: domain::WorkspaceStore::open_in_memory()?,
            pacer: EgressPacer::from_profile(NoiseProfile::Balanced),
            effects: EffectRules::default(),
        })
    }

    fn cx<'a>(&'a self, policy: &'a ScopePolicy, approved: bool) -> ToolCx<'a> {
        ToolCx {
            policy,
            store: &self.store,
            blobs: None,
            bus: None,
            pacer: &self.pacer,
            workspace: None,
            repo_root: None,
            proxy_url: None,
            effects: &self.effects,
            approved,
            cancel: None,
            job_egress: None,
        }
    }
}

fn lab_scope() -> ScopePolicy {
    ScopePolicy::new(Vec::new(), Vec::new(), true)
}

#[tokio::test]
async fn oast_callback_is_caught_and_polled() -> TestResult {
    let fx = Fixture::new()?;
    let policy = lab_scope();
    let cx = fx.cx(&policy, false);
    let host = NativeTools::new();

    let created = host.call("oast_create_payload", &json!({}), &cx).await?;
    let made: Value = serde_json::from_str(&created.text)?;
    let token = made["token"].as_str().ok_or("no token")?.to_string();
    let url = made["url"].as_str().ok_or("no url")?.to_string();
    assert!(url.starts_with("http://127.0.0.1:"), "{url}");
    assert!(url.ends_with(&token));

    let none = host
        .call("oast_poll", &json!({ "token": token }), &cx)
        .await?;
    assert_eq!(serde_json::from_str::<Value>(&none.text)?["hit_count"], 0);

    // The target calls back, as a vulnerable server would.
    let reply = reqwest::get(format!("{url}/probe?x=1")).await?;
    assert!(reply.status().is_success());

    let polled = host
        .call("oast_poll", &json!({ "token": token, "wait_secs": 5 }), &cx)
        .await?;
    let hits: Value = serde_json::from_str(&polled.text)?;
    assert_eq!(hits["hit_count"], 1, "{}", polled.text);
    assert_eq!(hits["hits"][0]["method"], "GET");
    assert!(
        hits["hits"][0]["path"]
            .as_str()
            .is_some_and(|p| p.contains("/probe")),
        "{hits}"
    );

    let other = host
        .call("oast_poll", &json!({ "token": "zzzz-not-a-token" }), &cx)
        .await?;
    assert_eq!(serde_json::from_str::<Value>(&other.text)?["hit_count"], 0);

    // Dropping the host stops the catcher.
    drop(host);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        reqwest::get(&url).await.is_err(),
        "the catcher still answers"
    );
    Ok(())
}

#[tokio::test]
async fn out_of_scope_calls_send_nothing() -> TestResult {
    let fx = Fixture::new()?;
    // Only `example.test` is in scope; the local target is not.
    let policy = ScopePolicy::new(vec!["example.test".to_string()], Vec::new(), false);
    let cx = fx.cx(&policy, true);
    let (port, hits) = counting_target().await?;
    let url = format!("http://127.0.0.1:{port}/a");
    let host = NativeTools::new();

    let calls = [
        ("active_scan", json!({ "urls": [url] })),
        ("race_burst", json!({ "url": url })),
        ("desync_probe", json!({ "urls": [url] })),
        (
            "intruder_attack",
            json!({ "url_template": format!("http://127.0.0.1:{port}/§x§") }),
        ),
        ("browser_xss_check", json!({ "urls": [url] })),
        ("tls_grade", json!({ "host": "127.0.0.1", "port": port })),
    ];
    for (name, args) in calls {
        let outcome = host.call(name, &args, &cx).await;
        assert!(
            matches!(outcome, Err(ToolError::PolicyDenied(_))),
            "{name}: {outcome:?}"
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a refused call reached the target"
    );
    Ok(())
}

#[tokio::test]
async fn passive_only_lock_refuses_active_tools_and_keeps_passive_ones() -> TestResult {
    let fx = Fixture::new()?;
    let policy = lab_scope().with_passive_only_lock(true);
    let cx = fx.cx(&policy, true);
    let host = NativeTools::new();
    let (port, hits) = counting_target().await?;

    let active = host
        .call(
            "race_burst",
            &json!({ "url": format!("http://127.0.0.1:{port}/") }),
            &cx,
        )
        .await;
    assert!(
        matches!(active, Err(ToolError::PolicyDenied(_))),
        "{active:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let passive = host
        .call("secret_scan", &json!({ "text": "nothing to see" }), &cx)
        .await?;
    assert!(passive.text.contains("0 hit"), "{}", passive.text);
    Ok(())
}

#[tokio::test]
async fn intrusive_tool_needs_approval() -> TestResult {
    let fx = Fixture::new()?;
    let policy = lab_scope();
    let host = NativeTools::new();
    let (port, hits) = counting_target().await?;
    let args = json!({ "urls": [format!("http://127.0.0.1:{port}/")] });

    let refused = host
        .call("desync_probe", &args, &fx.cx(&policy, false))
        .await;
    assert!(
        matches!(refused, Err(ToolError::ApprovalRequired(_))),
        "{refused:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn secret_scan_masks_what_it_finds() -> TestResult {
    let fx = Fixture::new()?;
    let policy = lab_scope();
    let host = NativeTools::new();
    let key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
    let out = host
        .call(
            "secret_scan",
            &json!({ "text": format!("aws_access_key_id = {key}\n") }),
            &fx.cx(&policy, false),
        )
        .await?;
    assert!(out.text.contains("1 hit"), "{}", out.text);
    assert!(!out.text.contains(&key), "the raw secret was returned");
    Ok(())
}
