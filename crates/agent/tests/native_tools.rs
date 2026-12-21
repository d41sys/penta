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
            proxy_ca_spki: None,
            effects: &self.effects,
            approved,
            cancel: None,
            job_egress: None,
        }
    }
}

fn target_scope() -> ScopePolicy {
    ScopePolicy::new(vec!["127.0.0.1".to_string()], Vec::new(), true)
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
        .call("oast_poll", &json!({ "token": "a".repeat(20) }), &cx)
        .await?;
    assert_eq!(serde_json::from_str::<Value>(&other.text)?["hit_count"], 0);

    // A short token would match other callbacks' paths; only a minted shape is polled.
    for bad in ["a", "cb", "Z".repeat(20).as_str(), &"a".repeat(21)] {
        let refused = host.call("oast_poll", &json!({ "token": bad }), &cx).await;
        assert!(
            matches!(refused, Err(ToolError::InvalidArguments(_))),
            "{bad}: {refused:?}"
        );
    }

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

#[tokio::test]
async fn oast_poll_matches_the_token_exactly_not_as_a_substring() -> TestResult {
    let fx = Fixture::new()?;
    let policy = lab_scope();
    let cx = fx.cx(&policy, false);
    let host = NativeTools::new();
    let mine = "a1b2c3d4e5f6g7h8i9j0";
    let other = "zzzzzzzzzzzzzzzzzzzz";
    for (token, path) in [
        (other, format!("/cb/{other}?next={mine}")),
        (mine, format!("/cb/{mine}")),
    ] {
        fx.store.record_oast_callback(&domain::OastCallbackRecord {
            id: 0,
            token: token.to_string(),
            label: String::new(),
            method: "GET".into(),
            path,
            headers_json: "{}".into(),
            body_preview: String::new(),
            remote_addr: "127.0.0.1:1".into(),
            timestamp_ms: 1,
        })?;
    }
    let polled = host
        .call("oast_poll", &json!({ "token": mine }), &cx)
        .await?;
    let hits: Value = serde_json::from_str(&polled.text)?;
    assert_eq!(hits["hit_count"], 1, "{hits}");
    assert_eq!(hits["hits"][0]["path"], format!("/cb/{mine}"));
    Ok(())
}

#[tokio::test]
async fn browser_check_needs_the_proxy_and_never_starts_a_browser_without_it() -> TestResult {
    let fx = Fixture::new()?;
    let policy = target_scope();
    let cx = fx.cx(&policy, true);
    let outcome = NativeTools::new()
        .call(
            "browser_xss_check",
            &json!({ "urls": ["http://127.0.0.1:9/"] }),
            &cx,
        )
        .await;
    match outcome {
        Err(ToolError::Failed(m)) => assert!(m.contains("proxy"), "{m}"),
        other => return Err(format!("expected a proxy refusal, got {other:?}").into()),
    }
    Ok(())
}

#[tokio::test]
async fn a_race_burst_takes_one_pacer_token_per_request() -> TestResult {
    let mut fx = Fixture::new()?;
    // Two requests of burst, ten per second after: six requests cannot finish before ~0.4 s.
    fx.pacer = EgressPacer::new(policy::PaceConfig {
        requests_per_second: 10.0,
        burst: 2.0,
    });
    let policy = target_scope();
    let cx = fx.cx(&policy, true);
    let (port, hits) = counting_target().await?;
    let started = std::time::Instant::now();
    NativeTools::new()
        .call(
            "race_burst",
            &json!({ "url": format!("http://127.0.0.1:{port}/"), "concurrency": 6 }),
            &cx,
        )
        .await?;
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(hits.load(Ordering::SeqCst), 6);
    Ok(())
}

/// A target that keeps the bytes of the first request it reads.
async fn capturing_target()
-> Result<(u16, Arc<std::sync::Mutex<Vec<u8>>>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 8192];
            let mut got = Vec::new();
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|w| w == b"\r\n\r\n") && got.ends_with(&[0x80, 0xFE]) {
                    break;
                }
            }
            if let Ok(mut s) = sink.lock()
                && s.is_empty()
            {
                *s = got;
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await;
        }
    });
    Ok((port, captured))
}

fn history_item(
    fx: &Fixture,
    blobs: &domain::BlobStore,
    port: u16,
    body_hash: Option<String>,
) -> Result<i64, Box<dyn std::error::Error>> {
    let _ = blobs;
    Ok(fx.store.record_traffic(&domain::TrafficRecord {
        id: 0,
        timestamp_ms: 1,
        method: "POST".into(),
        host: format!("127.0.0.1:{port}"),
        path: "/upload".into(),
        status_code: 200,
        request_blob_hash: body_hash,
        response_blob_hash: None,
        request_headers_json: "[[\"content-type\",\"application/octet-stream\"]]".into(),
        response_headers_json: "[]".into(),
        scheme: domain::TrafficScheme::Http,
        tool: domain::TrafficTool::Proxy,
        http_version: "HTTP/1.1".into(),
        state: domain::TrafficState::default(),
        state_reason: String::new(),
    })?)
}

#[tokio::test]
async fn a_replayed_binary_body_keeps_its_bytes_and_a_missing_blob_is_reported() -> TestResult {
    let fx = Fixture::new()?;
    let dir = std::env::temp_dir().join(format!("penta-replay-{}", std::process::id()));
    let blobs = domain::BlobStore::open(dir.join("blobs"))?;
    let policy = target_scope();
    let (port, captured) = capturing_target().await?;
    let body: Vec<u8> = vec![0xFF, 0x00, 0x01, 0xC3, 0x28, 0x80, 0xFE];
    let hash = {
        let pin = domain::blobs::pin();
        blobs.put(&body, &pin)?
    };
    let id = history_item(&fx, &blobs, port, Some(hash))?;
    let mut cx = fx.cx(&policy, true);
    cx.blobs = Some(&blobs);
    NativeTools::new()
        .call(
            "race_burst",
            &json!({ "traffic_id": id, "concurrency": 2 }),
            &cx,
        )
        .await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let seen = captured.lock().map_err(|e| e.to_string())?.clone();
    assert!(
        seen.windows(body.len()).any(|w| w == body.as_slice()),
        "the binary body did not arrive intact: {seen:?}"
    );

    // A body whose blob is gone, or a workspace with no blob store, is an error, not an empty body.
    let gone = history_item(&fx, &blobs, port, Some("0".repeat(64)))?;
    let lost = NativeTools::new()
        .call("race_burst", &json!({ "traffic_id": gone }), &cx)
        .await;
    assert!(
        matches!(&lost, Err(ToolError::Failed(m)) if m.contains("blob")),
        "{lost:?}"
    );
    cx.blobs = None;
    let none = NativeTools::new()
        .call("race_burst", &json!({ "traffic_id": id }), &cx)
        .await;
    assert!(
        matches!(&none, Err(ToolError::Failed(m)) if m.contains("blob")),
        "{none:?}"
    );
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

fn scratch(name: &str) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("penta-fp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn products(out: &plugins::ToolOutput) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let v: Value = serde_json::from_str(&out.text)?;
    assert_eq!(v["findings_created"], 0);
    Ok(v["products"].as_array().cloned().unwrap_or_default())
}

#[tokio::test]
async fn fingerprint_target_turns_banners_into_hypotheses_and_never_into_findings() -> TestResult {
    use agent::knowledge::snapshot::{build_from_feeds, read_feed_dir};
    let ws = scratch("hyp")?;
    let feeds = read_feed_dir(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/snapshot"),
    )?;
    build_from_feeds(&ws.join("intel/snapshot"), &feeds, &[], 1_700_000_000_000)?;

    let fx = Fixture::new()?;
    let policy = lab_scope();
    let mut cx = fx.cx(&policy, false);
    cx.workspace = Some(ws.as_path());
    let host = NativeTools::new();
    let args = json!({
        "url": "https://shop.example/",
        "headers": { "Server": "Apache/2.4.49 (Unix)", "X-Powered-By": "PHP/8.1.2" },
        "evidence": [{ "source": "banner", "value": "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", "endpoint": "shop.example:22" }]
    });

    let out = host.call("fingerprint_target", &args, &cx).await?;
    let rows = products(&out)?;
    assert_eq!(rows.len(), 3, "{}", out.text);
    let apache = rows
        .iter()
        .find(|r| r["product"] == "http_server")
        .ok_or("apache")?;
    assert_eq!(
        apache["cpe"],
        "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    );
    let cves: Vec<&str> = apache["candidates"]
        .as_array()
        .ok_or("candidates")?
        .iter()
        .filter_map(|c| c["cve"].as_str())
        .collect();
    assert_eq!(
        cves.first(),
        Some(&"CVE-2021-41773"),
        "KEV with a public exploit ranks first: {cves:?}"
    );
    assert!(cves.contains(&"CVE-2021-42013"));
    assert!(
        !cves.contains(&"CVE-2017-9798"),
        "fixed in 2.4.28: {cves:?}"
    );
    let ssh = rows
        .iter()
        .find(|r| r["product"] == "openssh")
        .ok_or("ssh")?;
    assert_eq!(ssh["distro_build"], "Ubuntu");
    assert_eq!(
        ssh["candidates"].as_array().ok_or("ssh candidates")?.len(),
        2
    );
    assert_eq!(ssh["endpoint"], "shop.example:22");

    let hyps = fx.store.list_hypotheses()?;
    let first = hyps
        .iter()
        .find(|h| h.id == "cve-cve-2021-41773-http_server")
        .ok_or("hypothesis")?;
    assert_eq!(first.status, "open");
    assert!(
        first.hypothesis.contains("Unconfirmed")
            && first.hypothesis.contains("https://shop.example/")
    );
    assert_eq!(
        hyps.len(),
        4,
        "two apache and two openssh candidates: {hyps:?}"
    );
    assert!(
        fx.store.list_findings()?.is_empty(),
        "a version match is not a finding"
    );

    // A second call keeps the ledger as it is, and a closed hypothesis stays closed.
    let mut closed = first.clone();
    closed.status = "refuted".into();
    closed.close_reason = "patched build".into();
    fx.store.upsert_hypothesis(&closed)?;
    let again = host.call("fingerprint_target", &args, &cx).await?;
    let v: Value = serde_json::from_str(&again.text)?;
    assert_eq!(v["hypotheses"]["created"], 0);
    assert_eq!(fx.store.list_hypotheses()?.len(), 4);
    assert!(again.text.contains("hypothesis already refuted"));
    std::fs::remove_dir_all(ws)?;
    Ok(())
}

#[tokio::test]
async fn fingerprint_target_without_a_snapshot_or_a_version_selects_no_cve() -> TestResult {
    let fx = Fixture::new()?;
    let policy = lab_scope();
    let cx = fx.cx(&policy, false);
    let host = NativeTools::new();

    let no_snapshot = host
        .call(
            "fingerprint_target",
            &json!({ "headers": { "Server": "Apache/2.4.49" } }),
            &cx,
        )
        .await?;
    let rows = products(&no_snapshot)?;
    assert_eq!(
        rows[0]["cpe"],
        "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    );
    assert!(
        rows[0]["note"]
            .as_str()
            .is_some_and(|n| n.contains("penta intel sync"))
    );

    let bare = host
        .call(
            "fingerprint_target",
            &json!({ "headers": { "Server": "nginx" } }),
            &cx,
        )
        .await?;
    let rows = products(&bare)?;
    assert_eq!(rows[0]["confidence"], "product_only");
    assert!(
        rows[0]["note"]
            .as_str()
            .is_some_and(|n| n.contains("no usable version"))
    );

    let unknown = host
        .call(
            "fingerprint_target",
            &json!({ "headers": { "Server": "mystery" } }),
            &cx,
        )
        .await?;
    assert!(unknown.text.contains("no known product"));
    assert!(matches!(
        host.call("fingerprint_target", &json!({}), &cx).await,
        Err(ToolError::InvalidArguments(_))
    ));
    assert!(fx.store.list_hypotheses()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn fingerprint_target_reports_a_snapshot_that_fails_verification_instead_of_calling_it_missing()
-> TestResult {
    use agent::knowledge::snapshot::{build_from_feeds, read_feed_dir};
    let ws = scratch("tamper")?;
    let feeds = read_feed_dir(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/snapshot"),
    )?;
    let dir = ws.join("intel/snapshot");
    build_from_feeds(&dir, &feeds, &[], 1)?;
    let mut data = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join("intel.sqlite"))?;
    std::io::Write::write_all(&mut data, b"x")?;

    let fx = Fixture::new()?;
    let policy = lab_scope();
    let mut cx = fx.cx(&policy, false);
    cx.workspace = Some(ws.as_path());
    let outcome = NativeTools::new()
        .call(
            "fingerprint_target",
            &json!({ "headers": { "Server": "Apache/2.4.49" } }),
            &cx,
        )
        .await;
    assert!(
        matches!(&outcome, Err(ToolError::Failed(m)) if m.contains("cannot be used") && m.contains("not intact")),
        "{outcome:?}"
    );
    assert!(fx.store.list_hypotheses()?.is_empty());
    std::fs::remove_dir_all(ws)?;
    Ok(())
}
