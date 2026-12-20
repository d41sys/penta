//! The real daemon process: a job submitted over the wire keeps running with no client, stops at
//! its money cap, and finishes after the daemon is killed and started again.

use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use domain::{init_workspace, load_manifest, save_manifest};
use host::client::DaemonClient;
use policy::{Authorizer, Engagement, Target};
use protocol::{HostCommand, HostEvent, JobInfo, JobSpecWire, LimitsWire, PriceWire};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TOKEN: &str = "daemon-test-token-0123456789";
/// Replies that ask for a tool before the model answers.
const TOOL_TURNS: usize = 4;

/// An OpenAI-compatible endpoint: `TOOL_TURNS` replies with a tool call, then an answer.
async fn model(calls: Arc<AtomicUsize>) -> Result<SocketAddr, std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let calls = Arc::clone(&calls);
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut buf = vec![0_u8; 64 * 1024];
                loop {
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    seen.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&seen).to_string();
                    let Some(split) = text.find("\r\n\r\n") else {
                        continue;
                    };
                    let want = text[..split]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if seen.len() >= split + 4 + want {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(1500)).await;
                let step = calls.fetch_add(1, Ordering::SeqCst);
                let message = if step < TOOL_TURNS {
                    json!({
                        "role": "assistant",
                        "content": format!("Looking at step {step}."),
                        "tool_calls": [{
                            "id": format!("call_{step}"),
                            "type": "function",
                            "function": { "name": "search_traffic", "arguments": "{}" }
                        }]
                    })
                } else {
                    json!({ "role": "assistant", "content": "Nothing more to test." })
                };
                let body = json!({
                    "choices": [{ "message": message }],
                    "usage": { "prompt_tokens": 100, "completion_tokens": 50 }
                })
                .to_string();
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

fn daemon(home: &Path, workspace: &Path) -> std::io::Result<Child> {
    let _ = std::fs::remove_file(home.join("run").join("daemon.addr"));
    Command::new(env!("CARGO_BIN_EXE_daemon"))
        .arg(workspace)
        .env("PENTA_HOME", home)
        .env("PENTA_DAEMON_TOKEN", TOKEN)
        .env("PENTA_DAEMON_PORT", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

async fn connect(home: &Path) -> Result<DaemonClient, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(addr) = std::fs::read_to_string(home.join("run").join("daemon.addr"))
            && let Ok(client) = DaemonClient::connect(addr.trim(), TOKEN).await
        {
            return Ok(client);
        }
        if Instant::now() > deadline {
            return Err("the daemon did not start".into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn job(
    client: &DaemonClient,
    cmd: HostCommand,
) -> Result<JobInfo, Box<dyn std::error::Error>> {
    match client.request(cmd).await?.event {
        Some(HostEvent::Job { job }) => Ok(*job),
        other => Err(format!("unexpected answer: {other:?}").into()),
    }
}

async fn until(
    client: &DaemonClient,
    id: &str,
    secs: u64,
    ok: impl Fn(&JobInfo) -> bool,
) -> Result<JobInfo, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        let info = job(
            client,
            HostCommand::GetJob {
                job_id: id.to_string(),
            },
        )
        .await?;
        if ok(&info) {
            return Ok(info);
        }
        if Instant::now() > deadline {
            return Err(format!(
                "job {id} stayed {} ({:?}) spent {:?} limits {:?}",
                info.state, info.pause_reason, info.spent, info.limits
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn spec(workspace: &Path, limits: LimitsWire, price: Option<PriceWire>) -> JobSpecWire {
    JobSpecWire {
        workspace_dir: workspace.to_string_lossy().into_owned(),
        objective: "Look through the captured traffic.".into(),
        goal: None,
        mode: "act".into(),
        provider_id: None,
        limits,
        price,
        priority: 0,
        approval_ttl_secs: None,
        approval_mode: Some("auto".into()),
        parent_id: None,
        max_turns: Some(20),
        watch_id: None,
        swarm: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_job_stops_at_its_cap_and_survives_a_killed_daemon() -> TestResult {
    let root = tempfile::tempdir()?;
    let home = root.path().join("home");
    let ws = root.path().join("ws");
    std::fs::create_dir_all(&home)?;
    let layout = init_workspace(&ws, "daemon-e2e", &["127.0.0.1".to_string()])?;
    let mut manifest = load_manifest(&layout)?;
    let mut engagement = Engagement::new(
        "ENG-E2E",
        Authorizer {
            name: "Test Authorizer".into(),
            organization: "Test Org".into(),
            contact: "test@example.test".into(),
            reference: None,
        },
        vec![Target::Host("127.0.0.1".into())],
        0,
        i64::MAX / 2,
    );
    engagement.rules.allow_loopback_lab = true;
    manifest.engagement = Some(engagement);
    save_manifest(&layout, &manifest)?;
    let ws = std::fs::canonicalize(&ws)?;

    let calls = Arc::new(AtomicUsize::new(0));
    let addr = model(Arc::clone(&calls)).await?;
    std::fs::write(
        home.join("agent-settings.json"),
        json!({
            "providers": [{
                "id": "mock", "name": "Mock", "kind": "openai", "model": "mock-1",
                "base_url": format!("http://{addr}/v1/chat/completions"),
            }],
            "default_provider": "mock",
        })
        .to_string(),
    )?;

    let mut child = daemon(&home, &ws)?;
    let client = connect(&home).await?;

    // A job priced at $100 per million tokens with a 2 cent cap pauses after a call or two.
    let capped = job(
        &client,
        HostCommand::SubmitJob {
            spec: Box::new(spec(
                &ws,
                LimitsWire {
                    max_usd: Some(0.02),
                    ..LimitsWire::default()
                },
                Some(PriceWire {
                    input_per_million: 100.0,
                    output_per_million: 100.0,
                }),
            )),
        },
    )
    .await?;
    let paused = until(&client, &capped.id, 30, |j| j.state == "paused").await?;
    assert!(paused.spent.usd <= 0.02, "spent ${}", paused.spent.usd);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "no call was paid for past the cap"
    );

    // A job with room starts, the daemon dies mid-run, and a new daemon finishes it.
    let id = job(
        &client,
        HostCommand::SubmitJob {
            spec: Box::new(spec(&ws, LimitsWire::default(), None)),
        },
    )
    .await?
    .id;
    while calls.load(Ordering::SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(client);
    child.kill()?;
    child.wait()?;
    let before = calls.load(Ordering::SeqCst);
    assert!(before < TOOL_TURNS + 1, "the job was already finished");

    let mut child = daemon(&home, &ws)?;
    let client = connect(&home).await?;
    let done = until(&client, &id, 90, |j| j.state == "done").await?;
    assert!(done.spent.tokens > 0, "the finished job kept its spend");
    let capped_again = job(&client, HostCommand::GetJob { job_id: capped.id }).await?;
    assert_eq!(capped_again.state, "paused", "the paused job stays paused");
    child.kill()?;
    child.wait()?;
    Ok(())
}
