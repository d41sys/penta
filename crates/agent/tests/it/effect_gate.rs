//! An agent does not change or delete a target's data without a person's permission.

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use agent::{
    AgentMessage, AgentRunEvent, AutonomousConfig, AutonomousContext, AutonomousRunOptions,
    LlmBackend, LlmError, LlmTurnResponse, ToolCall, ToolDecision, ToolSchema, Usage,
    run_autonomous_loop_with_options,
};
use domain::{ApprovalRuleRecord, EventBus, WorkspaceStore};
use policy::{AgentGrants, ScopePolicy};
use protect::AgentVaultBroker;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Replies with the scripted turns in order, then with nothing left to do.
struct Scripted(Mutex<Vec<ToolCall>>);

impl LlmBackend for Scripted {
    fn provider_label(&self) -> String {
        "scripted".into()
    }

    fn model_label(&self) -> String {
        "scripted".into()
    }

    fn complete<'a>(
        &'a self,
        _: &'a [AgentMessage],
        _: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            let call = self.0.lock().ok().and_then(|mut c| c.pop());
            Ok(LlmTurnResponse {
                content: if call.is_some() { "" } else { "Done." }.into(),
                tool_calls: call.into_iter().collect(),
                usage: Usage::Known(Default::default()),
                finish: agent::FinishReason::Stop,
            })
        })
    }
}

/// A loopback target that keeps the request line of everything it gets.
async fn target() -> std::io::Result<(u16, Arc<Mutex<Vec<String>>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&got);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0_u8; 8192];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if let Some(line) = String::from_utf8_lossy(&buf[..n]).lines().next()
                && let Ok(mut all) = sink.lock()
            {
                all.push(line.trim_end_matches(" HTTP/1.1").to_string());
            }
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    Ok((port, got))
}

fn http(id: &str, args: Value) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "http_request".into(),
        arguments: args,
    }
}

/// Run `calls` with `options`; the tool results, in order.
async fn run(
    calls: Vec<ToolCall>,
    store: &WorkspaceStore,
    mut options: AutonomousRunOptions,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let policy = ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
    let bus = EventBus::new();
    let vault = AgentVaultBroker::ephemeral();
    let ctx = AutonomousContext {
        logins: &agent::RunLogins::default(),
        policy: &policy,
        store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        proxy: None,
    };
    let results = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&results);
    options.on_event = Some(Arc::new(move |e| {
        if let AgentRunEvent::ToolResult { result, .. } = e
            && let Ok(mut all) = sink.lock()
        {
            all.push(result);
        }
    }));
    let backend = Scripted(Mutex::new(calls.into_iter().rev().collect()));
    run_autonomous_loop_with_options(
        &backend,
        &AutonomousConfig::new("effects"),
        "Test the target.",
        &ctx,
        &options,
    )
    .await?;
    let out = results.lock().map_err(|e| e.to_string())?.clone();
    Ok(out)
}

fn rule(store: &WorkspaceStore, pattern: &str, action: &str) -> TestResult {
    store.upsert_approval_rule(&ApprovalRuleRecord {
        id: pattern.into(),
        name: pattern.into(),
        enabled: true,
        match_kind: "string".into(),
        pattern: pattern.into(),
        action: action.into(),
        created_at_ms: 1,
    })?;
    Ok(())
}

#[tokio::test]
async fn with_nobody_to_ask_a_delete_a_deny_rule_forbids_is_not_sent() -> TestResult {
    let (port, got) = target().await?;
    let store = WorkspaceStore::open_in_memory()?;
    rule(&store, "DELETE", "deny")?;
    let url = format!("http://127.0.0.1:{port}/users/1");
    run(
        vec![http("c1", json!({ "method": "DELETE", "url": url }))],
        &store,
        AutonomousRunOptions::default(),
    )
    .await?;
    assert_eq!(
        *got.lock().map_err(|e| e.to_string())?,
        Vec::<String>::new()
    );
    Ok(())
}

fn granted(write: &[String], destroy: &[String]) -> Result<AutonomousRunOptions, String> {
    let scope = ScopePolicy::new(vec!["127.0.0.1".into(), "localhost".into()], vec![], true);
    Ok(AutonomousRunOptions {
        grants: AgentGrants::new(write, destroy, &scope)?,
        ..AutonomousRunOptions::default()
    })
}

fn approving(decision: ToolDecision) -> AutonomousRunOptions {
    AutonomousRunOptions {
        approver: Some(Arc::new(move |_| {
            let decision = decision.clone();
            Box::pin(async move { decision })
        })),
        ..AutonomousRunOptions::default()
    }
}

/// Every way of asking for a deletion, and one write.
fn changes(port: u16) -> Vec<ToolCall> {
    let url = format!("http://127.0.0.1:{port}/users");
    vec![
        http("w", json!({ "method": "POST", "url": url })),
        http("d1", json!({ "method": "DELETE", "url": url })),
        http(
            "d2",
            json!({ "url": url, "headers": { "X-HTTP-Method-Override": "DELETE" } }),
        ),
        http("d3", json!({ "url": format!("{url}?_method=DELETE") })),
        http(
            "d4",
            json!({ "method": "POST", "url": url, "body": "_method=DELETE" }),
        ),
    ]
}

fn sent(got: &Mutex<Vec<String>>) -> Result<Vec<String>, String> {
    Ok(std::mem::take(&mut *got.lock().map_err(|e| e.to_string())?))
}

#[tokio::test]
async fn reads_go_and_a_change_needs_its_own_grant_on_that_host() -> TestResult {
    let (port, got) = target().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let host = format!("127.0.0.1:{port}");
    let mut calls = vec![http("r", json!({ "url": format!("http://{host}/users") }))];
    calls.extend(changes(port));

    let results = run(calls.clone(), &store, AutonomousRunOptions::default()).await?;
    assert_eq!(sent(&got)?, ["GET /users"]);
    assert!(
        results[1].contains(&format!("--allow-write {host}")),
        "{}",
        results[1]
    );
    assert!(
        results[2].contains(&format!("--allow-destroy {host}")),
        "{}",
        results[2]
    );

    // A write grant never covers a deletion, however it is asked for.
    run(
        calls.clone(),
        &store,
        granted(std::slice::from_ref(&host), &[])?,
    )
    .await?;
    assert_eq!(sent(&got)?, ["GET /users", "POST /users"]);

    run(calls.clone(), &store, granted(&[], &["127.0.0.1".into()])?).await?;
    assert_eq!(
        sent(&got)?,
        [
            "GET /users",
            "DELETE /users",
            "GET /users",
            "GET /users?_method=DELETE",
            "POST /users"
        ]
    );

    // A grant for another name of the same server is not a grant for this one.
    run(
        changes(port),
        &store,
        granted(&["localhost".into()], &["localhost".into()])?,
    )
    .await?;
    assert_eq!(sent(&got)?, Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn an_approvers_yes_writes_and_only_an_explicit_one_deletes() -> TestResult {
    let (port, got) = target().await?;
    let store = WorkspaceStore::open_in_memory()?;
    run(changes(port), &store, approving(ToolDecision::Allow)).await?;
    assert_eq!(sent(&got)?, ["POST /users"]);
    run(changes(port), &store, approving(ToolDecision::AllowDestroy)).await?;
    assert_eq!(sent(&got)?.len(), 5);
    Ok(())
}

#[tokio::test]
async fn a_deny_rule_wins_over_every_yes_and_an_allow_rule_never_deletes() -> TestResult {
    let (port, got) = target().await?;
    let store = WorkspaceStore::open_in_memory()?;
    rule(&store, "POST http://127.0.0.1", "allow")?;
    run(changes(port), &store, AutonomousRunOptions::default()).await?;
    assert_eq!(sent(&got)?, ["POST /users"]);

    rule(&store, "/users", "deny")?;
    let host = format!("127.0.0.1:{port}");
    run(
        changes(port),
        &store,
        granted(std::slice::from_ref(&host), std::slice::from_ref(&host))?,
    )
    .await?;
    run(changes(port), &store, approving(ToolDecision::AllowDestroy)).await?;
    assert_eq!(sent(&got)?, Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn a_proof_of_a_deletion_is_not_verified_rather_than_replayed_and_refuted() -> TestResult {
    let (port, got) = target().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let url = |id: u8| format!("http://127.0.0.1:{port}/users/{id}");
    let host = format!("127.0.0.1:{port}");
    store.record_traffic(&domain::TrafficRecord {
        request_body_missing: false,
        id: 0,
        timestamp_ms: 1,
        method: "GET".into(),
        host: host.clone(),
        path: "/users/2".into(),
        status_code: 403,
        request_blob_hash: None,
        response_blob_hash: None,
        request_headers_json: "{}".into(),
        response_headers_json: "{}".into(),
        scheme: domain::TrafficScheme::Http,
        tool: domain::TrafficTool::Proxy,
        http_version: String::new(),
        state: domain::TrafficState::Complete,
        state_reason: String::new(),
    })?;
    let results = run(
        vec![ToolCall {
            id: "p".into(),
            name: "verify_poc".into(),
            arguments: json!({
                "finding_id": "F-1",
                "title": "Anyone can delete a user",
                "cwe": "CWE-862",
                "cvss_metrics": {
                    "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
                    "VC": "N", "VI": "H", "VA": "N", "SC": "N", "SI": "N", "SA": "N"
                },
                "attack": { "method": "DELETE", "url": url(1) },
                "control": { "method": "GET", "url": url(2) },
                "oracle": { "type": "status", "status": 200 },
                "expected_control_status": 403,
                "evidence": { "traffic_ids": [1] },
                "counterevidence": { "control_traffic_id": 1, "note": "A 403 would show the check exists." }
            }),
        }],
        &store,
        granted(std::slice::from_ref(&host), std::slice::from_ref(&host))?,
    )
    .await?;
    assert_eq!(sent(&got)?, Vec::<String>::new(), "{}", results[0]);
    assert!(
        results[0].contains("OPEN") && results[0].contains("Not verified"),
        "{}",
        results[0]
    );
    // Stored as a candidate to prove by hand, never as refuted.
    let stored: Vec<String> = store
        .list_findings()?
        .into_iter()
        .map(|f| f.status)
        .collect();
    assert_eq!(stored, ["candidate"]);
    Ok(())
}

#[tokio::test]
async fn a_host_denied_while_the_run_goes_on_gets_no_further_request() -> TestResult {
    let (port, got) = target().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let url = format!("http://127.0.0.1:{port}/users");
    let reads = AtomicUsize::new(0);
    let options = AutonomousRunOptions {
        // The host is denied after the first call.
        scope: Some(Arc::new(move || {
            let deny = if reads.fetch_add(1, Ordering::SeqCst) == 0 {
                Vec::new()
            } else {
                vec!["127.0.0.1".into()]
            };
            Ok(ScopePolicy::new(vec!["127.0.0.1".into()], deny, true))
        })),
        ..AutonomousRunOptions::default()
    };
    run(
        vec![
            http("c1", json!({ "url": url })),
            http("c2", json!({ "url": format!("{url}/2") })),
        ],
        &store,
        options,
    )
    .await?;
    assert_eq!(sent(&got)?, ["GET /users"]);
    Ok(())
}
