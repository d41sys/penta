//! The agent loop under pressure: summarizing compaction over a long run, abort that reaches a
//! running tool, store failures that end a run, context-overflow retries, cut-off replies and
//! tool arguments that do not match the schema.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent::{
    AgentLoopError, AgentMessage, AgentRunEvent, AutonomousConfig, AutonomousContext,
    AutonomousRunOptions, BreakerRegistry, FinishReason, HttpLlmBackend, LlmBackend, LlmError,
    LlmPool, LlmPoolEntry, LlmProviderKind, LlmTurnResponse, ModelLimits, ModelProfile, RunMode,
    StopReason, ToolCall, ToolSchema, Usage, request_body, run_autonomous_loop_with_options,
};
use domain::{EventBus, EventKind, WorkspaceStore};
use policy::ScopePolicy;
use protect::{AgentVaultBroker, AuthRole};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Reply = Result<LlmTurnResponse, LlmError>;
type Script = dyn Fn(usize, &[AgentMessage], &[ToolSchema]) -> Reply + Send + Sync;

/// Answers with whatever `script(call_index, messages, tools)` returns and keeps every request.
struct Scripted {
    script: Box<Script>,
    calls: Mutex<usize>,
    requests: Mutex<Vec<(Vec<AgentMessage>, usize)>>,
    /// What the loop said it put into the conversation, for the record of sends.
    put: Mutex<Vec<i64>>,
    limits: ModelLimits,
}

impl Scripted {
    fn new(
        script: impl Fn(usize, &[AgentMessage], &[ToolSchema]) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self {
            script: Box::new(script),
            calls: Mutex::new(0),
            requests: Mutex::new(Vec::new()),
            put: Mutex::new(Vec::new()),
            limits: ModelLimits::DEFAULT,
        }
    }

    /// A model with this context window, in tokens.
    fn with_context(mut self, context_tokens: u64) -> Self {
        self.limits.context_tokens = context_tokens;
        self
    }

    /// Every request sent, with the number of tools it offered.
    fn requests(&self) -> Vec<(Vec<AgentMessage>, usize)> {
        self.requests.lock().map(|r| r.clone()).unwrap_or_default()
    }
}

impl LlmBackend for Scripted {
    fn provider_label(&self) -> String {
        "scripted".into()
    }

    fn model_label(&self) -> String {
        "scripted".into()
    }

    fn limits(&self) -> ModelLimits {
        self.limits
    }

    fn put_in(&self, refs: domain::SentRefs) {
        if let Ok(mut put) = self.put.lock() {
            put.extend(refs.history_ids);
        }
    }

    fn complete<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Reply> + Send + 'a>> {
        Box::pin(async move {
            let index = {
                let mut calls = self
                    .calls
                    .lock()
                    .map_err(|_| LlmError::InvalidResponse("poisoned".into()))?;
                *calls += 1;
                *calls - 1
            };
            if let Ok(mut requests) = self.requests.lock() {
                requests.push((messages.to_vec(), tools.len()));
            }
            (self.script)(index, messages, tools)
        })
    }
}

fn reply(content: &str, calls: Vec<ToolCall>) -> Reply {
    Ok(LlmTurnResponse {
        content: content.into(),
        tool_calls: calls,
        usage: Usage::Known(Default::default()),
        finish: FinishReason::Stop,
    })
}

fn call(id: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: name.into(),
        arguments,
    }
}

fn is_summary_request(tools: &[ToolSchema]) -> bool {
    tools.is_empty()
}

/// A request a provider would accept: starts with the system prompt, roles alternate, every tool
/// result answers a call of the message before it and every call has its result.
fn assert_valid_history(messages: &[AgentMessage]) {
    assert!(matches!(
        messages.first(),
        Some(AgentMessage::System { .. })
    ));
    assert!(
        messages
            .windows(2)
            .all(|w| !matches!(w, [AgentMessage::User { .. }, AgentMessage::User { .. }])),
        "two user messages in a row"
    );
    let mut open: Vec<String> = Vec::new();
    for message in messages {
        match message {
            AgentMessage::Assistant { tool_calls, .. } => {
                assert!(open.is_empty(), "tool calls without a result: {open:?}");
                open = tool_calls.iter().map(|c| c.id.clone()).collect();
            }
            AgentMessage::ToolResult { tool_call_id, .. } => {
                let at = open.iter().position(|id| id == tool_call_id);
                assert!(at.is_some(), "orphan tool result {tool_call_id}");
                if let Some(at) = at {
                    open.remove(at);
                }
            }
            AgentMessage::User { .. } => assert!(open.is_empty(), "user message inside a turn"),
            AgentMessage::System { .. } => {}
        }
    }
    assert!(open.is_empty(), "tool calls without a result: {open:?}");
}

fn tool_result<'a>(messages: &'a [AgentMessage], id: &str) -> Option<&'a str> {
    messages.iter().find_map(|m| match m {
        AgentMessage::ToolResult {
            tool_call_id,
            content,
            ..
        } if tool_call_id == id => Some(content.as_str()),
        _ => None,
    })
}

/// Answers every request with a 3 KiB body that echoes the request, headers included.
async fn echo_target() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let mut body = String::from_utf8_lossy(&buf[..n]).into_owned();
                body.push_str(&"x".repeat(3072));
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

/// Takes connections and answers none of them for five seconds.
async fn slow_target() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                drop(stream);
            });
        }
    });
    Ok(addr)
}

struct Env {
    policy: ScopePolicy,
    store: WorkspaceStore,
    bus: EventBus,
    vault: AgentVaultBroker,
    logins: agent::RunLogins,
}

impl Env {
    fn new(scope: &str) -> Result<Self, Box<dyn std::error::Error>> {
        Self::with_store(scope, WorkspaceStore::open_in_memory()?)
    }

    fn with_store(scope: &str, store: WorkspaceStore) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            policy: ScopePolicy::new(vec![scope.to_string()], vec![], true),
            store,
            bus: EventBus::new(),
            vault: AgentVaultBroker::ephemeral(),
            logins: agent::RunLogins::default(),
        })
    }

    fn ctx(&self) -> AutonomousContext<'_> {
        AutonomousContext {
            logins: &self.logins,
            policy: &self.policy,
            store: &self.store,
            blobs: None,
            bus: &self.bus,
            vault: &self.vault,
            proxy: None,
        }
    }
}

fn traffic_id_of(result: &str) -> Option<String> {
    let rest = result.split("traffic_id=").nth(1)?;
    Some(rest.chars().take_while(char::is_ascii_digit).collect())
}

#[tokio::test]
async fn long_run_compacts_and_still_cites_the_earliest_traffic_id() -> TestResult {
    const SECRET: &str = "Bearer sekret-token-xyz-123";
    let addr = echo_target().await?;
    let env = Env::new(&addr.to_string())?;
    super::bind_vault_roles(&env.store, &addr.to_string())?;
    env.vault
        .set_role_credential(AuthRole::UserA, "Authorization", SECRET)?;

    let first_id: Arc<Mutex<Option<String>>> = Arc::default();
    let first_result_had_secret = Arc::new(AtomicBool::new(false));
    let (id_slot, had_secret) = (Arc::clone(&first_id), Arc::clone(&first_result_had_secret));
    let url = format!("http://{addr}/orders/1");
    let main_turns = AtomicUsize::new(0);
    let backend = Scripted::new(move |_, messages, tools| {
        if is_summary_request(tools) {
            // A summary that forgot every ID and says nothing of the credential.
            return reply(
                "## Targets and scope\nthe lab\n## Credentials\nuser_a exists\n## Open leads\nnone",
                vec![],
            );
        }
        assert_valid_history(messages);
        let n = main_turns.fetch_add(1, Ordering::Relaxed);
        if n > 0
            && let Some(result) = tool_result(messages, "t0")
            && let Ok(mut slot) = id_slot.lock()
            && slot.is_none()
        {
            *slot = traffic_id_of(result);
            had_secret.store(result.contains("sekret-token-xyz-123"), Ordering::Relaxed);
        }
        match n {
            0 => reply(
                "",
                vec![call(
                    "t0",
                    "http_request",
                    json!({ "url": url, "role": "user_a" }),
                )],
            ),
            1..=198 => reply(
                "",
                vec![call(
                    &format!("t{n}"),
                    "knowledge_lookup",
                    json!({ "query": format!("injection {n}"), "limit": 20 }),
                )],
            ),
            _ => reply("done", vec![]),
        }
    })
    .with_context(40_000);

    let events: Arc<Mutex<Vec<AgentRunEvent>>> = Arc::default();
    let sink = Arc::clone(&events);
    let options = AutonomousRunOptions {
        on_event: Some(Arc::new(move |e| {
            if let Ok(mut events) = sink.lock() {
                events.push(e);
            }
        })),
        ..AutonomousRunOptions::default()
    };
    let mut config = AutonomousConfig::new("long-run");
    config.max_turns = 210;
    config.max_total_tokens = u64::MAX;
    config.max_history_messages = 100_000;
    let summary =
        run_autonomous_loop_with_options(&backend, &config, "Assess the lab", &env.ctx(), &options)
            .await?;
    assert_eq!(summary.stop_reason, StopReason::Answered);
    assert_eq!(summary.tool_calls_executed, 199);

    let id = first_id
        .lock()
        .map_err(|_| "poisoned")?
        .clone()
        .ok_or("no traffic id in the first result")?;
    assert!(!id.is_empty());
    assert!(
        !first_result_had_secret.load(Ordering::Relaxed),
        "the echoed credential must never reach the model"
    );

    let compactions: Vec<_> = events
        .lock()
        .map_err(|_| "poisoned")?
        .iter()
        .filter_map(|e| match e {
            AgentRunEvent::Compacted(report) => Some(report.clone()),
            _ => None,
        })
        .collect();
    assert!(
        compactions.iter().any(|c| c.summarized),
        "no compaction ran"
    );
    assert!(compactions.iter().all(|c| c.tokens_after < c.tokens_before));

    let requests = backend.requests();
    let (last, _) = requests
        .iter()
        .rev()
        .find(|(_, tools)| *tools > 0)
        .ok_or("no request")?;
    let Some(AgentMessage::User { content: objective }) = last.get(1) else {
        return Err("objective missing".into());
    };
    assert!(objective.starts_with("Assess the lab"));
    let (_, checkpoint) = objective
        .split_once("[Checkpoint of earlier work]")
        .ok_or("the last request carries no checkpoint")?;
    let listed = checkpoint
        .lines()
        .find_map(|l| l.strip_prefix("Cited IDs: "))
        .ok_or("no cited IDs trailer")?;
    assert!(
        listed
            .split(", ")
            .any(|cited| cited == format!("traffic_id={id}")),
        "traffic_id={id} lost from: {listed}"
    );
    assert!(!checkpoint.contains("sekret-token-xyz-123"));
    // The system prompt stays the same text the run began with.
    assert_eq!(requests[0].0.first(), last.first());
    // The kept tail is the newest turns, whole.
    assert!(matches!(last.last(), Some(AgentMessage::ToolResult { .. })));
    // No request to the summarizer carried the credential.
    for (messages, tools) in &requests {
        if *tools == 0 {
            for m in messages {
                if let AgentMessage::User { content } = m {
                    assert!(!content.contains("sekret-token-xyz-123"));
                }
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn abort_stops_a_running_tool_within_a_second() -> TestResult {
    let addr = slow_target().await?;
    let env = Env::new(&addr.to_string())?;
    let backend = Scripted::new(move |_, _, _| {
        reply(
            "",
            vec![
                call(
                    "c1",
                    "http_request",
                    json!({ "url": format!("http://{addr}/slow") }),
                ),
                call("c2", "search_traffic", json!({ "query": "x" })),
            ],
        )
    });
    let cancel = Arc::new(AtomicBool::new(false));
    let trigger = Arc::clone(&cancel);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        trigger.store(true, Ordering::Relaxed);
    });
    let started = Instant::now();
    let summary = run_autonomous_loop_with_options(
        &backend,
        &AutonomousConfig::new("abort"),
        "Probe",
        &env.ctx(),
        &AutonomousRunOptions {
            cancel: Some(cancel),
            ..AutonomousRunOptions::default()
        },
    )
    .await?;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "took {:?}",
        started.elapsed()
    );
    assert_eq!(summary.stop_reason, StopReason::Cancelled);
    for id in ["c1", "c2"] {
        assert!(
            tool_result(&summary.messages, id).is_some_and(|r| r.starts_with("Not run")),
            "{id}: {:?}",
            tool_result(&summary.messages, id)
        );
    }
    assert_valid_history(&summary.messages_with_system());
    Ok(())
}

trait WithSystem {
    fn messages_with_system(&self) -> Vec<AgentMessage>;
}

impl WithSystem for agent::AutonomousRunSummary {
    /// The summary leaves the system prompt out; put a stand-in back to check the shape.
    fn messages_with_system(&self) -> Vec<AgentMessage> {
        let mut all = vec![AgentMessage::System {
            content: String::new(),
        }];
        all.extend(self.messages.clone());
        all
    }
}

fn temp_db(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "penta-loop-{label}-{}-{nanos}.db",
        std::process::id()
    ))
}

fn failure_in_log(bus: &EventBus) -> bool {
    bus.snapshot()
        .iter()
        .any(|e| e.kind == EventKind::AgentTurnCompleted && e.payload["status"] == "store_failed")
}

#[tokio::test]
async fn a_failed_turn_record_ends_the_run_and_shows_in_the_log() -> TestResult {
    let path = temp_db("turns");
    let env = Env::with_store("127.0.0.1:9", WorkspaceStore::open(&path)?)?;
    rusqlite::Connection::open(&path)?.execute_batch("DROP TABLE llm_sessions;")?;
    let backend = Scripted::new(|_, _, _| reply("hello", vec![]));
    let outcome = run_autonomous_loop_with_options(
        &backend,
        &AutonomousConfig::new("store-fail"),
        "Hi",
        &env.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await;
    assert!(matches!(outcome, Err(AgentLoopError::Store(ref m)) if m.contains("LLM turn")));
    assert!(failure_in_log(&env.bus));
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[tokio::test]
async fn a_failed_tool_write_ends_the_run() -> TestResult {
    let path = temp_db("coverage");
    let env = Env::with_store("127.0.0.1:9", WorkspaceStore::open(&path)?)?;
    rusqlite::Connection::open(&path)?.execute_batch("DROP TABLE coverage_entries;")?;
    let backend = Scripted::new(|_, _, _| {
        reply(
            "",
            vec![call(
                "c1",
                "record_coverage",
                json!({ "surface": "/login", "risk_area": "auth", "outcome": "needs_followup" }),
            )],
        )
    });
    let outcome = run_autonomous_loop_with_options(
        &backend,
        &AutonomousConfig::new("tool-store-fail"),
        "Cover it",
        &env.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await;
    assert!(matches!(outcome, Err(AgentLoopError::Store(ref m)) if m.contains("coverage entry")));
    assert!(failure_in_log(&env.bus));
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[tokio::test]
async fn context_overflow_retries_with_tool_results_cut_to_2_kib() -> TestResult {
    let addr = echo_target().await?;
    let env = Env::new(&addr.to_string())?;
    let url = format!("http://{addr}/big");
    let backend = Scripted::new(move |n, messages, tools| match n {
        0 => reply("", vec![call("c1", "http_request", json!({ "url": url }))]),
        1 => {
            assert!(tool_result(messages, "c1").is_some_and(|r| r.len() > 2048));
            Err(LlmError::ContextOverflow("too long".into()))
        }
        _ => {
            assert!(!is_summary_request(tools));
            assert!(tool_result(messages, "c1").is_some_and(|r| r.len() <= 2048 + 32));
            reply("recovered", vec![])
        }
    });
    let summary = run_autonomous_loop_with_options(
        &backend,
        &AutonomousConfig::new("overflow"),
        "Probe",
        &env.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await?;
    assert_eq!(summary.stop_reason, StopReason::Answered);
    assert_eq!(summary.final_answer, "recovered");
    assert_eq!(backend.requests().len(), 3);
    Ok(())
}

#[tokio::test]
async fn context_overflow_that_never_clears_fails_the_run() -> TestResult {
    let env = Env::new("127.0.0.1:9")?;
    let backend = Scripted::new(|_, _, tools| {
        if is_summary_request(tools) {
            return Err(LlmError::InvalidResponse("no summary".into()));
        }
        Err(LlmError::ContextOverflow("too long".into()))
    });
    let outcome = run_autonomous_loop_with_options(
        &backend,
        &AutonomousConfig::new("overflow-fail"),
        "Probe",
        &env.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await;
    assert!(matches!(
        outcome,
        Err(AgentLoopError::Llm(LlmError::ContextOverflow(_)))
    ));
    Ok(())
}

#[tokio::test]
async fn a_reply_cut_at_the_cap_is_not_an_answer() -> TestResult {
    let env = Env::new("127.0.0.1:9")?;
    let backend = Scripted::new(|_, _, _| {
        Ok(LlmTurnResponse {
            content: "The report begins".into(),
            tool_calls: vec![],
            usage: Usage::Known(Default::default()),
            finish: FinishReason::Length,
        })
    });
    let summary = run_autonomous_loop_with_options(
        &backend,
        &AutonomousConfig::new("cut-off"),
        "Write the report",
        &env.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await?;
    assert_eq!(summary.stop_reason, StopReason::CutOff);
    assert_eq!(summary.final_answer, "The report begins");
    Ok(())
}

#[tokio::test]
async fn a_tool_call_cut_at_the_cap_does_not_run() -> TestResult {
    let env = Env::new("127.0.0.1:9")?;
    let backend = Scripted::new(|n, _, _| {
        if n == 0 {
            Ok(LlmTurnResponse {
                content: String::new(),
                tool_calls: vec![call(
                    "c1",
                    "record_coverage",
                    json!({ "surface": "/login", "risk_area": "auth", "outcome": "reported" }),
                )],
                usage: Usage::Known(Default::default()),
                finish: FinishReason::Length,
            })
        } else {
            reply("shorter now", vec![])
        }
    });
    let summary = run_autonomous_loop_with_options(
        &backend,
        &AutonomousConfig::new("cut-call"),
        "Cover it",
        &env.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await?;
    assert_eq!(summary.tool_calls_executed, 0);
    assert!(env.store.list_coverage_entries()?.is_empty());
    assert!(tool_result(&summary.messages, "c1").is_some_and(|r| r.contains("cut off")));
    assert_eq!(summary.stop_reason, StopReason::Answered);
    Ok(())
}

#[tokio::test]
async fn arguments_that_miss_the_schema_go_back_to_the_model() -> TestResult {
    let env = Env::new("127.0.0.1:9")?;
    let backend = Scripted::new(|n, _, _| {
        if n == 0 {
            reply(
                "",
                vec![
                    call("c1", "http_request", json!({ "url": 5 })),
                    call(
                        "c2",
                        "http_request",
                        json!("{\"url\": \"http://127.0.0.1:9/\""),
                    ),
                    call("c3", "search_traffic", json!({})),
                ],
            )
        } else {
            reply("fixed", vec![])
        }
    });
    let summary = run_autonomous_loop_with_options(
        &backend,
        &AutonomousConfig::new("bad-args"),
        "Probe",
        &env.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await?;
    assert_eq!(summary.tool_calls_executed, 0);
    assert!(tool_result(&summary.messages, "c1").is_some_and(|r| r.contains("field 'url'")));
    assert!(
        tool_result(&summary.messages, "c2").is_some_and(|r| r.contains("expected a JSON object"))
    );
    assert!(tool_result(&summary.messages, "c3").is_some_and(|r| r.contains("field 'query'")));
    assert!(env.store.list_traffic(10)?.is_empty());
    Ok(())
}

#[test]
fn reply_cap_is_at_least_8192_and_a_profile_can_raise_it() {
    let profile = |limits_override| ModelProfile {
        id: "p".into(),
        provider: LlmProviderKind::OpenAiCompatible,
        base_url: "http://127.0.0.1:1/v1/chat/completions".into(),
        model: "some-unlisted-model".into(),
        limits_override,
    };
    let default = HttpLlmBackend::new(
        profile(None),
        None,
        agent::ModelGate::outside_any_workspace("test"),
    );
    assert!(default.max_tokens >= 8192);
    let raised = HttpLlmBackend::new(
        profile(Some(ModelLimits {
            context_tokens: 400_000,
            max_output_tokens: 20_000,
        })),
        None,
        agent::ModelGate::outside_any_workspace("test"),
    );
    assert_eq!(raised.max_tokens, 20_000);
    assert_eq!(raised.limits().context_tokens, 400_000);

    let body = request_body(
        LlmProviderKind::Anthropic,
        "claude-sonnet-4-5",
        ModelLimits::for_model(LlmProviderKind::Anthropic, "claude-sonnet-4-5"),
        None,
        &[AgentMessage::User {
            content: "hi".into(),
        }],
        &[],
    );
    assert!(body["max_tokens"].as_u64().is_some_and(|t| t >= 8192));
}

/// Replies to every request with `status` and `body`, counting requests.
async fn canned_server(
    status: &str,
    body: String,
) -> Result<(SocketAddr, Arc<Mutex<usize>>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits: Arc<Mutex<usize>> = Arc::default();
    let counter = Arc::clone(&hits);
    let status = status.to_string();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            if let Ok(mut n) = counter.lock() {
                *n += 1;
            }
            let (status, body) = (status.clone(), body.clone());
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 65536];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok((addr, hits))
}

fn pool_entry(id: &str, addr: SocketAddr, priority: u32) -> LlmPoolEntry {
    LlmPoolEntry {
        id: id.into(),
        name: id.into(),
        provider: LlmProviderKind::OpenAiCompatible,
        base_url: format!("http://{addr}/v1/chat/completions"),
        model: "gpt-test".into(),
        api_key: None,
        enabled: true,
        priority,
        limits_override: None,
    }
}

#[tokio::test]
async fn pool_reports_context_overflow_without_failing_over() -> TestResult {
    let overflow = json!({ "error": {
        "code": "context_length_exceeded",
        "message": "This model's maximum context length is 128000 tokens."
    }})
    .to_string();
    let (first, first_hits) = canned_server("400 Bad Request", overflow).await?;
    let ok = json!({
        "choices": [{ "message": { "role": "assistant", "content": "hi" }, "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 1, "completion_tokens": 1 }
    })
    .to_string();
    let (second, second_hits) = canned_server("200 OK", ok).await?;
    let pool = LlmPool::new(
        vec![pool_entry("a", first, 1), pool_entry("b", second, 2)],
        BreakerRegistry::new(),
        agent::ModelGate::outside_any_workspace("test"),
    );
    let outcome = pool
        .complete(
            &[AgentMessage::User {
                content: "hi".into(),
            }],
            &[],
        )
        .await;
    assert!(
        matches!(outcome, Err(LlmError::ContextOverflow(_))),
        "{outcome:?}"
    );
    assert_eq!(*first_hits.lock().map_err(|_| "poisoned")?, 1);
    assert_eq!(*second_hits.lock().map_err(|_| "poisoned")?, 0);
    Ok(())
}

#[tokio::test]
async fn a_rate_limit_that_mentions_tokens_is_not_an_overflow() -> TestResult {
    let limited =
        json!({ "error": { "message": "Rate limit reached: 90000 tokens per min" } }).to_string();
    let (addr, _) = canned_server("400 Bad Request", limited).await?;
    let backend = HttpLlmBackend::new(
        ModelProfile {
            id: "p".into(),
            provider: LlmProviderKind::OpenAiCompatible,
            base_url: format!("http://{addr}/v1/chat/completions"),
            model: "gpt-test".into(),
            limits_override: None,
        },
        None,
        agent::ModelGate::outside_any_workspace("test"),
    );
    let outcome = backend
        .complete(
            &[AgentMessage::User {
                content: "hi".into(),
            }],
            &[],
        )
        .await;
    assert!(matches!(outcome, Err(LlmError::Http(_))), "{outcome:?}");
    Ok(())
}

fn summary_requests(backend: &Scripted) -> usize {
    backend
        .requests()
        .iter()
        .filter(|(_, tools)| *tools == 0)
        .count()
}

fn lookup_turns(turns: usize) -> impl Fn(usize, &[AgentMessage], &[ToolSchema]) -> Reply {
    let main_turns = AtomicUsize::new(0);
    move |_, _, tools| {
        if is_summary_request(tools) {
            return Err(LlmError::InvalidResponse("summary unavailable".into()));
        }
        let n = main_turns.fetch_add(1, Ordering::Relaxed);
        if n < turns {
            reply(
                "",
                vec![call(
                    &format!("t{n}"),
                    "knowledge_lookup",
                    json!({ "query": format!("injection {n}"), "limit": 20 }),
                )],
            )
        } else {
            reply("done", vec![])
        }
    }
}

#[tokio::test]
async fn message_count_alone_never_asks_the_model_for_a_summary() -> TestResult {
    let env = Env::new("127.0.0.1:9")?;
    let backend = Scripted::new(lookup_turns(30));
    let mut config = AutonomousConfig::new("count-only");
    config.max_turns = 40;
    config.max_history_messages = 8;
    let summary = run_autonomous_loop_with_options(
        &backend,
        &config,
        "Probe",
        &env.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await?;
    assert_eq!(summary.stop_reason, StopReason::Answered);
    assert_eq!(summary_requests(&backend), 0);
    assert!(backend.requests().iter().all(|(m, _)| m.len() <= 8 * 4 + 2));
    Ok(())
}

#[tokio::test]
async fn a_failed_summary_is_not_retried_every_turn() -> TestResult {
    let env = Env::new("127.0.0.1:9")?;
    // The window is so small that every request is over 80% of it.
    let backend = Scripted::new(lookup_turns(40)).with_context(4_000);
    let mut config = AutonomousConfig::new("summary-fails");
    config.max_turns = 50;
    config.max_history_messages = 100_000;
    let summary = run_autonomous_loop_with_options(
        &backend,
        &config,
        "Probe",
        &env.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await?;
    assert_eq!(summary.stop_reason, StopReason::Answered);
    let attempts = summary_requests(&backend);
    assert!(
        attempts >= 1,
        "the first overflow of the threshold must try"
    );
    assert!(attempts <= 12, "{attempts} summary requests in 41 turns");
    Ok(())
}

#[tokio::test]
async fn replay_of_a_long_session_stays_in_sync_with_the_recording() -> TestResult {
    let path = temp_db("replay");
    let store = WorkspaceStore::open(&path)?;
    let env = Env::with_store("127.0.0.1:9", store)?;
    let recorder = Scripted::new(|n, _, tools| {
        if is_summary_request(tools) {
            return reply("## Targets and scope\nlab", vec![]);
        }
        if n < 90 {
            reply(
                "",
                vec![call(
                    &format!("t{n}"),
                    "knowledge_lookup",
                    json!({ "query": format!("injection {n}"), "limit": 20 }),
                )],
            )
        } else {
            reply("recorded answer", vec![])
        }
    })
    .with_context(12_000);
    let mut config = AutonomousConfig::new("long-replay");
    config.max_turns = 100;
    config.max_history_messages = 100_000;
    let recorded = run_autonomous_loop_with_options(
        &recorder,
        &config,
        "Probe",
        &env.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await?;
    assert_eq!(recorded.final_answer, "recorded answer");

    let replay =
        agent::ReplayLlmBackend::from_store(&env.store, "long-replay")?.with_limits(ModelLimits {
            context_tokens: 12_000,
            max_output_tokens: 8192,
        });
    let events: Arc<Mutex<Vec<AgentRunEvent>>> = Arc::default();
    let sink = Arc::clone(&events);
    let mut replay_config = config.clone();
    replay_config.session_id = "long-replay-again".into();
    let replayed = run_autonomous_loop_with_options(
        &replay,
        &replay_config,
        "Probe",
        &env.ctx(),
        &AutonomousRunOptions {
            on_event: Some(Arc::new(move |e| {
                if let Ok(mut events) = sink.lock() {
                    events.push(e);
                }
            })),
            ..AutonomousRunOptions::default()
        },
    )
    .await?;
    assert_eq!(replayed.final_answer, "recorded answer");
    assert_eq!(replayed.turns_executed, recorded.turns_executed);
    assert_eq!(replayed.tool_calls_executed, recorded.tool_calls_executed);
    let events = events.lock().map_err(|_| "poisoned")?;
    assert!(
        events.iter().any(|e| matches!(e, AgentRunEvent::Compacted(r)
            if !r.summarized && r.fallback_reason.as_deref().is_some_and(|w| w.contains("replays")))),
        "the replay never compacted, so it proves nothing"
    );
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[test]
fn listed_models_carry_their_real_reply_cap() {
    let cap = |provider, model| ModelLimits::for_model(provider, model).max_output_tokens;
    assert_eq!(
        cap(LlmProviderKind::Anthropic, "claude-3-haiku-20240307"),
        4096
    );
    assert_eq!(
        cap(LlmProviderKind::Anthropic, "claude-3-opus-20240229"),
        4096
    );
    assert_eq!(cap(LlmProviderKind::OpenAiCompatible, "gpt-4-turbo"), 4096);
    assert_eq!(cap(LlmProviderKind::OpenAiCompatible, "gpt-4"), 4096);
    assert_eq!(cap(LlmProviderKind::OpenAiCompatible, "unlisted"), 8192);
}

#[test]
fn an_override_below_the_default_floor_is_sent_as_given() {
    let limits = ModelLimits {
        context_tokens: 8192,
        max_output_tokens: 2048,
    };
    let backend = HttpLlmBackend::new(
        ModelProfile {
            id: "p".into(),
            provider: LlmProviderKind::OpenAiCompatible,
            base_url: "http://127.0.0.1:1/v1/chat/completions".into(),
            model: "gpt-4o".into(),
            limits_override: Some(limits),
        },
        None,
        agent::ModelGate::outside_any_workspace("test"),
    );
    assert_eq!(backend.max_tokens, 2048);
    let body = request_body(
        LlmProviderKind::OpenAiCompatible,
        "gpt-4o",
        limits,
        None,
        &[AgentMessage::User {
            content: "hi".into(),
        }],
        &[],
    );
    assert_eq!(body["max_tokens"], 2048);
    let entry = LlmPoolEntry {
        id: "a".into(),
        name: "a".into(),
        provider: LlmProviderKind::OpenAiCompatible,
        base_url: "http://127.0.0.1:1/v1/chat/completions".into(),
        model: "gpt-4o".into(),
        api_key: None,
        enabled: true,
        priority: 0,
        limits_override: Some(limits),
    };
    assert_eq!(entry.limits(), limits);
    assert_eq!(
        LlmPool::new(
            vec![entry],
            BreakerRegistry::new(),
            agent::ModelGate::outside_any_workspace("test"),
        )
        .limits(),
        limits
    );
}

#[tokio::test]
async fn a_summarizing_backend_reaches_the_summary_with_the_default_config() -> TestResult {
    let env = Env::new("127.0.0.1:9")?;
    let main_turns = AtomicUsize::new(0);
    let backend = Scripted::new(move |_, _, tools| {
        if is_summary_request(tools) {
            return reply("## Targets and scope\nlab", vec![]);
        }
        let n = main_turns.fetch_add(1, Ordering::Relaxed);
        if n < 40 {
            reply(
                "",
                vec![call(
                    &format!("t{n}"),
                    "knowledge_lookup",
                    json!({ "query": format!("injection {n}"), "limit": 20 }),
                )],
            )
        } else {
            reply("done", vec![])
        }
    })
    .with_context(6_000);
    let default = AutonomousConfig::new("default-config");
    let mut config = default.clone();
    config.max_turns = 50;
    assert_eq!(config.max_history_messages, default.max_history_messages);
    let events: Arc<Mutex<Vec<AgentRunEvent>>> = Arc::default();
    let sink = Arc::clone(&events);
    let summary = run_autonomous_loop_with_options(
        &backend,
        &config,
        "Probe",
        &env.ctx(),
        &AutonomousRunOptions {
            on_event: Some(Arc::new(move |e| {
                if let Ok(mut events) = sink.lock() {
                    events.push(e);
                }
            })),
            ..AutonomousRunOptions::default()
        },
    )
    .await?;
    assert_eq!(summary.stop_reason, StopReason::Answered);
    assert!(
        events
            .lock()
            .map_err(|_| "poisoned")?
            .iter()
            .any(|e| matches!(e, AgentRunEvent::Compacted(r) if r.summarized)),
        "the 80% summary never ran"
    );
    // The hard cap is four times the default history length.
    assert!(
        backend
            .requests()
            .iter()
            .all(|(m, _)| m.len() <= default.max_history_messages * 4 + 2)
    );
    Ok(())
}

/// Runs a model that answers every request with `script`, and says how the run ended.
async fn run_looping(
    backend: &Scripted,
    mode: RunMode,
    max_turns: usize,
) -> Result<Result<StopReason, AgentLoopError>, Box<dyn std::error::Error>> {
    let env = Env::new("127.0.0.1:9")?;
    let mut config = AutonomousConfig::new("loop-breaker");
    config.max_turns = max_turns;
    let options = AutonomousRunOptions {
        mode,
        ..AutonomousRunOptions::default()
    };
    Ok(
        run_autonomous_loop_with_options(backend, &config, "Look around", &env.ctx(), &options)
            .await
            .map(|summary| summary.stop_reason),
    )
}

#[tokio::test]
async fn the_third_identical_poll_aborts_the_run() -> TestResult {
    let backend =
        Scripted::new(|n, _, _| reply("", vec![call(&format!("c{n}"), "list_assets", json!({}))]));
    let ended = run_looping(&backend, RunMode::Act, 12).await?;
    assert!(
        matches!(ended, Err(AgentLoopError::LoopAborted { .. })),
        "{ended:?}"
    );
    assert_eq!(backend.requests().len(), 3);
    Ok(())
}

/// One lookup a turn going round `distinct` queries, recording nothing.
fn lookups(distinct: usize) -> Scripted {
    Scripted::new(move |n, _, _| {
        reply(
            "",
            vec![call(
                &format!("c{n}"),
                "knowledge_lookup",
                json!({ "query": format!("CWE-{}", n % distinct), "limit": 1 }),
            )],
        )
    })
}

#[tokio::test]
async fn a_second_stretch_without_progress_or_anything_new_aborts_an_act_run() -> TestResult {
    // A cycle of four is too long for the repeat detector.
    let backend = lookups(4);
    let ended = run_looping(&backend, RunMode::Act, 20).await?;
    assert!(
        matches!(ended, Err(AgentLoopError::LoopAborted { .. })),
        "{ended:?}"
    );
    assert_eq!(backend.requests().len(), 8);

    // A mode that cannot record anything cannot show progress, so it is not judged by it.
    let backend = lookups(4);
    let ended = run_looping(&backend, RunMode::Ask, 12).await?;
    assert!(matches!(ended, Ok(StopReason::TurnLimit)), "{ended:?}");

    // Reading new things records nothing and is not a loop.
    let backend = lookups(usize::MAX);
    let ended = run_looping(&backend, RunMode::Act, 12).await?;
    assert!(matches!(ended, Ok(StopReason::TurnLimit)), "{ended:?}");
    Ok(())
}

/// A provider that reports no usage is still held to the run's token limit.
#[tokio::test]
async fn a_reply_without_usage_counts_against_the_token_limit() -> TestResult {
    let backend = Scripted::new(|_, _, _| {
        Ok(LlmTurnResponse {
            content: "done".into(),
            tool_calls: Vec::new(),
            usage: Usage::Unknown,
            finish: FinishReason::Stop,
        })
    });
    let env = Env::new("127.0.0.1:9")?;
    let mut config = AutonomousConfig::new("unknown-usage");
    config.max_total_tokens = 100;
    let ended = run_autonomous_loop_with_options(
        &backend,
        &config,
        "Look around",
        &env.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await;
    assert!(
        matches!(ended, Err(AgentLoopError::TokenBudgetExceeded { .. })),
        "{ended:?}"
    );
    Ok(())
}

#[tokio::test]
async fn the_record_of_sends_is_told_the_exchanges_a_tool_showed() -> TestResult {
    let env = Env::new("127.0.0.1:9")?;
    let shown = env.store.record_traffic(&domain::TrafficRecord {
        request_body_missing: false,
        id: 0,
        timestamp_ms: 1,
        method: "GET".into(),
        host: "127.0.0.1:9".into(),
        path: "/invoices".into(),
        status_code: 200,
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
    let backend = Scripted::new(|index, _, _| match index {
        0 => reply(
            "",
            vec![call("c1", "search_traffic", json!({ "query": "invoices" }))],
        ),
        _ => reply("done", Vec::new()),
    });
    run_autonomous_loop_with_options(
        &backend,
        &AutonomousConfig::new("refs"),
        "Look",
        &env.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await?;
    let put = backend.put.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(put, [shown]);
    Ok(())
}
