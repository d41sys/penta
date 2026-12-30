//! Operator control over an agent run: per-call approval with redirects, goal mode, conversation
//! history, and cancellation.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent::{
    AgentMessage, AgentRunEvent, AutonomousConfig, AutonomousContext, AutonomousRunOptions,
    FINISH_GOAL_TOOL, LlmBackend, LlmError, LlmTurnResponse, StopReason, ToolCall, ToolDecision,
    ToolSchema, Usage, run_autonomous_loop_with_options,
};
use domain::{EventBus, TrafficTool, WorkspaceStore};
use policy::ScopePolicy;
use protect::AgentVaultBroker;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Replies with the scripted turns in order and records every conversation it was sent.
struct ScriptedLlm {
    turns: Mutex<Vec<LlmTurnResponse>>,
    seen: Mutex<Vec<Vec<AgentMessage>>>,
}

impl ScriptedLlm {
    fn new(mut turns: Vec<LlmTurnResponse>) -> Self {
        turns.reverse();
        Self {
            turns: Mutex::new(turns),
            seen: Mutex::new(Vec::new()),
        }
    }

    fn seen(&self) -> Vec<Vec<AgentMessage>> {
        self.seen.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

impl LlmBackend for ScriptedLlm {
    fn provider_label(&self) -> String {
        "scripted".into()
    }

    fn model_label(&self) -> String {
        "scripted".into()
    }

    /// Like a replay: old turns are dropped by message count, never summarized.
    fn supports_summary(&self) -> bool {
        false
    }

    fn complete<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        _tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(mut seen) = self.seen.lock() {
                seen.push(messages.to_vec());
            }
            self.turns
                .lock()
                .ok()
                .and_then(|mut t| t.pop())
                .ok_or_else(|| LlmError::InvalidResponse("script exhausted".into()))
        })
    }
}

fn turn(content: &str, calls: Vec<ToolCall>) -> LlmTurnResponse {
    LlmTurnResponse {
        content: content.into(),
        tool_calls: calls,
        usage: Usage::Known(Default::default()),
        finish: agent::FinishReason::Stop,
    }
}

fn call(id: &str, name: &str, arguments: serde_json::Value) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: name.into(),
        arguments,
    }
}

async fn start_target() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    .await;
            });
        }
    });
    Ok(addr)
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

#[tokio::test]
async fn approved_calls_run_rejections_redirect_and_goal_mode_runs_to_finish() -> TestResult {
    let addr = start_target().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let vault = AgentVaultBroker::ephemeral();
    let ctx = AutonomousContext {
        logins: &agent::RunLogins::default(),
        policy: &policy,
        store: &store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        proxy: None,
    };
    let backend = ScriptedLlm::new(vec![
        turn(
            "Checking both endpoints.",
            vec![
                call(
                    "c1",
                    "http_request",
                    json!({ "method": "GET", "url": format!("http://{addr}/a") }),
                ),
                call(
                    "c2",
                    "http_request",
                    json!({ "method": "GET", "url": format!("http://{addr}/b") }),
                ),
            ],
        ),
        turn("Looks fine so far.", vec![]),
        turn(
            "",
            vec![call(
                "c3",
                FINISH_GOAL_TOOL,
                json!({ "status": "achieved", "summary": "/a answers 200; /b was not tested" }),
            )],
        ),
    ]);
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let options = AutonomousRunOptions {
        goal: Some("Map the endpoints".into()),
        approver: Some(Arc::new(|call: ToolCall| {
            Box::pin(async move {
                if call.arguments["url"]
                    .as_str()
                    .is_some_and(|u| u.ends_with("/b"))
                {
                    ToolDecision::Reject {
                        message: Some("leave /b alone today".into()),
                    }
                } else {
                    ToolDecision::Allow
                }
            })
        })),
        on_event: Some(Arc::new(move |event| {
            if let Ok(mut e) = sink.lock() {
                e.push(event);
            }
        })),
        ..AutonomousRunOptions::default()
    };
    let config = AutonomousConfig::new("goal-run");
    let summary =
        run_autonomous_loop_with_options(&backend, &config, "Map the endpoints", &ctx, &options)
            .await?;

    assert_eq!(summary.stop_reason, StopReason::GoalAchieved);
    assert_eq!(summary.final_answer, "/a answers 200; /b was not tested");
    assert_eq!(summary.tool_calls_executed, 1);

    let seen = backend.seen();
    let after_tools = seen.get(1).ok_or("second turn missing")?;
    assert!(tool_result(after_tools, "c1").is_some_and(|r| r.contains("200")));
    assert!(tool_result(after_tools, "c2").is_some_and(|r| r.contains("leave /b alone today")));
    let after_answer = seen.get(2).ok_or("third turn missing")?;
    assert!(
        matches!(after_answer.last(), Some(AgentMessage::User { content }) if content.contains(FINISH_GOAL_TOOL)),
        "a reply without tools in goal mode is answered with a nudge"
    );
    // The reply may have asked a question: the nudge must not read as the person's answer.
    assert!(
        matches!(after_answer.last(), Some(AgentMessage::User { content })
            if content.contains("Automatic message") && content.contains("gives no permission")),
        "{:?}",
        after_answer.last()
    );

    let traffic = store.list_traffic(10)?;
    assert_eq!(traffic.len(), 1, "the rejected call sent nothing");
    assert_eq!(traffic[0].tool, TrafficTool::Agent);
    assert_eq!(traffic[0].path, "/a");

    let events = events.lock().map(|e| e.clone()).unwrap_or_default();
    assert!(events.contains(&AgentRunEvent::Assistant {
        content: "Checking both endpoints.".into()
    }));
    assert!(events.iter().any(|e| matches!(e,
        AgentRunEvent::ToolResult { call_id, rejected: true, .. } if call_id == "c2")));

    // The next prompt continues the same conversation.
    assert!(
        matches!(summary.messages.first(), Some(AgentMessage::User { content }) if content == "Map the endpoints")
    );
    let follow_up = ScriptedLlm::new(vec![turn("Earlier I mapped /a.", vec![])]);
    let next = run_autonomous_loop_with_options(
        &follow_up,
        &AutonomousConfig::new("goal-run"),
        "What did you find?",
        &ctx,
        &AutonomousRunOptions {
            history: summary.messages.clone(),
            ..AutonomousRunOptions::default()
        },
    )
    .await?;
    assert_eq!(next.stop_reason, StopReason::Answered);
    let sent = follow_up.seen().pop().ok_or("no turn")?;
    assert_eq!(
        sent.iter()
            .filter(|m| matches!(m, AgentMessage::System { .. }))
            .count(),
        1
    );
    assert!(tool_result(&sent, "c2").is_some());
    assert!(
        matches!(sent.last(), Some(AgentMessage::User { content }) if content == "What did you find?")
    );
    Ok(())
}

#[tokio::test]
async fn cancel_stops_a_run_waiting_for_approval() -> TestResult {
    let policy = ScopePolicy::new(vec!["127.0.0.1:9".into()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let vault = AgentVaultBroker::ephemeral();
    let ctx = AutonomousContext {
        logins: &agent::RunLogins::default(),
        policy: &policy,
        store: &store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        proxy: None,
    };
    let backend = ScriptedLlm::new(vec![turn(
        "",
        vec![
            call(
                "c1",
                "http_request",
                json!({ "url": "http://127.0.0.1:9/" }),
            ),
            call("c2", "search_traffic", json!({ "query": "x" })),
        ],
    )]);
    let cancel = Arc::new(AtomicBool::new(false));
    let trigger = Arc::clone(&cancel);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        trigger.store(true, Ordering::Relaxed);
    });
    let options = AutonomousRunOptions {
        cancel: Some(cancel),
        approver: Some(Arc::new(|_| Box::pin(std::future::pending()))),
        ..AutonomousRunOptions::default()
    };
    let started = Instant::now();
    let summary = run_autonomous_loop_with_options(
        &backend,
        &AutonomousConfig::new("cancel-run"),
        "Probe",
        &ctx,
        &options,
    )
    .await?;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(summary.stop_reason, StopReason::Cancelled);
    assert_eq!(summary.tool_calls_executed, 0);
    // Every call still gets a result, so the conversation can be continued.
    for id in ["c1", "c2"] {
        assert!(tool_result(&summary.messages, id).is_some_and(|r| r.contains("Not run")));
    }
    Ok(())
}

#[tokio::test]
async fn long_history_is_trimmed_without_losing_the_current_prompt() -> TestResult {
    let policy = ScopePolicy::new(vec!["127.0.0.1:9".into()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let vault = AgentVaultBroker::ephemeral();
    let ctx = AutonomousContext {
        logins: &agent::RunLogins::default(),
        policy: &policy,
        store: &store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        proxy: None,
    };
    let mut history = Vec::new();
    for i in 0..30 {
        history.push(AgentMessage::User {
            content: format!("old prompt {i}"),
        });
        history.push(AgentMessage::Assistant {
            content: String::new(),
            tool_calls: vec![call(
                &format!("h{i}"),
                "search_traffic",
                json!({ "query": "x" }),
            )],
        });
        history.push(AgentMessage::ToolResult {
            tool_call_id: format!("h{i}"),
            name: "search_traffic".into(),
            content: "none".into(),
        });
        history.push(AgentMessage::Assistant {
            content: format!("old answer {i}"),
            tool_calls: Vec::new(),
        });
    }
    // The previous run stopped right after a goal nudge.
    history.push(AgentMessage::User {
        content: "Keep working toward the goal.".into(),
    });
    let mut turns: Vec<_> = (0..6)
        .map(|i| {
            turn(
                "",
                vec![call(
                    &format!("n{i}"),
                    "search_traffic",
                    json!({ "query": format!("q{i}") }),
                )],
            )
        })
        .collect();
    turns.push(turn("done", vec![]));
    let backend = ScriptedLlm::new(turns);
    let mut config = AutonomousConfig::new("long");
    config.max_history_messages = 8;
    let summary = run_autonomous_loop_with_options(
        &backend,
        &config,
        "CURRENT PROMPT",
        &ctx,
        &AutonomousRunOptions {
            history,
            ..AutonomousRunOptions::default()
        },
    )
    .await?;
    assert_eq!(summary.stop_reason, StopReason::Answered);

    let seen = backend.seen();
    assert_eq!(seen.len(), 7);
    for (i, sent) in seen.iter().enumerate() {
        assert!(matches!(sent.first(), Some(AgentMessage::System { .. })));
        assert!(
            sent.iter().any(|m| matches!(m, AgentMessage::User { content } if content.contains("CURRENT PROMPT"))),
            "turn {i} lost the current prompt"
        );
        assert!(
            !sent.iter().any(
                |m| matches!(m, AgentMessage::User { content } if content.contains("old prompt 0"))
            ),
            "turn {i} still carries the oldest history"
        );
        assert!(
            sent.windows(2)
                .all(|w| !matches!(w, [AgentMessage::User { .. }, AgentMessage::User { .. }])),
            "turn {i} has two user messages in a row"
        );
        assert!(sent.len() <= 12, "turn {i} sent {} messages", sent.len());
    }
    Ok(())
}

/// A result that says an issue was found is not erased by a later clean one.
#[tokio::test]
async fn a_clean_coverage_result_does_not_erase_a_reported_one() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    store.upsert_finding(
        &domain::FindingRecord {
            id: "F-1".into(),
            title: "Another user's order".into(),
            severity: "high".into(),
            vuln_class: "CWE-639".into(),
            status: "candidate".into(),
            asset_id: None,
            traffic_id: None,
            summary: "GET /orders/{id} gives another user's order".into(),
            poc_script: None,
            created_at_ms: 1,
        },
        domain::VerdictSource::Agent,
    )?;
    let policy = ScopePolicy::new(vec![], vec![], true);
    let bus = EventBus::new();
    let vault = AgentVaultBroker::ephemeral();
    let ctx = AutonomousContext {
        logins: &agent::RunLogins::default(),
        policy: &policy,
        store: &store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        proxy: None,
    };
    let record = |id: &str, outcome: &str| {
        call(
            id,
            "record_coverage",
            json!({ "surface": "/orders/{id}", "risk_area": "IDOR", "outcome": outcome,
                "finding_id": "F-1", "reason": "r" }),
        )
    };
    let backend = ScriptedLlm::new(vec![
        turn(
            "",
            vec![
                record("c1", "reported"),
                record("c2", "not_applicable"),
                record("c3", "needs_followup"),
            ],
        ),
        turn("done", vec![]),
    ]);
    let summary = run_autonomous_loop_with_options(
        &backend,
        &AutonomousConfig::new("coverage"),
        "Check orders",
        &ctx,
        &AutonomousRunOptions::default(),
    )
    .await?;
    for id in ["c2", "c3"] {
        let said = tool_result(&summary.messages, id).ok_or("no result")?;
        assert!(said.contains("reported result stands"), "{said}");
    }
    let rows = store.list_coverage_entries()?;
    assert_eq!(
        rows.iter().map(|r| r.outcome.as_str()).collect::<Vec<_>>(),
        ["reported"]
    );

    // Once the gate or the person dismisses the finding, nothing is reported any more.
    for (by, id) in [("gate", "c4"), ("person", "c5")] {
        match by {
            "gate" => {
                store.set_findings_lane(&["F-1".to_string()], domain::FindingLane::Refuted)?
            }
            _ => store.set_findings_triage_state(&["F-1".to_string()], "false_positive")?,
        };
        let mut row = rows[0].clone();
        row.updated_at_ms += 1;
        store.upsert_coverage_entry(&row)?;
        let backend = ScriptedLlm::new(vec![
            turn("", vec![record(id, "not_applicable")]),
            turn("done", vec![]),
        ]);
        let summary = run_autonomous_loop_with_options(
            &backend,
            &AutonomousConfig::new("coverage"),
            "Check orders again",
            &ctx,
            &AutonomousRunOptions::default(),
        )
        .await?;
        let said = tool_result(&summary.messages, id).ok_or("no result")?;
        assert!(said.starts_with("Recorded coverage"), "{by}: {said}");
        assert_eq!(store.list_coverage_entries()?[0].outcome, "not_applicable");
        // Back to a finding that stands, for the next one.
        store.set_findings_lane(&["F-1".to_string()], domain::FindingLane::Candidate)?;
        store.set_findings_triage_state(&["F-1".to_string()], "pending")?;
    }
    Ok(())
}

/// A run that ends on the nudge leaves it last; what the person says next is theirs alone.
#[tokio::test]
async fn an_unanswered_nudge_is_not_joined_to_the_persons_next_message() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec![], vec![], true);
    let bus = EventBus::new();
    let vault = AgentVaultBroker::ephemeral();
    let ctx = AutonomousContext {
        logins: &agent::RunLogins::default(),
        policy: &policy,
        store: &store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        proxy: None,
    };
    let mut config = AutonomousConfig::new("asks");
    config.max_turns = 1;
    let options = AutonomousRunOptions {
        goal: Some("Test host A".into()),
        ..AutonomousRunOptions::default()
    };
    let asked = run_autonomous_loop_with_options(
        &ScriptedLlm::new(vec![turn("May I test host B?", vec![])]),
        &config,
        "Test host A",
        &ctx,
        &options,
    )
    .await?;
    let backend = ScriptedLlm::new(vec![turn("ok", vec![])]);
    run_autonomous_loop_with_options(
        &backend,
        &config,
        "No, stay on A",
        &ctx,
        &AutonomousRunOptions {
            history: asked.messages,
            ..options
        },
    )
    .await?;
    let seen = backend.seen();
    let first = seen.first().ok_or("no request")?;
    assert!(
        matches!(first.last(), Some(AgentMessage::User { content }) if content == "No, stay on A"),
        "{:?}",
        first.last()
    );
    Ok(())
}
