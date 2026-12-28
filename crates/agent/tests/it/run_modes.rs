//! What each run mode lets the model do: Mentor sends no tool definitions and refuses a call the
//! model makes anyway, Ask and Plan offer only the tools that read the workspace, and the
//! request a run sends is the one `preview_request` counted.

use std::pin::Pin;
use std::sync::{Arc, Mutex};

use agent::{
    AgentMessage, AgentRunEvent, AutonomousConfig, AutonomousContext, AutonomousRunOptions,
    LlmBackend, LlmError, LlmProviderKind, LlmTurnResponse, ModelLimits, RunMode, ToolCall,
    ToolSchema, Usage, estimate_request_tokens, preview_request, request_body,
    run_autonomous_loop_with_options,
};
use domain::{EventBus, WorkspaceStore};
use policy::ScopePolicy;
use protect::AgentVaultBroker;
use serde_json::json;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Replies with the scripted turns in order; records the tools and messages of each call.
struct Recorder {
    turns: Mutex<Vec<LlmTurnResponse>>,
    seen: Mutex<Vec<(Vec<AgentMessage>, Vec<ToolSchema>)>>,
}

impl Recorder {
    fn new(mut turns: Vec<LlmTurnResponse>) -> Self {
        turns.reverse();
        Self {
            turns: Mutex::new(turns),
            seen: Mutex::new(Vec::new()),
        }
    }
}

impl LlmBackend for Recorder {
    fn provider_label(&self) -> String {
        "recorder".into()
    }

    fn model_label(&self) -> String {
        "recorder".into()
    }

    fn complete<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(mut seen) = self.seen.lock() {
                seen.push((messages.to_vec(), tools.to_vec()));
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

async fn run(
    mode: RunMode,
    backend: &Recorder,
    events: &Arc<Mutex<Vec<AgentRunEvent>>>,
) -> TestResult {
    let policy = ScopePolicy::new(vec![], vec![], true);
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
    let sink = Arc::clone(events);
    let options = AutonomousRunOptions {
        mode,
        on_event: Some(Arc::new(move |e| {
            if let Ok(mut all) = sink.lock() {
                all.push(e);
            }
        })),
        ..AutonomousRunOptions::default()
    };
    run_autonomous_loop_with_options(
        backend,
        &AutonomousConfig::new("modes"),
        "Why does IDOR matter?",
        &ctx,
        &options,
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn mentor_sends_no_tools_and_a_call_it_makes_anyway_does_not_run() -> TestResult {
    let backend = Recorder::new(vec![
        turn(
            "",
            vec![ToolCall {
                id: "c1".into(),
                name: "http_request".into(),
                arguments: json!({ "url": "http://127.0.0.1:9/" }),
            }],
        ),
        turn(
            "IDOR means the server trusts an id the caller picked.",
            vec![],
        ),
    ]);
    let events = Arc::new(Mutex::new(Vec::new()));
    run(RunMode::Mentor, &backend, &events).await?;

    let seen = backend.seen.lock().map_err(|e| e.to_string())?;
    assert!(seen.len() == 2 && seen.iter().all(|(_, tools)| tools.is_empty()));
    let AgentMessage::System { content } = &seen[0].0[0] else {
        return Err("no system prompt".into());
    };
    assert!(content.contains("security mentor") && !content.contains("verify_poc"));
    let events = events.lock().map_err(|e| e.to_string())?;
    assert!(events.iter().any(|e| matches!(
        e,
        AgentRunEvent::ToolResult { rejected: true, result, .. }
            if result.contains("not available in this mode")
    )));
    Ok(())
}

#[tokio::test]
async fn ask_and_plan_offer_only_the_tools_that_read_the_workspace() -> TestResult {
    for mode in [RunMode::Ask, RunMode::Plan] {
        let backend = Recorder::new(vec![turn("Done.", vec![])]);
        run(mode, &backend, &Arc::default()).await?;
        let seen = backend.seen.lock().map_err(|e| e.to_string())?;
        let mut names: Vec<&str> = seen[0].1.iter().map(|t| t.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "api_map",
                "knowledge_lookup",
                "list_assets",
                "list_roles",
                "search_run_history",
                "search_traffic"
            ],
            "{mode:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn the_request_a_run_sends_is_the_one_the_preview_counted() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let config = AutonomousConfig::new("preview");
    for mode in [RunMode::Act, RunMode::Mentor] {
        let options = AutonomousRunOptions {
            mode,
            ..AutonomousRunOptions::default()
        };
        let preview = preview_request(&config, "Why does IDOR matter?", &store, &options, None);
        let counted = estimate_request_tokens(&request_body(
            LlmProviderKind::OpenAiCompatible,
            "m",
            ModelLimits::DEFAULT,
            None,
            &preview.messages,
            &preview.tools,
        ));

        let backend = Recorder::new(vec![turn("Done.", vec![])]);
        run(mode, &backend, &Arc::default()).await?;
        let seen = backend.seen.lock().map_err(|e| e.to_string())?;
        let sent = estimate_request_tokens(&request_body(
            LlmProviderKind::OpenAiCompatible,
            "m",
            ModelLimits::DEFAULT,
            None,
            &seen[0].0,
            &seen[0].1,
        ));
        assert_eq!(counted, sent, "{mode:?}");
    }
    Ok(())
}
