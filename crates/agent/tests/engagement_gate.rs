//! The engagement a run works under: no active record, no run; and the effect gate decides per
//! tool call whether it runs, asks the operator, or is refused.

mod common;

use std::pin::Pin;
use std::sync::{Arc, Mutex};

use agent::{
    AgentLoopError, AgentMessage, AgentRunEvent, AutonomousConfig, AutonomousContext,
    AutonomousRunOptions, CredentialVault, LlmBackend, LlmError, LlmTurnResponse, TokenUsage,
    ToolCall, ToolDecision, ToolSchema, run_autonomous_loop_with_options,
};
use domain::{EventBus, WorkspaceStore};
use policy::{ApprovalRuleAction, EffectAction, Engagement, ScopePolicy};
use serde_json::json;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Script {
    turns: Mutex<Vec<LlmTurnResponse>>,
    calls: Mutex<usize>,
}

impl Script {
    fn new(mut turns: Vec<LlmTurnResponse>) -> Self {
        turns.reverse();
        Self {
            turns: Mutex::new(turns),
            calls: Mutex::new(0),
        }
    }

    fn model_calls(&self) -> usize {
        self.calls.lock().map(|c| *c).unwrap_or(0)
    }
}

impl LlmBackend for Script {
    fn provider_label(&self) -> String {
        "script".into()
    }

    fn model_label(&self) -> String {
        "script".into()
    }

    fn complete<'a>(
        &'a self,
        _messages: &'a [AgentMessage],
        _tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(mut n) = self.calls.lock() {
                *n += 1;
            }
            self.turns
                .lock()
                .ok()
                .and_then(|mut t| t.pop())
                .ok_or_else(|| LlmError::InvalidResponse("script exhausted".into()))
        })
    }
}

fn http(id: &str, method: &str) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "http_request".into(),
        arguments: json!({ "method": method, "url": "http://127.0.0.1:9/api/items/1" }),
    }
}

fn turn(calls: Vec<ToolCall>) -> LlmTurnResponse {
    LlmTurnResponse {
        content: String::new(),
        tool_calls: calls,
        usage: TokenUsage::default(),
        finish: Default::default(),
    }
}

struct Outcome {
    summary: Result<agent::AutonomousRunSummary, AgentLoopError>,
    events: Vec<AgentRunEvent>,
}

async fn run(
    backend: &Script,
    policy: &ScopePolicy,
    options: AutonomousRunOptions,
) -> Result<Outcome, Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let vault = CredentialVault::generate_ephemeral();
    let ctx = AutonomousContext {
        policy,
        store: &store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        vault_broker: None,
        proxy_url: None,
    };
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let options = AutonomousRunOptions {
        on_event: Some(Arc::new(move |e| {
            if let Ok(mut all) = sink.lock() {
                all.push(e);
            }
        })),
        ..options
    };
    let summary = run_autonomous_loop_with_options(
        backend,
        &AutonomousConfig::new("gate"),
        "Check the items API",
        &ctx,
        &options,
    )
    .await;
    let events = events.lock().map(|e| e.clone()).unwrap_or_default();
    Ok(Outcome { summary, events })
}

fn tool_results(events: &[AgentRunEvent]) -> Vec<(String, bool, String)> {
    events
        .iter()
        .filter_map(|e| match e {
            AgentRunEvent::ToolResult {
                call_id,
                result,
                rejected,
            } => Some((call_id.clone(), *rejected, result.clone())),
            _ => None,
        })
        .collect()
}

fn lab_policy() -> ScopePolicy {
    ScopePolicy::new(vec!["127.0.0.1:9".to_string()], vec![], true)
}

fn with(engagement: Arc<Engagement>) -> AutonomousRunOptions {
    AutonomousRunOptions::new().with_engagement(engagement)
}

#[tokio::test]
async fn a_run_needs_an_engagement_that_is_in_force() -> TestResult {
    let backend = Script::new(vec![turn(vec![http("c1", "GET")])]);
    let missing = run(&backend, &lab_policy(), AutonomousRunOptions::new()).await?;
    assert!(matches!(
        missing.summary,
        Err(AgentLoopError::Engagement(policy::EngagementError::Missing))
    ));

    let mut over = (*common::active_engagement()).clone();
    over.not_after_ms = 1;
    let expired = run(&backend, &lab_policy(), with(Arc::new(over))).await?;
    assert!(matches!(
        expired.summary,
        Err(AgentLoopError::Engagement(
            policy::EngagementError::Expired { .. }
        ))
    ));

    let mut migrated = (*common::active_engagement()).clone();
    migrated.authorizer = policy::Authorizer::unset();
    let unset = run(&backend, &lab_policy(), with(Arc::new(migrated))).await?;
    assert!(unset.summary.is_err());
    assert_eq!(backend.model_calls(), 0, "the model was never called");
    Ok(())
}

#[tokio::test]
async fn reads_run_mutations_ask_and_destructive_calls_are_refused() -> TestResult {
    let script = || {
        Script::new(vec![
            turn(vec![
                http("get", "GET"),
                http("post", "POST"),
                http("delete", "DELETE"),
            ]),
            turn(vec![]),
        ])
    };

    // No operator to ask: the read runs, the mutation does not, the delete is refused.
    let backend = script();
    let out = run(&backend, &lab_policy(), with(common::active_engagement())).await?;
    let summary = out.summary?;
    assert_eq!(summary.tool_calls_executed, 1);
    let results = tool_results(&out.events);
    assert!(!results[0].1, "GET ran: {results:?}");
    assert!(results[1].1 && results[1].2.contains("needs the operator's approval"));
    assert!(results[2].1 && results[2].2.contains("Refused by the engagement rules"));
    let verdicts: Vec<_> = out
        .events
        .iter()
        .filter_map(|e| match e {
            AgentRunEvent::ToolCall { effect, .. } => effect.as_ref().map(|v| v.action),
            _ => None,
        })
        .collect();
    assert_eq!(
        verdicts,
        [EffectAction::Allow, EffectAction::Ask, EffectAction::Block]
    );
    let previews: Vec<_> = out
        .events
        .iter()
        .filter_map(|e| match e {
            AgentRunEvent::ToolCall { effect, .. } => effect.as_ref()?.preview.as_ref(),
            _ => None,
        })
        .collect();
    assert_eq!(
        previews.len(),
        2,
        "allow and ask carry a preview, block does not"
    );

    // The operator approves everything and has a saved Allow rule for every call: the
    // mutation runs, the delete is still refused.
    let backend = script();
    let options = AutonomousRunOptions {
        approver: Some(Arc::new(|_| Box::pin(async { ToolDecision::Allow }))),
        approval_rule: Some(Arc::new(|_| Some(ApprovalRuleAction::Allow))),
        ..with(common::active_engagement())
    };
    let out = run(&backend, &lab_policy(), options).await?;
    assert_eq!(out.summary?.tool_calls_executed, 2);
    let results = tool_results(&out.events);
    assert!(!results[1].1, "POST ran once approved: {results:?}");
    assert!(results[2].1, "DELETE is refused whatever the approvals say");
    Ok(())
}

#[tokio::test]
async fn the_passive_lock_admits_reads_only() -> TestResult {
    let backend = Script::new(vec![
        turn(vec![http("get", "GET"), http("post", "POST")]),
        turn(vec![]),
    ]);
    let locked = lab_policy().with_passive_only_lock(true);
    let options = AutonomousRunOptions {
        approver: Some(Arc::new(|_| Box::pin(async { ToolDecision::Allow }))),
        ..with(common::active_engagement())
    };
    let out = run(&backend, &locked, options).await?;
    assert_eq!(out.summary?.tool_calls_executed, 1);
    let results = tool_results(&out.events);
    assert!(!results[0].1);
    assert!(
        results[1].1 && results[1].2.contains("passive-only"),
        "{results:?}"
    );
    Ok(())
}

fn dry(id: &str, method: &str) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "http_request".into(),
        arguments: json!({
            "method": method,
            "url": "http://127.0.0.1:9/api/items/1",
            "dry_run": true
        }),
    }
}

#[tokio::test]
async fn a_warned_class_runs_unattended_and_the_model_is_told() -> TestResult {
    let mut warned = (*common::active_engagement()).clone();
    warned.rules.effects = warned
        .rules
        .effects
        .clone()
        .with(policy::EffectClass::Mutate, EffectAction::Warn);
    let backend = Script::new(vec![
        turn(vec![http("post", "POST"), http("get", "GET")]),
        turn(vec![]),
    ]);
    let out = run(&backend, &lab_policy(), with(Arc::new(warned))).await?;
    assert_eq!(
        out.summary?.tool_calls_executed, 2,
        "no operator was needed"
    );
    let results = tool_results(&out.events);
    assert!(!results[0].1, "the warned call ran: {results:?}");
    assert!(
        results[0].2.contains("[POLICY NOTE]") && results[0].2.contains("with a warning"),
        "{results:?}"
    );
    assert!(
        !results[1].2.contains("[POLICY NOTE]"),
        "a read is not flagged"
    );
    Ok(())
}

#[tokio::test]
async fn a_dry_run_reports_the_gate_and_never_runs_the_call() -> TestResult {
    let backend = Script::new(vec![
        turn(vec![
            dry("post", "POST"),
            dry("delete", "DELETE"),
            dry("get", "GET"),
        ]),
        turn(vec![]),
    ]);
    let out = run(&backend, &lab_policy(), with(common::active_engagement())).await?;
    assert_eq!(out.summary?.tool_calls_executed, 0, "nothing ran");
    let results = tool_results(&out.events);
    assert!(
        results.iter().all(|(_, rejected, _)| !rejected),
        "{results:?}"
    );
    assert!(
        results[0].2.contains("Dry run")
            && results[0].2.contains("Effect class: mutate")
            && results[0].2.contains("no operator is available"),
        "{results:?}"
    );
    assert!(results[1].2.contains("it would be refused"), "{results:?}");
    assert!(results[2].2.contains("it would run at once"), "{results:?}");
    Ok(())
}

#[tokio::test]
async fn warn_survives_a_serde_round_trip_and_sits_between_allow_and_ask() -> TestResult {
    let rules: policy::EffectRules =
        serde_json::from_value(json!({ "mutate": "warn", "noisy": "ask" }))?;
    assert_eq!(
        rules.action(policy::EffectClass::Mutate),
        EffectAction::Warn
    );
    assert_eq!(serde_json::to_value(EffectAction::Warn)?, json!("warn"));
    assert!(EffectAction::Allow < EffectAction::Warn && EffectAction::Warn < EffectAction::Ask);
    Ok(())
}

#[tokio::test]
async fn a_run_scoped_to_a_change_set_lists_and_reads_only_the_changed_files() -> TestResult {
    let dir = std::env::temp_dir().join(format!("penta-repo-scope-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/changed.rs"), "fn changed() {}\n")?;
    std::fs::write(dir.join("src/untouched.rs"), "fn untouched() {}\n")?;
    let read = |id: &str, path: &str| ToolCall {
        id: id.into(),
        name: "read_repo_file".into(),
        arguments: json!({ "path": path }),
    };
    let backend = Script::new(vec![
        turn(vec![
            ToolCall {
                id: "list".into(),
                name: "list_repo_files".into(),
                arguments: json!({}),
            },
            read("r1", "src/changed.rs"),
            read("r2", "src/untouched.rs"),
            read("r3", "./src/untouched.rs"),
        ]),
        turn(vec![]),
    ]);
    let options = with(common::active_engagement())
        .with_repo_root(&dir)
        .with_repo_scope(Arc::new(["src/changed.rs".to_string()].into()));
    let out = run(&backend, &lab_policy(), options).await?;
    out.summary?;
    let results = tool_results(&out.events);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        results[0].2.contains("src/changed.rs") && !results[0].2.contains("untouched"),
        "{results:?}"
    );
    assert!(results[1].2.contains("fn changed"), "{results:?}");
    assert!(
        results[2].2.contains("not part of the change set"),
        "{results:?}"
    );
    assert!(
        results[3].2.contains("not part of the change set"),
        "a ./ prefix does not escape the scope: {results:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_scoped_listing_names_a_changed_file_that_a_full_walk_would_cut_off() -> TestResult {
    let dir = std::env::temp_dir().join(format!("penta-repo-scope-big-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("a"))?;
    for i in 0..650 {
        std::fs::write(dir.join(format!("a/f{i:04}.txt")), "x")?;
    }
    std::fs::create_dir_all(dir.join("zz"))?;
    std::fs::write(dir.join("zz/late.rs"), "fn late() {}\n")?;
    let backend = Script::new(vec![
        turn(vec![ToolCall {
            id: "list".into(),
            name: "list_repo_files".into(),
            arguments: json!({ "limit": 500 }),
        }]),
        turn(vec![]),
    ]);
    let scope: std::collections::BTreeSet<String> =
        ["zz/late.rs".to_string(), "gone.rs".to_string()].into();
    let options = with(common::active_engagement())
        .with_repo_root(&dir)
        .with_repo_scope(Arc::new(scope));
    let out = run(&backend, &lab_policy(), options).await?;
    out.summary?;
    let results = tool_results(&out.events);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(results[0].2.contains("zz/late.rs"), "{results:?}");
    assert!(
        !results[0].2.contains("gone.rs"),
        "a deleted file is not listed"
    );
    assert!(!results[0].2.contains("a/f0000"), "{results:?}");
    Ok(())
}

#[tokio::test]
async fn a_dry_run_applies_the_saved_rule_and_names_a_taint_hold() -> TestResult {
    let backend = Script::new(vec![turn(vec![dry("post", "POST")]), turn(vec![])]);
    let options = AutonomousRunOptions {
        approver: Some(Arc::new(|_| Box::pin(async { ToolDecision::Allow }))),
        approval_rule: Some(Arc::new(|_| Some(ApprovalRuleAction::Allow))),
        ..with(common::active_engagement())
    };
    let out = run(&backend, &lab_policy(), options).await?;
    let results = tool_results(&out.events);
    assert!(results[0].2.contains("it would run at once"), "{results:?}");
    assert!(!results[0].2.contains("Taint hold"), "no taint yet");
    Ok(())
}
