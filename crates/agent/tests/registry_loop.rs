//! Registry tools in the agent loop: a session lists one tool per plugin action plus the native
//! set, Ask and Plan keep only the read-only ones, and a call goes through the engagement gate.

mod common;

use std::pin::Pin;
use std::sync::{Arc, Mutex};

use agent::tools::{NativeTools, PluginTools};
use agent::{
    AgentMessage, AgentRunEvent, AutonomousConfig, AutonomousContext, AutonomousRunOptions,
    CredentialVault, LlmBackend, LlmError, LlmTurnResponse, RunMode, TokenUsage, ToolCall,
    ToolSchema, run_autonomous_loop_with_options,
};
use domain::{EventBus, WorkspaceStore};
use plugins::{CompositeHost, ToolHost};
use policy::ScopePolicy;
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
        usage: TokenUsage::default(),
        finish: agent::FinishReason::Stop,
    }
}

fn install_fake_plugin(ws: &std::path::Path) -> TestResult {
    let dir = ws.join("plugins/fake");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("plugin.yaml"),
        r#"
apiVersion: penta/v1
id: fake
name: Fake tool
version: 1.0.0
summary: A fake tool used by the tests.
license: MIT
risk: passive
guide: GUIDE.md
runtime:
  tier: 3
  network: none
  filesystem: workspace_ro
  host:
    command: ["{{plugin_dir}}/fake-tool"]
actions:
  - name: scan
    description: Scan a host.
    risk: passive
    args_template: ["--target", "{{target}}"]
    params:
      target: { type: host, required: true, scope_checked: true }
"#,
    )?;
    std::fs::write(dir.join("GUIDE.md"), "# Fake\n")?;
    std::fs::write(dir.join("fake-tool"), "#!/bin/sh\n")?;
    Ok(())
}

fn registry(ws: &std::path::Path) -> Result<Arc<dyn ToolHost>, Box<dyn std::error::Error>> {
    Ok(Arc::new(CompositeHost::new(vec![
        Box::new(NativeTools::new()),
        Box::new(PluginTools::load(ws)?),
    ])))
}

async fn run(
    mode: RunMode,
    backend: &Recorder,
    events: &Arc<Mutex<Vec<AgentRunEvent>>>,
    tools: Arc<dyn ToolHost>,
) -> TestResult {
    let policy = ScopePolicy::new(vec![], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let vault = CredentialVault::generate_ephemeral();
    let ctx = AutonomousContext {
        policy: &policy,
        store: &store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        vault_broker: None,
        proxy_url: None,
    };
    let sink = Arc::clone(events);
    let options = AutonomousRunOptions {
        mode,
        on_event: Some(Arc::new(move |e| {
            if let Ok(mut all) = sink.lock() {
                all.push(e);
            }
        })),
        engagement: Some(common::active_engagement()),
        ..AutonomousRunOptions::default()
    }
    .with_tools(tools);
    run_autonomous_loop_with_options(
        backend,
        &AutonomousConfig::new("registry"),
        "Check the target.",
        &ctx,
        &options,
    )
    .await?;
    Ok(())
}

fn offered(backend: &Recorder) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let seen = backend.seen.lock().map_err(|e| e.to_string())?;
    Ok(seen[0].1.iter().map(|t| t.name.clone()).collect())
}

#[tokio::test]
async fn a_session_lists_the_native_tools_and_one_tool_per_plugin_action() -> TestResult {
    let ws = std::env::temp_dir().join(format!("penta-loop-act-{}", std::process::id()));
    install_fake_plugin(&ws)?;
    let backend = Recorder::new(vec![turn("done", vec![])]);
    run(RunMode::Act, &backend, &Arc::default(), registry(&ws)?).await?;
    let names = offered(&backend)?;
    for native in [
        "active_scan",
        "intruder_attack",
        "oast_create_payload",
        "oast_poll",
        "race_burst",
        "desync_probe",
        "browser_xss_check",
        "code_review",
        "secret_scan",
        "tls_grade",
        "cve_lookup",
        "fake__scan",
        "plugin_job_status",
        "http_request",
    ] {
        assert!(
            names.iter().any(|n| n == native),
            "{native} missing from {names:?}"
        );
    }
    std::fs::remove_dir_all(&ws)?;
    Ok(())
}

#[tokio::test]
async fn ask_and_plan_keep_only_registry_tools_that_read() -> TestResult {
    let ws = std::env::temp_dir().join(format!("penta-loop-ask-{}", std::process::id()));
    install_fake_plugin(&ws)?;
    for mode in [RunMode::Ask, RunMode::Plan] {
        let backend = Recorder::new(vec![turn("done", vec![])]);
        run(mode, &backend, &Arc::default(), registry(&ws)?).await?;
        let names = offered(&backend)?;
        for read in ["secret_scan", "cve_lookup", "oast_poll"] {
            assert!(
                names.iter().any(|n| n == read),
                "{read} missing from {names:?}"
            );
        }
        for acting in [
            "active_scan",
            "race_burst",
            "oast_create_payload",
            "fake__scan",
            "code_review",
        ] {
            assert!(
                !names.iter().any(|n| n == acting),
                "{acting} offered in {mode:?}"
            );
        }
    }
    std::fs::remove_dir_all(&ws)?;
    Ok(())
}

#[tokio::test]
async fn a_registry_call_is_gated_and_its_result_is_framed() -> TestResult {
    let ws = std::env::temp_dir().join(format!("penta-loop-gate-{}", std::process::id()));
    std::fs::create_dir_all(&ws)?;
    let backend = Recorder::new(vec![
        turn(
            "",
            vec![
                ToolCall {
                    id: "c1".into(),
                    name: "race_burst".into(),
                    arguments: json!({ "url": "http://bank.example/transfer" }),
                },
                ToolCall {
                    id: "c2".into(),
                    name: "cve_lookup".into(),
                    arguments: json!({ "cve_id": "CVE-2021-44228" }),
                },
            ],
        ),
        turn("done", vec![]),
    ]);
    let events = Arc::new(Mutex::new(Vec::new()));
    run(RunMode::Act, &backend, &events, registry(&ws)?).await?;
    let events = events.lock().map_err(|e| e.to_string())?;
    let result = |id: &str| {
        events.iter().find_map(|e| match e {
            AgentRunEvent::ToolResult {
                call_id,
                result,
                rejected,
            } if call_id == id => Some((result.clone(), *rejected)),
            _ => None,
        })
    };
    let (refused, rejected) = result("c1").ok_or("no result for the race call")?;
    assert!(rejected && refused.contains("Refused"), "{refused}");
    let (looked_up, rejected) = result("c2").ok_or("no result for the lookup")?;
    assert!(!rejected, "{looked_up}");
    assert!(looked_up.contains("<untrusted_data nonce="), "{looked_up}");
    assert!(looked_up.contains("CVE-2021-44228"), "{looked_up}");
    std::fs::remove_dir_all(&ws)?;
    Ok(())
}
