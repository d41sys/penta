//! The loop reads a binary of the workspace with the same `re_*` tools as the MCP server, and
//! records what it found at an address.

#![allow(clippy::unwrap_used)]

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Mutex;

use agent::{
    AgentMessage, AutonomousConfig, AutonomousContext, AutonomousRunOptions, LlmBackend, LlmError,
    LlmTurnResponse, RunMode, ToolCall, ToolSchema, Usage, run_autonomous_loop_with_options,
};
use domain::re::samples::elf_x86;
use domain::re::{BinaryPlace, content_hash};
use domain::{EventBus, WorkspaceStore};
use policy::ScopePolicy;
use protect::AgentVaultBroker;
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Makes one scripted call a turn, then answers; keeps what it was offered and told.
struct Script {
    calls: Vec<(&'static str, Value)>,
    offered: Mutex<Vec<Vec<String>>>,
    told: Mutex<Vec<AgentMessage>>,
}

impl LlmBackend for Script {
    fn provider_label(&self) -> String {
        "scripted".into()
    }

    fn model_label(&self) -> String {
        "scripted".into()
    }

    fn supports_summary(&self) -> bool {
        false
    }

    fn complete<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            let mut offered = self.offered.lock().unwrap();
            let at = offered.len();
            offered.push(tools.iter().map(|t| t.name.clone()).collect());
            *self.told.lock().unwrap() = messages.to_vec();
            let calls = self.calls.get(at).map(|(name, arguments)| ToolCall {
                id: format!("c{at}"),
                name: (*name).into(),
                arguments: arguments.clone(),
            });
            Ok(LlmTurnResponse {
                content: if calls.is_some() { "" } else { "Done." }.into(),
                tool_calls: calls.into_iter().collect(),
                usage: Usage::Known(Default::default()),
                finish: agent::FinishReason::Stop,
            })
        })
    }
}

impl Script {
    /// Runs the calls in `mode` over the workspace folder `dir`.
    async fn run(
        calls: Vec<(&'static str, Value)>,
        mode: RunMode,
        dir: &Path,
        store: &WorkspaceStore,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::run_under(&ScopePolicy::default(), calls, mode, dir, store).await
    }

    async fn run_under(
        policy: &ScopePolicy,
        calls: Vec<(&'static str, Value)>,
        mode: RunMode,
        dir: &Path,
        store: &WorkspaceStore,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let script = Self {
            calls,
            offered: Mutex::default(),
            told: Mutex::default(),
        };
        let ctx = AutonomousContext {
            logins: &agent::RunLogins::default(),
            policy,
            store,
            blobs: None,
            bus: &EventBus::new(),
            vault: &AgentVaultBroker::ephemeral(),
            proxy: None,
        };
        let options = AutonomousRunOptions {
            mode,
            workspace_dir: Some(dir.to_path_buf()),
            ..AutonomousRunOptions::default()
        };
        let config = AutonomousConfig::new("binary-run");
        run_autonomous_loop_with_options(&script, &config, "Read the binary", &ctx, &options)
            .await?;
        Ok(script)
    }

    fn result(&self, call: usize) -> String {
        let id = format!("c{call}");
        self.told
            .lock()
            .unwrap()
            .iter()
            .find_map(|m| match m {
                AgentMessage::ToolResult {
                    tool_call_id,
                    content,
                    ..
                } if *tool_call_id == id => Some(content.clone()),
                _ => None,
            })
            .unwrap_or_default()
    }

    fn was_offered(&self, turn: usize, tool: &str) -> bool {
        self.offered.lock().unwrap()[turn].iter().any(|t| t == tool)
    }
}

#[tokio::test]
async fn a_read_only_run_decompiles_a_binary_of_the_workspace_and_no_file_outside_it() -> TestResult
{
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("ws");
    std::fs::create_dir(&dir)?;
    let (elf, at) = elf_x86();
    std::fs::write(dir.join("app"), &elf)?;
    std::fs::write(temp.path().join("outside"), &elf)?;
    let handle = content_hash(&elf)[..16].to_string();
    let main = format!("{:#x}", at.main);

    let run = Script::run(
        vec![
            ("re_load", json!({ "path": "../outside" })),
            ("re_load", json!({ "path": "app" })),
            ("re_decompile", json!({ "handle": handle, "address": main })),
            (
                "re_rename",
                json!({ "handle": handle, "address": main, "name": "renamed" }),
            ),
        ],
        RunMode::Ask,
        &dir,
        &WorkspaceStore::open_in_memory()?,
    )
    .await?;

    assert!(run.result(0).contains("error"), "{}", run.result(0));
    assert!(!run.was_offered(1, "re_decompile"), "nothing is loaded yet");
    assert!(run.was_offered(2, "re_decompile"));
    let code = run.result(2);
    assert!(
        code.contains(&format!("{:x}", at.helper)),
        "main calls the helper: {code}"
    );
    assert!(!run.was_offered(3, "re_rename"));
    assert!(run.result(3).contains("did not run"), "{}", run.result(3));
    Ok(())
}

#[tokio::test]
async fn a_run_reads_scripts_modules_manifests_and_two_builds_of_a_program() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (elf, _) = elf_x86();
    std::fs::write(dir.path().join("old"), &elf)?;
    std::fs::write(dir.path().join("new"), &elf)?;
    std::fs::write(dir.path().join("mod.wasm"), b"\0asm\x01\0\0\0")?;
    std::fs::write(
        dir.path().join("AndroidManifest.xml"),
        b"\x03\x00\x08\x00\x08\x00\x00\x00",
    )?;
    let urls: String = (0..200)
        .map(|n| format!("var u{n} = 'https://h{n}.example/{}';\n", "a".repeat(150)))
        .collect();
    std::fs::write(dir.path().join("app.js"), urls)?;
    let run = Script::run(
        vec![
            ("re_wasm", json!({ "path": "mod.wasm" })),
            (
                "re_android_manifest",
                json!({ "path": "AndroidManifest.xml" }),
            ),
            ("re_compare", json!({ "old": "old", "new": "new" })),
            (
                "re_deobfuscate_js",
                json!({ "path": "app.js", "limit": 200 }),
            ),
        ],
        RunMode::Ask,
        dir.path(),
        &WorkspaceStore::open_in_memory()?,
    )
    .await?;

    for call in 0..3 {
        let told = run.result(call);
        assert!(!told.contains("error"), "{told}");
        assert!(told.contains("\"total\""), "{told}");
    }
    let script = run.result(3);
    assert!(script.contains("https://h0.example/"), "{script}");
    assert!(script.contains("[Cut: the first"), "{script}");
    assert!(script.contains("`source_offset`"), "{script}");
    assert!(script.len() < 26 * 1024, "{} bytes", script.len());
    Ok(())
}

#[tokio::test]
async fn a_run_under_the_passive_lock_names_nothing() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (elf, at) = elf_x86();
    std::fs::write(dir.path().join("app"), &elf)?;
    let handle = content_hash(&elf)[..16].to_string();
    let main = format!("{:#x}", at.main);
    let run = Script::run_under(
        &ScopePolicy::default().with_passive_only_lock(true),
        vec![
            ("re_load", json!({ "path": "app" })),
            (
                "re_rename",
                json!({ "handle": handle, "address": main, "name": "renamed" }),
            ),
            ("re_functions", json!({ "handle": handle })),
        ],
        RunMode::Act,
        dir.path(),
        &WorkspaceStore::open_in_memory()?,
    )
    .await?;
    let refused = run.result(1);
    assert!(refused.contains("passive_only_lock"), "{refused}");
    assert!(!run.result(2).contains("renamed"), "{}", run.result(2));
    Ok(())
}

#[tokio::test]
async fn an_acting_run_records_a_weakness_at_an_address_as_a_candidate() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (elf, at) = elf_x86();
    std::fs::write(dir.path().join("app"), &elf)?;
    let store = WorkspaceStore::open_in_memory()?;
    let blake3 = content_hash(&elf);
    let run = Script::run(
        vec![
            ("re_load", json!({ "path": "app" })),
            (
                "record_finding",
                json!({
                    "title": "Unchecked call",
                    "cwe": "CWE-252",
                    "severity": "low",
                    "summary": "The helper's answer is not checked.",
                    "counterevidence": "none found",
                    "evidence": [{
                        "file": "app",
                        "blake3": blake3,
                        "address": format!("{:#x}", at.call_site),
                        "quote": format!("call FUN_{:x}", at.helper),
                    }]
                }),
            ),
        ],
        RunMode::Act,
        dir.path(),
        &store,
    )
    .await?;

    assert!(run.was_offered(1, "record_finding"));
    let findings = store.list_findings()?;
    assert_eq!(findings.len(), 1, "{}", run.result(1));
    assert_eq!(findings[0].status, "candidate");
    let place = findings[0].asset_id.as_deref().and_then(BinaryPlace::parse);
    assert_eq!(place.map(|p| p.address), Some(at.call_site));
    Ok(())
}
