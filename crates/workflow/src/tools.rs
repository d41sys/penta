//! The agent's detection-rule test and root-cause tools, and the full tool set of a workspace: the native
//! engines and installed plugin actions from the agent crate plus this one. It lives here
//! because the detection runner does, and this crate depends on the agent.

use std::path::Path;

use agent::tools::{NativeTools, PluginTools};
use plugins::{
    CompositeHost, ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolHost, ToolOrigin,
    ToolOutput, ToolRegError, preflight,
};
use policy::{ActionRisk, EffectClass};
use serde_json::{Value, json};

use crate::detection_runner::{
    DetectionRuleInput, DetectionRuleKind, DetectionTestCase, run_detection_test_suite,
};
use crate::rootcause::{ExplainRequest, explain_poc};

/// Name of the root-cause tool.
pub const TRACE_ROOT_CAUSE_TOOL: &str = "trace_root_cause";

/// Largest binary the root-cause tool reads from the source folder.
const MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;

/// Explains a stored PoC: the chain from the evidence to the bug, every step cited and checked.
#[derive(Debug, Default, Clone, Copy)]
pub struct RootCauseTools;

fn root_cause_descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: TRACE_ROOT_CAUSE_TOOL.to_string(),
        description: "Trace the root cause of a stored PoC and keep it. A web PoC is followed from a recorded exchange \
                      to the route, the handler, the functions it calls and the sink in the source folder; a crash PoC \
                      from its crash report to the faulting instruction and the calls above it in a binary of the source \
                      folder (`binary`, a path relative to it). Every step is a claim that cites a source line, bytes, an \
                      exchange or a crash frame, and is re-checked before it is shown; steps whose citation does not hold \
                      are counted in `left out` and not shown. The root cause is stored (against `finding_id` when given). \
                      Reads files and the workspace only: it never contacts the target. `depth` 1 is a summary, 2 the path, \
                      3 the path with the code."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "poc_id": { "type": "string", "description": "The stored PoC's id (poc-...)." },
                "traffic_id": { "type": "integer", "description": "The History item a web PoC starts from; defaults to the first one the PoC's own reproduction recorded." },
                "binary": { "type": "string", "description": "Path inside the source folder of the program a crash PoC crashed." },
                "finding_id": { "type": "string", "description": "Store the root cause against this finding." },
                "rule": { "type": "string", "description": "Prefer this built-in rule when the handler has several flows." },
                "depth": { "type": "integer", "minimum": 1, "maximum": 3, "description": "1 summary (default), 2 path, 3 path with code." }
            },
            "required": ["poc_id"],
            "additionalProperties": false
        }),
        effect: ToolEffect {
            risk: ActionRisk::Passive,
            class: EffectClass::Read,
            reaches_target: false,
            writes_workspace: true,
        },
        origin: ToolOrigin::Native,
        tags: plugins::tags(["binary", "web", "code"]),
        targets: Vec::new(),
    }
}

impl ToolHost for RootCauseTools {
    fn descriptors(&self) -> Vec<ToolDescriptor> {
        vec![root_cause_descriptor()]
    }

    fn call<'a>(&'a self, name: &'a str, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            if name != TRACE_ROOT_CAUSE_TOOL {
                return Err(ToolError::Unknown(name.to_string()));
            }
            preflight(&root_cause_descriptor(), args, cx.policy, cx.approved)?;
            let invalid = |m: &str| ToolError::InvalidArguments(m.to_string());
            let text = |key: &str| -> Result<Option<&str>, ToolError> {
                match args.get(key) {
                    None | Some(Value::Null) => Ok(None),
                    Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.trim())),
                    Some(_) => Err(ToolError::InvalidArguments(format!(
                        "'{key}' must be non-empty text"
                    ))),
                }
            };
            let poc_id = text("poc_id")?.ok_or_else(|| invalid("'poc_id' is required"))?;
            let traffic_id = match args.get("traffic_id") {
                None | Some(Value::Null) => None,
                Some(v) => Some(
                    v.as_i64()
                        .ok_or_else(|| invalid("'traffic_id' must be an integer"))?,
                ),
            };
            let depth = match args.get("depth") {
                None | Some(Value::Null) => 1,
                Some(v) => v
                    .as_u64()
                    .and_then(|d| u8::try_from(d).ok())
                    .filter(|d| (1..=3).contains(d))
                    .ok_or_else(|| invalid("'depth' must be 1, 2 or 3"))?,
            };
            let root = cx.repo_root.ok_or_else(|| {
                ToolError::Failed("no source folder is set for this workspace".into())
            })?;
            let repo = domain::code_review::ConfinedRepo::open(root)
                .map_err(|e| ToolError::Failed(e.to_string()))?;
            let binary = match text("binary")? {
                Some(path) => Some(
                    repo.read_file_bytes_with_limit(path, MAX_BINARY_BYTES)
                        .map_err(|e| ToolError::Failed(format!("{path}: {e}")))?,
                ),
                None => None,
            };
            let finding_id = text("finding_id")?;
            let rule = text("rule")?;
            let never = std::sync::atomic::AtomicBool::new(false);
            let cancel = cx.cancel.unwrap_or(&never);
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|d| i64::try_from(d.as_millis()).ok())
                .unwrap_or(0);
            let done = tokio::task::block_in_place(|| {
                explain_poc(
                    cx.store,
                    &repo,
                    &ExplainRequest {
                        poc_id,
                        traffic_id,
                        binary: binary.as_deref(),
                        finding_id,
                        rule,
                        depth,
                    },
                    now_ms,
                    cancel,
                )
            })
            .map_err(|e| ToolError::Failed(e.to_string()))?;
            let w = &done.walkthrough;
            let mut out = format!(
                "Root cause of {poc_id} stored as #{}: {} claim(s), {} left out.\n",
                done.stored_id,
                done.root_cause.claims.len(),
                w.dropped
            );
            for l in &w.lines {
                match &l.claim {
                    Some(id) => out.push_str(&format!("[{id}] {}\n", l.text)),
                    None => out.push_str(&format!("{}\n", l.text)),
                }
            }
            if w.dropped > 0 {
                out.push_str(&format!(
                    "({} claim(s) left out: their citation did not hold when re-checked)\n",
                    w.dropped
                ));
            }
            Ok(ToolOutput {
                text: out,
                finding: None,
                is_error: false,
            })
        })
    }
}

/// Name of the tool.
pub const DETECTION_TEST_TOOL: &str = "detection_test";

/// Tests a Sigma, YARA or Falco rule against positive and benign fixtures.
#[derive(Debug, Default, Clone, Copy)]
pub struct DetectionTools;

fn descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: DETECTION_TEST_TOOL.to_string(),
        description: "Test a detection rule before it ships. Give the rule (`kind`: sigma, yara or falco, and its `source` \
                      text) and fixtures: each case says whether the rule must match it (`expected_match`) and carries \
                      the event as `payload` (a JSON object string for Sigma and Falco, text for YARA, or `payload_hex` \
                      for bytes). Returns true and false positives, precision, recall and per-case results."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "kind": { "type": "string", "enum": ["sigma", "yara", "falco"] },
                "source": { "type": "string" },
                "cases": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "description": { "type": "string" },
                            "expected_match": { "type": "boolean" },
                            "payload": { "type": "string" },
                            "payload_hex": { "type": "string" }
                        },
                        "required": ["id", "expected_match"],
                        "additionalProperties": false
                    }
                }
            },
            "required": ["kind", "source", "cases"],
            "additionalProperties": false
        }),
        effect: ToolEffect {
            risk: ActionRisk::Passive,
            class: EffectClass::Read,
            reaches_target: false,
            writes_workspace: false,
        },
        origin: ToolOrigin::Native,
        tags: plugins::tags(["detection"]),
        targets: Vec::new(),
    }
}

impl ToolHost for DetectionTools {
    fn descriptors(&self) -> Vec<ToolDescriptor> {
        vec![descriptor()]
    }

    fn call<'a>(&'a self, name: &'a str, args: &'a Value, _cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            if name != DETECTION_TEST_TOOL {
                return Err(ToolError::Unknown(name.to_string()));
            }
            let invalid = |m: String| ToolError::InvalidArguments(m);
            let kind = match args.get("kind").and_then(Value::as_str) {
                Some("sigma") => DetectionRuleKind::Sigma,
                Some("yara") => DetectionRuleKind::Yara,
                Some("falco") => DetectionRuleKind::Falco,
                _ => return Err(invalid("'kind' must be sigma, yara or falco".to_string())),
            };
            let source = args
                .get("source")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("'source' is required".to_string()))?
                .to_string();
            let cases: Vec<DetectionTestCase> =
                serde_json::from_value(args.get("cases").cloned().unwrap_or(Value::Null))
                    .map_err(|e| invalid(format!("'cases' is not a list of fixtures: {e}")))?;
            let rule = DetectionRuleInput { kind, source };
            let report =
                tokio::task::spawn_blocking(move || run_detection_test_suite(&rule, &cases))
                    .await
                    .map_err(|e| ToolError::Failed(e.to_string()))?
                    .map_err(|e| ToolError::Failed(e.to_string()))?;
            let text = serde_json::to_string_pretty(&report)
                .map_err(|e| ToolError::Failed(e.to_string()))?;
            Ok(ToolOutput {
                text,
                finding: None,
                is_error: !report.passed,
            })
        })
    }
}

/// Every tool a workspace offers: the native engines, the detection test, the root-cause trace
/// and one tool per action of each installed plugin. Two tools with one name are an error, not a silent drop.
pub fn workspace_tools(workspace: &Path) -> Result<CompositeHost, ToolRegError> {
    let hosts: Vec<Box<dyn ToolHost>> = vec![
        Box::new(NativeTools::new()),
        Box::new(DetectionTools),
        Box::new(RootCauseTools),
        Box::new(PluginTools::load(workspace)?),
    ];
    Ok(CompositeHost::new(hosts))
}

/// The tools that need no installed plugin: the native engines, the detection test and the
/// root-cause trace.
#[must_use]
pub fn native_tools() -> CompositeHost {
    CompositeHost::new(vec![
        Box::new(NativeTools::new()),
        Box::new(DetectionTools),
        Box::new(RootCauseTools),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy::{EgressPacer, NoiseProfile, ScopePolicy};

    const RULE: &str = "title: Encoded PowerShell\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    CommandLine|contains: '-enc'\n  condition: selection\nlevel: high\n";

    async fn run(args: Value) -> Result<ToolOutput, ToolError> {
        let store = domain::WorkspaceStore::open_in_memory()
            .map_err(|e| ToolError::Failed(e.to_string()))?;
        let policy = ScopePolicy::default();
        let pacer = EgressPacer::from_profile(NoiseProfile::Balanced);
        let effects = policy::EffectRules::default();
        let cx = ToolCx {
            policy: &policy,
            store: &store,
            blobs: None,
            bus: None,
            pacer: &pacer,
            workspace: None,
            repo_root: None,
            proxy_url: None,
            proxy_ca_spki: None,
            effects: &effects,
            approved: false,
            cancel: None,
            job_egress: None,
        };
        DetectionTools.call(DETECTION_TEST_TOOL, &args, &cx).await
    }

    #[tokio::test]
    async fn a_rule_that_matches_its_positive_and_spares_the_benign_passes() -> Result<(), ToolError>
    {
        let out = run(json!({
            "kind": "sigma",
            "source": RULE,
            "cases": [
                { "id": "attack", "expected_match": true, "payload": "{\"CommandLine\":\"powershell -enc AAAA\"}" },
                { "id": "benign", "expected_match": false, "payload": "{\"CommandLine\":\"powershell -File ok.ps1\"}" }
            ]
        }))
        .await?;
        assert!(!out.is_error, "{}", out.text);
        let report: Value =
            serde_json::from_str(&out.text).map_err(|e| ToolError::Failed(e.to_string()))?;
        assert_eq!(
            (report["tp"].as_u64(), report["tn"].as_u64()),
            (Some(1), Some(1))
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_rule_that_misses_its_positive_is_reported_as_failing() -> Result<(), ToolError> {
        let out = run(json!({
            "kind": "sigma",
            "source": RULE,
            "cases": [
                { "id": "attack", "expected_match": true, "payload": "{\"CommandLine\":\"cmd /c dir\"}" }
            ]
        }))
        .await?;
        assert!(out.is_error, "{}", out.text);
        assert!(out.text.contains("\"fn_count\": 1"), "{}", out.text);
        Ok(())
    }

    const EXPRESS: &str = "const express = require('express');\nconst app = express();\n\nfunction runQuery(sql) {\n  return db.query(sql);\n}\n\napp.get('/api/products/search', (req, res) => {\n  res.json(runQuery(\"SELECT * FROM products WHERE name LIKE '%\" + req.query.q + \"%'\"));\n});\n";

    fn store_with_poc(
        kind: &str,
        input: Option<&[u8]>,
    ) -> Result<domain::WorkspaceStore, ToolError> {
        use base64::Engine;
        let store = domain::WorkspaceStore::open_in_memory()
            .map_err(|e| ToolError::Failed(e.to_string()))?;
        let artifact = json!({
            "id": "poc-t1", "source_sha256": "x", "kind": kind, "status": "ready",
            "input_b64": input.map(|b| base64::engine::general_purpose::STANDARD.encode(b)),
        });
        store
            .put_poc_artifact(&domain::PocArtifactRow {
                id: "poc-t1".into(),
                source_sha256: "x".into(),
                kind: kind.into(),
                status: "ready".into(),
                artifact_json: artifact.to_string(),
                finding_id: None,
                created_at_ms: 1,
            })
            .map_err(|e| ToolError::Failed(e.to_string()))?;
        Ok(store)
    }

    fn record(store: &domain::WorkspaceStore, path: &str) -> Result<i64, ToolError> {
        store
            .record_traffic(&domain::TrafficRecord {
                id: 0,
                timestamp_ms: 1,
                method: "GET".into(),
                host: "127.0.0.1".into(),
                path: path.into(),
                status_code: 500,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: String::new(),
                response_headers_json: String::new(),
                scheme: domain::TrafficScheme::Http,
                tool: domain::TrafficTool::Poc,
                http_version: "HTTP/1.1".into(),
                state: domain::TrafficState::default(),
                state_reason: String::new(),
            })
            .map_err(|e| ToolError::Failed(e.to_string()))
    }

    async fn trace(
        store: &domain::WorkspaceStore,
        dir: &Path,
        args: Value,
    ) -> Result<ToolOutput, ToolError> {
        let policy = ScopePolicy::default();
        let pacer = EgressPacer::from_profile(NoiseProfile::Balanced);
        let effects = policy::EffectRules::default();
        let cx = ToolCx {
            policy: &policy,
            store,
            blobs: None,
            bus: None,
            pacer: &pacer,
            workspace: None,
            repo_root: Some(dir),
            proxy_url: None,
            proxy_ca_spki: None,
            effects: &effects,
            approved: false,
            cancel: None,
            job_egress: None,
        };
        RootCauseTools.call(TRACE_ROOT_CAUSE_TOOL, &args, &cx).await
    }

    fn scratch(tag: &str) -> Result<std::path::PathBuf, ToolError> {
        let dir = std::env::temp_dir().join(format!("penta-rc-tool-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| ToolError::Failed(e.to_string()))?;
        Ok(dir)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_web_poc_is_traced_stored_and_summarised_with_nothing_left_out()
    -> Result<(), ToolError> {
        let dir = scratch("web")?;
        std::fs::write(dir.join("app.js"), EXPRESS)
            .map_err(|e| ToolError::Failed(e.to_string()))?;
        let store = store_with_poc("curl", None)?;
        let id = record(&store, "/api/products/search?q=%27")?;
        let (finding, _) = store
            .upsert_finding_dedup_with_fingerprint(
                &domain::FindingRecord {
                    id: "f-1".into(),
                    title: "SQL injection".into(),
                    severity: "high".into(),
                    vuln_class: "CWE-89".into(),
                    status: "candidate".into(),
                    asset_id: None,
                    traffic_id: Some(id),
                    summary: String::new(),
                    poc_script: None,
                    created_at_ms: 1,
                },
                "fp-1",
            )
            .map_err(|e| ToolError::Failed(e.to_string()))?;
        let out = trace(
            &store,
            &dir,
            json!({ "poc_id": "poc-t1", "traffic_id": id, "finding_id": finding }),
        )
        .await?;
        assert!(!out.is_error, "{}", out.text);
        assert!(out.text.contains("0 left out"), "{}", out.text);
        assert!(out.text.contains("[inferred from"), "{}", out.text);
        let stored = store
            .latest_root_cause(Some(&finding), None)
            .map_err(|e| ToolError::Failed(e.to_string()))?;
        assert!(stored.is_some());
        // An exchange the source has no route for is an error, not a guess.
        let other = record(&store, "/nope")?;
        let err = trace(
            &store,
            &dir,
            json!({ "poc_id": "poc-t1", "traffic_id": other }),
        )
        .await;
        assert!(matches!(err, Err(ToolError::Failed(m)) if m.contains("no route")));
        // Unknown PoC, bad depth, binary outside the source folder.
        for bad in [
            json!({ "poc_id": "poc-nope" }),
            json!({ "poc_id": "poc-t1", "depth": 9 }),
            json!({ "poc_id": "poc-t1", "binary": "../outside" }),
        ] {
            assert!(trace(&store, &dir, bad.clone()).await.is_err(), "{bad}");
        }
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_crash_poc_is_traced_to_the_faulting_instruction_in_the_binary()
    -> Result<(), ToolError> {
        use domain::re::samples::{ELF_TEXT, elf64};
        let dir = scratch("crash")?;
        // `crash_here`: push rbp; mov rbp, rsp; mov [rdi], rsi; pop rbp; ret
        let mut code = vec![0xcc; 0x20];
        code[..9].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x37, 0x5d, 0xc3]);
        let elf = elf64(
            0x3e,
            ELF_TEXT,
            &code,
            b"pad\0",
            &[("crash_here", ELF_TEXT, 2)],
        );
        std::fs::write(dir.join("prog"), &elf).map_err(|e| ToolError::Failed(e.to_string()))?;
        let trace_text = format!(
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc {pc:#x}\nWRITE of size 8 at 0x6020\n    #0 {pc:#x} in crash_here /src/a.c:4:3\n",
            pc = ELF_TEXT + 4
        );
        let store = store_with_poc("crash", Some(trace_text.as_bytes()))?;
        let out = trace(
            &store,
            &dir,
            json!({ "poc_id": "poc-t1", "binary": "prog", "depth": 2 }),
        )
        .await?;
        assert!(out.text.contains("0 left out"), "{}", out.text);
        assert!(
            out.text.contains("48 89 37"),
            "the faulting instruction's bytes: {}",
            out.text
        );
        // A crash PoC without its binary says what is missing.
        let err = trace(&store, &dir, json!({ "poc_id": "poc-t1" })).await;
        assert!(matches!(err, Err(ToolError::Failed(m)) if m.contains("binary")));
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    #[test]
    fn the_root_cause_tool_is_a_passive_read_in_the_native_tools() {
        let d = native_tools()
            .descriptors()
            .into_iter()
            .find(|d| d.name == TRACE_ROOT_CAUSE_TOOL)
            .map(|d| (d.effect.risk, d.effect.reaches_target));
        assert_eq!(d, Some((ActionRisk::Passive, false)));
    }
}
