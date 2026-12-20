//! The agent's detection-rule test tool, and the full tool set of a workspace: the native
//! engines and installed plugin actions from the agent crate plus this one. It lives here
//! because the detection runner does, and this crate depends on the agent.

use std::path::Path;

use agent::tools::{NativeTools, PluginTools};
use plugins::{
    CompositeHost, ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolHost, ToolOrigin,
    ToolOutput, ToolRegError,
};
use policy::{ActionRisk, EffectClass};
use serde_json::{Value, json};

use crate::detection_runner::{
    DetectionRuleInput, DetectionRuleKind, DetectionTestCase, run_detection_test_suite,
};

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

/// Every tool a workspace offers: the native engines, the detection test and one tool per
/// action of each installed plugin. Two tools with one name are an error, not a silent drop.
pub fn workspace_tools(workspace: &Path) -> Result<CompositeHost, ToolRegError> {
    let hosts: Vec<Box<dyn ToolHost>> = vec![
        Box::new(NativeTools::new()),
        Box::new(DetectionTools),
        Box::new(PluginTools::load(workspace)?),
    ];
    Ok(CompositeHost::new(hosts))
}

/// The tools that need no installed plugin: the native engines and the detection test.
#[must_use]
pub fn native_tools() -> CompositeHost {
    CompositeHost::new(vec![Box::new(NativeTools::new()), Box::new(DetectionTools)])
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
}
