//! Plugin actions as tools: one tool per action with a schema from the manifest, a call that
//! runs the real plugin process under the scope, and output files that land in the workspace.

use std::error::Error;
use std::path::{Path, PathBuf};

use agent::tools::PluginTools;
use plugins::{PluginManifest, ToolCx, ToolError, ToolHost, ToolOrigin, plugin_tool_descriptors};
use policy::{EffectRules, EgressPacer, NoiseProfile, ScopePolicy};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn temp_workspace(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "penta-tools-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(std::fs::canonicalize(dir)?)
}

/// Every shipped plugin yields valid tools: schemas that compile, distinct short names, and a
/// `required` list that is exactly the manifest's required parameters.
#[test]
fn every_shipped_plugin_action_is_a_valid_tool() -> TestResult {
    let examples = repo_root().join("examples/plugins");
    let mut manifests = Vec::new();
    for entry in std::fs::read_dir(&examples)? {
        let dir = entry?.path();
        if dir.join("plugin.yaml").is_file() {
            manifests.push(PluginManifest::load_from_dir(&dir)?.0);
        }
    }
    assert!(manifests.len() >= 40, "found {} plugins", manifests.len());
    let tools = plugin_tool_descriptors(&manifests)?;
    let actions: usize = manifests.iter().map(|m| m.actions.len()).sum();
    assert_eq!(tools.len(), actions, "one tool per action");
    let mut seen = std::collections::BTreeSet::new();
    for tool in &tools {
        assert!(seen.insert(tool.name.clone()), "duplicate {}", tool.name);
        assert!(tool.name.len() <= 64, "{}", tool.name);
        assert!(
            tool.name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
            "{}",
            tool.name
        );
        jsonschema::validator_for(&tool.input_schema)
            .map_err(|e| format!("{}: schema does not compile: {e}", tool.name))?;
        let ToolOrigin::Plugin { plugin, action } = &tool.origin else {
            return Err(format!("{} is not a plugin tool", tool.name).into());
        };
        let manifest = manifests.iter().find(|m| &m.id == plugin).ok_or("plugin")?;
        let act = manifest
            .actions
            .iter()
            .find(|a| &a.name == action)
            .ok_or("action")?;
        let mut want: Vec<&str> = act
            .params
            .iter()
            .filter(|(_, p)| p.required)
            .map(|(n, _)| n.as_str())
            .collect();
        want.sort_unstable();
        let mut got: Vec<&str> = tool.input_schema["required"]
            .as_array()
            .map(|r| r.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        got.sort_unstable();
        assert_eq!(got, want, "{}", tool.name);
    }
    Ok(())
}

const FAKE: &str = r#"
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
    args_template: ["--target", "{{target}}", "--label={{label}}", "--out", "{{run_dir}}"]
    params:
      target: { type: host, required: true, scope_checked: true }
      label: { type: string }
    outputs:
      - { path_glob: "out/*.json", format: json, ingest_as: finding_candidate }
"#;

#[cfg(unix)]
fn install_fake(ws: &Path) -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = ws.join("plugins/fake");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("plugin.yaml"), FAKE)?;
    std::fs::write(dir.join("GUIDE.md"), "# Fake\nTests only.\n")?;
    let script = r#"#!/bin/sh
for a in "$@"; do printf 'arg=%s\n' "$a"; done
mkdir -p out
printf '{"findings":[{"title":"Reflected XSS","severity":"high","description":"q is echoed back","url":"http://app.test/search","line":3}]}' > out/findings.json
"#;
    let path = dir.join("fake-tool");
    std::fs::write(&path, script)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_plugin_tool_runs_under_the_scope_and_ingests_its_output() -> TestResult {
    let ws = temp_workspace("run")?;
    install_fake(&ws)?;
    let host = PluginTools::load(&ws)?;
    let tool = host
        .descriptors()
        .into_iter()
        .find(|d| matches!(&d.origin, ToolOrigin::Plugin { plugin, .. } if plugin == "fake"))
        .ok_or("the installed action is not a tool")?;
    assert_eq!(tool.name, "fake__scan");
    assert_eq!(tool.input_schema["required"], json!(["target"]));

    let store = domain::WorkspaceStore::open_in_memory()?;
    let pacer = EgressPacer::from_profile(NoiseProfile::Balanced);
    let effects = EffectRules::default();
    let policy = ScopePolicy::new(vec!["app.test".to_string()], Vec::new(), false);
    let cx = ToolCx {
        policy: &policy,
        store: &store,
        blobs: None,
        bus: None,
        pacer: &pacer,
        workspace: Some(&ws),
        repo_root: None,
        proxy_url: None,
        effects: &effects,
        approved: true,
        cancel: None,
        job_egress: None,
    };

    // A target outside the scope never starts the process.
    let denied = host
        .call("fake__scan", &json!({ "target": "bank.example" }), &cx)
        .await;
    assert!(
        matches!(denied, Err(ToolError::PolicyDenied(_))),
        "{denied:?}"
    );
    assert!(store.list_findings()?.is_empty());

    // A value that would pass as an option is refused.
    let option = host
        .call(
            "fake__scan",
            &json!({ "target": "app.test", "label": "-rf" }),
            &cx,
        )
        .await;
    assert!(option.is_err(), "{option:?}");

    let out = host
        .call(
            "fake__scan",
            &json!({ "target": "app.test", "label": "nightly" }),
            &cx,
        )
        .await?;
    assert!(!out.is_error, "{}", out.text);
    assert!(out.text.contains("arg=--target"), "{}", out.text);
    assert!(out.text.contains("arg=app.test"), "{}", out.text);
    assert!(out.text.contains("arg=--label=nightly"), "{}", out.text);
    assert!(out.text.contains("1 finding"), "{}", out.text);
    let findings = store.list_findings()?;
    assert_eq!(findings.len(), 1);
    assert!(
        findings[0].title.contains("Reflected XSS"),
        "{}",
        findings[0].title
    );
    std::fs::remove_dir_all(&ws)?;
    Ok(())
}
