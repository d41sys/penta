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
        proxy_ca_spki: None,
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

const SLOW: &str = r#"
apiVersion: penta/v1
id: slow
name: Slow tool
version: 1.0.0
summary: A long-running fake tool used by the tests.
license: MIT
risk: passive
guide: GUIDE.md
runtime:
  tier: 3
  network: none
  filesystem: workspace_ro
  host:
    command: ["{{plugin_dir}}/slow-tool"]
actions:
  - name: watch
    description: Watch a host.
    risk: passive
    long_running: true
    args_template: ["--target", "{{target}}"]
    params:
      target: { type: host, required: true, scope_checked: true }
"#;

#[cfg(unix)]
fn install_slow(ws: &Path) -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = ws.join("plugins/slow");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("plugin.yaml"), SLOW)?;
    std::fs::write(dir.join("GUIDE.md"), "# Slow\nTests only.\n")?;
    let script = "#!/bin/sh\necho $$ > pids\nexec sleep 60\n";
    let path = dir.join("slow-tool");
    std::fs::write(&path, script)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

struct Env {
    store: domain::WorkspaceStore,
    pacer: EgressPacer,
    effects: EffectRules,
    policy: ScopePolicy,
    ws: PathBuf,
}

impl Env {
    fn new(ws: &Path) -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            store: domain::WorkspaceStore::open_in_memory()?,
            pacer: EgressPacer::from_profile(NoiseProfile::Balanced),
            effects: EffectRules::default(),
            policy: ScopePolicy::new(vec!["app.test".to_string()], Vec::new(), false),
            ws: ws.to_path_buf(),
        })
    }

    fn cx(&self) -> ToolCx<'_> {
        ToolCx {
            policy: &self.policy,
            store: &self.store,
            blobs: None,
            bus: None,
            pacer: &self.pacer,
            workspace: Some(&self.ws),
            repo_root: None,
            proxy_url: None,
            proxy_ca_spki: None,
            effects: &self.effects,
            approved: true,
            cancel: None,
            job_egress: None,
        }
    }
}

fn job_id_of(text: &str) -> Result<String, Box<dyn Error>> {
    text.split_whitespace()
        .find(|w| w.starts_with("job-"))
        .map(str::to_string)
        .ok_or_else(|| format!("no job id in {text}").into())
}

async fn status_until_finished(
    host: &PluginTools,
    env: &Env,
    id: &str,
) -> Result<plugins::ToolOutput, Box<dyn Error>> {
    for _ in 0..100 {
        let out = host
            .call("plugin_job_status", &json!({ "job_id": id }), &env.cx())
            .await?;
        if out.text.contains("finished") {
            return Ok(out);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    Err("the job never finished".into())
}

#[cfg(unix)]
#[tokio::test]
async fn jobs_have_random_ids_a_concurrency_cap_and_can_be_cancelled() -> TestResult {
    let ws = temp_workspace("jobs")?;
    install_slow(&ws)?;
    let host = PluginTools::load(&ws)?;
    let env = Env::new(&ws)?;
    let mut ids = Vec::new();
    for _ in 0..agent::tools::MAX_RUNNING_JOBS {
        let out = host
            .call("slow__watch", &json!({ "target": "app.test" }), &env.cx())
            .await?;
        ids.push(job_id_of(&out.text)?);
    }
    let distinct: std::collections::BTreeSet<_> = ids.iter().collect();
    assert_eq!(distinct.len(), ids.len());
    for id in &ids {
        let hex = id.strip_prefix("job-").ok_or("prefix")?;
        assert!(
            hex.len() >= 16 && hex.chars().all(|c| c.is_ascii_hexdigit()),
            "{id}"
        );
    }
    let over = host
        .call("slow__watch", &json!({ "target": "app.test" }), &env.cx())
        .await;
    assert!(
        matches!(&over, Err(ToolError::Failed(m)) if m.contains("limit")),
        "{over:?}"
    );

    // Cancel one: it ends, and its slot is free again.
    let cancelled = host
        .call("plugin_job_cancel", &json!({ "job_id": ids[0] }), &env.cx())
        .await?;
    assert!(
        cancelled.text.contains("cancel requested"),
        "{}",
        cancelled.text
    );
    status_until_finished(&host, &env, &ids[0]).await?;
    let again = host
        .call("slow__watch", &json!({ "target": "app.test" }), &env.cx())
        .await?;
    ids.push(job_id_of(&again.text)?);

    // An unknown id is refused.
    let unknown = host
        .call(
            "plugin_job_status",
            &json!({ "job_id": "job-0000000000000000" }),
            &env.cx(),
        )
        .await;
    assert!(matches!(unknown, Err(ToolError::InvalidArguments(_))));
    drop(host);
    std::fs::remove_dir_all(&ws)?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_finished_job_is_forgotten_after_its_ttl() -> TestResult {
    let ws = temp_workspace("ttl")?;
    install_slow(&ws)?;
    let host = PluginTools::load(&ws)?.with_finished_ttl(std::time::Duration::from_millis(300));
    let env = Env::new(&ws)?;
    let out = host
        .call("slow__watch", &json!({ "target": "app.test" }), &env.cx())
        .await?;
    let id = job_id_of(&out.text)?;
    host.call("plugin_job_cancel", &json!({ "job_id": id }), &env.cx())
        .await?;
    status_until_finished(&host, &env, &id).await?;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let gone = host
        .call("plugin_job_status", &json!({ "job_id": id }), &env.cx())
        .await;
    assert!(
        matches!(gone, Err(ToolError::InvalidArguments(_))),
        "{gone:?}"
    );
    std::fs::remove_dir_all(&ws)?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn ending_the_session_stops_its_running_jobs() -> TestResult {
    let ws = temp_workspace("drop")?;
    install_slow(&ws)?;
    let env = Env::new(&ws)?;
    let host = PluginTools::load(&ws)?;
    let started = host
        .call("slow__watch", &json!({ "target": "app.test" }), &env.cx())
        .await?;
    let id = job_id_of(&started.text)?;
    // The job writes its pid in its run folder, wherever under the workspace that is.
    fn find_pids(dir: &Path) -> Option<String> {
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(found) = find_pids(&path) {
                    return Some(found);
                }
            } else if path.file_name().is_some_and(|n| n == "pids") {
                return std::fs::read_to_string(path).ok();
            }
        }
        None
    }
    let mut pid = None;
    for _ in 0..50 {
        if let Some(text) = find_pids(&ws)
            && let Some(p) = text
                .lines()
                .next()
                .and_then(|l| l.trim().parse::<u32>().ok())
        {
            pid = Some(p);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let Some(pid) = pid else {
        let status = host
            .call("plugin_job_status", &json!({ "job_id": id }), &env.cx())
            .await?;
        return Err(format!("the job never started: {}", status.text).into());
    };
    let alive = |pid: u32| {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .output()
            .is_ok_and(|o| o.status.success())
    };
    assert!(alive(pid));
    drop(host);
    let mut stopped = false;
    for _ in 0..50 {
        if !alive(pid) {
            stopped = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(stopped, "the job outlived its session");
    std::fs::remove_dir_all(&ws)?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn the_plugin_list_follows_installs_and_removals() -> TestResult {
    let ws = temp_workspace("refresh")?;
    let host = PluginTools::load(&ws)?;
    let names = |host: &PluginTools| -> Vec<String> {
        host.descriptors().into_iter().map(|d| d.name).collect()
    };
    assert!(!names(&host).contains(&"fake__scan".to_string()));
    install_fake(&ws)?;
    assert!(names(&host).contains(&"fake__scan".to_string()));
    std::fs::remove_dir_all(ws.join("plugins/fake"))?;
    assert!(!names(&host).contains(&"fake__scan".to_string()));
    std::fs::remove_dir_all(&ws)?;
    Ok(())
}
