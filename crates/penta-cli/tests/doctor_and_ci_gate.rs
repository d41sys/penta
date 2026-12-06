//! End-to-end CLI integration tests for `penta doctor` and `penta gate` (#165):
//! 1. Healthy workspace diagnostics with injected `PATH` (detects mock executable without executing it).
//! 2. Symlink refusal on `penta.yaml`, `workspace.sqlite`, and plugin bundles -> exit 1 (`overall == "Fail"`).
//! 3. Plaintext credential inside `penta.yaml` -> exit 1 (`overall == "Fail"`) with ZERO raw secret leakage.
//! 4. Unix `0o644` `workspace.sqlite` -> `Warn` check recommending `0o600` / `chmod 600` (and `Pass` at `0o600`).
//! 5. `penta gate --fail-on high` passes (exit 0) when only Low/Medium + Fixed Critical findings exist.
//! 6. `penta gate --fail-on high` breaches (exit 2) when an open High finding exists.
//! 7. `penta gate --fail-on high --include-resolved` breaches (exit 2) on Fixed Critical findings.
//! 8. `penta gate` refuses symlinked `workspace.sqlite` (exit 1) and `penta export --fail-on` gates reports cleanly.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use penta_core::{FindingRecord, WorkspaceLayout, WorkspaceStore};
use serde_json::Value;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "penta-doctor-it-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ))
}

fn run_penta(args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    let out = Command::new(env!("CARGO_BIN_EXE_penta"))
        .args(args)
        .output()?;
    Ok(out)
}

fn run_penta_with_path(
    args: &[&str],
    path_env: &OsStr,
) -> Result<Output, Box<dyn std::error::Error>> {
    let out = Command::new(env!("CARGO_BIN_EXE_penta"))
        .args(args)
        .env("PATH", path_env)
        .output()?;
    Ok(out)
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn path_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn init_test_workspace(
    dir: &Path,
    passive_only: bool,
) -> Result<WorkspaceLayout, Box<dyn std::error::Error>> {
    let ws = path_str(dir);
    let out = if passive_only {
        run_penta(&["init", &ws, "--scope", "127.0.0.1", "--passive-only"])?
    } else {
        run_penta(&["init", &ws, "--scope", "127.0.0.1"])?
    };
    assert!(
        out.status.success(),
        "penta init failed: {}",
        stderr_str(&out)
    );
    Ok(WorkspaceLayout::from_root(dir))
}

fn seed_finding(
    store: &WorkspaceStore,
    id: &str,
    severity: &str,
    status: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    store.upsert_finding(&FindingRecord {
        id: id.to_string(),
        title: format!("Synthetic {severity} finding {id}"),
        severity: severity.to_string(),
        vuln_class: "CWE-639".to_string(),
        status: status.to_string(),
        asset_id: Some("endpoint:/api/items/1".to_string()),
        traffic_id: None,
        summary: format!("Synthetic test finding {id}"),
        poc_script: None,
        created_at_ms: 1_700_000_000_000,
    })?;
    Ok(())
}

fn find_check<'a>(report: &'a Value, id: &str) -> Result<&'a Value, Box<dyn std::error::Error>> {
    let checks = report["checks"]
        .as_array()
        .ok_or("doctor JSON missing checks array")?;
    checks
        .iter()
        .find(|c| c["id"].as_str() == Some(id))
        .ok_or_else(|| format!("doctor JSON missing check '{id}'").into())
}

#[test]
fn doctor_healthy_workspace_detects_mock_tool_without_executing_it()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_temp_dir("healthy");
    let ws_dir = root.join("ws");
    let mock_bin = root.join("mock-bin");
    fs::create_dir_all(&mock_bin)?;
    let layout = init_test_workspace(&ws_dir, true)?;

    // Install a valid plugin bundle in `<workspace>/plugins/demo-plugin`
    let bundle_dir = layout.plugins_dir.join("demo-plugin");
    fs::create_dir_all(&bundle_dir)?;
    fs::write(bundle_dir.join("plugin.yaml"), "apiVersion: penta/v1\n")?;
    fs::write(bundle_dir.join("GUIDE.md"), "# Demo Plugin Guide\n")?;

    // Tighten sqlite permissions on Unix so only missing optional tools warn
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&layout.db_file, fs::Permissions::from_mode(0o600))?;
    }

    // Create an executable mock `nmap` that writes a sentinel if ever executed
    let sentinel = root.join("nmap-was-executed.sentinel");
    let mock_nmap = mock_bin.join("nmap");
    fs::write(
        &mock_nmap,
        format!(
            "#!/bin/sh\necho executed > \"{}\"\nexit 99\n",
            sentinel.display()
        ),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&mock_nmap, fs::Permissions::from_mode(0o755))?;
    }

    // Also place a NON-executable `trivy` file on PATH (Unix mode 0o644) -> must NOT count as executable
    let non_exec_trivy = mock_bin.join("trivy");
    fs::write(&non_exec_trivy, "#!/bin/sh\nexit 0\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&non_exec_trivy, fs::Permissions::from_mode(0o644))?;
    }

    let ws = path_str(&ws_dir);
    let out = run_penta_with_path(
        &["doctor", "--workspace", &ws, "--json"],
        mock_bin.as_os_str(),
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "healthy doctor run must exit 0; stdout={} stderr={}",
        stdout_str(&out),
        stderr_str(&out)
    );
    assert!(
        !sentinel.exists(),
        "penta doctor MUST NEVER execute external binaries on PATH"
    );

    let report: Value = serde_json::from_str(&stdout_str(&out))?;
    let overall = report["overall"]
        .as_str()
        .ok_or("doctor JSON missing overall")?;
    assert!(
        overall == "Pass" || overall == "Warn",
        "expected Pass or Warn on healthy workspace, got {overall}"
    );
    assert_eq!(report["fail_count"], 0);

    let nmap_check = find_check(&report, "tool.nmap")?;
    assert_eq!(nmap_check["status"], "Pass");
    assert!(
        nmap_check["summary"]
            .as_str()
            .unwrap_or("")
            .contains("nmap")
    );

    #[cfg(unix)]
    {
        let trivy_check = find_check(&report, "tool.trivy")?;
        assert_eq!(
            trivy_check["status"], "Warn",
            "non-executable file on PATH must not be reported as Pass"
        );
    }

    let config_check = find_check(&report, "config.manifest")?;
    assert_eq!(config_check["status"], "Pass");
    assert!(
        config_check["summary"]
            .as_str()
            .unwrap_or("")
            .contains("passive_only_lock=true"),
        "expected passive_only_lock posture in config.manifest summary: {config_check}"
    );

    let plugins_check = find_check(&report, "plugins.bundles")?;
    assert_eq!(plugins_check["status"], "Pass");

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_rejects_symlinked_config_and_symlinked_sqlite() -> Result<(), Box<dyn std::error::Error>>
{
    use std::os::unix::fs::symlink;

    let root = unique_temp_dir("symlinks");

    // Case 1: symlinked penta.yaml
    let ws1 = root.join("ws-yaml-link");
    let layout1 = init_test_workspace(&ws1, false)?;
    let external_yaml = root.join("outside.yaml");
    fs::rename(&layout1.config_file, &external_yaml)?;
    symlink(&external_yaml, &layout1.config_file)?;

    let out1 = run_penta_with_path(
        &["doctor", "--workspace", &path_str(&ws1), "--json"],
        OsStr::new(""),
    )?;
    assert_eq!(out1.status.code(), Some(1));
    let json1: Value = serde_json::from_str(&stdout_str(&out1))?;
    assert_eq!(json1["overall"], "Fail");
    let cfg1 = find_check(&json1, "config.manifest")?;
    assert_eq!(cfg1["status"], "Fail");

    // Case 2: symlinked workspace.sqlite
    let ws2 = root.join("ws-db-link");
    let layout2 = init_test_workspace(&ws2, false)?;
    let external_db = root.join("outside.sqlite");
    fs::rename(&layout2.db_file, &external_db)?;
    symlink(&external_db, &layout2.db_file)?;

    let out2 = run_penta_with_path(
        &["doctor", "--workspace", &path_str(&ws2), "--json"],
        OsStr::new(""),
    )?;
    assert_eq!(out2.status.code(), Some(1));
    let json2: Value = serde_json::from_str(&stdout_str(&out2))?;
    assert_eq!(json2["overall"], "Fail");
    let db2 = find_check(&json2, "sqlite.database")?;
    assert_eq!(db2["status"], "Fail");

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn doctor_fails_on_plaintext_credential_in_penta_yaml_without_leaking_secret()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_temp_dir("secret-hygiene");
    let ws_dir = root.join("ws");
    let layout = init_test_workspace(&ws_dir, false)?;

    // Synthesize a realistic AWS access key at runtime (never committed literally)
    let synthetic_secret = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
    let mut yaml = fs::read_to_string(&layout.config_file)?;
    yaml.push_str(&format!("\n# leaked_key: {synthetic_secret}\n"));
    fs::write(&layout.config_file, yaml)?;

    let ws = path_str(&ws_dir);
    let out = run_penta_with_path(&["doctor", "--workspace", &ws, "--json"], OsStr::new(""))?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "plaintext secret in penta.yaml must cause exit code 1"
    );

    let stdout = stdout_str(&out);
    let stderr = stderr_str(&out);
    assert!(
        !stdout.contains(&synthetic_secret),
        "raw credential MUST NEVER appear in stdout"
    );
    assert!(
        !stderr.contains(&synthetic_secret),
        "raw credential MUST NEVER appear in stderr"
    );

    let report: Value = serde_json::from_str(&stdout)?;
    assert_eq!(report["overall"], "Fail");
    let secret_check = find_check(&report, "config.secret_hygiene")?;
    assert_eq!(secret_check["status"], "Fail");
    assert!(
        secret_check["summary"]
            .as_str()
            .unwrap_or("")
            .contains("SEC-AWS-ACCESS-KEY"),
        "expected detector rule ID in secret hygiene summary: {secret_check}"
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_warns_on_world_readable_sqlite_permissions_and_passes_at_0600()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let root = unique_temp_dir("sqlite-perms");
    let ws_dir = root.join("ws");
    let layout = init_test_workspace(&ws_dir, false)?;
    let ws = path_str(&ws_dir);

    fs::set_permissions(&layout.db_file, fs::Permissions::from_mode(0o644))?;
    let out_warn = run_penta_with_path(&["doctor", "--workspace", &ws, "--json"], OsStr::new(""))?;
    assert_eq!(out_warn.status.code(), Some(0));
    let report_warn: Value = serde_json::from_str(&stdout_str(&out_warn))?;
    let perm_warn = find_check(&report_warn, "sqlite.permissions")?;
    assert_eq!(perm_warn["status"], "Warn");
    let remediation = perm_warn["remediation"].as_str().unwrap_or("");
    assert!(
        remediation.contains("chmod 600") && remediation.contains("0o600"),
        "expected chmod 600 / 0o600 recommendation, got: {remediation}"
    );

    fs::set_permissions(&layout.db_file, fs::Permissions::from_mode(0o600))?;
    let out_pass = run_penta_with_path(&["doctor", "--workspace", &ws, "--json"], OsStr::new(""))?;
    assert_eq!(out_pass.status.code(), Some(0));
    let report_pass: Value = serde_json::from_str(&stdout_str(&out_pass))?;
    let perm_pass = find_check(&report_pass, "sqlite.permissions")?;
    assert_eq!(perm_pass["status"], "Pass");

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn ci_severity_gate_evaluates_open_and_resolved_findings_with_expected_exit_codes()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_temp_dir("ci-gate");
    let ws_dir = root.join("ws");
    let layout = init_test_workspace(&ws_dir, false)?;
    let ws = path_str(&ws_dir);

    let store = WorkspaceStore::open(&layout.db_file)?;
    seed_finding(&store, "F-LOW-1", "low", "verified")?;
    seed_finding(&store, "F-MED-1", "medium", "candidate")?;
    seed_finding(&store, "F-CRIT-FIXED", "critical", "fixed")?;
    seed_finding(&store, "F-HIGH-FP", "high", "false_positive")?;
    drop(store);

    // 1. Low/Medium + Fixed Critical + FP High with `--fail-on high` -> exit 0 (clean)
    let clean_out = run_penta(&["gate", "--workspace", &ws, "--fail-on", "high", "--json"])?;
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "expected exit 0; stdout={} stderr={}",
        stdout_str(&clean_out),
        stderr_str(&clean_out)
    );
    let clean_json: Value = serde_json::from_str(&stdout_str(&clean_out))?;
    assert_eq!(clean_json["breached"], false);
    assert_eq!(clean_json["breaching_count"], 0);
    assert_eq!(clean_json["excluded_resolved"], 2);
    assert_eq!(clean_json["max_open_severity"], "medium");
    assert_eq!(clean_json["exit_code"], 0);

    // 2. `--include-resolved` with Fixed Critical + FP High -> exit 2 (breached)
    let resolved_out = run_penta(&[
        "gate",
        "--workspace",
        &ws,
        "--fail-on",
        "high",
        "--include-resolved",
        "--json",
    ])?;
    assert_eq!(
        resolved_out.status.code(),
        Some(2),
        "expected exit 2 with --include-resolved; stdout={} stderr={}",
        stdout_str(&resolved_out),
        stderr_str(&resolved_out)
    );
    let resolved_json: Value = serde_json::from_str(&stdout_str(&resolved_out))?;
    assert_eq!(resolved_json["breached"], true);
    assert_eq!(resolved_json["breaching_count"], 2);
    assert_eq!(resolved_json["max_open_severity"], "critical");
    assert_eq!(resolved_json["exit_code"], 2);

    // 3. Add an open High finding -> `--fail-on high` exits 2 with breaching_count == 1
    let store2 = WorkspaceStore::open(&layout.db_file)?;
    seed_finding(&store2, "F-HIGH-OPEN", "high", "verified")?;
    drop(store2);

    let breach_out = run_penta(&["gate", "--workspace", &ws, "--fail-on", "high", "--json"])?;
    assert_eq!(
        breach_out.status.code(),
        Some(2),
        "expected exit 2 for open High finding; stdout={} stderr={}",
        stdout_str(&breach_out),
        stderr_str(&breach_out)
    );
    let breach_json: Value = serde_json::from_str(&stdout_str(&breach_out))?;
    assert_eq!(breach_json["breached"], true);
    assert_eq!(breach_json["breaching_count"], 1);
    assert_eq!(breach_json["max_open_severity"], "high");
    assert_eq!(breach_json["exit_code"], 2);

    // 4. `penta export --fail-on high` exports report AND exits 2 when open High finding exists
    let report_out_path = root.join("findings.json");
    let export_gated = run_penta(&[
        "export",
        "--workspace",
        &ws,
        "--format",
        "json",
        "--out",
        &path_str(&report_out_path),
        "--fail-on",
        "high",
    ])?;
    assert_eq!(export_gated.status.code(), Some(2));
    assert!(
        report_out_path.is_file(),
        "export output must still be written before returning exit code 2"
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[cfg(unix)]
#[test]
fn gate_refuses_symlinked_sqlite_with_exit_code_1() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;

    let root = unique_temp_dir("gate-symlink");
    let ws_dir = root.join("ws");
    let layout = init_test_workspace(&ws_dir, false)?;
    let external_db = root.join("real.sqlite");
    fs::rename(&layout.db_file, &external_db)?;
    symlink(&external_db, &layout.db_file)?;

    let out = run_penta(&[
        "gate",
        "--workspace",
        &path_str(&ws_dir),
        "--fail-on",
        "high",
        "--json",
    ])?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "symlinked workspace.sqlite must fail with exit code 1 (IO/security error), not 0 or 2"
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn doctor_rejects_oversized_config_and_renders_human_table_and_gate_summary()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_temp_dir("oversized-and-text");
    let ws_dir = root.join("ws");
    let layout = init_test_workspace(&ws_dir, false)?;
    let ws = path_str(&ws_dir);

    // Human-readable doctor table (no --json)
    let table_out = run_penta_with_path(&["doctor", "--workspace", &ws], OsStr::new(""))?;
    assert_eq!(table_out.status.code(), Some(0));
    let table = stdout_str(&table_out);
    assert!(table.contains("Penta Doctor"));
    assert!(table.contains("workspace.directory"));

    // Human-readable gate summary (no --json)
    let summary_out = run_penta(&["gate", "--workspace", &ws, "--fail-on", "high"])?;
    assert_eq!(summary_out.status.code(), Some(0));
    assert!(stdout_str(&summary_out).contains("Severity gate PASS"));

    // Oversized penta.yaml (> 256 KiB) must fail closed
    let oversized = "a".repeat((256 * 1024) + 16);
    fs::write(&layout.config_file, oversized)?;
    let oversized_out =
        run_penta_with_path(&["doctor", "--workspace", &ws, "--json"], OsStr::new(""))?;
    assert_eq!(oversized_out.status.code(), Some(1));
    let oversized_json: Value = serde_json::from_str(&stdout_str(&oversized_out))?;
    assert_eq!(oversized_json["overall"], "Fail");
    let cfg = find_check(&oversized_json, "config.manifest")?;
    assert_eq!(cfg["status"], "Fail");

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_rejects_symlinked_plugin_manifest_via_plugins_dir()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;

    let root = unique_temp_dir("plugin-symlink");
    let ws_dir = root.join("ws");
    let _layout = init_test_workspace(&ws_dir, false)?;

    let ext_plugins = root.join("custom-plugins");
    let bundle = ext_plugins.join("sneaky-plugin");
    fs::create_dir_all(&bundle)?;
    let outside = root.join("outside-plugin.yaml");
    fs::write(&outside, "apiVersion: penta/v1\n")?;
    symlink(&outside, bundle.join("plugin.yaml"))?;
    fs::write(bundle.join("GUIDE.md"), "# Guide\n")?;

    let out = run_penta_with_path(
        &[
            "doctor",
            "--workspace",
            &path_str(&ws_dir),
            "--plugins-dir",
            &path_str(&ext_plugins),
            "--json",
        ],
        OsStr::new(""),
    )?;
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_str(&stdout_str(&out))?;
    assert_eq!(report["overall"], "Fail");
    let plug = find_check(&report, "plugins.bundles")?;
    assert_eq!(plug["status"], "Fail");

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
