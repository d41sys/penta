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

use domain::{FindingRecord, WorkspaceLayout, WorkspaceStore};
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
    let out = Command::new(env!("CARGO_BIN_EXE_cli"))
        .args(args)
        .output()?;
    Ok(out)
}

fn run_penta_with_path(
    args: &[&str],
    path_env: &OsStr,
) -> Result<Output, Box<dyn std::error::Error>> {
    let out = Command::new(env!("CARGO_BIN_EXE_cli"))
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

/// Build a valid 2-page SQLite 3 database in DELETE mode containing only `user_data` (no Penta tables).
fn build_foreign_sqlite_db_bytes() -> Vec<u8> {
    const PAGE_SIZE: usize = 4096;
    let mut db = vec![0u8; PAGE_SIZE * 2];

    // 100-byte SQLite 3 database header (DELETE journal mode: bytes 18..20 = [1, 1])
    db[0..16].copy_from_slice(b"SQLite format 3\0");
    db[16..18].copy_from_slice(&(PAGE_SIZE as u16).to_be_bytes());
    db[18] = 1;
    db[19] = 1;
    db[20] = 0;
    db[21] = 64;
    db[22] = 32;
    db[23] = 32;
    db[24..28].copy_from_slice(&1u32.to_be_bytes());
    db[28..32].copy_from_slice(&2u32.to_be_bytes());
    db[40..44].copy_from_slice(&1u32.to_be_bytes());
    db[44..48].copy_from_slice(&4u32.to_be_bytes());
    db[56..60].copy_from_slice(&1u32.to_be_bytes());
    db[92..96].copy_from_slice(&1u32.to_be_bytes());
    db[96..100].copy_from_slice(&3_046_000u32.to_be_bytes());

    // Build sqlite_schema record for `CREATE TABLE user_data(id INTEGER PRIMARY KEY, note TEXT)`
    let tbl_type = b"table";
    let tbl_name = b"user_data";
    let sql = b"CREATE TABLE user_data(id INTEGER PRIMARY KEY, note TEXT)";
    let mut record = vec![
        6u8, // record header length (1 + 5 single-byte serial types)
        u8::try_from(13 + 2 * tbl_type.len()).unwrap_or(0),
        u8::try_from(13 + 2 * tbl_name.len()).unwrap_or(0),
        u8::try_from(13 + 2 * tbl_name.len()).unwrap_or(0),
        1u8, // 1-byte signed integer for rootpage = 2
        u8::try_from(13 + 2 * sql.len()).unwrap_or(0),
    ];
    record.extend_from_slice(tbl_type);
    record.extend_from_slice(tbl_name);
    record.extend_from_slice(tbl_name);
    record.push(2u8);
    record.extend_from_slice(sql);

    // Leaf table cell: payload_size varint (< 128), rowid varint (1), payload
    let mut cell = vec![u8::try_from(record.len()).unwrap_or(0), 1u8];
    cell.extend_from_slice(&record);

    let cell_offset = PAGE_SIZE - cell.len();
    db[cell_offset..PAGE_SIZE].copy_from_slice(&cell);

    // Page 1 B-tree leaf table header at byte offset 100
    db[100] = 0x0d;
    db[103..105].copy_from_slice(&1u16.to_be_bytes());
    db[105..107].copy_from_slice(&(cell_offset as u16).to_be_bytes());
    db[108..110].copy_from_slice(&(cell_offset as u16).to_be_bytes());

    // Page 2: empty leaf table B-tree for `user_data`
    db[PAGE_SIZE] = 0x0d;
    db
}

#[test]
fn doctor_and_gate_reject_foreign_sqlite_db_without_mutating_a_single_byte()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_temp_dir("foreign-db");
    let ws_dir = root.join("ws");
    let layout = init_test_workspace(&ws_dir, false)?;
    let ws = path_str(&ws_dir);

    // Replace workspace.sqlite with a foreign SQLite DB containing only `user_data`
    let _ = fs::remove_file(ws_dir.join("workspace.sqlite-wal"));
    let _ = fs::remove_file(ws_dir.join("workspace.sqlite-shm"));
    let foreign_bytes = build_foreign_sqlite_db_bytes();
    fs::write(&layout.db_file, &foreign_bytes)?;

    let doc_out = run_penta_with_path(&["doctor", "--workspace", &ws, "--json"], OsStr::new(""))?;
    assert_eq!(
        doc_out.status.code(),
        Some(1),
        "foreign SQLite DB must fail penta doctor; stdout={} stderr={}",
        stdout_str(&doc_out),
        stderr_str(&doc_out)
    );
    let doc_json: Value = serde_json::from_str(&stdout_str(&doc_out))?;
    assert_eq!(doc_json["overall"], "Fail");
    let db_check = find_check(&doc_json, "sqlite.database")?;
    assert_eq!(db_check["status"], "Fail");
    assert!(
        db_check["summary"]
            .as_str()
            .unwrap_or("")
            .contains("not a Penta workspace database"),
        "expected foreign DB rejection message, got: {db_check}"
    );

    // `penta gate` must also reject the foreign DB with exit 1
    let gate_out = run_penta(&["gate", "--workspace", &ws, "--fail-on", "high", "--json"])?;
    assert_eq!(gate_out.status.code(), Some(1));

    // Bit-for-bit unchanged and no WAL/SHM sidecars created
    let after_bytes = fs::read(&layout.db_file)?;
    assert_eq!(
        foreign_bytes, after_bytes,
        "foreign workspace.sqlite MUST remain bit-for-bit unchanged"
    );
    assert!(
        !ws_dir.join("workspace.sqlite-wal").exists(),
        "doctor/gate must not create -wal on foreign DB"
    );
    assert!(
        !ws_dir.join("workspace.sqlite-shm").exists(),
        "doctor/gate must not create -shm on foreign DB"
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_and_gate_succeed_on_readonly_0400_delete_mode_db_without_mutation()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let root = unique_temp_dir("readonly-delete-db");
    let ws_dir = root.join("ws");
    let layout = init_test_workspace(&ws_dir, false)?;
    let ws = path_str(&ws_dir);

    // Seed an open High finding and close cleanly so WAL is checkpointed into workspace.sqlite
    {
        let store = WorkspaceStore::open(&layout.db_file)?;
        seed_finding(&store, "F-RO-HIGH", "high", "verified")?;
    }
    assert!(
        !ws_dir.join("workspace.sqlite-wal").exists(),
        "clean close should checkpoint WAL"
    );

    // Switch header journal format version bytes [18..20] to DELETE mode ([1, 1]) and lock 0o400
    let mut before_bytes = fs::read(&layout.db_file)?;
    before_bytes[18] = 1;
    before_bytes[19] = 1;
    fs::write(&layout.db_file, &before_bytes)?;
    fs::set_permissions(&layout.db_file, fs::Permissions::from_mode(0o400))?;

    // 1. `penta doctor` must pass sqlite checks and exit 0
    let doc_out = run_penta_with_path(&["doctor", "--workspace", &ws, "--json"], OsStr::new(""))?;
    assert_eq!(
        doc_out.status.code(),
        Some(0),
        "0o400 DELETE-mode Penta DB must succeed in penta doctor; stdout={} stderr={}",
        stdout_str(&doc_out),
        stderr_str(&doc_out)
    );
    let doc_json: Value = serde_json::from_str(&stdout_str(&doc_out))?;
    assert_eq!(doc_json["fail_count"], 0);
    assert_eq!(find_check(&doc_json, "sqlite.database")?["status"], "Pass");
    assert_eq!(
        find_check(&doc_json, "sqlite.permissions")?["status"],
        "Pass"
    );

    // 2. `penta gate --fail-on high` must read the open High finding and exit 2
    let gate_out = run_penta(&["gate", "--workspace", &ws, "--fail-on", "high", "--json"])?;
    assert_eq!(
        gate_out.status.code(),
        Some(2),
        "0o400 DELETE-mode Penta DB with open High finding must exit 2; stdout={} stderr={}",
        stdout_str(&gate_out),
        stderr_str(&gate_out)
    );
    let gate_json: Value = serde_json::from_str(&stdout_str(&gate_out))?;
    assert_eq!(gate_json["breached"], true);
    assert_eq!(gate_json["breaching_count"], 1);

    // 3. Verify workspace.sqlite is bit-for-bit identical (still DELETE mode [1, 1], no -wal/-shm)
    let after_bytes = fs::read(&layout.db_file)?;
    assert_eq!(
        before_bytes, after_bytes,
        "0o400 DELETE-mode workspace.sqlite MUST remain bit-for-bit unchanged"
    );
    assert!(!ws_dir.join("workspace.sqlite-wal").exists());
    assert!(!ws_dir.join("workspace.sqlite-shm").exists());

    // Restore write bit before cleanup
    let _ = fs::set_permissions(&layout.db_file, fs::Permissions::from_mode(0o600));
    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn doctor_redacts_secret_placed_in_manifest_name_field() -> Result<(), Box<dyn std::error::Error>> {
    let root = unique_temp_dir("secret-in-name");
    let ws_dir = root.join("ws");
    let layout = init_test_workspace(&ws_dir, false)?;

    let synthetic_secret = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
    let yaml = format!(
        "apiVersion: penta/v1\nname: {synthetic_secret}\nmode: guided_learn\nscope:\n  allow:\n    - 127.0.0.1\n  deny: []\n  allow_loopback_lab: true\n  passive_only_lock: false\nplugins: []\n"
    );
    fs::write(&layout.config_file, yaml)?;

    let ws = path_str(&ws_dir);
    let out = run_penta_with_path(&["doctor", "--workspace", &ws, "--json"], OsStr::new(""))?;
    assert_eq!(out.status.code(), Some(1));

    let stdout = stdout_str(&out);
    let stderr = stderr_str(&out);
    assert!(
        !stdout.contains(&synthetic_secret),
        "raw credential in manifest.name MUST NEVER appear in stdout: {stdout}"
    );
    assert!(
        !stderr.contains(&synthetic_secret),
        "raw credential in manifest.name MUST NEVER appear in stderr: {stderr}"
    );

    let report: Value = serde_json::from_str(&stdout)?;
    assert_eq!(report["overall"], "Fail");
    assert_eq!(
        find_check(&report, "config.secret_hygiene")?["status"],
        "Fail"
    );
    let manifest_check = find_check(&report, "config.manifest")?;
    assert!(
        manifest_check["summary"]
            .as_str()
            .unwrap_or("")
            .contains("<redacted>"),
        "expected redacted manifest name in config.manifest summary: {manifest_check}"
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[cfg(unix)]
#[test]
fn export_fail_on_refuses_symlinked_sqlite_with_exit_code_1()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;

    let root = unique_temp_dir("export-symlink");
    let ws_dir = root.join("ws");
    let layout = init_test_workspace(&ws_dir, false)?;
    let external_db = root.join("real.sqlite");
    fs::rename(&layout.db_file, &external_db)?;
    symlink(&external_db, &layout.db_file)?;

    let out = run_penta(&[
        "export",
        "--workspace",
        &path_str(&ws_dir),
        "--format",
        "json",
        "--fail-on",
        "high",
    ])?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "penta export --fail-on against symlinked workspace.sqlite must exit 1; stdout={} stderr={}",
        stdout_str(&out),
        stderr_str(&out)
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

fn seed_finding_with_summary(
    store: &WorkspaceStore,
    id: &str,
    severity: &str,
    summary: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    store.upsert_finding(&FindingRecord {
        id: id.to_string(),
        title: format!("Synthetic {severity} finding {id}"),
        severity: severity.to_string(),
        vuln_class: "CVE-2024-0001".to_string(),
        status: "candidate".to_string(),
        asset_id: None,
        traffic_id: None,
        summary: summary.to_string(),
        poc_script: None,
        created_at_ms: 1_700_000_000_000,
    })?;
    Ok(())
}

#[test]
fn gate_counts_only_the_chosen_severities_and_only_findings_with_a_fix()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_temp_dir("gate-filters");
    let ws_dir = root.join("ws");
    let layout = init_test_workspace(&ws_dir, false)?;
    let ws = path_str(&ws_dir);
    let store = WorkspaceStore::open(&layout.db_file)?;
    seed_finding_with_summary(&store, "F-CRIT-NOFIX", "critical", "pkg a. [fix: none]")?;
    seed_finding_with_summary(&store, "F-HIGH-FIX", "high", "pkg b. [fix: 1.4.0]")?;
    seed_finding_with_summary(&store, "F-LOW-FIX", "low", "pkg c. [fix: 2.0.0]")?;
    drop(store);

    let gate = |extra: &[&str]| -> Result<(Option<i32>, Value), Box<dyn std::error::Error>> {
        let mut args = vec!["gate", "--workspace", &ws, "--json"];
        args.extend_from_slice(extra);
        let out = run_penta(&args)?;
        Ok((out.status.code(), serde_json::from_str(&stdout_str(&out))?))
    };

    // Only fixable findings count: the critical without a fix is left out, the high breaches.
    let (code, json) = gate(&["--fail-on", "high", "--fixable-only"])?;
    assert_eq!(code, Some(2));
    assert_eq!(
        json["breaching_finding_ids"],
        serde_json::json!(["F-HIGH-FIX"])
    );
    assert_eq!(json["excluded_by_filter"], 1);

    // Only low findings listed: nothing could reach `--fail-on high`, so the gate refuses
    // instead of passing for the wrong reason.
    let out = run_penta(&[
        "gate",
        "--workspace",
        &ws,
        "--fail-on",
        "high",
        "--severity",
        "low",
    ])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("could never fail"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A list of severities, with the fix filter, still gates on the one that remains.
    let (code, json) = gate(&[
        "--fail-on",
        "low",
        "--severity",
        "critical,low",
        "--fixable-only",
    ])?;
    assert_eq!(code, Some(2));
    assert_eq!(
        json["breaching_finding_ids"],
        serde_json::json!(["F-LOW-FIX"])
    );

    // `export --fail-on` takes the same filters.
    let exported = run_penta(&[
        "export",
        "--workspace",
        &ws,
        "--format",
        "json",
        "--out",
        &path_str(&root.join("f.json")),
        "--fail-on",
        "critical",
        "--fixable-only",
    ])?;
    assert_eq!(exported.status.code(), Some(0), "{}", stderr_str(&exported));
    let refused = run_penta(&[
        "export",
        "--workspace",
        &ws,
        "--format",
        "json",
        "--fail-on",
        "critical",
        "--severity",
        "low",
    ])?;
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        stderr_str(&refused).contains("could never fail"),
        "{}",
        stderr_str(&refused)
    );
    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn sca_scan_sbom_export_and_vex_export_work_from_the_command_line()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_temp_dir("supply-cli");
    let ws_dir = root.join("ws");
    init_test_workspace(&ws_dir, false)?;
    let ws = path_str(&ws_dir);
    let project = root.join("project");
    fs::create_dir_all(&project)?;
    fs::write(
        project.join("package-lock.json"),
        r#"{"name":"demo","lockfileVersion":3,"packages":{
            "":{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}},
            "node_modules/left-pad":{"version":"1.0.0","integrity":"sha512-AAAA"}}}"#,
    )?;
    let db = root.join("osv");
    fs::create_dir_all(&db)?;
    fs::write(
        db.join("GHSA-xxxx-yyyy-zzzz.json"),
        r#"{"id":"GHSA-xxxx-yyyy-zzzz","aliases":["CVE-2024-4242"],"summary":"left-pad bug",
            "affected":[{"package":{"ecosystem":"npm","name":"left-pad"},
              "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.3.0"}]}]}]}"#,
    )?;

    let scan = run_penta(&[
        "sca",
        "scan",
        "--workspace",
        &ws,
        "--path",
        &path_str(&project),
        "--osv-db",
        &path_str(&db),
    ])?;
    assert!(scan.status.success(), "{}", stderr_str(&scan));
    assert!(
        stdout_str(&scan).contains("1 vulnerable"),
        "{}",
        stdout_str(&scan)
    );

    // The new finding is fixable, so the fixable gate breaches.
    let gate = run_penta(&[
        "gate",
        "--workspace",
        &ws,
        "--fail-on",
        "info",
        "--fixable-only",
    ])?;
    assert_eq!(gate.status.code(), Some(2), "{}", stdout_str(&gate));

    let sbom = run_penta(&[
        "sbom",
        "export",
        "--workspace",
        &ws,
        "--format",
        "spdx-json",
    ])?;
    assert!(sbom.status.success(), "{}", stderr_str(&sbom));
    let doc: Value = serde_json::from_str(&stdout_str(&sbom))?;
    assert_eq!(doc["spdxVersion"], "SPDX-2.3");
    assert!(
        stdout_str(&sbom).contains("pkg:npm/left-pad@1.0.0"),
        "{}",
        stdout_str(&sbom)
    );

    let vex = run_penta(&["vex", "export", "--workspace", &ws])?;
    assert!(vex.status.success(), "{}", stderr_str(&vex));
    let vex_doc: Value = serde_json::from_str(&stdout_str(&vex))?;
    assert_eq!(
        vex_doc["statements"][0]["vulnerability"]["name"],
        "CVE-2024-4242"
    );
    // Found by a scanner and not proven: no claim either way.
    assert_eq!(vex_doc["statements"][0]["status"], "under_investigation");

    // An empty database path is an error, not a clean scan.
    let missing = run_penta(&[
        "sca",
        "scan",
        "--workspace",
        &ws,
        "--path",
        &path_str(&project),
        "--osv-db",
        &path_str(&root.join("nope")),
    ])?;
    assert!(!missing.status.success());
    let _ = fs::remove_dir_all(&root);
    Ok(())
}
