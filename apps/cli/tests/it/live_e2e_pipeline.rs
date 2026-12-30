//! Live end-to-end compiled binary CLI pipeline integration tests (#177):
//! 1. Full operator engagement pipeline against a live loopback HTTP target:
//!    `penta-cli init` -> live loopback API + traffic/finding recording -> `penta-cli search` (FTS5) ->
//!    `penta-cli replay` (real HTTP 200 capture) -> `penta-cli archive export` & `penta-cli archive verify` ->
//!    `penta-cli export --format sarif` & `--format md` (valid SARIF 2.1.0 + secret redaction) ->
//!    `penta-cli gate --fail-on high` (exit 2) & `--fail-on critical` (exit 0 with fixed Critical) ->
//!    `penta-cli doctor --workspace <ws> --json` (exit 0 + bit-for-bit zero disk mutation on SQLite).
//! 2. `passive_only_lock` fail-closed enforcement on `penta-cli replay --method POST` against a live
//!    loopback HTTP server (proving 0 server hits while passive `GET` succeeds).

use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use domain::{FindingRecord, TrafficRecord, WorkspaceLayout, WorkspaceStore};
use serde_json::Value;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "penta-live-e2e-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ))
}

fn run_penta(args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    let out = crate::cli().args(args).output()?;
    Ok(out)
}

fn run_penta_with_path(
    args: &[&str],
    path_env: &OsStr,
) -> Result<Output, Box<dyn std::error::Error>> {
    let out = crate::cli().args(args).env("PATH", path_env).output()?;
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

/// Ephemeral loopback HTTP/1.1 test server that counts handled requests and returns JSON payloads.
struct LoopbackApiServer {
    addr: SocketAddr,
    hit_count: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackApiServer {
    fn start(canary_secret: String) -> Result<Self, Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let hit_count = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));

        let hits_clone = Arc::clone(&hit_count);
        let shutdown_clone = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if shutdown_clone.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    break;
                };
                if shutdown_clone.load(Ordering::Acquire) {
                    break;
                }

                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let bytes_read = match stream.read(&mut buf) {
                    Ok(n) if n > 0 => n,
                    _ => continue,
                };
                let req_text = String::from_utf8_lossy(&buf[..bytes_read]);
                let first_line = req_text.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");

                hits_clone.fetch_add(1, Ordering::SeqCst);

                let body = serde_json::json!({
                    "service": "penta-live-e2e-target",
                    "method": method,
                    "path": path,
                    "status": "ok",
                    "account": "operator-demo",
                    "canary_credential": canary_secret,
                })
                .to_string();

                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        Ok(Self {
            addr,
            hit_count,
            shutdown,
            handle: Some(handle),
        })
    }

    fn hits(&self) -> usize {
        self.hit_count.load(Ordering::SeqCst)
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for LoopbackApiServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn find_doctor_check<'a>(
    report: &'a Value,
    id: &str,
) -> Result<&'a Value, Box<dyn std::error::Error>> {
    let checks = report["checks"]
        .as_array()
        .ok_or("doctor JSON missing checks array")?;
    checks
        .iter()
        .find(|c| c["id"].as_str() == Some(id))
        .ok_or_else(|| format!("doctor JSON missing check '{id}'").into())
}

#[test]
fn live_e2e_cli_operator_pipeline_init_search_replay_archive_export_gate_doctor()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_temp_dir("full-pipeline");
    let ws_dir = root.join("engagement-ws");
    let ws = path_str(&ws_dir);

    // Synthesize a realistic AWS access key at runtime (never committed literally)
    let synthetic_canary = format!("AKIA{}", "L1VE8E2E9TEST4CN");

    // Step 1: `penta-cli init` with loopback scope (`127.0.0.1`)
    let init_out = run_penta(&["init", &ws, "--scope", "127.0.0.1"])?;
    assert!(
        init_out.status.success(),
        "Step 1 (penta-cli init) failed: {}",
        stderr_str(&init_out)
    );
    let layout = WorkspaceLayout::from_root(&ws_dir);
    assert!(layout.config_file.is_file());
    assert!(layout.db_file.is_file());

    // Step 2: Boot real loopback HTTP server + record traffic (FTS5) & 3 findings
    let server = LoopbackApiServer::start(synthetic_canary.clone())?;
    let target_host = server.addr.to_string();
    let fts_marker = "e2e_canary_billing_invoice_99182";
    let seeded_resp_json = serde_json::json!({
        "invoice": fts_marker,
        "owner": "tenant-alpha",
        "aws_key": synthetic_canary,
    })
    .to_string();

    {
        let store = WorkspaceStore::open(&layout.db_file)?;
        let traffic_id = store.record_traffic_with_fts(
            &TrafficRecord {
                id: 0,
                timestamp_ms: 1_700_000_001_000,
                method: "GET".to_string(),
                host: target_host.clone(),
                path: "/api/v1/billing/invoices/99182".to_string(),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: r#"{"accept":"application/json"}"#.to_string(),
                response_headers_json: r#"{"content-type":"application/json"}"#.to_string(),
                ..TrafficRecord::default()
            },
            "",
            &seeded_resp_json,
        )?;

        // 1 Low open
        store.upsert_finding(
            &FindingRecord {
                id: "F-E2E-LOW-1".to_string(),
                title: "Verbose API version header exposed".to_string(),
                severity: "low".to_string(),
                vuln_class: "CWE-200".to_string(),
                status: "verified".to_string(),
                asset_id: Some(format!("http://{target_host}/api/v1/health")),
                traffic_id: Some(traffic_id),
                summary: "Target returns diagnostic build metadata in response headers."
                    .to_string(),
                poc_script: None,
                created_at_ms: 1_700_000_001_100,
            },
            domain::VerdictSource::Scan,
        )?;

        // 1 High open containing the synthetic canary credential (must be redacted on export)
        store.upsert_finding(&FindingRecord {
            id: "F-E2E-HIGH-1".to_string(),
            title: "Cross-tenant invoice endpoint exposes embedded cloud key".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            status: "verified".to_string(),
            asset_id: Some(format!("http://{target_host}/api/v1/billing/invoices/99182")),
            traffic_id: Some(traffic_id),
            summary: format!(
                "Response leaked invoice {fts_marker} with embedded key {synthetic_canary}."
            ),
            poc_script: Some(format!(
                "curl -s http://{target_host}/api/v1/billing/invoices/99182 -H 'X-Canary: {synthetic_canary}'"
            )),
            created_at_ms: 1_700_000_001_200,
        }, domain::VerdictSource::Scan)?;

        // 1 Critical fixed (must NOT breach `--fail-on critical` by default)
        store.upsert_finding(
            &FindingRecord {
                id: "F-E2E-CRIT-FIXED".to_string(),
                title: "Legacy admin token bypass (remediated)".to_string(),
                severity: "critical".to_string(),
                vuln_class: "CWE-287".to_string(),
                status: "fixed".to_string(),
                asset_id: Some(format!("http://{target_host}/api/v1/admin")),
                traffic_id: None,
                summary: "Verified fixed after upstream token signature enforcement.".to_string(),
                poc_script: None,
                created_at_ms: 1_700_000_001_300,
            },
            domain::VerdictSource::Scan,
        )?;
    }

    // Step 3: `penta-cli search` queries FTS5 traffic index via compiled CLI binary
    let search_out = run_penta(&["search", "--workspace", &ws, "--query", fts_marker])?;
    assert!(
        search_out.status.success(),
        "Step 3 (penta-cli search) failed: {}",
        stderr_str(&search_out)
    );
    let search_stdout = stdout_str(&search_out);
    assert!(
        search_stdout.contains("Found 1 FTS5 traffic match(es)"),
        "expected 1 FTS5 match, got: {search_stdout}"
    );
    assert!(
        search_stdout.contains("/api/v1/billing/invoices/99182"),
        "expected matched path in search output, got: {search_stdout}"
    );

    // Step 4: `penta-cli replay` executes real HTTP replay against the live loopback HTTP server
    assert_eq!(server.hits(), 0, "no live HTTP hits expected before replay");
    let replay_url = format!("{}/api/v1/account?view=summary", server.base_url());
    let replay_out = run_penta(&[
        "replay",
        "--workspace",
        &ws,
        "--method",
        "GET",
        "--url",
        &replay_url,
        "--header",
        "X-Penta-Test: live-e2e",
    ])?;
    assert!(
        replay_out.status.success(),
        "Step 4 (penta-cli replay) failed: stdout={} stderr={}",
        stdout_str(&replay_out),
        stderr_str(&replay_out)
    );
    let replay_stdout = stdout_str(&replay_out);
    assert!(
        replay_stdout.contains("HTTP 200"),
        "expected HTTP 200 from live replay, got: {replay_stdout}"
    );
    assert!(
        replay_stdout.contains("penta-live-e2e-target"),
        "expected live JSON response body in replay output, got: {replay_stdout}"
    );
    assert_eq!(
        server.hits(),
        1,
        "live loopback server must have received exactly 1 replay request"
    );

    // Confirm replay persisted into the workspace traffic ledger
    {
        let store = WorkspaceStore::open(&layout.db_file)?;
        let traffic = store.list_traffic(20)?;
        assert_eq!(
            traffic.len(),
            2,
            "expected seeded + replayed traffic records"
        );
        assert!(
            traffic
                .iter()
                .any(|t| t.path == "/api/v1/account?view=summary" && t.status_code == 200),
            "expected live replay exchange persisted in SQLite"
        );
    }

    // Step 5: `penta-cli archive export` & `penta-cli archive verify` (non-destructive integrity check)
    let archive_dir = root.join("archives");
    fs::create_dir_all(&archive_dir)?;
    let archive_path = archive_dir.join("engagement.tar.gz");
    let archive_str = path_str(&archive_path);

    let export_arch_out = run_penta(&[
        "archive",
        "export",
        "--workspace",
        &ws,
        "--out",
        &archive_str,
        "--json",
    ])?;
    assert!(
        export_arch_out.status.success(),
        "Step 5a (penta-cli archive export) failed: {}",
        stderr_str(&export_arch_out)
    );
    let export_arch_json: Value = serde_json::from_str(&stdout_str(&export_arch_out))?;
    assert_eq!(export_arch_json["exported"], true);
    let exported_blake3 = export_arch_json["archive_blake3"]
        .as_str()
        .ok_or("archive export JSON missing archive_blake3")?
        .to_string();
    assert!(
        export_arch_json["file_count"].as_u64().unwrap_or(0) >= 2,
        "expected at least 2 archived workspace files: {export_arch_json}"
    );

    let verify_arch_out = run_penta(&["archive", "verify", "--archive", &archive_str, "--json"])?;
    assert!(
        verify_arch_out.status.success(),
        "Step 5b (penta-cli archive verify) failed: {}",
        stderr_str(&verify_arch_out)
    );
    let verify_arch_json: Value = serde_json::from_str(&stdout_str(&verify_arch_out))?;
    assert_eq!(verify_arch_json["verified"], true);
    assert_eq!(
        verify_arch_json["archive_blake3"].as_str(),
        Some(exported_blake3.as_str())
    );
    // Verify archive directory remains non-destructive (only the archive file itself)
    let archive_dir_entries: Vec<_> = fs::read_dir(&archive_dir)?.filter_map(Result::ok).collect();
    assert_eq!(
        archive_dir_entries.len(),
        1,
        "archive verify must not leave unpacked files beside the archive"
    );

    // Step 6: `penta-cli export --format sarif` & `--format md` + secret redaction verification
    let sarif_path = root.join("report.sarif.json");
    let md_path = root.join("report.md");

    let sarif_out = run_penta(&[
        "export",
        "--workspace",
        &ws,
        "--format",
        "sarif",
        "--out",
        &path_str(&sarif_path),
    ])?;
    assert!(
        sarif_out.status.success(),
        "Step 6a (penta-cli export --format sarif) failed: {}",
        stderr_str(&sarif_out)
    );
    let sarif_raw = fs::read_to_string(&sarif_path)?;
    assert!(
        !sarif_raw.contains(&synthetic_canary),
        "raw synthetic secret MUST NEVER appear in exported SARIF report"
    );
    assert!(
        sarif_raw.contains("[REDACTED:SEC-AWS-ACCESS-KEY]"),
        "expected redaction marker in SARIF report"
    );
    let sarif_json: Value = serde_json::from_str(&sarif_raw)?;
    assert!(
        sarif_json["$schema"]
            .as_str()
            .unwrap_or("")
            .contains("sarif-2.1.0"),
        "expected valid SARIF 2.1.0 $schema: {}",
        sarif_json["$schema"]
    );
    assert_eq!(sarif_json["version"], "2.1.0");
    let runs = sarif_json["runs"]
        .as_array()
        .ok_or("SARIF missing runs array")?;
    assert!(!runs.is_empty(), "SARIF runs array must be non-empty");
    let results = runs[0]["results"]
        .as_array()
        .ok_or("SARIF run[0] missing results array")?;
    assert_eq!(results.len(), 3, "expected all 3 findings in SARIF results");

    let md_out = run_penta(&[
        "export",
        "--workspace",
        &ws,
        "--format",
        "md",
        "--out",
        &path_str(&md_path),
    ])?;
    assert!(
        md_out.status.success(),
        "Step 6b (penta-cli export --format md) failed: {}",
        stderr_str(&md_out)
    );
    let md_raw = fs::read_to_string(&md_path)?;
    assert!(
        !md_raw.contains(&synthetic_canary),
        "raw synthetic secret MUST NEVER appear in exported Markdown report"
    );
    assert!(
        md_raw.contains("[REDACTED:SEC-AWS-ACCESS-KEY]"),
        "expected redaction marker in Markdown report"
    );
    assert!(
        md_raw.contains("# Penta Security Findings Report")
            && md_raw.contains("Total findings: **3**")
            && md_raw.contains("Cross-tenant invoice endpoint exposes embedded cloud key")
            && md_raw.contains("Verbose API version header exposed"),
        "expected report header and finding titles in exported Markdown report"
    );

    // Step 7: `penta-cli gate --fail-on high --json` (exit 2) & `--fail-on critical --json` (exit 0)
    let gate_high_out = run_penta(&["gate", "--workspace", &ws, "--fail-on", "high", "--json"])?;
    assert_eq!(
        gate_high_out.status.code(),
        Some(2),
        "Step 7a (gate --fail-on high) must exit 2; stdout={} stderr={}",
        stdout_str(&gate_high_out),
        stderr_str(&gate_high_out)
    );
    let gate_high_json: Value = serde_json::from_str(&stdout_str(&gate_high_out))?;
    assert_eq!(gate_high_json["breached"], true);
    assert_eq!(gate_high_json["breaching_count"], 1);
    assert_eq!(gate_high_json["excluded_resolved"], 1);
    assert_eq!(gate_high_json["max_open_severity"], "high");

    let gate_crit_out = run_penta(&[
        "gate",
        "--workspace",
        &ws,
        "--fail-on",
        "critical",
        "--json",
    ])?;
    assert_eq!(
        gate_crit_out.status.code(),
        Some(0),
        "Step 7b (gate --fail-on critical) must exit 0 because Critical is fixed; stdout={} stderr={}",
        stdout_str(&gate_crit_out),
        stderr_str(&gate_crit_out)
    );
    let gate_crit_json: Value = serde_json::from_str(&stdout_str(&gate_crit_out))?;
    assert_eq!(gate_crit_json["breached"], false);
    assert_eq!(gate_crit_json["breaching_count"], 0);
    assert_eq!(gate_crit_json["excluded_resolved"], 1);

    // Step 8: `penta-cli doctor --workspace <ws> --json` (exit 0, valid JSON, zero SQLite mutation)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&layout.db_file, fs::Permissions::from_mode(0o600))?;
    }
    let sqlite_before = fs::read(&layout.db_file)?;
    let had_wal_before = ws_dir.join("workspace.sqlite-wal").exists();
    let had_shm_before = ws_dir.join("workspace.sqlite-shm").exists();

    let doctor_out =
        run_penta_with_path(&["doctor", "--workspace", &ws, "--json"], OsStr::new(""))?;
    assert_eq!(
        doctor_out.status.code(),
        Some(0),
        "Step 8 (penta-cli doctor) must exit 0; stdout={} stderr={}",
        stdout_str(&doctor_out),
        stderr_str(&doctor_out)
    );
    let doctor_json: Value = serde_json::from_str(&stdout_str(&doctor_out))?;
    assert_eq!(doctor_json["fail_count"], 0);
    assert_eq!(
        find_doctor_check(&doctor_json, "config.manifest")?["status"],
        "Pass"
    );
    assert_eq!(
        find_doctor_check(&doctor_json, "config.secret_hygiene")?["status"],
        "Pass"
    );
    assert_eq!(
        find_doctor_check(&doctor_json, "sqlite.database")?["status"],
        "Pass"
    );

    let sqlite_after = fs::read(&layout.db_file)?;
    assert_eq!(
        sqlite_before, sqlite_after,
        "penta-cli doctor MUST NOT mutate workspace.sqlite on disk"
    );
    assert_eq!(
        ws_dir.join("workspace.sqlite-wal").exists(),
        had_wal_before,
        "penta-cli doctor must not create -wal sidecar"
    );
    assert_eq!(
        ws_dir.join("workspace.sqlite-shm").exists(),
        had_shm_before,
        "penta-cli doctor must not create -shm sidecar"
    );

    drop(server);
    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn passive_only_lock_blocks_mutating_post_replay_with_zero_server_hits()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_temp_dir("passive-lock-replay");
    let ws_dir = root.join("passive-ws");
    let ws = path_str(&ws_dir);

    let init_out = run_penta(&["init", &ws, "--scope", "127.0.0.1", "--passive-only"])?;
    assert!(
        init_out.status.success(),
        "penta-cli init --passive-only failed: {}",
        stderr_str(&init_out)
    );

    let server = LoopbackApiServer::start("passive-lock-check".to_string())?;
    let post_url = format!("{}/api/v1/transfer", server.base_url());

    // Mutating POST must fail closed before opening any TCP connection to the target
    let post_out = run_penta(&[
        "replay",
        "--workspace",
        &ws,
        "--method",
        "POST",
        "--url",
        &post_url,
        "--header",
        "Content-Type: application/json",
        "--body",
        r#"{"amount":500}"#,
    ])?;
    assert!(
        !post_out.status.success(),
        "POST replay must be denied under passive_only_lock; stdout={}",
        stdout_str(&post_out)
    );
    assert!(
        stderr_str(&post_out).contains("passive_only_lock"),
        "expected passive_only_lock denial reason in stderr, got: {}",
        stderr_str(&post_out)
    );
    assert_eq!(
        server.hits(),
        0,
        "mutating POST under passive_only_lock MUST produce strictly 0 hits on the target server"
    );

    // Passive GET against the same server remains permitted, proving server reachability
    let get_url = format!("{}/api/v1/status", server.base_url());
    let get_out = run_penta(&[
        "replay",
        "--workspace",
        &ws,
        "--method",
        "GET",
        "--url",
        &get_url,
    ])?;
    assert!(
        get_out.status.success(),
        "passive GET replay should succeed under passive_only_lock: {}",
        stderr_str(&get_out)
    );
    assert!(stdout_str(&get_out).contains("HTTP 200"));
    assert_eq!(server.hits(), 1);

    drop(server);
    let _ = fs::remove_dir_all(&root);
    Ok(())
}
