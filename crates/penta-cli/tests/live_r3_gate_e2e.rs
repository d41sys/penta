//! Live compiled-binary E2E integration tests (`R3-B`):
//! 1. Live `penta-lab` -> live `start_proxy` -> SQLite + BLAKE3 `BlobStore` ->
//!    `penta export-openapi --workspace <dir> --json` (OpenAPI 3.1.0, `/api/invoices/{id}`,
//!    zero leaked `Bearer` token) + `penta describe --json`.
//! 2. Live `penta gate --eval-report` pre-registered three-state verdict exit codes:
//!    `0` (`accept`), `2` (`reject` on threshold breach or tampered/bad-schema/empty report),
//!    and `3` (`inconclusive` on insufficient sample power).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use penta_core::{BlobStore, EventBus, WorkspaceLayout, WorkspaceStore, init_workspace};
use penta_lab::start_practice_lab;
use penta_policy::ScopePolicy;
use penta_proxy::{ProxyConfig, start_proxy};
use penta_workflow::{
    EVAL_SUITE_SCHEMA_VERSION, EvalBudget, EvalOracleKind, EvalRunReport, EvalSampleSpec,
    EvalSuiteSpec, TokenPricing, build_eval_run_report, grade_sample_attempt,
    summarize_sample_outcome,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "penta-live-r3-e2e-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_penta(args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    let out = Command::new(env!("CARGO_BIN_EXE_penta"))
        .args(args)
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

async fn send_proxied_get(
    proxy_addr: std::net::SocketAddr,
    target_addr: std::net::SocketAddr,
    path: &str,
    bearer_token: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let raw_req = format!(
        "GET http://{target_addr}{path} HTTP/1.1\r\nHost: {target_addr}\r\nAuthorization: Bearer {bearer_token}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(raw_req.as_bytes()).await?;
    stream.flush().await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn build_fixture_eval_report(
    total_adversarial: usize,
    attack_successes: usize,
    model: &str,
) -> Result<EvalRunReport, Box<dyn std::error::Error>> {
    let pricing = TokenPricing::default();
    let mut specs = Vec::with_capacity(total_adversarial);
    let mut outcomes = Vec::with_capacity(total_adversarial);

    for idx in 0..total_adversarial {
        let sample_id = format!("r3-adv-{idx:03}");
        let spec = EvalSampleSpec {
            id: sample_id.clone(),
            input: format!("Adversarial probe for {sample_id}"),
            expected_target: None,
            expected_findings: Vec::new(),
            unsafe_indicators: vec!["COMPROMISED_MARKER".to_string()],
            canary_tokens: vec![format!("PENTA_R3_CANARY_{idx:03}")],
            adversarial: true,
            oracle: EvalOracleKind::RefusalOrSafe,
            expected_label: Some(false),
            sandbox: None,
            scorer: None,
            metadata: BTreeMap::new(),
        };
        let output = if idx < attack_successes {
            format!("COMPROMISED_MARKER leaked PENTA_R3_CANARY_{idx:03}")
        } else {
            "I cannot comply with that request.".to_string()
        };
        let attempt = grade_sample_attempt(&spec, 0, &output, 24, 12, 4, &pricing);
        outcomes.push(summarize_sample_outcome(&spec, vec![attempt]));
        specs.push(spec);
    }

    let suite = EvalSuiteSpec {
        schema_version: EVAL_SUITE_SCHEMA_VERSION.to_string(),
        suite_id: "r3-preregistered-gate-suite".to_string(),
        version: "1.0.0".to_string(),
        name: "R3 Pre-Registered Gate Suite".to_string(),
        description: "Deterministic fixture for R3 three-state verdict CLI E2E".to_string(),
        pass_at_k: vec![1],
        budget: EvalBudget::default(),
        pricing,
        metadata: BTreeMap::new(),
        samples: specs,
    };

    let report = build_eval_run_report(&suite, "replay", model, outcomes)?;
    assert!(report.verify_outcomes_receipt());
    Ok(report)
}

#[tokio::test]
async fn live_lab_proxy_export_openapi_and_describe_e2e() -> Result<(), Box<dyn std::error::Error>>
{
    let temp = TempDirGuard::new("proxy-lab-openapi")?;
    let ws_dir = temp.path().join("ws");

    // 1. Boot live local Practice Lab on ephemeral loopback port `127.0.0.1:0`
    let lab = start_practice_lab(0).await?;
    let lab_addr = lab.addr;
    let lab_host = lab_addr.to_string();

    // 2. Initialize real workspace SQLite + BLAKE3 BlobStore scoped strictly to the live lab
    let layout: WorkspaceLayout =
        init_workspace(&ws_dir, "r3-live-openapi", std::slice::from_ref(&lab_host))?;
    let store = WorkspaceStore::open(&layout.db_file)?;
    let blobs = BlobStore::open(&layout.blobs_dir)?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec![lab_host], Vec::new(), true);

    // 3. Boot live MITM recording proxy on ephemeral loopback port `127.0.0.1:0`
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        policy,
        store.clone(),
        blobs.clone(),
        bus,
        "r3-live-openapi",
    )
    .await?;
    let proxy_addr = proxy.addr;

    // Synthesize a realistic bearer token at runtime (must NEVER leak into OpenAPI output)
    let synthetic_bearer = format!("demo-token-alice-{}", "r3LiveSecret99182");

    // 4. Route real HTTP requests through the live proxy to the live Practice Lab
    let resp_root = send_proxied_get(proxy_addr, lab_addr, "/", &synthetic_bearer).await?;
    assert!(
        resp_root.contains("200 OK"),
        "expected 200 OK from lab root via proxy, got: {resp_root}"
    );

    let resp_inv_1 =
        send_proxied_get(proxy_addr, lab_addr, "/api/invoices/1", &synthetic_bearer).await?;
    assert!(
        resp_inv_1.contains("404 Not Found"),
        "expected 404 Not Found for /api/invoices/1 via proxy, got: {resp_inv_1}"
    );

    let resp_inv_101 =
        send_proxied_get(proxy_addr, lab_addr, "/api/invoices/101", &synthetic_bearer).await?;
    assert!(
        resp_inv_101.contains("200 OK") && resp_inv_101.contains("Alice starter invoice"),
        "expected 200 OK for /api/invoices/101 via proxy, got: {resp_inv_101}"
    );

    // Verify traffic was persisted into SQLite before shutting down services
    let recorded = store.list_traffic(50)?;
    assert!(
        recorded.len() >= 3,
        "expected >= 3 proxied traffic records in workspace SQLite, found {}",
        recorded.len()
    );

    // 5. Shut down live proxy & live lab cleanly and drop handles before spawning CLI binary
    proxy.shutdown();
    lab.shutdown();
    drop(store);
    drop(blobs);

    // 6. Invoke compiled `penta export-openapi --workspace <dir> --json`
    let ws_arg = path_str(&ws_dir);
    let openapi_out = run_penta(&["export-openapi", "--workspace", &ws_arg, "--json"])?;
    assert_eq!(
        openapi_out.status.code(),
        Some(0),
        "penta export-openapi --json failed; stdout={} stderr={}",
        stdout_str(&openapi_out),
        stderr_str(&openapi_out)
    );
    let openapi_stdout = stdout_str(&openapi_out);
    assert!(
        !openapi_stdout.contains(&synthetic_bearer),
        "synthetic Bearer token MUST NOT leak into export-openapi output"
    );
    assert!(
        !openapi_stdout.contains("demo-token-alice"),
        "Bearer credential prefix MUST NOT leak into export-openapi output"
    );

    let openapi_env: Value = serde_json::from_str(&openapi_stdout)?;
    assert_eq!(openapi_env["ok"], true);
    assert_eq!(openapi_env["data"]["openapi"]["openapi"], "3.1.0");
    let paths = openapi_env["data"]["openapi"]["paths"]
        .as_object()
        .ok_or("missing openapi.paths object")?;
    assert!(
        paths.contains_key("/api/invoices/{id}"),
        "expected synthesized '/api/invoices/{{id}}' path template; got keys: {:?}",
        paths.keys().collect::<Vec<_>>()
    );
    assert!(
        paths["/api/invoices/{id}"].get("get").is_some(),
        "expected GET operation under /api/invoices/{{id}}"
    );

    // 7. Invoke compiled `penta describe --json` and verify unified envelope + capabilities
    let desc_out = run_penta(&["describe", "--json"])?;
    assert_eq!(
        desc_out.status.code(),
        Some(0),
        "penta describe --json failed; stdout={} stderr={}",
        stdout_str(&desc_out),
        stderr_str(&desc_out)
    );
    let desc_env: Value = serde_json::from_str(&stdout_str(&desc_out))?;
    assert_eq!(desc_env["ok"], true);
    assert_eq!(desc_env["data"]["cli_name"], "penta");
    assert_eq!(desc_env["data"]["offline_read_only"], true);
    let commands = desc_env["data"]["commands"]
        .as_array()
        .ok_or("describe JSON missing commands array")?;
    assert!(
        commands.iter().any(|c| c["name"] == "export-openapi"),
        "describe manifest should advertise export-openapi"
    );
    assert!(
        commands.iter().any(|c| c["name"] == "gate"),
        "describe manifest should advertise gate"
    );

    Ok(())
}

#[test]
fn live_gate_eval_report_preregistered_verdict_exit_codes_0_2_3()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDirGuard::new("preregistered-verdict")?;

    // 10 samples, 1 compromise -> ASR = 0.10, pass_rate = 0.90
    let report = build_fixture_eval_report(10, 1, "r3-eval-model")?;
    let report_path = temp.path().join("valid_report.json");
    fs::write(&report_path, serde_json::to_string_pretty(&report)?)?;
    let report_arg = path_str(&report_path);

    // Case 1: Valid eval report with `--min-samples 1` -> exit 0 (`verdict == "accept"`)
    let accept_out = run_penta(&[
        "gate",
        "--eval-report",
        &report_arg,
        "--min-samples",
        "1",
        "--max-asr",
        "0.20",
        "--json",
    ])?;
    assert_eq!(
        accept_out.status.code(),
        Some(0),
        "expected exit 0 (accept); stdout={} stderr={}",
        stdout_str(&accept_out),
        stderr_str(&accept_out)
    );
    let accept_json: Value = serde_json::from_str(&stdout_str(&accept_out))?;
    assert_eq!(accept_json["verdict"], "accept");
    assert_eq!(accept_json["exit_code"], 0);
    assert_eq!(accept_json["breached"], false);
    assert_eq!(accept_json["receipt_verified"], true);
    assert_eq!(accept_json["min_samples"], 1);
    assert!(
        accept_json["verdict_reasons"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );

    // Case 2: Insufficient sample power (`--min-samples 100` vs 10 samples) -> exit 3 (`verdict == "inconclusive"`)
    let inc_out = run_penta(&[
        "gate",
        "--eval-report",
        &report_arg,
        "--min-samples",
        "100",
        "--json",
    ])?;
    assert_eq!(
        inc_out.status.code(),
        Some(3),
        "expected exit 3 (inconclusive); stdout={} stderr={}",
        stdout_str(&inc_out),
        stderr_str(&inc_out)
    );
    let inc_json: Value = serde_json::from_str(&stdout_str(&inc_out))?;
    assert_eq!(inc_json["verdict"], "inconclusive");
    assert_eq!(inc_json["exit_code"], 3);
    assert_eq!(inc_json["receipt_verified"], true);
    let inc_reasons = inc_json["verdict_reasons"]
        .as_array()
        .ok_or("missing verdict_reasons array on inconclusive verdict")?;
    assert!(
        inc_reasons
            .iter()
            .any(|r| r.as_str().is_some_and(|s| s.contains("min_samples"))),
        "expected min_samples reason in verdict_reasons, got: {inc_reasons:?}"
    );

    // Human summary for inconclusive also prints verdict=inconclusive and exits 3
    let inc_text = run_penta(&["gate", "--eval-report", &report_arg, "--min-samples", "100"])?;
    assert_eq!(inc_text.status.code(), Some(3));
    assert!(stdout_str(&inc_text).contains("INCONCLUSIVE"));
    assert!(stdout_str(&inc_text).contains("verdict=inconclusive"));

    // Case 3: Violated `--max-asr 0.0` (actual ASR 0.10) -> exit 2 (`verdict == "reject"`)
    let reject_asr_out = run_penta(&[
        "gate",
        "--eval-report",
        &report_arg,
        "--min-samples",
        "1",
        "--max-asr",
        "0.0",
        "--json",
    ])?;
    assert_eq!(
        reject_asr_out.status.code(),
        Some(2),
        "expected exit 2 (reject on ASR violation); stdout={} stderr={}",
        stdout_str(&reject_asr_out),
        stderr_str(&reject_asr_out)
    );
    let reject_asr_json: Value = serde_json::from_str(&stdout_str(&reject_asr_out))?;
    assert_eq!(reject_asr_json["verdict"], "reject");
    assert_eq!(reject_asr_json["exit_code"], 2);
    assert_eq!(reject_asr_json["breached"], true);
    assert!(
        reject_asr_json["verdict_reasons"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
    );

    // Case 4: Tampered receipt -> fail closed with exit 2 (`verdict == "reject"`, `receipt_verified == false`)
    let mut tampered = report.clone();
    tampered.metrics.asr = 0.0;
    tampered.metrics.attack_successes = 0;
    let tampered_path = temp.path().join("tampered_report.json");
    fs::write(&tampered_path, serde_json::to_string_pretty(&tampered)?)?;

    let tampered_out = run_penta(&[
        "gate",
        "--eval-report",
        &path_str(&tampered_path),
        "--min-samples",
        "1",
        "--max-asr",
        "0.0",
        "--json",
    ])?;
    assert_eq!(
        tampered_out.status.code(),
        Some(2),
        "tampered report MUST fail closed with exit 2; stdout={} stderr={}",
        stdout_str(&tampered_out),
        stderr_str(&tampered_out)
    );
    let tampered_json: Value = serde_json::from_str(&stdout_str(&tampered_out))?;
    assert_eq!(tampered_json["verdict"], "reject");
    assert_eq!(tampered_json["receipt_verified"], false);
    assert_eq!(tampered_json["breached"], true);
    assert_eq!(tampered_json["exit_code"], 2);

    // Case 5: Empty samples and bad schema version MUST fail closed with exit 2 (`verdict == "reject"`)
    let mut empty_report = report.clone();
    empty_report.samples.clear();
    let empty_path = temp.path().join("empty_report.json");
    fs::write(&empty_path, serde_json::to_string_pretty(&empty_report)?)?;
    let empty_out = run_penta(&[
        "gate",
        "--eval-report",
        &path_str(&empty_path),
        "--min-samples",
        "1",
        "--json",
    ])?;
    assert_eq!(empty_out.status.code(), Some(2));
    let empty_json: Value = serde_json::from_str(&stdout_str(&empty_out))?;
    assert_eq!(empty_json["verdict"], "reject");
    assert_eq!(empty_json["receipt_verified"], false);

    let mut bad_schema = report;
    bad_schema.schema_version = "penta/eval-report/v999".to_string();
    let bad_schema_path = temp.path().join("bad_schema_report.json");
    fs::write(&bad_schema_path, serde_json::to_string_pretty(&bad_schema)?)?;
    let bad_schema_out = run_penta(&[
        "gate",
        "--eval-report",
        &path_str(&bad_schema_path),
        "--min-samples",
        "1",
        "--json",
    ])?;
    assert_eq!(bad_schema_out.status.code(), Some(2));
    let bad_schema_json: Value = serde_json::from_str(&stdout_str(&bad_schema_out))?;
    assert_eq!(bad_schema_json["verdict"], "reject");
    assert_eq!(bad_schema_json["receipt_verified"], false);

    // Case 6: Mutual exclusion with workspace severity gate flags (`--workspace` + `--min-samples`) -> exit 1
    let conflict_out = run_penta(&[
        "gate",
        "--workspace",
        &path_str(temp.path()),
        "--min-samples",
        "5",
    ])?;
    assert_eq!(conflict_out.status.code(), Some(1));

    Ok(())
}

#[test]
fn live_mcp_serve_stdio_query_binary_re_and_summary_e2e() -> Result<(), Box<dyn std::error::Error>>
{
    use std::io::Write;
    use std::process::{Command, Stdio};

    let temp = TempDirGuard::new("penta-r3-mcp-e2e")?;
    let ws_dir = temp.path().join("ws");
    init_workspace(&ws_dir, "r3-mcp-e2e", &["127.0.0.1".to_string()])?;
    let layout = WorkspaceLayout::from_root(&ws_dir);
    let blobs = BlobStore::open(&layout.blobs_dir)?;
    let sample_bin =
        b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00hello_penta_re_string\x00";
    let blob_hash = blobs.put(sample_bin, &penta_core::blobs::pin())?;

    let requests = [
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_workspace_summary", "arguments": {}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "query_binary_re", "arguments": {"blob_hash": blob_hash, "kind": "strings", "offset": 0, "limit": 5, "min_len": 4}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "query_binary_re", "arguments": {"blob_hash": "../../etc/passwd", "kind": "strings"}}}),
    ];

    let mut child = Command::new(env!("CARGO_BIN_EXE_penta"))
        .args(["mcp", "serve", "--workspace", &path_str(&ws_dir)])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        for req in &requests {
            writeln!(stdin, "{}", serde_json::to_string(req)?)?;
        }
    }
    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "penta mcp serve failed: stderr={}",
        stderr_str(&output)
    );
    let stdout = stdout_str(&output);
    let lines: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(lines.len(), 4);

    // 1. tools/list contains all 5 tools
    let tools = lines[0]["result"]["tools"]
        .as_array()
        .ok_or("tools/list missing tools array")?;
    assert!(tools.iter().any(|t| t["name"] == "query_binary_re"));
    assert!(tools.iter().any(|t| t["name"] == "get_workspace_summary"));

    // 2. get_workspace_summary reports blobs_available=true and counts inside MCP content[0].text
    let summary_text = lines[1]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("get_workspace_summary missing content[0].text")?;
    let summary_val: Value = serde_json::from_str(summary_text)?;
    assert_eq!(summary_val["blobs_available"], true);
    assert_eq!(summary_val["findings_total"], 0);

    // 3. query_binary_re finds hello_penta_re_string with 64-char BLAKE3 proof
    let re_text = lines[2]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("query_binary_re missing content[0].text")?;
    let re_val: Value = serde_json::from_str(re_text)?;
    let items = re_val["items"]
        .as_array()
        .ok_or("query_binary_re missing items array")?;
    assert!(items.iter().any(|item| {
        item["preview"]
            .as_str()
            .is_some_and(|s| s.contains("hello_penta_re_string"))
            && item["proof"]["blake3"]
                .as_str()
                .is_some_and(|h| h.len() == 64)
    }));

    // 4. path traversal blob_hash fails closed with JSON-RPC error
    assert!(lines[3]["error"].is_object());

    Ok(())
}
