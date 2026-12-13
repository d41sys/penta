//! Live compiled-binary integration tests for `penta ingest-capture` protocol
//! capture dissection, crash triage, SQLite finding promotion/deduplication,
//! and fail-closed symlink rejection.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use penta_core::{WorkspaceLayout, WorkspaceStore};
use serde_json::Value;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

const PCAP_MAGIC_LE_USEC: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];
const LINKTYPE_ETHERNET: u32 = 1;

#[derive(Debug)]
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
            "penta-ingest-capture-it-{label}-{}-{nanos}-{seq}",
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

fn build_eth_ipv4_tcp_frame(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let ip_total_len = u16::try_from(20usize + 20usize + payload.len())?;
    let mut frame = Vec::with_capacity(14 + usize::from(ip_total_len));

    // Ethernet header (14 bytes): dst MAC, src MAC, EtherType IPv4 (0x0800)
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    // IPv4 header (20 bytes)
    frame.push(0x45); // version=4, ihl=5
    frame.push(0x00); // DSCP/ECN
    frame.extend_from_slice(&ip_total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]); // id + flags/frag
    frame.push(64); // TTL
    frame.push(6); // protocol = TCP
    frame.extend_from_slice(&[0x00, 0x00]); // header checksum
    frame.extend_from_slice(&[10, 0, 0, 10]); // src IP
    frame.extend_from_slice(&[10, 0, 0, 1]); // dst IP

    // TCP header (20 bytes)
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&1u32.to_be_bytes()); // seq
    frame.extend_from_slice(&0u32.to_be_bytes()); // ack
    frame.push(0x50); // data offset = 5 (20 bytes)
    frame.push(0x18); // PSH + ACK
    frame.extend_from_slice(&4096u16.to_be_bytes()); // window
    frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // checksum + urgent

    frame.extend_from_slice(payload);
    Ok(frame)
}

fn build_minimal_le_pcap(frames: &[&[u8]]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buf = Vec::new();
    // Classic little-endian PCAP global header (24 bytes)
    buf.extend_from_slice(&PCAP_MAGIC_LE_USEC);
    buf.extend_from_slice(&2u16.to_le_bytes()); // version_major
    buf.extend_from_slice(&4u16.to_le_bytes()); // version_minor
    buf.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    buf.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    buf.extend_from_slice(&65_535u32.to_le_bytes()); // snaplen
    buf.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes()); // linktype

    for (idx, frame) in frames.iter().enumerate() {
        let len_u32 = u32::try_from(frame.len())?;
        let ts_sec = 1_700_000_000u32.saturating_add(u32::try_from(idx)?);
        buf.extend_from_slice(&ts_sec.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&len_u32.to_le_bytes()); // incl_len
        buf.extend_from_slice(&len_u32.to_le_bytes()); // orig_len
        buf.extend_from_slice(frame);
    }

    Ok(buf)
}

fn build_modbus_tcp_adu(tx_id: u16, unit_id: u8, fc: u8, addr: u16, value: u16) -> Vec<u8> {
    let mut adu = Vec::with_capacity(12);
    adu.extend_from_slice(&tx_id.to_be_bytes());
    adu.extend_from_slice(&0u16.to_be_bytes()); // protocol_id = 0x0000
    adu.extend_from_slice(&6u16.to_be_bytes()); // length = unit_id (1) + fc (1) + addr (2) + value (2)
    adu.push(unit_id);
    adu.push(fc);
    adu.extend_from_slice(&addr.to_be_bytes());
    adu.extend_from_slice(&value.to_be_bytes());
    adu
}

#[test]
fn ingest_capture_dissects_pcap_and_promotes_findings_to_workspace_sqlite()
-> Result<(), Box<dyn std::error::Error>> {
    let guard = TempDirGuard::new("pcap-promote")?;
    let ws = guard.path().join("workspace");
    fs::create_dir_all(&ws)?;

    let http_payload =
        b"GET /admin HTTP/1.1\r\nHost: lab-gw.local\r\nAuthorization: Basic YWRtaW46cGFzc3dvcmQ=\r\n\r\n";
    let frame = build_eth_ipv4_tcp_frame(54321, 80, http_payload)?;
    let pcap_bytes = build_minimal_le_pcap(&[&frame])?;
    let pcap_path = guard.path().join("plaintext_http.pcap");
    fs::write(&pcap_path, &pcap_bytes)?;

    let out = run_penta(&[
        "ingest-capture",
        "--workspace",
        &path_str(&ws),
        "--format",
        "pcap",
        "--input",
        &path_str(&pcap_path),
        "--target",
        "lab-gw",
        "--promote-findings",
        "--json",
    ])?;

    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0 for valid PCAP ingest; stdout={} stderr={}",
        stdout_str(&out),
        stderr_str(&out)
    );

    let parsed: Value = serde_json::from_str(&stdout_str(&out))?;
    assert_eq!(parsed["kind"], "protocol");
    assert_eq!(parsed["format"], "pcap");
    assert_eq!(parsed["target"], "lab-gw");
    assert_eq!(parsed["report"]["packet_count"], 1);
    assert_eq!(parsed["report"]["truncated"], false);

    let report_findings = parsed["report"]["findings"]
        .as_array()
        .ok_or("missing report.findings array")?;
    assert!(
        !report_findings.is_empty(),
        "expected >= 1 finding from plaintext HTTP Basic Auth PCAP"
    );
    assert!(
        report_findings
            .iter()
            .any(|f| f["cwe"] == "CWE-319" && f["severity"] == "high"),
        "expected CWE-319 high finding in PCAP report, got: {report_findings:?}"
    );

    let promoted_count = parsed["promoted_findings"]
        .as_u64()
        .ok_or("missing promoted_findings integer")?;
    assert!(promoted_count >= 1, "expected promoted_findings >= 1");
    assert_eq!(parsed["deduplicated_findings"], 0);

    let promoted_ids = parsed["promoted_finding_ids"]
        .as_array()
        .ok_or("missing promoted_finding_ids array")?;
    assert_eq!(promoted_ids.len(), usize::try_from(promoted_count)?);
    let first_id = promoted_ids
        .first()
        .and_then(Value::as_str)
        .ok_or("missing promoted finding id string")?;
    assert!(
        first_id.starts_with("proto-pcap-"),
        "expected promoted finding id starting with 'proto-pcap-', got '{first_id}'"
    );

    // Verify finding is persisted in workspace SQLite ledger
    let layout = WorkspaceLayout::from_root(&ws);
    let store = WorkspaceStore::open(&layout.db_file)?;
    let stored_findings = store.list_findings()?;
    assert_eq!(stored_findings.len(), usize::try_from(promoted_count)?);

    let persisted = stored_findings
        .iter()
        .find(|f| f.id == first_id)
        .ok_or("promoted finding missing from SQLite workspace store")?;
    assert_eq!(persisted.vuln_class, "CWE-319");
    assert_eq!(persisted.severity, "high");
    assert_eq!(persisted.asset_id.as_deref(), Some("target:lab-gw"));
    assert!(
        persisted.title.contains("HTTP Basic Authentication"),
        "expected HTTP Basic Authentication title, got '{}'",
        persisted.title
    );

    // Re-running with the same PCAP deduplicates cleanly in SQLite
    let rerun = run_penta(&[
        "ingest-capture",
        "--workspace",
        &path_str(&ws),
        "--format",
        "pcap",
        "--input",
        &path_str(&pcap_path),
        "--target",
        "lab-gw",
        "--promote-findings",
        "--json",
    ])?;
    assert_eq!(rerun.status.code(), Some(0));
    let rerun_json: Value = serde_json::from_str(&stdout_str(&rerun))?;
    assert_eq!(rerun_json["promoted_findings"], 0);
    assert_eq!(rerun_json["deduplicated_findings"], promoted_count);
    assert_eq!(
        store.list_findings()?.len(),
        usize::try_from(promoted_count)?
    );

    Ok(())
}

#[test]
fn ingest_capture_dissects_can_and_modbus_captures() -> Result<(), Box<dyn std::error::Error>> {
    let guard = TempDirGuard::new("can-modbus")?;
    let ws = guard.path().join("workspace");
    fs::create_dir_all(&ws)?;

    // 1. CAN bus candump capture containing UDS SecurityAccess (SID 0x27)
    let can_path = guard.path().join("ecu_uds.candump");
    fs::write(&can_path, "7E0#0227010000000000\n")?;

    let can_out = run_penta(&[
        "ingest-capture",
        "--workspace",
        &path_str(&ws),
        "--format",
        "can",
        "--input",
        &path_str(&can_path),
        "--json",
    ])?;
    assert_eq!(
        can_out.status.code(),
        Some(0),
        "expected exit 0 for CAN capture; stdout={} stderr={}",
        stdout_str(&can_out),
        stderr_str(&can_out)
    );

    let can_json: Value = serde_json::from_str(&stdout_str(&can_out))?;
    assert_eq!(can_json["kind"], "protocol");
    assert_eq!(can_json["format"], "can");
    assert_eq!(can_json["report"]["packet_count"], 1);
    let can_protos = can_json["report"]["protocols_seen"]
        .as_array()
        .ok_or("missing CAN protocols_seen")?;
    assert!(can_protos.iter().any(|p| p == "can"));
    assert!(can_protos.iter().any(|p| p == "uds"));

    let can_findings = can_json["report"]["findings"]
        .as_array()
        .ok_or("missing CAN findings array")?;
    assert_eq!(can_findings.len(), 1);
    assert_eq!(can_findings[0]["cwe"], "CWE-287");
    assert_eq!(can_findings[0]["severity"], "high");
    assert!(
        can_findings[0]["title"]
            .as_str()
            .is_some_and(|t| t.contains("0x27")),
        "expected UDS 0x27 title, got: {}",
        can_findings[0]["title"]
    );

    // 2. Modbus/TCP capture containing Write Single Coil (FC 0x05) and Write Single Register (FC 0x06)
    let mut modbus_bytes = Vec::new();
    modbus_bytes.extend_from_slice(&build_modbus_tcp_adu(1, 1, 0x05, 0x0001, 0xFF00));
    modbus_bytes.extend_from_slice(&build_modbus_tcp_adu(2, 1, 0x06, 0x0010, 0x1234));
    let modbus_path = guard.path().join("plc_writes.modbus");
    fs::write(&modbus_path, &modbus_bytes)?;

    let modbus_out = run_penta(&[
        "ingest-capture",
        "--workspace",
        &path_str(&ws),
        "--format",
        "modbus",
        "--input",
        &path_str(&modbus_path),
        "--json",
    ])?;
    assert_eq!(
        modbus_out.status.code(),
        Some(0),
        "expected exit 0 for Modbus capture; stdout={} stderr={}",
        stdout_str(&modbus_out),
        stderr_str(&modbus_out)
    );

    let modbus_json: Value = serde_json::from_str(&stdout_str(&modbus_out))?;
    assert_eq!(modbus_json["kind"], "protocol");
    assert_eq!(modbus_json["format"], "modbus");
    assert_eq!(modbus_json["report"]["packet_count"], 2);
    let modbus_findings = modbus_json["report"]["findings"]
        .as_array()
        .ok_or("missing Modbus findings array")?;
    assert_eq!(modbus_findings.len(), 2);
    assert!(
        modbus_findings
            .iter()
            .any(|f| f["cwe"] == "CWE-306"
                && f["title"].as_str().is_some_and(|t| t.contains("0x05"))),
        "expected FC 0x05 CWE-306 finding, got: {modbus_findings:?}"
    );
    assert!(
        modbus_findings
            .iter()
            .any(|f| f["cwe"] == "CWE-306"
                && f["title"].as_str().is_some_and(|t| t.contains("0x06"))),
        "expected FC 0x06 CWE-306 finding, got: {modbus_findings:?}"
    );

    Ok(())
}

#[test]
fn ingest_capture_triages_asan_crash_and_deduplicates_in_sqlite()
-> Result<(), Box<dyn std::error::Error>> {
    let guard = TempDirGuard::new("asan-dedup")?;
    let ws = guard.path().join("workspace");
    fs::create_dir_all(&ws)?;

    let trace_run_a = "\
=================================================================
==10421==ERROR: AddressSanitizer: heap-use-after-free on address 0x603000000040 at pc 0x5555555561a0 bp 0x7fffffffd810 sp 0x7fffffffd808
READ of size 8 at 0x603000000040 thread T0
    #0 0x55555555619f in parse_tlv_packet /tmp/fuzz-run-a/src/parser.c:142:9
    #1 0x5555555564c2 in handle_session /tmp/fuzz-run-a/src/session.c:88:5
    #2 0x555555556810 in main /tmp/fuzz-run-a/src/main.c:31:12

0x603000000040 is located 0 bytes inside of 32-byte region [0x603000000040,0x603000000060)
freed by thread T0 here:
    #0 0x7ffff7a4c210 in free
    #1 0x555555556010 in drop_session /tmp/fuzz-run-a/src/session.c:54:3
SUMMARY: AddressSanitizer: heap-use-after-free /tmp/fuzz-run-a/src/parser.c:142:9 in parse_tlv_packet
";

    let trace_run_b = "\
=================================================================
==29884==ERROR: AddressSanitizer: heap-use-after-free on address 0x60300000beef at pc 0x55a0123461a0 bp 0x7ffc9988d810 sp 0x7ffc9988d808
READ of size 8 at 0x60300000beef thread T0
    #0 0x55a01234619f in parse_tlv_packet /tmp/fuzz-run-b/src/parser.c:142:9
    #1 0x55a0123464c2 in handle_session /tmp/fuzz-run-b/src/session.c:88:5
    #2 0x55a012346810 in main /tmp/fuzz-run-b/src/main.c:31:12

0x60300000beef is located 0 bytes inside of 32-byte region [0x60300000beef,0x60300000bf0f)
freed by thread T0 here:
    #0 0x7f123456c210 in free
    #1 0x55a012346010 in drop_session /tmp/fuzz-run-b/src/session.c:54:3
SUMMARY: AddressSanitizer: heap-use-after-free /tmp/fuzz-run-b/src/parser.c:142:9 in parse_tlv_packet
";

    let trace_a_path = guard.path().join("asan_run_a.log");
    let trace_b_path = guard.path().join("asan_run_b.log");
    fs::write(&trace_a_path, trace_run_a)?;
    fs::write(&trace_b_path, trace_run_b)?;

    let out_a = run_penta(&[
        "ingest-capture",
        "--workspace",
        &path_str(&ws),
        "--format",
        "crash",
        "--input",
        &path_str(&trace_a_path),
        "--target",
        "parserd",
        "--promote-findings",
        "--json",
    ])?;
    assert_eq!(
        out_a.status.code(),
        Some(0),
        "first ASan crash ingest must exit 0; stdout={} stderr={}",
        stdout_str(&out_a),
        stderr_str(&out_a)
    );

    let out_b = run_penta(&[
        "ingest-capture",
        "--workspace",
        &path_str(&ws),
        "--format",
        "crash",
        "--input",
        &path_str(&trace_b_path),
        "--target",
        "parserd",
        "--promote-findings",
        "--json",
    ])?;
    assert_eq!(
        out_b.status.code(),
        Some(0),
        "second ASan crash ingest must exit 0; stdout={} stderr={}",
        stdout_str(&out_b),
        stderr_str(&out_b)
    );

    let json_a: Value = serde_json::from_str(&stdout_str(&out_a))?;
    let json_b: Value = serde_json::from_str(&stdout_str(&out_b))?;

    assert_eq!(json_a["kind"], "crash");
    assert_eq!(json_a["format"], "crash");
    assert_eq!(json_a["promoted"], true);
    assert_eq!(json_a["report"]["sanitizer"], "asan");
    assert_eq!(json_a["report"]["bug_class"], "heap-use-after-free");
    assert_eq!(json_a["report"]["cwe"], "CWE-416");
    assert_eq!(json_a["report"]["severity"], "critical");

    assert_eq!(json_b["kind"], "crash");
    assert_eq!(json_b["promoted"], true);
    assert_eq!(json_b["report"]["cwe"], "CWE-416");
    assert_eq!(
        json_a["report"]["fingerprint"], json_b["report"]["fingerprint"],
        "ASLR-only address differences must produce identical BLAKE3 crash fingerprints"
    );

    let id_a = json_a["promoted_finding_id"]
        .as_str()
        .ok_or("missing promoted_finding_id in first crash JSON")?;
    let id_b = json_b["promoted_finding_id"]
        .as_str()
        .ok_or("missing promoted_finding_id in second crash JSON")?;
    assert!(
        id_a.starts_with("crash-"),
        "expected crash-* finding id, got '{id_a}'"
    );
    assert_eq!(id_a, id_b, "duplicate ASan crash must resolve to same id");

    // Verify SQLite deduplicated the two runs into a single `crash-*` finding
    let layout = WorkspaceLayout::from_root(&ws);
    let store = WorkspaceStore::open(&layout.db_file)?;
    let findings = store.list_findings()?;
    assert_eq!(
        findings.len(),
        1,
        "expected SQLite to deduplicate ASLR-shifted ASan traces into 1 finding, found {}",
        findings.len()
    );
    assert_eq!(findings[0].id, id_a);
    assert_eq!(findings[0].vuln_class, "CWE-416");
    assert_eq!(findings[0].severity, "critical");
    assert_eq!(findings[0].asset_id.as_deref(), Some("target:parserd"));

    Ok(())
}

#[cfg(unix)]
#[test]
fn ingest_capture_rejects_symlinked_input_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;

    let guard = TempDirGuard::new("symlink-fail-closed")?;
    let ws = guard.path().join("workspace");
    fs::create_dir_all(&ws)?;

    // Initialize workspace SQLite ledger beforehand so we can assert zero findings written
    let layout = WorkspaceLayout::from_root(&ws);
    let store = WorkspaceStore::open(&layout.db_file)?;
    assert!(store.list_findings()?.is_empty());

    // Symlinked protocol capture input
    let real_can = guard.path().join("real.candump");
    fs::write(&real_can, "7E0#0227010000000000\n")?;
    let link_can = guard.path().join("linked.candump");
    symlink(&real_can, &link_can)?;

    let can_out = run_penta(&[
        "ingest-capture",
        "--workspace",
        &path_str(&ws),
        "--format",
        "can",
        "--input",
        &path_str(&link_can),
        "--promote-findings",
        "--json",
    ])?;
    assert!(
        !can_out.status.success(),
        "symlinked protocol capture must fail closed; stdout={} stderr={}",
        stdout_str(&can_out),
        stderr_str(&can_out)
    );
    let can_err = stderr_str(&can_out);
    assert!(
        can_err.to_ascii_lowercase().contains("symlink"),
        "expected clear symlink rejection error on stderr, got: {can_err}"
    );

    // Symlinked crash trace input
    let real_crash = guard.path().join("real_asan.log");
    fs::write(
        &real_crash,
        "==1001==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000030\n    #0 0x555555555100 in decode /src/dec.c:10\n",
    )?;
    let link_crash = guard.path().join("linked_asan.log");
    symlink(&real_crash, &link_crash)?;

    let crash_out = run_penta(&[
        "ingest-capture",
        "--workspace",
        &path_str(&ws),
        "--format",
        "crash",
        "--input",
        &path_str(&link_crash),
        "--promote-findings",
        "--json",
    ])?;
    assert!(
        !crash_out.status.success(),
        "symlinked crash trace must fail closed; stdout={} stderr={}",
        stdout_str(&crash_out),
        stderr_str(&crash_out)
    );
    let crash_err = stderr_str(&crash_out);
    assert!(
        crash_err.to_ascii_lowercase().contains("symlink"),
        "expected clear symlink rejection error on stderr, got: {crash_err}"
    );

    assert!(
        store.list_findings()?.is_empty(),
        "rejected symlinked captures must write zero findings to SQLite"
    );

    Ok(())
}
