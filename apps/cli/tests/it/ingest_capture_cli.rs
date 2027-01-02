//! Live compiled-binary integration tests for `penta-cli ingest-capture` protocol
//! capture dissection, crash triage, SQLite finding promotion/deduplication,
//! and fail-closed symlink rejection.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{WorkspaceLayout, WorkspaceStore};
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
    let out = crate::cli().args(args).output()?;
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

#[test]
fn ingest_capture_dissects_pcap_and_promotes_findings_to_workspace_sqlite()
-> Result<(), Box<dyn std::error::Error>> {
    let guard = TempDirGuard::new("pcap-promote")?;
    let ws = guard.path().join("workspace");
    domain::init_workspace(&ws, "lab", &[])?;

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
