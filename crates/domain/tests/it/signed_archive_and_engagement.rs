//! Integration tests for Issue #147:
//! - Real `WorkspaceStore` (`workspace.sqlite`) archive export, verification, and full SQLite row restoration
//! - Deterministic lexicographical tar ordering and normalized tar/gzip headers
//! - `ArchiveIntegrityReceipt`, `compute_archive_integrity_receipt`, and `canonical_archive_receipt_bytes`

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use domain::archive::{
    ARCHIVE_RECEIPT_DOMAIN, canonical_archive_receipt_bytes, compute_archive_integrity_receipt,
    export_workspace_archive, restore_workspace_archive, verify_workspace_archive,
};
use domain::{
    AssetKind, AssetNode, BlobStore, FindingRecord, TrafficRecord, WorkspaceLayout, WorkspaceStore,
    init_workspace, load_manifest,
};
use flate2::read::GzDecoder;
use serde_json::json;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("penta-it-147-{label}-{nanos}-{seq}"))
}

#[derive(Debug)]
struct TarEntryMeta {
    path: String,
    mtime: u64,
    uid: u64,
    gid: u64,
    mode: u32,
}

fn read_tar_entries_metadata(
    tar_gz_path: &Path,
) -> Result<Vec<TarEntryMeta>, Box<dyn std::error::Error>> {
    let file = File::open(tar_gz_path)?;
    let dec = GzDecoder::new(file);
    let mut archive = tar::Archive::new(dec);
    let mut out = Vec::new();
    for entry_res in archive.entries()? {
        let entry = entry_res?;
        let path = entry.path()?.to_string_lossy().to_string();
        let hdr = entry.header();
        out.push(TarEntryMeta {
            path,
            mtime: hdr.mtime()?,
            uid: hdr.uid()?,
            gid: hdr.gid()?,
            mode: hdr.mode()?,
        });
    }
    Ok(out)
}

#[test]
fn real_workspace_sqlite_exports_verifies_and_restores_all_rows_intact()
-> Result<(), Box<dyn std::error::Error>> {
    let sandbox = unique_tmp("sqlite-roundtrip");
    let src_dir = sandbox.join("src-workspace");
    let dst_dir = sandbox.join("restored-workspace");
    let archive_path = sandbox.join("evidence.tar.gz");

    let layout = init_workspace(
        &src_dir,
        "engagement-147",
        &["api.lab.internal".to_string(), "127.0.0.1:8443".to_string()],
    )?;
    fs::write(
        &layout.notes_file,
        "# Engagement 147\n\nVerified SQLite persistence across portable archive.\n",
    )?;

    let blobs = BlobStore::open(&layout.blobs_dir)?;
    let req_body = b"GET /api/v1/accounts/42 HTTP/1.1\r\nHost: api.lab.internal\r\n\r\n";
    let resp_body = b"{\"account_id\":42,\"owner\":\"alice\",\"status\":\"active\"}";
    let req_hash = blobs.put(req_body, &domain::blobs::pin())?;
    let resp_hash = blobs.put(resp_body, &domain::blobs::pin())?;

    // Open a real WorkspaceStore backed by `workspace.sqlite` (WAL mode) and populate rows.
    let store = WorkspaceStore::open(&layout.db_file)?;
    store.upsert_asset(
        &AssetNode {
            id: "origin:api.lab.internal".to_string(),
            kind: AssetKind::Origin,
            label: "https://api.lab.internal".to_string(),
            metadata: json!({"env": "staging"}),
        },
        1_700_000_000_001,
    )?;
    let traffic_id = store.record_traffic_with_fts(
        &TrafficRecord {
            id: 0,
            timestamp_ms: 1_700_000_000_002,
            method: "GET".to_string(),
            host: "api.lab.internal".to_string(),
            path: "/api/v1/accounts/42".to_string(),
            status_code: 200,
            request_blob_hash: Some(req_hash.clone()),
            response_blob_hash: Some(resp_hash.clone()),
            request_headers_json: r#"{"authorization":"[redacted]"}"#.to_string(),
            response_headers_json: r#"{"content-type":"application/json"}"#.to_string(),
            ..TrafficRecord::default()
        },
        std::str::from_utf8(req_body)?,
        std::str::from_utf8(resp_body)?,
    )?;
    store.upsert_finding(
        &FindingRecord {
            id: "F-147".to_string(),
            title: "Broken Object Level Authorization on /api/v1/accounts/{id}".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            status: "verified".to_string(),
            asset_id: Some("origin:api.lab.internal".to_string()),
            traffic_id: Some(traffic_id),
            summary: "Unauthenticated read of account 42 persisted in workspace.sqlite."
                .to_string(),
            poc_script: Some("curl -s https://api.lab.internal/api/v1/accounts/42".to_string()),
            created_at_ms: 1_700_000_000_003,
        },
        domain::VerdictSource::Scan,
    )?;

    // Export while `store` is still live (proves WAL checkpointing + `workspace.sqlite` inclusion).
    let summary = export_workspace_archive(&src_dir, &archive_path, 1_700_000_000_500)?;
    assert_eq!(summary.file_count, 5); // 2 blobs + notes.md + penta.yaml + workspace.sqlite

    // Verify in memory without disk writes and confirm `workspace.sqlite` is verified.
    let report = verify_workspace_archive(&archive_path)?;
    assert!(report.valid);
    assert_eq!(report.file_count, 5);
    assert_eq!(report.workspace_name.as_deref(), Some("engagement-147"));
    assert!(
        report
            .verified_files
            .contains(&"workspace.sqlite".to_string())
    );
    assert!(report.verified_files.contains(&"penta.yaml".to_string()));
    assert!(report.verified_files.contains(&"notes.md".to_string()));

    // Confirm tar entries are strictly ordered (manifest.json first, then lexicographical paths)
    // with normalized headers (mtime=0, uid=0, gid=0, mode=0o600).
    let entries = read_tar_entries_metadata(&archive_path)?;
    assert_eq!(entries.len(), 6);
    assert_eq!(entries[0].path, "manifest.json");
    let archived_paths: Vec<String> = entries[1..].iter().map(|e| e.path.clone()).collect();
    let mut sorted_paths = archived_paths.clone();
    sorted_paths.sort();
    assert_eq!(archived_paths, sorted_paths);
    for meta in &entries {
        assert_eq!(
            meta.mtime, 0,
            "expected normalized mtime=0 for {}",
            meta.path
        );
        assert_eq!(meta.uid, 0, "expected normalized uid=0 for {}", meta.path);
        assert_eq!(meta.gid, 0, "expected normalized gid=0 for {}", meta.path);
        assert_eq!(
            meta.mode, 0o600,
            "expected normalized mode=0o600 for {}",
            meta.path
        );
    }

    // Restore into a completely fresh workspace directory and prove all SQLite rows survive intact.
    let restored = restore_workspace_archive(&archive_path, &dst_dir)?;
    assert_eq!(restored.file_count, 5);
    assert_eq!(restored.archive_blake3, summary.archive_blake3);

    let restored_layout = WorkspaceLayout::from_root(&dst_dir);
    assert!(restored_layout.db_file.is_file());
    let restored_manifest = load_manifest(&restored_layout)?;
    assert_eq!(restored_manifest.name, "engagement-147");

    let restored_store = WorkspaceStore::open(&restored_layout.db_file)?;
    let restored_graph = restored_store.load_asset_graph()?;
    assert_eq!(restored_graph.node_count(), 1);

    let restored_findings = restored_store.list_findings()?;
    assert_eq!(restored_findings.len(), 1);
    assert_eq!(restored_findings[0].id, "F-147");
    assert_eq!(restored_findings[0].vuln_class, "CWE-639");

    let restored_traffic = restored_store.list_traffic(10)?;
    assert_eq!(restored_traffic.len(), 1);
    assert_eq!(restored_traffic[0].path, "/api/v1/accounts/42");
    assert_eq!(
        restored_traffic[0].request_blob_hash.as_deref(),
        Some(req_hash.as_str())
    );
    assert_eq!(
        restored_traffic[0].response_blob_hash.as_deref(),
        Some(resp_hash.as_str())
    );

    let restored_blobs = BlobStore::open(&restored_layout.blobs_dir)?;
    let integrity = restored_store.verify_workspace_integrity(&restored_blobs)?;
    assert_eq!(integrity.checked_blobs, 2);
    assert!(integrity.missing_or_corrupt.is_empty());

    drop(store);
    drop(restored_store);
    let _ = fs::remove_dir_all(&sandbox);
    Ok(())
}

#[test]
fn reproducible_archive_exports_yield_identical_receipts_and_detect_one_byte_tamper()
-> Result<(), Box<dyn std::error::Error>> {
    let sandbox = unique_tmp("reproducible-receipt");
    let ws_a = sandbox.join("ws-a");
    let ws_b = sandbox.join("ws-b");
    let archive_a = sandbox.join("a.tar.gz");
    let archive_b = sandbox.join("b.tar.gz");
    let archive_modified = sandbox.join("modified.tar.gz");

    // Populate ws-a and ws-b with identical bytes written in opposite order, including both
    // `workspace.sqlite` and legacy `workspace.db`.
    fs::create_dir_all(ws_a.join("blobs/11"))?;
    fs::create_dir_all(ws_a.join("blobs/ff"))?;
    fs::write(ws_a.join("workspace.sqlite"), b"sqlite-db-bytes-v1")?;
    fs::write(ws_a.join("workspace.db"), b"legacy-db-bytes-v0")?;
    fs::write(ws_a.join("notes.md"), b"# Notes\n")?;
    fs::write(
        ws_a.join("penta.yaml"),
        b"apiVersion: penta/v1\nname: repro-ws\n",
    )?;
    fs::write(ws_a.join("blobs/11/blob_alpha"), b"alpha-payload")?;
    fs::write(ws_a.join("blobs/ff/blob_zeta"), b"zeta-payload")?;

    fs::create_dir_all(ws_b.join("blobs/ff"))?;
    fs::create_dir_all(ws_b.join("blobs/11"))?;
    fs::write(ws_b.join("blobs/ff/blob_zeta"), b"zeta-payload")?;
    fs::write(ws_b.join("blobs/11/blob_alpha"), b"alpha-payload")?;
    fs::write(
        ws_b.join("penta.yaml"),
        b"apiVersion: penta/v1\nname: repro-ws\n",
    )?;
    fs::write(ws_b.join("notes.md"), b"# Notes\n")?;
    fs::write(ws_b.join("workspace.db"), b"legacy-db-bytes-v0")?;
    fs::write(ws_b.join("workspace.sqlite"), b"sqlite-db-bytes-v1")?;

    let created_at_ms = 1_700_000_123_000;
    let sum_a = export_workspace_archive(&ws_a, &archive_a, created_at_ms)?;
    let sum_b = export_workspace_archive(&ws_b, &archive_b, created_at_ms)?;

    assert_eq!(sum_a.file_count, 6);
    assert_eq!(sum_b.file_count, 6);
    assert_eq!(sum_a.archive_blake3, sum_b.archive_blake3);
    assert_eq!(fs::read(&archive_a)?, fs::read(&archive_b)?);

    let receipt_a =
        compute_archive_integrity_receipt(&archive_a, "evidence-key-1", 1_700_000_200_000)?;
    let receipt_b =
        compute_archive_integrity_receipt(&archive_b, "evidence-key-1", 1_700_000_200_000)?;
    assert_eq!(receipt_a, receipt_b);
    assert_eq!(receipt_a.archive_blake3, sum_a.archive_blake3);
    assert_eq!(receipt_a.file_count, 6);

    let canonical_a = canonical_archive_receipt_bytes(&receipt_a);
    let canonical_b = canonical_archive_receipt_bytes(&receipt_b);
    assert_eq!(canonical_a, canonical_b);
    let expected_prefix = format!("{ARCHIVE_RECEIPT_DOMAIN}\0");
    assert!(canonical_a.starts_with(expected_prefix.as_bytes()));

    // Mutating receipt metadata changes canonical bytes
    let mut different_key_receipt = receipt_a.clone();
    different_key_receipt.key_id = "evidence-key-2".to_string();
    assert_ne!(
        canonical_a,
        canonical_archive_receipt_bytes(&different_key_receipt)
    );

    // 1-byte change in workspace content alters archive_blake3, manifest_blake3, and canonical receipt bytes
    fs::write(ws_b.join("notes.md"), b"# NoteS\n")?;
    let sum_mod = export_workspace_archive(&ws_b, &archive_modified, created_at_ms)?;
    assert_ne!(sum_mod.archive_blake3, sum_a.archive_blake3);
    let receipt_mod =
        compute_archive_integrity_receipt(&archive_modified, "evidence-key-1", 1_700_000_200_000)?;
    assert_ne!(receipt_mod.archive_blake3, receipt_a.archive_blake3);
    assert_ne!(receipt_mod.manifest_blake3, receipt_a.manifest_blake3);
    assert_ne!(canonical_archive_receipt_bytes(&receipt_mod), canonical_a);

    // 1-byte tamper directly on the exported `.tar.gz` alters raw archive BLAKE3 and fails closed
    let mut tampered_bytes = fs::read(&archive_a)?;
    let flip_idx = tampered_bytes.len() / 2;
    tampered_bytes[flip_idx] ^= 0x01;
    let tampered_archive = sandbox.join("tampered-raw.tar.gz");
    fs::write(&tampered_archive, &tampered_bytes)?;
    let tampered_digest = blake3::hash(&tampered_bytes).to_hex().to_string();
    assert_ne!(tampered_digest, receipt_a.archive_blake3);
    assert!(verify_workspace_archive(&tampered_archive).is_err());
    assert!(
        compute_archive_integrity_receipt(&tampered_archive, "evidence-key-1", 1_700_000_200_000)
            .is_err()
    );

    let _ = fs::remove_dir_all(&sandbox);
    Ok(())
}
