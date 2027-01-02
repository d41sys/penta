//! End-to-end CLI integration tests for Workbench CLI parity (#129 — #41, #58, #60):
//! 1. `penta-cli storage purge` (`--host` / `--all` / fail-closed flag validation) and `penta-cli storage gc`
//!    (orphan BLAKE3 blob reclamation, referenced blob preservation, FTS5 optimize + SQLite VACUUM).
//! 2. `penta-cli archive export` (`0o600` private permissions, symlink target refusal) ->
//!    `penta-cli archive verify` (passes on clean archive, fails closed on 1-byte raw or payload tamper,
//!    leaves zero unpacked files behind) -> `penta-cli archive restore` (clean restore + symlink `--dest` refusal).
//! 3. `penta-cli ingest` (`nuclei`, `httpx`, `ffuf`, `nmap`) deterministic ingestion into SQLite with
//!    32 MiB bounded input reads and directory rejection.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{BlobStore, TrafficRecord, WorkspaceLayout, WorkspaceStore, load_manifest};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde_json::Value;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "penta-parity-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ))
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

fn init_test_workspace(dir: &Path) -> Result<WorkspaceLayout, Box<dyn std::error::Error>> {
    let ws = path_str(dir);
    let out = run_penta(&["init", &ws, "--scope", "127.0.0.1"])?;
    assert!(
        out.status.success(),
        "penta-cli init failed: {}",
        stderr_str(&out)
    );
    Ok(WorkspaceLayout::from_root(dir))
}

#[test]
fn storage_purge_by_host_all_and_invalid_flag_combinations()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("storage-purge");
    let layout = init_test_workspace(&ws_dir)?;
    let ws = path_str(&ws_dir);

    let store = WorkspaceStore::open(&layout.db_file)?;
    store.record_traffic_with_fts(
        &TrafficRecord {
            id: 0,
            timestamp_ms: 1000,
            method: "GET".to_string(),
            host: "alpha.lab.local".to_string(),
            path: "/v1/orders".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "{}".to_string(),
            response_headers_json: "{}".to_string(),
            ..TrafficRecord::default()
        },
        "",
        "alpha-secret-token-1",
    )?;
    store.record_traffic_with_fts(
        &TrafficRecord {
            id: 0,
            timestamp_ms: 1001,
            method: "POST".to_string(),
            host: "alpha.lab.local".to_string(),
            path: "/v1/checkout".to_string(),
            status_code: 201,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "{}".to_string(),
            response_headers_json: "{}".to_string(),
            ..TrafficRecord::default()
        },
        "cart=1",
        "alpha-secret-token-2",
    )?;
    store.record_traffic_with_fts(
        &TrafficRecord {
            id: 0,
            timestamp_ms: 1002,
            method: "GET".to_string(),
            host: "beta.lab.local".to_string(),
            path: "/health".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "{}".to_string(),
            response_headers_json: "{}".to_string(),
            ..TrafficRecord::default()
        },
        "",
        "beta-preserved-body",
    )?;

    // Fail-closed: neither --host nor --all
    let neither = run_penta(&["storage", "purge", "--workspace", &ws])?;
    assert!(!neither.status.success());

    // Fail-closed: both --host and --all
    let both = run_penta(&[
        "storage",
        "purge",
        "--workspace",
        &ws,
        "--host",
        "alpha.lab.local",
        "--all",
    ])?;
    assert!(!both.status.success());

    // Fail-closed: empty --host
    let empty_host = run_penta(&["storage", "purge", "--workspace", &ws, "--host", "   "])?;
    assert!(!empty_host.status.success());

    // Purge only alpha.lab.local
    let purge_host = run_penta(&[
        "storage",
        "purge",
        "--workspace",
        &ws,
        "--host",
        "alpha.lab.local",
        "--json",
    ])?;
    assert!(
        purge_host.status.success(),
        "penta-cli storage purge --host failed: {}",
        stderr_str(&purge_host)
    );
    let host_json: Value = serde_json::from_str(&stdout_str(&purge_host))?;
    assert_eq!(host_json["deleted_traffic"], 2);
    assert_eq!(host_json["scope"], "host:alpha.lab.local");

    let remaining = store.list_traffic(50)?;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].host, "beta.lab.local");
    assert!(
        store
            .search_traffic_fts("alpha-secret-token", 10)?
            .is_empty()
    );
    assert_eq!(
        store.search_traffic_fts("beta-preserved-body", 10)?.len(),
        1
    );

    // Purge all remaining traffic
    let purge_all = run_penta(&["storage", "purge", "--workspace", &ws, "--all", "--json"])?;
    assert!(
        purge_all.status.success(),
        "penta-cli storage purge --all failed: {}",
        stderr_str(&purge_all)
    );
    let all_json: Value = serde_json::from_str(&stdout_str(&purge_all))?;
    assert_eq!(all_json["deleted_traffic"], 1);
    assert_eq!(all_json["scope"], "all");
    assert!(store.list_traffic(50)?.is_empty());

    // Human-readable invocation on empty ledger succeeds cleanly
    let human = run_penta(&["storage", "purge", "--workspace", &ws, "--all"])?;
    assert!(
        human.status.success(),
        "human storage purge failed: {}",
        stderr_str(&human)
    );
    assert!(stdout_str(&human).contains("Purged 0 traffic record(s)"));

    let _ = fs::remove_dir_all(&ws_dir);
    Ok(())
}

#[test]
fn storage_gc_reclaims_orphan_blobs_preserves_referenced_and_compacts_db()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("storage-gc");
    let layout = init_test_workspace(&ws_dir)?;
    let ws = path_str(&ws_dir);

    let store = WorkspaceStore::open(&layout.db_file)?;
    let blobs = BlobStore::open(&layout.blobs_dir)?;

    let kept_payload = b"referenced-response-body-keep-me";
    let orphan_1 = b"unreferenced-orphan-blob-one-11111111111111";
    let orphan_2 = b"purged-host-response-blob-two-222222222222222222";

    let kept_hash = blobs.put(kept_payload, &domain::blobs::pin())?;
    let orphan_1_hash = blobs.put(orphan_1, &domain::blobs::pin())?;
    let orphan_2_hash = blobs.put(orphan_2, &domain::blobs::pin())?;
    // Written before the grace window, so a deletion or the clean-up may take them.
    let written = SystemTime::now() - 2 * domain::blobs::BLOB_REMOVAL_GRACE;
    for hash in [&kept_hash, &orphan_1_hash, &orphan_2_hash] {
        File::open(layout.blobs_dir.join(&hash[..2]).join(hash))?.set_modified(written)?;
    }

    store.record_traffic_with_fts(
        &TrafficRecord {
            id: 0,
            timestamp_ms: 2000,
            method: "GET".to_string(),
            host: "keep.lab.local".to_string(),
            path: "/api/keep".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: Some(kept_hash.clone()),
            request_headers_json: "{}".to_string(),
            response_headers_json: "{}".to_string(),
            ..TrafficRecord::default()
        },
        "",
        "keep",
    )?;
    store.record_traffic_with_fts(
        &TrafficRecord {
            id: 0,
            timestamp_ms: 2001,
            method: "GET".to_string(),
            host: "drop.lab.local".to_string(),
            path: "/api/drop".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: Some(orphan_2_hash.clone()),
            request_headers_json: "{}".to_string(),
            response_headers_json: "{}".to_string(),
            ..TrafficRecord::default()
        },
        "",
        "drop",
    )?;

    // Purging drop.lab.local removes the body only its exchange used, orphan_2.
    let purge_out = run_penta(&[
        "storage",
        "purge",
        "--workspace",
        &ws,
        "--host",
        "drop.lab.local",
    ])?;
    assert!(
        purge_out.status.success(),
        "purge failed: {}",
        stderr_str(&purge_out)
    );

    assert!(blobs.get(&orphan_2_hash).is_err());
    let gc_out = run_penta(&["storage", "gc", "--workspace", &ws, "--json"])?;
    assert!(
        gc_out.status.success(),
        "penta-cli storage gc failed: {}",
        stderr_str(&gc_out)
    );
    let gc_json: Value = serde_json::from_str(&stdout_str(&gc_out))?;
    assert_eq!(gc_json["blobs_removed"], 1);
    assert_eq!(gc_json["blob_bytes_freed"], u64::try_from(orphan_1.len())?);
    assert_eq!(gc_json["blobs_retained"], 1);
    assert_eq!(
        gc_json["blob_bytes_retained"],
        u64::try_from(kept_payload.len())?
    );
    assert_eq!(gc_json["referenced_blob_count"], 1);
    assert_eq!(gc_json["db_compacted"], true);
    assert!(gc_json["db_bytes_after"].as_u64().unwrap_or(0) > 0);

    // Referenced blob remains intact and unreferenced blobs are removed
    assert_eq!(blobs.get(&kept_hash)?, kept_payload);
    assert!(blobs.get(&orphan_1_hash).is_err());
    assert!(blobs.get(&orphan_2_hash).is_err());

    // Workspace integrity check still succeeds after GC + VACUUM
    let verify_out = run_penta(&["verify-integrity", "--workspace", &ws])?;
    assert!(
        verify_out.status.success(),
        "verify-integrity failed after gc: {}",
        stderr_str(&verify_out)
    );

    let _ = fs::remove_dir_all(&ws_dir);
    Ok(())
}

fn repack_archive_with_tampered_entry(
    src_archive: &Path,
    dst_archive: &Path,
    target_entry: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let in_file = File::open(src_archive)?;
    let dec = GzDecoder::new(in_file);
    let mut reader = tar::Archive::new(dec);

    let out_file = File::create(dst_archive)?;
    let enc = GzEncoder::new(out_file, Compression::default());
    let mut writer = tar::Builder::new(enc);

    let mut tampered = false;
    for entry_res in reader.entries()? {
        let mut entry = entry_res?;
        let rel = entry.path()?.into_owned();
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        if rel_str == target_entry && !data.is_empty() {
            data[0] ^= 0x01;
            tampered = true;
        }
        let mut header = tar::Header::new_gnu();
        header.set_size(u64::try_from(data.len())?);
        header.set_mode(0o600);
        header.set_cksum();
        writer.append_data(&mut header, &rel_str, data.as_slice())?;
    }
    assert!(
        tampered,
        "expected target entry '{target_entry}' inside archive"
    );
    let gz = writer.into_inner()?;
    gz.finish()?;
    Ok(())
}

#[test]
fn archive_export_verify_restore_tamper_and_symlink_guards()
-> Result<(), Box<dyn std::error::Error>> {
    let base_dir = unique_temp_dir("archive-e2e");
    let ws_dir = base_dir.join("workspace");
    let layout = init_test_workspace(&ws_dir)?;
    let ws = path_str(&ws_dir);

    // Seed notes and a BLAKE3 blob (export_workspace_archive packs penta.yaml, notes.md, blobs/)
    let notes_content = "# Engagement Notes\nVerified archive parity.\n";
    fs::write(&layout.notes_file, notes_content)?;
    let blobs = BlobStore::open(&layout.blobs_dir)?;
    let blob_body = b"{\"archived\":true}";
    let blob_hash = blobs.put(blob_body, &domain::blobs::pin())?;
    // Only bodies a row names are packed.
    // A proxy rule with a sign-in: its password stays out of the archive.
    domain::WorkspaceStore::open(&layout.db_file)?.set_kv(
        "proxy_listener_json",
        r#"{"upstream_rules":[{"id":"a","enabled":true,"destination":"*","kind":"http","proxy_host":"proxy.test","proxy_port":8080,"username":"ada"}]}"#,
        1,
    )?;
    domain::WorkspaceStore::open(&layout.db_file)?.record_traffic(&domain::TrafficRecord {
        method: "GET".to_string(),
        host: "archive.test".to_string(),
        path: "/".to_string(),
        response_blob_hash: Some(blob_hash.clone()),
        request_headers_json: "[]".to_string(),
        response_headers_json: "[]".to_string(),
        ..domain::TrafficRecord::default()
    })?;

    let archive_path = base_dir.join("exports").join("workspace-backup.tar.gz");
    let archive_str = path_str(&archive_path);

    // 1. Export archive
    let export_out = run_penta(&[
        "archive",
        "export",
        "--workspace",
        &ws,
        "--out",
        &archive_str,
        "--json",
    ])?;
    assert!(
        export_out.status.success(),
        "penta-cli archive export failed: {}",
        stderr_str(&export_out)
    );
    let export_json: Value = serde_json::from_str(&stdout_str(&export_out))?;
    assert_eq!(export_json["exported"], true);
    assert_eq!(export_json["file_count"], 4);
    assert!(export_json["total_bytes"].as_u64().unwrap_or(0) > 0);
    let exported_blake3 = export_json["archive_blake3"]
        .as_str()
        .ok_or("missing archive_blake3 in export JSON")?;
    assert_eq!(exported_blake3.len(), 64);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&archive_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "exported archive must have 0o600 permissions");
    }

    // 2. Verify clean archive without leaving unpacked files alongside archive
    let verify_out = run_penta(&["archive", "verify", "--archive", &archive_str, "--json"])?;
    assert!(
        verify_out.status.success(),
        "penta-cli archive verify failed on clean archive: {}",
        stderr_str(&verify_out)
    );
    let verify_json: Value = serde_json::from_str(&stdout_str(&verify_out))?;
    assert_eq!(verify_json["verified"], true);
    assert_eq!(verify_json["file_count"], export_json["file_count"]);
    assert_eq!(verify_json["archive_blake3"], export_json["archive_blake3"]);

    let exports_entries: Vec<String> = fs::read_dir(base_dir.join("exports"))?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        exports_entries,
        vec!["workspace-backup.tar.gz".to_string()],
        "archive verify must not leave unpacked files in archive directory"
    );

    // 3a. 1-byte raw gzip tamper MUST fail closed
    let tampered_raw = base_dir.join("tampered-raw.tar.gz");
    let mut raw_bytes = fs::read(&archive_path)?;
    let mid = raw_bytes.len() / 2;
    raw_bytes[mid] ^= 0x01;
    fs::write(&tampered_raw, &raw_bytes)?;
    let bad_raw = run_penta(&[
        "archive",
        "verify",
        "--archive",
        &path_str(&tampered_raw),
        "--json",
    ])?;
    assert!(
        !bad_raw.status.success(),
        "expected 1-byte raw tampered archive to fail verification"
    );

    // 3b. 1-byte payload tamper inside valid gzip/tar MUST fail BLAKE3 manifest check
    let tampered_payload = base_dir.join("tampered-payload.tar.gz");
    repack_archive_with_tampered_entry(&archive_path, &tampered_payload, "notes.md")?;
    let bad_payload = run_penta(&[
        "archive",
        "verify",
        "--archive",
        &path_str(&tampered_payload),
        "--json",
    ])?;
    assert!(
        !bad_payload.status.success(),
        "expected 1-byte payload tampered archive to fail BLAKE3 verification"
    );
    assert!(
        stderr_str(&bad_payload).contains("checksum mismatch"),
        "expected checksum mismatch error, got: {}",
        stderr_str(&bad_payload)
    );

    // 4. Restore clean archive into a fresh destination directory
    let restored_dir = base_dir.join("restored");
    let restored_str = path_str(&restored_dir);
    let restore_out = run_penta(&[
        "archive",
        "restore",
        "--archive",
        &archive_str,
        "--dest",
        &restored_str,
        "--json",
    ])?;
    assert!(
        restore_out.status.success(),
        "penta-cli archive restore failed: {}",
        stderr_str(&restore_out)
    );
    let restore_json: Value = serde_json::from_str(&stdout_str(&restore_out))?;
    let said = stderr_str(&restore_out);
    assert!(said.contains("the proxy password of 'ada'"), "{said}");
    assert!(said.contains("penta-cli trust --workspace"), "{said}");
    assert_eq!(restore_json["restored"], true);
    assert_eq!(restore_json["file_count"], export_json["file_count"]);
    assert_eq!(
        restore_json["archive_blake3"],
        export_json["archive_blake3"]
    );

    let restored_layout = WorkspaceLayout::from_root(&restored_dir);
    assert_eq!(
        fs::read_to_string(&restored_layout.notes_file)?,
        notes_content
    );
    let restored_manifest = load_manifest(&restored_layout)?;
    assert_eq!(restored_manifest.name, "workspace");
    let restored_blobs = BlobStore::open(&restored_layout.blobs_dir)?;
    assert_eq!(restored_blobs.get(&blob_hash)?, blob_body);

    // 5. Symlink refusal on both `--out` (export) and `--dest` (restore)
    #[cfg(unix)]
    {
        let victim_file = base_dir.join("victim.tar.gz");
        fs::write(&victim_file, b"do-not-overwrite-victim")?;
        let symlink_out = base_dir.join("out-link.tar.gz");
        std::os::unix::fs::symlink(&victim_file, &symlink_out)?;
        let bad_export = run_penta(&[
            "archive",
            "export",
            "--workspace",
            &ws,
            "--out",
            &path_str(&symlink_out),
        ])?;
        assert!(
            !bad_export.status.success(),
            "expected archive export to refuse symlink --out"
        );
        assert!(stderr_str(&bad_export).contains("symlink"));
        assert_eq!(fs::read(&victim_file)?, b"do-not-overwrite-victim");

        let dangling_out = base_dir.join("dangling-out.tar.gz");
        std::os::unix::fs::symlink(base_dir.join("does-not-exist.tar.gz"), &dangling_out)?;
        let bad_dangling_export = run_penta(&[
            "archive",
            "export",
            "--workspace",
            &ws,
            "--out",
            &path_str(&dangling_out),
        ])?;
        assert!(
            !bad_dangling_export.status.success(),
            "expected archive export to refuse dangling symlink --out"
        );

        let victim_dir = base_dir.join("victim-dir");
        fs::create_dir_all(&victim_dir)?;
        let symlink_dest = base_dir.join("dest-link");
        std::os::unix::fs::symlink(&victim_dir, &symlink_dest)?;
        let bad_restore = run_penta(&[
            "archive",
            "restore",
            "--archive",
            &archive_str,
            "--dest",
            &path_str(&symlink_dest),
        ])?;
        assert!(
            !bad_restore.status.success(),
            "expected archive restore to refuse symlink --dest"
        );
        assert!(stderr_str(&bad_restore).contains("symlink"));
        assert_eq!(
            fs::read_dir(&victim_dir)?.count(),
            0,
            "victim directory behind symlink must remain untouched"
        );

        let dangling_dest = base_dir.join("dangling-dest-link");
        std::os::unix::fs::symlink(base_dir.join("nonexistent-dir"), &dangling_dest)?;
        let bad_dangling_restore = run_penta(&[
            "archive",
            "restore",
            "--archive",
            &archive_str,
            "--dest",
            &path_str(&dangling_dest),
        ])?;
        assert!(
            !bad_dangling_restore.status.success(),
            "expected archive restore to refuse dangling symlink --dest"
        );
    }

    let _ = fs::remove_dir_all(&base_dir);
    Ok(())
}

#[test]
fn ingest_nuclei_httpx_ffuf_nmap_and_bounded_input_guards() -> Result<(), Box<dyn std::error::Error>>
{
    let base_dir = unique_temp_dir("ingest-e2e");
    let ws_dir = base_dir.join("workspace");
    let layout = init_test_workspace(&ws_dir)?;
    let ws = path_str(&ws_dir);

    // 1. Nuclei JSONL (includes a duplicate to prove deterministic deduplication)
    let nuclei_path = base_dir.join("nuclei.jsonl");
    fs::write(
        &nuclei_path,
        concat!(
            r#"{"template-id":"cors-misconfig","info":{"name":"CORS Misconfiguration","severity":"medium"},"host":"app.lab.local","matched-at":"https://app.lab.local/api/v1"}"#,
            "\n",
            r#"{"template-id":"cors-misconfig","info":{"name":"CORS Misconfiguration","severity":"medium"},"host":"app.lab.local","matched-at":"https://app.lab.local/api/v1"}"#,
            "\n",
        ),
    )?;
    let nuclei_out = run_penta(&[
        "ingest",
        "--workspace",
        &ws,
        "--format",
        "nuclei",
        "--input",
        &path_str(&nuclei_path),
        "--json",
    ])?;
    assert!(
        nuclei_out.status.success(),
        "penta-cli ingest nuclei failed: {}",
        stderr_str(&nuclei_out)
    );
    let nuclei_json: Value = serde_json::from_str(&stdout_str(&nuclei_out))?;
    assert_eq!(nuclei_json["format"], "nuclei_jsonl");
    assert_eq!(nuclei_json["findings_added"], 1);
    assert_eq!(nuclei_json["findings_deduplicated"], 1);
    assert!(nuclei_json["assets_added"].as_u64().unwrap_or(0) >= 1);

    // 2. httpx JSONL
    let httpx_path = base_dir.join("httpx.json");
    fs::write(
        &httpx_path,
        r#"{"url":"https://app.lab.local","host":"app.lab.local","status_code":200,"title":"Demo App","tech":["Rust","Axum"]}"#,
    )?;
    let httpx_out = run_penta(&[
        "ingest",
        "--workspace",
        &ws,
        "--format",
        "httpx",
        "--input",
        &path_str(&httpx_path),
        "--json",
    ])?;
    assert!(
        httpx_out.status.success(),
        "penta-cli ingest httpx failed: {}",
        stderr_str(&httpx_out)
    );
    let httpx_json: Value = serde_json::from_str(&stdout_str(&httpx_out))?;
    assert_eq!(httpx_json["format"], "httpx_json");
    assert_eq!(httpx_json["assets_added"], 1);
    assert_eq!(httpx_json["coverage_added"], 1);

    // 3. ffuf JSON
    let ffuf_path = base_dir.join("ffuf.json");
    fs::write(
        &ffuf_path,
        r#"{"results":[{"url":"https://app.lab.local/admin","status":403,"length":128}]}"#,
    )?;
    let ffuf_out = run_penta(&[
        "ingest",
        "--workspace",
        &ws,
        "--format",
        "ffuf",
        "--input",
        &path_str(&ffuf_path),
        "--json",
    ])?;
    assert!(
        ffuf_out.status.success(),
        "penta-cli ingest ffuf failed: {}",
        stderr_str(&ffuf_out)
    );
    let ffuf_json: Value = serde_json::from_str(&stdout_str(&ffuf_out))?;
    assert_eq!(ffuf_json["format"], "ffuf_json");
    assert_eq!(ffuf_json["assets_added"], 1);
    assert_eq!(ffuf_json["coverage_added"], 1);

    // 4. nmap XML (human-readable mode too)
    let nmap_path = base_dir.join("nmap.xml");
    fs::write(
        &nmap_path,
        r#"<nmaprun><host><address addr="10.10.0.5" addrtype="ipv4"/><port protocol="tcp" portid="8443" state="open" name="https"/></host></nmaprun>"#,
    )?;
    let nmap_out = run_penta(&[
        "ingest",
        "--workspace",
        &ws,
        "--format",
        "nmap",
        "--input",
        &path_str(&nmap_path),
    ])?;
    assert!(
        nmap_out.status.success(),
        "penta-cli ingest nmap failed: {}",
        stderr_str(&nmap_out)
    );
    assert!(stdout_str(&nmap_out).contains("Ingested nmap_xml scan"));

    // Verify all ingested records persisted in workspace SQLite
    let store = WorkspaceStore::open(&layout.db_file)?;
    let findings = store.list_findings()?;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].title, "CORS Misconfiguration");

    let graph = store.load_asset_graph()?;
    assert!(
        graph.node_count() >= 5,
        "expected >= 5 ingested asset nodes, got {}",
        graph.node_count()
    );
    assert!(
        graph
            .shortest_path("origin:10.10.0.5", "service:10.10.0.5:8443/tcp")
            .is_some(),
        "expected nmap origin -> service edge in asset graph"
    );

    let coverage = store.list_coverage_entries()?;
    assert!(
        coverage.len() >= 3,
        "expected >= 3 coverage entries (httpx, ffuf, nmap), got {}",
        coverage.len()
    );

    // 5. Bounded input guards: reject directories and >32 MiB files
    let dir_input = run_penta(&[
        "ingest",
        "--workspace",
        &ws,
        "--format",
        "nuclei",
        "--input",
        &path_str(&base_dir),
    ])?;
    assert!(
        !dir_input.status.success(),
        "expected penta-cli ingest to refuse directory input"
    );
    assert!(stderr_str(&dir_input).contains("refusing to read directory"));

    let oversized_path = base_dir.join("oversized-32mib.jsonl");
    let oversized_file = File::create(&oversized_path)?;
    oversized_file.set_len(32 * 1024 * 1024 + 1)?;
    drop(oversized_file);
    let oversized_out = run_penta(&[
        "ingest",
        "--workspace",
        &ws,
        "--format",
        "nuclei",
        "--input",
        &path_str(&oversized_path),
    ])?;
    assert!(
        !oversized_out.status.success(),
        "expected penta-cli ingest to refuse >32 MiB input"
    );
    assert!(stderr_str(&oversized_out).contains("exceeds maximum allowed size"));

    let _ = fs::remove_dir_all(&base_dir);
    Ok(())
}

#[test]
fn storage_backs_up_lists_restores_and_salvages() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let workspace = dir.path().join("ws");
    let ws = workspace.to_str().ok_or("path")?;
    let penta = |args: &[&str]| -> Result<String, Box<dyn std::error::Error>> {
        let out = crate::cli().args(args).output()?;
        assert!(out.status.success(), "{args:?}: {out:?}");
        Ok(String::from_utf8(out.stdout)?)
    };
    penta(&["init", ws])?;
    penta(&["storage", "backup", "--workspace", ws])?;
    let listed = penta(&["storage", "backups", "--workspace", ws])?;
    let name = listed.split('\t').next().ok_or("no backup listed")?;
    let restored = penta(&["storage", "restore", "--workspace", ws, "--from", name])?;
    assert!(restored.contains("replaced-"), "{restored}");
    let into = dir.path().join("salvaged");
    let into = into.to_str().ok_or("path")?;
    let salvaged = penta(&["storage", "salvage", "--workspace", ws, "--into", into])?;
    assert!(salvaged.contains("Every row was read."), "{salvaged}");
    Ok(())
}

#[test]
fn storage_clean_up_works_on_the_database_the_workspace_has()
-> Result<(), Box<dyn std::error::Error>> {
    // No database: an error, and none is made.
    let empty_dir = unique_temp_dir("storage-no-database");
    let empty = path_str(&empty_dir);
    fs::create_dir_all(&empty_dir)?;
    for args in [
        vec!["storage", "gc", "--workspace", &empty],
        vec!["storage", "purge", "--all", "--workspace", &empty],
    ] {
        let out = run_penta(&args)?;
        assert!(!out.status.success(), "{args:?}");
        assert!(stderr_str(&out).contains("no workspace database"));
        for name in domain::DATABASE_NAMES {
            assert!(!empty_dir.join(name).exists(), "{args:?} made {name}");
        }
    }
    let _ = fs::remove_dir_all(&empty_dir);

    // An older workspace: its database is `workspace.db`.
    let ws_dir = unique_temp_dir("storage-older-database");
    let ws = path_str(&ws_dir);
    let made = init_test_workspace(&ws_dir)?;
    fs::rename(&made.db_file, ws_dir.join("workspace.db"))?;
    let layout = WorkspaceLayout::from_root(&ws_dir);
    let blobs = BlobStore::open(&layout.blobs_dir)?;
    let hash = blobs.put(b"an old response body", &domain::blobs::pin())?;
    let written = SystemTime::now() - 2 * domain::blobs::BLOB_REMOVAL_GRACE;
    File::open(layout.blobs_dir.join(&hash[..2]).join(&hash))?.set_modified(written)?;
    WorkspaceStore::open(ws_dir.join("workspace.db"))?.record_traffic_with_fts(
        &TrafficRecord {
            id: 0,
            timestamp_ms: 1,
            method: "GET".to_string(),
            host: "old.lab.local".to_string(),
            path: "/".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: Some(hash.clone()),
            request_headers_json: "{}".to_string(),
            response_headers_json: "{}".to_string(),
            ..TrafficRecord::default()
        },
        "",
        "",
    )?;
    let gc = run_penta(&["storage", "gc", "--workspace", &ws])?;
    assert!(gc.status.success(), "{}", stderr_str(&gc));
    assert_eq!(blobs.get(&hash)?, b"an old response body");
    assert!(!ws_dir.join("workspace.sqlite").exists());

    // With both, the one used is said, and the one not purged too.
    drop(WorkspaceStore::open(ws_dir.join("workspace.sqlite"))?);
    let purged = run_penta(&["storage", "purge", "--all", "--json", "--workspace", &ws])?;
    assert!(purged.status.success(), "{}", stderr_str(&purged));
    assert_eq!(stderr_str(&purged).matches("two databases").count(), 1);
    let said: Value = serde_json::from_str(&stdout_str(&purged))?;
    assert_eq!(said["deleted_traffic"], 1);
    assert_eq!(said["database"], path_str(&ws_dir.join("workspace.db")));
    assert_eq!(
        said["database_not_purged"],
        path_str(&ws_dir.join("workspace.sqlite"))
    );

    let _ = fs::remove_dir_all(&ws_dir);
    Ok(())
}
