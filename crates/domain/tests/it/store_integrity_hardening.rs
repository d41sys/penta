use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use domain::blobs::BlobStore;
use domain::store::{
    FindingEvidenceRecord, FindingRecord, FindingTriageRecord, MAX_FTS_QUERY_BYTES,
    MAX_FTS_QUERY_TOKENS, MAX_QUERY_LIMIT, PocReplayRecord, ProxyPoolRecord, SessionCookieRecord,
    StoreError, TrafficAnnotationRecord, TrafficRecord, WebSocketFrameRecord, WorkspaceStore,
};
use rusqlite::{Connection, params};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_tmp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "penta-issue94-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn sample_traffic(
    host: &str,
    path: &str,
    req_h: Option<String>,
    resp_h: Option<String>,
) -> TrafficRecord {
    TrafficRecord {
        id: 0,
        timestamp_ms: 1_700_000_000_000,
        method: "GET".to_string(),
        host: host.to_string(),
        path: path.to_string(),
        status_code: 200,
        request_blob_hash: req_h,
        response_blob_hash: resp_h,
        request_headers_json: r#"{"accept":"application/json"}"#.to_string(),
        response_headers_json: r#"{"content-type":"application/json"}"#.to_string(),
        ..TrafficRecord::default()
    }
}

fn sample_finding(id: &str) -> FindingRecord {
    FindingRecord {
        id: id.to_string(),
        title: format!("Finding {id}"),
        severity: "high".to_string(),
        vuln_class: "CWE-639".to_string(),
        status: "verified".to_string(),
        asset_id: Some("endpoint:/api/items/1".to_string()),
        traffic_id: None,
        summary: "Test finding".to_string(),
        poc_script: None,
        created_at_ms: 1_700_000_000_000,
    }
}

#[cfg(unix)]
#[test]
fn unix_db_and_wal_sidecars_have_0600_permissions() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_tmp_dir("perms");
    let db_path = dir.join("workspace.sqlite");

    // 1. Freshly opened DB (and any created -wal / -shm sidecars) must be 0o600
    let store = WorkspaceStore::open(&db_path)?;
    store.set_kv("k", "v", 1000)?;
    drop(store);

    let db_mode = fs::metadata(&db_path)?.permissions().mode() & 0o777;
    assert_eq!(db_mode, 0o600, "DB file must have 0o600 permissions");

    // 2. Pre-existing looser DB + sidecars must be tightened to 0o600 on reopen
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644))?;
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let shm_path = PathBuf::from(format!("{}-shm", db_path.display()));
    fs::write(&wal_path, b"")?;
    fs::write(&shm_path, b"")?;
    fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o644))?;
    fs::set_permissions(&shm_path, fs::Permissions::from_mode(0o644))?;

    let store2 = WorkspaceStore::open(&db_path)?;
    assert_eq!(
        fs::metadata(&db_path)?.permissions().mode() & 0o777,
        0o600,
        "Reopened DB file must be tightened to 0o600"
    );
    if wal_path.exists() {
        assert_eq!(
            fs::metadata(&wal_path)?.permissions().mode() & 0o777,
            0o600,
            "WAL sidecar must be tightened to 0o600"
        );
    }
    if shm_path.exists() {
        assert_eq!(
            fs::metadata(&shm_path)?.permissions().mode() & 0o777,
            0o600,
            "SHM sidecar must be tightened to 0o600"
        );
    }
    drop(store2);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn pragma_secure_delete_is_enabled_and_zeros_deleted_payloads()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_tmp_dir("secure-delete");
    let db_path = dir.join("workspace.sqlite");
    let store = WorkspaceStore::open(&db_path)?;

    assert!(
        store.secure_delete_enabled()?,
        "PRAGMA secure_delete must be ON"
    );

    let secret_marker = "PENTA_SECRET_ZEROIZE_MARKER_9f8e7d6c5b4a3210";
    store.upsert_session_cookie(&SessionCookieRecord {
        id: "cookie-1".to_string(),
        domain: "lab.local".to_string(),
        path: "/".to_string(),
        name: "session".to_string(),
        value: secret_marker.to_string(),
        secure: true,
        http_only: true,
        updated_at_ms: 1000,
    })?;

    // Flush marker to main DB file, then delete it and checkpoint again without VACUUM.
    {
        let raw = Connection::open(&db_path)?;
        raw.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    }
    assert!(store.delete_session_cookie("cookie-1")?);
    drop(store);
    {
        let raw = Connection::open(&db_path)?;
        raw.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    }

    let raw_bytes = fs::read(&db_path)?;
    assert!(
        !raw_bytes
            .windows(secret_marker.len())
            .any(|w| w == secret_marker.as_bytes()),
        "deleted secret bytes must be overwritten when PRAGMA secure_delete = ON"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn referenced_blob_hashes_propagates_sqlite_errors_instead_of_returning_empty()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_tmp_dir("ref-blobs-err");
    let db_path = dir.join("workspace.sqlite");
    let store = WorkspaceStore::open(&db_path)?;

    let tid = store.record_traffic(&sample_traffic(
        "api.local",
        "/v1/orders",
        Some("hash_req_1".to_string()),
        Some("hash_resp_1".to_string()),
    ))?;
    store.upsert_finding(&sample_finding("F-1"))?;
    store.record_poc_replay(&PocReplayRecord {
        id: 0,
        finding_id: "F-1".to_string(),
        timestamp_ms: 1000,
        passed: true,
        exit_code: 0,
        evidence_blob_hash: Some("hash_poc_1".to_string()),
    })?;
    store.record_ws_frame(&WebSocketFrameRecord {
        id: 0,
        traffic_id: Some(tid),
        timestamp_ms: 1001,
        direction: "server_to_client".to_string(),
        opcode: "text".to_string(),
        payload_preview: "hi".to_string(),
        payload_blob_hash: Some("hash_ws_1".to_string()),
        connection_id: None,
        payload_len: None,
        compressed_len: None,
        edited: false,
    })?;
    store.record_finding_retest(
        "F-1",
        1002,
        "still_vulnerable",
        Some(200),
        "repro",
        Some("hash_retest_1"),
    )?;

    let blobs = BlobStore::open(dir.join("blobs"))?;
    let hashes = store.referenced_blob_hashes(&blobs)?;
    assert_eq!(hashes.len(), 5);
    assert!(hashes.contains("hash_req_1"));
    assert!(hashes.contains("hash_resp_1"));
    assert!(hashes.contains("hash_poc_1"));
    assert!(hashes.contains("hash_ws_1"));
    assert!(hashes.contains("hash_retest_1"));

    // Drop one evidence table externally to simulate DB schema corruption.
    {
        let raw = Connection::open(&db_path)?;
        raw.execute_batch("DROP TABLE finding_retests;")?;
    }

    let err = store.referenced_blob_hashes(&blobs);
    assert!(
        matches!(err, Err(StoreError::Sqlite(_))),
        "referenced_blob_hashes must fail closed with StoreError::Sqlite on DB error, got: {err:?}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn atomic_transactions_clean_and_rollback_multi_statement_mutations()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_tmp_dir("atomic-tx");
    let db_path = dir.join("workspace.sqlite");
    let store = WorkspaceStore::open(&db_path)?;
    let blobs = BlobStore::open(dir.join("blobs"))?;

    // 1. purge_traffic_by_host atomically cleans traffic_annotations, traffic_fts, and traffic_exchanges
    let tid_a = store.record_traffic_with_fts(
        &sample_traffic("victim.local", "/secret", None, None),
        "alpha_req_token",
        "alpha_resp_token",
    )?;
    let tid_b = store.record_traffic_with_fts(
        &sample_traffic("keep.local", "/public", None, None),
        "beta_req_token",
        "beta_resp_token",
    )?;
    store.upsert_traffic_annotation(&TrafficAnnotationRecord {
        traffic_id: tid_a,
        color: "red".to_string(),
        bookmarked: true,
        tags: vec!["idor".to_string()],
        note: "victim note".to_string(),
        updated_at_ms: 1000,
    })?;
    store.upsert_traffic_annotation(&TrafficAnnotationRecord {
        traffic_id: tid_b,
        color: "green".to_string(),
        bookmarked: false,
        tags: vec!["safe".to_string()],
        note: "keep note".to_string(),
        updated_at_ms: 1000,
    })?;

    let deleted = store.purge_traffic_by_host("victim.local", &blobs)?;
    assert_eq!(deleted.deleted, 1);
    assert!(store.get_traffic_by_id(tid_a)?.is_none());
    assert!(store.get_traffic_by_id(tid_b)?.is_some());
    assert!(store.search_traffic_fts("alpha_resp_token", 10)?.is_empty());
    assert_eq!(store.search_traffic_fts("beta_resp_token", 10)?.len(), 1);
    let anns = store.list_traffic_annotations()?;
    assert!(!anns.contains_key(&tid_a));
    assert!(anns.contains_key(&tid_b));

    // 2. Rollback proof for purge_traffic_by_host when deleting traffic_exchanges aborts
    {
        let raw = Connection::open(&db_path)?;
        raw.execute_batch(
            "CREATE TRIGGER trg_abort_traffic_delete
             BEFORE DELETE ON traffic_exchanges
             BEGIN
                 SELECT RAISE(ABORT, 'injected delete failure');
             END;",
        )?;
    }
    assert!(matches!(
        store.purge_traffic_by_host("keep.local", &blobs),
        Err(StoreError::Sqlite(_))
    ));
    // Because purge_traffic_by_host is transactional, annotations and FTS must still exist!
    assert!(store.list_traffic_annotations()?.contains_key(&tid_b));
    assert_eq!(store.search_traffic_fts("beta_resp_token", 10)?.len(), 1);

    // Rollback proof for purge_all_traffic under the same abort trigger
    assert!(matches!(
        store.purge_all_traffic(&blobs),
        Err(StoreError::Sqlite(_))
    ));
    assert!(store.list_traffic_annotations()?.contains_key(&tid_b));
    assert_eq!(store.search_traffic_fts("beta_resp_token", 10)?.len(), 1);

    {
        let raw = Connection::open(&db_path)?;
        raw.execute_batch("DROP TRIGGER trg_abort_traffic_delete;")?;
    }

    // 3. Atomic upsert_proxy_pool_entry rollback proof
    store.upsert_proxy_pool_entry(&ProxyPoolRecord {
        id: "p1".to_string(),
        label: "Primary".to_string(),
        scheme: "http".to_string(),
        address: "127.0.0.1:8080".to_string(),
        enabled: true,
        active: true,
        last_check_ok: true,
        egress_ip: "127.0.0.1".to_string(),
        updated_at_ms: 1000,
    })?;
    {
        let raw = Connection::open(&db_path)?;
        raw.execute_batch(
            "CREATE TRIGGER trg_abort_proxy_insert
             BEFORE INSERT ON proxy_pool
             BEGIN
                 SELECT RAISE(ABORT, 'injected proxy insert failure');
             END;",
        )?;
    }
    let fail_proxy = store.upsert_proxy_pool_entry(&ProxyPoolRecord {
        id: "p2".to_string(),
        label: "Secondary".to_string(),
        scheme: "socks5".to_string(),
        address: "127.0.0.1:9050".to_string(),
        enabled: true,
        active: true,
        last_check_ok: false,
        egress_ip: String::new(),
        updated_at_ms: 1001,
    });
    assert!(matches!(fail_proxy, Err(StoreError::Sqlite(_))));
    let pool = store.list_proxy_pool()?;
    assert_eq!(pool.len(), 1);
    assert!(
        pool[0].active,
        "p1 must remain active when p2 upsert rolls back"
    );

    // 4. Atomic record_traffic_with_fts rollback proof when traffic_fts fails
    {
        let raw = Connection::open(&db_path)?;
        raw.execute_batch("DROP TABLE traffic_fts;")?;
    }
    let before_count = store.list_traffic(100)?.len();
    let fts_fail = store.record_traffic_with_fts(
        &sample_traffic("rollback.local", "/tx", None, None),
        "req",
        "resp",
    );
    assert!(matches!(fts_fail, Err(StoreError::Sqlite(_))));
    assert_eq!(
        store.list_traffic(100)?.len(),
        before_count,
        "traffic_exchanges insert must roll back when traffic_fts insert fails"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn verify_workspace_integrity_checks_all_four_evidence_tables_and_pragmas()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_tmp_dir("integrity-all");
    let db_path = dir.join("workspace.sqlite");
    let blobs = BlobStore::open(dir.join("blobs"))?;
    let store = WorkspaceStore::open(&db_path)?;

    let req_hash = blobs.put(b"request-evidence", &domain::blobs::pin())?;
    let resp_hash = blobs.put(b"response-evidence", &domain::blobs::pin())?;
    let poc_hash = blobs.put(b"poc-replay-evidence", &domain::blobs::pin())?;
    let ws_hash = blobs.put(b"ws-frame-evidence", &domain::blobs::pin())?;
    let retest_hash = blobs.put(b"retest-evidence", &domain::blobs::pin())?;

    let tid = store.record_traffic(&sample_traffic(
        "app.local",
        "/api",
        Some(req_hash),
        Some(resp_hash),
    ))?;
    store.upsert_finding(&sample_finding("F-INT-1"))?;
    store.record_poc_replay(&PocReplayRecord {
        id: 0,
        finding_id: "F-INT-1".to_string(),
        timestamp_ms: 1000,
        passed: true,
        exit_code: 0,
        evidence_blob_hash: Some(poc_hash.clone()),
    })?;
    store.record_ws_frame(&WebSocketFrameRecord {
        id: 0,
        traffic_id: Some(tid),
        timestamp_ms: 1001,
        direction: "client_to_server".to_string(),
        opcode: "text".to_string(),
        payload_preview: "ws".to_string(),
        payload_blob_hash: Some(ws_hash.clone()),
        connection_id: None,
        payload_len: None,
        compressed_len: None,
        edited: false,
    })?;
    store.record_finding_retest(
        "F-INT-1",
        1002,
        "still_vulnerable",
        Some(200),
        "still_vulnerable",
        Some(&retest_hash),
    )?;

    let clean = store.verify_workspace_integrity(&blobs)?;
    assert_eq!(clean.checked_blobs, 5);
    assert!(clean.missing_or_corrupt.is_empty());

    // Helper to locate and tamper with/delete a blob file inside BlobStore (prefix-sharded dir)
    let blob_path = |hash: &str| dir.join("blobs").join(&hash[..2]).join(hash);

    // 1. Corrupt poc_replays blob
    fs::write(blob_path(&poc_hash), b"corrupted-poc-bytes")?;
    let rep_poc = store.verify_workspace_integrity(&blobs)?;
    assert!(
        rep_poc.missing_or_corrupt.contains(&poc_hash),
        "must detect corrupted poc_replays blob: {rep_poc:?}"
    );

    // 2. Delete websocket_frames blob
    fs::remove_file(blob_path(&ws_hash))?;
    let rep_ws = store.verify_workspace_integrity(&blobs)?;
    assert!(
        rep_ws.missing_or_corrupt.contains(&ws_hash),
        "must detect missing websocket_frames blob: {rep_ws:?}"
    );

    // 3. Delete finding_retests blob
    fs::remove_file(blob_path(&retest_hash))?;
    let rep_retest = store.verify_workspace_integrity(&blobs)?;
    assert!(
        rep_retest.missing_or_corrupt.contains(&retest_hash),
        "must detect missing finding_retests blob: {rep_retest:?}"
    );

    // 4. Inject a foreign key violation with foreign_keys = OFF and verify PRAGMA foreign_key_check catches it
    {
        let raw = Connection::open(&db_path)?;
        raw.execute_batch("PRAGMA foreign_keys = OFF;")?;
        raw.execute(
            "INSERT INTO poc_replays (finding_id, timestamp_ms, passed, exit_code, evidence_blob_hash)
             VALUES (?1, ?2, ?3, ?4, NULL)",
            params!["F-ORPHAN-FK", 2000_i64, 1_i64, 0_i64],
        )?;
    }
    let rep_fk = store.verify_workspace_integrity(&blobs)?;
    assert!(
        rep_fk
            .missing_or_corrupt
            .iter()
            .any(|item| item.starts_with("sqlite:foreign_key_check:poc_replays:")),
        "verify_workspace_integrity must report PRAGMA foreign_key_check violations: {rep_fk:?}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn fts5_dos_bounds_and_query_limit_clamping() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(MAX_FTS_QUERY_BYTES, 1_024);
    assert_eq!(MAX_FTS_QUERY_TOKENS, 32);
    assert_eq!(MAX_QUERY_LIMIT, 10_000);

    let dir = unique_tmp_dir("fts-dos");
    let db_path = dir.join("workspace.sqlite");
    let store = WorkspaceStore::open(&db_path)?;

    let tid = store.record_traffic_with_fts(
        &sample_traffic("search.local", "/v1/tokens", None, None),
        "needle_alpha needle_beta",
        "response_gamma",
    )?;

    // 1. Pure NUL bytes and embedded NUL bytes must not error
    assert!(store.search_traffic_fts("\0\0\0", 10)?.is_empty());
    let nul_hits = store.search_traffic_fts("needle_alpha\0", 10)?;
    assert_eq!(nul_hits.len(), 1);
    assert_eq!(nul_hits[0].record.id, tid);

    // 2. 5,000-token adversarial query must not DoS or error in FTS5
    let mut five_thousand = String::from("needle_alpha");
    for idx in 0..5_000 {
        five_thousand.push_str(&format!(" t{idx}"));
    }
    let dos_res = store.search_traffic_fts(&five_thousand, 10)?;
    assert!(dos_res.is_empty());

    // 3. Token count cap (MAX_FTS_QUERY_TOKENS = 32): 32 matching tokens + non-existent 33rd token still matches
    let mut capped_query = vec!["needle_alpha"; MAX_FTS_QUERY_TOKENS].join(" ");
    capped_query.push_str(" token_beyond_32_does_not_exist_xyz");
    let capped_hits = store.search_traffic_fts(&capped_query, 10)?;
    assert_eq!(
        capped_hits.len(),
        1,
        "tokens beyond MAX_FTS_QUERY_TOKENS must be ignored"
    );

    // 4. MAX_QUERY_LIMIT clamping proven against > 10,000 rows in traffic_exchanges and finding_evidence
    store.upsert_finding(&sample_finding("F-BULK"))?;
    {
        let mut raw = Connection::open(&db_path)?;
        let tx = raw.transaction()?;
        {
            let mut t_stmt = tx.prepare(
                "INSERT INTO traffic_exchanges
                 (timestamp_ms, method, host, path, status_code, request_headers_json, response_headers_json)
                 VALUES (?1, 'GET', 'bulk.local', '/p', 200, '{}', '{}')",
            )?;
            let mut e_stmt = tx.prepare(
                "INSERT INTO finding_evidence (finding_id, traffic_id, poe_level, note, created_at_ms)
                 VALUES ('F-BULK', 1, 'L2', 'n', ?1)",
            )?;
            for i in 0..10_005_i64 {
                t_stmt.execute(params![i])?;
                e_stmt.execute(params![i])?;
            }
        }
        tx.commit()?;
    }

    let clamped_traffic = store.list_traffic(usize::MAX)?;
    assert_eq!(
        clamped_traffic.len(),
        MAX_QUERY_LIMIT,
        "list_traffic must clamp limit to MAX_QUERY_LIMIT"
    );

    let clamped_evidence = store.list_finding_evidence(None)?;
    assert_eq!(
        clamped_evidence.len(),
        MAX_QUERY_LIMIT,
        "list_finding_evidence must enforce MAX_QUERY_LIMIT"
    );

    let clamped_evidence_by_finding = store.list_finding_evidence(Some("F-BULK"))?;
    assert_eq!(
        clamped_evidence_by_finding.len(),
        MAX_QUERY_LIMIT,
        "list_finding_evidence(Some(_)) must enforce MAX_QUERY_LIMIT"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn referential_integrity_parent_checks_and_migration_0009_cascade_triggers()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_tmp_dir("ref-integrity");
    let db_path = dir.join("workspace.sqlite");
    let store = WorkspaceStore::open(&db_path)?;

    assert!(
        store
            .applied_migrations()?
            .iter()
            .any(|m| m == "0009_referential_integrity"),
        "MIGRATION_0009 must be applied"
    );

    // 1. Orphaned child inserts must be rejected with typed errors
    let bad_ev = store.bind_finding_evidence(&FindingEvidenceRecord {
        id: 0,
        finding_id: "F-MISSING".to_string(),
        traffic_id: 1,
        poe_level: "L2".to_string(),
        note: "orphan".to_string(),
        created_at_ms: 1000,
    });
    assert!(matches!(bad_ev, Err(StoreError::FindingNotFound(_))));

    let bad_triage = store.upsert_finding_triage(&FindingTriageRecord {
        finding_id: "F-MISSING".to_string(),
        fingerprint: "fp".to_string(),
        poe_level: "L2".to_string(),
        triage_status: "confirmed".to_string(),
        verification_note: "orphan".to_string(),
        updated_at_ms: 1000,
    });
    assert!(matches!(bad_triage, Err(StoreError::FindingNotFound(_))));

    let bad_ann = store.upsert_traffic_annotation(&TrafficAnnotationRecord {
        traffic_id: 999_999,
        color: "red".to_string(),
        bookmarked: true,
        tags: vec!["x".to_string()],
        note: "orphan".to_string(),
        updated_at_ms: 1000,
    });
    assert!(matches!(bad_ann, Err(StoreError::TrafficNotFound(999_999))));

    // 2. Valid parent rows allow child inserts, and deleting parents triggers MIGRATION_0009 cleanup
    store.upsert_finding(&sample_finding("F-DEL"))?;
    store.upsert_finding(&sample_finding("F-KEEP"))?;
    let tid_del = store.record_traffic(&sample_traffic("del.local", "/a", None, None))?;
    let tid_keep = store.record_traffic(&sample_traffic("keep.local", "/b", None, None))?;

    for fid in ["F-DEL", "F-KEEP"] {
        store.record_finding_retest(fid, 1001, "still_vulnerable", Some(200), "ok", None)?;
        store.bind_finding_evidence(&FindingEvidenceRecord {
            id: 0,
            finding_id: fid.to_string(),
            traffic_id: tid_keep,
            poe_level: "L2".to_string(),
            note: "bound".to_string(),
            created_at_ms: 1001,
        })?;
        store.upsert_finding_triage(&FindingTriageRecord {
            finding_id: fid.to_string(),
            fingerprint: format!("fp-{fid}"),
            poe_level: "L2".to_string(),
            triage_status: "confirmed".to_string(),
            verification_note: "ok".to_string(),
            updated_at_ms: 1001,
        })?;
    }

    for tid in [tid_del, tid_keep] {
        store.upsert_traffic_annotation(&TrafficAnnotationRecord {
            traffic_id: tid,
            color: "blue".to_string(),
            bookmarked: true,
            tags: vec!["tag".to_string()],
            note: "note".to_string(),
            updated_at_ms: 1001,
        })?;
    }

    // Delete parent rows directly via SQL to verify AFTER DELETE triggers in MIGRATION_0009
    {
        let raw = Connection::open(&db_path)?;
        raw.execute("DELETE FROM findings WHERE id = ?1", params!["F-DEL"])?;
        raw.execute(
            "DELETE FROM traffic_exchanges WHERE id = ?1",
            params![tid_del],
        )?;
    }

    assert!(store.list_finding_retests(Some("F-DEL"))?.is_empty());
    assert!(store.list_finding_evidence(Some("F-DEL"))?.is_empty());
    assert!(
        !store
            .list_finding_triages()?
            .iter()
            .any(|t| t.finding_id == "F-DEL")
    );

    assert_eq!(store.list_finding_retests(Some("F-KEEP"))?.len(), 1);
    assert_eq!(store.list_finding_evidence(Some("F-KEEP"))?.len(), 1);
    assert!(
        store
            .list_finding_triages()?
            .iter()
            .any(|t| t.finding_id == "F-KEEP")
    );

    let anns = store.list_traffic_annotations()?;
    assert!(!anns.contains_key(&tid_del));
    assert!(anns.contains_key(&tid_keep));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn migration_checksum_tampering_is_detected_and_migrations_remain_atomic()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_tmp_dir("migration-atomicity");
    let db_path = dir.join("workspace.sqlite");
    let store = WorkspaceStore::open(&db_path)?;
    drop(store);

    // Tamper with an applied migration's checksum
    {
        let raw = Connection::open(&db_path)?;
        raw.execute(
            "UPDATE schema_migrations SET checksum = 'tampered' WHERE name = '0001_initial_schema'",
            [],
        )?;
    }

    let reopened = WorkspaceStore::open(&db_path);
    assert!(matches!(
        reopened,
        Err(StoreError::MigrationChecksumMismatch { ref name }) if name == "0001_initial_schema"
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn a_page_is_found_with_or_without_its_schemes_own_port() -> Result<(), StoreError> {
    let store = WorkspaceStore::open_in_memory()?;
    let record = |host: &str, scheme: &str| {
        store.record_traffic(&TrafficRecord {
            timestamp_ms: 1,
            method: "GET".to_string(),
            host: host.to_string(),
            path: "/app.js?v=1".to_string(),
            status_code: 200,
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            scheme: domain::TrafficScheme::from_scheme(scheme),
            tool: domain::TrafficTool::Proxy,
            ..TrafficRecord::default()
        })
    };
    let bare = record("a.example", "https")?;
    let named = record("b.example:443", "https")?;
    record("c.example", "http")?;
    let find = |scheme, host, port| {
        Ok::<_, StoreError>(
            store
                .newest_page_as_sent(scheme, host, port, "/app.js?v=1", |_| true)?
                .map(|row| row.id),
        )
    };
    assert_eq!(find("https", "a.example", 443)?, Some(bare));
    assert_eq!(find("https", "b.example", 443)?, Some(named));
    // A row without a port does not stand for any other port, nor for the other scheme.
    assert_eq!(find("https", "a.example", 8443)?, None);
    assert_eq!(find("http", "a.example", 80)?, None);
    assert_eq!(find("http", "c.example", 8080)?, None);
    Ok(())
}

#[test]
fn run_history_search_is_bounded_and_takes_query_syntax_as_words() -> Result<(), StoreError> {
    let store = WorkspaceStore::open_in_memory()?;
    let turn = |reply: &str| {
        store.record_llm_turn(&domain::LlmTurnRecord {
            id: 0,
            session_id: "old".to_string(),
            turn_index: 0,
            timestamp_ms: 1,
            provider: "p".to_string(),
            model: "m".to_string(),
            request_json: "[]".to_string(),
            response_json: serde_json::json!({ "content": reply }).to_string(),
            prompt_tokens: 0,
            completion_tokens: 0,
        })
    };
    let search = |query: &str, limit: usize| {
        let hidden = domain::HiddenTurns {
            session_id: "now",
            from_ms: 0,
        };
        store.search_run_history(query, hidden, limit, str::to_string)
    };
    turn("the oldest lead: 100% of ids_leak")?;
    assert_eq!(search("oldest", 10)?.len(), 1);
    // Neither FTS5 operators nor LIKE wildcards mean anything.
    assert_eq!(search("\"oldest\" (lead:)", 10)?.len(), 1);
    assert_eq!(search("oldest OR nothing", 10)?.len(), 0);
    assert_eq!(search("o%t", 10)?.len(), 0);
    assert_eq!(search("idsXleak", 10)?.len(), 0);
    assert_eq!(search("100% ids_leak", 10)?.len(), 1);
    for blank in ["", " \0 ", "\"* ()"] {
        assert!(search(blank, 10)?.is_empty(), "{blank:?}");
    }

    for n in 0..domain::RUN_HISTORY_TURN_WINDOW {
        turn(&format!("newer {n}"))?;
    }
    assert!(search("oldest", 10)?.is_empty(), "read past the window");
    let newest = search("newer", 3)?;
    let texts: Vec<&str> = newest.iter().map(|h| h.text.as_str()).collect();
    assert_eq!(texts, ["newer 499", "newer 498", "newer 497"]);
    assert!(search("newer", 0)?.is_empty());

    // Many replies do not push out the one finding.
    store.upsert_finding(&FindingRecord {
        id: "F-1".to_string(),
        title: "newer than none".to_string(),
        severity: "low".to_string(),
        vuln_class: "CWE-200".to_string(),
        status: "candidate".to_string(),
        asset_id: None,
        traffic_id: None,
        summary: String::new(),
        poc_script: None,
        created_at_ms: 0,
    })?;
    let mixed = search("newer", 2)?;
    assert_eq!(mixed[0].kind, domain::RunHistoryKind::Finding);
    assert_eq!(mixed[1].kind, domain::RunHistoryKind::Reply);
    Ok(())
}
