//! A body that cannot be stored is an error, and a damaged database does not open.

use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use domain::{
    AssetKind, AssetNode, BlobError, BlobStore, ImportError, ImportLimits, WorkspaceStore,
    import_traffic_har, init_workspace,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn dir(tag: &str) -> std::io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("penta-blobfail-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[cfg(unix)]
#[test]
fn har_import_reports_a_body_it_cannot_store() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = dir("har")?;
    let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
    let blobs = BlobStore::open(dir.join("blobs"))?;
    fs::set_permissions(dir.join("blobs"), fs::Permissions::from_mode(0o500))?;
    let har = r#"{"log":{"entries":[{"startedDateTime":"2024-05-01T00:00:00Z","request":{"method":"GET","url":"http://a.test/"},
        "response":{"status":200,"content":{"text":"hello"}}}]}}"#;
    let result = import(har, &store, &blobs);
    fs::set_permissions(dir.join("blobs"), fs::Permissions::from_mode(0o700))?;
    let err = result
        .err()
        .ok_or("the import succeeded without its body")?;
    assert!(err.to_string().contains("blob"), "{err}");
    assert!(store.list_traffic(10)?.is_empty());
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn a_damaged_database_is_refused_on_open() -> TestResult {
    let dir = dir("corrupt")?;
    let db = dir.join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    for n in 0..400 {
        store.upsert_asset(
            &AssetNode {
                id: format!("asset-{n}"),
                kind: AssetKind::Host,
                label: "x".repeat(200),
                metadata: serde_json::json!({}),
            },
            n,
        )?;
    }
    drop(store);
    // Scribble over pages in the middle of the file.
    let len = fs::metadata(&db)?.len();
    let mut file = fs::OpenOptions::new().write(true).open(&db)?;
    file.seek(SeekFrom::Start(len / 2))?;
    file.write_all(&vec![0x5a; 16 * 1024])?;
    drop(file);
    let err = WorkspaceStore::open(&db)
        .err()
        .ok_or("a damaged database opened")?;
    assert!(err.to_string().contains("integrity"), "{err}");
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn the_workspace_blob_limit_refuses_new_bodies_and_takes_them_again_once_there_is_room()
-> TestResult {
    let dir = dir("quota")?;
    let layout = init_workspace(&dir, "quota", &[])?;
    let manifest = fs::read_to_string(&layout.config_file)?;
    fs::write(
        &layout.config_file,
        format!("{manifest}storage:\n  max_blob_bytes: 10\n"),
    )?;
    let blobs = BlobStore::for_workspace(&layout)?;
    let pin = domain::blobs::pin();
    let first = blobs.put(b"12345678", &pin)?;
    assert!(matches!(
        blobs.put(b"abcdefgh", &pin),
        Err(BlobError::StoreFull { limit: 10, .. })
    ));
    // A body already stored takes no more room.
    assert_eq!(blobs.put(b"12345678", &pin)?, first);
    drop(pin);
    let path = layout.blobs_dir.join(&first[..2]).join(&first);
    fs::File::open(&path)?.set_modified(SystemTime::now() - Duration::from_secs(3600))?;
    blobs.remove(&first, domain::blobs::removal_gate().release())?;
    blobs.put(b"abcdefgh", &domain::blobs::pin())?;
    // Another store over the same folder counts what is on disk.
    assert!(
        BlobStore::for_workspace(&layout)?
            .put(b"xyzxyzxy", &domain::blobs::pin())
            .is_err()
    );
    fs::remove_dir_all(dir)?;
    Ok(())
}

fn bytes_in(dir: &std::path::Path) -> std::io::Result<u64> {
    let mut total = 0;
    for prefix in fs::read_dir(dir)? {
        for blob in fs::read_dir(prefix?.path())? {
            total += blob?.metadata()?.len();
        }
    }
    Ok(total)
}

/// Threads that write the same new bodies at once, then more distinct ones than fit.
#[test]
fn concurrent_writers_are_counted_once_per_stored_body() -> TestResult {
    const SIZE: usize = 64 * 1024;
    const THREADS: usize = 16;
    let body = |n: usize| vec![u8::try_from(n % 251).unwrap_or(0); SIZE];
    for round in 0..8 {
        let dir = dir(&format!("quota-race-{round}"))?;
        let limit = u64::try_from(8 * SIZE)?;
        let blobs = BlobStore::open(dir.join("blobs"))?.with_quota(limit);
        // Every thread writes each of four bodies: four files, well within the limit.
        let start = std::sync::Barrier::new(THREADS);
        let refused = std::thread::scope(|scope| {
            let writers: Vec<_> = (0..THREADS)
                .map(|_| {
                    let (blobs, start) = (blobs.clone(), &start);
                    scope.spawn(move || {
                        start.wait();
                        (0..4)
                            .filter(|n| blobs.put(&body(*n), &domain::blobs::pin()).is_err())
                            .count()
                    })
                })
                .collect();
            writers
                .into_iter()
                .map(|w| w.join().unwrap_or(4))
                .sum::<usize>()
        });
        assert_eq!(refused, 0, "a body that fits was refused");
        // Distinct bodies: exactly the four that fit are taken.
        let stored = std::thread::scope(|scope| {
            let writers: Vec<_> = (0..THREADS)
                .map(|n| {
                    let (blobs, start) = (blobs.clone(), &start);
                    scope.spawn(move || {
                        start.wait();
                        blobs.put(&body(10 + n), &domain::blobs::pin()).is_ok()
                    })
                })
                .collect();
            writers
                .into_iter()
                .map(|w| usize::from(w.join().unwrap_or(false)))
                .sum::<usize>()
        });
        assert_eq!(stored, 4);
        assert_eq!(bytes_in(&dir.join("blobs"))?, limit);
        fs::remove_dir_all(dir)?;
    }
    Ok(())
}

#[test]
fn room_another_process_made_is_seen_before_a_body_is_refused() -> TestResult {
    let dir = dir("quota-other")?;
    let mine = BlobStore::open(dir.join("blobs"))?.with_quota(10);
    let first = mine.put(b"12345678", &domain::blobs::pin())?;
    // Another process (its own counter) removes the body.
    let other = BlobStore::open(dir.join("blobs"))?.with_quota(10);
    fs::File::open(dir.join("blobs").join(&first[..2]).join(&first))?
        .set_modified(SystemTime::now() - Duration::from_secs(3600))?;
    other.remove(&first, domain::blobs::removal_gate().release())?;
    mine.put(b"abcdefgh", &domain::blobs::pin())?;
    fs::remove_dir_all(dir)?;
    Ok(())
}

fn import(har: &str, store: &WorkspaceStore, blobs: &BlobStore) -> Result<usize, ImportError> {
    let report = import_traffic_har(har.as_bytes(), store, blobs, &ImportLimits::default())?;
    Ok(report.imported)
}

/// A HAR 1.2 document whose first entry's response body is `size` bytes, followed by a
/// second entry.
fn har_of(size: usize) -> String {
    let entry = |path: &str, text: &str| {
        format!(
            r#"{{"startedDateTime":"2024-05-01T00:00:00Z","request":{{"method":"GET","url":"http://a.test{path}"}},"response":{{"status":200,"content":{{"text":"{text}"}}}}}}"#
        )
    };
    format!(
        r#"{{"log":{{"entries":[{},{}]}}}}"#,
        entry("/big", &"a".repeat(size)),
        entry("/later", "ok")
    )
}

#[test]
fn har_import_stores_a_body_over_16_mib() -> TestResult {
    let dir = dir("harbig")?;
    let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
    let blobs = BlobStore::open(dir.join("blobs"))?;
    let size = 17 * 1024 * 1024;
    assert_eq!(import(&har_of(size), &store, &blobs)?, 2);
    let rows = store.list_traffic(10)?;
    let big = rows
        .iter()
        .find(|r| r.path == "/big")
        .ok_or("no /big row")?;
    let hash = big.response_blob_hash.as_deref().ok_or("body not stored")?;
    assert_eq!(blobs.get(hash)?.len(), size);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn har_import_goes_on_past_a_body_too_large_to_store() -> TestResult {
    let dir = dir("harover")?;
    let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
    let blobs = BlobStore::open(dir.join("blobs"))?.with_max_bytes(16);
    assert_eq!(import(&har_of(64), &store, &blobs)?, 2);
    let rows = store.list_traffic(10)?;
    let big = rows
        .iter()
        .find(|r| r.path == "/big")
        .ok_or("no /big row")?;
    assert!(big.response_blob_hash.is_none());
    assert!(
        big.state_reason.contains("response body not stored"),
        "{}",
        big.state_reason
    );
    let later = rows
        .iter()
        .find(|r| r.path == "/later")
        .ok_or("no /later row")?;
    assert!(later.response_blob_hash.is_some() && later.state_reason.is_empty());
    fs::remove_dir_all(dir)?;
    Ok(())
}
