//! Bodies kept compressed: what they take, how they read back, and beside older plain ones.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use domain::blobs::{pin, removal_gate};
use domain::{
    BlobError, BlobStore, TrafficRecord, WorkspaceStore, export_workspace_archive,
    restore_workspace_archive,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// `len` bytes that do not compress, different for each `seed`.
pub fn noise(seed: usize, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    blake3::Hasher::new()
        .update(&seed.to_le_bytes())
        .finalize_xof()
        .fill(&mut out);
    out
}

fn json(len: usize) -> Vec<u8> {
    let mut out = String::from("[");
    for n in 0.. {
        if out.len() >= len {
            break;
        }
        let id = blake3::hash(&usize::to_le_bytes(n)).to_hex();
        out.push_str(&format!(
            r#"{{"id":"{}","name":"Person {n}","email":"person{n}@shop.test","active":{}}},"#,
            &id[..8],
            n % 3 == 0
        ));
    }
    out.push_str("null]");
    out.into_bytes()
}

fn dir(tag: &str) -> std::io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("penta-blobz-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn file(root: &std::path::Path, hash: &str) -> PathBuf {
    root.join("blobs").join(&hash[..2]).join(hash)
}

/// Write `body` the way a Penta before compression did.
fn put_plain(root: &std::path::Path, body: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let hash = blake3::hash(body).to_hex().to_string();
    let path = file(root, &hash);
    fs::create_dir_all(path.parent().ok_or("no folder")?)?;
    fs::write(path, body)?;
    Ok(hash)
}

#[test]
fn a_body_that_shrinks_takes_less_and_reads_back_the_same() -> TestResult {
    let root = dir("size")?;
    let blobs = BlobStore::open(root.join("blobs"))?;
    let body = json(1024 * 1024);
    let hash = blobs.put(&body, &pin())?;
    assert_eq!(hash, blake3::hash(&body).to_hex().as_str());
    let on_disk = fs::metadata(file(&root, &hash))?.len();
    assert!(
        on_disk * 3 < body.len() as u64,
        "{on_disk} of {}",
        body.len()
    );
    assert_eq!(blobs.get(&hash)?, body);
    assert_eq!(blobs.size(&hash)?, body.len() as u64);

    // Nothing to save: kept as it is.
    // The start tells for the whole.
    let starts_as_noise = [noise(2, 64 * 1024), json(64 * 1024)].concat();
    let mut plain_bytes = 0;
    for plain in [
        noise(1, 64 * 1024),
        noise(1, 300 * 1024),
        starts_as_noise,
        b"short".to_vec(),
        Vec::new(),
    ] {
        plain_bytes += plain.len() as u64;
        let hash = blobs.put(&plain, &pin())?;
        assert_eq!(fs::read(file(&root, &hash))?, plain);
        assert_eq!(blobs.get(&hash)?, plain);
    }
    let usage = blobs.usage()?;
    assert_eq!(usage.on_disk, on_disk + plain_bytes);
    assert_eq!(usage.held, body.len() as u64 + plain_bytes);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn a_body_that_looks_compressed_is_still_read_as_itself() -> TestResult {
    let root = dir("looks")?;
    let blobs = BlobStore::open(root.join("blobs"))?;
    let hash = blobs.put(&json(10_000), &pin())?;
    // The very file Penta wrote, recorded as a body of its own; and one kept plain before.
    let packed = fs::read(file(&root, &hash))?;
    let again = blobs.put(&packed, &pin())?;
    assert_eq!(blobs.get(&again)?, packed);
    assert_eq!(blobs.size(&again)?, packed.len() as u64);
    fs::remove_file(file(&root, &again))?;
    assert_eq!(put_plain(&root, &packed)?, again);
    assert_eq!(blobs.get(&again)?, packed);

    // As long as a body may be and not shrinking, whatever the compressor would make of it.
    for len in [16, 5000, 64 * 1024, 1024 * 1024] {
        let mut body = packed[..16].to_vec();
        body.extend(noise(2, len - 16));
        let small = BlobStore::open(root.join("blobs"))?.with_max_bytes(body.len());
        let hash = small.put(&body, &pin())?;
        assert_eq!(small.get(&hash)?, body, "{len}");
        assert_eq!(small.size(&hash)?, len as u64);
        let kept = fs::metadata(file(&root, &hash))?.len();
        assert_eq!(kept, len as u64 + 16);
    }
    fs::remove_dir_all(root)?;
    Ok(())
}

/// The deflate library may change under a workspace; its files are then still read.
#[test]
fn a_body_another_library_compressed_is_read() -> TestResult {
    let root = dir("library")?;
    let blobs = BlobStore::open(root.join("blobs"))?;
    let body = r#"{"user":"ada","role":"admin"},"#.repeat(200).into_bytes();
    // `body` as zlib 1.2's level 1 writes it.
    let stream: &[u8] = &[
        0xed, 0xd4, 0xb1, 0x09, 0x80, 0x30, 0x14, 0x04, 0xd0, 0x5d, 0xae, 0xce, 0x04, 0x6e, 0x13,
        0x30, 0x85, 0x10, 0x15, 0x22, 0x56, 0xc1, 0xdd, 0x05, 0x27, 0x70, 0x80, 0x57, 0x7e, 0xae,
        0xfb, 0xdc, 0xbd, 0x99, 0xfb, 0x6a, 0x23, 0x4b, 0xea, 0x5a, 0x53, 0x32, 0xce, 0xde, 0xbe,
        0x63, 0xdf, 0x8e, 0x3c, 0x65, 0x4a, 0x7d, 0x43, 0x37, 0x6c, 0x81, 0x0c, 0x24, 0x24, 0x21,
        0x09, 0x49, 0x48, 0x42, 0x12, 0x92, 0x90, 0x84, 0x24, 0x24, 0x21, 0x09, 0x49, 0x48, 0x42,
        0x12, 0x92, 0x90, 0x84, 0x24, 0x24, 0xe1, 0x0f, 0x09, 0x5f,
    ];
    let hash = put_plain(&root, &body)?;
    let header = [&b"\0pentaz\x01"[..], &(body.len() as u64).to_le_bytes()].concat();
    fs::write(file(&root, &hash), [&header, stream].concat())?;
    assert_eq!(blobs.get(&hash)?, body);
    assert_eq!(blobs.size(&hash)?, body.len() as u64);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn a_damaged_or_crafted_compressed_body_is_refused() -> TestResult {
    let root = dir("damaged")?;
    let blobs = BlobStore::open(root.join("blobs"))?;
    let body = json(200_000);
    let hash = blobs.put(&body, &pin())?;
    let good = fs::read(file(&root, &hash))?;
    let mut flipped = good.clone();
    let middle = flipped.len() / 2;
    flipped[middle] ^= 0x55;
    let mut short_len = good.clone();
    short_len[8..16].copy_from_slice(&1_000_u64.to_le_bytes());
    for bad in [
        &flipped[..],
        &good[..good.len() / 2],
        &good[..16],
        &short_len[..],
    ] {
        fs::write(file(&root, &hash), bad)?;
        assert!(matches!(
            blobs.get(&hash),
            Err(BlobError::IntegrityMismatch { .. })
        ));
    }
    // Kept as it is, with a length that is not its own.
    let as_it_is = [&b"\0pentaz\0"[..], &9_u64.to_le_bytes(), &body].concat();
    fs::write(file(&root, &hash), as_it_is)?;
    assert!(matches!(
        blobs.get(&hash),
        Err(BlobError::IntegrityMismatch { .. })
    ));
    // It says it is longer than any body may be.
    let mut long = good.clone();
    long[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    fs::write(file(&root, &hash), long)?;
    assert!(matches!(blobs.get(&hash), Err(BlobError::TooLarge { .. })));
    // Within its own limit, a store does not unpack more.
    fs::write(file(&root, &hash), &good)?;
    let small = BlobStore::open(root.join("blobs"))?.with_max_bytes(body.len() - 1);
    assert!(matches!(small.get(&hash), Err(BlobError::TooLarge { .. })));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn the_workspace_limit_counts_what_bodies_take_on_disk() -> TestResult {
    let root = dir("quota")?;
    let blobs = BlobStore::open(root.join("blobs"))?.with_quota(100_000);
    blobs.put(&json(200_000), &pin())?;
    assert!(matches!(
        blobs.put(&noise(3, 90_000), &pin()),
        Err(BlobError::StoreFull { .. })
    ));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn a_workspace_with_both_kinds_is_checked_cleaned_exported_and_restored() -> TestResult {
    let root = dir("both")?;
    let src = root.join("src");
    fs::create_dir_all(&src)?;
    let blobs = BlobStore::open(src.join("blobs"))?;
    let store = WorkspaceStore::open(src.join("workspace.sqlite"))?;
    let (old_body, new_body) = (json(50_000), json(80_000));
    let old = put_plain(&src, &old_body)?;
    let new = blobs.put(&new_body, &pin())?;
    for (path, hash) in [("/old", &old), ("/new", &new)] {
        store.record_traffic(&TrafficRecord {
            method: "GET".to_string(),
            host: "shop.test".to_string(),
            path: path.to_string(),
            response_blob_hash: Some(hash.clone()),
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            ..TrafficRecord::default()
        })?;
    }
    let report = store.verify_workspace_integrity(&blobs)?;
    assert!(report.missing_or_corrupt.is_empty(), "{report:?}");

    // Two bodies nothing names, one of each kind.
    let orphans = [
        put_plain(&src, &json(20_000))?,
        blobs.put(&json(30_000), &pin())?,
    ];
    for hash in &orphans {
        fs::File::open(file(&src, hash))?
            .set_modified(SystemTime::now() - Duration::from_secs(3600))?;
    }
    let gate = removal_gate();
    let named: HashSet<String> = store.referenced_blob_hashes(&blobs)?;
    let gc = blobs.gc_unreferenced(&named, gate.release())?;
    assert_eq!((gc.files_removed, gc.files_retained), (2, 2));

    let archive = root.join("out.tar.gz");
    export_workspace_archive(&src, &archive, 1)?;
    let dst = root.join("dst");
    restore_workspace_archive(&archive, &dst)?;
    let restored = BlobStore::open(dst.join("blobs"))?;
    assert_eq!(restored.get(&old)?, old_body);
    assert_eq!(restored.get(&new)?, new_body);
    assert_eq!(
        WorkspaceStore::open(dst.join("workspace.sqlite"))?
            .list_traffic(10)?
            .len(),
        2
    );

    // A damaged compressed body is named by the check.
    fs::write(file(&src, &new), b"\0pentaz\x01 not it")?;
    let report = store.verify_workspace_integrity(&blobs)?;
    assert_eq!(report.missing_or_corrupt.len(), 1, "{report:?}");
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}
