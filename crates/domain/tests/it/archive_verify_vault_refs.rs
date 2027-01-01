//! Integration tests for non-destructive workspace archive verification (#124 / #35).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use domain::archive::{
    ARCHIVE_ALWAYS_UNPACKS_BYTES, ArchiveError, ArchiveManifest, EXPECTED_ARCHIVE_SCHEMA,
    verify_workspace_archive,
};
use flate2::Compression;
use flate2::write::GzEncoder;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("penta-it-124-{label}-{nanos}-{seq}"))
}

fn snapshot_dir_entries(dir: &Path) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let mut entries = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        entries.insert(entry.file_name().to_string_lossy().to_string());
    }
    Ok(entries)
}

fn write_tar_gz(
    tar_path: &Path,
    compression: Compression,
    build: impl FnOnce(&mut tar::Builder<GzEncoder<File>>) -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let out_file = File::create(tar_path)?;
    let enc = GzEncoder::new(out_file, compression);
    let mut builder = tar::Builder::new(enc);
    build(&mut builder)?;
    let gz = builder.into_inner()?;
    gz.finish()?;
    Ok(())
}

fn append_regular(
    builder: &mut tar::Builder<GzEncoder<File>>,
    rel_path: &str,
    data: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut header = tar::Header::new_gnu();
    header.set_size(u64::try_from(data.len())?);
    header.set_mode(0o600);
    header.set_cksum();
    builder.append_data(&mut header, rel_path, data)?;
    Ok(())
}

fn append_raw_path_entry(
    builder: &mut tar::Builder<GzEncoder<File>>,
    raw_name: &[u8],
    entry_type: tar::EntryType,
    data: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_size(u64::try_from(data.len())?);
    header.set_mode(0o600);
    let name_field = &mut header.as_gnu_mut().ok_or("expected gnu header")?.name;
    name_field.fill(0);
    name_field[..raw_name.len()].copy_from_slice(raw_name);
    header.set_cksum();
    builder.append(&header, data)?;
    Ok(())
}

#[test]
fn fails_closed_on_single_byte_tamper_in_archived_file() -> Result<(), Box<dyn std::error::Error>> {
    let sandbox = unique_tmp("tamper");
    fs::create_dir_all(&sandbox)?;
    let tar_path = sandbox.join("tampered.tar.gz");

    let original = b"# Authentic engagement notes\n";
    let mut tampered = original.to_vec();
    tampered[2] ^= 0x01; // flip 1 bit in 1 byte

    let manifest = ArchiveManifest {
        schema: EXPECTED_ARCHIVE_SCHEMA.to_string(),
        created_at_ms: 1_700_000_000_100,
        file_digests: BTreeMap::from([(
            "notes.md".to_string(),
            blake3::hash(original).to_hex().to_string(),
        )]),
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;

    write_tar_gz(&tar_path, Compression::default(), |b| {
        append_regular(b, "manifest.json", &manifest_bytes)?;
        append_regular(b, "notes.md", &tampered)?;
        Ok(())
    })?;

    let before = snapshot_dir_entries(&sandbox)?;
    let err = verify_workspace_archive(&tar_path);
    assert!(
        matches!(err, Err(ArchiveError::ChecksumMismatch { ref path }) if path == "notes.md"),
        "expected ChecksumMismatch for notes.md, got {err:?}"
    );
    assert_eq!(snapshot_dir_entries(&sandbox)?, before);

    let _ = fs::remove_dir_all(&sandbox);
    Ok(())
}

#[test]
fn rejects_traversal_symlink_duplicate_unlisted_missing_and_bomb_archives()
-> Result<(), Box<dyn std::error::Error>> {
    let sandbox = unique_tmp("adversarial");
    fs::create_dir_all(&sandbox)?;

    // 1. Path traversal (`../escape`), absolute path, backslash
    for (label, bad_path) in [
        ("traversal", b"../escape.txt".as_slice()),
        ("abs", b"/etc/passwd".as_slice()),
        ("backslash", b"blobs\\ab\\evil".as_slice()),
    ] {
        let tar_path = sandbox.join(format!("{label}.tar.gz"));
        write_tar_gz(&tar_path, Compression::default(), |b| {
            append_raw_path_entry(b, bad_path, tar::EntryType::Regular, b"pwn")
        })?;
        let before = snapshot_dir_entries(&sandbox)?;
        let err = verify_workspace_archive(&tar_path);
        assert!(
            matches!(err, Err(ArchiveError::UnsafePath(_))),
            "expected UnsafePath for {label}, got {err:?}"
        );
        assert_eq!(snapshot_dir_entries(&sandbox)?, before);
    }

    // 2. Symlink, hardlink, and FIFO entries rejected
    let sym_tar = sandbox.join("symlink.tar.gz");
    write_tar_gz(&sym_tar, Compression::default(), |b| {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        b.append_link(&mut hdr, "evil-link", "/etc/passwd")?;
        Ok(())
    })?;
    assert!(matches!(
        verify_workspace_archive(&sym_tar),
        Err(ArchiveError::UnsupportedEntryType { .. })
    ));

    let fifo_tar = sandbox.join("fifo.tar.gz");
    write_tar_gz(&fifo_tar, Compression::default(), |b| {
        append_raw_path_entry(b, b"evil-fifo", tar::EntryType::Fifo, b"")
    })?;
    assert!(matches!(
        verify_workspace_archive(&fifo_tar),
        Err(ArchiveError::UnsupportedEntryType { .. })
    ));

    // 3. Duplicate entry path rejected
    let dup_tar = sandbox.join("duplicate.tar.gz");
    let dup_manifest = serde_json::to_vec(&ArchiveManifest {
        schema: EXPECTED_ARCHIVE_SCHEMA.to_string(),
        created_at_ms: 1,
        file_digests: BTreeMap::from([(
            "notes.md".to_string(),
            blake3::hash(b"v1").to_hex().to_string(),
        )]),
    })?;
    write_tar_gz(&dup_tar, Compression::default(), |b| {
        append_regular(b, "manifest.json", &dup_manifest)?;
        append_regular(b, "notes.md", b"v1")?;
        append_regular(b, "notes.md", b"v2")?;
        Ok(())
    })?;
    assert!(matches!(
        verify_workspace_archive(&dup_tar),
        Err(ArchiveError::DuplicateEntry(ref p)) if p == "notes.md"
    ));

    // 4. Unlisted extra file not declared in manifest.json rejected
    let unlisted_tar = sandbox.join("unlisted.tar.gz");
    let notes = b"legit";
    let manifest = ArchiveManifest {
        schema: EXPECTED_ARCHIVE_SCHEMA.to_string(),
        created_at_ms: 1,
        file_digests: BTreeMap::from([(
            "notes.md".to_string(),
            blake3::hash(notes).to_hex().to_string(),
        )]),
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    write_tar_gz(&unlisted_tar, Compression::default(), |b| {
        append_regular(b, "manifest.json", &manifest_bytes)?;
        append_regular(b, "notes.md", notes)?;
        append_regular(b, "rogue.sh", b"echo pwn")?;
        Ok(())
    })?;
    assert!(matches!(
        verify_workspace_archive(&unlisted_tar),
        Err(ArchiveError::UnlistedEntry(ref p)) if p == "rogue.sh"
    ));

    // 5. Missing file declared in manifest.json rejected
    let missing_tar = sandbox.join("missing.tar.gz");
    write_tar_gz(&missing_tar, Compression::default(), |b| {
        append_regular(b, "manifest.json", &manifest_bytes)?;
        Ok(())
    })?;
    assert!(matches!(
        verify_workspace_archive(&missing_tar),
        Err(ArchiveError::MissingEntry(ref p)) if p == "notes.md"
    ));

    // 6. A decompression bomb: a listed file that unpacks to far more than the archive's size
    // allows is refused before it is read, without creating any files.
    let bomb_tar = sandbox.join("bomb.tar.gz");
    let bomb_size = ARCHIVE_ALWAYS_UNPACKS_BYTES + 1024;
    let bomb_manifest = serde_json::to_vec(&ArchiveManifest {
        schema: EXPECTED_ARCHIVE_SCHEMA.to_string(),
        created_at_ms: 1,
        file_digests: BTreeMap::from([("bomb.bin".to_string(), "00".repeat(32))]),
    })?;
    write_tar_gz(&bomb_tar, Compression::default(), |b| {
        append_regular(b, "manifest.json", &bomb_manifest)?;
        let mut header = tar::Header::new_gnu();
        header.set_size(bomb_size);
        header.set_mode(0o600);
        b.append_data(
            &mut header,
            "bomb.bin",
            std::io::Read::take(std::io::repeat(0_u8), bomb_size),
        )?;
        Ok(())
    })?;
    let before = snapshot_dir_entries(&sandbox)?;
    assert!(matches!(
        verify_workspace_archive(&bomb_tar),
        Err(ArchiveError::SizeLimitExceeded { .. })
    ));
    assert_eq!(snapshot_dir_entries(&sandbox)?, before);

    let _ = fs::remove_dir_all(&sandbox);
    Ok(())
}
