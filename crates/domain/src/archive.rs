//! Portable checksum-verified `.tar.gz` Workspace Archive export and safe path-traversal-guarded
//! verification/restore inspired by ARTEX (`traffic/archive.go`).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::blobs::BlobStore;
use crate::store::{DATABASE_NAMES, keep_replaced, refuse_unfinished_restore};

/// Expected `manifest.json` schema identifier.
pub const EXPECTED_ARCHIVE_SCHEMA: &str = "penta.archive.v1";

/// Domain separation prefix for [`canonical_archive_receipt_bytes`].
pub const ARCHIVE_RECEIPT_DOMAIN: &str = "penta-archive-receipt-v1";

/// An archive may always unpack to this much, however small it is.
pub const ARCHIVE_ALWAYS_UNPACKS_BYTES: u64 = 256 * 1024 * 1024;
/// Past that, an archive may unpack to no more than this many times its own size: what
/// captured traffic packs to is far below it, and a decompression bomb far above. Export
/// stores a workspace that packs better than this without compression.
pub const MAX_ARCHIVE_RATIO: u64 = 200;
/// The manifest is the one part held in memory; this is over half a million files.
const MAX_MANIFEST_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PENTA_YAML_BYTES: u64 = 1024 * 1024;
/// What a restore leaves free on the destination's disk.
const RESTORE_DISK_RESERVE_BYTES: u64 = 256 * 1024 * 1024;
/// What one tar header, its long name and the padding before it may take.
const HEADER_HEADROOM_BYTES: u64 = 64 * 1024;

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("archive I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("archive JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsafe path in archive rejected: '{0}'")]
    UnsafePath(String),
    #[error("checksum mismatch for archived file '{path}'")]
    ChecksumMismatch { path: String },
    #[error("archive missing manifest.json")]
    MissingManifest,
    #[error("unsupported archive entry type '{entry_type}' for '{path}'")]
    UnsupportedEntryType { path: String, entry_type: String },
    #[error("duplicate archive entry path rejected: '{0}'")]
    DuplicateEntry(String),
    #[error("unsupported archive manifest schema: '{0}'")]
    UnsupportedSchema(String),
    #[error("archive extraction limit exceeded: {detail}")]
    SizeLimitExceeded { detail: String },
    #[error("symlink detected in destination path: '{0}'")]
    SymlinkDetected(String),
    #[error("unlisted archive entry not declared in manifest.json: '{0}'")]
    UnlistedEntry(String),
    #[error("manifest.json references missing archive entry: '{0}'")]
    MissingEntry(String),
    #[error("not enough disk space to restore: it needs at least {needed} bytes, {free} are free")]
    DiskSpace { needed: u64, free: u64 },
    #[error("no archive was written, because it could not be restored: {0}")]
    NotRestorable(Box<ArchiveError>),
    #[error(
        "the restore failed ({failed}), and then not every file it had moved aside could be put \
         back ({undo}). They are in {folder}: do not remove that folder"
    )]
    NotPutBack {
        folder: String,
        failed: Box<ArchiveError>,
        undo: io::Error,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveManifest {
    pub schema: String,
    pub created_at_ms: i64,
    pub file_digests: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSummary {
    pub archive_path: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub archive_blake3: String,
    /// Where the databases a restore replaced are kept; empty for an export.
    #[serde(default)]
    pub replaced_databases: Vec<String>,
}

/// Result of non-destructive in-memory verification of a `.tar.gz` workspace archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveVerificationReport {
    pub valid: bool,
    pub file_count: usize,
    /// Total uncompressed bytes across all verified files declared in `manifest.json`.
    pub total_bytes: u64,
    pub verified_files: Vec<String>,
    pub workspace_name: Option<String>,
    pub created_at_ms: Option<i64>,
    pub archive_format_version: Option<String>,
    /// The size and BLAKE3 digest of the archive file itself.
    pub archive_bytes: u64,
    pub archive_blake3: String,
}

/// Deterministic integrity receipt over a verified workspace `.tar.gz` archive, suitable for
/// detached Ed25519 signing via [`canonical_archive_receipt_bytes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveIntegrityReceipt {
    pub archive_blake3: String,
    pub manifest_blake3: String,
    pub file_count: usize,
    /// Total uncompressed bytes across all verified files declared in `manifest.json`.
    pub total_bytes: u64,
    pub signed_at_ms: i64,
    pub key_id: String,
}

/// How much an archive may unpack to.
#[derive(Debug, Clone, Copy)]
struct ArchiveLimits {
    always_unpacks: u64,
    max_ratio: u64,
    max_manifest: u64,
}

impl ArchiveLimits {
    const DEFAULT: Self = Self {
        always_unpacks: ARCHIVE_ALWAYS_UNPACKS_BYTES,
        max_ratio: MAX_ARCHIVE_RATIO,
        max_manifest: MAX_MANIFEST_BYTES,
    };

    /// What an archive of `compressed` bytes may unpack to, its manifest aside.
    fn allowance(self, compressed: u64) -> u64 {
        compressed
            .saturating_mul(self.max_ratio)
            .max(self.always_unpacks)
    }
}

/// Export workspace files (`workspace.sqlite`, legacy `workspace.db`, `notes.md`, `notes/`,
/// `penta.yaml`, `intercept-rules.json` and `blobs/`) into a deterministic, portable `.tar.gz`
/// archive containing a BLAKE3 `manifest.json`.
///
/// Files are archived in lexicographical path order with normalized tar headers (`mtime = 0`,
/// `uid = 0`, `gid = 0`, mode `0o600`) and a normalized gzip header so identical workspace
/// contents yield reproducible digests. Symlinks inside the workspace are never followed so host
/// files outside the workspace cannot be exfiltrated into exported archives.
pub fn export_workspace_archive(
    workspace_dir: &Path,
    output_tar_gz: &Path,
    created_at_ms: i64,
) -> Result<ArchiveSummary, ArchiveError> {
    export_with_limits(
        workspace_dir,
        output_tar_gz,
        created_at_ms,
        ArchiveLimits::DEFAULT,
    )
}

fn export_with_limits(
    workspace_dir: &Path,
    output_tar_gz: &Path,
    created_at_ms: i64,
    limits: ArchiveLimits,
) -> Result<ArchiveSummary, ArchiveError> {
    // Pass 1: walk canonical entries in deterministic path order and compute streaming BLAKE3
    // digests + byte sizes without buffering file contents in memory.
    let mut entries: BTreeMap<String, (PathBuf, u64)> = BTreeMap::new();
    let mut digests: BTreeMap<String, String> = BTreeMap::new();
    let mut snapshots = Snapshots(Vec::new());
    // The blobs the packed databases name (every one of them: a legacy `workspace.db` may sit
    // beside a `workspace.sqlite`); `None` when no SQLite database is packed, and then nothing
    // tells which blobs are live, so all are.
    let mut referenced: Option<HashSet<String>> = None;

    let blobs_dir = workspace_dir.join("blobs");
    let blobs = BlobStore::at(&blobs_dir);

    let single_files = ["notes.md", "penta.yaml", "intercept-rules.json"];
    for name in DATABASE_NAMES.into_iter().chain(single_files) {
        let full = workspace_dir.join(name);
        if is_regular_non_symlink_file(&full) {
            let packed = if is_database(name) && is_sqlite_file(&full) {
                // The database is packed as one snapshot, and its blob references are read
                // from that very snapshot, so they agree.
                let snapshot = snapshot_sqlite(&full, &mut snapshots)?;
                referenced
                    .get_or_insert_with(HashSet::new)
                    .extend(referenced_blobs(&snapshot, &blobs)?);
                snapshot
            } else {
                full
            };
            let (size, digest) = hash_file_streaming(&packed)?;
            digests.insert(name.to_string(), digest);
            entries.insert(name.to_string(), (packed, size));
        }
    }

    let notes_dir = workspace_dir.join("notes");
    if is_real_non_symlink_dir(&notes_dir) {
        for entry in fs::read_dir(&notes_dir)? {
            let entry = entry?;
            let full = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_note = name == "index.json" || name.ends_with(".md");
            if !is_note || !is_regular_non_symlink_file(&full) {
                continue;
            }
            let rel = format!("notes/{name}");
            validate_archive_rel_path(Path::new(&rel), false)?;
            let (size, digest) = hash_file_streaming(&full)?;
            digests.insert(rel.clone(), digest);
            entries.insert(rel, (full, size));
        }
    }

    if is_real_non_symlink_dir(&blobs_dir) {
        for pref in fs::read_dir(&blobs_dir)?.flatten() {
            let p_path = pref.path();
            if !is_real_non_symlink_dir(&p_path) {
                continue;
            }
            let pref_name = pref.file_name().to_string_lossy().to_string();
            for entry in fs::read_dir(&p_path)?.flatten() {
                let e_path = entry.path();
                if !is_regular_non_symlink_file(&e_path) {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().to_string();
                if fname.contains(".tmp.") || fname.ends_with(".tmp") || fname.contains(".del.") {
                    continue;
                }
                // A body no row names (a deleted exchange's, waiting for its removal) never
                // leaves the workspace.
                if referenced.as_ref().is_some_and(|r| !r.contains(&fname)) {
                    continue;
                }
                let rel = format!("blobs/{pref_name}/{fname}");
                validate_archive_rel_path(Path::new(&rel), false)?;
                let (size, digest) = hash_file_streaming(&e_path)?;
                digests.insert(rel.clone(), digest);
                entries.insert(rel, (e_path, size));
            }
        }
    }

    let manifest = ArchiveManifest {
        schema: EXPECTED_ARCHIVE_SCHEMA.to_string(),
        created_at_ms,
        file_digests: digests,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;

    if let Some(parent) = output_tar_gz.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    // Pass 2: write manifest.json, then stream each file into a private (0600) sibling temp file
    // while re-checking symlink status, byte length, and BLAKE3 digest so concurrent mutations fail
    // closed. The temp file is then read back as a restore would read it, and only one that
    // passes is renamed over `output_tar_gz`; a failed export removes the temp file and leaves
    // any previous archive at that path untouched.
    let mut tmp_os = output_tar_gz.as_os_str().to_os_string();
    tmp_os.push(format!(".partial-{}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);
    let unpacked: u64 = entries.values().map(|(_, size)| size).sum();
    let written = (|| {
        write_archive(
            &tmp_path,
            &manifest,
            &manifest_bytes,
            &entries,
            Compression::default(),
        )?;
        if unpacked > limits.allowance(fs::metadata(&tmp_path)?.len()) {
            write_archive(
                &tmp_path,
                &manifest,
                &manifest_bytes,
                &entries,
                Compression::none(),
            )?;
        }
        unpack(&tmp_path, limits, None, &mut |_| Ok(None))
            .map_err(|err| ArchiveError::NotRestorable(Box::new(err)))?;
        fs::rename(&tmp_path, output_tar_gz)?;
        Ok::<_, ArchiveError>(())
    })();
    if let Err(err) = written {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let (total_bytes, archive_blake3) = hash_file_streaming(output_tar_gz)?;

    Ok(ArchiveSummary {
        archive_path: output_tar_gz.display().to_string(),
        file_count: entries.len(),
        total_bytes,
        archive_blake3,
        replaced_databases: Vec::new(),
    })
}

fn is_database(rel: &str) -> bool {
    DATABASE_NAMES.contains(&rel)
}

fn write_archive(
    path: &Path,
    manifest: &ArchiveManifest,
    manifest_bytes: &[u8],
    entries: &BTreeMap<String, (PathBuf, u64)>,
    compression: Compression,
) -> Result<(), ArchiveError> {
    let _ = fs::remove_file(path);
    let encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(create_private_file(path)?, compression);
    let mut builder = tar::Builder::new(encoder);
    append_bytes(&mut builder, "manifest.json", manifest_bytes)?;
    for (rel, (disk_path, expected_size)) in entries {
        let expected_digest = manifest
            .file_digests
            .get(rel)
            .ok_or_else(|| ArchiveError::MissingEntry(rel.clone()))?;
        append_file_streaming(
            &mut builder,
            rel,
            disk_path,
            *expected_size,
            expected_digest,
        )?;
    }
    builder.into_inner()?.finish()?.sync_all()?;
    Ok(())
}

/// Verify a workspace `.tar.gz` archive via [`verify_workspace_archive`], hash the archive file
/// with BLAKE3, and return an [`ArchiveIntegrityReceipt`] ready for Ed25519 signing.
pub fn compute_archive_integrity_receipt(
    archive_path: &Path,
    key_id: &str,
    signed_at_ms: i64,
) -> Result<ArchiveIntegrityReceipt, ArchiveError> {
    let unpacked = unpack(archive_path, ArchiveLimits::DEFAULT, None, &mut |_| {
        Ok(None)
    })?;
    let (_archive_bytes, archive_blake3) = hash_file_streaming(archive_path)?;
    Ok(ArchiveIntegrityReceipt {
        archive_blake3,
        manifest_blake3: unpacked.manifest_blake3,
        file_count: unpacked.manifest.file_digests.len(),
        total_bytes: unpacked.total_bytes,
        signed_at_ms,
        key_id: key_id.to_string(),
    })
}

/// Build deterministic, domain-separated, length-framed canonical bytes for signing an
/// [`ArchiveIntegrityReceipt`].
#[must_use]
pub fn canonical_archive_receipt_bytes(receipt: &ArchiveIntegrityReceipt) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(ARCHIVE_RECEIPT_DOMAIN.as_bytes());
    out.push(0);
    push_len_prefixed_str(&mut out, &receipt.archive_blake3);
    push_len_prefixed_str(&mut out, &receipt.manifest_blake3);
    let file_count = u64::try_from(receipt.file_count).unwrap_or(u64::MAX);
    out.extend_from_slice(&file_count.to_be_bytes());
    out.extend_from_slice(&receipt.total_bytes.to_be_bytes());
    out.extend_from_slice(&receipt.signed_at_ms.to_be_bytes());
    push_len_prefixed_str(&mut out, &receipt.key_id);
    out
}

fn push_len_prefixed_str(buf: &mut Vec<u8>, value: &str) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
}

/// The database snapshots one export wrote, removed when the export ends, however it ends.
struct Snapshots(Vec<PathBuf>);

impl Drop for Snapshots {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

/// Copy SQLite database `db`, with whatever its write-ahead log holds, into a private file
/// beside it as one consistent snapshot (`VACUUM INTO` reads in a single transaction).
fn snapshot_sqlite(db: &Path, snapshots: &mut Snapshots) -> Result<PathBuf, ArchiveError> {
    let sqlite_err = |e: rusqlite::Error| io::Error::other(format!("{}: {e}", db.display()));
    let name = db
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let snapshot = db.with_file_name(format!(".{name}.export-{}-{nanos}", std::process::id()));
    let target = snapshot
        .to_str()
        .ok_or_else(|| io::Error::other(format!("{}: path is not UTF-8", snapshot.display())))?
        .to_string();
    // `VACUUM INTO` fills an empty file it finds, so the snapshot is private from the start.
    create_private_file(&snapshot)?;
    snapshots.0.push(snapshot.clone());
    // Read-write, so a database in WAL mode whose `-shm` file is missing still opens.
    let conn = rusqlite::Connection::open_with_flags(
        db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(sqlite_err)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(sqlite_err)?;
    conn.execute("VACUUM INTO ?1", [target])
        .map_err(sqlite_err)?;
    Ok(snapshot)
}

/// The start of the name of a restore's working folder.
pub(crate) const RESTORE_PREFIX: &str = ".restore-";

/// Written into a restore's working folder once everything is unpacked and verified, just
/// before the first file of the destination is touched.
const MOVING: &str = "moving";

fn restore_folders(root: &Path) -> impl Iterator<Item = PathBuf> {
    fs::read_dir(root)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(RESTORE_PREFIX))
        .map(|e| e.path())
}

/// The working folders of restores of `root`, the newest first: each may hold what the one
/// before it left half done, so they are undone in that order.
fn newest_first(root: &Path) -> Vec<PathBuf> {
    let started = |work: &PathBuf| {
        work.to_string_lossy()
            .rsplit('-')
            .next()
            .and_then(|nanos| nanos.parse::<u128>().ok())
    };
    let mut folders: Vec<PathBuf> = restore_folders(root).collect();
    folders.sort_by_key(|work| std::cmp::Reverse(started(work)));
    folders
}

/// The folders that still hold what restores of `root` moved aside.
pub(crate) fn set_aside_folders(root: &Path) -> Vec<PathBuf> {
    newest_first(root)
        .into_iter()
        .map(|work| work.join("old"))
        .filter(|old| holds_files(old))
        .collect()
}

/// Makes folders only the owner can enter: what is copied back out of one keeps its mode.
fn private_folder() -> fs::DirBuilder {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut folder = fs::DirBuilder::new();
        folder.mode(0o700);
        folder
    }
    #[cfg(not(unix))]
    fs::DirBuilder::new()
}

fn holds_files(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some())
}

/// `path` as one word for a POSIX shell.
fn shell_word(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

/// Refuse to open `db` while a restore that stopped half way still holds the database it
/// meant to put there.
pub(crate) fn refuse_interrupted_restore(db: &Path) -> Result<(), crate::store::StoreError> {
    let Some(root) = db.parent() else {
        return Ok(());
    };
    refuse_unfinished_restore(db)?;
    for work in newest_first(root) {
        let staged = work.join("new");
        let marker = work.join(MOVING);
        let pending = DATABASE_NAMES
            .iter()
            .any(|name| staged.join(name).is_file());
        if !marker.is_file() || !pending {
            continue;
        }
        let old = work.join("old");
        let back = if holds_files(&old) {
            format!(
                "The files it had moved aside are in {}: do not remove that folder. To go back \
                 to what was there, run: cp -Rp {}/. {}/ && rm {}",
                old.display(),
                shell_word(&old),
                shell_word(root),
                shell_word(&marker)
            )
        } else {
            format!(
                "Nothing had been replaced. To open what is there, run: rm {}",
                shell_word(&marker)
            )
        };
        return Err(crate::store::StoreError::Backup(format!(
            "a restore into {} stopped half way. To finish it, run the same `penta-cli archive \
             restore` again. {back}",
            root.display()
        )));
    }
    Ok(())
}

/// A later restore is whole: earlier, interrupted ones block nothing any more. What one of
/// them moved aside stays.
fn settle_interrupted_restores(root: &Path) {
    for work in restore_folders(root) {
        let _ = if holds_files(&work.join("old")) {
            fs::remove_file(work.join(MOVING))
        } else {
            fs::remove_dir_all(&work)
        };
    }
}

/// The blob hashes the database at `db` needs, read without changing it.
fn referenced_blobs(db: &Path, blobs: &BlobStore) -> Result<HashSet<String>, ArchiveError> {
    let conn = rusqlite::Connection::open_with_flags(
        db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| io::Error::other(format!("cannot read {}: {e}", db.display())))?;
    // A newer schema may name bodies this build would not look for.
    crate::store::refuse_newer_schema(&conn).map_err(|e| io::Error::other(e.to_string()))?;
    crate::store::referenced_blob_hashes_in(&conn, blobs)
        .map_err(|e| io::Error::other(format!("cannot read {}: {e}", db.display())).into())
}

fn is_sqlite_file(path: &Path) -> bool {
    File::open(path)
        .and_then(|mut f| {
            let mut magic = [0_u8; 16];
            f.read_exact(&mut magic)?;
            Ok(&magic == b"SQLite format 3\0")
        })
        .unwrap_or(false)
}

/// Non-destructively verify a `.tar.gz` workspace archive without creating or modifying any
/// files or directories on disk.
///
/// Enforces what [`restore_workspace_archive`] does: path traversal/backslash/absolute-path
/// rejection, symlink/hardlink/device/FIFO rejection, duplicate entry rejection,
/// `manifest.json` schema validation, only the files it lists, per-file BLAKE3 digests, and a
/// bound on what the archive unpacks to (see [`MAX_ARCHIVE_RATIO`]).
pub fn verify_workspace_archive(
    archive_path: &Path,
) -> Result<ArchiveVerificationReport, ArchiveError> {
    verify_with_limits(archive_path, ArchiveLimits::DEFAULT)
}

fn verify_with_limits(
    archive_path: &Path,
    limits: ArchiveLimits,
) -> Result<ArchiveVerificationReport, ArchiveError> {
    let unpacked = unpack(archive_path, limits, None, &mut |_| Ok(None))?;
    let (archive_bytes, archive_blake3) = hash_file_streaming(archive_path)?;
    let verified_files: Vec<String> = unpacked.manifest.file_digests.keys().cloned().collect();
    Ok(ArchiveVerificationReport {
        valid: true,
        file_count: verified_files.len(),
        total_bytes: unpacked.total_bytes,
        verified_files,
        workspace_name: unpacked
            .penta_yaml
            .as_deref()
            .and_then(extract_workspace_name_from_yaml),
        created_at_ms: Some(unpacked.manifest.created_at_ms),
        archive_format_version: Some(unpacked.manifest.schema),
        archive_bytes,
        archive_blake3,
    })
}

/// What reading a whole archive found.
struct Unpacked {
    manifest: ArchiveManifest,
    manifest_blake3: String,
    /// The bytes of the files the manifest lists.
    total_bytes: u64,
    penta_yaml: Option<Vec<u8>>,
}

/// Read `archive_path` entry by entry, holding one buffer of it at a time: `manifest.json`
/// comes first, and after it only the files it lists, each matching its digest. `sink` gives
/// the file an entry is written to, or none to only check it. `disk_free` is what the
/// destination's disk has left.
fn unpack(
    archive_path: &Path,
    limits: ArchiveLimits,
    disk_free: Option<u64>,
    sink: &mut dyn FnMut(&str) -> Result<Option<File>, ArchiveError>,
) -> Result<Unpacked, ArchiveError> {
    let file = File::open(archive_path)?;
    let allowance = limits.allowance(file.metadata()?.len());
    // How far into the decompressed stream the next read may go; what a header, a long name
    // or a trailer claims beyond that is refused before it is held.
    let horizon = Arc::new(AtomicU64::new(HEADER_HEADROOM_BYTES));
    let position = Arc::new(AtomicU64::new(0));
    let mut archive = tar::Archive::new(BoundedStreamReader {
        inner: GzDecoder::new(file),
        position: Arc::clone(&position),
        horizon: Arc::clone(&horizon),
    });
    let allow = |more: u64| {
        let from = position.load(Ordering::Relaxed);
        horizon.store(
            from.saturating_add(more)
                .saturating_add(HEADER_HEADROOM_BYTES),
            Ordering::Relaxed,
        );
    };

    let mut manifest: Option<(ArchiveManifest, String)> = None;
    let mut penta_yaml = None;
    let mut seen: HashSet<String> = HashSet::new();
    let mut files = 0_usize;
    let mut directories = 0_usize;
    let mut total_bytes = 0_u64;
    let mut chunk = vec![0_u8; 64 * 1024];

    for entry in archive.entries()? {
        let mut entry = entry?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry.path()?.into_owned();
        if entry_type.is_dir() {
            let norm = validate_archive_rel_path(&raw_path, true)?;
            directories += 1;
            let listed = manifest.as_ref().map_or(0, |(m, _)| m.file_digests.len());
            if directories > listed.saturating_add(1024) || !seen.insert(norm.clone()) {
                return Err(ArchiveError::DuplicateEntry(norm));
            }
            allow(0);
            continue;
        }
        if !entry_type.is_file() {
            return Err(ArchiveError::UnsupportedEntryType {
                path: raw_path.display().to_string(),
                entry_type: format!("{entry_type:?}"),
            });
        }
        let rel = validate_archive_rel_path(&raw_path, false)?;
        if !seen.insert(rel.clone()) {
            return Err(ArchiveError::DuplicateEntry(rel));
        }
        let size = entry.size();

        let Some((listed, _)) = &manifest else {
            if rel != "manifest.json" {
                return Err(ArchiveError::MissingManifest);
            }
            if size > limits.max_manifest {
                return Err(ArchiveError::SizeLimitExceeded {
                    detail: format!("manifest.json is {size} bytes"),
                });
            }
            allow(size);
            let mut raw = Vec::new();
            entry.read_to_end(&mut raw)?;
            let parsed: ArchiveManifest = serde_json::from_slice(&raw)?;
            if parsed.schema != EXPECTED_ARCHIVE_SCHEMA {
                return Err(ArchiveError::UnsupportedSchema(parsed.schema));
            }
            for listed in parsed.file_digests.keys() {
                validate_archive_rel_path(Path::new(listed), false)?;
            }
            manifest = Some((parsed, blake3::hash(&raw).to_hex().to_string()));
            allow(0);
            continue;
        };
        let Some(expected) = listed.file_digests.get(&rel) else {
            return Err(ArchiveError::UnlistedEntry(rel));
        };
        let after = total_bytes.saturating_add(size);
        if after > allowance {
            return Err(ArchiveError::SizeLimitExceeded {
                detail: format!(
                    "'{rel}' takes the archive past the {allowance} bytes its size allows"
                ),
            });
        }
        if let Some(free) = disk_free
            && after.saturating_add(RESTORE_DISK_RESERVE_BYTES.min(free / 10)) > free
        {
            return Err(ArchiveError::DiskSpace {
                needed: after,
                free,
            });
        }
        if rel == "penta.yaml" && size > MAX_PENTA_YAML_BYTES {
            return Err(ArchiveError::SizeLimitExceeded {
                detail: format!("penta.yaml is {size} bytes"),
            });
        }
        let mut out = sink(&rel)?;
        let mut captured = (rel == "penta.yaml").then(Vec::new);
        let mut hasher = blake3::Hasher::new();
        allow(size);
        loop {
            let n = entry.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            hasher.update(&chunk[..n]);
            if let Some(out) = &mut out {
                out.write_all(&chunk[..n])?;
            }
            if let Some(captured) = &mut captured {
                captured.extend_from_slice(&chunk[..n]);
            }
        }
        if hasher.finalize().to_hex().as_str() != expected {
            return Err(ArchiveError::ChecksumMismatch { path: rel });
        }
        // Forced to disk before it replaces anything: the database. Forcing every body would
        // take longer than the restore.
        if let Some(out) = out
            && is_database(&rel)
        {
            out.sync_all()?;
        }
        penta_yaml = captured.or(penta_yaml);
        total_bytes = after;
        files += 1;
        allow(0);
    }

    // Read to the end so the gzip trailer is checked.
    let mut trailing = archive.into_inner();
    allow(0);
    while trailing.read(&mut chunk)? != 0 {}

    let (manifest, manifest_blake3) = manifest.ok_or(ArchiveError::MissingManifest)?;
    if files != manifest.file_digests.len() {
        let missing = manifest
            .file_digests
            .keys()
            .find(|rel| !seen.contains(*rel))
            .cloned()
            .unwrap_or_default();
        return Err(ArchiveError::MissingEntry(missing));
    }
    Ok(Unpacked {
        manifest,
        manifest_blake3,
        total_bytes,
        penta_yaml,
    })
}

#[derive(Deserialize)]
struct PartialWorkspaceYaml {
    name: Option<String>,
}

fn extract_workspace_name_from_yaml(bytes: &[u8]) -> Option<String> {
    let parsed: PartialWorkspaceYaml = serde_yaml_ng::from_slice(bytes).ok()?;
    let trimmed = parsed.name?.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

struct BoundedStreamReader<R> {
    inner: R,
    position: Arc<AtomicU64>,
    horizon: Arc<AtomicU64>,
}

impl<R: Read> Read for BoundedStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let n_bytes = u64::try_from(n).unwrap_or(u64::MAX);
        let position = self
            .position
            .fetch_add(n_bytes, Ordering::Relaxed)
            .saturating_add(n_bytes);
        if position > self.horizon.load(Ordering::Relaxed) {
            return Err(io::Error::other(
                "the archive unpacks to more than its entries declare",
            ));
        }
        Ok(n)
    }
}

/// Safely verify and restore a `.tar.gz` workspace archive into `target_dir`,
/// blocking path traversal, absolute paths, symlinks, hardlinks, duplicate entries,
/// archive bombs, unknown schemas, and tampered file digests.
///
/// The files are unpacked beside what `target_dir` holds and moved in only once the whole
/// archive has checked out: a restore that fails leaves `target_dir` as it was. The database
/// that was there is kept among the backups (see [`ArchiveSummary::replaced_databases`]), and
/// its notes stay listed.
pub fn restore_workspace_archive(
    archive_path: &Path,
    target_dir: &Path,
) -> Result<ArchiveSummary, ArchiveError> {
    restore_with_limits(archive_path, target_dir, ArchiveLimits::DEFAULT)
}

fn restore_with_limits(
    archive_path: &Path,
    target_dir: &Path,
    limits: ArchiveLimits,
) -> Result<ArchiveSummary, ArchiveError> {
    File::open(archive_path)?;
    let created = fs::symlink_metadata(target_dir).is_err();
    ensure_safe_target_root(target_dir)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let work = target_dir.join(format!("{RESTORE_PREFIX}{}-{nanos}", std::process::id()));
    let restored = (|| {
        fs::create_dir(&work)?;
        let staged = work.join("new");
        fs::create_dir(&staged)?;
        let unpacked = unpack(
            archive_path,
            limits,
            crate::disk::free_bytes(target_dir),
            &mut |rel| {
                let dest = prepare_safe_destination(&staged, rel)?;
                create_private_file(&dest).map(Some)
            },
        )?;
        keep_notes_listed(&staged, target_dir)?;
        File::create(work.join(MOVING))?.sync_all()?;
        move_into_place(&unpacked.manifest, &staged, &work.join("old"), target_dir)?;
        Ok::<_, ArchiveError>(unpacked)
    })();
    let unpacked = match restored {
        Ok(unpacked) => unpacked,
        // The folder holds what could not be put back.
        Err(err @ ArchiveError::NotPutBack { .. }) => return Err(err),
        Err(err) => {
            let _ = fs::remove_dir_all(&work);
            if created {
                let _ = fs::remove_dir(target_dir);
            }
            return Err(err);
        }
    };
    let old = work.join("old");
    let mut replaced_databases = Vec::new();
    let mut all_kept = true;
    for name in DATABASE_NAMES {
        let from = old.join(name);
        if !is_regular_non_symlink_file(&from) {
            continue;
        }
        // One that cannot go to the backups stays where it is.
        let kept = keep_replaced(&from, &target_dir.join(name)).unwrap_or_else(|_| {
            all_kept = false;
            from
        });
        replaced_databases.push(kept.display().to_string());
    }
    if all_kept {
        let _ = fs::remove_dir_all(&work);
    }
    settle_interrupted_restores(target_dir);
    let (total_bytes, archive_blake3) = hash_file_streaming(archive_path)?;
    Ok(ArchiveSummary {
        archive_path: archive_path.display().to_string(),
        file_count: unpacked.manifest.file_digests.len(),
        total_bytes,
        archive_blake3,
        replaced_databases,
    })
}

/// Add to the list of notes under `staged` the ones only `target_dir` lists: their files stay,
/// and a note is shown only while it is listed. A list that cannot be read adds nothing.
fn keep_notes_listed(staged: &Path, target_dir: &Path) -> Result<(), ArchiveError> {
    let list = "notes/index.json";
    let read = |path: &Path| -> Option<Vec<serde_json::Value>> {
        if !is_regular_non_symlink_file(path) {
            return None;
        }
        serde_json::from_slice(&fs::read(path).ok()?).ok()
    };
    let incoming = staged.join(list);
    let (Some(mut notes), Some(here)) = (read(&incoming), read(&target_dir.join(list))) else {
        return Ok(());
    };
    let known = notes.len();
    for note in here {
        let id = note.get("id");
        if id.is_some() && !notes[..known].iter().any(|n| n.get("id") == id) {
            notes.push(note);
        }
    }
    if notes.len() > known {
        fs::write(&incoming, serde_json::to_vec_pretty(&notes)?)?;
    }
    Ok(())
}

/// Move `old`, a file of `target_dir`, to the same place under `replaced`, when it is there.
fn set_file_aside(
    old: PathBuf,
    target_dir: &Path,
    replaced: &Path,
    set_aside: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<(), ArchiveError> {
    if fs::symlink_metadata(&old).is_err() {
        return Ok(());
    }
    let keep = replaced.join(old.strip_prefix(target_dir).unwrap_or(&old));
    if let Some(parent) = keep.parent() {
        private_folder().recursive(true).create(parent)?;
    }
    fs::rename(&old, &keep)?;
    set_aside.push((old, keep));
    Ok(())
}

/// Move the files under `staged` over those of `target_dir`, keeping what they replace under
/// `replaced` until all have moved; a failure puts everything back. A database in the archive
/// takes the place of every database that was there.
fn move_into_place(
    manifest: &ArchiveManifest,
    staged: &Path,
    replaced: &Path,
    target_dir: &Path,
) -> Result<(), ArchiveError> {
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut set_aside: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut made_dirs: Vec<PathBuf> = Vec::new();
    let outcome = (|| {
        private_folder().create(replaced)?;
        // Before any file of the archive arrives: a log left beside a replaced database would
        // be read into the new one, and one of the other name could be opened in its place.
        if manifest.file_digests.keys().any(|rel| is_database(rel)) {
            for name in DATABASE_NAMES {
                prepare_safe_destination(target_dir, name)?;
            }
            for name in DATABASE_NAMES {
                for suffix in ["", "-wal", "-shm"] {
                    let old = target_dir.join(format!("{name}{suffix}"));
                    set_file_aside(old, target_dir, replaced, &mut set_aside)?;
                }
            }
        }
        for rel in manifest.file_digests.keys() {
            let mut parent = target_dir.to_path_buf();
            for segment in rel
                .split('/')
                .rev()
                .skip(1)
                .collect::<Vec<_>>()
                .iter()
                .rev()
            {
                parent.push(segment);
                if fs::symlink_metadata(&parent).is_err() {
                    made_dirs.push(parent.clone());
                }
            }
            let dest = prepare_safe_destination(target_dir, rel)?;
            set_file_aside(dest.clone(), target_dir, replaced, &mut set_aside)?;
            let new = staged.join(rel);
            fs::rename(&new, &dest)?;
            moved.push((new, dest));
        }
        Ok::<_, ArchiveError>(())
    })();
    let Err(failed) = outcome else {
        return Ok(());
    };
    // Back to where they were unpacked, which is what says that a restore is unfinished should
    // the files below not all go back.
    for (new, dest) in moved.iter().rev() {
        if fs::rename(dest, new).is_err() {
            let _ = fs::remove_file(dest);
        }
    }
    let mut not_back = None;
    for (old, keep) in set_aside.iter().rev() {
        if let Err(e) = fs::rename(keep, old) {
            not_back = Some(e);
        }
    }
    for dir in made_dirs.iter().rev() {
        let _ = fs::remove_dir(dir);
    }
    Err(match not_back {
        None => failed,
        Some(undo) => ArchiveError::NotPutBack {
            folder: replaced.display().to_string(),
            failed: Box::new(failed),
            undo,
        },
    })
}

/// Create `path` exclusively, readable only by the owner on unix: an archive carries the whole
/// workspace database, which Penta itself keeps at 0600.
fn create_private_file(path: &Path) -> Result<File, ArchiveError> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

fn is_regular_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

fn is_real_non_symlink_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
}

fn ensure_safe_target_root(target_dir: &Path) -> Result<(), ArchiveError> {
    if let Ok(meta) = fs::symlink_metadata(target_dir) {
        if meta.file_type().is_symlink() {
            return Err(ArchiveError::SymlinkDetected(
                target_dir.display().to_string(),
            ));
        }
        if !meta.file_type().is_dir() {
            return Err(ArchiveError::UnsafePath(target_dir.display().to_string()));
        }
        return Ok(());
    }
    fs::create_dir_all(target_dir)?;
    Ok(())
}

fn prepare_safe_destination(target_dir: &Path, rel: &str) -> Result<PathBuf, ArchiveError> {
    let mut current = target_dir.to_path_buf();
    let segments: Vec<&str> = rel.split('/').collect();
    if segments.is_empty() {
        return Err(ArchiveError::UnsafePath(rel.to_string()));
    }
    for dir_seg in &segments[..segments.len() - 1] {
        current.push(dir_seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ArchiveError::SymlinkDetected(current.display().to_string()));
                }
                if !meta.file_type().is_dir() {
                    return Err(ArchiveError::UnsafePath(current.display().to_string()));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
            }
            Err(err) => return Err(ArchiveError::Io(err)),
        }
    }

    current.push(segments[segments.len() - 1]);
    if let Ok(meta) = fs::symlink_metadata(&current) {
        if meta.file_type().is_symlink() {
            return Err(ArchiveError::SymlinkDetected(current.display().to_string()));
        }
        if meta.file_type().is_dir() {
            return Err(ArchiveError::UnsafePath(current.display().to_string()));
        }
    }
    Ok(current)
}

fn hash_file_streaming(path: &Path) -> Result<(u64, String), ArchiveError> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(u64::try_from(n).unwrap_or(0));
    }
    Ok((total, hasher.finalize().to_hex().to_string()))
}

struct HashingReader<R> {
    inner: R,
    hasher: blake3::Hasher,
    bytes_read: u64,
}

impl<R> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
            bytes_read: 0,
        }
    }

    fn finalize_hex(self) -> String {
        self.hasher.finalize().to_hex().to_string()
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_read = self
                .bytes_read
                .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        }
        Ok(n)
    }
}

fn append_bytes<W: Write>(
    builder: &mut tar::Builder<W>,
    rel_path: &str,
    data: &[u8],
) -> Result<(), ArchiveError> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(u64::try_from(data.len()).unwrap_or(0));
    header.set_mode(0o600);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();
    builder.append_data(&mut header, rel_path, data)?;
    Ok(())
}

fn append_file_streaming<W: Write>(
    builder: &mut tar::Builder<W>,
    rel_path: &str,
    disk_path: &Path,
    expected_size: u64,
    expected_digest: &str,
) -> Result<(), ArchiveError> {
    let meta = fs::symlink_metadata(disk_path)?;
    if meta.file_type().is_symlink() {
        return Err(ArchiveError::SymlinkDetected(
            disk_path.display().to_string(),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(ArchiveError::UnsafePath(disk_path.display().to_string()));
    }
    let file = File::open(disk_path)?;
    let actual_len = file.metadata()?.len();
    if actual_len != expected_size {
        return Err(ArchiveError::Io(io::Error::other(format!(
            "file '{rel_path}' changed size during archive export (expected {expected_size} bytes, found {actual_len})"
        ))));
    }
    let mut reader = HashingReader::new(file);
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(expected_size);
    header.set_mode(0o600);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();
    builder.append_data(&mut header, rel_path, &mut reader)?;
    if reader.bytes_read != expected_size {
        return Err(ArchiveError::Io(io::Error::other(format!(
            "file '{rel_path}' read length mismatch during archive export (expected {expected_size} bytes, read {})",
            reader.bytes_read
        ))));
    }
    if reader.finalize_hex() != expected_digest {
        return Err(ArchiveError::ChecksumMismatch {
            path: rel_path.to_string(),
        });
    }
    Ok(())
}

fn validate_archive_rel_path(path: &Path, is_dir: bool) -> Result<String, ArchiveError> {
    let Some(raw) = path.to_str() else {
        return Err(ArchiveError::UnsafePath(path.display().to_string()));
    };
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(ArchiveError::UnsafePath(raw.to_string()));
    }
    if path.is_absolute() {
        return Err(ArchiveError::UnsafePath(raw.to_string()));
    }

    let trimmed = if is_dir {
        raw.strip_suffix('/').unwrap_or(raw)
    } else {
        if raw.ends_with('/') {
            return Err(ArchiveError::UnsafePath(raw.to_string()));
        }
        raw
    };
    if trimmed.is_empty() {
        return Err(ArchiveError::UnsafePath(raw.to_string()));
    }

    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ArchiveError::UnsafePath(raw.to_string()));
        }
    }

    for comp in Path::new(trimmed).components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) {
            return Err(ArchiveError::UnsafePath(raw.to_string()));
        }
    }

    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_tmp(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("penta-arch-{label}-{nanos}-{seq}"))
    }

    fn write_raw_tar_gz(
        tar_path: &Path,
        build: impl FnOnce(&mut tar::Builder<GzEncoder<File>>) -> Result<(), Box<dyn std::error::Error>>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let out_file = File::create(tar_path)?;
        let enc = GzEncoder::new(out_file, Compression::default());
        let mut builder = tar::Builder::new(enc);
        build(&mut builder)?;
        let gz = builder.into_inner()?;
        gz.finish()?;
        Ok(())
    }

    /// Write a tar.gz entry whose header name bypasses `tar::Builder`'s path normalization
    /// so we can test adversarial raw paths like `../evil`, `/etc/passwd`, `a\b`, `./notes.md`.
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

    #[cfg(unix)]
    #[test]
    fn what_a_restore_moves_aside_can_be_copied_back_without_opening_the_workspace_to_others()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        let (staged, target) = (dir.path().join("new"), dir.path().join("workspace"));
        let old = dir.path().join("old");
        for root in [&staged, &target] {
            fs::create_dir_all(root.join("blobs/ab"))?;
            fs::write(root.join("blobs/ab/cd"), b"body")?;
        }
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;
        let manifest = ArchiveManifest {
            schema: String::new(),
            created_at_ms: 0,
            file_digests: [("blobs/ab/cd".to_owned(), String::new())].into(),
        };
        move_into_place(&manifest, &staged, &old, &target)?;
        // As the message about a stopped restore says to.
        let copied = std::process::Command::new("cp")
            .arg("-Rp")
            .arg(old.join("."))
            .arg(&target)
            .status()?;
        assert!(copied.success());
        for folder in ["", "blobs", "blobs/ab"] {
            let mode = fs::metadata(target.join(folder))?.permissions().mode();
            assert_eq!(mode & 0o077, 0, "{folder:?} is {mode:o}");
        }
        Ok(())
    }

    #[test]
    fn export_packs_only_the_bodies_the_database_names() -> Result<(), Box<dyn std::error::Error>> {
        let src = unique_tmp("referenced-src");
        let tar_path = unique_tmp("referenced.tar.gz");
        let dst = unique_tmp("referenced-dst");
        fs::create_dir_all(&src)?;
        let blobs = crate::blobs::BlobStore::open(src.join("blobs"))?;
        let pin = crate::blobs::pin();
        let live = blobs.put(b"live body", &pin)?;
        let deleted = blobs.put(b"deleted password body", &pin)?;
        drop(pin);
        // A legacy workspace: its rows live in `workspace.db`, and a CLI run left an empty
        // `workspace.sqlite` beside it.
        drop(crate::store::WorkspaceStore::open(
            src.join("workspace.sqlite"),
        )?);
        let store = crate::store::WorkspaceStore::open(src.join("workspace.db"))?;
        let row = store.record_traffic(&crate::store::TrafficRecord {
            method: "GET".to_string(),
            host: "live.test".to_string(),
            path: "/".to_string(),
            response_blob_hash: Some(live.clone()),
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            ..crate::store::TrafficRecord::default()
        })?;
        // A removal that stopped halfway left a moved-aside copy too.
        let tomb = src
            .join("blobs")
            .join(&live[..2])
            .join(format!("{live}.del.1.1"));
        fs::write(&tomb, b"live body")?;

        // Exported while the store is open, its row perhaps still only in the write-ahead log.
        export_workspace_archive(&src, &tar_path, 1)?;
        drop(store);
        restore_workspace_archive(&tar_path, &dst)?;
        let restored = crate::store::WorkspaceStore::open(dst.join("workspace.db"))?;
        assert!(restored.get_traffic_by_id(row)?.is_some());
        drop(restored);
        assert!(dst.join("blobs").join(&live[..2]).join(&live).exists());
        let leftovers = fs::read_dir(&src)?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".export-"))
            .count();
        assert_eq!(leftovers, 0, "the export's snapshots are removed");
        assert!(
            !dst.join("blobs")
                .join(&deleted[..2])
                .join(&deleted)
                .exists()
        );
        assert!(
            !dst.join("blobs")
                .join(&live[..2])
                .join(format!("{live}.del.1.1"))
                .exists()
        );

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
        let _ = fs::remove_file(&tar_path);
        Ok(())
    }

    #[test]
    fn export_is_private_and_a_failed_export_leaves_no_partial_file()
    -> Result<(), Box<dyn std::error::Error>> {
        let src = unique_tmp("priv-src");
        let out_dir = unique_tmp("priv-out");
        fs::create_dir_all(&src)?;
        fs::create_dir_all(&out_dir)?;
        fs::write(src.join("notes.md"), b"# Notes\n")?;

        let tar_path = out_dir.join("ws.tar.gz");
        fs::write(&tar_path, b"older archive")?;
        export_workspace_archive(&src, &tar_path, 1)?;
        assert_eq!(verify_workspace_archive(&tar_path)?.file_count, 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&tar_path)?.permissions().mode() & 0o777, 0o600);
        }

        // The destination cannot be replaced (a non-empty directory): the export fails and the
        // temp file it wrote is gone.
        let blocked = out_dir.join("blocked.tar.gz");
        fs::create_dir_all(blocked.join("keep"))?;
        assert!(export_workspace_archive(&src, &blocked, 2).is_err());
        let mut names: Vec<String> = fs::read_dir(&out_dir)?
            .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()?;
        names.sort();
        assert_eq!(names, ["blocked.tar.gz", "ws.tar.gz"]);

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&out_dir);
        Ok(())
    }

    #[test]
    fn rejects_unsafe_paths_backslashes_curdir_and_leading_slash()
    -> Result<(), Box<dyn std::error::Error>> {
        for bad_path in [
            b"..\\evil.txt".as_slice(),
            b"blobs\\ab\\file".as_slice(),
            b"/etc/passwd".as_slice(),
            b"../escape.txt".as_slice(),
            b"./notes.md".as_slice(),
            b"blobs/./ab/file".as_slice(),
            b"blobs//ab/file".as_slice(),
        ] {
            let tar_path = unique_tmp("badpath.tar.gz");
            let dst = unique_tmp("badpath-dst");
            write_raw_tar_gz(&tar_path, |b| {
                append_raw_path_entry(b, bad_path, tar::EntryType::Regular, b"pwn")
            })?;
            let err = restore_workspace_archive(&tar_path, &dst);
            assert!(
                matches!(err, Err(ArchiveError::UnsafePath(_))),
                "expected UnsafePath for {:?}, got {err:?}",
                String::from_utf8_lossy(bad_path)
            );
            assert!(!dst.exists(), "must not create target_dir on rejected path");
            let _ = fs::remove_file(&tar_path);
            let _ = fs::remove_dir_all(&dst);
        }
        Ok(())
    }

    #[test]
    fn rejects_symlink_hardlink_duplicate_entries_and_bad_schema()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Symlink entry explicitly rejected (not silently skipped)
        let sym_tar = unique_tmp("symlink.tar.gz");
        let dst = unique_tmp("sym-dst");
        write_raw_tar_gz(&sym_tar, |b| {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            b.append_link(&mut hdr, "evil-link", "/etc/passwd")?;
            Ok(())
        })?;
        assert!(matches!(
            restore_workspace_archive(&sym_tar, &dst),
            Err(ArchiveError::UnsupportedEntryType { .. })
        ));
        let _ = fs::remove_file(&sym_tar);

        // 2. Hardlink entry explicitly rejected
        let link_tar = unique_tmp("hardlink.tar.gz");
        write_raw_tar_gz(&link_tar, |b| {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Link);
            hdr.set_size(0);
            hdr.set_mode(0o600);
            b.append_link(&mut hdr, "evil-hardlink", "notes.md")?;
            Ok(())
        })?;
        assert!(matches!(
            restore_workspace_archive(&link_tar, &dst),
            Err(ArchiveError::UnsupportedEntryType { .. })
        ));
        let _ = fs::remove_file(&link_tar);

        // 3. Duplicate entry path rejected
        let dup_tar = unique_tmp("dup.tar.gz");
        write_raw_tar_gz(&dup_tar, |b| {
            let digest = blake3::hash(b"first").to_hex();
            let manifest = format!(
                r#"{{"schema":"{EXPECTED_ARCHIVE_SCHEMA}","created_at_ms":1,"file_digests":{{"notes.md":"{digest}"}}}}"#
            );
            append_bytes(b, "manifest.json", manifest.as_bytes())?;
            append_bytes(b, "notes.md", b"first")?;
            append_bytes(b, "notes.md", b"second")?;
            Ok(())
        })?;
        assert!(matches!(
            restore_workspace_archive(&dup_tar, &dst),
            Err(ArchiveError::DuplicateEntry(ref p)) if p == "notes.md"
        ));
        let _ = fs::remove_file(&dup_tar);

        // 4. Unexpected manifest schema rejected before any disk write
        let bad_schema_tar = unique_tmp("badschema.tar.gz");
        let manifest = ArchiveManifest {
            schema: "penta.archive.v999".to_string(),
            created_at_ms: 1,
            file_digests: BTreeMap::from([(
                "notes.md".to_string(),
                blake3::hash(b"ok").to_hex().to_string(),
            )]),
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        write_raw_tar_gz(&bad_schema_tar, |b| {
            append_bytes(b, "manifest.json", &manifest_bytes)?;
            append_bytes(b, "notes.md", b"ok")?;
            Ok(())
        })?;
        assert!(matches!(
            restore_workspace_archive(&bad_schema_tar, &dst),
            Err(ArchiveError::UnsupportedSchema(ref s)) if s == "penta.archive.v999"
        ));
        assert!(!dst.exists());
        let _ = fs::remove_file(&bad_schema_tar);
        let _ = fs::remove_dir_all(&dst);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn export_skips_symlinks_and_restore_blocks_preexisting_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let src = unique_tmp("sym-export-src");
        let outside = unique_tmp("sym-outside");
        let tar_path = unique_tmp("sym-export.tar.gz");
        let dst = unique_tmp("sym-restore-dst");

        fs::create_dir_all(src.join("blobs/ab"))?;
        fs::create_dir_all(&outside)?;
        fs::write(outside.join("secret.txt"), b"HOST-SECRET")?;
        fs::write(src.join("notes.md"), b"real note")?;
        symlink(outside.join("secret.txt"), src.join("penta.yaml"))?;
        symlink(outside.join("secret.txt"), src.join("blobs/ab/deadbeef"))?;
        symlink(&outside, src.join("blobs/cd"))?;

        let exported = export_workspace_archive(&src, &tar_path, 99)?;
        assert_eq!(
            exported.file_count, 1,
            "symlinks must never be exported into archive"
        );

        // Pre-existing symlink in target_dir must be rejected during restore
        fs::create_dir_all(&dst)?;
        symlink(outside.join("secret.txt"), dst.join("notes.md"))?;
        let err = restore_workspace_archive(&tar_path, &dst);
        assert!(matches!(err, Err(ArchiveError::SymlinkDetected(_))));
        assert_eq!(
            fs::read_to_string(outside.join("secret.txt"))?,
            "HOST-SECRET"
        );

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(&dst);
        let _ = fs::remove_file(&tar_path);
        Ok(())
    }

    fn archive_of(
        tar_path: &Path,
        files: &[(&str, &[u8])],
        listed: &[(&str, &[u8])],
    ) -> Result<(), Box<dyn std::error::Error>> {
        let manifest = serde_json::to_vec(&ArchiveManifest {
            schema: EXPECTED_ARCHIVE_SCHEMA.to_string(),
            created_at_ms: 1,
            file_digests: listed
                .iter()
                .map(|(name, data)| (name.to_string(), blake3::hash(data).to_hex().to_string()))
                .collect(),
        })?;
        write_raw_tar_gz(tar_path, |b| {
            append_bytes(b, "manifest.json", &manifest)?;
            for (name, data) in files {
                append_bytes(b, name, data)?;
            }
            Ok(())
        })
    }

    #[test]
    fn a_bomb_is_refused_by_verify_and_restore() -> Result<(), Box<dyn std::error::Error>> {
        let limits = ArchiveLimits {
            always_unpacks: 64 * 1024,
            max_ratio: 20,
            max_manifest: MAX_MANIFEST_BYTES,
        };
        let tar_path = unique_tmp("bomb.tar.gz");
        let dst = unique_tmp("bomb-dst");
        let zeros = vec![0_u8; 4 * 1024 * 1024];
        archive_of(&tar_path, &[("a", &zeros)], &[("a", &zeros)])?;
        assert!(matches!(
            verify_with_limits(&tar_path, limits),
            Err(ArchiveError::SizeLimitExceeded { .. })
        ));
        assert!(matches!(
            restore_with_limits(&tar_path, &dst, limits),
            Err(ArchiveError::SizeLimitExceeded { .. })
        ));
        assert!(!dst.exists());

        // Export stores what would look like a bomb without compression, so it restores.
        let src = unique_tmp("bomb-src");
        fs::create_dir_all(&src)?;
        fs::write(src.join("notes.md"), &zeros)?;
        export_with_limits(&src, &tar_path, 1, limits)?;
        restore_with_limits(&tar_path, &dst, limits)?;
        assert_eq!(fs::read(dst.join("notes.md"))?, zeros);

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
        let _ = fs::remove_file(&tar_path);
        Ok(())
    }

    #[test]
    fn an_export_that_would_not_restore_leaves_the_earlier_archive()
    -> Result<(), Box<dyn std::error::Error>> {
        let src = unique_tmp("refused-src");
        fs::create_dir_all(&src)?;
        fs::write(src.join("notes.md"), b"note")?;
        let tar_path = unique_tmp("refused.tar.gz");
        fs::write(&tar_path, b"earlier")?;
        let err = export_with_limits(
            &src,
            &tar_path,
            1,
            ArchiveLimits {
                max_manifest: 8,
                ..ArchiveLimits::DEFAULT
            },
        );
        assert!(
            matches!(err, Err(ArchiveError::NotRestorable(_))),
            "{err:?}"
        );
        assert_eq!(fs::read(&tar_path)?, b"earlier");

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_file(&tar_path);
        Ok(())
    }

    #[test]
    fn an_archive_carries_the_notes_and_rules_and_the_notes_already_there_stay_listed()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let (src, dst) = (dir.path().join("src"), dir.path().join("dst"));
        for (root, id) in [(&src, "theirs"), (&dst, "mine")] {
            fs::create_dir_all(root.join("notes"))?;
            fs::write(root.join(format!("notes/{id}.md")), id)?;
            fs::write(
                root.join("notes/index.json"),
                format!(r#"[{{"id":"{id}","title":"{id}","attach":null}}]"#),
            )?;
        }
        fs::write(src.join("intercept-rules.json"), b"[]")?;
        let tar_path = dir.path().join("a.tar.gz");
        export_workspace_archive(&src, &tar_path, 1)?;
        restore_workspace_archive(&tar_path, &dst)?;

        let listed: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(dst.join("notes/index.json"))?)?;
        let ids: Vec<_> = listed.iter().map(|note| note["id"].as_str()).collect();
        assert_eq!(ids, [Some("theirs"), Some("mine")]);
        for id in ["theirs", "mine"] {
            assert_eq!(fs::read_to_string(dst.join(format!("notes/{id}.md")))?, id);
        }
        assert_eq!(fs::read(dst.join("intercept-rules.json"))?, b"[]");
        Ok(())
    }

    #[test]
    fn a_restored_database_is_the_one_opened_and_the_ones_it_replaced_are_kept()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let dst = dir.path().join("dst");
        fs::create_dir(&dst)?;
        fs::write(dst.join("workspace.db"), b"older")?;
        fs::write(dst.join("workspace.sqlite"), b"mine")?;
        let tar_path = dir.path().join("a.tar.gz");
        let files: &[(&str, &[u8])] = &[("workspace.sqlite", b"theirs")];
        archive_of(&tar_path, files, files)?;
        let summary = restore_workspace_archive(&tar_path, &dst)?;

        assert_eq!(fs::read(crate::workspace_database(&dst))?, b"theirs");
        assert_eq!(summary.replaced_databases.len(), 2);
        for (kept, bytes) in summary.replaced_databases.iter().zip(["older", "mine"]) {
            assert!(Path::new(kept).starts_with(dst.join(crate::BACKUPS_DIR)));
            assert_eq!(fs::read_to_string(kept)?, bytes);
        }
        assert!(newest_first(&dst).is_empty(), "a work folder was left");
        Ok(())
    }

    #[test]
    fn a_failed_restore_leaves_the_destination_as_it_was() -> Result<(), Box<dyn std::error::Error>>
    {
        let tar_path = unique_tmp("atomic.tar.gz");
        let dst = unique_tmp("atomic-dst");
        fs::create_dir_all(dst.join("blobs"))?;
        fs::write(dst.join("notes.md"), b"mine")?;
        // A folder where the second file goes: the move fails after the first one moved.
        fs::create_dir_all(dst.join("penta.yaml"))?;
        fs::write(dst.join("workspace.sqlite-wal"), b"log")?;
        let files: &[(&str, &[u8])] = &[
            ("notes.md", b"theirs"),
            ("penta.yaml", b"name: x"),
            ("workspace.sqlite", b"db"),
        ];
        archive_of(&tar_path, files, files)?;
        assert!(restore_workspace_archive(&tar_path, &dst).is_err());
        assert_eq!(fs::read(dst.join("notes.md"))?, b"mine");
        assert_eq!(fs::read(dst.join("workspace.sqlite-wal"))?, b"log");
        assert!(!dst.join("workspace.sqlite").exists());

        // A bad digest in the last file moves nothing at all.
        archive_of(
            &tar_path,
            &[files[0], ("penta.yaml", b"changed")],
            &files[..2],
        )?;
        assert!(matches!(
            restore_workspace_archive(&tar_path, &dst),
            Err(ArchiveError::ChecksumMismatch { .. })
        ));
        assert_eq!(fs::read(dst.join("notes.md"))?, b"mine");

        fs::remove_dir(dst.join("penta.yaml"))?;
        archive_of(&tar_path, files, files)?;
        restore_workspace_archive(&tar_path, &dst)?;
        assert_eq!(fs::read(dst.join("notes.md"))?, b"theirs");
        assert!(!dst.join("workspace.sqlite-wal").exists());
        let mut names: Vec<_> = fs::read_dir(&dst)?
            .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()?;
        names.sort();
        assert_eq!(
            names,
            ["blobs", "notes.md", "penta.yaml", "workspace.sqlite"]
        );

        let _ = fs::remove_dir_all(&dst);
        let _ = fs::remove_file(&tar_path);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn streaming_export_skips_blob_symlinks_and_is_deterministic_across_chunks()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let src = unique_tmp("stream-blobs-src");
        let outside = unique_tmp("stream-blobs-outside");
        let tar_a = unique_tmp("stream-blobs-a.tar.gz");
        let tar_b = unique_tmp("stream-blobs-b.tar.gz");
        let dst = unique_tmp("stream-blobs-dst");

        fs::create_dir_all(src.join("blobs/aa"))?;
        fs::create_dir_all(&outside)?;
        fs::write(outside.join("leak.bin"), b"OUTSIDE-BLOB-SECRET")?;

        // Multi-chunk (> 64 KiB) payload exercises streaming across multiple read buffers.
        let large_blob: Vec<u8> = (0..(150 * 1024))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        fs::write(src.join("blobs/aa/largeblob"), &large_blob)?;
        fs::write(src.join("notes.md"), b"streaming notes\n")?;
        // Symlinks under blobs/ (both direct file symlink and symlinked prefix dir) must be skipped.
        symlink(outside.join("leak.bin"), src.join("blobs/aa/linkedblob"))?;
        symlink(&outside, src.join("blobs/bb"))?;

        let sum_a = export_workspace_archive(&src, &tar_a, 777)?;
        let sum_b = export_workspace_archive(&src, &tar_b, 777)?;
        assert_eq!(sum_a.file_count, 2);
        assert_eq!(
            sum_a.archive_blake3, sum_b.archive_blake3,
            "streaming export must remain byte-for-byte deterministic"
        );

        let report = verify_workspace_archive(&tar_a)?;
        assert!(report.valid);
        assert_eq!(
            report.verified_files,
            vec!["blobs/aa/largeblob".to_string(), "notes.md".to_string()]
        );

        let restored = restore_workspace_archive(&tar_a, &dst)?;
        assert_eq!(restored.file_count, 2);
        assert_eq!(fs::read(dst.join("blobs/aa/largeblob"))?, large_blob);
        assert!(!dst.join("blobs/aa/linkedblob").exists());
        assert!(!dst.join("blobs/bb").exists());

        // Also ensure a symlinked top-level blobs/ directory is never traversed.
        let sym_root_src = unique_tmp("stream-symroot-src");
        let sym_root_tar = unique_tmp("stream-symroot.tar.gz");
        fs::create_dir_all(&sym_root_src)?;
        fs::write(sym_root_src.join("notes.md"), b"only note")?;
        symlink(&outside, sym_root_src.join("blobs"))?;
        let sym_root_sum = export_workspace_archive(&sym_root_src, &sym_root_tar, 888)?;
        assert_eq!(sym_root_sum.file_count, 1);

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(&dst);
        let _ = fs::remove_dir_all(&sym_root_src);
        let _ = fs::remove_file(&tar_a);
        let _ = fs::remove_file(&tar_b);
        let _ = fs::remove_file(&sym_root_tar);
        Ok(())
    }
}
