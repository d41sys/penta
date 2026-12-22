//! Portable checksum-verified `.tar.gz` Workspace Archive export and safe path-traversal-guarded
//! verification/restore inspired by ARTEX (`traffic/archive.go`).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::blobs::BlobStore;

/// Expected `manifest.json` schema identifier.
pub const EXPECTED_ARCHIVE_SCHEMA: &str = "penta.archive.v1";

/// Domain separation prefix for [`canonical_archive_receipt_bytes`].
pub const ARCHIVE_RECEIPT_DOMAIN: &str = "penta-archive-receipt-v1";

/// Maximum number of entries allowed in a workspace archive.
pub const MAX_ARCHIVE_ENTRIES: usize = 10_000;

/// Maximum decompressed byte size of a single archived file (64 MiB).
pub const MAX_SINGLE_FILE_BYTES: u64 = 64 * 1024 * 1024;
// Every blob the store takes can be restored from an archive.
const _: () = assert!(MAX_SINGLE_FILE_BYTES >= crate::blobs::MAX_BODY_BYTES as u64);

/// Maximum cumulative decompressed bytes across an entire archive (256 MiB).
pub const MAX_TOTAL_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;

/// Alias for [`MAX_TOTAL_EXTRACTED_BYTES`], bounding total uncompressed bytes during verification.
pub const MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = MAX_TOTAL_EXTRACTED_BYTES;

/// Maximum compressed `.tar.gz` archive file size accepted for verification (256 MiB).
pub const MAX_ARCHIVE_COMPRESSED_BYTES: u64 = MAX_TOTAL_EXTRACTED_BYTES;

const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PENTA_YAML_BYTES: u64 = 1024 * 1024;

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

#[derive(Debug, Clone, Copy)]
struct ExtractionLimits {
    max_entries: usize,
    max_single_file_bytes: u64,
    max_total_bytes: u64,
    max_compressed_bytes: u64,
}

impl Default for ExtractionLimits {
    fn default() -> Self {
        Self {
            max_entries: MAX_ARCHIVE_ENTRIES,
            max_single_file_bytes: MAX_SINGLE_FILE_BYTES,
            max_total_bytes: MAX_TOTAL_EXTRACTED_BYTES,
            max_compressed_bytes: MAX_ARCHIVE_COMPRESSED_BYTES,
        }
    }
}

/// Export workspace files (`workspace.sqlite`, legacy `workspace.db`, `notes.md`, `penta.yaml`,
/// and `blobs/`) into a deterministic, portable `.tar.gz` archive containing a BLAKE3
/// `manifest.json`.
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

    for name in ["workspace.sqlite", "workspace.db", "notes.md", "penta.yaml"] {
        let full = workspace_dir.join(name);
        if is_regular_non_symlink_file(&full) {
            let packed =
                if matches!(name, "workspace.sqlite" | "workspace.db") && is_sqlite_file(&full) {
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
    // closed. Only a complete archive is renamed over `output_tar_gz`; a failed export removes the
    // temp file and leaves any previous archive at that path untouched (ARTEX `archivestore`
    // `Download`: exclusive 0600 create, removed on error).
    let mut tmp_os = output_tar_gz.as_os_str().to_os_string();
    tmp_os.push(format!(".partial-{}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);
    let _ = fs::remove_file(&tmp_path);
    let written = create_private_file(&tmp_path).and_then(|out_file| {
        let encoder = GzBuilder::new()
            .mtime(0)
            .operating_system(255)
            .write(out_file, Compression::default());
        let mut builder = tar::Builder::new(encoder);
        append_bytes(&mut builder, "manifest.json", &manifest_bytes)?;
        for (rel, (disk_path, expected_size)) in &entries {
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
        fs::rename(&tmp_path, output_tar_gz)?;
        Ok(())
    });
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
    })
}

/// Verify a workspace `.tar.gz` archive via [`verify_workspace_archive`], hash the archive file
/// with BLAKE3, and return an [`ArchiveIntegrityReceipt`] ready for Ed25519 signing.
pub fn compute_archive_integrity_receipt(
    archive_path: &Path,
    key_id: &str,
    signed_at_ms: i64,
) -> Result<ArchiveIntegrityReceipt, ArchiveError> {
    let verified = verify_workspace_archive_internal(archive_path, ExtractionLimits::default())?;
    let (_archive_bytes, archive_blake3) = hash_file_streaming(archive_path)?;
    Ok(ArchiveIntegrityReceipt {
        archive_blake3,
        manifest_blake3: verified.manifest_blake3,
        file_count: verified.report.file_count,
        total_bytes: verified.report.total_bytes,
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

/// The blob hashes the database at `db` needs, read without changing it.
fn referenced_blobs(db: &Path, blobs: &BlobStore) -> Result<HashSet<String>, ArchiveError> {
    let conn = rusqlite::Connection::open_with_flags(
        db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| io::Error::other(format!("cannot read {}: {e}", db.display())))?;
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

/// Non-destructively verify a `.tar.gz` workspace archive strictly in memory without creating
/// or modifying any files or directories on disk.
///
/// Enforces the exact same security guards as [`restore_workspace_archive`]: compressed and
/// decompressed bomb limits, entry count and per-file byte limits, path traversal/backslash/
/// absolute-path rejection, symlink/hardlink/device/FIFO rejection, duplicate entry rejection,
/// `manifest.json` schema validation, per-file BLAKE3 digest verification, and strict rejection
/// of both missing declared files and unexpected unlisted files.
pub fn verify_workspace_archive(
    archive_path: &Path,
) -> Result<ArchiveVerificationReport, ArchiveError> {
    verify_workspace_archive_with_limits(archive_path, ExtractionLimits::default())
}

struct VerifiedArchiveInternal {
    report: ArchiveVerificationReport,
    manifest_blake3: String,
}

fn verify_workspace_archive_with_limits(
    archive_path: &Path,
    limits: ExtractionLimits,
) -> Result<ArchiveVerificationReport, ArchiveError> {
    verify_workspace_archive_internal(archive_path, limits).map(|verified| verified.report)
}

fn verify_workspace_archive_internal(
    archive_path: &Path,
    limits: ExtractionLimits,
) -> Result<VerifiedArchiveInternal, ArchiveError> {
    let file = File::open(archive_path)?;
    let compressed_len = file.metadata()?.len();
    if compressed_len > limits.max_compressed_bytes {
        return Err(ArchiveError::SizeLimitExceeded {
            detail: format!(
                "compressed archive size {compressed_len} exceeds limit {}",
                limits.max_compressed_bytes
            ),
        });
    }

    let stream_limit = limits
        .max_total_bytes
        .saturating_add(
            u64::try_from(limits.max_entries)
                .unwrap_or(u64::MAX)
                .saturating_mul(2048),
        )
        .saturating_add(64 * 1024);
    let stream_exceeded = Arc::new(AtomicBool::new(false));
    let dec = BoundedStreamReader::new(
        GzDecoder::new(file),
        stream_limit,
        Arc::clone(&stream_exceeded),
    );
    let mut archive = tar::Archive::new(dec);

    let mut manifest_raw: Option<Vec<u8>> = None;
    let mut manifest_digest: Option<String> = None;
    let mut penta_yaml_raw: Option<Vec<u8>> = None;
    let mut actual_files: BTreeMap<String, (String, u64)> = BTreeMap::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut entry_count: usize = 0;
    let mut total_uncompressed_bytes: u64 = 0;

    let entries = archive
        .entries()
        .map_err(|err| map_stream_io_error(err, &stream_exceeded, limits.max_total_bytes))?;

    for entry_res in entries {
        entry_count = entry_count.saturating_add(1);
        if entry_count > limits.max_entries {
            return Err(ArchiveError::SizeLimitExceeded {
                detail: format!(
                    "archive exceeds maximum entry count ({})",
                    limits.max_entries
                ),
            });
        }

        let mut entry = entry_res
            .map_err(|err| map_stream_io_error(err, &stream_exceeded, limits.max_total_bytes))?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry
            .path()
            .map_err(|err| map_stream_io_error(err, &stream_exceeded, limits.max_total_bytes))?
            .into_owned();

        if entry_type.is_dir() {
            let norm = validate_archive_rel_path(&raw_path, true)?;
            if !seen_paths.insert(norm.clone()) {
                return Err(ArchiveError::DuplicateEntry(norm));
            }
            continue;
        }

        if !entry_type.is_file() {
            return Err(ArchiveError::UnsupportedEntryType {
                path: raw_path.display().to_string(),
                entry_type: format!("{entry_type:?}"),
            });
        }

        let rel_str = validate_archive_rel_path(&raw_path, false)?;
        if !seen_paths.insert(rel_str.clone()) {
            return Err(ArchiveError::DuplicateEntry(rel_str));
        }

        let declared_size = entry.size();
        if declared_size > limits.max_single_file_bytes {
            return Err(ArchiveError::SizeLimitExceeded {
                detail: format!(
                    "entry '{rel_str}' declared size {declared_size} exceeds limit {}",
                    limits.max_single_file_bytes
                ),
            });
        }

        let remaining_total = limits
            .max_total_bytes
            .saturating_sub(total_uncompressed_bytes);
        if declared_size > remaining_total {
            return Err(ArchiveError::SizeLimitExceeded {
                detail: format!(
                    "entry '{rel_str}' declared size {declared_size} exceeds remaining archive limit {remaining_total}"
                ),
            });
        }

        let capture_cap = if rel_str == "manifest.json" {
            Some(MAX_MANIFEST_BYTES.min(limits.max_single_file_bytes))
        } else if rel_str == "penta.yaml" {
            Some(MAX_PENTA_YAML_BYTES.min(limits.max_single_file_bytes))
        } else {
            None
        };

        let (digest, byte_len, captured) = stream_hash_entry_bounded(
            &mut entry,
            limits.max_single_file_bytes,
            remaining_total,
            capture_cap,
            &rel_str,
            &stream_exceeded,
            limits.max_total_bytes,
        )?;

        total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(byte_len);
        if total_uncompressed_bytes > limits.max_total_bytes {
            return Err(ArchiveError::SizeLimitExceeded {
                detail: format!(
                    "cumulative decompressed bytes exceed limit {}",
                    limits.max_total_bytes
                ),
            });
        }

        if rel_str == "manifest.json" {
            manifest_raw = captured;
            manifest_digest = Some(digest);
        } else {
            if rel_str == "penta.yaml" {
                penta_yaml_raw = captured;
            }
            actual_files.insert(rel_str, (digest, byte_len));
        }
    }

    // Drain any remaining gzip stream bytes (bounded) so GzDecoder validates the CRC32/ISIZE
    // trailer and catches trailing multi-member gzip bombs after tar EOF.
    let mut trailing = archive.into_inner();
    let mut drain_buf = [0_u8; 8 * 1024];
    loop {
        let n = trailing
            .read(&mut drain_buf)
            .map_err(|err| map_stream_io_error(err, &stream_exceeded, limits.max_total_bytes))?;
        if n == 0 {
            break;
        }
    }

    let manifest_bytes = manifest_raw.ok_or(ArchiveError::MissingManifest)?;
    let manifest_blake3 = manifest_digest.ok_or(ArchiveError::MissingManifest)?;
    let manifest: ArchiveManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.schema != EXPECTED_ARCHIVE_SCHEMA {
        return Err(ArchiveError::UnsupportedSchema(manifest.schema));
    }

    // Reject any archived file not declared in manifest.json.
    for rel in actual_files.keys() {
        if !manifest.file_digests.contains_key(rel) {
            return Err(ArchiveError::UnlistedEntry(rel.clone()));
        }
    }

    let mut verified_files = Vec::with_capacity(manifest.file_digests.len());
    let mut verified_bytes: u64 = 0;

    for (rel, expected_hash) in &manifest.file_digests {
        validate_archive_rel_path(Path::new(rel), false)?;
        let Some((actual_hash, byte_len)) = actual_files.get(rel) else {
            return Err(ArchiveError::MissingEntry(rel.clone()));
        };
        if actual_hash != expected_hash {
            return Err(ArchiveError::ChecksumMismatch { path: rel.clone() });
        }
        verified_bytes = verified_bytes.saturating_add(*byte_len);
        verified_files.push(rel.clone());
    }

    let workspace_name = if manifest.file_digests.contains_key("penta.yaml") {
        penta_yaml_raw
            .as_deref()
            .and_then(extract_workspace_name_from_yaml)
    } else {
        None
    };

    Ok(VerifiedArchiveInternal {
        report: ArchiveVerificationReport {
            valid: true,
            file_count: verified_files.len(),
            total_bytes: verified_bytes,
            verified_files,
            workspace_name,
            created_at_ms: Some(manifest.created_at_ms),
            archive_format_version: Some(manifest.schema),
        },
        manifest_blake3,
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
    read_bytes: u64,
    max_bytes: u64,
    exceeded: Arc<AtomicBool>,
}

impl<R> BoundedStreamReader<R> {
    fn new(inner: R, max_bytes: u64, exceeded: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            read_bytes: 0,
            max_bytes,
            exceeded,
        }
    }
}

impl<R: Read> Read for BoundedStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read_bytes = self
            .read_bytes
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if self.read_bytes > self.max_bytes {
            self.exceeded.store(true, Ordering::Relaxed);
            return Err(io::Error::other("decompressed stream limit exceeded"));
        }
        Ok(n)
    }
}

fn map_stream_io_error(err: io::Error, exceeded: &AtomicBool, max_total: u64) -> ArchiveError {
    if exceeded.load(Ordering::Relaxed) {
        ArchiveError::SizeLimitExceeded {
            detail: format!("decompressed archive stream exceeds limit ({max_total} bytes)"),
        }
    } else {
        ArchiveError::Io(err)
    }
}

fn stream_hash_entry_bounded(
    entry: &mut impl Read,
    max_single_file_bytes: u64,
    remaining_total_bytes: u64,
    capture_cap: Option<u64>,
    path: &str,
    stream_exceeded: &AtomicBool,
    max_total_bytes: u64,
) -> Result<(String, u64, Option<Vec<u8>>), ArchiveError> {
    let cap = max_single_file_bytes.min(remaining_total_bytes);
    let mut limited = entry.take(cap.saturating_add(1));
    let mut hasher = blake3::Hasher::new();
    let mut captured = capture_cap.map(|_| Vec::new());
    let mut total = 0_u64;
    let mut chunk = [0_u8; 16 * 1024];

    loop {
        let n = limited
            .read(&mut chunk)
            .map_err(|err| map_stream_io_error(err, stream_exceeded, max_total_bytes))?;
        if n == 0 {
            break;
        }
        let slice = &chunk[..n];
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > cap {
            return Err(ArchiveError::SizeLimitExceeded {
                detail: format!("entry '{path}' exceeds verification size limit ({cap} bytes)"),
            });
        }
        hasher.update(slice);
        if let (Some(buf), Some(max_cap)) = (captured.as_mut(), capture_cap) {
            if total > max_cap {
                return Err(ArchiveError::SizeLimitExceeded {
                    detail: format!(
                        "metadata entry '{path}' exceeds maximum size ({max_cap} bytes)"
                    ),
                });
            }
            buf.extend_from_slice(slice);
        }
    }

    Ok((hasher.finalize().to_hex().to_string(), total, captured))
}

/// Safely verify and restore a `.tar.gz` workspace archive into `target_dir`,
/// blocking path traversal, absolute paths, symlinks, hardlinks, duplicate entries,
/// archive bombs, unknown schemas, and tampered file digests.
pub fn restore_workspace_archive(
    archive_path: &Path,
    target_dir: &Path,
) -> Result<ArchiveSummary, ArchiveError> {
    restore_workspace_archive_with_limits(archive_path, target_dir, ExtractionLimits::default())
}

fn restore_workspace_archive_with_limits(
    archive_path: &Path,
    target_dir: &Path,
    limits: ExtractionLimits,
) -> Result<ArchiveSummary, ArchiveError> {
    let file = File::open(archive_path)?;
    let dec = GzDecoder::new(file);
    let mut archive = tar::Archive::new(dec);

    let mut extracted: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut entry_count: usize = 0;
    let mut total_extracted_bytes: u64 = 0;

    for entry_res in archive.entries()? {
        entry_count = entry_count.saturating_add(1);
        if entry_count > limits.max_entries {
            return Err(ArchiveError::SizeLimitExceeded {
                detail: format!(
                    "archive exceeds maximum entry count ({})",
                    limits.max_entries
                ),
            });
        }

        let mut entry = entry_res?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry.path()?.into_owned();

        if entry_type.is_dir() {
            let norm = validate_archive_rel_path(&raw_path, true)?;
            if !seen_paths.insert(norm.clone()) {
                return Err(ArchiveError::DuplicateEntry(norm));
            }
            continue;
        }

        if !entry_type.is_file() {
            return Err(ArchiveError::UnsupportedEntryType {
                path: raw_path.display().to_string(),
                entry_type: format!("{entry_type:?}"),
            });
        }

        let rel_str = validate_archive_rel_path(&raw_path, false)?;
        if !seen_paths.insert(rel_str.clone()) {
            return Err(ArchiveError::DuplicateEntry(rel_str));
        }

        let declared_size = entry.size();
        if declared_size > limits.max_single_file_bytes {
            return Err(ArchiveError::SizeLimitExceeded {
                detail: format!(
                    "entry '{rel_str}' declared size {declared_size} exceeds limit {}",
                    limits.max_single_file_bytes
                ),
            });
        }

        let remaining_total = limits.max_total_bytes.saturating_sub(total_extracted_bytes);
        let buf = read_entry_bounded(
            &mut entry,
            limits.max_single_file_bytes,
            remaining_total,
            &rel_str,
        )?;
        let buf_len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        total_extracted_bytes = total_extracted_bytes.saturating_add(buf_len);
        if total_extracted_bytes > limits.max_total_bytes {
            return Err(ArchiveError::SizeLimitExceeded {
                detail: format!(
                    "cumulative extracted bytes exceed limit {}",
                    limits.max_total_bytes
                ),
            });
        }

        extracted.insert(rel_str, buf);
    }

    let manifest_raw = extracted
        .remove("manifest.json")
        .ok_or(ArchiveError::MissingManifest)?;
    let manifest: ArchiveManifest = serde_json::from_slice(&manifest_raw)?;

    if manifest.schema != EXPECTED_ARCHIVE_SCHEMA {
        return Err(ArchiveError::UnsupportedSchema(manifest.schema));
    }

    for (rel, expected_hash) in &manifest.file_digests {
        validate_archive_rel_path(Path::new(rel), false)?;
        let Some(data) = extracted.get(rel) else {
            return Err(ArchiveError::ChecksumMismatch { path: rel.clone() });
        };
        let actual = blake3::hash(data).to_hex().to_string();
        if &actual != expected_hash {
            return Err(ArchiveError::ChecksumMismatch { path: rel.clone() });
        }
    }

    ensure_safe_target_root(target_dir)?;

    for rel in manifest.file_digests.keys() {
        let Some(data) = extracted.get(rel) else {
            return Err(ArchiveError::ChecksumMismatch { path: rel.clone() });
        };
        let dest = prepare_safe_destination(target_dir, rel)?;
        fs::write(&dest, data)?;
    }

    let (total_bytes, archive_blake3) = hash_file_streaming(archive_path)?;
    Ok(ArchiveSummary {
        archive_path: archive_path.display().to_string(),
        file_count: manifest.file_digests.len(),
        total_bytes,
        archive_blake3,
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

fn read_entry_bounded(
    entry: &mut impl Read,
    max_single_file_bytes: u64,
    remaining_total_bytes: u64,
    path: &str,
) -> Result<Vec<u8>, ArchiveError> {
    let cap = max_single_file_bytes.min(remaining_total_bytes);
    let mut limited = entry.take(cap.saturating_add(1));
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 16 * 1024];
    loop {
        let n = limited.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > cap {
            return Err(ArchiveError::SizeLimitExceeded {
                detail: format!("entry '{path}' exceeds extraction size limit ({cap} bytes)"),
            });
        }
    }
    Ok(buf)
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

fn append_bytes<W: std::io::Write>(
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

fn append_file_streaming<W: std::io::Write>(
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

    #[test]
    fn exports_and_restores_workspace_archive_with_blake3_verification()
    -> Result<(), Box<dyn std::error::Error>> {
        let src = unique_tmp("src");
        let dst = unique_tmp("dst");
        let tar_path = unique_tmp("valid.tar.gz");

        fs::create_dir_all(src.join("blobs/ab"))?;
        fs::write(src.join("notes.md"), b"# Engagement Notes\n")?;
        fs::write(src.join("blobs/ab/deadbeef"), b"blob-payload")?;

        let exported = export_workspace_archive(&src, &tar_path, 1234)?;
        assert_eq!(exported.file_count, 2);

        let restored = restore_workspace_archive(&tar_path, &dst)?;
        assert_eq!(restored.file_count, 2);
        assert_eq!(
            fs::read_to_string(dst.join("notes.md"))?,
            "# Engagement Notes\n"
        );

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
        let _ = fs::remove_file(&tar_path);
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

    #[test]
    fn enforces_bounded_extraction_limits_entries_single_file_and_total()
    -> Result<(), Box<dyn std::error::Error>> {
        let tar_path = unique_tmp("limits.tar.gz");
        let dst = unique_tmp("limits-dst");
        let d1 = vec![b'A'; 64];
        let d2 = vec![b'B'; 64];
        let manifest = ArchiveManifest {
            schema: EXPECTED_ARCHIVE_SCHEMA.to_string(),
            created_at_ms: 1,
            file_digests: BTreeMap::from([
                ("a.txt".to_string(), blake3::hash(&d1).to_hex().to_string()),
                ("b.txt".to_string(), blake3::hash(&d2).to_hex().to_string()),
            ]),
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        write_raw_tar_gz(&tar_path, |b| {
            append_bytes(b, "manifest.json", &manifest_bytes)?;
            append_bytes(b, "a.txt", &d1)?;
            append_bytes(b, "b.txt", &d2)?;
            Ok(())
        })?;

        // Entry count exceeded
        assert!(matches!(
            restore_workspace_archive_with_limits(
                &tar_path,
                &dst,
                ExtractionLimits {
                    max_entries: 2,
                    max_single_file_bytes: 1024,
                    max_total_bytes: 4096,
                    max_compressed_bytes: MAX_ARCHIVE_COMPRESSED_BYTES,
                }
            ),
            Err(ArchiveError::SizeLimitExceeded { .. })
        ));

        // Single-file byte limit exceeded
        assert!(matches!(
            restore_workspace_archive_with_limits(
                &tar_path,
                &dst,
                ExtractionLimits {
                    max_entries: 10,
                    max_single_file_bytes: 32,
                    max_total_bytes: 4096,
                    max_compressed_bytes: MAX_ARCHIVE_COMPRESSED_BYTES,
                }
            ),
            Err(ArchiveError::SizeLimitExceeded { .. })
        ));

        // Total cumulative byte limit exceeded
        assert!(matches!(
            restore_workspace_archive_with_limits(
                &tar_path,
                &dst,
                ExtractionLimits {
                    max_entries: 10,
                    max_single_file_bytes: 1024,
                    max_total_bytes: 100,
                    max_compressed_bytes: MAX_ARCHIVE_COMPRESSED_BYTES,
                }
            ),
            Err(ArchiveError::SizeLimitExceeded { .. })
        ));

        let _ = fs::remove_file(&tar_path);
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

    #[test]
    fn export_handles_relative_bare_filename_parent() -> Result<(), Box<dyn std::error::Error>> {
        // Verify parent guard directly: Path::new("backup.tar.gz").parent() is Some("")
        let bare = Path::new("backup.tar.gz");
        let parent = bare.parent();
        assert!(parent.is_some_and(|p| p.as_os_str().is_empty()));
        Ok(())
    }

    #[test]
    fn verify_enforces_compressed_entry_single_file_and_total_limits()
    -> Result<(), Box<dyn std::error::Error>> {
        let tar_path = unique_tmp("verify-limits.tar.gz");
        let d1 = vec![b'A'; 64];
        let d2 = vec![b'B'; 64];
        let manifest = ArchiveManifest {
            schema: EXPECTED_ARCHIVE_SCHEMA.to_string(),
            created_at_ms: 42,
            file_digests: BTreeMap::from([
                ("a.txt".to_string(), blake3::hash(&d1).to_hex().to_string()),
                ("b.txt".to_string(), blake3::hash(&d2).to_hex().to_string()),
            ]),
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        write_raw_tar_gz(&tar_path, |b| {
            append_bytes(b, "manifest.json", &manifest_bytes)?;
            append_bytes(b, "a.txt", &d1)?;
            append_bytes(b, "b.txt", &d2)?;
            Ok(())
        })?;

        // Compressed file size limit exceeded
        assert!(matches!(
            verify_workspace_archive_with_limits(
                &tar_path,
                ExtractionLimits {
                    max_entries: 10,
                    max_single_file_bytes: 1024,
                    max_total_bytes: 4096,
                    max_compressed_bytes: 16,
                }
            ),
            Err(ArchiveError::SizeLimitExceeded { .. })
        ));

        // Entry count limit exceeded
        assert!(matches!(
            verify_workspace_archive_with_limits(
                &tar_path,
                ExtractionLimits {
                    max_entries: 2,
                    max_single_file_bytes: 1024,
                    max_total_bytes: 4096,
                    max_compressed_bytes: MAX_ARCHIVE_COMPRESSED_BYTES,
                }
            ),
            Err(ArchiveError::SizeLimitExceeded { .. })
        ));

        // Single-file limit exceeded
        assert!(matches!(
            verify_workspace_archive_with_limits(
                &tar_path,
                ExtractionLimits {
                    max_entries: 10,
                    max_single_file_bytes: 32,
                    max_total_bytes: 4096,
                    max_compressed_bytes: MAX_ARCHIVE_COMPRESSED_BYTES,
                }
            ),
            Err(ArchiveError::SizeLimitExceeded { .. })
        ));

        // Cumulative total limit exceeded
        assert!(matches!(
            verify_workspace_archive_with_limits(
                &tar_path,
                ExtractionLimits {
                    max_entries: 10,
                    max_single_file_bytes: 1024,
                    max_total_bytes: 100,
                    max_compressed_bytes: MAX_ARCHIVE_COMPRESSED_BYTES,
                }
            ),
            Err(ArchiveError::SizeLimitExceeded { .. })
        ));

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
