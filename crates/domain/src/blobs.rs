//! Content-addressed BLAKE3 blob storage for raw HTTP bodies and tool outputs.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, SystemTime};

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::workspace::{WorkspaceLayout, load_manifest};

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Orders writing a blob and storing the row that names it against deleting rows and their
/// blobs: writers share it, a deletion holds it alone from its transaction to its last removal.
static REFERENCE_GATE: RwLock<()> = RwLock::new(());

/// Held from [`BlobStore::put`] until the row naming the blob is stored, so no deletion can
/// decide the blob is unreferenced and remove it in between.
#[must_use = "the pin protects the blob only while it is held"]
#[derive(Debug)]
pub struct BlobPin {
    _held: RwLockReadGuard<'static, ()>,
}

/// Pin blobs about to be written and referenced (see [`BlobPin`]).
pub fn pin() -> BlobPin {
    BlobPin {
        _held: REFERENCE_GATE
            .read()
            .unwrap_or_else(PoisonError::into_inner),
    }
}

/// How long before a deletion a blob still counts as just written, and stays. Every writer,
/// pinned or not and in any process, stores the row naming a blob within this long of its
/// [`BlobStore::put`] (which always marks the file as written now), so a deletion that found
/// the blob unreferenced never removes a body a row is about to name. File systems that keep
/// times in whole or even seconds stay well inside it.
pub const BLOB_REMOVAL_GRACE: Duration = Duration::from_secs(60);

/// Held alone by a deletion while it reads which blobs rows reference: pinned writers have
/// stored their rows before it, or write after it (and so within [`BLOB_REMOVAL_GRACE`]).
/// [`RemovalGate::release`] gives the [`RemovalCutoff`] the removals then run with, without
/// the gate, so capture never waits on file removals.
#[derive(Debug)]
pub struct RemovalGate {
    _held: RwLockWriteGuard<'static, ()>,
    taken: SystemTime,
}

impl RemovalGate {
    /// Let writers in again; blobs written within [`BLOB_REMOVAL_GRACE`] before the gate was
    /// taken, or any time since, stay.
    #[must_use]
    pub fn release(self) -> RemovalCutoff {
        RemovalCutoff {
            fresh_from: self
                .taken
                .checked_sub(BLOB_REMOVAL_GRACE)
                .unwrap_or(SystemTime::UNIX_EPOCH),
        }
    }
}

/// Wait for pinned writers to finish and keep new ones out until the gate is released.
pub fn removal_gate() -> RemovalGate {
    let held = REFERENCE_GATE
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    RemovalGate {
        _held: held,
        taken: SystemTime::now(),
    }
}

/// Which blobs a deletion may remove: only those last written before `fresh_from`.
#[derive(Debug, Clone, Copy)]
pub struct RemovalCutoff {
    fresh_from: SystemTime,
}

impl RemovalCutoff {
    /// A file written at or after the cutoff, or whose time cannot be read, may be about to
    /// be named by a row. A time further in the future than the grace (a clock step, a file
    /// copied from a machine whose clock ran ahead) proves nothing and counts as stale.
    fn is_fresh(self, meta: &fs::Metadata) -> bool {
        meta.modified().map_or(true, |at| {
            at >= self.fresh_from && at <= SystemTime::now() + BLOB_REMOVAL_GRACE
        })
    }
}

/// What [`BlobStore::remove`] did with a blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobRemoval {
    Removed,
    /// Written within [`BLOB_REMOVAL_GRACE`] of the deletion, so left on disk; the next
    /// storage clean-up removes it if nothing names it by then.
    KeptFresh,
    /// No regular file by that hash (gone already, or a symlink, which is left alone).
    Absent,
}

/// Mark the regular file at `target` as written now, without following a symlink there.
/// `false` when it is not a file this process may touch (missing, a link, a foreign owner,
/// read-only media): the caller then writes a fresh copy in its place.
fn refresh(target: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(target) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    let Ok(file) = fs::File::open(target) else {
        return false;
    };
    // The path may have been swapped for a link between the two looks.
    if !file
        .metadata()
        .is_ok_and(|opened| same_file(&meta, &opened))
    {
        return false;
    }
    file.set_modified(SystemTime::now()).is_ok()
}

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    b.file_type().is_file() && a.len() == b.len()
}

fn is_regular_file(path: &Path) -> bool {
    regular_file_len(path).is_some()
}

/// The bytes the regular file at `path` takes; `None` when there is no such file.
fn regular_file_len(path: &Path) -> Option<u64> {
    fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.file_type().is_file())
        .map(|m| m.len())
}

/// Hand what was written to `file` to the disk, so that after a crash its name cannot stand
/// for an empty or short file. On a Mac this stops short of emptying the disk's own cache,
/// which takes milliseconds for each body captured.
fn sync(file: &fs::File) -> io::Result<()> {
    #[cfg(unix)]
    {
        rustix::fs::fsync(file).map_err(io::Error::from)
    }
    #[cfg(not(unix))]
    {
        file.sync_all()
    }
}

/// The name a blob is moved to while its removal decides: `<hash>.del.<pid>.<seq>`.
fn tombstone_for(target: &Path, hash: &str) -> Option<PathBuf> {
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    Some(target.parent()?.join(format!("{hash}.del.{pid}.{seq}")))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobGcReport {
    pub files_removed: usize,
    pub bytes_freed: u64,
    pub files_retained: usize,
    pub bytes_retained: u64,
}

/// The largest body Penta takes in: a request or response it sends, captures or imports. The
/// blob store takes that much, so an accepted body can be stored.
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// What a packed body's file starts with; its kind, the body's own length (little endian) and
/// what holds the body follow.
const PACKED_MARK: [u8; 7] = *b"\0pentaz";
const PACKED_HEADER: usize = PACKED_MARK.len() + 1 + size_of::<u64>();
/// The kinds: the body as it is, and its deflate stream.
const AS_IT_IS: u8 = 0;
const DEFLATED: u8 = 1;

/// A smaller body takes one disk block either way.
const PACK_FROM_BYTES: usize = 4096;

/// How much of a body is compressed to see whether the rest is worth it: a video or an archive
/// is stored on the thread that answers a request, and stops here.
const PACK_TRIAL_BYTES: usize = 64 * 1024;

fn packed_header(kind: u8, body: usize, room: usize) -> Option<Vec<u8>> {
    let mut file = Vec::with_capacity(PACKED_HEADER + room);
    file.extend_from_slice(&PACKED_MARK);
    file.push(kind);
    file.extend_from_slice(&u64::try_from(body).ok()?.to_le_bytes());
    Some(file)
}

/// The file for `data` when it is not the body itself: smaller, or, for a body that starts with
/// the mark and does not shrink, just a header longer. So a file that starts with the mark says
/// its body's length, and no file is longer than a body may be and a header.
fn pack(data: &[u8]) -> Option<Vec<u8>> {
    deflated(data).or_else(|| {
        if !data.starts_with(&PACKED_MARK) {
            return None;
        }
        let mut file = packed_header(AS_IT_IS, data.len(), data.len())?;
        file.extend_from_slice(data);
        Some(file)
    })
}

/// The compressed file for `data` when it is long enough, and its start and the whole of it each
/// shrink by a tenth or more.
fn deflated(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < PACK_FROM_BYTES {
        return None;
    }
    let shrinks = |file: &[u8], of: usize| file.len() <= of - of / 10;
    let file = packed_header(DEFLATED, data.len(), data.len() / 4)?;
    let mut encoder = DeflateEncoder::new(file, Compression::fast());
    let (start, rest) = data.split_at(data.len().min(PACK_TRIAL_BYTES));
    encoder.write_all(start).ok()?;
    if !rest.is_empty() {
        encoder.flush().ok()?;
        if !shrinks(encoder.get_ref(), start.len()) {
            return None;
        }
        encoder.write_all(rest).ok()?;
    }
    let file = encoder.finish().ok()?;
    shrinks(&file, data.len()).then_some(file)
}

/// The kind of a packed file and how long its body is, from the start of the file; `None` for a
/// file that is the body itself.
fn packed(file: &[u8]) -> Option<(u8, u64)> {
    let (kind, rest) = file.strip_prefix(&PACKED_MARK)?.split_first()?;
    let len = rest.first_chunk()?;
    matches!(*kind, AS_IT_IS | DEFLATED).then(|| (*kind, u64::from_le_bytes(*len)))
}

/// How long the body in the regular file at `path`, which takes `on_disk` bytes, is.
fn body_len(path: &Path, on_disk: u64) -> io::Result<u64> {
    let mut start = Vec::with_capacity(PACKED_HEADER);
    fs::File::open(path)?
        .take(PACKED_HEADER as u64)
        .read_to_end(&mut start)?;
    Ok(packed(&start).map_or(on_disk, |(_, len)| len))
}

/// What the bodies of a store take and hold.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlobUsage {
    /// Bytes on disk.
    pub on_disk: u64,
    /// Bytes of the bodies themselves.
    pub held: u64,
}

#[derive(Debug, Error)]
pub enum BlobError {
    #[error("blob size {size} exceeds configured limit {limit}")]
    TooLarge { size: usize, limit: usize },
    #[error("invalid blob hash '{0}'")]
    InvalidHash(String),
    #[error("blob integrity mismatch for '{hash}'")]
    IntegrityMismatch { hash: String },
    #[error(
        "blob store is full: {size} more bytes would pass the workspace limit of {limit} \
         (storage.max_blob_bytes in penta.yaml); delete traffic or raise the limit"
    )]
    StoreFull { size: usize, limit: u64 },
    #[error("blob I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Content-addressed blob store backed by `<workspace>/blobs/<prefix>/<blake3-hex>`.
///
/// A file is the body itself or, when that saves room, the body compressed (see [`pack`]).
/// The name is the hash of the body in both cases, which also tells them apart.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
    max_bytes: usize,
    quota: Option<Arc<Quota>>,
    /// The files known to hold their body, by hash, and the bytes each takes on disk. Shared by
    /// every clone of a store.
    whole: Arc<Mutex<HashMap<String, u64>>>,
}

/// Most files [`BlobStore`] remembers as whole; past it, it starts again.
const MAX_WHOLE: usize = 65_536;

/// The bound on the bytes all blobs take, shared by every clone of a store.
#[derive(Debug)]
struct Quota {
    limit: u64,
    /// What the blobs take, as this process knows it: counted from disk on the first write and
    /// again before a body is refused.
    used: Mutex<Option<u64>>,
}

impl BlobStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, BlobError> {
        let store = Self::at(root);
        fs::create_dir_all(&store.root)?;
        Ok(store)
    }

    /// The store in `root`, which need not exist, for reading.
    pub(crate) fn at(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
            max_bytes: MAX_BODY_BYTES,
            quota: None,
            whole: Arc::default(),
        }
    }

    /// Whether the file at `target` holds the body `hash`. A crash or a failing disk can leave
    /// a short or changed one, and a body stored again is the chance to mend it: the file is
    /// read once, and from then on its length tells.
    fn is_whole(&self, hash: &str, target: &Path) -> bool {
        let Some(on_disk) = regular_file_len(target) else {
            return false;
        };
        let known = self
            .whole
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(hash)
            .copied();
        if known == Some(on_disk) {
            return true;
        }
        if self.get(hash).is_err() {
            return false;
        }
        self.remember_whole(hash, on_disk);
        true
    }

    fn remember_whole(&self, hash: &str, on_disk: u64) {
        let mut whole = self.whole.lock().unwrap_or_else(PoisonError::into_inner);
        if whole.len() >= MAX_WHOLE {
            whole.clear();
        }
        whole.insert(hash.to_string(), on_disk);
    }

    /// The blob store of the workspace, bounded as its `penta.yaml` says
    /// (`storage.max_blob_bytes`).
    pub fn for_workspace(layout: &WorkspaceLayout) -> Result<Self, BlobError> {
        let store = Self::open(&layout.blobs_dir)?;
        match load_manifest(layout) {
            Ok(manifest) => Ok(match manifest.storage.max_blob_bytes {
                Some(limit) => store.with_quota(limit),
                None => store,
            }),
            // A legacy desktop workspace has no manifest.
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(store),
            Err(err) => Err(err.into()),
        }
    }

    /// Refuse new blobs once all of them would take more than `limit` bytes.
    #[must_use]
    pub fn with_quota(mut self, limit: u64) -> Self {
        self.quota = Some(Arc::new(Quota {
            limit,
            used: Mutex::new(None),
        }));
        self
    }

    /// Give back `size` bytes of the quota.
    fn release(&self, size: u64) {
        if let Some(quota) = &self.quota {
            let mut used = quota.used.lock().unwrap_or_else(PoisonError::into_inner);
            *used = used.map(|now| now.saturating_sub(size));
        }
    }

    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Store raw bytes and return the lowercase hex BLAKE3 digest.
    ///
    /// `pin` (from [`pin`]) must stay held until the row naming the blob is stored: a deletion
    /// in this process waits for it, however long the writer then waits on the store. Writers
    /// in other processes are covered by [`BLOB_REMOVAL_GRACE`] alone.
    pub fn put(&self, data: &[u8], _pin: &BlobPin) -> Result<String, BlobError> {
        if data.len() > self.max_bytes {
            return Err(BlobError::TooLarge {
                size: data.len(),
                limit: self.max_bytes,
            });
        }
        let hash = blake3::hash(data).to_hex().to_string();
        let target = self.path_for_hash(&hash)?;
        // A deletion must see this blob as just written. The second look catches a removal
        // that moved the file aside before the refresh: the body is then written again.
        if refresh(&target) && self.is_whole(&hash, &target) {
            return Ok(hash);
        }
        let parent = target.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "blob target path missing parent directory",
            )
        })?;
        let packed = pack(data);
        let data = packed.as_deref().unwrap_or(data);
        let Some(quota) = &self.quota else {
            self.write_new(data, parent, &hash, &target)?;
            return Ok(hash);
        };
        // New bodies are admitted and written one at a time, so each stored file is counted
        // once however many writers bring it.
        let mut used = quota.used.lock().unwrap_or_else(PoisonError::into_inner);
        if refresh(&target) && self.is_whole(&hash, &target) {
            return Ok(hash);
        }
        let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
        // A damaged file makes room for the one that takes its place.
        let replaced = regular_file_len(&target).unwrap_or(0);
        let after = |now: u64| now.saturating_sub(replaced).saturating_add(size);
        let (mut now, counted) = match *used {
            Some(now) => (now, false),
            None => (bytes_on_disk(&self.root)?, true),
        };
        if after(now) > quota.limit {
            // Another process may have removed blobs since the count.
            if !counted {
                now = bytes_on_disk(&self.root)?;
            }
            if after(now) > quota.limit {
                *used = Some(now);
                return Err(BlobError::StoreFull {
                    size: data.len(),
                    limit: quota.limit,
                });
            }
        }
        self.write_new(data, parent, &hash, &target)?;
        *used = Some(after(now));
        Ok(hash)
    }

    /// Stage `data` beside `target` and move it into place.
    fn write_new(
        &self,
        data: &[u8],
        parent: &Path,
        hash: &str,
        target: &Path,
    ) -> Result<(), BlobError> {
        fs::create_dir_all(parent)?;

        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp = parent.join(format!("{hash}.tmp.{pid}.{seq}"));
        let written = fs::File::create(&tmp).and_then(|mut file| {
            file.write_all(data)?;
            sync(&file)
        });
        if let Err(err) = written {
            let _ = fs::remove_file(&tmp);
            return Err(BlobError::Io(err));
        }
        if let Err(err) = fs::rename(&tmp, target) {
            let _ = fs::remove_file(&tmp);
            if target.exists() {
                return Ok(());
            }
            return Err(BlobError::Io(err));
        }
        self.remember_whole(hash, u64::try_from(data.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    /// How long the body `hash` is, without reading it.
    pub fn size(&self, hash: &str) -> Result<u64, BlobError> {
        let path = self.path_for_hash(hash)?;
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_file() {
            return Ok(meta.len());
        }
        Ok(body_len(&path, meta.len())?)
    }

    /// What all bodies take on disk and hold. Opens every file: not for the UI thread.
    pub fn usage(&self) -> Result<BlobUsage, BlobError> {
        let mut usage = BlobUsage::default();
        each_file(&self.root, |path, on_disk| {
            // A file gone since the listing takes nothing.
            if let Ok(held) = body_len(path, on_disk) {
                usage.on_disk = usage.on_disk.saturating_add(on_disk);
                usage.held = usage.held.saturating_add(held);
            }
        })?;
        Ok(usage)
    }

    /// Read raw bytes by BLAKE3 digest and verify integrity on read.
    pub fn get(&self, hash: &str) -> Result<Vec<u8>, BlobError> {
        let target = self.path_for_hash(hash)?;
        if let Some(parent) = target.parent() {
            let parent_meta = fs::symlink_metadata(parent)?;
            if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
                return Err(BlobError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "blob prefix directory for '{hash}' must be a regular directory, not a symlink"
                    ),
                )));
            }
        }
        let meta = fs::symlink_metadata(&target)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(BlobError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("blob '{hash}' must be a regular file, not a symlink"),
            )));
        }
        let file = fs::File::open(&target)?;
        // One more than the longest file `pack` makes, so that a longer one is not taken for it.
        let read_limit = self.max_bytes.saturating_add(PACKED_HEADER + 1);
        let mut bytes = Vec::new();
        file.take(u64::try_from(read_limit).unwrap_or(u64::MAX))
            .read_to_end(&mut bytes)?;
        let too_large = |size| BlobError::TooLarge {
            size,
            limit: self.max_bytes,
        };
        let damaged = || BlobError::IntegrityMismatch {
            hash: hash.to_string(),
        };
        let is_body = |bytes: &[u8]| blake3::hash(bytes).to_hex().as_str() == hash;
        let Some((kind, len)) = packed(&bytes) else {
            return if bytes.len() > self.max_bytes {
                Err(too_large(bytes.len()))
            } else if is_body(&bytes) {
                Ok(bytes)
            } else {
                Err(damaged())
            };
        };
        // Stored as it is by a Penta that did not compress.
        if bytes.len() <= self.max_bytes && is_body(&bytes) {
            return Ok(bytes);
        }
        let size = usize::try_from(len).unwrap_or(usize::MAX);
        if size > self.max_bytes {
            return Err(too_large(size));
        }
        let body = if kind == AS_IT_IS {
            bytes.split_off(PACKED_HEADER)
        } else {
            // Never more than the length it says, which is within the limit.
            let mut body = Vec::with_capacity(size);
            DeflateDecoder::new(&bytes[PACKED_HEADER..])
                .take(len.saturating_add(1))
                .read_to_end(&mut body)
                .map_err(|_| damaged())?;
            body
        };
        if body.len() != size || !is_body(&body) {
            return Err(damaged());
        }
        Ok(body)
    }

    /// Remove the blob `hash` (a deleted row's body nothing else references), unless it was
    /// written after `cutoff` (a new row may name it). A symlink in its place is left alone.
    ///
    /// The file is first moved aside and its time read again there, so a [`BlobStore::put`]
    /// racing the removal either sees the file gone and writes it again, or has refreshed it
    /// and the removal puts it back. The path itself is never unlinked.
    pub fn remove(&self, hash: &str, cutoff: RemovalCutoff) -> Result<BlobRemoval, BlobError> {
        let target = self.path_for_hash(hash)?;
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_file() => {
                if cutoff.is_fresh(&meta) {
                    return Ok(BlobRemoval::KeptFresh);
                }
            }
            Ok(_) => return Ok(BlobRemoval::Absent),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BlobRemoval::Absent),
            Err(err) => return Err(err.into()),
        }
        let tomb = tombstone_for(&target, hash).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "blob path has no directory")
        })?;
        match fs::rename(&target, &tomb) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BlobRemoval::Absent),
            Err(err) => return Err(err.into()),
        }
        // A clean-up in another process may take the moved file meanwhile: removed if it
        // was unreferenced, put back if not; either way nothing is left for this removal.
        let meta = match fs::symlink_metadata(&tomb) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BlobRemoval::Absent),
            Err(err) => return Err(err.into()),
        };
        if !meta.file_type().is_file() || cutoff.is_fresh(&meta) {
            // Refreshed between the two looks: a new row names it.
            fs::rename(&tomb, &target)?;
            return Ok(BlobRemoval::KeptFresh);
        }
        match fs::remove_file(&tomb) {
            Ok(()) => {
                self.release(meta.len());
                Ok(BlobRemoval::Removed)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(BlobRemoval::Absent),
            Err(err) => Err(err.into()),
        }
    }

    /// Remove blob files not present in `referenced_hashes` and report reclaimed space.
    ///
    /// `cutoff` comes from the [`RemovalGate`] held while `referenced_hashes` was read from the
    /// store; a blob written since, or within [`BLOB_REMOVAL_GRACE`] before, is kept, and each
    /// file goes as in [`BlobStore::remove`]. The walk holds no lock. Active `.tmp.*` write
    /// staging files are skipped, a blob a crashed removal left moved aside is put back when
    /// its path is free, and symlinked directories/files are never followed.
    pub fn gc_unreferenced(
        &self,
        referenced_hashes: &HashSet<String>,
        cutoff: RemovalCutoff,
    ) -> Result<BlobGcReport, BlobError> {
        let mut report = BlobGcReport {
            files_removed: 0,
            bytes_freed: 0,
            files_retained: 0,
            bytes_retained: 0,
        };
        let Ok(root_meta) = fs::symlink_metadata(&self.root) else {
            return Ok(report);
        };
        if !root_meta.file_type().is_dir() {
            return Ok(report);
        }
        for prefix_entry in fs::read_dir(&self.root)?.flatten() {
            let p_path = prefix_entry.path();
            let Ok(p_meta) = fs::symlink_metadata(&p_path) else {
                continue;
            };
            if !p_meta.file_type().is_dir() {
                continue;
            }
            for blob_entry in fs::read_dir(&p_path)?.flatten() {
                let b_path = blob_entry.path();
                let Ok(b_meta) = fs::symlink_metadata(&b_path) else {
                    continue;
                };
                if !b_meta.file_type().is_file() {
                    continue;
                }
                let name = blob_entry.file_name().to_string_lossy().to_string();
                if is_staging_temp_name(&name) {
                    continue;
                }
                if let Some((hash, _)) = name.split_once(".del.") {
                    // Moved aside by a removal. A referenced body goes back in place (or is
                    // a duplicate of the copy written since); an unreferenced one that is
                    // stale goes; a fresh one belongs to a removal still deciding.
                    let target = p_path.join(hash);
                    if referenced_hashes.contains(hash) && self.path_for_hash(hash).is_ok() {
                        if is_regular_file(&target) {
                            let _ = fs::remove_file(&b_path);
                        } else {
                            let _ = fs::rename(&b_path, &target);
                        }
                    } else if !cutoff.is_fresh(&b_meta) {
                        let _ = fs::remove_file(&b_path);
                    }
                    continue;
                }
                let size = b_meta.len();
                if referenced_hashes.contains(&name) {
                    report.files_retained += 1;
                    report.bytes_retained = report.bytes_retained.saturating_add(size);
                    continue;
                }
                match self.remove(&name, cutoff) {
                    Ok(BlobRemoval::Removed) => {
                        report.files_removed += 1;
                        report.bytes_freed = report.bytes_freed.saturating_add(size);
                    }
                    Ok(BlobRemoval::KeptFresh) => {
                        report.files_retained += 1;
                        report.bytes_retained = report.bytes_retained.saturating_add(size);
                    }
                    // Not a blob name, or gone meanwhile.
                    Ok(BlobRemoval::Absent) | Err(_) => {}
                }
            }
        }
        Ok(report)
    }

    fn path_for_hash(&self, hash: &str) -> Result<PathBuf, BlobError> {
        if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(BlobError::InvalidHash(hash.to_string()));
        }
        Ok(self.root.join(&hash[..2]).join(hash))
    }
}

/// The bytes the files in the store's prefix folders take.
fn bytes_on_disk(root: &Path) -> io::Result<u64> {
    let mut total = 0_u64;
    each_file(root, |_, size| total = total.saturating_add(size))?;
    Ok(total)
}

/// Every file in the store's prefix folders with the bytes it takes; links are not followed.
fn each_file(root: &Path, mut found: impl FnMut(&Path, u64)) -> io::Result<()> {
    for prefix in fs::read_dir(root)?.flatten() {
        if !prefix.file_type()?.is_dir() {
            continue;
        }
        for blob in fs::read_dir(prefix.path())?.flatten() {
            let path = blob.path();
            // A file gone between the listing and the look takes nothing.
            if let Ok(meta) = fs::symlink_metadata(&path)
                && meta.is_file()
            {
                found(&path, meta.len());
            }
        }
    }
    Ok(())
}

fn is_staging_temp_name(name: &str) -> bool {
    name.contains(".tmp.") || name.ends_with(".tmp")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Date blob `hash` `secs` seconds back.
    fn written_ago(
        store: &BlobStore,
        hash: &str,
        secs: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let path = store.path_for_hash(hash)?;
        fs::File::open(path)?.set_modified(SystemTime::now() - Duration::from_secs(secs))?;
        Ok(())
    }

    fn modified(path: &Path) -> Result<SystemTime, Box<dyn std::error::Error>> {
        Ok(fs::symlink_metadata(path)?.modified()?)
    }

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_tmp(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("penta-blobs-{label}-{nanos}-{seq}"))
    }

    #[test]
    fn a_body_stored_again_mends_a_file_that_does_not_hold_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("mend");
        let body = b"a body that a crash cut short";
        let store = BlobStore::open(&dir)?;
        let hash = store.put(body, &pin())?;
        let file = store.path_for_hash(&hash)?;
        // The same process sees another length, a new one reads the file it finds.
        for store in [store.clone(), BlobStore::open(&dir)?.with_quota(64)] {
            fs::write(&file, b"")?;
            assert!(store.get(&hash).is_err());
            assert_eq!(store.put(body, &pin())?, hash);
            assert_eq!(store.get(&hash)?, body);
        }
        let changed = BlobStore::open(&dir)?;
        fs::write(&file, b"A BODY THAT A CRASH CUT SHORT")?;
        changed.put(body, &pin())?;
        assert_eq!(changed.get(&hash)?, body);
        // What is mended takes the room of what was there.
        let full = BlobStore::open(&dir)?.with_quota(body.len() as u64);
        fs::write(&file, b"A BODY THAT A CRASH CUT SHORT")?;
        full.put(body, &pin())?;
        assert_eq!(full.get(&hash)?, body);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn enforces_max_size_and_strict_lowercase_hex_hashes() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = unique_tmp("validation");
        let store = BlobStore::open(&dir)?.with_max_bytes(16);

        assert!(matches!(
            store.put(&[0_u8; 17], &pin()),
            Err(BlobError::TooLarge {
                size: 17,
                limit: 16
            })
        ));

        let hash = store.put(b"hello", &pin())?;
        assert_eq!(store.get(&hash)?, b"hello");

        // Uppercase hex must fail with InvalidHash rather than IntegrityMismatch on case-insensitive FS
        let upper = hash.to_ascii_uppercase();
        assert!(matches!(store.get(&upper), Err(BlobError::InvalidHash(_))));
        assert!(matches!(store.get("short"), Err(BlobError::InvalidHash(_))));
        assert!(matches!(
            store.get(&"g".repeat(64)),
            Err(BlobError::InvalidHash(_))
        ));

        // Corrupt on-disk blob triggers IntegrityMismatch
        let blob_path = dir.join(&hash[..2]).join(&hash);
        fs::write(&blob_path, b"corrupted")?;
        assert!(matches!(
            store.get(&hash),
            Err(BlobError::IntegrityMismatch { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn remove_deletes_one_blob_and_refuses_hostile_hashes() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = unique_tmp("remove");
        let store = BlobStore::open(&dir)?;
        let keep = store.put(b"keep", &pin())?;
        let gone = store.put(b"gone", &pin())?;
        age(&store, &gone)?;
        let cutoff = removal_gate().release();
        assert_eq!(store.remove(&gone, cutoff)?, BlobRemoval::Removed);
        assert_eq!(store.remove(&gone, cutoff)?, BlobRemoval::Absent);
        assert_eq!(store.get(&keep)?, b"keep");
        let upper = "A".repeat(64);
        for hostile in [
            "../../etc/passwd",
            "ab/../../x",
            upper.as_str(),
            "",
            "\u{0}",
        ] {
            assert!(matches!(
                store.remove(hostile, cutoff),
                Err(BlobError::InvalidHash(_))
            ));
        }
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Date blob `hash` an hour back, as a body captured long before a deletion.
    fn age(store: &BlobStore, hash: &str) -> Result<(), Box<dyn std::error::Error>> {
        written_ago(store, hash, 3600)
    }

    #[test]
    fn a_blob_put_by_an_unpinned_writer_seconds_before_the_deletion_stays()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("remove-grace");
        let store = BlobStore::open(&dir)?;
        // A writer that does not pin put the body 2 s before the deletion took the gate and
        // stores its row after the deletion: the body must still be there.
        let recent = store.put(b"recent body", &pin())?;
        written_ago(&store, &recent, 2)?;
        let stale = store.put(b"stale body", &pin())?;
        written_ago(&store, &stale, BLOB_REMOVAL_GRACE.as_secs() + 5)?;
        let cutoff = removal_gate().release();
        assert_eq!(store.remove(&recent, cutoff)?, BlobRemoval::KeptFresh);
        assert_eq!(store.remove(&stale, cutoff)?, BlobRemoval::Removed);
        assert_eq!(store.get(&recent)?, b"recent body");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn put_refreshes_a_read_only_blob_and_never_touches_a_symlink_target()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_tmp("put-refresh");
        let store = BlobStore::open(&dir)?;
        let read_only = store.put(b"read only", &pin())?;
        age(&store, &read_only)?;
        let path = store.path_for_hash(&read_only)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
        let before = modified(&path)?;
        assert_eq!(store.put(b"read only", &pin())?, read_only);
        assert!(
            modified(&path)? > before,
            "the read-only blob was not marked as written"
        );

        // A symlink planted at a blob's path: put writes the body in its place and leaves
        // the file the link points to as it was.
        let outside = unique_tmp("put-refresh-outside");
        fs::create_dir_all(&outside)?;
        let victim = outside.join("victim");
        fs::write(&victim, b"victim")?;
        let old = SystemTime::now() - Duration::from_secs(3600);
        fs::File::open(&victim)?.set_modified(old)?;
        let hash = blake3::hash(b"linked").to_hex().to_string();
        let link = store.path_for_hash(&hash)?;
        if let Some(parent) = link.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(&victim, &link)?;
        assert_eq!(store.put(b"linked", &pin())?, hash);
        assert!(fs::symlink_metadata(&link)?.file_type().is_file());
        assert_eq!(store.get(&hash)?, b"linked");
        assert_eq!(modified(&victim)?, old);
        assert_eq!(fs::read(&victim)?, b"victim");

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        Ok(())
    }

    #[test]
    fn a_deletion_waits_for_a_pinned_writer_to_store_its_row() {
        let (taken_tx, taken_rx) = std::sync::mpsc::channel();
        let writer = pin();
        let deleter = thread::spawn(move || {
            let gate = removal_gate();
            let _ = taken_tx.send(());
            drop(gate);
        });
        assert!(
            taken_rx
                .recv_timeout(std::time::Duration::from_millis(150))
                .is_err(),
            "the deletion ran while a writer held its pin"
        );
        drop(writer);
        assert!(
            taken_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .is_ok()
        );
        let _ = deleter.join();
    }

    #[test]
    fn gc_unreferenced_skips_active_tmp_files_and_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("gc");
        let store = BlobStore::open(&dir)?;

        let kept = store.put(b"keep-me", &pin())?;
        let unref = store.put(b"delete-me", &pin())?;
        age(&store, &unref)?;
        let fresh = store.put(b"just-written", &pin())?;
        // A removal that stopped after moving its blob aside: GC puts the body back.
        let interrupted = store.put(b"moved-aside", &pin())?;
        let interrupted_path = store.path_for_hash(&interrupted)?;
        let tomb = interrupted_path.with_file_name(format!("{interrupted}.del.1.1"));
        fs::rename(&interrupted_path, &tomb)?;
        // The same for a deleted body nothing names: GC finishes the removal.
        let deleted = store.put(b"deleted secret", &pin())?;
        age(&store, &deleted)?;
        let deleted_path = store.path_for_hash(&deleted)?;
        let deleted_tomb = deleted_path.with_file_name(format!("{deleted}.del.1.2"));
        fs::rename(&deleted_path, &deleted_tomb)?;
        // A body dated far in the future (a clock that ran ahead) is stale, not fresh.
        let future = store.put(b"from the future", &pin())?;
        fs::File::open(store.path_for_hash(&future)?)?
            .set_modified(SystemTime::now() + 10 * BLOB_REMOVAL_GRACE)?;
        let tmp_file = dir.join(&kept[..2]).join(format!("{kept}.tmp.1234.99"));
        fs::write(&tmp_file, b"in-flight-write")?;

        #[cfg(unix)]
        let outside = {
            let out = unique_tmp("gc-outside");
            fs::create_dir_all(&out)?;
            fs::write(out.join("victim.txt"), b"must-not-delete")?;
            std::os::unix::fs::symlink(&out, dir.join("ff"))?;
            out
        };

        let gate = removal_gate();
        let referenced = HashSet::from([kept.clone(), interrupted.clone()]);
        let report = store.gc_unreferenced(&referenced, gate.release())?;
        // kept is referenced, fresh was written within the grace window (the restored blob
        // counts too when the walk meets it again).
        assert!(report.files_retained >= 2, "{report:?}");
        assert_eq!(report.files_removed, 2);
        assert!(store.get(&future).is_err());
        assert!(!deleted_tomb.exists() && store.get(&deleted).is_err());
        assert!(tmp_file.exists(), "active .tmp.* file must not be removed");
        assert!(store.get(&kept).is_ok());
        assert!(store.get(&fresh).is_ok());
        assert!(store.get(&unref).is_err());
        assert_eq!(store.get(&interrupted)?, b"moved-aside");
        assert!(!tomb.exists());

        #[cfg(unix)]
        {
            assert!(
                outside.join("victim.txt").exists(),
                "symlinked prefix dir must never be traversed during GC"
            );
            let _ = fs::remove_dir_all(&outside);
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn concurrent_put_of_identical_payloads_is_race_free() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = unique_tmp("concurrent");
        let store = Arc::new(BlobStore::open(&dir)?);
        let payload = Arc::new(b"concurrent-blob-payload-for-race-test".to_vec());

        let mut handles = Vec::new();
        for _ in 0..16 {
            let store = Arc::clone(&store);
            let payload = Arc::clone(&payload);
            handles.push(thread::spawn(move || store.put(&payload, &pin())));
        }

        let mut hashes = HashSet::new();
        for h in handles {
            let res = h.join().map_err(|_| "worker thread panicked")??;
            hashes.insert(res);
        }
        assert_eq!(hashes.len(), 1);
        let only_hash = hashes.into_iter().next().ok_or("missing hash")?;
        assert_eq!(store.get(&only_hash)?, *payload);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn get_rejects_oversized_blob_on_disk() -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("oversized-read");
        let payload = vec![b'X'; 32];
        let hash = blake3::hash(&payload).to_hex().to_string();

        let writer_store = BlobStore::open(&dir)?.with_max_bytes(64);
        let stored_hash = writer_store.put(&payload, &pin())?;
        assert_eq!(stored_hash, hash);

        let tight_store = BlobStore::open(&dir)?.with_max_bytes(16);
        assert!(matches!(
            tight_store.get(&hash),
            Err(BlobError::TooLarge {
                size: 32,
                limit: 16
            })
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn get_rejects_symlinked_blob_and_prefix_dir() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp("symlink-read");
        let outside = unique_tmp("symlink-read-outside");
        fs::create_dir_all(&outside)?;
        let store = BlobStore::open(&dir)?;

        // Case 1: Symlinked blob file pointing outside the store.
        let payload = b"secret-outside-blob";
        let hash = blake3::hash(payload).to_hex().to_string();
        let outside_file = outside.join(&hash);
        fs::write(&outside_file, payload)?;
        let prefix_dir = dir.join(&hash[..2]);
        fs::create_dir_all(&prefix_dir)?;
        symlink(&outside_file, prefix_dir.join(&hash))?;
        assert!(matches!(
            store.get(&hash),
            Err(BlobError::Io(ref err)) if err.kind() == io::ErrorKind::InvalidData
        ));

        // Case 2: Symlinked prefix directory pointing outside the store.
        let payload2 = b"secret-outside-prefix";
        let hash2 = blake3::hash(payload2).to_hex().to_string();
        let outside_prefix = outside.join("prefix-dir");
        fs::create_dir_all(&outside_prefix)?;
        fs::write(outside_prefix.join(&hash2), payload2)?;
        let prefix_dir2 = dir.join(&hash2[..2]);
        if !prefix_dir2.exists() {
            symlink(&outside_prefix, &prefix_dir2)?;
            assert!(matches!(
                store.get(&hash2),
                Err(BlobError::Io(ref err)) if err.kind() == io::ErrorKind::InvalidData
            ));
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        Ok(())
    }
}
