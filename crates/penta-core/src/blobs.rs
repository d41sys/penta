//! Content-addressed BLAKE3 blob storage for raw HTTP bodies and tool outputs.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobGcReport {
    pub files_removed: usize,
    pub bytes_freed: u64,
    pub files_retained: usize,
    pub bytes_retained: u64,
}

/// Maximum default blob size (16 MiB) to bound local disk usage per exchange.
pub const DEFAULT_MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum BlobError {
    #[error("blob size {size} exceeds configured limit {limit}")]
    TooLarge { size: usize, limit: usize },
    #[error("invalid blob hash '{0}'")]
    InvalidHash(String),
    #[error("blob integrity mismatch for '{hash}'")]
    IntegrityMismatch { hash: String },
    #[error("blob I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Content-addressed blob store backed by `<workspace>/blobs/<prefix>/<blake3-hex>`.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
    max_bytes: usize,
}

impl BlobStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, BlobError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            max_bytes: DEFAULT_MAX_BLOB_BYTES,
        })
    }

    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Store raw bytes and return the lowercase hex BLAKE3 digest.
    pub fn put(&self, data: &[u8]) -> Result<String, BlobError> {
        if data.len() > self.max_bytes {
            return Err(BlobError::TooLarge {
                size: data.len(),
                limit: self.max_bytes,
            });
        }
        let hash = blake3::hash(data).to_hex().to_string();
        let target = self.path_for_hash(&hash)?;
        if target.exists() {
            return Ok(hash);
        }
        let parent = target.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "blob target path missing parent directory",
            )
        })?;
        fs::create_dir_all(parent)?;

        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp = parent.join(format!("{hash}.tmp.{pid}.{seq}"));
        if let Err(err) = fs::write(&tmp, data) {
            let _ = fs::remove_file(&tmp);
            return Err(BlobError::Io(err));
        }
        if let Err(err) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            if target.exists() {
                return Ok(hash);
            }
            return Err(BlobError::Io(err));
        }
        Ok(hash)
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
        let read_limit = u64::try_from(self.max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let mut bytes = Vec::new();
        file.take(read_limit).read_to_end(&mut bytes)?;
        if bytes.len() > self.max_bytes {
            return Err(BlobError::TooLarge {
                size: bytes.len(),
                limit: self.max_bytes,
            });
        }
        let actual = blake3::hash(&bytes).to_hex().to_string();
        if actual != hash {
            return Err(BlobError::IntegrityMismatch {
                hash: hash.to_string(),
            });
        }
        Ok(bytes)
    }

    /// Remove blob files not present in `referenced_hashes` and report reclaimed space.
    ///
    /// Active `.tmp.*` write staging files are skipped and symlinked directories/files
    /// are never followed.
    pub fn gc_unreferenced(
        &self,
        referenced_hashes: &HashSet<String>,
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
                let size = b_meta.len();
                if referenced_hashes.contains(&name) {
                    report.files_retained += 1;
                    report.bytes_retained = report.bytes_retained.saturating_add(size);
                } else if fs::remove_file(&b_path).is_ok() {
                    report.files_removed += 1;
                    report.bytes_freed = report.bytes_freed.saturating_add(size);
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

fn is_staging_temp_name(name: &str) -> bool {
    name.contains(".tmp.") || name.ends_with(".tmp")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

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
    fn enforces_max_size_and_strict_lowercase_hex_hashes() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = unique_tmp("validation");
        let store = BlobStore::open(&dir)?.with_max_bytes(16);

        assert!(matches!(
            store.put(&[0_u8; 17]),
            Err(BlobError::TooLarge {
                size: 17,
                limit: 16
            })
        ));

        let hash = store.put(b"hello")?;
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
    fn gc_unreferenced_skips_active_tmp_files_and_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("gc");
        let store = BlobStore::open(&dir)?;

        let kept = store.put(b"keep-me")?;
        let unref = store.put(b"delete-me")?;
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

        let referenced = HashSet::from([kept.clone()]);
        let report = store.gc_unreferenced(&referenced)?;
        assert_eq!(report.files_retained, 1);
        assert_eq!(report.files_removed, 1);
        assert!(tmp_file.exists(), "active .tmp.* file must not be removed");
        assert!(store.get(&kept).is_ok());
        assert!(store.get(&unref).is_err());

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
            handles.push(thread::spawn(move || store.put(&payload)));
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
        let stored_hash = writer_store.put(&payload)?;
        assert_eq!(stored_hash, hash);

        let tight_store = BlobStore::open(&dir)?.with_max_bytes(16);
        assert!(matches!(
            tight_store.get(&hash),
            Err(BlobError::TooLarge {
                size: 17,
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
