//! Content-addressed BLAKE3 blob storage for raw HTTP bodies and tool outputs.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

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
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = target.with_extension("tmp");
        fs::write(&tmp, data)?;
        fs::rename(&tmp, &target)?;
        Ok(hash)
    }

    /// Read raw bytes by BLAKE3 digest and verify integrity on read.
    pub fn get(&self, hash: &str) -> Result<Vec<u8>, BlobError> {
        let target = self.path_for_hash(hash)?;
        let bytes = fs::read(&target)?;
        let actual = blake3::hash(&bytes).to_hex().to_string();
        if actual != hash {
            return Err(BlobError::IntegrityMismatch {
                hash: hash.to_string(),
            });
        }
        Ok(bytes)
    }

    /// Remove blob files not present in `referenced_hashes` and report reclaimed space.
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
        if !self.root.exists() {
            return Ok(report);
        }
        for prefix_entry in fs::read_dir(&self.root)?.flatten() {
            let p_path = prefix_entry.path();
            if !p_path.is_dir() {
                continue;
            }
            for blob_entry in fs::read_dir(&p_path)?.flatten() {
                let b_path = blob_entry.path();
                if !b_path.is_file() {
                    continue;
                }
                let name = blob_entry.file_name().to_string_lossy().to_string();
                let size = blob_entry.metadata().map(|m| m.len()).unwrap_or(0);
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
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BlobError::InvalidHash(hash.to_string()));
        }
        Ok(self.root.join(&hash[..2]).join(hash))
    }
}
