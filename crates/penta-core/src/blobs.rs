//! Content-addressed BLAKE3 blob storage for raw HTTP bodies and tool outputs.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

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

    fn path_for_hash(&self, hash: &str) -> Result<PathBuf, BlobError> {
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BlobError::InvalidHash(hash.to_string()));
        }
        Ok(self.root.join(&hash[..2]).join(hash))
    }
}
