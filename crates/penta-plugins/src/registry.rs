//! Signed plugin registry index, JIT capability matching, and mandatory SHA-256 verification.

use std::fs;
use std::path::Path;

use penta_policy::ActionRisk;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("registry I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("registry JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("SHA-256 verification failed: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("invalid SHA-256 digest '{0}'")]
    InvalidDigest(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryEntry {
    pub id: String,
    pub name: String,
    pub version: String,
    pub summary: String,
    pub tier: u8,
    pub risk: ActionRisk,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub suggest_tech: Vec<String>,
    pub manifest_path: String,
    pub ephemeral_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRegistry {
    pub registry_version: String,
    pub plugins: Vec<RegistryEntry>,
}

impl PluginRegistry {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, RegistryError> {
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    #[must_use]
    pub fn suggest_by_capability(&self, capability: &str) -> Vec<&RegistryEntry> {
        self.plugins
            .iter()
            .filter(|p| {
                p.capabilities
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(capability))
            })
            .collect()
    }

    #[must_use]
    pub fn suggest_by_tech(&self, tech: &str) -> Vec<&RegistryEntry> {
        self.plugins
            .iter()
            .filter(|p| p.suggest_tech.iter().any(|t| t.eq_ignore_ascii_case(tech)))
            .collect()
    }
}

/// Compute lowercase hex SHA-256 digest of raw bytes.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Verify downloaded plugin bytes against an expected 64-char hex SHA-256 digest.
pub fn verify_sha256(data: &[u8], expected_hex: &str) -> Result<(), RegistryError> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RegistryError::InvalidDigest(expected));
    }
    let actual = sha256_hex(data);
    if actual != expected {
        return Err(RegistryError::ChecksumMismatch { expected, actual });
    }
    Ok(())
}
