//! Signed plugin registry index, JIT capability matching, schema validation,
//! and constant-time SHA-256 verification.

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path};

use penta_policy::{ActionRisk, verify_ed25519_hex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("registry I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("registry JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid registry schema: {0}")]
    InvalidSchema(String),
    #[error("registry signature verification failed: {0}")]
    InvalidSignature(String),
    #[error("SHA-256 verification failed: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("invalid SHA-256 digest '{0}'")]
    InvalidDigest(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainSuiteMeta {
    pub id: String,
    pub name: String,
    pub summary: String,
    #[serde(default)]
    pub standards: Vec<String>,
    #[serde(default)]
    pub workflow_ids: Vec<String>,
    #[serde(default)]
    pub default_passive_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataPackEntry {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub layer: u8,
    #[serde(default)]
    pub air_gap_safe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryEntry {
    pub id: String,
    pub name: String,
    pub version: String,
    pub summary: String,
    /// Parent consolidated Domain Suite (`app-web`, `appsec-supply-chain`, `infra-ad-cloud`,
    /// `client-binary`, `frontier-specialists`, `dfir-purple`).
    #[serde(default = "default_suite")]
    pub suite: String,
    pub tier: u8,
    pub risk: ActionRisk,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub suggest_tech: Vec<String>,
    pub manifest_path: String,
    pub ephemeral_supported: bool,
}

fn default_suite() -> String {
    "app-web".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRegistry {
    pub registry_version: String,
    #[serde(default)]
    pub suites: Vec<DomainSuiteMeta>,
    #[serde(default)]
    pub data_packs: Vec<DataPackEntry>,
    pub plugins: Vec<RegistryEntry>,
}

impl PluginRegistry {
    /// Load and validate a registry JSON file from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, RegistryError> {
        let raw = fs::read_to_string(path)?;
        let reg: Self = serde_json::from_str(&raw)?;
        reg.validate()?;
        Ok(reg)
    }

    /// Verify Ed25519 signature over `bytes`, deserialize, and validate schema invariants.
    pub fn from_signed_bytes(
        bytes: &[u8],
        signature_hex: &str,
        pubkey_hex: &str,
    ) -> Result<Self, RegistryError> {
        verify_ed25519_hex(pubkey_hex, bytes, signature_hex)
            .map_err(|e| RegistryError::InvalidSignature(e.to_string()))?;
        let reg: Self = serde_json::from_slice(bytes)?;
        reg.validate()?;
        Ok(reg)
    }

    /// Validate structural, uniqueness, tier, path-safety, and suite-reference invariants.
    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.registry_version.trim().is_empty() {
            return Err(RegistryError::InvalidSchema(
                "registry_version must not be empty".to_string(),
            ));
        }

        let mut suite_ids: HashSet<String> = HashSet::with_capacity(self.suites.len());
        for suite in &self.suites {
            let norm = suite.id.trim().to_ascii_lowercase();
            if norm.is_empty() {
                return Err(RegistryError::InvalidSchema(
                    "suite id must not be empty".to_string(),
                ));
            }
            if !suite_ids.insert(norm) {
                return Err(RegistryError::InvalidSchema(format!(
                    "duplicate suite id '{}'",
                    suite.id
                )));
            }
        }

        let mut pack_ids: HashSet<String> = HashSet::with_capacity(self.data_packs.len());
        for pack in &self.data_packs {
            let norm = pack.id.trim().to_ascii_lowercase();
            if norm.is_empty() {
                return Err(RegistryError::InvalidSchema(
                    "data_pack id must not be empty".to_string(),
                ));
            }
            if !pack_ids.insert(norm) {
                return Err(RegistryError::InvalidSchema(format!(
                    "duplicate data_pack id '{}'",
                    pack.id
                )));
            }
        }

        let mut plugin_ids: HashSet<String> = HashSet::with_capacity(self.plugins.len());
        for plugin in &self.plugins {
            let norm_id = plugin.id.trim().to_ascii_lowercase();
            if norm_id.is_empty() {
                return Err(RegistryError::InvalidSchema(
                    "plugin id must not be empty".to_string(),
                ));
            }
            if !plugin_ids.insert(norm_id) {
                return Err(RegistryError::InvalidSchema(format!(
                    "duplicate plugin id '{}'",
                    plugin.id
                )));
            }
            if plugin.version.trim().is_empty() {
                return Err(RegistryError::InvalidSchema(format!(
                    "plugin '{}' version must not be empty",
                    plugin.id
                )));
            }
            if plugin.tier > 2 {
                return Err(RegistryError::InvalidSchema(format!(
                    "plugin '{}' tier {} exceeds maximum allowed tier 2",
                    plugin.id, plugin.tier
                )));
            }
            if !is_safe_relative_manifest_path(&plugin.manifest_path) {
                return Err(RegistryError::InvalidSchema(format!(
                    "plugin '{}' has unsafe manifest_path '{}'",
                    plugin.id, plugin.manifest_path
                )));
            }
            if !suite_ids.is_empty() {
                let norm_suite = plugin.suite.trim().to_ascii_lowercase();
                if !suite_ids.contains(&norm_suite) {
                    return Err(RegistryError::InvalidSchema(format!(
                        "plugin '{}' references unknown suite '{}'",
                        plugin.id, plugin.suite
                    )));
                }
            }
        }

        Ok(())
    }

    #[must_use]
    pub fn plugins_in_suite(&self, suite_id: &str) -> Vec<&RegistryEntry> {
        let query = suite_id.trim();
        if query.is_empty() {
            return Vec::new();
        }
        self.plugins
            .iter()
            .filter(|p| p.suite.eq_ignore_ascii_case(query))
            .collect()
    }

    #[must_use]
    pub fn suggest_by_capability(&self, capability: &str) -> Vec<&RegistryEntry> {
        let query = capability.trim();
        if query.is_empty() {
            return Vec::new();
        }
        self.plugins
            .iter()
            .filter(|p| p.capabilities.iter().any(|c| c.eq_ignore_ascii_case(query)))
            .collect()
    }

    #[must_use]
    pub fn suggest_by_tech(&self, tech: &str) -> Vec<&RegistryEntry> {
        let query = tech.trim();
        if query.is_empty() {
            return Vec::new();
        }
        self.plugins
            .iter()
            .filter(|p| p.suggest_tech.iter().any(|t| t.eq_ignore_ascii_case(query)))
            .collect()
    }
}

fn is_safe_relative_manifest_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || raw.starts_with('/')
        || raw.contains('\\')
        || raw.contains('\0')
    {
        return false;
    }
    let mut has_component = false;
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(_) => has_component = true,
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => return false,
        }
    }
    has_component
}

/// Compute lowercase hex SHA-256 digest of raw bytes.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Verify downloaded plugin bytes against an expected 64-char hex SHA-256 digest
/// using constant-time byte comparison.
pub fn verify_sha256(data: &[u8], expected_hex: &str) -> Result<(), RegistryError> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RegistryError::InvalidDigest(expected));
    }
    let expected_bytes =
        hex::decode(&expected).map_err(|_| RegistryError::InvalidDigest(expected.clone()))?;
    let actual_bytes = Sha256::digest(data);
    if !constant_time_eq(actual_bytes.as_slice(), &expected_bytes) {
        return Err(RegistryError::ChecksumMismatch {
            expected,
            actual: hex::encode(actual_bytes),
        });
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_policy::SigningKeyPair;

    fn sample_registry() -> PluginRegistry {
        PluginRegistry {
            registry_version: "2.0.0".to_string(),
            suites: vec![DomainSuiteMeta {
                id: "app-web".to_string(),
                name: "App & Web".to_string(),
                summary: "Web testing".to_string(),
                standards: vec!["OWASP WSTG".to_string()],
                workflow_ids: vec!["web-full-audit".to_string()],
                default_passive_only: false,
            }],
            data_packs: vec![DataPackEntry {
                id: "data-wordlists".to_string(),
                name: "Wordlists".to_string(),
                summary: "Curated wordlists".to_string(),
                layer: 0,
                air_gap_safe: true,
            }],
            plugins: vec![RegistryEntry {
                id: "httpx".to_string(),
                name: "httpx".to_string(),
                version: "1.6.10".to_string(),
                summary: "HTTP prober".to_string(),
                suite: "app-web".to_string(),
                tier: 1,
                risk: ActionRisk::Passive,
                capabilities: vec!["http-probe".to_string()],
                suggest_tech: vec!["nginx".to_string()],
                manifest_path: "examples/plugins/httpx/plugin.yaml".to_string(),
                ephemeral_supported: true,
            }],
        }
    }

    #[test]
    fn verify_sha256_accepts_valid_hex_and_rejects_mismatch_or_malformed() {
        let payload = b"plugin-binary-bytes";
        let digest = sha256_hex(payload);
        assert!(verify_sha256(payload, &digest).is_ok());
        assert!(verify_sha256(payload, &format!("  {}  ", digest.to_ascii_uppercase())).is_ok());

        assert!(matches!(
            verify_sha256(b"tampered", &digest),
            Err(RegistryError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            verify_sha256(payload, "deadbeef"),
            Err(RegistryError::InvalidDigest(_))
        ));
        assert!(matches!(
            verify_sha256(payload, &"z".repeat(64)),
            Err(RegistryError::InvalidDigest(_))
        ));
    }

    #[test]
    fn validate_enforces_schema_uniqueness_tier_paths_and_suite_refs() {
        assert!(sample_registry().validate().is_ok());

        let mut empty_ver = sample_registry();
        empty_ver.registry_version = "   ".to_string();
        assert!(matches!(
            empty_ver.validate(),
            Err(RegistryError::InvalidSchema(_))
        ));

        let mut dup_plugin = sample_registry();
        let clone_entry = dup_plugin.plugins[0].clone();
        dup_plugin.plugins.push(clone_entry);
        assert!(matches!(
            dup_plugin.validate(),
            Err(RegistryError::InvalidSchema(_))
        ));

        let mut dup_suite = sample_registry();
        let clone_suite = dup_suite.suites[0].clone();
        dup_suite.suites.push(clone_suite);
        assert!(matches!(
            dup_suite.validate(),
            Err(RegistryError::InvalidSchema(_))
        ));

        let mut dup_pack = sample_registry();
        let clone_pack = dup_pack.data_packs[0].clone();
        dup_pack.data_packs.push(clone_pack);
        assert!(matches!(
            dup_pack.validate(),
            Err(RegistryError::InvalidSchema(_))
        ));

        let mut bad_tier = sample_registry();
        bad_tier.plugins[0].tier = 3;
        assert!(matches!(
            bad_tier.validate(),
            Err(RegistryError::InvalidSchema(_))
        ));

        for bad_path in [
            "",
            "/etc/passwd",
            "../escape/plugin.yaml",
            "examples/../evil/plugin.yaml",
            "examples\\plugins\\plugin.yaml",
            "./examples/plugin.yaml",
        ] {
            let mut bad_reg = sample_registry();
            bad_reg.plugins[0].manifest_path = bad_path.to_string();
            assert!(
                matches!(bad_reg.validate(), Err(RegistryError::InvalidSchema(_))),
                "expected manifest_path '{bad_path}' to be rejected"
            );
        }

        let mut unknown_suite = sample_registry();
        unknown_suite.plugins[0].suite = "nonexistent-suite".to_string();
        assert!(matches!(
            unknown_suite.validate(),
            Err(RegistryError::InvalidSchema(_))
        ));

        // When suites list is empty, suite cross-reference check is skipped
        let mut no_suites = sample_registry();
        no_suites.suites.clear();
        assert!(no_suites.validate().is_ok());
    }

    #[test]
    fn from_signed_bytes_verifies_ed25519_and_validates_schema()
    -> Result<(), Box<dyn std::error::Error>> {
        let kp = SigningKeyPair::generate();
        let other = SigningKeyPair::generate();
        let bytes = serde_json::to_vec(&sample_registry())?;
        let sig = kp.sign_hex(&bytes);

        let loaded = PluginRegistry::from_signed_bytes(&bytes, &sig, &kp.public_key_hex())?;
        assert_eq!(loaded.plugins.len(), 1);

        assert!(matches!(
            PluginRegistry::from_signed_bytes(&bytes, &sig, &other.public_key_hex()),
            Err(RegistryError::InvalidSignature(_))
        ));

        let mut tampered = bytes.clone();
        tampered.push(b' ');
        assert!(matches!(
            PluginRegistry::from_signed_bytes(&tampered, &sig, &kp.public_key_hex()),
            Err(RegistryError::InvalidSignature(_))
        ));

        // Even validly signed JSON with traversal manifest_path must be rejected
        let mut bad = sample_registry();
        bad.plugins[0].manifest_path = "../evil/plugin.yaml".to_string();
        let bad_bytes = serde_json::to_vec(&bad)?;
        let bad_sig = kp.sign_hex(&bad_bytes);
        assert!(matches!(
            PluginRegistry::from_signed_bytes(&bad_bytes, &bad_sig, &kp.public_key_hex()),
            Err(RegistryError::InvalidSchema(_))
        ));
        Ok(())
    }

    #[test]
    fn suggest_queries_trim_and_short_circuit_empty_inputs() {
        let reg = sample_registry();
        assert!(reg.suggest_by_capability("").is_empty());
        assert!(reg.suggest_by_capability("   ").is_empty());
        assert_eq!(reg.suggest_by_capability("  HTTP-PROBE ").len(), 1);

        assert!(reg.suggest_by_tech("").is_empty());
        assert!(reg.suggest_by_tech("   ").is_empty());
        assert_eq!(reg.suggest_by_tech(" NGINX ").len(), 1);

        assert!(reg.plugins_in_suite("   ").is_empty());
        assert_eq!(reg.plugins_in_suite(" app-web ").len(), 1);
    }
}
