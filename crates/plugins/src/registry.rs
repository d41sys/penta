//! Signed plugin registry index, JIT capability matching, schema validation,
//! and constant-time SHA-256 verification.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use policy::{ActionRisk, SigningKeyPair, verify_ed25519_hex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Domain separation prefix for canonical Ed25519 signatures over `PluginRegistry` metadata.
pub const REGISTRY_SIGNING_DOMAIN: &str = "penta-plugin-registry-v2";

/// Minimum leading `'0'` hex nibbles (192 zero bits) treated as a sequential stub placeholder.
const MAX_LEADING_ZERO_HEX_CHARS: usize = 48;

const TRIVIAL_RAMP_SHA256: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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
    /// Strict 64-char lowercase hex SHA-256 digest of the plugin's `plugin.yaml` manifest bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    /// Optional deterministic 64-char lowercase hex SHA-256 digest of the full plugin bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_sha256: Option<String>,
    /// Optional OCI container image pinned with `@sha256:<64-lowercase-hex>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_image: Option<String>,
    /// Optional map of platform/artifact keys to strict SHA-256 digests or `@sha256:` OCI refs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub artifact_digests: BTreeMap<String, String>,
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

/// Locate the `registry/registry.json` that Penta came with. A release build trusts only what
/// ships with the running program (see [`shipped_registries`]). A debug build looks first where a
/// developer runs from: `registry` under the directory it was started in (the repository root),
/// one and two levels up (started in `apps` or in `apps/desktop`, where `cargo run` and
/// `cargo test` start), and the repository this binary was built from.
pub fn resolve_registry_path() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    #[cfg(debug_assertions)]
    {
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("registry/registry.json"));
            candidates.push(cwd.join("../registry/registry.json"));
            candidates.push(cwd.join("../../registry/registry.json"));
        }
        candidates.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../registry/registry.json"));
    }
    if let Ok(exe) = std::env::current_exe() {
        candidates.extend(shipped_registries(&exe));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Where a package puts the registry for the program `exe`: `resources` beside it (the
/// archives), the `Resources` of an app bundle, and `share/penta` of the prefix it is installed
/// under (the `.deb`). `examples/plugins` lies beside `registry` in each, as in the repository.
/// A link to the program, as people put on their `PATH`, is followed to where it was unpacked;
/// not on Windows, where following it gives a `\\?\` path that not every reader of it takes.
fn shipped_registries(exe: &Path) -> Vec<PathBuf> {
    let followed = if cfg!(windows) {
        None
    } else {
        std::fs::canonicalize(exe).ok()
    };
    let exe = followed.as_deref().unwrap_or(exe);
    let Some(dir) = exe.parent() else {
        return Vec::new();
    };
    let mut found = vec![dir.join("resources")];
    if let Some(up) = dir.parent() {
        if cfg!(target_os = "macos") {
            found.push(up.join("Resources"));
        }
        if cfg!(target_os = "linux") && dir.ends_with("bin") {
            found.push(up.join("share/penta"));
        }
    }
    found
        .into_iter()
        .map(|root| root.join("registry/registry.json"))
        .collect()
}

impl PluginRegistry {
    /// Load and validate a registry JSON file from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, RegistryError> {
        let raw = fs::read_to_string(path)?;
        let reg: Self = serde_json::from_str(&raw)?;
        reg.validate()?;
        Ok(reg)
    }

    /// Verify Ed25519 signature over `bytes`, deserialize, and validate schema + digest invariants.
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

    /// Deterministically serialize registry metadata into a domain-separated canonical byte
    /// representation independent of JSON whitespace or array/object formatting order.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2048);
        push_len_prefixed_bytes(&mut out, REGISTRY_SIGNING_DOMAIN.as_bytes());
        out.push(0);
        push_len_prefixed_str(&mut out, &self.registry_version);

        let mut suites: Vec<&DomainSuiteMeta> = self.suites.iter().collect();
        suites.sort_by(|a, b| a.id.cmp(&b.id));
        push_u64(&mut out, suites.len() as u64);
        for suite in suites {
            push_len_prefixed_str(&mut out, &suite.id);
            push_len_prefixed_str(&mut out, &suite.name);
            push_len_prefixed_str(&mut out, &suite.summary);
            push_str_slice(&mut out, &suite.standards);
            push_str_slice(&mut out, &suite.workflow_ids);
            out.push(u8::from(suite.default_passive_only));
        }

        let mut packs: Vec<&DataPackEntry> = self.data_packs.iter().collect();
        packs.sort_by(|a, b| a.id.cmp(&b.id));
        push_u64(&mut out, packs.len() as u64);
        for pack in packs {
            push_len_prefixed_str(&mut out, &pack.id);
            push_len_prefixed_str(&mut out, &pack.name);
            push_len_prefixed_str(&mut out, &pack.summary);
            out.push(pack.layer);
            out.push(u8::from(pack.air_gap_safe));
        }

        let mut plugins: Vec<&RegistryEntry> = self.plugins.iter().collect();
        plugins.sort_by(|a, b| a.id.cmp(&b.id));
        push_u64(&mut out, plugins.len() as u64);
        for plugin in plugins {
            push_len_prefixed_str(&mut out, &plugin.id);
            push_len_prefixed_str(&mut out, &plugin.name);
            push_len_prefixed_str(&mut out, &plugin.version);
            push_len_prefixed_str(&mut out, &plugin.summary);
            push_len_prefixed_str(&mut out, &plugin.suite);
            out.push(plugin.tier);
            push_len_prefixed_str(&mut out, risk_tag(plugin.risk));
            push_str_slice(&mut out, &plugin.capabilities);
            push_str_slice(&mut out, &plugin.suggest_tech);
            push_len_prefixed_str(&mut out, &plugin.manifest_path);
            push_opt_str(&mut out, plugin.manifest_sha256.as_deref());
            push_opt_str(&mut out, plugin.bundle_sha256.as_deref());
            push_opt_str(&mut out, plugin.container_image.as_deref());
            push_u64(&mut out, plugin.artifact_digests.len() as u64);
            for (k, v) in &plugin.artifact_digests {
                push_len_prefixed_str(&mut out, k);
                push_len_prefixed_str(&mut out, v);
            }
            out.push(u8::from(plugin.ephemeral_supported));
        }

        out
    }

    /// Validate schema + strict digests and sign canonicalized registry metadata with Ed25519.
    pub fn sign_canonical(&self, keypair: &SigningKeyPair) -> Result<String, RegistryError> {
        self.validate()?;
        Ok(keypair.sign_hex(&self.canonical_bytes()))
    }

    /// Strictly verify an Ed25519 signature (`verify_strict`) over canonicalized registry metadata
    /// and enforce schema + digest integrity.
    pub fn verify_canonical_signature(
        &self,
        public_key_hex: &str,
        signature_hex: &str,
    ) -> Result<(), RegistryError> {
        let canonical = self.canonical_bytes();
        verify_ed25519_hex(public_key_hex, &canonical, signature_hex)
            .map_err(|e| RegistryError::InvalidSignature(e.to_string()))?;
        self.validate()?;
        Ok(())
    }

    /// Deserialize `raw_json`, strictly verify its Ed25519 signature over canonicalized metadata,
    /// and enforce schema + SHA-256 digest validation.
    pub fn from_canonical_signed_json(
        raw_json: &[u8],
        public_key_hex: &str,
        signature_hex: &str,
    ) -> Result<Self, RegistryError> {
        let reg: Self = serde_json::from_slice(raw_json)?;
        reg.verify_canonical_signature(public_key_hex, signature_hex)?;
        Ok(reg)
    }

    /// Enforce strict 64-character lowercase hex SHA-256 (and OCI `@sha256:`) format validation
    /// across every plugin entry, rejecting missing, empty, placeholder, uppercase, or malformed
    /// digests.
    pub fn validate_registry_digests(&self) -> Result<(), RegistryError> {
        for plugin in &self.plugins {
            let Some(manifest_digest) = plugin.manifest_sha256.as_deref() else {
                return Err(RegistryError::InvalidDigest(format!(
                    "plugin '{}' is missing required manifest_sha256 digest",
                    plugin.id
                )));
            };
            validate_sha256_digest_strict(manifest_digest).map_err(|_| {
                RegistryError::InvalidDigest(format!(
                    "plugin '{}' has invalid or placeholder manifest_sha256 '{manifest_digest}'",
                    plugin.id
                ))
            })?;

            if let Some(bundle_digest) = plugin.bundle_sha256.as_deref() {
                validate_sha256_digest_strict(bundle_digest).map_err(|_| {
                    RegistryError::InvalidDigest(format!(
                        "plugin '{}' has invalid or placeholder bundle_sha256 '{bundle_digest}'",
                        plugin.id
                    ))
                })?;
            }

            if let Some(container_image) = plugin.container_image.as_deref() {
                validate_oci_image_digest(container_image).map_err(|_| {
                    RegistryError::InvalidDigest(format!(
                        "plugin '{}' has invalid or placeholder container_image digest '{container_image}'",
                        plugin.id
                    ))
                })?;
            }

            for (platform, digest) in &plugin.artifact_digests {
                if platform.trim().is_empty() {
                    return Err(RegistryError::InvalidSchema(format!(
                        "plugin '{}' has empty platform key in artifact_digests",
                        plugin.id
                    )));
                }
                let check = if digest.contains("@sha256:") {
                    validate_oci_image_digest(digest)
                } else {
                    validate_sha256_digest_strict(digest)
                };
                check.map_err(|_| {
                    RegistryError::InvalidDigest(format!(
                        "plugin '{}' artifact '{platform}' has invalid or placeholder digest '{digest}'",
                        plugin.id
                    ))
                })?;
            }
        }
        Ok(())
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
            if plugin.tier > 3 {
                return Err(RegistryError::InvalidSchema(format!(
                    "plugin '{}' tier {} exceeds maximum allowed tier 3",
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

        self.validate_registry_digests()?;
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

/// Validate every plugin entry's digests in `registry` under strict 64-char lowercase hex / OCI
/// `@sha256:` rules, rejecting missing, placeholder, uppercase, or malformed digests.
pub fn validate_registry_digests(registry: &PluginRegistry) -> Result<(), RegistryError> {
    registry.validate_registry_digests()
}

/// Strictly validate a 64-character lowercase hexadecimal SHA-256 digest, rejecting empty values,
/// whitespace, uppercase hex, non-hex characters, and placeholder stubs (all-same-char runs,
/// sequential zero-padded stubs, or trivial hex ramps).
pub fn validate_sha256_digest_strict(digest: &str) -> Result<(), RegistryError> {
    let bytes = digest.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(RegistryError::InvalidDigest(digest.to_string()));
    }
    let first = bytes[0];
    if bytes.iter().all(|&b| b == first) {
        return Err(RegistryError::InvalidDigest(format!(
            "placeholder repeated-character digest '{digest}'"
        )));
    }
    let leading_zeros = bytes.iter().take_while(|&&b| b == b'0').count();
    if leading_zeros >= MAX_LEADING_ZERO_HEX_CHARS {
        return Err(RegistryError::InvalidDigest(format!(
            "placeholder zero-padded stub digest '{digest}'"
        )));
    }
    if digest == TRIVIAL_RAMP_SHA256 {
        return Err(RegistryError::InvalidDigest(format!(
            "placeholder sequential ramp digest '{digest}'"
        )));
    }
    Ok(())
}

/// Strictly validate an OCI container image reference pinned with `@sha256:<64-lowercase-hex>`.
pub fn validate_oci_image_digest(image_ref: &str) -> Result<(), RegistryError> {
    if image_ref.is_empty()
        || image_ref != image_ref.trim()
        || image_ref
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(RegistryError::InvalidDigest(image_ref.to_string()));
    }
    let Some((image_name, digest)) = image_ref.split_once("@sha256:") else {
        return Err(RegistryError::InvalidDigest(format!(
            "OCI image '{image_ref}' must be pinned with @sha256:<64-lowercase-hex>"
        )));
    };
    if image_name.is_empty() || image_name.contains('@') {
        return Err(RegistryError::InvalidDigest(image_ref.to_string()));
    }
    validate_sha256_digest_strict(digest)
}

fn risk_tag(risk: ActionRisk) -> &'static str {
    match risk {
        ActionRisk::Passive => "passive",
        ActionRisk::Active => "active",
        ActionRisk::Intrusive => "intrusive",
    }
}

fn push_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_be_bytes());
}

fn push_len_prefixed_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    push_u64(buf, bytes.len() as u64);
    buf.extend_from_slice(bytes);
}

fn push_len_prefixed_str(buf: &mut Vec<u8>, value: &str) {
    push_len_prefixed_bytes(buf, value.as_bytes());
}

fn push_opt_str(buf: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(v) => {
            buf.push(1);
            push_len_prefixed_str(buf, v);
        }
        None => buf.push(0),
    }
}

fn push_str_slice(buf: &mut Vec<u8>, values: &[String]) {
    push_u64(buf, values.len() as u64);
    for value in values {
        push_len_prefixed_str(buf, value);
    }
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

    #[cfg(unix)]
    #[test]
    fn a_linked_program_finds_the_registry_it_was_unpacked_with() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let unpacked = dir.path().join("unpacked");
        let registry = unpacked.join("resources/registry/registry.json");
        std::fs::create_dir_all(unpacked.join("resources/registry"))?;
        std::fs::write(&registry, "{}")?;
        std::fs::write(unpacked.join("penta-cli"), "")?;
        let link = dir.path().join("penta-cli");
        std::os::unix::fs::symlink(unpacked.join("penta-cli"), &link)?;
        let found = shipped_registries(&link).into_iter().find(|p| p.is_file());
        assert_eq!(found, Some(registry.canonicalize()?));
        Ok(())
    }
    use policy::SigningKeyPair;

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
                manifest_sha256: Some(
                    "3548f431ddbde0018bc23e53208e3bbbdbf9a9379b093bdccf91a7c607cbad91".to_string(),
                ),
                bundle_sha256: Some(
                    "bde2b2d4fc7794ab889fcc115bfebca0698a9ae75a507d6bd004d5a062a9f93b".to_string(),
                ),
                container_image: None,
                artifact_digests: BTreeMap::new(),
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
        bad_tier.plugins[0].tier = 4;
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
