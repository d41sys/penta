//! Hierarchical AES-256-GCM Encrypted Secret Vault with `zeroize` memory hygiene,
//! environment/path scoping, version history, point-in-time rollback, and Infisical-style
//! `AccessBundle` policies.

use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::audit::now_ms;
use crate::keychain::{KeychainError, MasterKeySealer, OsKeychainSealer};

#[derive(Debug, Error)]
pub enum ProtectVaultError {
    #[error("invalid secret reference '{0}': {1}")]
    InvalidRef(String, String),
    #[error("encryption failed")]
    EncryptFailed,
    #[error("decryption or AAD authentication failed")]
    DecryptFailed,
    #[error("invalid base64 payload: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("secret '{0}' not found")]
    NotFound(String),
    #[error("secret '{0}' version {1} not found")]
    VersionNotFound(String, u32),
    #[error("vault snapshot integrity verification failed")]
    IntegrityFailed,
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("keychain error: {0}")]
    Keychain(#[from] KeychainError),
}

/// Granular Infisical-inspired Access Bundle attached to a Vault secret.
///
/// Enforced fail-closed by `AgentVaultBroker` inside `penta-proxy`:
/// empty `allowed_hosts` or empty `allowed_methods` denies outbound injection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessBundle {
    /// Allowed target host patterns (exact `api.example.com`, `127.0.0.1:3000`, or `*.example.com`).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Allowed HTTP methods (`GET`, `POST`, etc.; case-insensitive; empty = deny all).
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Allowed URL path prefixes (e.g., `/api/v1/`); empty allows any path on allowed hosts.
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
    /// Allowed MCP tool identifiers (`server.tool` or `tool`); empty denies MCP usage.
    #[serde(default)]
    pub allowed_mcp_tools: Vec<String>,
    /// Optional TTL expiration timestamp (epoch ms).
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    /// Optional maximum number of injections permitted before automatic lock.
    #[serde(default)]
    pub max_uses: Option<u64>,
}

impl AccessBundle {
    /// Fail-closed default bundle granting zero hosts, methods, or MCP tools.
    #[must_use]
    pub fn deny_all() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            allowed_methods: Vec::new(),
            allowed_path_prefixes: Vec::new(),
            allowed_mcp_tools: Vec::new(),
            expires_at_ms: None,
            max_uses: None,
        }
    }

    /// Convenience constructor for scoped HTTP API access.
    #[must_use]
    pub fn for_http(
        allowed_hosts: Vec<String>,
        allowed_methods: Vec<String>,
        allowed_path_prefixes: Vec<String>,
    ) -> Self {
        Self {
            allowed_hosts,
            allowed_methods,
            allowed_path_prefixes,
            allowed_mcp_tools: Vec::new(),
            expires_at_ms: None,
            max_uses: None,
        }
    }

    /// Check whether `(host_or_hostport, method, path)` is permitted by this Access Bundle.
    pub fn evaluate_http(
        &self,
        host: &str,
        method: &str,
        path: &str,
        now: u64,
        uses_so_far: u64,
    ) -> Result<(), String> {
        if let Some(exp) = self.expires_at_ms
            && now > exp
        {
            return Err("secret access bundle TTL has expired".to_string());
        }
        if let Some(limit) = self.max_uses
            && uses_so_far >= limit
        {
            return Err(format!(
                "secret use budget exhausted ({uses_so_far}/{limit})"
            ));
        }
        if self.allowed_hosts.is_empty() {
            return Err("access bundle has no allowed_hosts (fail-closed)".to_string());
        }
        if !self
            .allowed_hosts
            .iter()
            .any(|pat| host_matches_pattern(host, pat))
        {
            return Err(format!(
                "host '{host}' is not permitted by secret access bundle"
            ));
        }
        if self.allowed_methods.is_empty() {
            return Err("access bundle has no allowed_methods (fail-closed)".to_string());
        }
        if !self
            .allowed_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method))
        {
            return Err(format!(
                "HTTP method '{method}' is not permitted by secret access bundle"
            ));
        }
        if !self.allowed_path_prefixes.is_empty()
            && !self
                .allowed_path_prefixes
                .iter()
                .any(|prefix| path.starts_with(prefix))
        {
            return Err(format!(
                "path '{path}' does not match any allowed_path_prefixes"
            ));
        }
        Ok(())
    }

    /// Check whether an MCP tool invocation is permitted to use this secret.
    pub fn evaluate_mcp_tool(
        &self,
        tool_id: &str,
        now: u64,
        uses_so_far: u64,
    ) -> Result<(), String> {
        if let Some(exp) = self.expires_at_ms
            && now > exp
        {
            return Err("secret access bundle TTL has expired".to_string());
        }
        if let Some(limit) = self.max_uses
            && uses_so_far >= limit
        {
            return Err(format!(
                "secret use budget exhausted ({uses_so_far}/{limit})"
            ));
        }
        if self.allowed_mcp_tools.is_empty() {
            return Err("access bundle does not authorize any MCP tools (fail-closed)".to_string());
        }
        if !self
            .allowed_mcp_tools
            .iter()
            .any(|pat| pat == "*" || pat.eq_ignore_ascii_case(tool_id))
        {
            return Err(format!(
                "MCP tool '{tool_id}' is not permitted by secret access bundle"
            ));
        }
        Ok(())
    }
}

/// Sealed single version of a secret entry (ciphertext + nonce only; zero plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSecretVersion {
    pub version: u32,
    pub ciphertext_b64: String,
    pub nonce_b64: String,
    pub created_at_ms: u64,
    pub fingerprint_blake3: String,
}

/// Metadata & version stack for one secret inside `SecretVault`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSecretRecord {
    /// Canonical key `<env>/<path>/<name>` (e.g., `engagement/api/user_a_token`).
    pub canonical_key: String,
    pub env: String,
    pub folder: String,
    pub name: String,
    pub active_version: u32,
    pub versions: Vec<SealedSecretVersion>,
    pub bundle: AccessBundle,
    pub use_count: u64,
    pub revoked: bool,
}

/// Safe public summary of a secret record (guaranteed zero ciphertext and zero plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadataSummary {
    pub canonical_key: String,
    pub env: String,
    pub folder: String,
    pub name: String,
    pub active_version: u32,
    pub version_count: usize,
    pub use_count: u64,
    pub revoked: bool,
    pub allowed_hosts: Vec<String>,
    pub allowed_methods: Vec<String>,
    pub allowed_mcp_tools: Vec<String>,
}

/// Portable encrypted Vault snapshot (master key is NEVER serialized here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedVaultSnapshot {
    pub schema_version: u32,
    pub entries: BTreeMap<String, SealedSecretRecord>,
    pub checksum_blake3: String,
}

/// Hierarchical AES-256-GCM Secret Vault with `Zeroizing` master key material.
#[derive(Clone)]
pub struct SecretVault {
    master_key: Zeroizing<[u8; 32]>,
    entries: BTreeMap<String, SealedSecretRecord>,
}

impl std::fmt::Debug for SecretVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretVault")
            .field("secret_count", &self.entries.len())
            .field("keys", &self.entries.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl SecretVault {
    #[must_use]
    pub fn from_master_key(key: [u8; 32]) -> Self {
        Self {
            master_key: Zeroizing::new(key),
            entries: BTreeMap::new(),
        }
    }

    /// Generate a fresh random 256-bit ephemeral master key.
    #[must_use]
    pub fn generate_ephemeral() -> Self {
        let mut key = [0_u8; 32];
        rand::rng().fill_bytes(&mut key);
        Self::from_master_key(key)
    }

    /// Store or rotate a secret under `(env, folder, name)` with an explicit `AccessBundle`.
    pub fn put_secret(
        &mut self,
        env: &str,
        folder: &str,
        name: &str,
        plaintext: &str,
        bundle: AccessBundle,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let (clean_env, clean_folder, clean_name, canonical_key) =
            normalize_secret_key(env, folder, name)?;
        let next_version = self
            .entries
            .get(&canonical_key)
            .map_or(1, |r| r.versions.len() as u32 + 1);
        let sealed_version = self.seal_value(&canonical_key, next_version, plaintext)?;

        let record = self
            .entries
            .entry(canonical_key.clone())
            .or_insert_with(|| SealedSecretRecord {
                canonical_key: canonical_key.clone(),
                env: clean_env,
                folder: clean_folder,
                name: clean_name,
                active_version: next_version,
                versions: Vec::new(),
                bundle: bundle.clone(),
                use_count: 0,
                revoked: false,
            });
        record.versions.push(sealed_version);
        record.active_version = next_version;
        record.bundle = bundle;
        record.revoked = false;

        Ok(summarize(record))
    }

    /// Roll back an existing secret to a prior version (point-in-time recovery).
    pub fn rollback_secret(
        &mut self,
        canonical_key: &str,
        target_version: u32,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let rec = self
            .entries
            .get_mut(canonical_key)
            .ok_or_else(|| ProtectVaultError::NotFound(canonical_key.to_string()))?;
        if !rec.versions.iter().any(|v| v.version == target_version) {
            return Err(ProtectVaultError::VersionNotFound(
                canonical_key.to_string(),
                target_version,
            ));
        }
        rec.active_version = target_version;
        rec.revoked = false;
        Ok(summarize(rec))
    }

    /// Immediately revoke a secret so all future broker injections fail closed.
    pub fn revoke_secret(
        &mut self,
        canonical_key: &str,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let rec = self
            .entries
            .get_mut(canonical_key)
            .ok_or_else(|| ProtectVaultError::NotFound(canonical_key.to_string()))?;
        rec.revoked = true;
        Ok(summarize(rec))
    }

    /// Update only the Access Bundle for a secret without rotating its ciphertext.
    pub fn update_bundle(
        &mut self,
        canonical_key: &str,
        bundle: AccessBundle,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let rec = self
            .entries
            .get_mut(canonical_key)
            .ok_or_else(|| ProtectVaultError::NotFound(canonical_key.to_string()))?;
        rec.bundle = bundle;
        Ok(summarize(rec))
    }

    /// List safe metadata summaries for all secrets (optional environment filter).
    #[must_use]
    pub fn list_metadata(&self, env_filter: Option<&str>) -> Vec<SecretMetadataSummary> {
        self.entries
            .values()
            .filter(|r| env_filter.is_none_or(|e| r.env.eq_ignore_ascii_case(e)))
            .map(summarize)
            .collect()
    }

    /// Look up immutable record metadata & bundle.
    #[must_use]
    pub fn get_record(&self, canonical_key: &str) -> Option<&SealedSecretRecord> {
        self.entries.get(canonical_key)
    }

    /// Unseal the active version into a `Zeroizing<String>` buffer.
    ///
    /// Note: Callers should use `AgentVaultBroker` for AI/plugin traffic rather than passing
    /// unsealed values directly to LLM contexts.
    pub fn unseal_active(
        &self,
        canonical_key: &str,
    ) -> Result<Zeroizing<String>, ProtectVaultError> {
        let rec = self
            .entries
            .get(canonical_key)
            .ok_or_else(|| ProtectVaultError::NotFound(canonical_key.to_string()))?;
        let ver = rec
            .versions
            .iter()
            .find(|v| v.version == rec.active_version)
            .ok_or_else(|| {
                ProtectVaultError::VersionNotFound(canonical_key.to_string(), rec.active_version)
            })?;
        self.unseal_version(&rec.canonical_key, ver)
    }

    pub(crate) fn increment_use_count(&mut self, canonical_key: &str) {
        if let Some(rec) = self.entries.get_mut(canonical_key) {
            rec.use_count = rec.use_count.saturating_add(1);
        }
    }

    /// Export encrypted Vault state with a BLAKE3 integrity checksum (zero master key / zero plaintext).
    pub fn export_sealed_snapshot(&self) -> Result<SealedVaultSnapshot, ProtectVaultError> {
        let body = serde_json::to_vec(&self.entries)?;
        let checksum_blake3 = blake3::hash(&body).to_hex().to_string();
        Ok(SealedVaultSnapshot {
            schema_version: 1,
            entries: self.entries.clone(),
            checksum_blake3,
        })
    }

    /// Restore an encrypted Vault snapshot after verifying its BLAKE3 checksum.
    pub fn import_sealed_snapshot(
        master_key: [u8; 32],
        snapshot: SealedVaultSnapshot,
    ) -> Result<Self, ProtectVaultError> {
        let body = serde_json::to_vec(&snapshot.entries)?;
        let actual = blake3::hash(&body).to_hex().to_string();
        if actual != snapshot.checksum_blake3 {
            return Err(ProtectVaultError::IntegrityFailed);
        }
        Ok(Self {
            master_key: Zeroizing::new(master_key),
            entries: snapshot.entries,
        })
    }

    /// Persist all sealed Vault records into `WorkspaceStore` (`vault_secrets` table, zero plaintext).
    pub fn save_to_store(
        &self,
        store: &penta_core::WorkspaceStore,
    ) -> Result<usize, ProtectVaultError> {
        let ts = i64::try_from(now_ms()).unwrap_or(0);
        for rec in self.entries.values() {
            let sealed_json = serde_json::to_string(rec)?;
            store
                .upsert_vault_secret_row(&penta_core::VaultSecretRow {
                    canonical_key: rec.canonical_key.clone(),
                    env: rec.env.clone(),
                    folder: rec.folder.clone(),
                    name: rec.name.clone(),
                    sealed_record_json: sealed_json,
                    updated_at_ms: ts,
                })
                .map_err(|_| ProtectVaultError::IntegrityFailed)?;
        }
        Ok(self.entries.len())
    }

    /// Restore a `SecretVault` from `WorkspaceStore` (`vault_secrets` table) using the caller's master key.
    pub fn load_from_store(
        master_key: [u8; 32],
        store: &penta_core::WorkspaceStore,
    ) -> Result<Self, ProtectVaultError> {
        let rows = store
            .list_vault_secret_rows()
            .map_err(|_| ProtectVaultError::IntegrityFailed)?;
        let mut entries = BTreeMap::new();
        for row in rows {
            let rec: SealedSecretRecord = serde_json::from_str(&row.sealed_record_json)?;
            entries.insert(rec.canonical_key.clone(), rec);
        }
        Ok(Self {
            master_key: Zeroizing::new(master_key),
            entries,
        })
    }

    /// Seal this vault's 256-bit master key into a [`MasterKeySealer`] (e.g., OS Keychain).
    pub fn seal_master_key(
        &self,
        workspace_id: &str,
        sealer: &dyn MasterKeySealer,
    ) -> Result<(), ProtectVaultError> {
        sealer.store_master_key(workspace_id, &self.master_key)?;
        Ok(())
    }

    /// Open a workspace Vault using a [`MasterKeySealer`]: loads the sealed master key if present,
    /// or generates & seals a fresh 256-bit master key on first run, then restores SQLite rows.
    pub fn load_or_create_with_sealer(
        workspace_id: &str,
        sealer: &dyn MasterKeySealer,
        store: &penta_core::WorkspaceStore,
    ) -> Result<Self, ProtectVaultError> {
        let master_key = match sealer.load_master_key(workspace_id) {
            Ok(key) => key,
            Err(KeychainError::KeyNotFound(_)) => {
                let mut fresh = Zeroizing::new([0_u8; 32]);
                rand::rng().fill_bytes(fresh.as_mut());
                sealer.store_master_key(workspace_id, &fresh)?;
                fresh
            }
            Err(err) => return Err(ProtectVaultError::Keychain(err)),
        };
        Self::load_from_store(*master_key, store)
    }

    /// Convenience wrapper sealing/loading the Vault master key via the native OS Keychain
    /// (macOS Keychain, Windows Credential Manager, or Linux Secret Service).
    pub fn load_or_create_with_os_keychain(
        workspace_id: &str,
        store: &penta_core::WorkspaceStore,
    ) -> Result<Self, ProtectVaultError> {
        let sealer = OsKeychainSealer::default();
        Self::load_or_create_with_sealer(workspace_id, &sealer, store)
    }

    fn seal_value(
        &self,
        canonical_key: &str,
        version: u32,
        plaintext: &str,
    ) -> Result<SealedSecretVersion, ProtectVaultError> {
        let cipher = Aes256Gcm::new((&*self.master_key).into());
        let mut nonce_bytes = [0_u8; 12];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = format!("penta.vault.{canonical_key}.v{version}");
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| ProtectVaultError::EncryptFailed)?;
        let fp = blake3::hash(plaintext.as_bytes()).to_hex().to_string();
        Ok(SealedSecretVersion {
            version,
            ciphertext_b64: STANDARD.encode(ct),
            nonce_b64: STANDARD.encode(nonce_bytes),
            created_at_ms: now_ms(),
            fingerprint_blake3: fp,
        })
    }

    fn unseal_version(
        &self,
        canonical_key: &str,
        ver: &SealedSecretVersion,
    ) -> Result<Zeroizing<String>, ProtectVaultError> {
        let ct = STANDARD.decode(&ver.ciphertext_b64)?;
        let nonce_bytes = STANDARD.decode(&ver.nonce_b64)?;
        if nonce_bytes.len() != 12 {
            return Err(ProtectVaultError::DecryptFailed);
        }
        let cipher = Aes256Gcm::new((&*self.master_key).into());
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = format!("penta.vault.{canonical_key}.v{}", ver.version);
        let plain = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| ProtectVaultError::DecryptFailed)?;
        let s = String::from_utf8(plain).map_err(|_| ProtectVaultError::DecryptFailed)?;
        Ok(Zeroizing::new(s))
    }
}

fn summarize(rec: &SealedSecretRecord) -> SecretMetadataSummary {
    SecretMetadataSummary {
        canonical_key: rec.canonical_key.clone(),
        env: rec.env.clone(),
        folder: rec.folder.clone(),
        name: rec.name.clone(),
        active_version: rec.active_version,
        version_count: rec.versions.len(),
        use_count: rec.use_count,
        revoked: rec.revoked,
        allowed_hosts: rec.bundle.allowed_hosts.clone(),
        allowed_methods: rec.bundle.allowed_methods.clone(),
        allowed_mcp_tools: rec.bundle.allowed_mcp_tools.clone(),
    }
}

pub(crate) fn normalize_secret_key(
    env: &str,
    folder: &str,
    name: &str,
) -> Result<(String, String, String, String), ProtectVaultError> {
    let clean_env = env.trim().to_ascii_lowercase();
    let clean_folder = folder.trim().trim_matches('/').to_ascii_lowercase();
    let clean_name = name.trim().to_ascii_lowercase();
    if !is_safe_segment(&clean_env) {
        return Err(ProtectVaultError::InvalidRef(
            env.to_string(),
            "env must be 1..32 lowercase alphanumerics, `_`, or `-`".to_string(),
        ));
    }
    if !clean_folder.is_empty()
        && !clean_folder
            .split('/')
            .all(|seg| !seg.is_empty() && is_safe_segment(seg))
    {
        return Err(ProtectVaultError::InvalidRef(
            folder.to_string(),
            "folder segments must be lowercase alphanumerics, `_`, or `-`".to_string(),
        ));
    }
    if !is_safe_segment(&clean_name) {
        return Err(ProtectVaultError::InvalidRef(
            name.to_string(),
            "secret name must be 1..32 lowercase alphanumerics, `_`, or `-`".to_string(),
        ));
    }
    let canonical = if clean_folder.is_empty() {
        format!("{clean_env}/{clean_name}")
    } else {
        format!("{clean_env}/{clean_folder}/{clean_name}")
    };
    Ok((clean_env, clean_folder, clean_name, canonical))
}

fn is_safe_segment(seg: &str) -> bool {
    (1..=48).contains(&seg.len())
        && seg
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// Match a concrete `host` or `host:port` against an `AccessBundle` pattern.
#[must_use]
pub fn host_matches_pattern(actual: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    let act = actual.trim().to_ascii_lowercase();
    if pat.is_empty() || act.is_empty() {
        return false;
    }
    // If pattern specifies an explicit port, require exact host:port match
    if pat.contains(':') {
        return act == pat;
    }
    // Strip port from actual when pattern has no port
    let act_host = act.split(':').next().unwrap_or(&act);
    if let Some(suffix) = pat.strip_prefix("*.") {
        act_host.len() > suffix.len() + 1
            && act_host.ends_with(suffix)
            && act_host.as_bytes()[act_host.len() - suffix.len() - 1] == b'.'
    } else {
        act_host == pat
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_rotate_rollback_and_snapshot_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        let key = [42_u8; 32];
        let mut vault = SecretVault::from_master_key(key);
        let bundle = AccessBundle::for_http(
            vec!["api.lab.local".to_string()],
            vec!["GET".to_string()],
            vec!["/api/".to_string()],
        );
        let m1 = vault.put_secret("engagement", "api", "token", "secret-v1", bundle.clone())?;
        assert_eq!(m1.active_version, 1);
        assert_eq!(
            vault.unseal_active("engagement/api/token")?.as_str(),
            "secret-v1"
        );

        let m2 = vault.put_secret("engagement", "api", "token", "secret-v2", bundle)?;
        assert_eq!(m2.active_version, 2);
        assert_eq!(
            vault.unseal_active("engagement/api/token")?.as_str(),
            "secret-v2"
        );

        vault.rollback_secret("engagement/api/token", 1)?;
        assert_eq!(
            vault.unseal_active("engagement/api/token")?.as_str(),
            "secret-v1"
        );

        let snap = vault.export_sealed_snapshot()?;
        let restored = SecretVault::import_sealed_snapshot(key, snap)?;
        assert_eq!(
            restored.unseal_active("engagement/api/token")?.as_str(),
            "secret-v1"
        );
        // Debug output must never leak plaintext
        let dbg = format!("{restored:?}");
        assert!(!dbg.contains("secret-v1"));
        Ok(())
    }

    #[test]
    fn access_bundle_fails_closed_and_enforces_host_method_path() {
        let empty = AccessBundle::deny_all();
        assert!(
            empty
                .evaluate_http("api.example.com", "GET", "/", 100, 0)
                .is_err()
        );

        let bundle = AccessBundle::for_http(
            vec!["*.example.com".to_string()],
            vec!["GET".to_string()],
            vec!["/v1/".to_string()],
        );
        assert!(
            bundle
                .evaluate_http("api.example.com:443", "GET", "/v1/users", 100, 0)
                .is_ok()
        );
        assert!(
            bundle
                .evaluate_http("evil.com", "GET", "/v1/users", 100, 0)
                .is_err()
        );
        assert!(
            bundle
                .evaluate_http("api.example.com", "DELETE", "/v1/users", 100, 0)
                .is_err()
        );
        assert!(
            bundle
                .evaluate_http("api.example.com", "GET", "/admin/", 100, 0)
                .is_err()
        );
    }

    #[test]
    fn vault_persists_to_sqlite_with_key_sealer_and_reloads()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = penta_core::WorkspaceStore::open_in_memory()?;
        let sealer = crate::keychain::InMemoryKeySealer::new();

        let mut v1 = SecretVault::load_or_create_with_sealer("ws-keychain-test", &sealer, &store)?;
        v1.put_secret(
            "prod",
            "api",
            "stripe_key",
            "sk_live_test_secret_value",
            AccessBundle::for_http(
                vec!["api.stripe.com".to_string()],
                vec!["POST".to_string()],
                vec![],
            ),
        )?;
        assert_eq!(v1.save_to_store(&store)?, 1);

        let v2 = SecretVault::load_or_create_with_sealer("ws-keychain-test", &sealer, &store)?;
        assert_eq!(
            v2.unseal_active("prod/api/stripe_key")?.as_str(),
            "sk_live_test_secret_value"
        );
        Ok(())
    }
}
