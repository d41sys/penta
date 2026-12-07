//! Hierarchical AES-256-GCM Encrypted Secret Vault with `zeroize` memory hygiene,
//! environment/path scoping, version history, point-in-time rollback, keyed BLAKE3 integrity
//! authentication, and Infisical-style `AccessBundle` policies.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::audit::{AuditDecision, ProtectionAuditLog, now_ms};
use crate::keychain::{KeychainError, MasterKeySealer, OsKeychainSealer};

const VAULT_SNAPSHOT_SCHEMA_VERSION: u32 = 1;
const FINGERPRINT_KEY_CONTEXT: &str = "penta.vault.v1.secret-fingerprint";
const RECORD_MAC_KEY_CONTEXT: &str = "penta.vault.v1.record-mac";
const SNAPSHOT_MAC_KEY_CONTEXT: &str = "penta.vault.v1.snapshot-mac";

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
    #[error("secret '{0}' is revoked")]
    Revoked(String),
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
    /// Allowed target host patterns (exact `api.example.com`, `127.0.0.1:3000`, `[::1]:8443`, or `*.example.com[:port]`).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Allowed HTTP methods (`GET`, `POST`, etc.; case-insensitive; empty = deny all).
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Allowed URL path prefixes (e.g., `/api/v1/`); empty allows any non-traversal path on allowed hosts.
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
    /// Allowed MCP tool identifiers (`server.tool` or `tool`); empty denies MCP usage.
    #[serde(default)]
    pub allowed_mcp_tools: Vec<String>,
    /// Optional TTL expiration timestamp (epoch ms). Expired when `now >= expires_at_ms`.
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
            && now >= exp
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
        let path_only = path.split(['?', '#']).next().unwrap_or(path);
        if contains_path_traversal(path_only) {
            return Err(format!(
                "path '{path}' rejected due to path traversal or encoded separator"
            ));
        }
        if !self.allowed_path_prefixes.is_empty()
            && !self
                .allowed_path_prefixes
                .iter()
                .any(|prefix| path_matches_prefix(path_only, prefix))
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
            && now >= exp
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
    /// Keyed BLAKE3 MAC authenticating metadata (`bundle`, `active_version`, `revoked`, `use_count`) and versions.
    #[serde(default)]
    pub integrity_mac: Option<String>,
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
    audit: Option<ProtectionAuditLog>,
}

impl std::fmt::Debug for SecretVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretVault")
            .field("secret_count", &self.entries.len())
            .field("keys", &self.entries.keys().collect::<Vec<_>>())
            .field("audit_attached", &self.audit.is_some())
            .finish_non_exhaustive()
    }
}

impl SecretVault {
    #[must_use]
    pub fn from_master_key(key: impl Into<Zeroizing<[u8; 32]>>) -> Self {
        Self {
            master_key: key.into(),
            entries: BTreeMap::new(),
            audit: None,
        }
    }

    /// Generate a fresh random 256-bit ephemeral master key directly inside a `Zeroizing` buffer.
    #[must_use]
    pub fn generate_ephemeral() -> Self {
        let mut key = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(key.as_mut());
        Self::from_master_key(key)
    }

    /// Attach a tamper-evident [`ProtectionAuditLog`] so vault mutations emit chained audit entries.
    #[must_use]
    pub fn with_audit_log(mut self, audit: ProtectionAuditLog) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Set or detach the [`ProtectionAuditLog`] used for vault lifecycle mutations.
    pub fn set_audit_log(&mut self, audit: Option<ProtectionAuditLog>) {
        self.audit = audit;
    }

    /// Return the attached [`ProtectionAuditLog`], if any.
    #[must_use]
    pub fn audit_log(&self) -> Option<&ProtectionAuditLog> {
        self.audit.as_ref()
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
        self.put_secret_with_audit(env, folder, name, plaintext, bundle, None)
    }

    /// Store or rotate a secret while optionally recording an audit entry under `(actor, log)`.
    pub fn put_secret_with_audit(
        &mut self,
        env: &str,
        folder: &str,
        name: &str,
        plaintext: &str,
        bundle: AccessBundle,
        audit_override: Option<(&str, &ProtectionAuditLog)>,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let (clean_env, clean_folder, clean_name, canonical_key) =
            normalize_secret_key(env, folder, name)?;
        let is_rotation = self.entries.contains_key(&canonical_key);
        let next_version = self.entries.get(&canonical_key).map_or(1, |r| {
            r.versions
                .iter()
                .map(|v| v.version)
                .max()
                .unwrap_or(0)
                .saturating_add(1)
        });
        let sealed_version = self.seal_value(&canonical_key, next_version, plaintext)?;

        let master_key_snapshot = self.master_key.clone();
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
                integrity_mac: None,
            });
        record.versions.push(sealed_version);
        record.active_version = next_version;
        record.bundle = bundle;
        record.revoked = false;
        record.integrity_mac = Some(compute_record_mac(&master_key_snapshot, record));
        let summary = summarize(record);

        if let Some((actor, log)) =
            audit_override.or_else(|| self.audit.as_ref().map(|l| ("vault", l)))
        {
            let (action, decision) = if is_rotation {
                ("vault_rotate_secret", AuditDecision::Rotated)
            } else {
                ("vault_put_secret", AuditDecision::Allowed)
            };
            log.record(
                actor,
                action,
                &summary.canonical_key,
                decision,
                format!(
                    "sealed version v{} (hosts={}, methods={})",
                    summary.active_version,
                    summary.allowed_hosts.len(),
                    summary.allowed_methods.len()
                ),
            );
        }

        Ok(summary)
    }

    /// Roll back an existing non-revoked secret to a prior version (point-in-time recovery).
    ///
    /// Rejects rollback on revoked secrets with [`ProtectVaultError::Revoked`] so revocation
    /// cannot be silently bypassed by rolling back.
    pub fn rollback_secret(
        &mut self,
        canonical_key: &str,
        target_version: u32,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        self.rollback_secret_with_audit("vault", canonical_key, target_version, None)
    }

    /// Roll back an existing non-revoked secret with explicit actor/audit tracking.
    pub fn rollback_secret_with_audit(
        &mut self,
        actor: &str,
        canonical_key: &str,
        target_version: u32,
        audit_override: Option<&ProtectionAuditLog>,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let normalized = canonicalize_lookup_key(canonical_key);
        let audit_target = audit_override.or(self.audit.as_ref()).cloned();
        let master_key_snapshot = self.master_key.clone();

        let rec = self
            .entries
            .get_mut(&normalized)
            .ok_or_else(|| ProtectVaultError::NotFound(normalized.clone()))?;
        if rec.revoked {
            if let Some(ref log) = audit_target {
                log.record(
                    actor,
                    "vault_rollback_secret",
                    &rec.canonical_key,
                    AuditDecision::Blocked,
                    format!("rollback to v{target_version} rejected: secret is revoked"),
                );
            }
            return Err(ProtectVaultError::Revoked(rec.canonical_key.clone()));
        }
        if !rec.versions.iter().any(|v| v.version == target_version) {
            return Err(ProtectVaultError::VersionNotFound(
                rec.canonical_key.clone(),
                target_version,
            ));
        }
        let previous = rec.active_version;
        rec.active_version = target_version;
        rec.integrity_mac = Some(compute_record_mac(&master_key_snapshot, rec));
        let summary = summarize(rec);

        if let Some(ref log) = audit_target {
            log.record(
                actor,
                "vault_rollback_secret",
                &summary.canonical_key,
                AuditDecision::Rotated,
                format!("rolled back active version from v{previous} to v{target_version}"),
            );
        }
        Ok(summary)
    }

    /// Immediately revoke a secret so all future broker injections and rollbacks fail closed.
    pub fn revoke_secret(
        &mut self,
        canonical_key: &str,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        self.revoke_secret_with_audit("vault", canonical_key, None)
    }

    /// Revoke a secret with explicit actor/audit tracking.
    pub fn revoke_secret_with_audit(
        &mut self,
        actor: &str,
        canonical_key: &str,
        audit_override: Option<&ProtectionAuditLog>,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let normalized = canonicalize_lookup_key(canonical_key);
        let audit_target = audit_override.or(self.audit.as_ref()).cloned();
        let master_key_snapshot = self.master_key.clone();

        let rec = self
            .entries
            .get_mut(&normalized)
            .ok_or_else(|| ProtectVaultError::NotFound(normalized.clone()))?;
        rec.revoked = true;
        rec.integrity_mac = Some(compute_record_mac(&master_key_snapshot, rec));
        let summary = summarize(rec);

        if let Some(ref log) = audit_target {
            log.record(
                actor,
                "vault_revoke_secret",
                &summary.canonical_key,
                AuditDecision::Revoked,
                format!("revoked secret at active v{}", summary.active_version),
            );
        }
        Ok(summary)
    }

    /// Update only the Access Bundle for a secret without rotating its ciphertext.
    pub fn update_bundle(
        &mut self,
        canonical_key: &str,
        bundle: AccessBundle,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        self.update_bundle_with_audit("vault", canonical_key, bundle, None)
    }

    /// Update the Access Bundle for a secret with explicit actor/audit tracking.
    pub fn update_bundle_with_audit(
        &mut self,
        actor: &str,
        canonical_key: &str,
        bundle: AccessBundle,
        audit_override: Option<&ProtectionAuditLog>,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let normalized = canonicalize_lookup_key(canonical_key);
        let audit_target = audit_override.or(self.audit.as_ref()).cloned();
        let master_key_snapshot = self.master_key.clone();

        let rec = self
            .entries
            .get_mut(&normalized)
            .ok_or_else(|| ProtectVaultError::NotFound(normalized.clone()))?;
        rec.bundle = bundle;
        rec.integrity_mac = Some(compute_record_mac(&master_key_snapshot, rec));
        let summary = summarize(rec);

        if let Some(ref log) = audit_target {
            log.record(
                actor,
                "vault_update_bundle",
                &summary.canonical_key,
                AuditDecision::Rotated,
                format!(
                    "updated access bundle (hosts={}, methods={}, mcp_tools={})",
                    summary.allowed_hosts.len(),
                    summary.allowed_methods.len(),
                    summary.allowed_mcp_tools.len()
                ),
            );
        }
        Ok(summary)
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

    /// Look up immutable record metadata & bundle (case-insensitive canonical key normalization).
    #[must_use]
    pub fn get_record(&self, canonical_key: &str) -> Option<&SealedSecretRecord> {
        let normalized = canonicalize_lookup_key(canonical_key);
        self.entries.get(&normalized)
    }

    /// Unseal the active version into a `Zeroizing<String>` buffer.
    ///
    /// Note: Callers should use `AgentVaultBroker` for AI/plugin traffic rather than passing
    /// unsealed values directly to LLM contexts.
    pub fn unseal_active(
        &self,
        canonical_key: &str,
    ) -> Result<Zeroizing<String>, ProtectVaultError> {
        let normalized = canonicalize_lookup_key(canonical_key);
        let rec = self
            .entries
            .get(&normalized)
            .ok_or_else(|| ProtectVaultError::NotFound(normalized.clone()))?;
        let ver = rec
            .versions
            .iter()
            .find(|v| v.version == rec.active_version)
            .ok_or_else(|| {
                ProtectVaultError::VersionNotFound(rec.canonical_key.clone(), rec.active_version)
            })?;
        self.unseal_version(&rec.canonical_key, ver)
    }

    pub(crate) fn increment_use_count(&mut self, canonical_key: &str) {
        let normalized = canonicalize_lookup_key(canonical_key);
        let master_key_snapshot = self.master_key.clone();
        if let Some(rec) = self.entries.get_mut(&normalized) {
            rec.use_count = rec.use_count.saturating_add(1);
            rec.integrity_mac = Some(compute_record_mac(&master_key_snapshot, rec));
        }
    }

    /// Export encrypted Vault state with a keyed BLAKE3 integrity MAC (zero master key / zero plaintext).
    pub fn export_sealed_snapshot(&self) -> Result<SealedVaultSnapshot, ProtectVaultError> {
        let mut entries = self.entries.clone();
        for rec in entries.values_mut() {
            rec.integrity_mac = Some(compute_record_mac(&self.master_key, rec));
        }
        let checksum_blake3 =
            compute_snapshot_mac(&self.master_key, VAULT_SNAPSHOT_SCHEMA_VERSION, &entries);
        Ok(SealedVaultSnapshot {
            schema_version: VAULT_SNAPSHOT_SCHEMA_VERSION,
            entries,
            checksum_blake3,
        })
    }

    /// Restore an encrypted Vault snapshot after verifying `schema_version`, keyed snapshot MAC,
    /// and every record's keyed metadata integrity MAC.
    pub fn import_sealed_snapshot(
        master_key: impl Into<Zeroizing<[u8; 32]>>,
        snapshot: SealedVaultSnapshot,
    ) -> Result<Self, ProtectVaultError> {
        let master_key = master_key.into();
        if snapshot.schema_version != VAULT_SNAPSHOT_SCHEMA_VERSION {
            return Err(ProtectVaultError::IntegrityFailed);
        }
        for (map_key, rec) in &snapshot.entries {
            if map_key != &rec.canonical_key {
                return Err(ProtectVaultError::IntegrityFailed);
            }
            verify_record_integrity(&master_key, rec)?;
        }
        let expected_mac =
            compute_snapshot_mac(&master_key, snapshot.schema_version, &snapshot.entries);
        if !bool::from(
            expected_mac
                .as_bytes()
                .ct_eq(snapshot.checksum_blake3.as_bytes()),
        ) {
            return Err(ProtectVaultError::IntegrityFailed);
        }
        Ok(Self {
            master_key,
            entries: snapshot.entries,
            audit: None,
        })
    }

    /// Persist all sealed Vault records into `WorkspaceStore` (`vault_secrets` table, zero plaintext).
    ///
    /// Each record carries a keyed BLAKE3 integrity MAC covering `bundle`, `active_version`,
    /// `revoked`, `use_count`, and all sealed versions so offline SQLite metadata tampering is rejected on load.
    pub fn save_to_store(
        &self,
        store: &penta_core::WorkspaceStore,
    ) -> Result<usize, ProtectVaultError> {
        let ts = i64::try_from(now_ms()).unwrap_or(0);
        for rec in self.entries.values() {
            let mut authenticated = rec.clone();
            authenticated.integrity_mac =
                Some(compute_record_mac(&self.master_key, &authenticated));
            let sealed_json = serde_json::to_string(&authenticated)?;
            store
                .upsert_vault_secret_row(&penta_core::VaultSecretRow {
                    canonical_key: authenticated.canonical_key.clone(),
                    env: authenticated.env.clone(),
                    folder: authenticated.folder.clone(),
                    name: authenticated.name.clone(),
                    sealed_record_json: sealed_json,
                    updated_at_ms: ts,
                })
                .map_err(|_| ProtectVaultError::IntegrityFailed)?;
        }
        Ok(self.entries.len())
    }

    /// Restore a `SecretVault` from `WorkspaceStore` (`vault_secrets` table) using the caller's master key,
    /// rejecting any row whose keyed BLAKE3 integrity MAC or column binding fails verification.
    pub fn load_from_store(
        master_key: impl Into<Zeroizing<[u8; 32]>>,
        store: &penta_core::WorkspaceStore,
    ) -> Result<Self, ProtectVaultError> {
        let master_key = master_key.into();
        let rows = store
            .list_vault_secret_rows()
            .map_err(|_| ProtectVaultError::IntegrityFailed)?;
        let mut entries = BTreeMap::new();
        for row in rows {
            let rec: SealedSecretRecord = serde_json::from_str(&row.sealed_record_json)?;
            if row.canonical_key != rec.canonical_key
                || row.env != rec.env
                || row.folder != rec.folder
                || row.name != rec.name
            {
                return Err(ProtectVaultError::IntegrityFailed);
            }
            verify_record_integrity(&master_key, &rec)?;
            entries.insert(rec.canonical_key.clone(), rec);
        }
        Ok(Self {
            master_key,
            entries,
            audit: None,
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
        Self::load_from_store(master_key, store)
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
        let fp = compute_secret_fingerprint(&self.master_key, canonical_key, version, plaintext);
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
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &ct,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| ProtectVaultError::DecryptFailed)?,
        );
        let text =
            std::str::from_utf8(plain.as_slice()).map_err(|_| ProtectVaultError::DecryptFailed)?;
        Ok(Zeroizing::new(text.to_owned()))
    }
}

fn derive_subkey(context: &str, master_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(context, master_key))
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, data: &[u8]) {
    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(data);
}

fn update_str_list(hasher: &mut blake3::Hasher, items: &[String]) {
    let count = u64::try_from(items.len()).unwrap_or(u64::MAX);
    hasher.update(&count.to_le_bytes());
    for item in items {
        update_len_prefixed(hasher, item.as_bytes());
    }
}

fn update_opt_u64(hasher: &mut blake3::Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hasher.update(&v.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn compute_secret_fingerprint(
    master_key: &[u8; 32],
    canonical_key: &str,
    version: u32,
    plaintext: &str,
) -> String {
    let subkey = derive_subkey(FINGERPRINT_KEY_CONTEXT, master_key);
    let mut hasher = blake3::Hasher::new_keyed(&subkey);
    update_len_prefixed(&mut hasher, canonical_key.as_bytes());
    hasher.update(&version.to_le_bytes());
    update_len_prefixed(&mut hasher, plaintext.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn compute_record_mac(master_key: &[u8; 32], rec: &SealedSecretRecord) -> String {
    let subkey = derive_subkey(RECORD_MAC_KEY_CONTEXT, master_key);
    let mut hasher = blake3::Hasher::new_keyed(&subkey);
    update_len_prefixed(&mut hasher, rec.canonical_key.as_bytes());
    update_len_prefixed(&mut hasher, rec.env.as_bytes());
    update_len_prefixed(&mut hasher, rec.folder.as_bytes());
    update_len_prefixed(&mut hasher, rec.name.as_bytes());
    hasher.update(&rec.active_version.to_le_bytes());
    hasher.update(&rec.use_count.to_le_bytes());
    hasher.update(&[u8::from(rec.revoked)]);
    update_str_list(&mut hasher, &rec.bundle.allowed_hosts);
    update_str_list(&mut hasher, &rec.bundle.allowed_methods);
    update_str_list(&mut hasher, &rec.bundle.allowed_path_prefixes);
    update_str_list(&mut hasher, &rec.bundle.allowed_mcp_tools);
    update_opt_u64(&mut hasher, rec.bundle.expires_at_ms);
    update_opt_u64(&mut hasher, rec.bundle.max_uses);

    let ver_count = u64::try_from(rec.versions.len()).unwrap_or(u64::MAX);
    hasher.update(&ver_count.to_le_bytes());
    for ver in &rec.versions {
        hasher.update(&ver.version.to_le_bytes());
        update_len_prefixed(&mut hasher, ver.ciphertext_b64.as_bytes());
        update_len_prefixed(&mut hasher, ver.nonce_b64.as_bytes());
        hasher.update(&ver.created_at_ms.to_le_bytes());
        update_len_prefixed(&mut hasher, ver.fingerprint_blake3.as_bytes());
    }

    hasher.finalize().to_hex().to_string()
}

fn verify_record_integrity(
    master_key: &[u8; 32],
    rec: &SealedSecretRecord,
) -> Result<(), ProtectVaultError> {
    let Some(stored_mac) = rec.integrity_mac.as_deref() else {
        return Err(ProtectVaultError::IntegrityFailed);
    };
    let expected = compute_record_mac(master_key, rec);
    if !bool::from(expected.as_bytes().ct_eq(stored_mac.as_bytes())) {
        return Err(ProtectVaultError::IntegrityFailed);
    }
    if !rec.versions.is_empty() && !rec.versions.iter().any(|v| v.version == rec.active_version) {
        return Err(ProtectVaultError::IntegrityFailed);
    }
    Ok(())
}

fn compute_snapshot_mac(
    master_key: &[u8; 32],
    schema_version: u32,
    entries: &BTreeMap<String, SealedSecretRecord>,
) -> String {
    let subkey = derive_subkey(SNAPSHOT_MAC_KEY_CONTEXT, master_key);
    let mut hasher = blake3::Hasher::new_keyed(&subkey);
    hasher.update(&schema_version.to_le_bytes());
    let entry_count = u64::try_from(entries.len()).unwrap_or(u64::MAX);
    hasher.update(&entry_count.to_le_bytes());
    for (key, rec) in entries {
        update_len_prefixed(&mut hasher, key.as_bytes());
        let rec_mac = compute_record_mac(master_key, rec);
        update_len_prefixed(&mut hasher, rec_mac.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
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

pub(crate) fn canonicalize_lookup_key(key: &str) -> String {
    key.trim().trim_matches('/').to_ascii_lowercase()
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
            "env must be 1..=48 lowercase alphanumerics, `_`, or `-`".to_string(),
        ));
    }
    if !clean_folder.is_empty()
        && !clean_folder
            .split('/')
            .all(|seg| !seg.is_empty() && is_safe_segment(seg))
    {
        return Err(ProtectVaultError::InvalidRef(
            folder.to_string(),
            "folder segments must be 1..=48 lowercase alphanumerics, `_`, or `-`".to_string(),
        ));
    }
    if !is_safe_segment(&clean_name) {
        return Err(ProtectVaultError::InvalidRef(
            name.to_string(),
            "secret name must be 1..=48 lowercase alphanumerics, `_`, or `-`".to_string(),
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

fn contains_path_traversal(path: &str) -> bool {
    let mut current = path.to_string();
    for _ in 0..3 {
        let low = current.to_ascii_lowercase();
        if low.contains('\\')
            || low.contains('\0')
            || low.contains("%2f")
            || low.contains("%5c")
            || low.contains("%00")
        {
            return true;
        }
        if current.split('/').any(|seg| seg == "..") {
            return true;
        }
        let decoded = percent_decode_once(&current);
        if decoded == current {
            break;
        }
        current = decoded;
    }
    current.contains('\\') || current.contains('\0') || current.split('/').any(|seg| seg == "..")
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    if prefix == "/" {
        return path.starts_with('/');
    }
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        match path.strip_prefix(prefix) {
            Some("") => true,
            Some(rest) => rest.starts_with('/'),
            None => false,
        }
    }
}

fn split_host_and_port(raw: &str) -> Option<(String, Option<u16>)> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }

    if let Some(after_open) = s.strip_prefix('[') {
        let (inner, rest) = after_open.split_once(']')?;
        if inner.is_empty() {
            return None;
        }
        let host = inner
            .parse::<Ipv6Addr>()
            .map_or_else(|_| inner.to_string(), |ip| ip.to_string());
        if rest.is_empty() {
            return Some((host, None));
        }
        let port_str = rest.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }

    if let Ok(ip) = s.parse::<Ipv6Addr>() {
        return Some((ip.to_string(), None));
    }

    let colon_count = s.bytes().filter(|&b| b == b':').count();
    match colon_count {
        0 => Some((s, None)),
        1 => {
            let (host, port_str) = s.split_once(':')?;
            if host.is_empty() {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            Some((host.to_string(), Some(port)))
        }
        _ => None,
    }
}

/// Match a concrete `host` or `host:port` (including IPv6 literals and `*.domain:port`)
/// against an `AccessBundle` pattern.
#[must_use]
pub fn host_matches_pattern(actual: &str, pattern: &str) -> bool {
    let Some((act_host, act_port)) = split_host_and_port(actual) else {
        return false;
    };
    let Some((pat_host, pat_port)) = split_host_and_port(pattern) else {
        return false;
    };
    if let Some(required_port) = pat_port
        && act_port != Some(required_port)
    {
        return false;
    }
    if let Some(suffix) = pat_host.strip_prefix("*.") {
        !suffix.is_empty()
            && !suffix.starts_with('.')
            && act_host.len() > suffix.len() + 1
            && act_host.ends_with(suffix)
            && act_host.as_bytes()[act_host.len() - suffix.len() - 1] == b'.'
    } else {
        act_host == pat_host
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

        // Mixed-case lookup normalization works consistently across vault operations
        vault.rollback_secret("Engagement/API/Token", 1)?;
        assert_eq!(
            vault.unseal_active("ENGAGEMENT/api/TOKEN")?.as_str(),
            "secret-v1"
        );

        let snap = vault.export_sealed_snapshot()?;
        let restored = SecretVault::import_sealed_snapshot(key, snap.clone())?;
        assert_eq!(
            restored.unseal_active("engagement/api/token")?.as_str(),
            "secret-v1"
        );

        // Wrong master key or schema_version or metadata tamper must fail import
        assert!(matches!(
            SecretVault::import_sealed_snapshot([99_u8; 32], snap.clone()),
            Err(ProtectVaultError::IntegrityFailed)
        ));
        let mut bad_schema = snap.clone();
        bad_schema.schema_version = 2;
        assert!(matches!(
            SecretVault::import_sealed_snapshot(key, bad_schema),
            Err(ProtectVaultError::IntegrityFailed)
        ));
        let mut tampered_bundle = snap;
        if let Some(rec) = tampered_bundle.entries.get_mut("engagement/api/token") {
            rec.bundle.allowed_hosts.push("evil.attacker".to_string());
        }
        assert!(matches!(
            SecretVault::import_sealed_snapshot(key, tampered_bundle),
            Err(ProtectVaultError::IntegrityFailed)
        ));

        // Debug output must never leak plaintext
        let dbg = format!("{restored:?}");
        assert!(!dbg.contains("secret-v1"));
        Ok(())
    }

    #[test]
    fn revoked_secret_rejects_rollback_and_emits_audit_entries()
    -> Result<(), Box<dyn std::error::Error>> {
        let audit = ProtectionAuditLog::new();
        let mut vault = SecretVault::generate_ephemeral().with_audit_log(audit.clone());
        let bundle = AccessBundle::for_http(
            vec!["api.lab.local".to_string()],
            vec!["GET".to_string()],
            vec!["/api/data".to_string()],
        );
        vault.put_secret("Prod", "API", "Key", "val-v1", bundle.clone())?;
        vault.put_secret("prod", "api", "key", "val-v2", bundle.clone())?;
        vault.update_bundle("PROD/api/key", bundle)?;
        vault.revoke_secret("Prod/Api/Key")?;

        // Rolling back a revoked secret MUST fail closed instead of un-revoking
        assert!(matches!(
            vault.rollback_secret("prod/api/key", 1),
            Err(ProtectVaultError::Revoked(_))
        ));
        assert!(
            vault
                .get_record("PROD/API/KEY")
                .ok_or("record exists")?
                .revoked
        );

        // Audit chain captured put + rotate + update_bundle + revoke + blocked rollback
        let entries = audit.snapshot();
        assert_eq!(entries.len(), 5);
        assert!(audit.verify_chain());
        assert_eq!(entries[3].decision, AuditDecision::Revoked);
        assert_eq!(entries[4].decision, AuditDecision::Blocked);
        Ok(())
    }

    #[test]
    fn next_version_uses_max_version_plus_one() -> Result<(), Box<dyn std::error::Error>> {
        let mut vault = SecretVault::generate_ephemeral();
        let bundle = AccessBundle::for_http(
            vec!["api.lab.local".to_string()],
            vec!["GET".to_string()],
            vec![],
        );
        vault.put_secret("prod", "api", "key", "v1", bundle.clone())?;
        vault.put_secret("prod", "api", "key", "v2", bundle.clone())?;
        vault.put_secret("prod", "api", "key", "v3", bundle.clone())?;
        // Simulate version pruning leaving only v3 (len == 1, max == 3)
        if let Some(rec) = vault.entries.get_mut("prod/api/key") {
            rec.versions.retain(|v| v.version == 3);
        }
        let m4 = vault.put_secret("prod", "api", "key", "v4", bundle)?;
        assert_eq!(m4.active_version, 4);
        assert_eq!(vault.unseal_active("prod/api/key")?.as_str(), "v4");
        Ok(())
    }

    #[test]
    fn secret_fingerprint_is_keyed_with_master_key() -> Result<(), Box<dyn std::error::Error>> {
        let bundle = AccessBundle::deny_all();
        let mut v1 = SecretVault::from_master_key([1_u8; 32]);
        let mut v2 = SecretVault::from_master_key([2_u8; 32]);
        v1.put_secret("prod", "api", "k", "same-secret-plaintext", bundle.clone())?;
        v2.put_secret("prod", "api", "k", "same-secret-plaintext", bundle)?;
        let fp1 = &v1
            .get_record("prod/api/k")
            .ok_or("v1 record missing")?
            .versions[0]
            .fingerprint_blake3;
        let fp2 = &v2
            .get_record("prod/api/k")
            .ok_or("v2 record missing")?
            .versions[0]
            .fingerprint_blake3;
        let unkeyed = blake3::hash(b"same-secret-plaintext").to_hex().to_string();
        assert_ne!(fp1, fp2);
        assert_ne!(fp1, &unkeyed);
        Ok(())
    }

    #[test]
    fn access_bundle_fails_closed_and_enforces_host_method_path_ttl_and_traversal() {
        let empty = AccessBundle::deny_all();
        assert!(
            empty
                .evaluate_http("api.example.com", "GET", "/", 100, 0)
                .is_err()
        );

        let mut bundle = AccessBundle::for_http(
            vec![
                "*.example.com".to_string(),
                "*.internal.local:8443".to_string(),
                "[::1]:8443".to_string(),
                "::1".to_string(),
            ],
            vec!["GET".to_string()],
            vec!["/api/data".to_string()],
        );
        bundle.expires_at_ms = Some(1_000);

        // Segment-boundary prefix checks
        assert!(
            bundle
                .evaluate_http("api.example.com:443", "GET", "/api/data", 999, 0)
                .is_ok()
        );
        assert!(
            bundle
                .evaluate_http("api.example.com:443", "GET", "/api/data/items/1", 999, 0)
                .is_ok()
        );
        assert!(
            bundle
                .evaluate_http("api.example.com:443", "GET", "/api/data_evil", 999, 0)
                .is_err()
        );
        assert!(
            bundle
                .evaluate_http("api.example.com:443", "GET", "/api/data-exfil", 999, 0)
                .is_err()
        );

        // Path traversal & encoded separator rejection
        assert!(
            bundle
                .evaluate_http("api.example.com", "GET", "/api/data/../admin", 999, 0)
                .is_err()
        );
        assert!(
            bundle
                .evaluate_http("api.example.com", "GET", "/api/data/%2e%2e/admin", 999, 0)
                .is_err()
        );
        assert!(
            bundle
                .evaluate_http(
                    "api.example.com",
                    "GET",
                    "/api/data/%252e%252e/admin",
                    999,
                    0
                )
                .is_err()
        );
        assert!(
            bundle
                .evaluate_http("api.example.com", "GET", "/api/data%2fadmin", 999, 0)
                .is_err()
        );

        // Strict TTL boundary: now == exp MUST expire
        assert!(
            bundle
                .evaluate_http("api.example.com", "GET", "/api/data", 1_000, 0)
                .is_err()
        );

        // IPv6 and wildcard+port matching
        assert!(host_matches_pattern("[::1]:8443", "[::1]:8443"));
        assert!(host_matches_pattern("[::1]:8443", "::1"));
        assert!(host_matches_pattern("[::1]:8443", "[::1]"));
        assert!(host_matches_pattern("[0:0:0:0:0:0:0:1]:8443", "::1"));
        assert!(!host_matches_pattern("[::1]:9999", "[::1]:8443"));
        assert!(host_matches_pattern(
            "svc.internal.local:8443",
            "*.internal.local:8443"
        ));
        assert!(!host_matches_pattern(
            "svc.internal.local:443",
            "*.internal.local:8443"
        ));
        assert!(!host_matches_pattern(
            "internal.local:8443",
            "*.internal.local:8443"
        ));
    }

    #[test]
    fn vault_persists_to_sqlite_with_key_sealer_and_detects_metadata_tampering()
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

        // Simulate offline SQLite tampering: attacker widens allowed_hosts or clears revoked
        let mut rows = store.list_vault_secret_rows()?;
        let mut tampered_rec: SealedSecretRecord =
            serde_json::from_str(&rows[0].sealed_record_json)?;
        tampered_rec
            .bundle
            .allowed_hosts
            .push("attacker.evil".to_string());
        rows[0].sealed_record_json = serde_json::to_string(&tampered_rec)?;
        store.upsert_vault_secret_row(&rows[0])?;

        assert!(matches!(
            SecretVault::load_or_create_with_sealer("ws-keychain-test", &sealer, &store),
            Err(ProtectVaultError::IntegrityFailed)
        ));

        // Stripping integrity_mac must also be rejected
        tampered_rec.bundle.allowed_hosts.pop();
        tampered_rec.integrity_mac = None;
        rows[0].sealed_record_json = serde_json::to_string(&tampered_rec)?;
        store.upsert_vault_secret_row(&rows[0])?;
        assert!(matches!(
            SecretVault::load_or_create_with_sealer("ws-keychain-test", &sealer, &store),
            Err(ProtectVaultError::IntegrityFailed)
        ));
        Ok(())
    }
}
