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
const SEALED_STATE_KEY_CONTEXT: &str = "penta.protect.v1.sealed-state";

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
    #[error("workspace store error: {0}")]
    Store(String),
    #[error("secret '{0}' was changed elsewhere since this vault was opened; reopen the vault")]
    ChangedElsewhere(String),
    #[error(
        "the workspace store holds {0} sealed item(s) but no master key was found; not creating a new key that could never open them (is the key file or passphrase environment for another workspace?)"
    )]
    OrphanedSecrets(usize),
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

impl SealedSecretRecord {
    /// Which of its values may be used now, `None` once it is revoked. Each is sealed with a nonce
    /// of its own, so the same words stored again are another value.
    pub(crate) fn live_value(&self) -> Option<&str> {
        self.versions
            .iter()
            .find(|v| !self.revoked && v.version == self.active_version)
            .map(|v| v.nonce_b64.as_str())
    }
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
pub struct SecretVault {
    master_key: Zeroizing<[u8; 32]>,
    entries: BTreeMap<String, SealedSecretRecord>,
    audit: Option<ProtectionAuditLog>,
    /// Each record as it was when this handle last loaded or saved it: tells a record this handle
    /// changed from one only others changed, and a record deleted elsewhere from one never stored.
    synced: std::sync::Mutex<BTreeMap<String, SealedSecretRecord>>,
}

impl Clone for SecretVault {
    fn clone(&self) -> Self {
        Self {
            master_key: self.master_key.clone(),
            entries: self.entries.clone(),
            audit: self.audit.clone(),
            synced: std::sync::Mutex::new(self.synced_map().clone()),
        }
    }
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
            synced: std::sync::Mutex::new(BTreeMap::new()),
        }
    }

    /// Generate a fresh random 256-bit ephemeral master key directly inside a `Zeroizing` buffer.
    #[must_use]
    pub fn generate_ephemeral() -> Self {
        let mut key = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(key.as_mut());
        Self::from_master_key(key)
    }

    /// The key of what is sealed beside the secrets ([`crate::sealed`]).
    pub(crate) fn sealed_state_key(&self) -> Zeroizing<[u8; 32]> {
        derive_subkey(SEALED_STATE_KEY_CONTEXT, &self.master_key)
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
    ///
    /// A revoked secret is never silently revived: this fails with [`ProtectVaultError::Revoked`]
    /// (and audits the block). Use [`Self::put_secret_reviving_with_audit`] to un-revoke on purpose.
    pub fn put_secret_with_audit(
        &mut self,
        env: &str,
        folder: &str,
        name: &str,
        plaintext: &str,
        bundle: AccessBundle,
        audit_override: Option<(&str, &ProtectionAuditLog)>,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        self.put_secret_inner(
            (env, folder, name),
            plaintext,
            bundle,
            audit_override,
            false,
        )
    }

    /// Like [`Self::put_secret_with_audit`] but an existing revoked secret is deliberately
    /// replaced with a new version and un-revoked.
    pub fn put_secret_reviving_with_audit(
        &mut self,
        env: &str,
        folder: &str,
        name: &str,
        plaintext: &str,
        bundle: AccessBundle,
        audit_override: Option<(&str, &ProtectionAuditLog)>,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        self.put_secret_inner((env, folder, name), plaintext, bundle, audit_override, true)
    }

    fn put_secret_inner(
        &mut self,
        (env, folder, name): (&str, &str, &str),
        plaintext: &str,
        bundle: AccessBundle,
        audit_override: Option<(&str, &ProtectionAuditLog)>,
        revive: bool,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let (clean_env, clean_folder, clean_name, canonical_key) =
            normalize_secret_key(env, folder, name)?;
        let is_rotation = self.entries.contains_key(&canonical_key);
        if !revive && self.entries.get(&canonical_key).is_some_and(|r| r.revoked) {
            if let Some((actor, log)) =
                audit_override.or_else(|| self.audit.as_ref().map(|l| ("vault", l)))
            {
                log.record(
                    actor,
                    "vault_put_secret",
                    &canonical_key,
                    AuditDecision::Blocked,
                    "write rejected: secret is revoked".to_string(),
                );
            }
            return Err(ProtectVaultError::Revoked(canonical_key));
        }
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

    /// Delete a secret (every version) from memory and from `store` together.
    pub fn remove_secret(
        &mut self,
        canonical_key: &str,
        store: &domain::WorkspaceStore,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        self.remove_secret_with_audit("vault", canonical_key, store, None)
    }

    /// Delete a secret with explicit actor/audit tracking.
    ///
    /// The store row goes first; if that fails nothing changes in memory and the error is
    /// [`ProtectVaultError::Store`]. [`ProtectVaultError::NotFound`] when the key is not held.
    pub fn remove_secret_with_audit(
        &mut self,
        actor: &str,
        canonical_key: &str,
        store: &domain::WorkspaceStore,
        audit_override: Option<&ProtectionAuditLog>,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let normalized = canonicalize_lookup_key(canonical_key);
        let summary = match self.entries.get(&normalized) {
            Some(rec) => summarize(rec),
            None => bad_row_summary(&self.master_key, store, &normalized)?,
        };
        store
            .delete_vault_secret_row(&normalized)
            .map_err(|e| ProtectVaultError::Store(e.to_string()))?;
        self.entries.remove(&normalized);
        self.synced_map().remove(&normalized);
        if let Some(log) = audit_override.or(self.audit.as_ref()) {
            log.record(
                actor,
                "vault_remove_secret",
                &summary.canonical_key,
                AuditDecision::Revoked,
                format!("removed secret with {} version(s)", summary.version_count),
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

    /// [`Self::unseal_active`] for a value about to be used: a revoked one is refused.
    pub fn unseal_live(&self, canonical_key: &str) -> Result<Zeroizing<String>, ProtectVaultError> {
        match self.get_record(canonical_key) {
            Some(rec) if rec.revoked => Err(ProtectVaultError::Revoked(rec.canonical_key.clone())),
            _ => self.unseal_active(canonical_key),
        }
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
            synced: std::sync::Mutex::new(BTreeMap::new()),
        })
    }

    /// Persist this handle's changes into `WorkspaceStore` (`vault_secrets` table, zero plaintext).
    ///
    /// Each record carries a keyed BLAKE3 integrity MAC covering `bundle`, `active_version`,
    /// `revoked`, `use_count`, and all sealed versions so offline SQLite metadata tampering is rejected on load.
    ///
    /// Only records this handle changed since it loaded or last saved them are written, and each
    /// write is a compare-and-swap against the stored row (retried a few times), so nothing landing
    /// in between is overwritten. All are written or none. If the stored record was changed
    /// elsewhere in a way beyond a revoke or a larger `use_count` (both of which are merged: a
    /// revoke stands unless this handle explicitly revived the secret), or was deleted elsewhere,
    /// the save fails with [`ProtectVaultError::ChangedElsewhere`] before anything is written.
    /// Unchanged records deleted elsewhere are skipped, never re-created. In-memory records are not changed by a save:
    /// reload to see the merged state. Returns the number of rows written.
    pub fn save_to_store(
        &self,
        store: &domain::WorkspaceStore,
    ) -> Result<usize, ProtectVaultError> {
        for _ in 0..SAVE_ATTEMPTS {
            let mut stored: BTreeMap<String, domain::VaultSecretRow> = store
                .list_vault_secret_rows()
                .map_err(|e| ProtectVaultError::Store(e.to_string()))?
                .into_iter()
                .map(|row| (row.canonical_key.clone(), row))
                .collect();
            let mut changes = Vec::new();
            for key in self.entries.keys() {
                let row = stored.remove(key);
                let snap = row
                    .as_ref()
                    .map(|row| verified_row_record(&self.master_key, row))
                    .transpose()?;
                if let Some(rec) = self.plan_save(key, snap.as_ref(), true)? {
                    changes.push((row.map(|row| row.sealed_record_json), row_of(&rec)?));
                }
            }
            if changes.is_empty() {
                return Ok(0);
            }
            if store
                .swap_vault_secret_rows(&changes)
                .map_err(|e| ProtectVaultError::Store(e.to_string()))?
            {
                for (_, row) in &changes {
                    self.mark_synced(&row.canonical_key);
                }
                return Ok(changes.len());
            }
        }
        Err(ProtectVaultError::Store(
            "another process keeps changing the vault; try again".to_string(),
        ))
    }

    /// Take over what is stored under `key` now, so that a secret revoked, changed or deleted by
    /// another process is so here too. One that was never stored is left as it is. Uses counted
    /// here stay counted.
    pub(crate) fn follow_stored(
        &mut self,
        key: &str,
        store: &domain::WorkspaceStore,
    ) -> Result<(), ProtectVaultError> {
        let stored = self.stored_row(store, key)?.map(|(_, rec)| rec);
        let known = self.synced_map().get(key).cloned();
        if stored == known {
            return Ok(());
        }
        let Some(stored) = stored else {
            self.entries.remove(key);
            self.synced_map().remove(key);
            return Ok(());
        };
        let mut rec = stored.clone();
        if let Some(used) = self.entries.get(key).map(|ours| ours.use_count)
            && used > rec.use_count
        {
            rec.use_count = used;
            rec.integrity_mac = Some(compute_record_mac(&self.master_key, &rec));
        }
        self.entries.insert(key.to_string(), rec);
        self.synced_map().insert(key.to_string(), stored);
        Ok(())
    }

    /// Persist one record with the same rules as [`Self::save_to_store`], leaving every other
    /// stored row alone. A record deleted elsewhere is [`ProtectVaultError::ChangedElsewhere`].
    pub fn save_record(
        &self,
        canonical_key: &str,
        store: &domain::WorkspaceStore,
    ) -> Result<(), ProtectVaultError> {
        let normalized = canonicalize_lookup_key(canonical_key);
        if !self.entries.contains_key(&normalized) {
            return Err(ProtectVaultError::NotFound(normalized));
        }
        self.save_one(&normalized, store)
    }

    fn synced_map(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, SealedSecretRecord>> {
        self.synced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The stored row for `key` (raw JSON plus the verified record), if any. A row that does not
    /// verify is an error for this key only.
    fn stored_row(
        &self,
        store: &domain::WorkspaceStore,
        key: &str,
    ) -> Result<Option<(String, SealedSecretRecord)>, ProtectVaultError> {
        store
            .vault_secret_row(key)
            .map_err(|e| ProtectVaultError::Store(e.to_string()))?
            .map(|row| {
                let rec = verified_row_record(&self.master_key, &row)?;
                Ok((row.sealed_record_json, rec))
            })
            .transpose()
    }

    /// Decide what saving `key` should write given the stored record `snap`.
    fn plan_save(
        &self,
        key: &str,
        snap: Option<&SealedSecretRecord>,
        whole_vault: bool,
    ) -> Result<Option<SealedSecretRecord>, ProtectVaultError> {
        let changed = || ProtectVaultError::ChangedElsewhere(key.to_string());
        let ours = self.entries.get(key).ok_or_else(changed)?;
        let baseline = self.synced_map().get(key).cloned();
        let mut rec = ours.clone();
        match (baseline, snap) {
            (None, None) => {}
            (None, Some(stored)) => {
                return if same_content(stored, ours) {
                    Ok(None)
                } else {
                    Err(changed())
                };
            }
            (Some(base), snap) => {
                let dirty = !same_content(&base, ours);
                let Some(stored) = snap else {
                    return if !dirty && whole_vault {
                        Ok(None)
                    } else {
                        Err(changed())
                    };
                };
                if !dirty {
                    return Ok(None);
                }
                // Only a revoke or a larger use_count may have landed elsewhere.
                let (mut a, mut b) = (stored.clone(), base.clone());
                for r in [&mut a, &mut b] {
                    r.revoked = false;
                    r.use_count = 0;
                }
                if !same_content(&a, &b) {
                    return Err(changed());
                }
                let revived = base.revoked && !ours.revoked;
                rec.revoked = if revived {
                    false
                } else {
                    ours.revoked || stored.revoked
                };
                rec.use_count = ours.use_count.max(stored.use_count);
            }
        }
        rec.integrity_mac = Some(compute_record_mac(&self.master_key, &rec));
        Ok(Some(rec))
    }

    /// Read, merge and compare-and-swap one record.
    fn save_one(&self, key: &str, store: &domain::WorkspaceStore) -> Result<(), ProtectVaultError> {
        for _ in 0..SAVE_ATTEMPTS {
            let snap = self.stored_row(store, key)?;
            match self.try_save_once(key, store, snap)? {
                SaveStep::Wrote | SaveStep::Unchanged => return Ok(()),
                SaveStep::Lost => {}
            }
        }
        Err(ProtectVaultError::ChangedElsewhere(key.to_string()))
    }

    fn try_save_once(
        &self,
        key: &str,
        store: &domain::WorkspaceStore,
        snap: Option<(String, SealedSecretRecord)>,
    ) -> Result<SaveStep, ProtectVaultError> {
        let Some(rec) = self.plan_save(key, snap.as_ref().map(|(_, r)| r), false)? else {
            return Ok(SaveStep::Unchanged);
        };
        let row = row_of(&rec)?;
        let expected = snap.as_ref().map(|(raw, _)| raw.as_str());
        let swapped = store
            .swap_vault_secret_row(expected, &row)
            .map_err(|e| ProtectVaultError::Store(e.to_string()))?;
        if !swapped {
            return Ok(SaveStep::Lost);
        }
        self.mark_synced(key);
        Ok(SaveStep::Wrote)
    }

    /// The record `key` is stored as it is held here.
    fn mark_synced(&self, key: &str) {
        if let Some(ours) = self.entries.get(key) {
            self.synced_map().insert(key.to_string(), ours.clone());
        }
    }

    /// Restore a `SecretVault` from `WorkspaceStore` (`vault_secrets` table) using the caller's master key,
    /// rejecting any row whose keyed BLAKE3 integrity MAC or column binding fails verification.
    pub fn load_from_store(
        master_key: impl Into<Zeroizing<[u8; 32]>>,
        store: &domain::WorkspaceStore,
    ) -> Result<Self, ProtectVaultError> {
        let master_key = master_key.into();
        let rows = store
            .list_vault_secret_rows()
            .map_err(|_| ProtectVaultError::IntegrityFailed)?;
        let mut entries = BTreeMap::new();
        for row in rows {
            let rec = verified_row_record(&master_key, &row)?;
            entries.insert(rec.canonical_key.clone(), rec);
        }
        Ok(Self::loaded(master_key, entries))
    }

    /// Like [`Self::load_from_store`] but a row that fails verification (wrong key, tampering,
    /// unreadable JSON, column mismatch) does not fail the load: the good records are loaded and
    /// the bad rows' keys are returned. [`Self::remove_secret`] can delete a bad row.
    pub fn load_from_store_lenient(
        master_key: impl Into<Zeroizing<[u8; 32]>>,
        store: &domain::WorkspaceStore,
    ) -> Result<(Self, Vec<String>), ProtectVaultError> {
        let master_key = master_key.into();
        let rows = store
            .list_vault_secret_rows()
            .map_err(|e| ProtectVaultError::Store(e.to_string()))?;
        let mut entries = BTreeMap::new();
        let mut bad = Vec::new();
        for row in rows {
            match verified_row_record(&master_key, &row) {
                Ok(rec) => {
                    entries.insert(rec.canonical_key.clone(), rec);
                }
                Err(_) => bad.push(row.canonical_key),
            }
        }
        Ok((Self::loaded(master_key, entries), bad))
    }

    fn loaded(
        master_key: Zeroizing<[u8; 32]>,
        entries: BTreeMap<String, SealedSecretRecord>,
    ) -> Self {
        Self {
            master_key,
            synced: std::sync::Mutex::new(entries.clone()),
            entries,
            audit: None,
        }
    }

    /// Open a workspace Vault using a [`MasterKeySealer`]: loads the sealed master key if present,
    /// or generates & seals a fresh 256-bit master key on first run, then restores SQLite rows.
    pub fn load_or_create_with_sealer(
        workspace_id: &str,
        sealer: &dyn MasterKeySealer,
        store: &domain::WorkspaceStore,
    ) -> Result<Self, ProtectVaultError> {
        let master_key = match sealer.load_master_key(workspace_id) {
            Ok(key) => key,
            Err(KeychainError::KeyNotFound(_)) => {
                Self::new_sealed_key(workspace_id, sealer, store)?
            }
            Err(err) => return Err(ProtectVaultError::Keychain(err)),
        };
        Self::load_from_store(master_key, store)
    }

    /// Start a new workspace Vault: generate a fresh master key, seal it with
    /// [`MasterKeySealer::create_master_key`] (an existing key is never overwritten), then restore rows.
    pub fn create_with_sealer(
        workspace_id: &str,
        sealer: &dyn MasterKeySealer,
        store: &domain::WorkspaceStore,
    ) -> Result<Self, ProtectVaultError> {
        let fresh = Self::new_sealed_key(workspace_id, sealer, store)?;
        Self::load_from_store(fresh, store)
    }

    /// Generate a master key and seal it through the no-clobber path, refusing when the store
    /// already holds something sealed (a new key could never open it).
    fn new_sealed_key(
        workspace_id: &str,
        sealer: &dyn MasterKeySealer,
        store: &domain::WorkspaceStore,
    ) -> Result<Zeroizing<[u8; 32]>, ProtectVaultError> {
        let held = store
            .sealed_item_count()
            .map_err(|e| ProtectVaultError::Store(e.to_string()))?;
        if held > 0 {
            return Err(ProtectVaultError::OrphanedSecrets(held));
        }
        let mut fresh = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(fresh.as_mut());
        match sealer.create_master_key(workspace_id, &fresh) {
            // No sealed secret exists (checked above), so a half-written key from an interrupted
            // create can be replaced.
            Err(KeychainError::KeyFileExists(_))
                if sealer.discard_incomplete_master_key(workspace_id)? =>
            {
                sealer.create_master_key(workspace_id, &fresh)?;
            }
            other => other?,
        }
        Ok(fresh)
    }

    /// Convenience wrapper sealing/loading the Vault master key via the native OS Keychain
    /// (macOS Keychain, Windows Credential Manager, or Linux Secret Service).
    pub fn load_or_create_with_os_keychain(
        workspace_id: &str,
        store: &domain::WorkspaceStore,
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

const SAVE_ATTEMPTS: usize = 4;

enum SaveStep {
    Wrote,
    Unchanged,
    /// The stored row changed between the read and the write; read again.
    Lost,
}

/// Equality of everything but the MAC (which is recomputed on every change).
fn same_content(a: &SealedSecretRecord, b: &SealedSecretRecord) -> bool {
    let strip = |r: &SealedSecretRecord| {
        let mut r = r.clone();
        r.integrity_mac = None;
        r
    };
    strip(a) == strip(b)
}

fn row_of(rec: &SealedSecretRecord) -> Result<domain::VaultSecretRow, ProtectVaultError> {
    Ok(domain::VaultSecretRow {
        canonical_key: rec.canonical_key.clone(),
        env: rec.env.clone(),
        folder: rec.folder.clone(),
        name: rec.name.clone(),
        sealed_record_json: serde_json::to_string(rec)?,
        updated_at_ms: i64::try_from(now_ms()).unwrap_or(0),
    })
}

/// Parse a stored row, check it against its columns and verify its integrity MAC.
fn verified_row_record(
    master_key: &[u8; 32],
    row: &domain::VaultSecretRow,
) -> Result<SealedSecretRecord, ProtectVaultError> {
    let rec: SealedSecretRecord = serde_json::from_str(&row.sealed_record_json)?;
    if row.canonical_key != rec.canonical_key
        || row.env != rec.env
        || row.folder != rec.folder
        || row.name != rec.name
    {
        return Err(ProtectVaultError::IntegrityFailed);
    }
    verify_record_integrity(master_key, &rec)?;
    Ok(rec)
}

/// Summary of a stored row this handle does not hold, only when that row fails verification
/// (so [`SecretVault::remove_secret`] can clear it); a healthy row we lack is `NotFound`.
fn bad_row_summary(
    master_key: &[u8; 32],
    store: &domain::WorkspaceStore,
    key: &str,
) -> Result<SecretMetadataSummary, ProtectVaultError> {
    let row = store
        .list_vault_secret_rows()
        .map_err(|e| ProtectVaultError::Store(e.to_string()))?
        .into_iter()
        .find(|r| r.canonical_key == key)
        .filter(|r| verified_row_record(master_key, r).is_err())
        .ok_or_else(|| ProtectVaultError::NotFound(key.to_string()))?;
    Ok(SecretMetadataSummary {
        canonical_key: row.canonical_key,
        env: row.env,
        folder: row.folder,
        name: row.name,
        active_version: 0,
        version_count: 0,
        use_count: 0,
        revoked: false,
        allowed_hosts: Vec::new(),
        allowed_methods: Vec::new(),
        allowed_mcp_tools: Vec::new(),
    })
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
            "an environment has 1 to 48 lowercase letters, digits, _ or -".to_string(),
        ));
    }
    if !clean_folder.is_empty()
        && !clean_folder
            .split('/')
            .all(|seg| !seg.is_empty() && is_safe_segment(seg))
    {
        return Err(ProtectVaultError::InvalidRef(
            folder.to_string(),
            "each part of a folder has 1 to 48 lowercase letters, digits, _ or -".to_string(),
        ));
    }
    if !is_safe_segment(&clean_name) {
        return Err(ProtectVaultError::InvalidRef(
            name.to_string(),
            "a name has 1 to 48 lowercase letters, digits, _ or -".to_string(),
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
        let store = domain::WorkspaceStore::open_in_memory()?;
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

    #[test]
    fn re_adding_a_revoked_secret_fails_unless_revival_is_explicit()
    -> Result<(), Box<dyn std::error::Error>> {
        let audit = ProtectionAuditLog::new();
        let mut vault = SecretVault::generate_ephemeral().with_audit_log(audit.clone());
        let bundle =
            AccessBundle::for_http(vec!["h.lab".to_string()], vec!["GET".to_string()], vec![]);
        vault.put_secret("prod", "api", "k", "v1", bundle.clone())?;
        vault.revoke_secret("prod/api/k")?;

        assert!(matches!(
            vault.put_secret("prod", "api", "k", "v2", bundle.clone()),
            Err(ProtectVaultError::Revoked(_))
        ));
        assert!(matches!(
            vault.put_secret_with_audit("PROD", "api", "K", "v2", bundle.clone(), None),
            Err(ProtectVaultError::Revoked(_))
        ));
        let rec = vault.get_record("prod/api/k").ok_or("record")?;
        assert!(rec.revoked);
        assert_eq!(rec.versions.len(), 1, "a refused write adds no version");
        assert!(
            audit
                .snapshot()
                .iter()
                .any(|e| e.action == "vault_put_secret" && e.detail.contains("revoked"))
        );

        let revived =
            vault.put_secret_reviving_with_audit("prod", "api", "k", "v2", bundle, None)?;
        assert!(!revived.revoked);
        assert_eq!(revived.version_count, 2);
        assert_eq!(vault.unseal_active("prod/api/k")?.as_str(), "v2");
        Ok(())
    }

    #[test]
    fn remove_secret_changes_memory_and_store_together() -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let audit = ProtectionAuditLog::new();
        let mut vault = SecretVault::generate_ephemeral().with_audit_log(audit.clone());
        let bundle = AccessBundle::deny_all();
        vault.put_secret("prod", "api", "a", "va", bundle.clone())?;
        vault.put_secret("prod", "api", "b", "vb", bundle)?;
        vault.save_to_store(&store)?;
        assert_eq!(store.list_vault_secret_rows()?.len(), 2);

        assert!(matches!(
            vault.remove_secret("prod/api/missing", &store),
            Err(ProtectVaultError::NotFound(_))
        ));
        let removed = vault.remove_secret("PROD/api/A", &store)?;
        assert_eq!(removed.canonical_key, "prod/api/a");
        assert!(vault.get_record("prod/api/a").is_none());
        assert!(vault.get_record("prod/api/b").is_some());
        let rows = store.list_vault_secret_rows()?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].canonical_key, "prod/api/b");
        assert!(
            audit
                .snapshot()
                .iter()
                .any(|e| e.action == "vault_remove_secret" && e.resource == "prod/api/a")
        );
        // a later save does not bring the removed row back
        vault.save_to_store(&store)?;
        assert_eq!(store.list_vault_secret_rows()?.len(), 1);
        Ok(())
    }

    #[test]
    fn create_never_overwrites() -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let sealer = crate::keychain::InMemoryKeySealer::new();
        assert!(matches!(
            sealer.load_master_key("ws-x"),
            Err(KeychainError::KeyNotFound(_))
        ));
        let mut created = SecretVault::create_with_sealer("ws-x", &sealer, &store)?;
        created.put_secret("prod", "api", "k", "v", AccessBundle::deny_all())?;
        created.save_to_store(&store)?;
        let opened = SecretVault::load_from_store(sealer.load_master_key("ws-x")?, &store)?;
        assert_eq!(opened.unseal_active("prod/api/k")?.as_str(), "v");
        assert!(matches!(
            SecretVault::create_with_sealer(
                "ws-x",
                &sealer,
                &domain::WorkspaceStore::open_in_memory()?
            ),
            Err(ProtectVaultError::Keychain(KeychainError::AlreadyExists(_)))
        ));
        let again = SecretVault::load_from_store(sealer.load_master_key("ws-x")?, &store)?;
        assert_eq!(again.unseal_active("prod/api/k")?.as_str(), "v");
        Ok(())
    }

    #[test]
    fn stale_handle_cannot_unrevoke_or_reset_use_count() -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let key = [0x5C_u8; 32];
        let mut first = SecretVault::from_master_key(key);
        let bundle = AccessBundle::deny_all();
        first.put_secret("prod", "api", "a", "va", bundle.clone())?;
        first.save_to_store(&store)?;

        let mut desktop = SecretVault::load_from_store(key, &store)?;
        let mut cli = SecretVault::load_from_store(key, &store)?;
        cli.revoke_secret("prod/api/a")?;
        cli.entries.get_mut("prod/api/a").ok_or("a")?.use_count = 7;
        cli.save_to_store(&store)?;

        desktop.put_secret("prod", "api", "b", "vb", bundle.clone())?;
        desktop.save_to_store(&store)?;
        let after = SecretVault::load_from_store(key, &store)?;
        let a = after.get_record("prod/api/a").ok_or("a")?;
        assert!(a.revoked, "the revoke made elsewhere must stand");
        assert_eq!(a.use_count, 7);
        assert!(after.get_record("prod/api/b").is_some());

        // a single-record save merges the same way
        desktop.save_record("prod/api/a", &store)?;
        assert!(
            SecretVault::load_from_store(key, &store)?
                .get_record("prod/api/a")
                .ok_or("a")?
                .revoked
        );
        // an explicit revive writes a newer version and wins
        let mut reviver = SecretVault::load_from_store(key, &store)?;
        reviver.put_secret_reviving_with_audit("prod", "api", "a", "va2", bundle, None)?;
        reviver.save_record("prod/api/a", &store)?;
        assert!(
            !SecretVault::load_from_store(key, &store)?
                .get_record("prod/api/a")
                .ok_or("a")?
                .revoked
        );
        Ok(())
    }

    #[test]
    fn two_writers_adding_the_same_version_conflict_instead_of_losing_one()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let key = [0x5D_u8; 32];
        let mut base = SecretVault::from_master_key(key);
        base.put_secret("prod", "api", "a", "v1", AccessBundle::deny_all())?;
        base.save_to_store(&store)?;
        let mut stale = SecretVault::load_from_store(key, &store)?;
        let mut other = SecretVault::load_from_store(key, &store)?;
        other.put_secret("prod", "api", "a", "other-v2", AccessBundle::deny_all())?;
        other.save_to_store(&store)?;

        // same version number, different ciphertext: neither is silently lost
        stale.put_secret("prod", "api", "a", "stale-v2", AccessBundle::deny_all())?;
        stale.put_secret("prod", "api", "z", "vz", AccessBundle::deny_all())?;
        assert!(matches!(
            stale.save_to_store(&store),
            Err(ProtectVaultError::ChangedElsewhere(_))
        ));
        assert!(matches!(
            stale.save_record("prod/api/a", &store),
            Err(ProtectVaultError::ChangedElsewhere(_))
        ));
        let after = SecretVault::load_from_store(key, &store)?;
        assert!(after.get_record("prod/api/z").is_none(), "nothing written");
        assert_eq!(after.unseal_active("prod/api/a")?.as_str(), "other-v2");

        // a bundle edit racing a bundle edit conflicts too
        let mut b1 = SecretVault::load_from_store(key, &store)?;
        let mut b2 = SecretVault::load_from_store(key, &store)?;
        let hosts =
            |h: &str| AccessBundle::for_http(vec![h.to_string()], vec!["GET".into()], vec![]);
        b1.update_bundle("prod/api/a", hosts("one.lab"))?;
        b1.save_record("prod/api/a", &store)?;
        b2.update_bundle("prod/api/a", hosts("two.lab"))?;
        assert!(matches!(
            b2.save_record("prod/api/a", &store),
            Err(ProtectVaultError::ChangedElsewhere(_))
        ));
        Ok(())
    }

    #[test]
    fn a_revoke_landing_between_read_and_write_is_not_overwritten()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let key = [0x5E_u8; 32];
        let mut base = SecretVault::from_master_key(key);
        base.put_secret("prod", "api", "a", "v1", AccessBundle::deny_all())?;
        base.save_to_store(&store)?;
        let mut writer = SecretVault::load_from_store(key, &store)?;
        let mut revoker = SecretVault::load_from_store(key, &store)?;
        writer.update_bundle(
            "prod/api/a",
            AccessBundle::for_http(vec!["h.lab".into()], vec!["GET".into()], vec![]),
        )?;

        // the writer has read the row ...
        let snap = writer.stored_row(&store, "prod/api/a")?;
        // ... and a revoke lands before its write
        revoker.revoke_secret("prod/api/a")?;
        revoker.save_record("prod/api/a", &store)?;
        let step = writer.try_save_once("prod/api/a", &store, snap)?;
        assert!(matches!(step, SaveStep::Lost), "the swap must lose");
        assert!(
            SecretVault::load_from_store(key, &store)?
                .get_record("prod/api/a")
                .ok_or("a")?
                .revoked
        );

        // the retrying save re-reads, merges the revoke and writes the bundle edit
        writer.save_record("prod/api/a", &store)?;
        let after = SecretVault::load_from_store(key, &store)?;
        let rec = after.get_record("prod/api/a").ok_or("a")?;
        assert!(rec.revoked);
        assert_eq!(rec.bundle.allowed_hosts, vec!["h.lab".to_string()]);
        Ok(())
    }

    #[test]
    fn a_record_deleted_elsewhere_is_never_recreated() -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let key = [0x5F_u8; 32];
        let mut base = SecretVault::from_master_key(key);
        base.put_secret("prod", "api", "a", "va", AccessBundle::deny_all())?;
        base.put_secret("prod", "api", "b", "vb", AccessBundle::deny_all())?;
        base.save_to_store(&store)?;
        let mut stale = SecretVault::load_from_store(key, &store)?;
        let mut other = SecretVault::load_from_store(key, &store)?;
        other.remove_secret("prod/api/a", &store)?;

        // unchanged record: skipped by the whole save, an error for save_record
        stale.put_secret("prod", "api", "c", "vc", AccessBundle::deny_all())?;
        assert_eq!(stale.save_to_store(&store)?, 1);
        assert!(matches!(
            stale.save_record("prod/api/a", &store),
            Err(ProtectVaultError::ChangedElsewhere(_))
        ));
        let keys: Vec<_> = store
            .list_vault_secret_rows()?
            .into_iter()
            .map(|r| r.canonical_key)
            .collect();
        assert_eq!(
            keys,
            vec!["prod/api/b".to_string(), "prod/api/c".to_string()]
        );

        // a changed record deleted elsewhere is a conflict, not a silent re-create
        stale.revoke_secret("prod/api/b")?;
        other.remove_secret("prod/api/b", &store)?;
        assert!(matches!(
            stale.save_to_store(&store),
            Err(ProtectVaultError::ChangedElsewhere(_))
        ));
        Ok(())
    }

    #[test]
    fn stored_rows_are_checked_against_their_columns_when_saving()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let key = [0x60_u8; 32];
        let mut base = SecretVault::from_master_key(key);
        base.put_secret("prod", "api", "a", "va", AccessBundle::deny_all())?;
        base.save_to_store(&store)?;
        let mut v = SecretVault::load_from_store(key, &store)?;
        let mut row = store.list_vault_secret_rows()?.remove(0);
        row.env = "other".to_string();
        store.upsert_vault_secret_row(&row)?;
        v.revoke_secret("prod/api/a")?;
        assert!(matches!(
            v.save_record("prod/api/a", &store),
            Err(ProtectVaultError::IntegrityFailed)
        ));
        Ok(())
    }

    #[test]
    fn one_bad_row_does_not_block_the_rest_and_can_be_removed()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let key = [0x61_u8; 32];
        let mut base = SecretVault::from_master_key(key);
        base.put_secret("prod", "api", "good", "vg", AccessBundle::deny_all())?;
        base.put_secret("prod", "api", "bad", "vb", AccessBundle::deny_all())?;
        base.save_to_store(&store)?;
        let mut rows = store.list_vault_secret_rows()?;
        let bad_row = rows
            .iter_mut()
            .find(|r| r.canonical_key == "prod/api/bad")
            .ok_or("bad row")?;
        bad_row.sealed_record_json = bad_row
            .sealed_record_json
            .replace("\"revoked\":false", "\"revoked\":true");
        store.upsert_vault_secret_row(bad_row)?;

        assert!(SecretVault::load_from_store(key, &store).is_err());
        let (mut v, bad) = SecretVault::load_from_store_lenient(key, &store)?;
        assert_eq!(bad, vec!["prod/api/bad".to_string()]);
        assert!(v.get_record("prod/api/good").is_some());
        v.put_secret("prod", "api", "new", "vn", AccessBundle::deny_all())?;
        v.save_record("prod/api/new", &store)?;

        // a healthy row this handle lacks is still NotFound
        let (mut other, _) = SecretVault::load_from_store_lenient(key, &store)?;
        assert!(matches!(
            other.remove_secret("prod/api/missing", &store),
            Err(ProtectVaultError::NotFound(_))
        ));
        let removed = v.remove_secret("prod/api/bad", &store)?;
        assert_eq!(removed.canonical_key, "prod/api/bad");
        assert!(SecretVault::load_from_store(key, &store).is_ok());
        Ok(())
    }

    #[test]
    fn create_replaces_a_key_file_left_by_an_interrupted_create()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "penta-vault-create-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("vault.key.enc");
        let sealer = crate::keychain::EncryptedFileKeySealer::with_cost(
            &path,
            Zeroizing::new("pass-xyz-123".to_string()),
            crate::keychain::KdfCost::new(10, 8, 1)?,
        )?;
        let store = domain::WorkspaceStore::open_in_memory()?;

        std::fs::write(&path, b"{\"version\": 2, \"kdf\": \"scr")?;
        assert!(matches!(
            sealer.load_master_key("ws"),
            Err(KeychainError::KeyFileIncomplete)
        ));
        SecretVault::create_with_sealer("ws", &sealer, &store)?;
        SecretVault::load_from_store(sealer.load_master_key("ws")?, &store)?;

        // a complete or garbage file is never replaced
        std::fs::write(&path, b"garbage")?;
        assert!(SecretVault::create_with_sealer("ws", &sealer, &store).is_err());
        assert_eq!(std::fs::read(&path)?, b"garbage");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn creating_a_key_for_a_store_with_secrets_is_refused() -> Result<(), Box<dyn std::error::Error>>
    {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let mut v = SecretVault::from_master_key([0x61_u8; 32]);
        v.put_secret("prod", "api", "a", "v1", AccessBundle::deny_all())?;
        v.save_to_store(&store)?;

        let sealer = crate::keychain::InMemoryKeySealer::new();
        assert!(matches!(
            SecretVault::load_or_create_with_sealer("ws", &sealer, &store),
            Err(ProtectVaultError::OrphanedSecrets(1))
        ));
        assert!(matches!(
            SecretVault::create_with_sealer("ws", &sealer, &store),
            Err(ProtectVaultError::OrphanedSecrets(1))
        ));
        assert!(matches!(
            sealer.load_master_key("ws"),
            Err(KeychainError::KeyNotFound(_))
        ));
        Ok(())
    }

    /// Reports "not found" on load, as if the key file appeared right after the probe.
    struct AppearsAfterProbe(crate::keychain::InMemoryKeySealer);

    impl MasterKeySealer for AppearsAfterProbe {
        fn store_master_key(&self, ws: &str, key: &[u8; 32]) -> Result<(), KeychainError> {
            self.0.store_master_key(ws, key)
        }
        fn load_master_key(&self, ws: &str) -> Result<Zeroizing<[u8; 32]>, KeychainError> {
            Err(KeychainError::KeyNotFound(ws.to_string()))
        }
        fn delete_master_key(&self, ws: &str) -> Result<(), KeychainError> {
            self.0.delete_master_key(ws)
        }
        fn create_master_key(&self, ws: &str, key: &[u8; 32]) -> Result<(), KeychainError> {
            if self.0.load_master_key(ws).is_ok() {
                return Err(KeychainError::AlreadyExists(ws.to_string()));
            }
            self.0.store_master_key(ws, key)
        }
    }

    #[test]
    fn load_or_create_never_overwrites_a_key_that_appeared_after_the_probe()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let sealer = AppearsAfterProbe(crate::keychain::InMemoryKeySealer::new());
        sealer.0.store_master_key("ws", &[0x71_u8; 32])?;
        assert!(matches!(
            SecretVault::load_or_create_with_sealer("ws", &sealer, &store),
            Err(ProtectVaultError::Keychain(KeychainError::AlreadyExists(_)))
        ));
        assert_eq!(&*sealer.0.load_master_key("ws")?, &[0x71_u8; 32]);
        Ok(())
    }
}
