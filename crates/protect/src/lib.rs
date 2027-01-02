//! `penta-protect` — Full Infisical-class Protection Plane for Penta.
//!
//! Built directly on NIST CSF 2.0 (*Protect*), NIST SP 800-207 (Zero Trust),
//! OWASP Secrets Management Cheat Sheet, and OWASP Top 10 for LLM/Agentic Applications:
//! - [`SecretVault`]: Hierarchical AES-256-GCM encrypted vault with `zeroize` key hygiene,
//!   versioning, point-in-time rollback, and fail-closed [`AccessBundle`] policies.
//! - [`AgentVaultBroker`]: Zero-leak credential proxy broker resolving `{{vault:<key>}}`
//!   handles strictly at the network/MCP boundary and redacting echoed secrets from responses.
//! - [`SecretScanner`]: 3-stage multi-surface Secret & PII/DSPM scanner with contextual
//!   false-positive filtering and mandatory report export redaction.
//! - [`HoneytokenRegistry`] & [`StoredHoneytokens`]: Canary credential generator &
//!   zero-false-positive trigger monitor.
//! - [`SealedState`]: Documents sealed in the workspace under the vault's key, for the next three.
//! - [`LocalKms`]: Named keys for envelope encryption and Ed25519 signatures, with rotation.
//! - [`PrivatePkiCa`]: A private CA: certificates, their revocation and the signed CRL.
//! - [`LeaseBroker`]: Machine identities and the secrets lent to them for a limited time.
//! - [`map_secret_blast_radius`] & [`fetch_from_infisical`]: Blast-radius topology & Infisical import.
//! - [`find_exposed_secrets`]: Vault secrets that also lie in plain text in some folders.
//! - [`analyze_privacy_lineage`]: Multi-surface Shadow-PII & Data-Flow Lineage analyzer,
//!   deterministic LINDDUN privacy threat model, AI training-data governance auditor, and
//!   sanitized Mermaid DFD generator.
//! - [`ProtectionAuditLog`]: Tamper-evident BLAKE3 hash-chained audit ledger.

pub mod agent_vault;
pub mod audit;
pub mod exposure;
pub mod honeytokens;
pub mod keychain;
pub mod kms;
mod known;
mod mask;
pub mod model_visible;
pub mod pam;
pub mod pki;
pub mod privacy_lineage;
pub mod private_file;
mod review;
pub mod scanner;
pub mod screenshot;
pub mod sealed;
pub mod topology;
pub mod vault;

pub use agent_vault::{
    AgentVaultBroker, AgentVaultError, AuthRole, HostCertificate, HostCheck, InjectedHttpRequest,
    McpBrokerDecision, REDACTED_MARKER, ResponseRedactor, WrittenHandles, extract_vault_handles,
    is_account_handle, secret_parts,
};
pub use audit::{
    AuditDecision, AuditWrite, ProtectionAuditEntry, ProtectionAuditLog, StoredAudit,
    check_stored_audit, verify_audit_entries, verify_audit_entries_with_anchor,
};
pub use exposure::{ExposedSecret, ExposureReport, find_exposed_secrets};
pub use honeytokens::{
    CanarySightings, HoneytokenKind, HoneytokenRecord, HoneytokenRegistry, SavedCanary,
    StoredHoneytokens, canary_sightings,
};
pub use keychain::{InMemoryKeySealer, KeychainError, MasterKeySealer, OsKeychainSealer};
pub use kms::{DetachedSignature, EnvelopeCiphertext, KeyKind, KmsError, KmsKeyMetadata, LocalKms};
pub use known::{KnownSecrets, SecretMatcher};
pub use model_visible::{ModelVisibleScrubber, header_secrets, is_ordinary_cookie};
pub use pam::{
    Lease, LeaseBroker, LeaseError, LeaseRefusal, LeaseState, MachineIdentity, end_leases,
};
pub use pki::{
    CaInfo, CertState, CertTemplate, IssuedCertBundle, IssuedCertRecord, PkiError, PrivatePkiCa,
    RevocationReason,
};
pub use privacy_lineage::{
    ConsentBasis, LinddunCategory, LinddunCategorySummary, MAX_LINEAGE_JSON_BYTES,
    MAX_SURFACE_ITEMS, PiiCategory, PiiLineageFlow, PiiMatch, PrivacyFinding, PrivacyLineageError,
    PrivacyLineageInput, PrivacyLineageReport, PrivacySeverity, PrivacySurfaceInput, SchemaColumn,
    SchemaKind, SchemaTable, TrafficDirection, analyze_privacy_lineage, find_pii_matches,
    parse_privacy_lineage_input_json, sanitize_mermaid_label,
};
pub use private_file::write_private_file;
pub use review::{safe_review_findings, safe_review_sarif};
pub use scanner::{
    FindingCategory, ScanSurface, SecretConfidence, SecretScanHit, SecretScanner, iban_mod97_valid,
    luhn_valid, shannon_entropy,
};
pub use sealed::{SealedError, SealedState};
pub use topology::{
    BlastRadiusNode, ImportChange, ImportItem, InfisicalSecrets, InfisicalSyncConfig,
    InfisicalSyncError, SecretTopologyReport, fetch_from_infisical, infisical_policy,
    map_secret_blast_radius,
};
pub use vault::{
    AccessBundle, ProtectVaultError, SealedSecretRecord, SealedSecretVersion, SealedVaultSnapshot,
    SecretMetadataSummary, SecretVault, host_matches_pattern,
};
