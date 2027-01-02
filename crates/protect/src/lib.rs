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
//! - [`LocalKms`]: Pure-Rust envelope encryption (KEK/DEK rotation) and Ed25519 signing/verification.
//! - [`PrivatePkiCa`]: Pure-Rust internal Private Root CA, X.509 issuance, expiry alerts, and CRL.
//! - [`PamAndLeaseBroker`]: Machine Identities (Universal Auth), TTL Dynamic Leases, and JIT PAM.
//! - [`map_secret_blast_radius`] & [`build_infisical_sync_plan`]: Blast-radius topology & Infisical sync.
//! - [`LeaseExpirySweeper`], [`CanaryTripwireCorrelator`], & [`CrossWorkspaceExposureAuditor`]:
//!   Zero-Trust lease expiry sweeper, constant-time canary tripwire correlator, and symlink-safe
//!   cross-workspace secret exposure auditor.
//! - [`analyze_privacy_lineage`]: Multi-surface Shadow-PII & Data-Flow Lineage analyzer,
//!   deterministic LINDDUN privacy threat model, AI training-data governance auditor, and
//!   sanitized Mermaid DFD generator.
//! - [`ProtectionAuditLog`]: Tamper-evident BLAKE3 hash-chained audit ledger.

pub mod agent_vault;
pub mod audit;
pub mod honeytokens;
pub mod keychain;
pub mod kms;
mod known;
mod mask;
pub mod model_visible;
pub mod pam;
pub mod pki;
pub mod privacy_lineage;
mod review;
pub mod scanner;
pub mod screenshot;
pub mod sweeper;
pub mod topology;
pub mod vault;

pub use agent_vault::{
    AgentVaultBroker, AgentVaultError, AuthRole, HostCertificate, HostCheck, InjectedHttpRequest,
    McpBrokerDecision, REDACTED_MARKER, ResponseRedactor, WrittenHandles, extract_vault_handles,
    is_account_handle, secret_parts,
};
pub use audit::{
    AuditDecision, ProtectionAuditEntry, ProtectionAuditLog, verify_audit_entries,
    verify_audit_entries_with_anchor,
};
pub use honeytokens::{HoneytokenKind, HoneytokenRecord, HoneytokenRegistry, StoredHoneytokens};
pub use keychain::{InMemoryKeySealer, KeychainError, MasterKeySealer, OsKeychainSealer};
pub use kms::{EnvelopeCiphertext, KmsError, KmsKeyMetadata, LocalKms};
pub use known::{KnownSecrets, SecretMatcher};
pub use model_visible::{ModelVisibleScrubber, header_secrets, is_ordinary_cookie};
pub use pam::{
    DynamicLeaseKind, DynamicLeaseRecord, IssuedDynamicLease, MachineIdentitySummary,
    PamAndLeaseBroker, PamDecisionStatus, PamElevationRecord, PamError, ScopedSessionToken,
};
pub use pki::{CertTemplate, IssuedCertBundle, IssuedCertRecord, PkiError, PrivatePkiCa};
pub use privacy_lineage::{
    ConsentBasis, LinddunCategory, LinddunCategorySummary, MAX_LINEAGE_JSON_BYTES,
    MAX_SURFACE_ITEMS, PiiCategory, PiiLineageFlow, PiiMatch, PrivacyFinding, PrivacyLineageError,
    PrivacyLineageInput, PrivacyLineageReport, PrivacySeverity, PrivacySurfaceInput, SchemaColumn,
    SchemaKind, SchemaTable, TrafficDirection, analyze_privacy_lineage, find_pii_matches,
    parse_privacy_lineage_input_json, sanitize_mermaid_label,
};
pub use review::{safe_review_findings, safe_review_sarif};
pub use scanner::{
    FindingCategory, PathScan, ScanSurface, SecretConfidence, SecretScanHit, SecretScanner,
    SkippedPath, iban_mod97_valid, luhn_valid, shannon_entropy,
};
pub use sweeper::{
    AlertSeverity, CanaryCallbackSignal, CanaryChannel, CanaryCorrelationReport, CanaryIncident,
    CanaryTripwireCorrelator, CrossWorkspaceExposureAuditor, ExposureDetector, ExposureFinding,
    LeaseExpirySweeper, LeaseRecord, LeaseRevocationEvent, LeaseRevocationReason, LeaseStatus,
    LeaseSweepReport, MAX_AUDIT_DIR_DEPTH, MAX_AUDIT_FILE_BYTES, MAX_AUDIT_FILES,
    MAX_CANARY_SIGNALS, MAX_SWEEP_LEASES, MIN_SECRET_FINGERPRINT_LEN, RegisteredCanary,
    SweeperError, VaultSecretFingerprint, WorkspaceExposureReport, audit_workspace_exposures,
    correlate_canary_callbacks, ct_eq_bytes, fingerprint_canary_token, fingerprint_vault_secret,
    sweep_leases,
};
pub use topology::{
    BlastRadiusNode, InfisicalSyncConfig, InfisicalSyncError, InfisicalSyncOutcome,
    InfisicalSyncPlan, SecretTopologyReport, build_infisical_sync_plan, map_secret_blast_radius,
    sync_from_infisical,
};
pub use vault::{
    AccessBundle, ProtectVaultError, SealedSecretRecord, SealedSecretVersion, SealedVaultSnapshot,
    SecretMetadataSummary, SecretVault, host_matches_pattern,
};
