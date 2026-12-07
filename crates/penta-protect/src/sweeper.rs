//! Zero-Trust Lease Expiry Sweeper, Canary Tripwire Correlator, and Cross-Workspace Exposure Auditor.
//!
//! Three cohesive defense-in-depth engines built on top of `penta-protect`'s cryptographic primitives:
//! 1. [`LeaseExpirySweeper`] / [`sweep_leases`]: Deterministic, idempotent TTL and max-use lease
//!    reaper with tamper-evident [`ProtectionAuditLog`] revocation logging.
//! 2. [`CanaryTripwireCorrelator`] / [`correlate_canary_callbacks`]: Domain-separated BLAKE3
//!    fingerprint correlator matching external OAST/callback signals against registered canaries
//!    in constant time, without ever storing or emitting raw canary plaintext.
//! 3. [`CrossWorkspaceExposureAuditor`] / [`audit_workspace_exposures`]: Iterative, symlink-refusing,
//!    bounded workspace scanner combining [`SecretScanner`] pattern detection with constant-time
//!    Vault secret fingerprint matching and mandatory redaction on every finding.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::audit::{AuditDecision, ProtectionAuditLog};
use crate::honeytokens::HoneytokenRecord;
use crate::pam::DynamicLeaseRecord;
use crate::scanner::{ScanSurface, SecretScanner};
use crate::vault::AccessBundle;

/// Maximum number of lease records accepted in a single sweep call.
pub const MAX_SWEEP_LEASES: usize = 10_000;

/// Maximum number of callback signals accepted in a single correlation call.
pub const MAX_CANARY_SIGNALS: usize = 10_000;

/// Maximum number of regular files scanned across a single exposure audit run.
pub const MAX_AUDIT_FILES: usize = 2_048;

/// Maximum individual file size (1 MiB) read during an exposure audit.
pub const MAX_AUDIT_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum directory nesting depth traversed beneath a workspace root.
pub const MAX_AUDIT_DIR_DEPTH: usize = 16;

/// Minimum length (in bytes) required for a Vault secret fingerprint to avoid short-token collisions.
pub const MIN_SECRET_FINGERPRINT_LEN: usize = 12;

const CANARY_FINGERPRINT_DOMAIN: &[u8] = b"penta-canary-fp-v1\0";
const VAULT_SECRET_FINGERPRINT_DOMAIN: &[u8] = b"penta-vault-secret-fp-v1\0";

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const UNIX_OPEN_NOFOLLOW_NONBLOCK: i32 = 0x0100 | 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_OPEN_NOFOLLOW_NONBLOCK: i32 = 0x10000 | 0x0800;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_OPEN_NOFOLLOW_NONBLOCK: i32 = 0x20000 | 0x0800;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_OPEN_NOFOLLOW_NONBLOCK: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const UNIX_ELOOP: i32 = 62;
#[cfg(target_os = "linux")]
const UNIX_ELOOP: i32 = 40;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_ELOOP: i32 = -1;

/// Errors returned by the lease sweeper, canary correlator, and exposure auditor.
///
/// Error display strings never include raw secret or raw canary plaintext.
#[derive(Debug, Error)]
pub enum SweeperError {
    #[error("lease sweep limit exceeded: {count} leases exceeds maximum {max}")]
    LeaseLimitExceeded { count: usize, max: usize },
    #[error("canary signal limit exceeded: {count} signals exceeds maximum {max}")]
    CanarySignalLimitExceeded { count: usize, max: usize },
    #[error("invalid canary configuration: {0}")]
    InvalidCanary(String),
    #[error(
        "invalid BLAKE3 digest hex for '{context}': expected 64 hex characters (32-byte digest)"
    )]
    InvalidDigestHex { context: String },
    #[error("invalid vault secret fingerprint for '{secret_ref}': {reason}")]
    InvalidSecretFingerprint { secret_ref: String, reason: String },
    #[error("workspace '{workspace}' I/O error at '{path}': {source}")]
    WorkspaceIo {
        workspace: String,
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("workspace '{workspace}' root path is not a directory: '{path}'")]
    InvalidWorkspaceRoot { workspace: String, path: String },
}

/// Severity level assigned to canary incidents and cross-workspace exposure findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl AlertSeverity {
    fn from_scanner_label(label: &str) -> Self {
        match label.to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" => Self::Medium,
            _ => Self::Low,
        }
    }
}

/// Constant-time byte-slice comparison backed by [`subtle::ConstantTimeEq`].
///
/// Compares every byte of equal-length slices without short-circuiting and without `unsafe`.
/// Returns `false` if the two slices have different lengths.
#[must_use]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

fn decode_digest_32(hex_str: &str) -> Option<Zeroizing<[u8; 32]>> {
    if hex_str.len() != 64 {
        return None;
    }
    let mut out = Zeroizing::new([0_u8; 32]);
    hex::decode_to_slice(hex_str, out.as_mut()).ok()?;
    Some(out)
}

fn hash_domain_separated_bytes(domain: &[u8], raw_value: &str) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    let raw_bytes = Zeroizing::new(raw_value.as_bytes().to_vec());
    hasher.update(&raw_bytes);
    let mut digest = Zeroizing::new([0_u8; 32]);
    digest.copy_from_slice(hasher.finalize().as_bytes());
    digest
}

/// Compute the domain-separated BLAKE3 hex digest for a raw canary token.
///
/// Uses domain separator `"penta-canary-fp-v1\0"` and wipes intermediate buffers via [`Zeroizing`].
#[must_use]
pub fn fingerprint_canary_token(raw_token: &str) -> String {
    let digest = hash_domain_separated_bytes(CANARY_FINGERPRINT_DOMAIN, raw_token);
    hex::encode(*digest)
}

/// Compute the domain-separated BLAKE3 hex digest for a raw Vault secret value.
///
/// Uses domain separator `"penta-vault-secret-fp-v1\0"` and wipes intermediate buffers via [`Zeroizing`].
#[must_use]
pub fn fingerprint_vault_secret(raw_secret: &str) -> String {
    let digest = hash_domain_separated_bytes(VAULT_SECRET_FINGERPRINT_DOMAIN, raw_secret);
    hex::encode(*digest)
}

// ============================================================================
// Component 1 — Zero-Trust Lease Expiry Sweeper
// ============================================================================

/// Ephemeral credential lease tracked by [`LeaseExpirySweeper`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub lease_id: String,
    pub bundle_id: String,
    pub secret_ref: String,
    pub principal: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_uses: Option<u64>,
    pub uses: u64,
    pub revoked: bool,
}

impl LeaseRecord {
    /// Construct a [`LeaseRecord`] from an existing [`DynamicLeaseRecord`].
    #[must_use]
    pub fn from_dynamic_lease(
        lease: &DynamicLeaseRecord,
        bundle_id: impl Into<String>,
        max_uses: Option<u64>,
        uses: u64,
    ) -> Self {
        Self {
            lease_id: lease.lease_id.clone(),
            bundle_id: bundle_id.into(),
            secret_ref: lease.resource.clone(),
            principal: lease.principal.clone(),
            issued_at_ms: lease.issued_at_ms,
            expires_at_ms: lease.expires_at_ms,
            max_uses,
            uses,
            revoked: lease.revoked,
        }
    }

    /// Tighten this lease record using TTL and max-use constraints from an [`AccessBundle`].
    #[must_use]
    pub fn with_access_bundle(mut self, bundle: &AccessBundle) -> Self {
        if let Some(bundle_exp) = bundle.expires_at_ms {
            self.expires_at_ms = self.expires_at_ms.min(bundle_exp);
        }
        if let Some(bundle_max) = bundle.max_uses {
            self.max_uses = Some(
                self.max_uses
                    .map_or(bundle_max, |current| current.min(bundle_max)),
            );
        }
        self
    }

    /// Classify the current status of this lease at `now_ms` with a `warning_window_ms` lookahead.
    ///
    /// Precedence order:
    /// 1. `AlreadyRevoked` when `self.revoked` is already true
    /// 2. `Expired` when `now_ms >= self.expires_at_ms`
    /// 3. `Exhausted` when `self.max_uses.is_some_and(|m| self.uses >= m)`
    /// 4. `ExpiringSoon { remaining_ms }` when `warning_window_ms > 0` and `remaining_ms <= warning_window_ms`
    /// 5. `Active` otherwise
    #[must_use]
    pub fn status_at(&self, now_ms: u64, warning_window_ms: u64) -> LeaseStatus {
        if self.revoked {
            return LeaseStatus::AlreadyRevoked;
        }
        if now_ms >= self.expires_at_ms {
            return LeaseStatus::Expired;
        }
        if self.max_uses.is_some_and(|max| self.uses >= max) {
            return LeaseStatus::Exhausted;
        }
        let remaining_ms = self.expires_at_ms.saturating_sub(now_ms);
        if warning_window_ms > 0 && remaining_ms <= warning_window_ms {
            LeaseStatus::ExpiringSoon { remaining_ms }
        } else {
            LeaseStatus::Active
        }
    }
}

/// Lifecycle state of a lease evaluated at a specific sweep timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseStatus {
    Active,
    ExpiringSoon { remaining_ms: u64 },
    Expired,
    Exhausted,
    AlreadyRevoked,
}

/// Reason a lease was transitioned to `revoked = true` during a sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseRevocationReason {
    Expired,
    Exhausted,
}

impl LeaseRevocationReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::Exhausted => "exhausted",
        }
    }
}

/// Audit-ready record of a lease newly revoked by [`sweep_leases`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRevocationEvent {
    pub lease_id: String,
    pub bundle_id: String,
    pub secret_ref: String,
    pub principal: String,
    pub reason: LeaseRevocationReason,
    pub revoked_at_ms: u64,
}

/// Deterministic summary produced by [`sweep_leases`].
///
/// Invariant: `active_count + newly_revoked.len() + already_revoked_count == leases.len()`.
/// `expiring_soon` is the subset of active leases within `warning_window_ms` of expiry,
/// ordered by `(expires_at_ms, lease_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseSweepReport {
    pub swept_at_ms: u64,
    pub active_count: usize,
    pub expiring_soon: Vec<LeaseRecord>,
    pub newly_revoked: Vec<LeaseRevocationEvent>,
    pub already_revoked_count: usize,
}

/// Zero-Trust Lease Expiry Sweeper with configurable expiry warning lookahead.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseExpirySweeper {
    pub warning_window_ms: u64,
}

impl LeaseExpirySweeper {
    #[must_use]
    pub const fn new(warning_window_ms: u64) -> Self {
        Self { warning_window_ms }
    }

    #[must_use]
    pub fn classify(&self, lease: &LeaseRecord, now_ms: u64) -> LeaseStatus {
        lease.status_at(now_ms, self.warning_window_ms)
    }

    pub fn sweep(
        &self,
        leases: &mut [LeaseRecord],
        now_ms: u64,
        audit_log: Option<&ProtectionAuditLog>,
    ) -> Result<LeaseSweepReport, SweeperError> {
        sweep_leases(leases, now_ms, self.warning_window_ms, audit_log)
    }
}

/// Deterministically sweep a slice of [`LeaseRecord`]s, revoking expired and exhausted leases.
///
/// - Rejects slices larger than [`MAX_SWEEP_LEASES`].
/// - Processes leases in deterministic `(lease_id, bundle_id, index)` order so both the report
///   and any appended [`ProtectionAuditLog`] entries are invariant to input slice permutation.
/// - Fully idempotent: repeating a sweep at the same `now_ms` produces `newly_revoked.is_empty()`
///   and appends zero duplicate audit entries.
pub fn sweep_leases(
    leases: &mut [LeaseRecord],
    now_ms: u64,
    warning_window_ms: u64,
    audit_log: Option<&ProtectionAuditLog>,
) -> Result<LeaseSweepReport, SweeperError> {
    if leases.len() > MAX_SWEEP_LEASES {
        return Err(SweeperError::LeaseLimitExceeded {
            count: leases.len(),
            max: MAX_SWEEP_LEASES,
        });
    }

    // Build deterministic processing order so audit entries & revocation events are stable.
    let mut ordered_indices: Vec<usize> = (0..leases.len()).collect();
    ordered_indices.sort_by(|&a, &b| {
        leases[a]
            .lease_id
            .cmp(&leases[b].lease_id)
            .then_with(|| leases[a].bundle_id.cmp(&leases[b].bundle_id))
            .then_with(|| a.cmp(&b))
    });

    let mut active_count = 0_usize;
    let mut already_revoked_count = 0_usize;
    let mut expiring_soon = Vec::new();
    let mut newly_revoked = Vec::new();

    for idx in ordered_indices {
        let lease = &mut leases[idx];
        match lease.status_at(now_ms, warning_window_ms) {
            LeaseStatus::AlreadyRevoked => {
                already_revoked_count += 1;
            }
            LeaseStatus::Active => {
                active_count += 1;
            }
            LeaseStatus::ExpiringSoon { .. } => {
                active_count += 1;
                expiring_soon.push(lease.clone());
            }
            LeaseStatus::Expired | LeaseStatus::Exhausted => {
                let reason = if now_ms >= lease.expires_at_ms {
                    LeaseRevocationReason::Expired
                } else {
                    LeaseRevocationReason::Exhausted
                };
                lease.revoked = true;

                if let Some(log) = audit_log {
                    log.record(
                        "lease_expiry_sweeper",
                        "lease_revoked",
                        format!("{}:{}", lease.bundle_id, lease.lease_id),
                        AuditDecision::Revoked,
                        format!(
                            "Revoked lease '{}' for principal '{}' on secret '{}' (reason={}, swept_at_ms={now_ms})",
                            lease.lease_id,
                            lease.principal,
                            lease.secret_ref,
                            reason.as_str(),
                        ),
                    );
                }

                newly_revoked.push(LeaseRevocationEvent {
                    lease_id: lease.lease_id.clone(),
                    bundle_id: lease.bundle_id.clone(),
                    secret_ref: lease.secret_ref.clone(),
                    principal: lease.principal.clone(),
                    reason,
                    revoked_at_ms: now_ms,
                });
            }
        }
    }

    expiring_soon.sort_by(|a, b| {
        a.expires_at_ms
            .cmp(&b.expires_at_ms)
            .then_with(|| a.lease_id.cmp(&b.lease_id))
            .then_with(|| a.bundle_id.cmp(&b.bundle_id))
    });

    Ok(LeaseSweepReport {
        swept_at_ms: now_ms,
        active_count,
        expiring_soon,
        newly_revoked,
        already_revoked_count,
    })
}

// ============================================================================
// Component 2 — Canary Tripwire Correlator
// ============================================================================

/// Exfiltration or callback channel observed on a canary tripwire signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryChannel {
    Dns,
    Http,
    Smtp,
    Custom,
}

/// Deployed canary record storing ONLY the domain-separated BLAKE3 fingerprint of the token.
///
/// Raw canary plaintext is never persisted inside this struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredCanary {
    pub canary_id: String,
    pub label: String,
    pub workspace_id: String,
    pub deployed_surface: String,
    pub token_fingerprint_hex: String,
    pub created_at_ms: u64,
}

impl RegisteredCanary {
    /// Register a canary from its raw token value, immediately hashing it via domain-separated
    /// BLAKE3 (`"penta-canary-fp-v1\0"`) with [`Zeroizing`] buffer hygiene.
    pub fn from_raw_token(
        canary_id: impl Into<String>,
        label: impl Into<String>,
        workspace_id: impl Into<String>,
        deployed_surface: impl Into<String>,
        raw_token: &str,
        created_at_ms: u64,
    ) -> Result<Self, SweeperError> {
        let canary_id = canary_id.into();
        if canary_id.trim().is_empty() {
            return Err(SweeperError::InvalidCanary(
                "canary_id must not be empty".to_string(),
            ));
        }
        if raw_token.is_empty() {
            return Err(SweeperError::InvalidCanary(
                "raw canary token must not be empty".to_string(),
            ));
        }
        let token_fingerprint_hex = fingerprint_canary_token(raw_token);
        Ok(Self {
            canary_id,
            label: label.into(),
            workspace_id: workspace_id.into(),
            deployed_surface: deployed_surface.into(),
            token_fingerprint_hex,
            created_at_ms,
        })
    }

    /// Construct a [`RegisteredCanary`] directly from an existing [`HoneytokenRecord`].
    pub fn from_honeytoken(
        record: &HoneytokenRecord,
        workspace_id: impl Into<String>,
    ) -> Result<Self, SweeperError> {
        Self::from_raw_token(
            record.id.clone(),
            record.label.clone(),
            workspace_id,
            record.placement.clone(),
            &record.decoy_value,
            record.created_at_ms,
        )
    }
}

/// Inbound callback signal observed on an OAST/DNS/HTTP/SMTP listener.
///
/// Custom `Debug` strictly redacts `observed_token_or_digest` to `"[REDACTED]"`, and `Drop`
/// zeroizes the sensitive field from memory.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryCallbackSignal {
    pub signal_id: String,
    pub observed_token_or_digest: String,
    pub is_prehashed_digest: bool,
    pub channel: CanaryChannel,
    pub source_ip: String,
    pub source_host: String,
    pub observed_at_ms: u64,
}

impl Zeroize for CanaryCallbackSignal {
    fn zeroize(&mut self) {
        self.observed_token_or_digest.zeroize();
    }
}

impl ZeroizeOnDrop for CanaryCallbackSignal {}

impl Drop for CanaryCallbackSignal {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for CanaryCallbackSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanaryCallbackSignal")
            .field("signal_id", &self.signal_id)
            .field("observed_token_or_digest", &"[REDACTED]")
            .field("is_prehashed_digest", &self.is_prehashed_digest)
            .field("channel", &self.channel)
            .field("source_ip", &self.source_ip)
            .field("source_host", &self.source_host)
            .field("observed_at_ms", &self.observed_at_ms)
            .finish()
    }
}

/// Correlated canary exfiltration incident (never contains raw canary plaintext or digests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryIncident {
    pub canary_id: String,
    pub label: String,
    pub workspace_id: String,
    pub deployed_surface: String,
    pub hit_count: usize,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub channels: Vec<CanaryChannel>,
    pub unique_source_ips: Vec<String>,
    pub unique_source_hosts: Vec<String>,
    pub severity: AlertSeverity,
}

/// Deterministic report emitted by [`correlate_canary_callbacks`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryCorrelationReport {
    pub total_canaries_checked: usize,
    pub total_signals_processed: usize,
    pub matched_signal_count: usize,
    pub unmatched_signal_count: usize,
    pub incidents: Vec<CanaryIncident>,
}

/// Stateful registry & correlator for deployed canary tripwires.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryTripwireCorrelator {
    canaries: Vec<RegisteredCanary>,
}

impl CanaryTripwireCorrelator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, canary: RegisteredCanary) -> Result<(), SweeperError> {
        if canary.canary_id.trim().is_empty() {
            return Err(SweeperError::InvalidCanary(
                "canary_id must not be empty".to_string(),
            ));
        }
        if decode_digest_32(&canary.token_fingerprint_hex).is_none() {
            return Err(SweeperError::InvalidDigestHex {
                context: canary.canary_id,
            });
        }
        self.canaries.push(canary);
        Ok(())
    }

    pub fn register_raw_token(
        &mut self,
        canary_id: impl Into<String>,
        label: impl Into<String>,
        workspace_id: impl Into<String>,
        deployed_surface: impl Into<String>,
        raw_token: &str,
        created_at_ms: u64,
    ) -> Result<&RegisteredCanary, SweeperError> {
        let canary = RegisteredCanary::from_raw_token(
            canary_id,
            label,
            workspace_id,
            deployed_surface,
            raw_token,
            created_at_ms,
        )?;
        self.canaries.push(canary);
        // Safe because we just pushed an element immediately above.
        self.canaries.last().ok_or_else(|| {
            SweeperError::InvalidCanary("failed to retrieve registered canary".to_string())
        })
    }

    #[must_use]
    pub fn canaries(&self) -> &[RegisteredCanary] {
        &self.canaries
    }

    pub fn correlate(
        &self,
        signals: &[CanaryCallbackSignal],
    ) -> Result<CanaryCorrelationReport, SweeperError> {
        correlate_canary_callbacks(&self.canaries, signals)
    }
}

struct IncidentAccumulator<'a> {
    canary: &'a RegisteredCanary,
    hit_count: usize,
    first_seen_ms: u64,
    last_seen_ms: u64,
    channels: BTreeSet<CanaryChannel>,
    source_ips: BTreeSet<String>,
    source_hosts: BTreeSet<String>,
}

/// Correlate callback signals against registered canaries using constant-time BLAKE3 comparison.
///
/// - Enforces `signals.len() <= MAX_CANARY_SIGNALS`.
/// - Validates all registered canary fingerprints upfront.
/// - Hashes non-prehashed signals using `"penta-canary-fp-v1\0"` inside [`Zeroizing`] buffers.
/// - Compares 32-byte digests with [`ct_eq_bytes`].
/// - Aggregates deterministic `BTreeMap`-ordered [`CanaryIncident`]s with zero raw canary leakage.
pub fn correlate_canary_callbacks(
    canaries: &[RegisteredCanary],
    signals: &[CanaryCallbackSignal],
) -> Result<CanaryCorrelationReport, SweeperError> {
    if signals.len() > MAX_CANARY_SIGNALS {
        return Err(SweeperError::CanarySignalLimitExceeded {
            count: signals.len(),
            max: MAX_CANARY_SIGNALS,
        });
    }

    let mut decoded_canaries: Vec<(&RegisteredCanary, Zeroizing<[u8; 32]>)> =
        Vec::with_capacity(canaries.len());
    for canary in canaries {
        let digest = decode_digest_32(&canary.token_fingerprint_hex).ok_or_else(|| {
            SweeperError::InvalidDigestHex {
                context: canary.canary_id.clone(),
            }
        })?;
        decoded_canaries.push((canary, digest));
    }

    let mut incidents_by_id: BTreeMap<String, IncidentAccumulator<'_>> = BTreeMap::new();
    let mut matched_signal_count = 0_usize;
    let mut unmatched_signal_count = 0_usize;

    for signal in signals {
        let signal_digest: Option<Zeroizing<[u8; 32]>> = if signal.is_prehashed_digest {
            decode_digest_32(&signal.observed_token_or_digest)
        } else if signal.observed_token_or_digest.is_empty() {
            None
        } else {
            Some(hash_domain_separated_bytes(
                CANARY_FINGERPRINT_DOMAIN,
                &signal.observed_token_or_digest,
            ))
        };

        let Some(sig_bytes) = signal_digest else {
            unmatched_signal_count += 1;
            continue;
        };

        let mut matched_any = false;
        // Scan all registered canaries without short-circuiting so comparison cost stays uniform.
        for (canary, canary_bytes) in &decoded_canaries {
            if ct_eq_bytes(&sig_bytes[..], &canary_bytes[..]) {
                matched_any = true;
                let entry = incidents_by_id
                    .entry(canary.canary_id.clone())
                    .or_insert_with(|| IncidentAccumulator {
                        canary,
                        hit_count: 0,
                        first_seen_ms: signal.observed_at_ms,
                        last_seen_ms: signal.observed_at_ms,
                        channels: BTreeSet::new(),
                        source_ips: BTreeSet::new(),
                        source_hosts: BTreeSet::new(),
                    });
                entry.hit_count = entry.hit_count.saturating_add(1);
                entry.first_seen_ms = entry.first_seen_ms.min(signal.observed_at_ms);
                entry.last_seen_ms = entry.last_seen_ms.max(signal.observed_at_ms);
                entry.channels.insert(signal.channel);
                let trimmed_ip = signal.source_ip.trim();
                if !trimmed_ip.is_empty() {
                    entry.source_ips.insert(trimmed_ip.to_string());
                }
                let trimmed_host = signal.source_host.trim();
                if !trimmed_host.is_empty() {
                    entry.source_hosts.insert(trimmed_host.to_string());
                }
            }
        }

        if matched_any {
            matched_signal_count += 1;
        } else {
            unmatched_signal_count += 1;
        }
    }

    let incidents: Vec<CanaryIncident> = incidents_by_id
        .into_values()
        .map(|acc| {
            let channels: Vec<CanaryChannel> = acc.channels.into_iter().collect();
            let unique_source_ips: Vec<String> = acc.source_ips.into_iter().collect();
            let unique_source_hosts: Vec<String> = acc.source_hosts.into_iter().collect();
            let severity = if acc.hit_count >= 2
                || channels.len() >= 2
                || unique_source_ips.len() >= 2
                || unique_source_hosts.len() >= 2
            {
                AlertSeverity::Critical
            } else {
                AlertSeverity::High
            };
            CanaryIncident {
                canary_id: acc.canary.canary_id.clone(),
                label: acc.canary.label.clone(),
                workspace_id: acc.canary.workspace_id.clone(),
                deployed_surface: acc.canary.deployed_surface.clone(),
                hit_count: acc.hit_count,
                first_seen_ms: acc.first_seen_ms,
                last_seen_ms: acc.last_seen_ms,
                channels,
                unique_source_ips,
                unique_source_hosts,
                severity,
            }
        })
        .collect();

    Ok(CanaryCorrelationReport {
        total_canaries_checked: canaries.len(),
        total_signals_processed: signals.len(),
        matched_signal_count,
        unmatched_signal_count,
        incidents,
    })
}

// ============================================================================
// Component 3 — Cross-Workspace Exposure Auditor
// ============================================================================

/// One-way domain-separated BLAKE3 fingerprint of a Vault secret value.
///
/// Raw secret plaintext is NEVER stored inside this struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSecretFingerprint {
    pub secret_ref: String,
    pub digest_hex: String,
    pub min_token_len: usize,
}

impl VaultSecretFingerprint {
    /// Construct a [`VaultSecretFingerprint`] from a secret reference and raw secret value.
    ///
    /// Rejects empty `secret_ref` or secrets shorter than [`MIN_SECRET_FINGERPRINT_LEN`] (12 bytes).
    /// Immediately hashes the raw secret into a domain-separated BLAKE3 digest and never retains
    /// the plaintext or exact length.
    pub fn from_secret(
        secret_ref: impl Into<String>,
        raw_secret: &str,
    ) -> Result<Self, SweeperError> {
        let secret_ref = secret_ref.into();
        if secret_ref.trim().is_empty() {
            return Err(SweeperError::InvalidSecretFingerprint {
                secret_ref,
                reason: "secret_ref must not be empty".to_string(),
            });
        }
        if raw_secret.len() < MIN_SECRET_FINGERPRINT_LEN {
            return Err(SweeperError::InvalidSecretFingerprint {
                secret_ref,
                reason: format!(
                    "secret must be at least {MIN_SECRET_FINGERPRINT_LEN} bytes for fingerprint matching"
                ),
            });
        }
        let digest_hex = fingerprint_vault_secret(raw_secret);
        Ok(Self {
            secret_ref,
            digest_hex,
            min_token_len: MIN_SECRET_FINGERPRINT_LEN,
        })
    }

    /// Override the minimum candidate token length, clamped to at least [`MIN_SECRET_FINGERPRINT_LEN`].
    #[must_use]
    pub fn with_min_token_len(mut self, min_len: usize) -> Self {
        self.min_token_len = min_len.max(MIN_SECRET_FINGERPRINT_LEN);
        self
    }
}

/// Detection engine that flagged an exposure finding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureDetector {
    ScannerPattern(String),
    VaultFingerprintMatch(String),
}

/// Single secret/PII exposure discovered inside a workspace file.
///
/// `redacted_context` is guaranteed never to contain raw secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureFinding {
    pub workspace_name: String,
    pub relative_path: String,
    pub line_number: usize,
    pub detector: ExposureDetector,
    pub severity: AlertSeverity,
    pub redacted_context: String,
}

/// Summary report returned by [`audit_workspace_exposures`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceExposureReport {
    pub workspaces_scanned: usize,
    pub files_scanned: usize,
    pub skipped_symlinks: usize,
    pub skipped_oversized: usize,
    pub skipped_binary: usize,
    pub skipped_depth_exceeded: usize,
    pub file_limit_reached: bool,
    pub findings: Vec<ExposureFinding>,
}

/// Cross-workspace secret exposure auditor combining [`SecretScanner`] and Vault fingerprint checks.
#[derive(Debug, Clone)]
pub struct CrossWorkspaceExposureAuditor {
    scanner: SecretScanner,
}

impl Default for CrossWorkspaceExposureAuditor {
    fn default() -> Self {
        Self::new()
    }
}

impl CrossWorkspaceExposureAuditor {
    #[must_use]
    pub fn new() -> Self {
        Self {
            scanner: SecretScanner::new(),
        }
    }

    #[must_use]
    pub fn with_scanner(scanner: SecretScanner) -> Self {
        Self { scanner }
    }

    pub fn audit(
        &self,
        workspaces: &[(String, PathBuf)],
        secret_fingerprints: &[VaultSecretFingerprint],
    ) -> Result<WorkspaceExposureReport, SweeperError> {
        audit_workspace_exposures_with_scanner(&self.scanner, workspaces, secret_fingerprints)
    }
}

/// Audit one or more local workspaces for leaked credentials using both [`SecretScanner`] patterns
/// and constant-time [`VaultSecretFingerprint`] matching.
///
/// Safety and determinism guarantees:
/// - Purely iterative traversal (`Vec<(PathBuf, usize)>`, zero recursion) enforcing
///   [`MAX_AUDIT_DIR_DEPTH`], [`MAX_AUDIT_FILES`], and [`MAX_AUDIT_FILE_BYTES`].
/// - Uses `fs::symlink_metadata` on every path and strictly refuses/skips all symlinks.
/// - Skips oversized and binary/non-UTF-8 files without aborting.
/// - Emits deterministically sorted [`ExposureFinding`]s with zero raw secrets anywhere in
///   findings, `Debug`, or serialized JSON.
pub fn audit_workspace_exposures(
    workspaces: &[(String, PathBuf)],
    secret_fingerprints: &[VaultSecretFingerprint],
) -> Result<WorkspaceExposureReport, SweeperError> {
    let scanner = SecretScanner::new();
    audit_workspace_exposures_with_scanner(&scanner, workspaces, secret_fingerprints)
}

struct CompiledSecretFingerprint<'a> {
    secret_ref: &'a str,
    digest: Zeroizing<[u8; 32]>,
    min_token_len: usize,
}

fn audit_workspace_exposures_with_scanner(
    scanner: &SecretScanner,
    workspaces: &[(String, PathBuf)],
    secret_fingerprints: &[VaultSecretFingerprint],
) -> Result<WorkspaceExposureReport, SweeperError> {
    let mut compiled_fps: Vec<CompiledSecretFingerprint<'_>> =
        Vec::with_capacity(secret_fingerprints.len());
    for fp in secret_fingerprints {
        let digest =
            decode_digest_32(&fp.digest_hex).ok_or_else(|| SweeperError::InvalidDigestHex {
                context: fp.secret_ref.clone(),
            })?;
        compiled_fps.push(CompiledSecretFingerprint {
            secret_ref: fp.secret_ref.as_str(),
            digest,
            min_token_len: fp.min_token_len.max(MIN_SECRET_FINGERPRINT_LEN),
        });
    }

    let mut report = WorkspaceExposureReport {
        workspaces_scanned: 0,
        files_scanned: 0,
        skipped_symlinks: 0,
        skipped_oversized: 0,
        skipped_binary: 0,
        skipped_depth_exceeded: 0,
        file_limit_reached: false,
        findings: Vec::new(),
    };

    for (workspace_name, root_path) in workspaces {
        if report.file_limit_reached {
            break;
        }
        let root_meta =
            fs::symlink_metadata(root_path).map_err(|source| SweeperError::WorkspaceIo {
                workspace: workspace_name.clone(),
                path: root_path.display().to_string(),
                source,
            })?;
        let root_ft = root_meta.file_type();
        if root_ft.is_symlink() {
            report.skipped_symlinks += 1;
            continue;
        }
        if !root_ft.is_dir() {
            return Err(SweeperError::InvalidWorkspaceRoot {
                workspace: workspace_name.clone(),
                path: root_path.display().to_string(),
            });
        }

        report.workspaces_scanned += 1;
        walk_workspace_iteratively(
            scanner,
            workspace_name,
            root_path,
            &compiled_fps,
            &mut report,
        )?;
    }

    report.findings.sort_by(|a, b| {
        a.workspace_name
            .cmp(&b.workspace_name)
            .then_with(|| a.relative_path.cmp(&b.relative_path))
            .then_with(|| a.line_number.cmp(&b.line_number))
            .then_with(|| a.detector.cmp(&b.detector))
    });

    Ok(report)
}

fn walk_workspace_iteratively(
    scanner: &SecretScanner,
    workspace_name: &str,
    root_path: &Path,
    compiled_fps: &[CompiledSecretFingerprint<'_>],
    report: &mut WorkspaceExposureReport,
) -> Result<(), SweeperError> {
    let mut stack: Vec<(PathBuf, usize)> = vec![(root_path.to_path_buf(), 0)];

    while let Some((dir_path, depth)) = stack.pop() {
        if report.file_limit_reached {
            break;
        }

        let dir_meta =
            fs::symlink_metadata(&dir_path).map_err(|source| SweeperError::WorkspaceIo {
                workspace: workspace_name.to_string(),
                path: dir_path.display().to_string(),
                source,
            })?;
        if dir_meta.file_type().is_symlink() {
            report.skipped_symlinks += 1;
            continue;
        }
        if !dir_meta.file_type().is_dir() {
            continue;
        }

        let read_dir = fs::read_dir(&dir_path).map_err(|source| SweeperError::WorkspaceIo {
            workspace: workspace_name.to_string(),
            path: dir_path.display().to_string(),
            source,
        })?;

        let mut entries: Vec<fs::DirEntry> = Vec::new();
        for entry_res in read_dir {
            let entry = entry_res.map_err(|source| SweeperError::WorkspaceIo {
                workspace: workspace_name.to_string(),
                path: dir_path.display().to_string(),
                source,
            })?;
            entries.push(entry);
        }
        // Sort entries lexicographically for deterministic traversal order.
        entries.sort_by_key(|e| e.file_name());

        let mut child_dirs: Vec<(PathBuf, usize)> = Vec::new();

        for entry in entries {
            let entry_path = entry.path();
            let meta =
                fs::symlink_metadata(&entry_path).map_err(|source| SweeperError::WorkspaceIo {
                    workspace: workspace_name.to_string(),
                    path: entry_path.display().to_string(),
                    source,
                })?;
            let ft = meta.file_type();

            if ft.is_symlink() {
                report.skipped_symlinks += 1;
                continue;
            }
            if ft.is_dir() {
                if entry.file_name() == ".git" {
                    continue;
                }
                let next_depth = depth + 1;
                if next_depth > MAX_AUDIT_DIR_DEPTH {
                    report.skipped_depth_exceeded += 1;
                    continue;
                }
                child_dirs.push((entry_path, next_depth));
                continue;
            }
            if !ft.is_file() {
                // Skip special filesystem objects (FIFOs, sockets, device nodes).
                continue;
            }

            if report.files_scanned >= MAX_AUDIT_FILES {
                report.file_limit_reached = true;
                break;
            }
            if meta.len() > MAX_AUDIT_FILE_BYTES {
                report.skipped_oversized += 1;
                continue;
            }

            let Some(text) = read_bounded_utf8_file(workspace_name, &entry_path, &meta, report)?
            else {
                continue;
            };

            report.files_scanned += 1;
            let rel_path = normalized_relative_path(root_path, &entry_path);
            scan_file_lines(
                scanner,
                workspace_name,
                &rel_path,
                text.as_str(),
                compiled_fps,
                &mut report.findings,
            );
        }

        // Push subdirectories in reverse lexicographical order so LIFO pop visits them in order.
        for child in child_dirs.into_iter().rev() {
            stack.push(child);
        }
    }

    Ok(())
}

fn read_bounded_utf8_file(
    workspace_name: &str,
    path: &Path,
    pre_meta: &fs::Metadata,
    report: &mut WorkspaceExposureReport,
) -> Result<Option<Zeroizing<String>>, SweeperError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        if UNIX_OPEN_NOFOLLOW_NONBLOCK != 0 {
            opts.custom_flags(UNIX_OPEN_NOFOLLOW_NONBLOCK);
        }
    }

    let file = match opts.open(path) {
        Ok(file) => file,
        Err(source) => {
            #[cfg(unix)]
            if UNIX_ELOOP >= 0 && source.raw_os_error() == Some(UNIX_ELOOP) {
                report.skipped_symlinks += 1;
                return Ok(None);
            }
            return Err(SweeperError::WorkspaceIo {
                workspace: workspace_name.to_string(),
                path: path.display().to_string(),
                source,
            });
        }
    };

    // Re-validate the opened file descriptor to defeat TOCTOU symlink/FIFO swaps.
    let fd_meta = file
        .metadata()
        .map_err(|source| SweeperError::WorkspaceIo {
            workspace: workspace_name.to_string(),
            path: path.display().to_string(),
            source,
        })?;
    if !fd_meta.file_type().is_file() {
        return Ok(None);
    }
    #[cfg(unix)]
    if (fd_meta.dev(), fd_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
        return Ok(None);
    }
    #[cfg(not(unix))]
    let _ = pre_meta;

    if fd_meta.len() > MAX_AUDIT_FILE_BYTES {
        report.skipped_oversized += 1;
        return Ok(None);
    }

    // Guard against concurrent file growth beyond MAX_AUDIT_FILE_BYTES by reading at most limit + 1 bytes.
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_AUDIT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| SweeperError::WorkspaceIo {
            workspace: workspace_name.to_string(),
            path: path.display().to_string(),
            source,
        })?;

    if (bytes.len() as u64) > MAX_AUDIT_FILE_BYTES {
        report.skipped_oversized += 1;
        return Ok(None);
    }

    if bytes.contains(&0) {
        report.skipped_binary += 1;
        return Ok(None);
    }

    let raw_vec = std::mem::take(&mut *bytes);
    match String::from_utf8(raw_vec) {
        Ok(text) => Ok(Some(Zeroizing::new(text))),
        Err(err) => {
            let mut invalid = err.into_bytes();
            invalid.zeroize();
            report.skipped_binary += 1;
            Ok(None)
        }
    }
}

fn normalized_relative_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn scan_file_lines(
    scanner: &SecretScanner,
    workspace_name: &str,
    relative_path: &str,
    text: &str,
    compiled_fps: &[CompiledSecretFingerprint<'_>],
    out: &mut Vec<ExposureFinding>,
) {
    for (idx, line) in text.lines().enumerate() {
        let line_number = idx + 1;
        let line_len = line.len();
        let scanner_hits =
            scanner.scan_text(line, ScanSurface::RepositoryFile, relative_path, None, None);

        // Match whitespace/quote/delimiter-delimited candidate tokens against Vault fingerprints.
        let mut matched_secret_refs: BTreeSet<&str> = BTreeSet::new();

        if !compiled_fps.is_empty() {
            let candidates = extract_candidate_tokens(line);
            for token in candidates {
                if token.len() < MIN_SECRET_FINGERPRINT_LEN {
                    continue;
                }
                let digest = hash_domain_separated_bytes(VAULT_SECRET_FINGERPRINT_DOMAIN, token);
                for fp in compiled_fps {
                    if token.len() >= fp.min_token_len && ct_eq_bytes(&digest[..], &fp.digest[..]) {
                        matched_secret_refs.insert(fp.secret_ref);
                    }
                }
            }
        }

        if scanner_hits.is_empty() && matched_secret_refs.is_empty() {
            continue;
        }

        let mut seen_detectors: BTreeSet<ExposureDetector> = BTreeSet::new();

        for hit in scanner_hits {
            let detector = ExposureDetector::ScannerPattern(hit.detector_id);
            if seen_detectors.insert(detector.clone()) {
                let redacted_context = build_redacted_context(line_number, line_len, &detector);
                out.push(ExposureFinding {
                    workspace_name: workspace_name.to_string(),
                    relative_path: relative_path.to_string(),
                    line_number,
                    detector,
                    severity: AlertSeverity::from_scanner_label(&hit.severity),
                    redacted_context,
                });
            }
        }

        for secret_ref in matched_secret_refs {
            let detector = ExposureDetector::VaultFingerprintMatch(secret_ref.to_string());
            if seen_detectors.insert(detector.clone()) {
                let redacted_context = build_redacted_context(line_number, line_len, &detector);
                out.push(ExposureFinding {
                    workspace_name: workspace_name.to_string(),
                    relative_path: relative_path.to_string(),
                    line_number,
                    detector,
                    severity: AlertSeverity::Critical,
                    redacted_context,
                });
            }
        }
    }
}

fn is_coarse_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>'
        )
}

fn extract_candidate_tokens<'a>(line: &'a str) -> Vec<&'a str> {
    let mut seen: BTreeSet<&'a str> = BTreeSet::new();
    let mut out: Vec<&'a str> = Vec::new();

    let mut push_unique = |tok: &'a str| {
        let trimmed = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '`'));
        if trimmed.len() >= MIN_SECRET_FINGERPRINT_LEN && seen.insert(trimmed) {
            out.push(trimmed);
        }
    };

    for coarse in line.split(is_coarse_delimiter) {
        if coarse.len() < MIN_SECRET_FINGERPRINT_LEN {
            continue;
        }
        push_unique(coarse);

        // Preserve trailing `=` (e.g. Base64 padding) on KEY=VALUE assignments via split_once.
        if let Some((lhs, rhs)) = coarse.split_once('=') {
            push_unique(lhs);
            push_unique(rhs);
        }
        if let Some((lhs, rhs)) = coarse.split_once(':') {
            push_unique(lhs);
            push_unique(rhs);
        }
        // Also inspect finer segments delimited by URI/assignment separators.
        for fine in coarse.split(['=', ':', '@', '/', '?', '&']) {
            push_unique(fine);
        }
    }

    out
}

/// Build strictly non-secret structural metadata context for an [`ExposureFinding`].
///
/// Never copies raw line text, values, quoted literals, URLs, or adjacent tokens so that
/// partial matches, nested secrets, and adjacent un-fingerprinted credentials cannot leak.
fn build_redacted_context(
    line_number: usize,
    line_len: usize,
    detector: &ExposureDetector,
) -> String {
    match detector {
        ExposureDetector::ScannerPattern(id) => {
            format!(
                "line {line_number}: scanner pattern '{id}' detected ([REDACTED], line_len={line_len})"
            )
        }
        ExposureDetector::VaultFingerprintMatch(secret_ref) => {
            format!(
                "line {line_number}: vault secret '{secret_ref}' detected ([REDACTED], line_len={line_len})"
            )
        }
    }
}
