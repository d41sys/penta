//! Dynamic Ephemeral Secret Leases, Machine Identities (Universal Auth), and Just-In-Time PAM.
//!
//! Aligned with NIST SP 800-207 (Zero Trust per-session least privilege) and Infisical's
//! Machine Identity + Dynamic Secrets + PAM model.

use std::collections::BTreeMap;
use std::sync::Mutex;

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

/// Minimum allowed Machine Identity session token TTL (seconds).
pub const MIN_SESSION_TTL_SECONDS: u64 = 60;
/// Maximum allowed Machine Identity session token TTL (seconds, 1 hour).
pub const MAX_SESSION_TTL_SECONDS: u64 = 3_600;
/// Minimum allowed dynamic credential lease TTL (seconds).
pub const MIN_LEASE_TTL_SECONDS: u64 = 30;
/// Maximum allowed dynamic credential lease TTL (seconds, 24 hours).
pub const MAX_LEASE_TTL_SECONDS: u64 = 86_400;
/// Minimum allowed JIT PAM elevation TTL (seconds).
pub const MIN_ELEVATION_TTL_SECONDS: u64 = 60;
/// Maximum allowed JIT PAM elevation TTL (seconds, 4 hours).
pub const MAX_ELEVATION_TTL_SECONDS: u64 = 14_400;

#[derive(Debug, Error)]
pub enum PamError {
    #[error("machine identity '{0}' not found")]
    IdentityNotFound(String),
    #[error("machine identity authentication failed")]
    AuthFailed,
    #[error("session token '{0}' not found")]
    SessionTokenNotFound(String),
    #[error("session token '{0}' is expired or revoked")]
    SessionTokenInactive(String),
    #[error("lease '{0}' not found")]
    LeaseNotFound(String),
    #[error("lease '{0}' is expired or revoked")]
    LeaseInactive(String),
    #[error("PAM request '{0}' not found")]
    RequestNotFound(String),
    #[error("PAM elevation '{0}' is not active or has expired")]
    ElevationInactive(String),
    #[error("PAM approver or reviewer must not be empty")]
    InvalidApprover,
    #[error("PAM dual-control violation: actor '{actor}' cannot self-approve as '{approver}'")]
    SelfApprovalForbidden { actor: String, approver: String },
    #[error("PAM request '{request_id}' cannot transition from {current:?} to {attempted:?}")]
    InvalidDecisionTransition {
        request_id: String,
        current: PamDecisionStatus,
        attempted: PamDecisionStatus,
    },
    #[error("PAM elevation requires operator approval")]
    ApprovalRequired,
    #[error("PAM persistence crypto error")]
    CryptoFailed,
    #[error("PAM persistence store error: {0}")]
    Store(String),
    #[error("PAM serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedPamAuthPayload {
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Serialize, Deserialize)]
struct PlainPamAuthMaterial {
    secret_salt_b64: String,
    client_secret_hash_b64: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DynamicLeaseKind {
    PostgresEphemeral,
    CloudStsSession,
    SshShortLivedCert,
    ApiScopedToken,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicLeaseRecord {
    pub lease_id: String,
    pub kind: DynamicLeaseKind,
    pub resource: String,
    pub principal: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked: bool,
    pub workflow_run_id: Option<String>,
}

/// Ephemeral credential returned once when a lease is created.
pub struct IssuedDynamicLease {
    pub record: DynamicLeaseRecord,
    pub ephemeral_credential: Zeroizing<String>,
}

impl std::fmt::Debug for IssuedDynamicLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedDynamicLease")
            .field("lease_id", &self.record.lease_id)
            .field("resource", &self.record.resource)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineIdentitySummary {
    pub client_id: String,
    pub name: String,
    pub allowed_scopes: Vec<String>,
    pub revoked: bool,
}

struct MachineIdentityRecord {
    summary: MachineIdentitySummary,
    /// Per-identity 256-bit random salt used as the BLAKE3 keyed-hash key.
    secret_salt: Zeroizing<[u8; 32]>,
    /// Keyed BLAKE3 digest bound to `(secret_salt, client_id, client_secret)`.
    client_secret_hash: Zeroizing<[u8; 32]>,
}

struct SessionTokenRecord {
    token_id: String,
    client_id: String,
    scopes: Vec<String>,
    expires_at_ms: u64,
    revoked: bool,
    bearer_salt: Zeroizing<[u8; 32]>,
    bearer_hash: Zeroizing<[u8; 32]>,
}

fn hash_machine_secret(salt: &[u8; 32], client_id: &str, client_secret: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(salt);
    hasher.update(b"penta.pam.machine-identity.v1\0");
    hasher.update(client_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(client_secret.as_bytes());
    *hasher.finalize().as_bytes()
}

fn hash_session_bearer(salt: &[u8; 32], token_id: &str, bearer_value: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(salt);
    hasher.update(b"penta.pam.session-token.v1\0");
    hasher.update(token_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(bearer_value.as_bytes());
    *hasher.finalize().as_bytes()
}

fn build_identity_aad(client_id: &str, allowed_scopes_json: &str, revoked: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48 + client_id.len() + allowed_scopes_json.len());
    aad.extend_from_slice(b"penta.pam.identity.v2\0");
    aad.extend_from_slice(&(client_id.len() as u64).to_be_bytes());
    aad.extend_from_slice(client_id.as_bytes());
    aad.extend_from_slice(&(allowed_scopes_json.len() as u64).to_be_bytes());
    aad.extend_from_slice(allowed_scopes_json.as_bytes());
    aad.push(u8::from(revoked));
    aad
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedSessionToken {
    pub token_id: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub expires_at_ms: u64,
    pub bearer_value: String,
}

impl std::fmt::Debug for ScopedSessionToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopedSessionToken")
            .field("token_id", &self.token_id)
            .field("client_id", &self.client_id)
            .field("scopes", &self.scopes)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("bearer_value", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PamDecisionStatus {
    Pending,
    Approved,
    Denied,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamElevationRecord {
    pub request_id: String,
    pub actor: String,
    pub target_resource: String,
    pub justification: String,
    pub ttl_seconds: u64,
    pub status: PamDecisionStatus,
    pub approved_by: Option<String>,
    pub expires_at_ms: Option<u64>,
    pub session_audit_hash: String,
}

/// Unified manager for Machine Identities, Dynamic Ephemeral Leases, and Just-In-Time PAM.
#[derive(Default)]
pub struct PamAndLeaseBroker {
    identities: BTreeMap<String, MachineIdentityRecord>,
    sessions: Mutex<BTreeMap<String, SessionTokenRecord>>,
    leases: BTreeMap<String, DynamicLeaseRecord>,
    elevations: BTreeMap<String, PamElevationRecord>,
    audit: ProtectionAuditLog,
}

impl std::fmt::Debug for PamAndLeaseBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let session_count = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        f.debug_struct("PamAndLeaseBroker")
            .field("identities", &self.identities.len())
            .field("sessions", &session_count)
            .field("leases", &self.leases.len())
            .field("elevations", &self.elevations.len())
            .finish_non_exhaustive()
    }
}

impl PamAndLeaseBroker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn audit_log(&self) -> &ProtectionAuditLog {
        &self.audit
    }

    /// Provision a non-human Machine Identity (`Universal Auth` client_id + one-time client_secret).
    pub fn register_machine_identity(
        &mut self,
        name: &str,
        allowed_scopes: Vec<String>,
    ) -> (MachineIdentitySummary, Zeroizing<String>) {
        let mut id_bytes = [0_u8; 8];
        let mut sec_bytes = Zeroizing::new([0_u8; 24]);
        let mut secret_salt = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(&mut id_bytes);
        rand::rng().fill_bytes(sec_bytes.as_mut());
        rand::rng().fill_bytes(secret_salt.as_mut());

        let client_id = format!("mi_{}", hex::encode(id_bytes));
        let client_secret = Zeroizing::new(format!(
            "penta_mi_sec_{}",
            hex::encode(sec_bytes.as_slice())
        ));
        let hash = Zeroizing::new(hash_machine_secret(
            &secret_salt,
            &client_id,
            &client_secret,
        ));

        let summary = MachineIdentitySummary {
            client_id: client_id.clone(),
            name: name.to_string(),
            allowed_scopes,
            revoked: false,
        };
        self.identities.insert(
            client_id.clone(),
            MachineIdentityRecord {
                summary: summary.clone(),
                secret_salt,
                client_secret_hash: hash,
            },
        );
        self.audit.record(
            "pam",
            "register_machine_identity",
            &client_id,
            AuditDecision::Allowed,
            format!("Registered machine identity '{name}'"),
        );
        (summary, client_secret)
    }

    /// Revoke a Machine Identity and immediately invalidate all active session tokens issued for it.
    pub fn revoke_machine_identity(
        &mut self,
        client_id: &str,
    ) -> Result<MachineIdentitySummary, PamError> {
        let summary = {
            let rec = self
                .identities
                .get_mut(client_id)
                .ok_or_else(|| PamError::IdentityNotFound(client_id.to_string()))?;
            rec.summary.revoked = true;
            rec.summary.clone()
        };
        {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for sess in sessions.values_mut() {
                if sess.client_id == client_id {
                    sess.revoked = true;
                }
            }
        }
        self.audit.record(
            "pam",
            "revoke_machine_identity",
            client_id,
            AuditDecision::Revoked,
            format!("Revoked machine identity '{}'", summary.name),
        );
        Ok(summary)
    }

    /// Authenticate a Machine Identity using constant-time BLAKE3 verification and issue a tracked short-lived token.
    pub fn authenticate_machine_identity(
        &self,
        client_id: &str,
        client_secret: &str,
        ttl_seconds: u64,
    ) -> Result<ScopedSessionToken, PamError> {
        let rec = self
            .identities
            .get(client_id)
            .ok_or_else(|| PamError::IdentityNotFound(client_id.to_string()))?;
        if rec.summary.revoked {
            self.audit.record(
                client_id,
                "machine_auth",
                client_id,
                AuditDecision::Blocked,
                "Identity revoked",
            );
            return Err(PamError::AuthFailed);
        }
        let provided_hash = Zeroizing::new(hash_machine_secret(
            &rec.secret_salt,
            client_id,
            client_secret,
        ));
        if !bool::from(provided_hash.ct_eq(rec.client_secret_hash.as_slice())) {
            self.audit.record(
                client_id,
                "machine_auth",
                client_id,
                AuditDecision::Blocked,
                "Invalid client secret",
            );
            return Err(PamError::AuthFailed);
        }

        let mut tok = Zeroizing::new([0_u8; 20]);
        let mut bearer_salt = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(tok.as_mut());
        rand::rng().fill_bytes(bearer_salt.as_mut());

        let token_id = format!("tok_{}", hex::encode(&tok[..6]));
        let effective_ttl = ttl_seconds.clamp(MIN_SESSION_TTL_SECONDS, MAX_SESSION_TTL_SECONDS);
        let expires_at_ms = now_ms().saturating_add(effective_ttl.saturating_mul(1_000));
        let bearer_value = format!("penta_sess_{}", hex::encode(tok.as_slice()));
        let bearer_hash =
            Zeroizing::new(hash_session_bearer(&bearer_salt, &token_id, &bearer_value));

        {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions.insert(
                token_id.clone(),
                SessionTokenRecord {
                    token_id: token_id.clone(),
                    client_id: client_id.to_string(),
                    scopes: rec.summary.allowed_scopes.clone(),
                    expires_at_ms,
                    revoked: false,
                    bearer_salt,
                    bearer_hash,
                },
            );
        }

        self.audit.record(
            client_id,
            "machine_auth",
            &token_id,
            AuditDecision::Allowed,
            format!("Issued short-lived session token (ttl={effective_ttl}s)"),
        );
        Ok(ScopedSessionToken {
            token_id,
            client_id: client_id.to_string(),
            scopes: rec.summary.allowed_scopes.clone(),
            expires_at_ms,
            bearer_value,
        })
    }

    /// Validate a tracked `ScopedSessionToken` bearer value in constant time and verify it is active.
    pub fn validate_session_token(
        &self,
        bearer_value: &str,
    ) -> Result<ScopedSessionToken, PamError> {
        let Some(hex_body) = bearer_value.strip_prefix("penta_sess_") else {
            return Err(PamError::AuthFailed);
        };
        if hex_body.len() < 12 || !hex_body.is_ascii() {
            return Err(PamError::AuthFailed);
        }
        let token_id = format!("tok_{}", &hex_body[..12]);
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rec = sessions
            .get(&token_id)
            .ok_or_else(|| PamError::SessionTokenNotFound(token_id.clone()))?;
        let candidate_hash = Zeroizing::new(hash_session_bearer(
            &rec.bearer_salt,
            &rec.token_id,
            bearer_value,
        ));
        if !bool::from(candidate_hash.ct_eq(rec.bearer_hash.as_slice())) {
            return Err(PamError::AuthFailed);
        }
        let identity_revoked = self
            .identities
            .get(&rec.client_id)
            .is_none_or(|id| id.summary.revoked);
        if rec.revoked || identity_revoked || now_ms() > rec.expires_at_ms {
            return Err(PamError::SessionTokenInactive(rec.token_id.clone()));
        }
        Ok(ScopedSessionToken {
            token_id: rec.token_id.clone(),
            client_id: rec.client_id.clone(),
            scopes: rec.scopes.clone(),
            expires_at_ms: rec.expires_at_ms,
            bearer_value: bearer_value.to_string(),
        })
    }

    /// Explicitly revoke an issued `ScopedSessionToken` by `token_id`.
    pub fn revoke_session_token(&self, token_id: &str) -> Result<(), PamError> {
        let client_id = {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rec = sessions
                .get_mut(token_id)
                .ok_or_else(|| PamError::SessionTokenNotFound(token_id.to_string()))?;
            rec.revoked = true;
            rec.client_id.clone()
        };
        self.audit.record(
            &client_id,
            "revoke_session_token",
            token_id,
            AuditDecision::Revoked,
            "Revoked scoped session token",
        );
        Ok(())
    }

    /// Issue a TTL-bounded dynamic credential lease (auto-revoked on workflow cleanup).
    pub fn issue_dynamic_lease(
        &mut self,
        kind: DynamicLeaseKind,
        resource: &str,
        principal: &str,
        ttl_seconds: u64,
        workflow_run_id: Option<String>,
    ) -> IssuedDynamicLease {
        let mut raw = Zeroizing::new([0_u8; 16]);
        rand::rng().fill_bytes(raw.as_mut());
        let lease_id = format!("lease_{}", hex::encode(&raw[..6]));
        let issued_at_ms = now_ms();
        let effective_ttl = ttl_seconds.clamp(MIN_LEASE_TTL_SECONDS, MAX_LEASE_TTL_SECONDS);
        let expires_at_ms = issued_at_ms.saturating_add(effective_ttl.saturating_mul(1_000));
        let cred = Zeroizing::new(format!("penta_dyn_{}", hex::encode(raw.as_slice())));

        let record = DynamicLeaseRecord {
            lease_id: lease_id.clone(),
            kind,
            resource: resource.to_string(),
            principal: principal.to_string(),
            issued_at_ms,
            expires_at_ms,
            revoked: false,
            workflow_run_id,
        };
        self.leases.insert(lease_id.clone(), record.clone());
        self.audit.record(
            principal,
            "issue_dynamic_lease",
            &lease_id,
            AuditDecision::Allowed,
            format!("{kind:?} on '{resource}' (ttl={effective_ttl}s)"),
        );
        IssuedDynamicLease {
            record,
            ephemeral_credential: cred,
        }
    }

    /// Revoke a single dynamic credential lease by `lease_id`.
    pub fn revoke_lease(&mut self, lease_id: &str) -> Result<DynamicLeaseRecord, PamError> {
        let lease = self
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| PamError::LeaseNotFound(lease_id.to_string()))?;
        if !lease.revoked {
            lease.revoked = true;
            self.audit.record(
                &lease.principal,
                "revoke_dynamic_lease",
                lease_id,
                AuditDecision::Revoked,
                format!("Revoked dynamic lease on '{}'", lease.resource),
            );
        }
        Ok(lease.clone())
    }

    /// Revoke all dynamic leases bound to a workflow run ID (called by `cleanup_hook`).
    pub fn revoke_leases_for_workflow(&mut self, workflow_run_id: &str) -> usize {
        let mut count = 0usize;
        for lease in self.leases.values_mut() {
            if !lease.revoked && lease.workflow_run_id.as_deref() == Some(workflow_run_id) {
                lease.revoked = true;
                count += 1;
                self.audit.record(
                    "workflow_cleanup",
                    "revoke_dynamic_lease",
                    &lease.lease_id,
                    AuditDecision::Revoked,
                    format!("Auto-revoked lease on cleanup of '{workflow_run_id}'"),
                );
            }
        }
        count
    }

    /// Verify a dynamic lease is still active and within its TTL.
    pub fn validate_lease(&self, lease_id: &str) -> Result<&DynamicLeaseRecord, PamError> {
        let lease = self
            .leases
            .get(lease_id)
            .ok_or_else(|| PamError::LeaseNotFound(lease_id.to_string()))?;
        if lease.revoked || now_ms() > lease.expires_at_ms {
            return Err(PamError::LeaseInactive(lease_id.to_string()));
        }
        Ok(lease)
    }

    /// Create a Just-In-Time PAM elevation request (starts Pending until an independent operator approves).
    pub fn request_pam_elevation(
        &mut self,
        actor: &str,
        target_resource: &str,
        justification: &str,
        ttl_seconds: u64,
    ) -> PamElevationRecord {
        let mut raw = [0_u8; 6];
        rand::rng().fill_bytes(&mut raw);
        let request_id = format!("pam_{}", hex::encode(raw));
        let effective_ttl = ttl_seconds.clamp(MIN_ELEVATION_TTL_SECONDS, MAX_ELEVATION_TTL_SECONDS);
        let session_audit_hash =
            blake3::hash(format!("{request_id}:{actor}:{target_resource}:{}", now_ms()).as_bytes())
                .to_hex()
                .to_string();
        let rec = PamElevationRecord {
            request_id: request_id.clone(),
            actor: actor.to_string(),
            target_resource: target_resource.to_string(),
            justification: justification.to_string(),
            ttl_seconds: effective_ttl,
            status: PamDecisionStatus::Pending,
            approved_by: None,
            expires_at_ms: None,
            session_audit_hash,
        };
        self.elevations.insert(request_id.clone(), rec.clone());
        self.audit.record(
            actor,
            "pam_request",
            &request_id,
            AuditDecision::Blocked,
            format!("Requested JIT access to '{target_resource}' ({justification})"),
        );
        rec
    }

    /// Approve a pending JIT PAM elevation request, enforcing dual-control (no self-approval)
    /// and strict `Pending -> Approved` state transition.
    pub fn approve_pam_elevation(
        &mut self,
        request_id: &str,
        approver: &str,
    ) -> Result<PamElevationRecord, PamError> {
        let trimmed_approver = approver.trim();
        if trimmed_approver.is_empty() {
            return Err(PamError::InvalidApprover);
        }
        let rec = self
            .elevations
            .get_mut(request_id)
            .ok_or_else(|| PamError::RequestNotFound(request_id.to_string()))?;
        if rec.status != PamDecisionStatus::Pending {
            let current = rec.status;
            self.audit.record(
                trimmed_approver,
                "pam_approve",
                request_id,
                AuditDecision::Blocked,
                format!("Rejected approval transition from {current:?}"),
            );
            return Err(PamError::InvalidDecisionTransition {
                request_id: request_id.to_string(),
                current,
                attempted: PamDecisionStatus::Approved,
            });
        }
        if trimmed_approver.eq_ignore_ascii_case(rec.actor.trim()) {
            let actor = rec.actor.clone();
            self.audit.record(
                trimmed_approver,
                "pam_approve",
                request_id,
                AuditDecision::Blocked,
                format!("Blocked dual-control self-approval attempt by '{actor}'"),
            );
            return Err(PamError::SelfApprovalForbidden {
                actor,
                approver: trimmed_approver.to_string(),
            });
        }
        let effective_ttl = rec
            .ttl_seconds
            .clamp(MIN_ELEVATION_TTL_SECONDS, MAX_ELEVATION_TTL_SECONDS);
        rec.ttl_seconds = effective_ttl;
        rec.status = PamDecisionStatus::Approved;
        rec.approved_by = Some(trimmed_approver.to_string());
        rec.expires_at_ms = Some(now_ms().saturating_add(effective_ttl.saturating_mul(1_000)));
        self.audit.record(
            trimmed_approver,
            "pam_approve",
            request_id,
            AuditDecision::Allowed,
            format!(
                "Approved JIT access for '{}' to '{}' (ttl={effective_ttl}s)",
                rec.actor, rec.target_resource
            ),
        );
        Ok(rec.clone())
    }

    /// Deny a pending JIT PAM elevation request (`Pending -> Denied`).
    pub fn deny_pam_elevation(
        &mut self,
        request_id: &str,
        reviewer: &str,
        reason: &str,
    ) -> Result<PamElevationRecord, PamError> {
        let trimmed_reviewer = reviewer.trim();
        if trimmed_reviewer.is_empty() {
            return Err(PamError::InvalidApprover);
        }
        let rec = self
            .elevations
            .get_mut(request_id)
            .ok_or_else(|| PamError::RequestNotFound(request_id.to_string()))?;
        if rec.status != PamDecisionStatus::Pending {
            let current = rec.status;
            return Err(PamError::InvalidDecisionTransition {
                request_id: request_id.to_string(),
                current,
                attempted: PamDecisionStatus::Denied,
            });
        }
        rec.status = PamDecisionStatus::Denied;
        rec.approved_by = Some(trimmed_reviewer.to_string());
        rec.expires_at_ms = None;
        self.audit.record(
            trimmed_reviewer,
            "pam_deny",
            request_id,
            AuditDecision::Blocked,
            format!(
                "Denied JIT access for '{}' to '{}': {reason}",
                rec.actor, rec.target_resource
            ),
        );
        Ok(rec.clone())
    }

    /// Revoke a pending or active JIT PAM elevation (`Pending | Approved -> Revoked`).
    pub fn revoke_pam_elevation(
        &mut self,
        request_id: &str,
        revoker: &str,
        reason: &str,
    ) -> Result<PamElevationRecord, PamError> {
        let trimmed_revoker = revoker.trim();
        if trimmed_revoker.is_empty() {
            return Err(PamError::InvalidApprover);
        }
        let rec = self
            .elevations
            .get_mut(request_id)
            .ok_or_else(|| PamError::RequestNotFound(request_id.to_string()))?;
        if !matches!(
            rec.status,
            PamDecisionStatus::Pending | PamDecisionStatus::Approved
        ) {
            let current = rec.status;
            return Err(PamError::InvalidDecisionTransition {
                request_id: request_id.to_string(),
                current,
                attempted: PamDecisionStatus::Revoked,
            });
        }
        rec.status = PamDecisionStatus::Revoked;
        rec.expires_at_ms = None;
        self.audit.record(
            trimmed_revoker,
            "pam_revoke",
            request_id,
            AuditDecision::Revoked,
            format!(
                "Revoked JIT access for '{}' to '{}': {reason}",
                rec.actor, rec.target_resource
            ),
        );
        Ok(rec.clone())
    }

    /// Verify that a JIT PAM elevation is currently `Approved` and within its expiration window.
    pub fn validate_pam_elevation(
        &self,
        request_id: &str,
    ) -> Result<&PamElevationRecord, PamError> {
        let rec = self
            .elevations
            .get(request_id)
            .ok_or_else(|| PamError::RequestNotFound(request_id.to_string()))?;
        let active = rec.status == PamDecisionStatus::Approved
            && rec.expires_at_ms.is_some_and(|exp| now_ms() <= exp);
        if !active {
            return Err(PamError::ElevationInactive(request_id.to_string()));
        }
        Ok(rec)
    }

    /// Persist Machine Identities (with AES-256-GCM encrypted salt + keyed BLAKE3 verifiers,
    /// with `client_id`, `allowed_scopes_json`, and `revoked` cryptographically bound into AAD),
    /// Dynamic Leases, and JIT PAM Elevations into `WorkspaceStore` (migration `0008_kms_and_pam`).
    pub fn save_to_store(
        &self,
        master_key: &[u8; 32],
        store: &domain::WorkspaceStore,
    ) -> Result<usize, PamError> {
        let ts = i64::try_from(now_ms()).unwrap_or(0);
        let cipher = Aes256Gcm::new(master_key.into());
        let mut count = 0usize;

        for rec in self.identities.values() {
            let plain = Zeroizing::new(serde_json::to_vec(&PlainPamAuthMaterial {
                secret_salt_b64: STANDARD.encode(rec.secret_salt.as_slice()),
                client_secret_hash_b64: STANDARD.encode(rec.client_secret_hash.as_slice()),
            })?);
            let allowed_scopes_json = serde_json::to_string(&rec.summary.allowed_scopes)?;
            let mut nonce_bytes = [0_u8; 12];
            rand::rng().fill_bytes(&mut nonce_bytes);
            let aad = build_identity_aad(
                &rec.summary.client_id,
                &allowed_scopes_json,
                rec.summary.revoked,
            );
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: plain.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| PamError::CryptoFailed)?;
            let sealed_auth_json = serde_json::to_string(&SealedPamAuthPayload {
                nonce_b64: STANDARD.encode(nonce_bytes),
                ciphertext_b64: STANDARD.encode(ct),
            })?;
            store
                .upsert_pam_identity_row(&domain::PamMachineIdentityRow {
                    client_id: rec.summary.client_id.clone(),
                    name: rec.summary.name.clone(),
                    allowed_scopes_json,
                    revoked: rec.summary.revoked,
                    sealed_auth_json,
                    updated_at_ms: ts,
                })
                .map_err(|e| PamError::Store(e.to_string()))?;
            count += 1;
        }

        for lease in self.leases.values() {
            let kind = serde_json::to_string(&lease.kind)?;
            store
                .upsert_pam_lease_row(&domain::PamDynamicLeaseRow {
                    lease_id: lease.lease_id.clone(),
                    kind,
                    resource: lease.resource.clone(),
                    principal: lease.principal.clone(),
                    issued_at_ms: i64::try_from(lease.issued_at_ms).unwrap_or(0),
                    expires_at_ms: i64::try_from(lease.expires_at_ms).unwrap_or(0),
                    revoked: lease.revoked,
                    workflow_run_id: lease.workflow_run_id.clone(),
                })
                .map_err(|e| PamError::Store(e.to_string()))?;
            count += 1;
        }

        for elev in self.elevations.values() {
            let status = serde_json::to_string(&elev.status)?;
            store
                .upsert_pam_elevation_row(&domain::PamElevationRow {
                    request_id: elev.request_id.clone(),
                    actor: elev.actor.clone(),
                    target_resource: elev.target_resource.clone(),
                    justification: elev.justification.clone(),
                    ttl_seconds: i64::try_from(elev.ttl_seconds).unwrap_or(60),
                    status,
                    approved_by: elev.approved_by.clone(),
                    expires_at_ms: elev.expires_at_ms.map(|ms| i64::try_from(ms).unwrap_or(0)),
                    session_audit_hash: elev.session_audit_hash.clone(),
                    updated_at_ms: ts,
                })
                .map_err(|e| PamError::Store(e.to_string()))?;
            count += 1;
        }

        Ok(count)
    }

    /// Restore encrypted PAM Machine Identities, Dynamic Leases, and Elevations from `WorkspaceStore`.
    /// Fails closed if `master_key` is wrong or sealed identity verifiers, `allowed_scopes_json`,
    /// or `revoked` state were tampered with in SQLite.
    pub fn load_from_store(
        master_key: &[u8; 32],
        store: &domain::WorkspaceStore,
    ) -> Result<Self, PamError> {
        let cipher = Aes256Gcm::new(master_key.into());
        let mut broker = Self::new();

        for row in store
            .list_pam_identity_rows()
            .map_err(|e| PamError::Store(e.to_string()))?
        {
            let sealed: SealedPamAuthPayload = serde_json::from_str(&row.sealed_auth_json)?;
            let nonce = STANDARD
                .decode(&sealed.nonce_b64)
                .map_err(|_| PamError::CryptoFailed)?;
            let ct = STANDARD
                .decode(&sealed.ciphertext_b64)
                .map_err(|_| PamError::CryptoFailed)?;
            if nonce.len() != 12 {
                return Err(PamError::CryptoFailed);
            }
            let allowed_scopes: Vec<String> = serde_json::from_str(&row.allowed_scopes_json)?;
            let aad = build_identity_aad(&row.client_id, &row.allowed_scopes_json, row.revoked);
            let plain = Zeroizing::new(
                cipher
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &ct,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| PamError::CryptoFailed)?,
            );
            let auth: PlainPamAuthMaterial = serde_json::from_slice(&plain)?;
            let salt_vec = Zeroizing::new(
                STANDARD
                    .decode(&auth.secret_salt_b64)
                    .map_err(|_| PamError::CryptoFailed)?,
            );
            let hash_vec = Zeroizing::new(
                STANDARD
                    .decode(&auth.client_secret_hash_b64)
                    .map_err(|_| PamError::CryptoFailed)?,
            );
            if salt_vec.len() != 32 || hash_vec.len() != 32 {
                return Err(PamError::CryptoFailed);
            }
            let mut secret_salt = Zeroizing::new([0_u8; 32]);
            secret_salt.copy_from_slice(salt_vec.as_slice());
            let mut client_secret_hash = Zeroizing::new([0_u8; 32]);
            client_secret_hash.copy_from_slice(hash_vec.as_slice());

            broker.identities.insert(
                row.client_id.clone(),
                MachineIdentityRecord {
                    summary: MachineIdentitySummary {
                        client_id: row.client_id,
                        name: row.name,
                        allowed_scopes,
                        revoked: row.revoked,
                    },
                    secret_salt,
                    client_secret_hash,
                },
            );
        }

        for row in store
            .list_pam_lease_rows()
            .map_err(|e| PamError::Store(e.to_string()))?
        {
            let kind: DynamicLeaseKind = serde_json::from_str(&row.kind)?;
            broker.leases.insert(
                row.lease_id.clone(),
                DynamicLeaseRecord {
                    lease_id: row.lease_id,
                    kind,
                    resource: row.resource,
                    principal: row.principal,
                    issued_at_ms: u64::try_from(row.issued_at_ms).unwrap_or(0),
                    expires_at_ms: u64::try_from(row.expires_at_ms).unwrap_or(0),
                    revoked: row.revoked,
                    workflow_run_id: row.workflow_run_id,
                },
            );
        }

        for row in store
            .list_pam_elevation_rows()
            .map_err(|e| PamError::Store(e.to_string()))?
        {
            let status: PamDecisionStatus = serde_json::from_str(&row.status)?;
            broker.elevations.insert(
                row.request_id.clone(),
                PamElevationRecord {
                    request_id: row.request_id,
                    actor: row.actor,
                    target_resource: row.target_resource,
                    justification: row.justification,
                    ttl_seconds: u64::try_from(row.ttl_seconds)
                        .unwrap_or(MIN_ELEVATION_TTL_SECONDS)
                        .clamp(MIN_ELEVATION_TTL_SECONDS, MAX_ELEVATION_TTL_SECONDS),
                    status,
                    approved_by: row.approved_by,
                    expires_at_ms: row.expires_at_ms.map(|ms| u64::try_from(ms).unwrap_or(0)),
                    session_audit_hash: row.session_audit_hash,
                },
            );
        }

        Ok(broker)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_identity_dynamic_leases_and_jit_pam_work_end_to_end()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut broker = PamAndLeaseBroker::new();
        let (mi, secret) =
            broker.register_machine_identity("github-ci-runner", vec!["workflow:run".to_string()]);
        assert!(
            broker
                .authenticate_machine_identity(&mi.client_id, "wrong", 300)
                .is_err()
        );
        let sess = broker.authenticate_machine_identity(&mi.client_id, &secret, 300)?;
        assert_eq!(sess.client_id, mi.client_id);

        let lease = broker.issue_dynamic_lease(
            DynamicLeaseKind::PostgresEphemeral,
            "pg://staging-db",
            &mi.client_id,
            900,
            Some("wf-run-42".to_string()),
        );
        assert!(broker.validate_lease(&lease.record.lease_id).is_ok());
        assert_eq!(broker.revoke_leases_for_workflow("wf-run-42"), 1);
        assert!(matches!(
            broker.validate_lease(&lease.record.lease_id),
            Err(PamError::LeaseInactive(_))
        ));

        let req =
            broker.request_pam_elevation("ai-worker", "prod-k8s-readonly", "Verify RBAC fix", 600);
        assert_eq!(req.status, PamDecisionStatus::Pending);
        let approved = broker.approve_pam_elevation(&req.request_id, "senior-seceng")?;
        assert_eq!(approved.status, PamDecisionStatus::Approved);
        assert!(approved.expires_at_ms.is_some());
        assert!(broker.audit_log().verify_chain());

        // Per-identity salted keyed BLAKE3 must produce distinct digests for identical plaintext
        let h1 = hash_machine_secret(&[1_u8; 32], "mi_a", "same-secret");
        let h2 = hash_machine_secret(&[2_u8; 32], "mi_a", "same-secret");
        let h3 = hash_machine_secret(&[1_u8; 32], "mi_b", "same-secret");
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);

        // Persist encrypted PAM state to SQLite WAL and verify reload + wrong-key fail-closed
        let store = domain::WorkspaceStore::open_in_memory()?;
        let master = [0x55_u8; 32];
        assert_eq!(broker.save_to_store(&master, &store)?, 3);

        let restored = PamAndLeaseBroker::load_from_store(&master, &store)?;
        let sess2 = restored.authenticate_machine_identity(&mi.client_id, &secret, 300)?;
        assert_eq!(sess2.client_id, mi.client_id);
        assert!(
            restored
                .authenticate_machine_identity(&mi.client_id, "wrong", 300)
                .is_err()
        );
        assert!(matches!(
            restored.validate_lease(&lease.record.lease_id),
            Err(PamError::LeaseInactive(_))
        ));
        assert!(PamAndLeaseBroker::load_from_store(&[0x11_u8; 32], &store).is_err());
        Ok(())
    }

    #[test]
    fn pam_enforces_dual_control_lifecycle_transitions_and_ttl_clamping()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut broker = PamAndLeaseBroker::new();
        let req = broker.request_pam_elevation(
            "Alice-Ops",
            "prod-db-rw",
            "Emergency migration",
            u64::MAX,
        );
        assert_eq!(req.ttl_seconds, MAX_ELEVATION_TTL_SECONDS);
        assert!(matches!(
            broker.validate_pam_elevation(&req.request_id),
            Err(PamError::ElevationInactive(_))
        ));

        // Self-approval (case-insensitive / whitespace-padded) must fail closed
        assert!(matches!(
            broker.approve_pam_elevation(&req.request_id, " alice-ops "),
            Err(PamError::SelfApprovalForbidden { .. })
        ));
        assert!(matches!(
            broker.approve_pam_elevation(&req.request_id, "   "),
            Err(PamError::InvalidApprover)
        ));

        // Independent approver succeeds, and re-approving an already Approved record fails
        let approved = broker.approve_pam_elevation(&req.request_id, "bob-seceng")?;
        assert_eq!(approved.status, PamDecisionStatus::Approved);
        assert!(broker.validate_pam_elevation(&req.request_id).is_ok());
        assert!(matches!(
            broker.approve_pam_elevation(&req.request_id, "carol-seceng"),
            Err(PamError::InvalidDecisionTransition {
                current: PamDecisionStatus::Approved,
                attempted: PamDecisionStatus::Approved,
                ..
            })
        ));

        // Revoking active elevation invalidates it and prevents re-approval
        let revoked =
            broker.revoke_pam_elevation(&req.request_id, "bob-seceng", "task complete")?;
        assert_eq!(revoked.status, PamDecisionStatus::Revoked);
        assert!(matches!(
            broker.validate_pam_elevation(&req.request_id),
            Err(PamError::ElevationInactive(_))
        ));
        assert!(matches!(
            broker.approve_pam_elevation(&req.request_id, "carol-seceng"),
            Err(PamError::InvalidDecisionTransition {
                current: PamDecisionStatus::Revoked,
                attempted: PamDecisionStatus::Approved,
                ..
            })
        ));

        // Denying a pending request prevents future approval
        let req2 = broker.request_pam_elevation("dev-1", "prod-ssh", "debug", 300);
        let denied =
            broker.deny_pam_elevation(&req2.request_id, "sec-lead", "insufficient ticket")?;
        assert_eq!(denied.status, PamDecisionStatus::Denied);
        assert!(matches!(
            broker.approve_pam_elevation(&req2.request_id, "sec-lead"),
            Err(PamError::InvalidDecisionTransition {
                current: PamDecisionStatus::Denied,
                attempted: PamDecisionStatus::Approved,
                ..
            })
        ));

        // Extreme lease TTL clamps cleanly without panic or overflow
        let lease = broker.issue_dynamic_lease(
            DynamicLeaseKind::ApiScopedToken,
            "api://prod",
            "svc-a",
            u64::MAX,
            None,
        );
        assert_eq!(
            lease.record.expires_at_ms - lease.record.issued_at_ms,
            MAX_LEASE_TTL_SECONDS * 1_000
        );
        broker.revoke_lease(&lease.record.lease_id)?;
        assert!(matches!(
            broker.validate_lease(&lease.record.lease_id),
            Err(PamError::LeaseInactive(_))
        ));
        assert!(broker.audit_log().verify_chain());
        Ok(())
    }

    #[test]
    fn session_token_tracking_and_identity_revocation_work()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut broker = PamAndLeaseBroker::new();
        let (mi, secret) =
            broker.register_machine_identity("ci-bot", vec!["secrets:read".to_string()]);
        let tok1 = broker.authenticate_machine_identity(&mi.client_id, &secret, u64::MAX)?;
        let tok2 = broker.authenticate_machine_identity(&mi.client_id, &secret, 300)?;

        // Debug must redact bearer value
        let dbg = format!("{tok1:?}");
        assert!(!dbg.contains(&tok1.bearer_value));
        assert!(dbg.contains("<redacted>"));

        assert_eq!(
            broker.validate_session_token(&tok1.bearer_value)?.token_id,
            tok1.token_id
        );
        assert!(matches!(
            broker.validate_session_token("penta_sess_000000000000deadbeef"),
            Err(PamError::SessionTokenNotFound(_))
        ));
        // The token is random hex: its last digit must become another one.
        let mut tampered_bearer = tok1.bearer_value.clone();
        let last = tampered_bearer.pop();
        tampered_bearer.push(if last == Some('0') { '1' } else { '0' });
        assert!(matches!(
            broker.validate_session_token(&tampered_bearer),
            Err(PamError::AuthFailed)
        ));

        // Explicit token revocation invalidates only tok1
        broker.revoke_session_token(&tok1.token_id)?;
        assert!(matches!(
            broker.validate_session_token(&tok1.bearer_value),
            Err(PamError::SessionTokenInactive(_))
        ));
        assert!(broker.validate_session_token(&tok2.bearer_value).is_ok());

        // Revoking the machine identity invalidates tok2 and blocks future logins
        let revoked_summary = broker.revoke_machine_identity(&mi.client_id)?;
        assert!(revoked_summary.revoked);
        assert!(matches!(
            broker.validate_session_token(&tok2.bearer_value),
            Err(PamError::SessionTokenInactive(_))
        ));
        assert!(matches!(
            broker.authenticate_machine_identity(&mi.client_id, &secret, 300),
            Err(PamError::AuthFailed)
        ));
        Ok(())
    }

    #[test]
    fn sqlite_aad_binds_allowed_scopes_and_revoked_status() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut broker = PamAndLeaseBroker::new();
        let (mi, _secret) =
            broker.register_machine_identity("ci-runner", vec!["workflow:read".to_string()]);
        broker.revoke_machine_identity(&mi.client_id)?;

        let store = domain::WorkspaceStore::open_in_memory()?;
        let master = [0x42_u8; 32];
        broker.save_to_store(&master, &store)?;
        assert!(PamAndLeaseBroker::load_from_store(&master, &store).is_ok());

        // Tamper 1: flip revoked -> false directly in SQLite row (un-revoke attack)
        let mut rows = store.list_pam_identity_rows()?;
        assert_eq!(rows.len(), 1);
        let original = rows.remove(0);

        let mut unrevoked = original.clone();
        unrevoked.revoked = false;
        store.upsert_pam_identity_row(&unrevoked)?;
        assert!(matches!(
            PamAndLeaseBroker::load_from_store(&master, &store),
            Err(PamError::CryptoFailed)
        ));

        // Restore original and Tamper 2: inject "admin:*" into allowed_scopes_json
        store.upsert_pam_identity_row(&original)?;
        assert!(PamAndLeaseBroker::load_from_store(&master, &store).is_ok());

        let mut escalated = original;
        escalated.allowed_scopes_json = r#"["workflow:read","admin:*"]"#.to_string();
        store.upsert_pam_identity_row(&escalated)?;
        assert!(matches!(
            PamAndLeaseBroker::load_from_store(&master, &store),
            Err(PamError::CryptoFailed)
        ));
        Ok(())
    }
}
