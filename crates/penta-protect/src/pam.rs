//! Dynamic Ephemeral Secret Leases, Machine Identities (Universal Auth), and Just-In-Time PAM.
//!
//! Aligned with NIST SP 800-207 (Zero Trust per-session least privilege) and Infisical's
//! Machine Identity + Dynamic Secrets + PAM model.

use std::collections::BTreeMap;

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

#[derive(Debug, Error)]
pub enum PamError {
    #[error("machine identity '{0}' not found")]
    IdentityNotFound(String),
    #[error("machine identity authentication failed")]
    AuthFailed,
    #[error("lease '{0}' not found")]
    LeaseNotFound(String),
    #[error("lease '{0}' is expired or revoked")]
    LeaseInactive(String),
    #[error("PAM request '{0}' not found")]
    RequestNotFound(String),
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
    secret_salt: [u8; 32],
    /// Keyed BLAKE3 digest bound to `(secret_salt, client_id, client_secret)`.
    client_secret_hash: [u8; 32],
}

fn hash_machine_secret(salt: &[u8; 32], client_id: &str, client_secret: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(salt);
    hasher.update(b"penta.pam.machine-identity.v1\0");
    hasher.update(client_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(client_secret.as_bytes());
    *hasher.finalize().as_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedSessionToken {
    pub token_id: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub expires_at_ms: u64,
    pub bearer_value: String,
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
    leases: BTreeMap<String, DynamicLeaseRecord>,
    elevations: BTreeMap<String, PamElevationRecord>,
    audit: ProtectionAuditLog,
}

impl std::fmt::Debug for PamAndLeaseBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PamAndLeaseBroker")
            .field("identities", &self.identities.len())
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
        let mut sec_bytes = [0_u8; 24];
        let mut secret_salt = [0_u8; 32];
        rand::rng().fill_bytes(&mut id_bytes);
        rand::rng().fill_bytes(&mut sec_bytes);
        rand::rng().fill_bytes(&mut secret_salt);

        let client_id = format!("mi_{}", hex::encode(id_bytes));
        let client_secret = Zeroizing::new(format!("penta_mi_sec_{}", hex::encode(sec_bytes)));
        let hash = hash_machine_secret(&secret_salt, &client_id, &client_secret);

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

    /// Authenticate a Machine Identity using constant-time BLAKE3 verification and issue a short-lived token.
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
        let provided_hash = hash_machine_secret(&rec.secret_salt, client_id, client_secret);
        if !bool::from(provided_hash.ct_eq(&rec.client_secret_hash)) {
            self.audit.record(
                client_id,
                "machine_auth",
                client_id,
                AuditDecision::Blocked,
                "Invalid client secret",
            );
            return Err(PamError::AuthFailed);
        }

        let mut tok = [0_u8; 20];
        rand::rng().fill_bytes(&mut tok);
        let token_id = format!("tok_{}", hex::encode(&tok[..6]));
        let expires_at_ms = now_ms().saturating_add(ttl_seconds.clamp(60, 3600) * 1000);
        let bearer_value = format!("penta_sess_{}", hex::encode(tok));

        self.audit.record(
            client_id,
            "machine_auth",
            &token_id,
            AuditDecision::Allowed,
            format!("Issued short-lived session token (ttl={ttl_seconds}s)"),
        );
        Ok(ScopedSessionToken {
            token_id,
            client_id: client_id.to_string(),
            scopes: rec.summary.allowed_scopes.clone(),
            expires_at_ms,
            bearer_value,
        })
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
        let mut raw = [0_u8; 16];
        rand::rng().fill_bytes(&mut raw);
        let lease_id = format!("lease_{}", hex::encode(&raw[..6]));
        let issued_at_ms = now_ms();
        let expires_at_ms = issued_at_ms.saturating_add(ttl_seconds.max(30) * 1000);
        let cred = Zeroizing::new(format!("penta_dyn_{}", hex::encode(raw)));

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
            format!("{kind:?} on '{resource}' (ttl={ttl_seconds}s)"),
        );
        IssuedDynamicLease {
            record,
            ephemeral_credential: cred,
        }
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

    /// Create a Just-In-Time PAM elevation request (starts Pending until an operator approves).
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
        let session_audit_hash = blake3::hash(
            format!("{request_id}:{actor}:{target_resource}:{}", now_ms()).as_bytes(),
        )
        .to_hex()
        .to_string();
        let rec = PamElevationRecord {
            request_id: request_id.clone(),
            actor: actor.to_string(),
            target_resource: target_resource.to_string(),
            justification: justification.to_string(),
            ttl_seconds,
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

    /// Approve a pending JIT PAM elevation request, activating its time-boxed lease.
    pub fn approve_pam_elevation(
        &mut self,
        request_id: &str,
        approver: &str,
    ) -> Result<PamElevationRecord, PamError> {
        let rec = self
            .elevations
            .get_mut(request_id)
            .ok_or_else(|| PamError::RequestNotFound(request_id.to_string()))?;
        rec.status = PamDecisionStatus::Approved;
        rec.approved_by = Some(approver.to_string());
        rec.expires_at_ms = Some(now_ms().saturating_add(rec.ttl_seconds.max(60) * 1000));
        self.audit.record(
            approver,
            "pam_approve",
            request_id,
            AuditDecision::Allowed,
            format!(
                "Approved JIT access for '{}' to '{}'",
                rec.actor, rec.target_resource
            ),
        );
        Ok(rec.clone())
    }

    /// Persist Machine Identities (with AES-256-GCM encrypted salt + keyed BLAKE3 verifiers),
    /// Dynamic Leases, and JIT PAM Elevations into `WorkspaceStore` (migration `0008_kms_and_pam`).
    pub fn save_to_store(
        &self,
        master_key: &[u8; 32],
        store: &penta_core::WorkspaceStore,
    ) -> Result<usize, PamError> {
        let ts = i64::try_from(now_ms()).unwrap_or(0);
        let cipher = Aes256Gcm::new(master_key.into());
        let mut count = 0usize;

        for rec in self.identities.values() {
            let plain = Zeroizing::new(serde_json::to_vec(&PlainPamAuthMaterial {
                secret_salt_b64: STANDARD.encode(rec.secret_salt),
                client_secret_hash_b64: STANDARD.encode(rec.client_secret_hash),
            })?);
            let mut nonce_bytes = [0_u8; 12];
            rand::rng().fill_bytes(&mut nonce_bytes);
            let aad = format!("penta.pam.identity.{}", rec.summary.client_id);
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: plain.as_slice(),
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| PamError::CryptoFailed)?;
            let sealed_auth_json = serde_json::to_string(&SealedPamAuthPayload {
                nonce_b64: STANDARD.encode(nonce_bytes),
                ciphertext_b64: STANDARD.encode(ct),
            })?;
            store
                .upsert_pam_identity_row(&penta_core::PamMachineIdentityRow {
                    client_id: rec.summary.client_id.clone(),
                    name: rec.summary.name.clone(),
                    allowed_scopes_json: serde_json::to_string(&rec.summary.allowed_scopes)?,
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
                .upsert_pam_lease_row(&penta_core::PamDynamicLeaseRow {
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
                .upsert_pam_elevation_row(&penta_core::PamElevationRow {
                    request_id: elev.request_id.clone(),
                    actor: elev.actor.clone(),
                    target_resource: elev.target_resource.clone(),
                    justification: elev.justification.clone(),
                    ttl_seconds: i64::try_from(elev.ttl_seconds).unwrap_or(60),
                    status,
                    approved_by: elev.approved_by.clone(),
                    expires_at_ms: elev
                        .expires_at_ms
                        .map(|ms| i64::try_from(ms).unwrap_or(0)),
                    session_audit_hash: elev.session_audit_hash.clone(),
                    updated_at_ms: ts,
                })
                .map_err(|e| PamError::Store(e.to_string()))?;
            count += 1;
        }

        Ok(count)
    }

    /// Restore encrypted PAM Machine Identities, Dynamic Leases, and Elevations from `WorkspaceStore`.
    /// Fails closed if `master_key` is wrong or sealed identity verifiers were tampered with.
    pub fn load_from_store(
        master_key: &[u8; 32],
        store: &penta_core::WorkspaceStore,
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
            let aad = format!("penta.pam.identity.{}", row.client_id);
            let plain = Zeroizing::new(
                cipher
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &ct,
                            aad: aad.as_bytes(),
                        },
                    )
                    .map_err(|_| PamError::CryptoFailed)?,
            );
            let auth: PlainPamAuthMaterial = serde_json::from_slice(&plain)?;
            let salt_vec = STANDARD
                .decode(&auth.secret_salt_b64)
                .map_err(|_| PamError::CryptoFailed)?;
            let hash_vec = STANDARD
                .decode(&auth.client_secret_hash_b64)
                .map_err(|_| PamError::CryptoFailed)?;
            let secret_salt: [u8; 32] = salt_vec
                .as_slice()
                .try_into()
                .map_err(|_| PamError::CryptoFailed)?;
            let client_secret_hash: [u8; 32] = hash_vec
                .as_slice()
                .try_into()
                .map_err(|_| PamError::CryptoFailed)?;
            let allowed_scopes: Vec<String> = serde_json::from_str(&row.allowed_scopes_json)?;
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
                    ttl_seconds: u64::try_from(row.ttl_seconds).unwrap_or(60),
                    status,
                    approved_by: row.approved_by,
                    expires_at_ms: row
                        .expires_at_ms
                        .map(|ms| u64::try_from(ms).unwrap_or(0)),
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
        assert!(broker.authenticate_machine_identity(&mi.client_id, "wrong", 300).is_err());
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

        let req = broker.request_pam_elevation(
            "ai-worker",
            "prod-k8s-readonly",
            "Verify RBAC fix",
            600,
        );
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
        let store = penta_core::WorkspaceStore::open_in_memory()?;
        let master = [0x55_u8; 32];
        assert_eq!(broker.save_to_store(&master, &store)?, 3);

        let restored = PamAndLeaseBroker::load_from_store(&master, &store)?;
        let sess2 = restored.authenticate_machine_identity(&mi.client_id, &secret, 300)?;
        assert_eq!(sess2.client_id, mi.client_id);
        assert!(restored.authenticate_machine_identity(&mi.client_id, "wrong", 300).is_err());
        assert!(matches!(
            restored.validate_lease(&lease.record.lease_id),
            Err(PamError::LeaseInactive(_))
        ));
        assert!(PamAndLeaseBroker::load_from_store(&[0x11_u8; 32], &store).is_err());
        Ok(())
    }
}
