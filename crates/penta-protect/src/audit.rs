//! Tamper-evident BLAKE3 hash-chained audit ledger for `penta-protect`.
//!
//! Every secret access, Agent Vault proxy decision, secret leak alert, and honeytoken
//! trigger appends a chained entry whose hash binds to the previous entry hash so silent
//! post-hoc editing is immediately detectable.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allowed,
    Blocked,
    Detected,
    Rotated,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionAuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub actor: String,
    pub action: String,
    pub resource: String,
    pub decision: AuditDecision,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Thread-safe in-memory BLAKE3 hash-chained protection audit log.
#[derive(Debug, Clone, Default)]
pub struct ProtectionAuditLog {
    entries: Arc<Mutex<Vec<ProtectionAuditEntry>>>,
}

impl ProtectionAuditLog {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(
        &self,
        actor: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        decision: AuditDecision,
        detail: impl Into<String>,
    ) -> ProtectionAuditEntry {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let seq = (guard.len() as u64) + 1;
        let prev_hash = guard
            .last()
            .map_or_else(|| GENESIS_HASH.to_string(), |e| e.entry_hash.clone());
        let timestamp_ms = now_ms();
        let actor = actor.into();
        let action = action.into();
        let resource = resource.into();
        let detail = detail.into();
        let entry_hash = compute_entry_hash(
            seq,
            timestamp_ms,
            &actor,
            &action,
            &resource,
            decision,
            &detail,
            &prev_hash,
        );
        let entry = ProtectionAuditEntry {
            seq,
            timestamp_ms,
            actor,
            action,
            resource,
            decision,
            detail,
            prev_hash,
            entry_hash,
        };
        guard.push(entry.clone());
        entry
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<ProtectionAuditEntry> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Verify that every entry in the chain hashes cleanly from genesis without tampering.
    #[must_use]
    pub fn verify_chain(&self) -> bool {
        let entries = self.snapshot();
        verify_audit_entries(&entries)
    }
}

/// Pure verifier for an exported list of protection audit entries.
#[must_use]
pub fn verify_audit_entries(entries: &[ProtectionAuditEntry]) -> bool {
    let mut expected_prev = GENESIS_HASH;
    for (idx, e) in entries.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if e.seq != expected_seq || e.prev_hash != expected_prev {
            return false;
        }
        let recomputed = compute_entry_hash(
            e.seq,
            e.timestamp_ms,
            &e.actor,
            &e.action,
            &e.resource,
            e.decision,
            &e.detail,
            &e.prev_hash,
        );
        if recomputed != e.entry_hash {
            return false;
        }
        expected_prev = e.entry_hash.as_str();
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_hash(
    seq: u64,
    timestamp_ms: u64,
    actor: &str,
    action: &str,
    resource: &str,
    decision: AuditDecision,
    detail: &str,
    prev_hash: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(seq.to_le_bytes().as_slice());
    hasher.update(timestamp_ms.to_le_bytes().as_slice());
    hasher.update(b"\x1f");
    hasher.update(actor.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(action.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(resource.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(format!("{decision:?}").as_bytes());
    hasher.update(b"\x1f");
    hasher.update(detail.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(prev_hash.as_bytes());
    hasher.finalize().to_hex().to_string()
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_verifies_and_detects_tampering() {
        let log = ProtectionAuditLog::new();
        log.record(
            "agent",
            "vault_inject",
            "engagement/api_token",
            AuditDecision::Allowed,
            "ok",
        );
        log.record(
            "agent",
            "vault_inject",
            "engagement/api_token",
            AuditDecision::Blocked,
            "host mismatch",
        );
        assert!(log.verify_chain());

        let mut tampered = log.snapshot();
        tampered[0].detail = "forged".to_string();
        assert!(!verify_audit_entries(&tampered));
    }
}
