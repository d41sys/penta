//! Tamper-evident BLAKE3 hash-chained audit ledger for `penta-protect`.
//!
//! Every secret access, Agent Vault proxy decision, secret leak alert, and honeytoken
//! trigger appends a chained entry whose hash binds to the previous entry hash so silent
//! post-hoc editing is immediately detectable.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const AUDIT_HASH_DOMAIN: &[u8] = b"penta.protect.audit.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allowed,
    Blocked,
    Detected,
    Rotated,
    Revoked,
}

impl AuditDecision {
    pub(crate) const fn as_canonical_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Blocked => "blocked",
            Self::Detected => "detected",
            Self::Rotated => "rotated",
            Self::Revoked => "revoked",
        }
    }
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

impl ProtectionAuditEntry {
    /// The entry that follows `tip` (seq, timestamp, hash of the last one; `None` starts a chain).
    pub(crate) fn after(
        tip: Option<(u64, u64, &str)>,
        actor: String,
        action: String,
        resource: String,
        decision: AuditDecision,
        detail: String,
    ) -> Self {
        let (prev_seq, prev_ts, prev_hash) = tip.unwrap_or((0, 0, GENESIS_HASH));
        let seq = prev_seq + 1;
        let prev_hash = prev_hash.to_string();
        let timestamp_ms = now_ms().max(prev_ts);
        let entry_hash = compute_entry_hash(&EntryHashFields {
            seq,
            timestamp_ms,
            actor: &actor,
            action: &action,
            resource: &resource,
            decision,
            detail: &detail,
            prev_hash: &prev_hash,
        });
        Self {
            seq,
            timestamp_ms,
            actor,
            action,
            resource,
            decision,
            detail,
            prev_hash,
            entry_hash,
        }
    }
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
        let tip = guard
            .last()
            .map(|e| (e.seq, e.timestamp_ms, e.entry_hash.as_str()));
        let entry = ProtectionAuditEntry::after(
            tip,
            actor.into(),
            action.into(),
            resource.into(),
            decision,
            detail.into(),
        );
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

    /// Return the latest tip hash if at least one entry has been recorded.
    #[must_use]
    pub fn tip_hash(&self) -> Option<String> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last()
            .map(|e| e.entry_hash.clone())
    }

    /// Verify that every entry in the chain hashes cleanly from genesis without tampering.
    #[must_use]
    pub fn verify_chain(&self) -> bool {
        let entries = self.snapshot();
        verify_audit_entries(&entries)
    }

    /// Verify the chain against an externally pinned tip hash to detect tail truncation or wipes.
    #[must_use]
    pub fn verify_chain_with_anchor(&self, expected_tip: Option<&str>) -> bool {
        let entries = self.snapshot();
        verify_audit_entries_with_anchor(&entries, expected_tip)
    }
}

/// Pure verifier for an exported list of protection audit entries.
#[must_use]
pub fn verify_audit_entries(entries: &[ProtectionAuditEntry]) -> bool {
    verify_audit_entries_with_anchor(entries, None)
}

/// Pure verifier for an exported list of protection audit entries with optional tip-anchor verification.
///
/// Enforces:
/// - strict sequential `seq` numbering (`1..=entries.len()`)
/// - unbroken `prev_hash` linkage from `GENESIS_HASH`
/// - non-decreasing `timestamp_ms` monotonicity
/// - unambiguous length-prefixed BLAKE3 entry hashing
/// - optional pinned `expected_tip` match (rejecting tail truncation and full wipes)
#[must_use]
pub fn verify_audit_entries_with_anchor(
    entries: &[ProtectionAuditEntry],
    expected_tip: Option<&str>,
) -> bool {
    let mut expected_prev = GENESIS_HASH;
    let mut prev_ts: Option<u64> = None;

    for (idx, e) in entries.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if e.seq != expected_seq
            || !bool::from(e.prev_hash.as_bytes().ct_eq(expected_prev.as_bytes()))
        {
            return false;
        }
        if let Some(last_ts) = prev_ts
            && e.timestamp_ms < last_ts
        {
            return false;
        }
        let recomputed = compute_entry_hash(&EntryHashFields {
            seq: e.seq,
            timestamp_ms: e.timestamp_ms,
            actor: &e.actor,
            action: &e.action,
            resource: &e.resource,
            decision: e.decision,
            detail: &e.detail,
            prev_hash: &e.prev_hash,
        });
        if !bool::from(recomputed.as_bytes().ct_eq(e.entry_hash.as_bytes())) {
            return false;
        }
        expected_prev = e.entry_hash.as_str();
        prev_ts = Some(e.timestamp_ms);
    }

    if let Some(tip) = expected_tip {
        let Some(last) = entries.last() else {
            return false;
        };
        if !bool::from(last.entry_hash.as_bytes().ct_eq(tip.as_bytes())) {
            return false;
        }
    }

    true
}

struct EntryHashFields<'a> {
    seq: u64,
    timestamp_ms: u64,
    actor: &'a str,
    action: &'a str,
    resource: &'a str,
    decision: AuditDecision,
    detail: &'a str,
    prev_hash: &'a str,
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, data: &[u8]) {
    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(data);
}

fn compute_entry_hash(fields: &EntryHashFields<'_>) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AUDIT_HASH_DOMAIN);
    hasher.update(&fields.seq.to_le_bytes());
    hasher.update(&fields.timestamp_ms.to_le_bytes());
    update_len_prefixed(&mut hasher, fields.actor.as_bytes());
    update_len_prefixed(&mut hasher, fields.action.as_bytes());
    update_len_prefixed(&mut hasher, fields.resource.as_bytes());
    update_len_prefixed(&mut hasher, fields.decision.as_canonical_str().as_bytes());
    update_len_prefixed(&mut hasher, fields.detail.as_bytes());
    update_len_prefixed(&mut hasher, fields.prev_hash.as_bytes());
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

    fn sample_log() -> ProtectionAuditLog {
        let log = ProtectionAuditLog::new();
        log.record(
            "agent-1",
            "vault_inject",
            "engagement/api_token",
            AuditDecision::Allowed,
            "ok-1",
        );
        log.record(
            "agent-1",
            "vault_inject",
            "engagement/api_token",
            AuditDecision::Blocked,
            "host mismatch",
        );
        log.record(
            "operator",
            "vault_revoke",
            "engagement/api_token",
            AuditDecision::Revoked,
            "incident response",
        );
        log
    }

    #[test]
    fn hash_chain_verifies_and_detects_single_field_tampering()
    -> Result<(), Box<dyn std::error::Error>> {
        let log = sample_log();
        let tip = log.tip_hash().ok_or("tip hash present")?;
        assert!(log.verify_chain());
        assert!(log.verify_chain_with_anchor(Some(&tip)));

        let base = log.snapshot();

        let mut t_actor = base.clone();
        t_actor[0].actor = "evil-actor".to_string();
        assert!(!verify_audit_entries(&t_actor));

        let mut t_action = base.clone();
        t_action[0].action = "noop".to_string();
        assert!(!verify_audit_entries(&t_action));

        let mut t_resource = base.clone();
        t_resource[0].resource = "other/key".to_string();
        assert!(!verify_audit_entries(&t_resource));

        let mut t_decision = base.clone();
        t_decision[1].decision = AuditDecision::Allowed;
        assert!(!verify_audit_entries(&t_decision));

        let mut t_detail = base.clone();
        t_detail[0].detail = "forged".to_string();
        assert!(!verify_audit_entries(&t_detail));

        let mut t_ts = base.clone();
        t_ts[0].timestamp_ms += 1;
        assert!(!verify_audit_entries(&t_ts));
        Ok(())
    }

    #[test]
    fn detects_head_deletion_middle_deletion_reordering_seq_tamper_and_splicing() {
        let log_a = sample_log();
        let entries_a = log_a.snapshot();

        // Head deletion
        assert!(!verify_audit_entries(&entries_a[1..]));

        // Middle deletion
        let middle_deleted = vec![entries_a[0].clone(), entries_a[2].clone()];
        assert!(!verify_audit_entries(&middle_deleted));

        // Reordering
        let reordered = vec![
            entries_a[1].clone(),
            entries_a[0].clone(),
            entries_a[2].clone(),
        ];
        assert!(!verify_audit_entries(&reordered));

        // seq tamper
        let mut seq_tampered = entries_a.clone();
        seq_tampered[1].seq = 99;
        assert!(!verify_audit_entries(&seq_tampered));

        // prev_hash splicing from an independent valid chain
        let log_b = ProtectionAuditLog::new();
        log_b.record("b", "act1", "res1", AuditDecision::Allowed, "b1");
        log_b.record("b", "act2", "res2", AuditDecision::Allowed, "b2");
        let entries_b = log_b.snapshot();
        let spliced = vec![entries_a[0].clone(), entries_b[1].clone()];
        assert!(!verify_audit_entries(&spliced));
    }

    #[test]
    fn tip_anchor_detects_tail_truncation_and_full_wipe() -> Result<(), Box<dyn std::error::Error>>
    {
        let log = sample_log();
        let entries = log.snapshot();
        let tip = log.tip_hash().ok_or("tip hash present")?;

        assert!(verify_audit_entries_with_anchor(&entries, Some(&tip)));
        // Tail truncation (dropping last entry)
        assert!(!verify_audit_entries_with_anchor(&entries[..2], Some(&tip)));
        // Full wipe
        assert!(!verify_audit_entries_with_anchor(&[], Some(&tip)));
        // Wrong tip
        assert!(!verify_audit_entries_with_anchor(
            &entries,
            Some(GENESIS_HASH)
        ));
        Ok(())
    }

    #[test]
    fn length_prefixed_framing_defeats_delimiter_collision() {
        let ts = 1_700_000_000_000;
        let h1 = compute_entry_hash(&EntryHashFields {
            seq: 1,
            timestamp_ms: ts,
            actor: "a\x1fb",
            action: "c",
            resource: "r",
            decision: AuditDecision::Allowed,
            detail: "d",
            prev_hash: GENESIS_HASH,
        });
        let h2 = compute_entry_hash(&EntryHashFields {
            seq: 1,
            timestamp_ms: ts,
            actor: "a",
            action: "b\x1fc",
            resource: "r",
            decision: AuditDecision::Allowed,
            detail: "d",
            prev_hash: GENESIS_HASH,
        });
        assert_ne!(h1, h2);

        let forged = ProtectionAuditEntry {
            seq: 1,
            timestamp_ms: ts,
            actor: "a".to_string(),
            action: "b\x1fc".to_string(),
            resource: "r".to_string(),
            decision: AuditDecision::Allowed,
            detail: "d".to_string(),
            prev_hash: GENESIS_HASH.to_string(),
            entry_hash: h1,
        };
        assert!(!verify_audit_entries(&[forged]));
    }

    #[test]
    fn rejects_backwards_timestamp_even_when_rehashed() {
        let ts1 = 1_700_000_001_000;
        let ts2_backwards = ts1 - 500;

        let h1 = compute_entry_hash(&EntryHashFields {
            seq: 1,
            timestamp_ms: ts1,
            actor: "agent",
            action: "put",
            resource: "k",
            decision: AuditDecision::Allowed,
            detail: "first",
            prev_hash: GENESIS_HASH,
        });
        let e1 = ProtectionAuditEntry {
            seq: 1,
            timestamp_ms: ts1,
            actor: "agent".to_string(),
            action: "put".to_string(),
            resource: "k".to_string(),
            decision: AuditDecision::Allowed,
            detail: "first".to_string(),
            prev_hash: GENESIS_HASH.to_string(),
            entry_hash: h1.clone(),
        };

        let h2 = compute_entry_hash(&EntryHashFields {
            seq: 2,
            timestamp_ms: ts2_backwards,
            actor: "agent",
            action: "put",
            resource: "k",
            decision: AuditDecision::Allowed,
            detail: "backdated",
            prev_hash: &h1,
        });
        let e2 = ProtectionAuditEntry {
            seq: 2,
            timestamp_ms: ts2_backwards,
            actor: "agent".to_string(),
            action: "put".to_string(),
            resource: "k".to_string(),
            decision: AuditDecision::Allowed,
            detail: "backdated".to_string(),
            prev_hash: h1,
            entry_hash: h2,
        };

        assert!(!verify_audit_entries(&[e1, e2]));
    }
}
