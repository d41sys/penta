//! Tamper-evident BLAKE3 hash-chained audit ledger for `penta-protect`.
//!
//! Every secret access, Agent Vault proxy decision, secret leak alert, and honeytoken
//! trigger appends a chained entry whose hash binds to the previous entry hash so silent
//! post-hoc editing is immediately detectable. The chain alone does not notice entries cut from
//! its end: for that [`check_stored_audit`] asks the anchor this computer keeps outside the
//! workspace. Neither holds against someone who can write both.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use domain::{ProtectionAuditRow, StoreError, WorkspaceStore};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const AUDIT_HASH_DOMAIN: &[u8] = b"penta.protect.audit.v1";
/// Of refusals alike, a log kept in a workspace gets one entry in this time: a page or a program
/// that is refused on every request must not fill it.
const REFUSAL_QUIET: Duration = Duration::from_secs(60);
/// More kinds of refusal than this at once share one entry.
const REFUSAL_KINDS: usize = 256;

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

    fn from_canonical_str(stored: &str) -> Option<Self> {
        [
            Self::Allowed,
            Self::Blocked,
            Self::Detected,
            Self::Rotated,
            Self::Revoked,
        ]
        .into_iter()
        .find(|decision| decision.as_canonical_str() == stored)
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

/// Append one entry to the audit log kept in the workspace.
///
/// # Errors
/// It could not be written.
pub(crate) fn append_to_store(
    store: &WorkspaceStore,
    (actor, action, resource): (&str, &str, &str),
    decision: AuditDecision,
    detail: &str,
) -> Result<(), StoreError> {
    store.append_protection_audit_row(|last| {
        let tip = last.map(|r| {
            (
                u64::try_from(r.seq).unwrap_or(0),
                u64::try_from(r.timestamp_ms).unwrap_or(0),
                r.entry_hash.as_str(),
            )
        });
        let entry = ProtectionAuditEntry::after(
            tip,
            actor.to_string(),
            action.to_string(),
            resource.to_string(),
            decision,
            detail.to_string(),
        );
        ProtectionAuditRow {
            seq: i64::try_from(entry.seq).unwrap_or(i64::MAX),
            timestamp_ms: i64::try_from(entry.timestamp_ms).unwrap_or(i64::MAX),
            actor: entry.actor,
            action: entry.action,
            resource: entry.resource,
            decision: entry.decision.as_canonical_str().to_string(),
            detail: entry.detail,
            prev_hash: entry.prev_hash,
            entry_hash: entry.entry_hash,
        }
    })
}

/// What the audit log kept in a workspace is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredAudit {
    /// The chain holds and nothing this computer saw is missing.
    Whole,
    /// The chain holds. This computer has no anchor of it, so a cut end would not show.
    NoAnchor,
    /// An entry was changed, taken out or put in.
    Broken,
    /// The chain holds, but not the last entry this computer saw: the end was cut off or written
    /// anew, or an older copy of the database was put back.
    Cut {
        /// How many entries this computer had seen.
        seen: u64,
    },
    /// The chain holds, but this computer's anchor of it is damaged, so a cut end would not show.
    AnchorDamaged,
}

/// The audit log kept in the workspace of `store`, and whether it can be believed.
///
/// # Errors
/// The log cannot be read.
pub fn check_stored_audit(
    store: &WorkspaceStore,
) -> Result<(Vec<ProtectionAuditEntry>, StoredAudit), StoreError> {
    // The anchor first: what is appended in between only makes the log longer.
    let anchor = store.protection_audit_anchor();
    let rows = store.list_protection_audit_rows()?;
    let held = rows.len();
    let entries: Vec<_> = rows.into_iter().filter_map(stored_entry).collect();
    let state = if entries.len() != held || !verify_audit_entries(&entries) {
        StoredAudit::Broken
    } else {
        match anchor {
            Ok(Some(anchor)) => {
                if verify_audit_entries_with_anchor(&entries, Some(&anchor.entry_hash)) {
                    StoredAudit::Whole
                } else {
                    StoredAudit::Cut {
                        seen: u64::try_from(anchor.seq).unwrap_or(0),
                    }
                }
            }
            Ok(None) if entries.is_empty() => StoredAudit::Whole,
            Ok(None) => StoredAudit::NoAnchor,
            Err(_) => StoredAudit::AnchorDamaged,
        }
    };
    Ok((entries, state))
}

/// `None` for a row no entry of this log could have been written as.
fn stored_entry(row: ProtectionAuditRow) -> Option<ProtectionAuditEntry> {
    Some(ProtectionAuditEntry {
        seq: u64::try_from(row.seq).ok()?,
        timestamp_ms: u64::try_from(row.timestamp_ms).ok()?,
        actor: row.actor,
        action: row.action,
        resource: row.resource,
        decision: AuditDecision::from_canonical_str(&row.decision)?,
        detail: row.detail,
        prev_hash: row.prev_hash,
        entry_hash: row.entry_hash,
    })
}

/// Thread-safe BLAKE3 hash-chained protection audit log: in memory, and with
/// [`ProtectionAuditLog::kept_in`] in the workspace as well.
#[derive(Debug, Clone, Default)]
pub struct ProtectionAuditLog {
    entries: Arc<Mutex<Vec<ProtectionAuditEntry>>>,
    store: Option<WorkspaceStore>,
    lost: Arc<AtomicBool>,
    refusals: Arc<Mutex<Refusals>>,
}

/// The kinds of refusal written lately.
type Refusals = BTreeMap<String, Refusal>;

/// A refusal that was written, and how many like it were left out since.
#[derive(Debug)]
struct Refusal {
    at: Instant,
    left_out: u64,
    actor: String,
    action: String,
    resource: String,
    detail: String,
}

impl Refusal {
    fn is_recent(&self) -> bool {
        self.at.elapsed() < REFUSAL_QUIET
    }

    /// Write how many were left out.
    fn write_left_out(&self, store: &WorkspaceStore) -> Result<(), StoreError> {
        append_to_store(
            store,
            (&self.actor, &self.action, &self.resource),
            AuditDecision::Blocked,
            &format!(
                "{} ({} more like it were not written)",
                self.detail, self.left_out
            ),
        )
    }
}

/// An entry that is in the log held in memory and, with [`Self::write`], in the workspace's.
#[must_use = "the entry is not in the workspace yet"]
#[derive(Debug)]
pub struct AuditWrite {
    entry: ProtectionAuditEntry,
    /// The entry is one of many refusals alike and only counted.
    left_out: bool,
    /// Refusals of a minute ago and more, with others like them still to be told of.
    earlier: Vec<Refusal>,
    store: Option<WorkspaceStore>,
    lost: Arc<AtomicBool>,
}

impl AuditWrite {
    /// Write the entry to the workspace; one that cannot be written shows in
    /// [`ProtectionAuditLog::take_lost`].
    pub fn write(self) -> ProtectionAuditEntry {
        let entry = self.entry;
        if let Some(store) = &self.store {
            let mut written: Vec<_> = self
                .earlier
                .iter()
                .map(|refusal| refusal.write_left_out(store))
                .collect();
            if !self.left_out {
                written.push(append_to_store(
                    store,
                    (&entry.actor, &entry.action, &entry.resource),
                    entry.decision,
                    &entry.detail,
                ));
            }
            if written.iter().any(Result::is_err) {
                self.lost.store(true, Ordering::Relaxed);
            }
        }
        entry
    }
}

impl ProtectionAuditLog {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A log whose entries are also written to the audit log of the workspace of `store`.
    #[must_use]
    pub fn kept_in(store: WorkspaceStore) -> Self {
        Self {
            store: Some(store),
            ..Self::default()
        }
    }

    /// Whether an entry could not be written to the workspace since this was last asked.
    #[must_use]
    pub fn take_lost(&self) -> bool {
        self.lost.swap(false, Ordering::Relaxed)
    }

    pub fn record(
        &self,
        actor: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        decision: AuditDecision,
        detail: impl Into<String>,
    ) -> ProtectionAuditEntry {
        self.note(actor, action, resource, decision, detail).write()
    }

    /// [`Self::record`] for a thread that may not wait for the disk: what comes back is still to
    /// be written.
    pub fn note(
        &self,
        actor: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        decision: AuditDecision,
        detail: impl Into<String>,
    ) -> AuditWrite {
        self.add(
            actor.into(),
            action.into(),
            resource.into(),
            decision,
            detail.into(),
            "",
        )
    }

    /// [`Self::record`] for a refusal. In a workspace's log, one in a minute is written of those
    /// by one actor, of one action on one resource, that are also `alike` in this.
    pub(crate) fn record_refusal(
        &self,
        (actor, action, resource): (&str, &str, &str),
        alike: &str,
        detail: String,
    ) {
        self.add(
            actor.to_string(),
            action.to_string(),
            resource.to_string(),
            AuditDecision::Blocked,
            detail,
            alike,
        )
        .write();
    }

    fn add(
        &self,
        actor: String,
        action: String,
        resource: String,
        decision: AuditDecision,
        detail: String,
        alike: &str,
    ) -> AuditWrite {
        let (left_out, earlier) = if self.store.is_some() && decision == AuditDecision::Blocked {
            self.refusal(
                format!("{actor}\n{action}\n{resource}\n{alike}"),
                Refusal {
                    at: Instant::now(),
                    left_out: 0,
                    actor: actor.clone(),
                    action: action.clone(),
                    resource: resource.clone(),
                    detail: detail.clone(),
                },
            )
        } else {
            (false, Vec::new())
        };
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tip = guard
            .last()
            .map(|e| (e.seq, e.timestamp_ms, e.entry_hash.as_str()));
        let entry = ProtectionAuditEntry::after(tip, actor, action, resource, decision, detail);
        if !left_out {
            guard.push(entry.clone());
        }
        drop(guard);
        AuditWrite {
            entry,
            left_out,
            earlier,
            store: self.store.clone(),
            lost: Arc::clone(&self.lost),
        }
    }

    /// Whether `refusal` is only counted, as one of its `kind` was written lately; and the
    /// refusals whose time is over and that were counted for.
    fn refusal(&self, kind: String, refusal: Refusal) -> (bool, Vec<Refusal>) {
        let mut kinds = self
            .refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let earlier = kinds
            .extract_if(.., |_, past| !past.is_recent())
            .map(|(_, past)| past)
            .filter(|past| past.left_out > 0)
            .collect();
        let kind = if kinds.len() < REFUSAL_KINDS || kinds.contains_key(&kind) {
            kind
        } else {
            String::new()
        };
        match kinds.get_mut(&kind) {
            Some(past) => {
                past.left_out += 1;
                (true, earlier)
            }
            None => {
                kinds.insert(kind, refusal);
                (false, earlier)
            }
        }
    }

    /// Write how many refusals were left out so far: before the process ends, for one.
    pub fn write_left_out(&self) {
        let Some(store) = &self.store else {
            return;
        };
        let kinds = std::mem::take(
            &mut *self
                .refusals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for refusal in kinds.values().filter(|past| past.left_out > 0) {
            if refusal.write_left_out(store).is_err() {
                self.lost.store(true, Ordering::Relaxed);
            }
        }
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
}

/// Pure verifier for an exported list of protection audit entries.
#[must_use]
pub fn verify_audit_entries(entries: &[ProtectionAuditEntry]) -> bool {
    verify_audit_entries_with_anchor(entries, None)
}

/// Pure verifier for an exported list of protection audit entries, with the hash of an entry that
/// was its last one at some time. The log may have grown since.
///
/// Enforces:
/// - strict sequential `seq` numbering (`1..=entries.len()`)
/// - unbroken `prev_hash` linkage from `GENESIS_HASH`
/// - non-decreasing `timestamp_ms` monotonicity
/// - unambiguous length-prefixed BLAKE3 entry hashing
/// - an entry with the hash `expected_tip`, when given (rejecting tail truncation and full wipes)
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

    // An entry's hash covers its number and everything before it.
    expected_tip.is_none_or(|tip| entries.iter().any(|e| e.entry_hash == tip))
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
        assert!(log.verify_chain());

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
    fn a_cut_end_of_the_kept_log_is_found_also_after_new_entries()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("workspace.db");
        let store = WorkspaceStore::open(&path)?;
        let log = ProtectionAuditLog::kept_in(store.clone());
        for n in 0..3 {
            log.record("me", "act", n.to_string(), AuditDecision::Allowed, "");
        }
        assert_eq!(check_stored_audit(&store)?.1, StoredAudit::Whole);

        rusqlite::Connection::open(&path)?
            .execute("DELETE FROM protection_audit_log WHERE seq = 3", [])?;
        let (left, state) = check_stored_audit(&store)?;
        assert!(verify_audit_entries(&left), "the chain itself still holds");
        assert_eq!(state, StoredAudit::Cut { seen: 3 });
        for _ in 0..2 {
            log.record("me", "act", "later", AuditDecision::Allowed, "");
        }
        assert_eq!(
            check_stored_audit(&store)?.1,
            StoredAudit::Cut { seen: 3 },
            "new entries do not hide the cut"
        );

        store.reset_protection_audit_anchor()?;
        assert_eq!(check_stored_audit(&store)?.1, StoredAudit::Whole);
        Ok(())
    }

    #[test]
    fn a_refusal_for_another_host_is_written_and_the_rest_are_counted()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let log = ProtectionAuditLog::kept_in(store.clone());
        for host in ["api.test", "evil.test", "evil.test", "evil.test"] {
            log.record_refusal(("mi_1", "inject", "prod/x"), host, format!("{host} denied"));
        }
        log.write_left_out();
        let details: Vec<_> = store
            .list_protection_audit_rows()?
            .into_iter()
            .map(|row| row.detail)
            .collect();
        assert_eq!(
            details,
            [
                "api.test denied",
                "evil.test denied",
                "evil.test denied (2 more like it were not written)",
            ]
        );
        Ok(())
    }

    #[test]
    fn tip_anchor_detects_tail_truncation_and_full_wipe() -> Result<(), Box<dyn std::error::Error>>
    {
        let log = sample_log();
        let entries = log.snapshot();
        let tip = log.tip_hash().ok_or("tip hash present")?;

        assert!(verify_audit_entries_with_anchor(&entries, Some(&tip)));
        log.record("later", "act", "r", AuditDecision::Allowed, "");
        assert!(verify_audit_entries_with_anchor(
            &log.snapshot(),
            Some(&tip)
        ));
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
