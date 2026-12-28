//! Issue triage in bulk, issue deletion, finding lanes and close times, the per-workspace
//! remediation SLA, session handling rule persistence, and the recorded `Set-Cookie` lookup that
//! session rules use as a cookie jar.

use std::fmt;

use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::tries::end_deleted_finding;
use super::trust::JsonRule;
use super::{StoreError, WorkspaceStore, current_epoch_ms, verdicts};
use crate::{SlaPolicy, TrafficTool};

pub(super) const MIGRATION_0016_NAME: &str = "0016_session_rules";
pub(super) const MIGRATION_0016_SQL: &str = r#"
CREATE TABLE session_rules (
    position INTEGER PRIMARY KEY,
    rule_json TEXT NOT NULL
);
"#;

/// Every finding gets a lane ("no exploit, no report") and the time it was closed.
///
/// - `lane`: `candidate` until a replay reproduces it (`exploited`) or someone refutes it.
///   Existing findings with a reproduced retest start as exploited, the rest as candidates.
/// - `closed_at_ms`: set when the finding's status or triage state turns resolved, cleared when
///   it reopens. Existing closed findings take their triage time or their last `fixed` retest;
///   one closed with neither keeps `NULL` (no close time on record).
/// - A triage state change keeps `findings.status` in step: a resolved triage state is copied to
///   the status, and reopening a resolved finding puts it back to `verified` (exploited) or
///   `candidate` and clears its close time, so the CI gate and the Findings pane agree on what is
///   open. Existing findings whose triage is resolved but whose status is not take the triage
///   state as their status.
pub(super) const MIGRATION_0023_NAME: &str = "0023_finding_lanes";
pub(super) const MIGRATION_0023_SQL: &str = r#"
ALTER TABLE findings ADD COLUMN lane TEXT NOT NULL DEFAULT 'candidate'
    CHECK (lane IN ('candidate', 'exploited', 'refuted'));
ALTER TABLE findings ADD COLUMN closed_at_ms INTEGER;

UPDATE findings SET lane = 'exploited'
WHERE EXISTS (
    SELECT 1 FROM finding_retests r WHERE r.finding_id = findings.id AND r.verdict = 'reproduced'
);

UPDATE findings SET status = (
    SELECT ft.triage_status FROM finding_triage ft WHERE ft.finding_id = findings.id
)
WHERE status NOT IN ('fixed', 'false_positive', 'accepted_risk', 'closed', 'resolved', 'duplicate', 'ignored')
  AND EXISTS (
      SELECT 1 FROM finding_triage ft
      WHERE ft.finding_id = findings.id
        AND ft.triage_status IN ('fixed', 'false_positive', 'duplicate')
  );

UPDATE findings SET closed_at_ms = COALESCE(
    (SELECT ft.updated_at_ms FROM finding_triage ft
     WHERE ft.finding_id = findings.id
       AND ft.triage_status IN ('fixed', 'false_positive', 'duplicate')),
    (SELECT MAX(r.timestamp_ms) FROM finding_retests r
     WHERE r.finding_id = findings.id AND r.verdict = 'fixed')
)
WHERE status IN ('fixed', 'false_positive', 'accepted_risk', 'closed', 'resolved', 'duplicate', 'ignored')
   OR EXISTS (
       SELECT 1 FROM finding_triage ft
       WHERE ft.finding_id = findings.id
         AND ft.triage_status IN ('fixed', 'false_positive', 'duplicate')
   );

CREATE TRIGGER findings_close_on_status AFTER UPDATE OF status ON findings
WHEN NEW.status IS NOT OLD.status
BEGIN
    UPDATE findings SET closed_at_ms = CASE
        WHEN NEW.status IN ('fixed', 'false_positive', 'accepted_risk', 'closed', 'resolved', 'duplicate', 'ignored')
          OR COALESCE((SELECT triage_status FROM finding_triage WHERE finding_id = NEW.id), '')
             IN ('fixed', 'false_positive', 'duplicate')
        THEN COALESCE(NEW.closed_at_ms, CAST((julianday('now') - 2440587.5) * 86400000.0 AS INTEGER))
        ELSE NULL
    END
    WHERE id = NEW.id;
END;

CREATE TRIGGER finding_triage_sync_on_insert AFTER INSERT ON finding_triage
BEGIN
    UPDATE findings SET
        closed_at_ms = CASE
            WHEN NEW.triage_status IN ('fixed', 'false_positive', 'duplicate')
            THEN COALESCE(closed_at_ms, NEW.updated_at_ms)
            ELSE NULL
        END,
        status = CASE
            WHEN NEW.triage_status IN ('fixed', 'false_positive', 'duplicate') THEN NEW.triage_status
            WHEN status IN ('fixed', 'false_positive', 'accepted_risk', 'closed', 'resolved', 'duplicate', 'ignored')
            THEN CASE lane WHEN 'exploited' THEN 'verified' ELSE 'candidate' END
            ELSE status
        END
    WHERE id = NEW.finding_id;
END;

CREATE TRIGGER finding_triage_sync_on_update AFTER UPDATE OF triage_status ON finding_triage
WHEN NEW.triage_status IS NOT OLD.triage_status
BEGIN
    UPDATE findings SET
        closed_at_ms = CASE
            WHEN NEW.triage_status IN ('fixed', 'false_positive', 'duplicate')
            THEN COALESCE(closed_at_ms, NEW.updated_at_ms)
            ELSE NULL
        END,
        status = CASE
            WHEN NEW.triage_status IN ('fixed', 'false_positive', 'duplicate') THEN NEW.triage_status
            WHEN status IN ('fixed', 'false_positive', 'accepted_risk', 'closed', 'resolved', 'duplicate', 'ignored')
            THEN CASE lane WHEN 'exploited' THEN 'verified' ELSE 'candidate' END
            ELSE status
        END
    WHERE id = NEW.finding_id;
END;
"#;

/// Recorded exchanges scanned for `Set-Cookie` per cookie-jar lookup, newest first.
const COOKIE_JAR_SCAN_LIMIT: i64 = 500;

/// The `workspace_kv` key holding the workspace's remediation SLA as JSON.
const SLA_POLICY_KEY: &str = "findings.sla_policy";

/// Hosts listed by [`WorkspaceStore::tested_systems`] at most.
const TESTED_SYSTEMS_LIMIT: i64 = 1_000;

/// Finding statuses that count as resolved or suppressed (the same list the triggers above use).
pub const RESOLVED_FINDING_STATUSES: [&str; 7] = [
    "fixed",
    "false_positive",
    "accepted_risk",
    "closed",
    "resolved",
    "duplicate",
    "ignored",
];

/// Triage states that close a finding.
pub const RESOLVED_TRIAGE_STATES: [&str; 3] = ["fixed", "false_positive", "duplicate"];

/// Whether a finding with this status and triage state is closed.
#[must_use]
pub fn finding_is_resolved(status: &str, triage_state: &str) -> bool {
    let status = status.trim().to_ascii_lowercase();
    let triage = triage_state.trim().to_ascii_lowercase();
    RESOLVED_FINDING_STATUSES.contains(&status.as_str())
        || RESOLVED_TRIAGE_STATES.contains(&triage.as_str())
}

/// Whether a finding is still to fix: neither resolved nor refuted. The Findings pane, the PDF
/// report and the attestation report all count open findings with this.
#[must_use]
pub fn finding_is_open(status: &str, triage_state: &str, lane: FindingLane) -> bool {
    lane != FindingLane::Refuted && !finding_is_resolved(status, triage_state)
}

/// Where a finding stands on proof ("no exploit, no report").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingLane {
    /// Raised by a check, an import or by hand, and not yet exploited.
    #[default]
    Candidate,
    /// A replay or a person showed it can be exploited.
    Exploited,
    /// Shown not to be exploitable.
    Refuted,
}

/// A finding's triage status in the words the app and the human-readable reports use; an empty
/// or unknown status is new. Machine formats keep the stored value.
#[must_use]
pub fn triage_label(status: &str) -> &'static str {
    match status.trim().to_ascii_lowercase().as_str() {
        "confirmed" => "Confirmed",
        "false_positive" => "False positive",
        "fixed" => "Fixed",
        "duplicate" => "Duplicate",
        "ignored" => "Ignored",
        "wont_fix" => "Won't fix",
        _ => "New",
    }
}

impl FindingLane {
    pub const ALL: [FindingLane; 3] = [
        FindingLane::Candidate,
        FindingLane::Exploited,
        FindingLane::Refuted,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Candidate => "candidate",
            Self::Exploited => "exploited",
            Self::Refuted => "refuted",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Candidate => "Candidate",
            Self::Exploited => "Exploited",
            Self::Refuted => "Not exploitable",
        }
    }

    /// Strictly parse a stored lane (`candidate`, `exploited` or `refuted`).
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "candidate" => Ok(Self::Candidate),
            "exploited" => Ok(Self::Exploited),
            "refuted" => Ok(Self::Refuted),
            other => Err(StoreError::InvalidInput(format!(
                "unknown finding lane '{other}': expected candidate, exploited or refuted"
            ))),
        }
    }
}

impl fmt::Display for FindingLane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A finding's lane and the time it was closed (`None` while open, or closed with no time on record).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingLifecycle {
    pub finding_id: String,
    pub lane: FindingLane,
    pub closed_at_ms: Option<i64>,
}

/// A host the workspace recorded traffic for, with the span of that traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestedSystem {
    pub host: String,
    pub exchanges: u64,
    pub first_ms: i64,
    pub last_ms: i64,
}

/// Whether there is a finding `id`: the bulk writes skip ids without one.
fn finding_exists(conn: &rusqlite::Connection, id: &str) -> Result<bool, StoreError> {
    Ok(conn
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM findings WHERE id = ?1)")?
        .query_row([id], |row| row.get(0))?)
}

impl WorkspaceStore {
    /// Put every finding in `ids` in `lane`. Ids without a finding row are skipped. Returns how
    /// many findings exist among `ids`.
    pub fn set_findings_lane(
        &self,
        ids: &[String],
        lane: FindingLane,
    ) -> Result<usize, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now_ms = current_epoch_ms();
        let mut changed = 0;
        for id in ids {
            if finding_exists(&tx, id)? {
                verdicts::person_moves(&tx, id, lane, now_ms)?;
                changed += 1;
            }
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Every finding's lane and close time.
    pub fn list_finding_lifecycles(&self) -> Result<Vec<FindingLifecycle>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        read_lifecycles(&conn)
    }

    /// The workspace's remediation SLA, or [`SlaPolicy::default`] when none was saved.
    pub fn finding_sla_policy(&self) -> Result<SlaPolicy, StoreError> {
        match self.get_kv(SLA_POLICY_KEY)? {
            Some(json) => Ok(serde_json::from_str(&json)?),
            None => Ok(SlaPolicy::default()),
        }
    }

    /// Save the workspace's remediation SLA.
    pub fn set_finding_sla_policy(&self, policy: &SlaPolicy) -> Result<(), StoreError> {
        let json = serde_json::to_string(policy)?;
        self.set_kv(SLA_POLICY_KEY, &json, current_epoch_ms())
    }

    /// The hosts recorded traffic went to, by name, with how many exchanges and when.
    pub fn tested_systems(&self) -> Result<Vec<TestedSystem>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT host, COUNT(*), MIN(timestamp_ms), MAX(timestamp_ms)
             FROM traffic_exchanges WHERE host != ''
             GROUP BY host ORDER BY host LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![TESTED_SYSTEMS_LIMIT], |row| {
            Ok(TestedSystem {
                host: row.get(0)?,
                exchanges: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                first_ms: row.get(2)?,
                last_ms: row.get(3)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Set the triage state of every finding in `ids` in one transaction, keeping each
    /// finding's fingerprint. Ids without a finding row are skipped. Returns how many changed.
    pub fn set_findings_triage_state(
        &self,
        ids: &[String],
        triage_state: &str,
    ) -> Result<usize, StoreError> {
        let state = triage_state.trim();
        if state.is_empty() {
            return Err(StoreError::InvalidInput(
                "triage state must not be empty".to_string(),
            ));
        }
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now_ms = current_epoch_ms();
        let mut changed = 0;
        for id in ids {
            if finding_exists(&tx, id)? {
                verdicts::person_triages(&tx, id, state, "", now_ms)?;
                changed += 1;
            }
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Delete the findings in `ids`; their triage, evidence bindings and retests go with them.
    /// Recorded traffic is kept. Returns how many findings were deleted.
    pub fn delete_findings(&self, ids: &[String]) -> Result<usize, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut deleted = 0;
        {
            let mut delete = tx.prepare("DELETE FROM findings WHERE id = ?1")?;
            for id in ids {
                end_deleted_finding(&tx, id)?;
                deleted += delete.execute(params![id])?;
            }
        }
        tx.commit()?;
        Ok(deleted)
    }

    /// Session handling rules as stored JSON documents, in evaluation order; one not given on
    /// this machine reads as switched off.
    pub fn session_rules_json(&self) -> Result<Vec<String>, StoreError> {
        let mut rules = self.stored_session_rules()?;
        self.filter_json_rules(JsonRule::Session, &mut rules);
        Ok(rules)
    }

    pub(super) fn stored_session_rules(&self) -> Result<Vec<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare("SELECT rule_json FROM session_rules ORDER BY position")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Replace every session handling rule with `rules`, kept in the given order.
    pub fn replace_session_rules_json(&self, rules: &[String]) -> Result<(), StoreError> {
        self.write_session_rules(rules.iter().map(String::as_str))?;
        self.record_json_rules(JsonRule::Session, rules)
    }

    pub(super) fn write_session_rules<'a>(
        &self,
        rules: impl Iterator<Item = &'a str>,
    ) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM session_rules", [])?;
        {
            let mut insert =
                tx.prepare("INSERT INTO session_rules (position, rule_json) VALUES (?1, ?2)")?;
            for (position, rule) in (0_i64..).zip(rules) {
                insert.execute(params![position, rule])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Raw `Set-Cookie` values recorded on responses from `hostname` (any port), oldest first,
    /// so that applying them in order leaves the latest value of each cookie. Authz replays are
    /// left out: what a server sets for one test identity is never another's cookie.
    pub fn recorded_set_cookies_for_host(&self, hostname: &str) -> Result<Vec<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT response_headers_json FROM traffic_exchanges
             WHERE (host = ?1 OR host LIKE ?2 ESCAPE '\\')
               AND response_headers_json LIKE '%set-cookie%'
               AND tool != ?4
             ORDER BY id DESC LIMIT ?3",
        )?;
        let escaped = hostname
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let rows = stmt.query_map(
            params![
                hostname,
                format!("{escaped}:%"),
                COOKIE_JAR_SCAN_LIMIT,
                TrafficTool::Authz.as_db_str()
            ],
            |row| row.get::<_, String>(0),
        )?;
        let mut newest_first = Vec::new();
        for row in rows {
            let Ok(headers) = crate::HeaderList::from_json(&row?) else {
                continue;
            };
            let mut values: Vec<String> = headers
                .get_all("set-cookie")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            // Reversed so the final reversal restores header order within one response.
            values.reverse();
            newest_first.extend(values);
        }
        newest_first.reverse();
        Ok(newest_first)
    }
}

pub(super) fn read_lifecycles(conn: &Connection) -> Result<Vec<FindingLifecycle>, StoreError> {
    let mut stmt = conn.prepare("SELECT id, lane, closed_at_ms FROM findings ORDER BY id")?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<i64>>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (finding_id, lane, closed_at_ms) = row?;
        out.push(FindingLifecycle {
            finding_id,
            lane: FindingLane::parse(&lane)?,
            closed_at_ms,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::super::{MIGRATION_LEDGER_SQL, MIGRATIONS, apply_migration};
    use super::{FindingLane, MIGRATION_0023_NAME};
    use crate::{FindingRecord, FindingTriageRecord, SlaPolicy, TrafficRecord, WorkspaceStore};

    fn lane_of(store: &WorkspaceStore, id: &str) -> Result<(FindingLane, Option<i64>), String> {
        let all = store.list_finding_lifecycles().map_err(|e| e.to_string())?;
        let l = all
            .into_iter()
            .find(|l| l.finding_id == id)
            .ok_or_else(|| format!("no finding {id}"))?;
        Ok((l.lane, l.closed_at_ms))
    }

    #[test]
    fn findings_lane_migration_opens_an_old_database_and_backfills_lanes_and_close_times()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!(
            "penta-store-lanes-{}-{}.sqlite",
            std::process::id(),
            current_nanos()
        ));
        {
            let mut conn = Connection::open(&path)?;
            conn.execute_batch(MIGRATION_LEDGER_SQL)?;
            for &(name, sql) in MIGRATIONS
                .iter()
                .take_while(|(name, _)| *name != MIGRATION_0023_NAME)
            {
                apply_migration(&mut conn, name, sql)?;
            }
            conn.execute_batch(
                "INSERT INTO findings (id, title, severity, vuln_class, status, summary, created_at_ms)
                 VALUES ('old-open', 'Open', 'high', 'CWE-79', 'candidate', '', 100),
                        ('old-replayed', 'Replayed', 'high', 'CWE-639', 'verified', '', 100),
                        ('old-triaged', 'Triaged', 'low', 'CWE-200', 'candidate', '', 100),
                        ('old-fixed', 'Fixed by retest', 'medium', 'CWE-601', 'fixed', '', 100),
                        ('old-closed', 'Closed, no time', 'low', 'CWE-1', 'closed', '', 100);
                 INSERT INTO finding_retests (finding_id, timestamp_ms, verdict, summary)
                 VALUES ('old-replayed', 200, 'reproduced', 'still 200'),
                        ('old-fixed', 300, 'reproduced', 'still 200'),
                        ('old-fixed', 400, 'fixed', 'now 403');
                 INSERT INTO finding_triage (finding_id, triage_status, updated_at_ms)
                 VALUES ('old-triaged', 'false_positive', 250);",
            )?;
        }

        let store = WorkspaceStore::open(&path)?;
        assert_eq!(lane_of(&store, "old-open")?, (FindingLane::Candidate, None));
        assert_eq!(
            lane_of(&store, "old-replayed")?,
            (FindingLane::Exploited, None)
        );
        assert_eq!(
            lane_of(&store, "old-triaged")?,
            (FindingLane::Candidate, Some(250))
        );
        // Resolved triage is copied into the status the CI gate reads.
        assert_eq!(
            store
                .get_finding("old-triaged")?
                .ok_or("old-triaged")?
                .status,
            "false_positive"
        );
        assert_eq!(
            store.get_finding("old-open")?.ok_or("old-open")?.status,
            "candidate"
        );
        assert_eq!(
            lane_of(&store, "old-fixed")?,
            (FindingLane::Exploited, Some(400))
        );
        assert_eq!(
            lane_of(&store, "old-closed")?,
            (FindingLane::Candidate, None)
        );
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
        Ok(())
    }

    fn current_nanos() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }

    #[test]
    fn findings_lane_is_set_by_hand_and_rejects_unknown_names()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        store.upsert_finding(&finding("a"), crate::VerdictSource::Scan)?;
        assert_eq!(lane_of(&store, "a")?.0, FindingLane::Candidate);
        let ids = ["a".to_string(), "missing".to_string()];
        assert_eq!(store.set_findings_lane(&ids, FindingLane::Refuted)?, 1);
        assert_eq!(lane_of(&store, "a")?.0, FindingLane::Refuted);
        assert!(FindingLane::parse("proven").is_err());
        assert_eq!(FindingLane::parse(" Exploited ")?, FindingLane::Exploited);
        Ok(())
    }

    #[test]
    fn findings_triage_close_and_reopen_keep_status_and_close_time_in_step()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        store.upsert_finding(&finding("a"), crate::VerdictSource::Scan)?;
        store.upsert_finding_triage(
            &FindingTriageRecord {
                finding_id: "a".to_string(),
                fingerprint: String::new(),
                poe_level: "L1".to_string(),
                triage_status: "fixed".to_string(),
                verification_note: String::new(),
                updated_at_ms: 5_000,
            },
            crate::VerdictSource::Scan,
        )?;
        assert_eq!(lane_of(&store, "a")?.1, Some(5_000));
        assert_eq!(store.get_finding("a")?.ok_or("a")?.status, "fixed");

        store.set_findings_triage_state(&["a".to_string()], "confirmed")?;
        assert_eq!(lane_of(&store, "a")?.1, None);
        assert_eq!(store.get_finding("a")?.ok_or("a")?.status, "candidate");
        Ok(())
    }

    #[test]
    fn a_finding_reopened_by_triage_after_a_rescan_loses_its_close_time()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        store.upsert_finding(&finding("a"), crate::VerdictSource::Scan)?;
        let triage = |state: &str, at: i64| FindingTriageRecord {
            finding_id: "a".to_string(),
            fingerprint: String::new(),
            poe_level: "L1".to_string(),
            triage_status: state.to_string(),
            verification_note: String::new(),
            updated_at_ms: at,
        };
        store.upsert_finding_triage(&triage("fixed", 5_000), crate::VerdictSource::Scan)?;
        // A scan re-ingest writes the status back to candidate while triage still says fixed.
        store.upsert_finding(&finding("a"), crate::VerdictSource::Scan)?;
        assert_eq!(store.get_finding("a")?.ok_or("a")?.status, "candidate");
        assert_eq!(lane_of(&store, "a")?.1, Some(5_000));
        // Triage reopens it: the status was already open, so only the triage trigger runs.
        store.upsert_finding_triage(&triage("pending", 6_000), crate::VerdictSource::Scan)?;
        assert_eq!(
            lane_of(&store, "a")?.1,
            None,
            "an open finding has no close time"
        );
        // Closing it again records the new time, not the stale one.
        store.upsert_finding_triage(&triage("fixed", 9_000), crate::VerdictSource::Scan)?;
        assert_eq!(lane_of(&store, "a")?.1, Some(9_000));
        Ok(())
    }

    #[test]
    fn a_rescan_does_not_reopen_a_false_positive_for_the_gate()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let (id, _) = store.upsert_finding_dedup_with_fingerprint(
            &finding("a"),
            "fp-a",
            crate::VerdictSource::Scan,
        )?;
        store.set_findings_triage_state(std::slice::from_ref(&id), "false_positive")?;
        assert_eq!(store.get_finding(&id)?.ok_or("a")?.status, "false_positive");
        let mut again = finding("a-rescan");
        again.status = "verified".to_string();
        store.upsert_finding_dedup_with_fingerprint(&again, "fp-a", crate::VerdictSource::Scan)?;
        let stored = store.get_finding(&id)?.ok_or("a")?;
        assert_eq!(stored.status, "false_positive");
        assert_eq!(store.list_findings()?.len(), 1);
        Ok(())
    }

    #[test]
    fn findings_retest_verdicts_set_lane_and_close_with_the_retest_time()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        store.upsert_finding(&finding("a"), crate::VerdictSource::Scan)?;
        store.record_finding_retest(
            "a",
            1_000,
            "still_vulnerable",
            Some(200),
            "still 200",
            None,
        )?;
        assert_eq!(lane_of(&store, "a")?, (FindingLane::Exploited, None));

        store.record_finding_retest("a", 2_000, "fixed", Some(403), "now 403", Some("blob"))?;
        assert_eq!(lane_of(&store, "a")?, (FindingLane::Exploited, Some(2_000)));
        let triage = store
            .list_finding_triages()?
            .into_iter()
            .find(|t| t.finding_id == "a")
            .ok_or("triage")?;
        assert_eq!(triage.triage_status, "fixed");
        assert_eq!(store.get_finding("a")?.ok_or("a")?.status, "fixed");

        // A regression reopens it.
        store.record_finding_retest("a", 3_000, "still_vulnerable", Some(200), "back", None)?;
        assert_eq!(lane_of(&store, "a")?.1, None);
        let triage = store
            .list_finding_triages()?
            .into_iter()
            .find(|t| t.finding_id == "a")
            .ok_or("triage")?;
        assert_eq!(triage.triage_status, "confirmed");
        assert_eq!(store.list_finding_retests(Some("a"))?.len(), 3);
        Ok(())
    }

    #[test]
    fn findings_sla_policy_round_trips_per_workspace() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        assert_eq!(store.finding_sla_policy()?, SlaPolicy::default());
        let policy = SlaPolicy {
            critical_days: 2,
            ..SlaPolicy::default()
        };
        store.set_finding_sla_policy(&policy)?;
        assert_eq!(store.finding_sla_policy()?, policy);
        assert_eq!(
            WorkspaceStore::open_in_memory()?.finding_sla_policy()?,
            SlaPolicy::default()
        );
        Ok(())
    }

    #[test]
    fn tested_systems_group_traffic_by_host() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        for (host, at) in [("b.test", 30), ("a.test", 10), ("a.test", 20), ("", 5)] {
            store.record_traffic(&TrafficRecord {
                host: host.to_string(),
                timestamp_ms: at,
                method: "GET".to_string(),
                path: "/".to_string(),
                ..TrafficRecord::default()
            })?;
        }
        let systems = store.tested_systems()?;
        assert_eq!(systems.len(), 2);
        assert_eq!(
            (
                systems[0].host.as_str(),
                systems[0].exchanges,
                systems[0].first_ms,
                systems[0].last_ms
            ),
            ("a.test", 2, 10, 20)
        );
        Ok(())
    }

    fn finding(id: &str) -> FindingRecord {
        FindingRecord {
            id: id.to_string(),
            title: format!("Issue {id}"),
            severity: "high".to_string(),
            vuln_class: "sqli".to_string(),
            status: "candidate".to_string(),
            asset_id: Some("app.test".to_string()),
            traffic_id: None,
            summary: String::new(),
            poc_script: None,
            created_at_ms: 1,
        }
    }

    #[test]
    fn bulk_triage_and_delete_touch_only_existing_findings()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        store.upsert_finding_dedup_with_fingerprint(
            &finding("a"),
            "fp-a",
            crate::VerdictSource::Scan,
        )?;
        store.upsert_finding(&finding("b"), crate::VerdictSource::Scan)?;
        let ids = ["a".to_string(), "b".to_string(), "missing".to_string()];
        assert_eq!(store.set_findings_triage_state(&ids, "false_positive")?, 2);
        let triages = store.list_finding_triages()?;
        assert_eq!(triages.len(), 2);
        assert!(triages.iter().all(|t| t.triage_status == "false_positive"));
        let a = triages.iter().find(|t| t.finding_id == "a").ok_or("a")?;
        assert_eq!(a.fingerprint, "fp-a");

        assert_eq!(store.delete_findings(&ids[..1])?, 1);
        assert!(store.get_finding("a")?.is_none());
        assert!(store.get_finding("b")?.is_some());
        assert_eq!(store.list_finding_triages()?.len(), 1);
        Ok(())
    }

    #[test]
    fn session_rules_keep_their_order() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let rules = vec!["{\"n\":2}".to_string(), "{\"n\":1}".to_string()];
        store.replace_session_rules_json(&rules)?;
        assert_eq!(store.session_rules_json()?, rules);
        store.replace_session_rules_json(&rules[1..])?;
        assert_eq!(store.session_rules_json()?, vec!["{\"n\":1}".to_string()]);
        Ok(())
    }

    #[test]
    fn recorded_set_cookies_are_scoped_to_the_host_and_ordered_oldest_first()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let record = |host: &str, cookies: &str| TrafficRecord {
            host: host.to_string(),
            method: "GET".to_string(),
            path: "/".to_string(),
            status_code: 200,
            request_headers_json: "{}".to_string(),
            response_headers_json: serde_json::json!({ "set-cookie": cookies }).to_string(),
            ..TrafficRecord::default()
        };
        store.record_traffic(&record("app.test:443", "sid=old; Path=/\nlang=en"))?;
        store.record_traffic(&record("other.test", "sid=foreign"))?;
        store.record_traffic(&record("app.test", "sid=new"))?;
        // What an Authz replay was told to keep belongs to the identity it went out as.
        store.record_traffic(&TrafficRecord {
            tool: crate::TrafficTool::Authz,
            ..record("app.test", "sid=low-privilege")
        })?;
        assert_eq!(
            store.recorded_set_cookies_for_host("app.test")?,
            vec!["sid=old; Path=/", "lang=en", "sid=new"]
        );
        Ok(())
    }
}
