//! Independent review of findings and the agent tree (`0033_finding_review_and_agent_tree`).
//!
//! - `finding_poc_specs`: the proof a finding passed, as the model wrote it (credentials are
//!   named by role, never stored), so a reviewer or an operator can replay it later.
//! - `finding_refutations`: one row per review of a finding by a reviewer that saw only the
//!   claim and the recorded evidence.
//! - `agent_nodes`: one row per agent of a coordinator run, so the tree outlives the window.

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{StoreError, WorkspaceStore};

pub(super) const MIGRATION_0033_NAME: &str = "0033_finding_review_and_agent_tree";
pub(super) const MIGRATION_0033_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS finding_poc_specs (
    finding_id TEXT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    spec_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_refutations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    ts_ms INTEGER NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('confirm', 'refute', 'unsure')),
    reason TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    reviewer_provider TEXT NOT NULL,
    reviewer_model TEXT NOT NULL,
    turns INTEGER NOT NULL DEFAULT 0,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_finding_refutations_finding
    ON finding_refutations(finding_id, id);

CREATE TABLE IF NOT EXISTS agent_nodes (
    root_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    parent_id TEXT,
    specialist TEXT NOT NULL,
    objective TEXT NOT NULL,
    status TEXT NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    tokens INTEGER NOT NULL DEFAULT 0,
    started_ms INTEGER NOT NULL,
    ended_ms INTEGER,
    summary TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (root_id, agent_id)
);
"#;

/// What a reviewer concluded about a candidate finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefuteVerdict {
    /// Every necessary condition of the claim held up under a fresh test.
    Confirm,
    /// A necessary condition failed; the reason names the evidence.
    Refute,
    /// The reviewer could not decide, or never finished. Never counts as a confirmation.
    Unsure,
}

/// Triage states only an operator sets; a review never replaces them.
const OPERATOR_STATES: [&str; 3] = ["false_positive", "fixed", "duplicate"];

impl RefuteVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirm => "confirm",
            Self::Refute => "refute",
            Self::Unsure => "unsure",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "confirm" => Some(Self::Confirm),
            "refute" => Some(Self::Refute),
            "unsure" => Some(Self::Unsure),
            _ => None,
        }
    }

    /// The `finding_triage.triage_status` a verdict leaves the finding in.
    #[must_use]
    pub const fn triage_status(self) -> &'static str {
        match self {
            Self::Confirm => "confirmed",
            Self::Refute => "disputed",
            Self::Unsure => "needs_review",
        }
    }
}

/// One review of a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingRefutationRecord {
    pub id: i64,
    pub finding_id: String,
    pub ts_ms: i64,
    pub verdict: RefuteVerdict,
    pub reason: String,
    /// Traffic ids the reviewer relied on.
    pub evidence_ids: Vec<i64>,
    pub reviewer_provider: String,
    pub reviewer_model: String,
    pub turns: u32,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}

pub(super) const MIGRATION_0040_NAME: &str = "0040_agent_node_resume";
pub(super) const MIGRATION_0040_SQL: &str = r#"
ALTER TABLE agent_nodes ADD COLUMN task_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE agent_nodes ADD COLUMN report_json TEXT;
"#;

/// One agent of a coordinator run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentNodeRecord {
    pub root_id: String,
    pub agent_id: String,
    pub parent_id: Option<String>,
    pub specialist: String,
    pub objective: String,
    /// `queued`, `running`, `waiting`, `done`, `failed`, `cancelled` or `budget_stopped`.
    pub status: String,
    pub model: String,
    pub tokens: u64,
    pub started_ms: i64,
    pub ended_ms: Option<i64>,
    pub summary: String,
    /// The task the agent was given, as JSON; a resumed run starts an unfinished agent from it.
    pub task_json: String,
    /// What the agent reported when it ended, as JSON; `None` while it works. A resumed run
    /// hands it to the agent that waits for this one.
    pub report_json: Option<String>,
}

/// Marks where the reviewer's note starts inside `verification_note`, so a later review
/// replaces it instead of piling up.
const REVIEW_NOTE_MARK: &str = "\nIndependent review (";

fn review_note(previous: &str, rec: &FindingRefutationRecord) -> String {
    let base = previous
        .split_once(REVIEW_NOTE_MARK)
        .map_or(previous, |(head, _)| head);
    format!(
        "{base}{REVIEW_NOTE_MARK}{}): {}",
        rec.verdict.as_str(),
        rec.reason.trim()
    )
}

impl WorkspaceStore {
    /// Keep the proof `finding_id` passed, as JSON.
    pub fn save_finding_poc_spec(
        &self,
        finding_id: &str,
        spec_json: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM findings WHERE id = ?1",
                params![finding_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::FindingNotFound(finding_id.to_string()));
        }
        conn.execute(
            "INSERT INTO finding_poc_specs (finding_id, spec_json, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(finding_id) DO UPDATE SET
                spec_json = excluded.spec_json, updated_at_ms = excluded.updated_at_ms",
            params![finding_id, spec_json, now_ms],
        )?;
        Ok(())
    }

    /// The proof stored for `finding_id`, if any.
    pub fn finding_poc_spec(&self, finding_id: &str) -> Result<Option<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn
            .query_row(
                "SELECT spec_json FROM finding_poc_specs WHERE finding_id = ?1",
                params![finding_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Store a review and move the finding's triage status to what its verdict means, in one
    /// transaction. The finding's own status is not touched: a refutation never deletes.
    /// Returns the id of the review row.
    pub fn record_refutation(&self, rec: &FindingRefutationRecord) -> Result<i64, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM findings WHERE id = ?1",
                params![rec.finding_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::FindingNotFound(rec.finding_id.clone()));
        }
        tx.execute(
            "INSERT INTO finding_refutations
                (finding_id, ts_ms, verdict, reason, evidence_ids_json, reviewer_provider,
                 reviewer_model, turns, prompt_tokens, completion_tokens)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                rec.finding_id,
                rec.ts_ms,
                rec.verdict.as_str(),
                rec.reason,
                serde_json::to_string(&rec.evidence_ids)?,
                rec.reviewer_provider,
                rec.reviewer_model,
                i64::from(rec.turns),
                i64::try_from(rec.prompt_tokens).unwrap_or(i64::MAX),
                i64::try_from(rec.completion_tokens).unwrap_or(i64::MAX),
            ],
        )?;
        let id = tx.last_insert_rowid();
        let previous: Option<(String, String)> = tx
            .query_row(
                "SELECT triage_status, verification_note FROM finding_triage WHERE finding_id = ?1",
                params![rec.finding_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let note = review_note(previous.as_ref().map_or("", |(_, n)| n.as_str()), rec);
        match previous {
            Some((status, _)) => {
                // What the operator decided stays: a verdict adds its note and no more.
                let status = if OPERATOR_STATES.contains(&status.as_str()) {
                    status
                } else {
                    rec.verdict.triage_status().to_string()
                };
                tx.execute(
                    "UPDATE finding_triage
                     SET triage_status = ?2, verification_note = ?3, updated_at_ms = ?4
                     WHERE finding_id = ?1",
                    params![rec.finding_id, status, note, rec.ts_ms],
                )?;
            }
            None => {
                tx.execute(
                    "INSERT INTO finding_triage
                        (finding_id, fingerprint, poe_level, triage_status, verification_note,
                         updated_at_ms)
                     VALUES (?1, '', 'L1', ?2, ?3, ?4)",
                    params![rec.finding_id, rec.verdict.triage_status(), note, rec.ts_ms],
                )?;
            }
        }
        tx.commit()?;
        Ok(id)
    }

    /// Reviews of `finding_id` (all findings when `None`), newest first.
    pub fn list_refutations(
        &self,
        finding_id: Option<&str>,
    ) -> Result<Vec<FindingRefutationRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, finding_id, ts_ms, verdict, reason, evidence_ids_json, reviewer_provider,
                    reviewer_model, turns, prompt_tokens, completion_tokens
             FROM finding_refutations
             WHERE (?1 IS NULL OR finding_id = ?1)
             ORDER BY id DESC",
        )?;
        let rows = stmt.query_map(params![finding_id], |r| {
            let verdict: String = r.get(3)?;
            let ids: String = r.get(5)?;
            Ok(FindingRefutationRecord {
                id: r.get(0)?,
                finding_id: r.get(1)?,
                ts_ms: r.get(2)?,
                verdict: RefuteVerdict::parse(&verdict).unwrap_or(RefuteVerdict::Unsure),
                reason: r.get(4)?,
                evidence_ids: serde_json::from_str(&ids).unwrap_or_default(),
                reviewer_provider: r.get(6)?,
                reviewer_model: r.get(7)?,
                turns: u32::try_from(r.get::<_, i64>(8)?).unwrap_or(0),
                prompt_tokens: u64::try_from(r.get::<_, i64>(9)?).unwrap_or(0),
                completion_tokens: u64::try_from(r.get::<_, i64>(10)?).unwrap_or(0),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Insert or update one agent of a run.
    pub fn upsert_agent_node(&self, node: &AgentNodeRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO agent_nodes
                (root_id, agent_id, parent_id, specialist, objective, status, model, tokens,
                 started_ms, ended_ms, summary, task_json, report_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(root_id, agent_id) DO UPDATE SET
                status = excluded.status, model = excluded.model, tokens = excluded.tokens,
                ended_ms = excluded.ended_ms, summary = excluded.summary,
                report_json = COALESCE(excluded.report_json, agent_nodes.report_json)",
            params![
                node.root_id,
                node.agent_id,
                node.parent_id,
                node.specialist,
                node.objective,
                node.status,
                node.model,
                i64::try_from(node.tokens).unwrap_or(i64::MAX),
                node.started_ms,
                node.ended_ms,
                node.summary,
                node.task_json,
                node.report_json,
            ],
        )?;
        Ok(())
    }

    /// The agents of `root_id` (every run when `None`), in the order they started.
    pub fn list_agent_nodes(
        &self,
        root_id: Option<&str>,
    ) -> Result<Vec<AgentNodeRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT root_id, agent_id, parent_id, specialist, objective, status, model, tokens,
                    started_ms, ended_ms, summary, task_json, report_json
             FROM agent_nodes
             WHERE (?1 IS NULL OR root_id = ?1)
             ORDER BY started_ms ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![root_id], |r| {
            Ok(AgentNodeRecord {
                root_id: r.get(0)?,
                agent_id: r.get(1)?,
                parent_id: r.get(2)?,
                specialist: r.get(3)?,
                objective: r.get(4)?,
                status: r.get(5)?,
                model: r.get(6)?,
                tokens: u64::try_from(r.get::<_, i64>(7)?).unwrap_or(0),
                started_ms: r.get(8)?,
                ended_ms: r.get(9)?,
                summary: r.get(10)?,
                task_json: r.get(11)?,
                report_json: r.get(12)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FindingRecord;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn finding(id: &str) -> FindingRecord {
        FindingRecord {
            id: id.to_string(),
            title: "t".into(),
            severity: "high".into(),
            vuln_class: "CWE-79".into(),
            status: "verified".into(),
            asset_id: None,
            traffic_id: None,
            summary: "s".into(),
            poc_script: None,
            created_at_ms: 1,
        }
    }

    fn review(id: &str, verdict: RefuteVerdict, reason: &str) -> FindingRefutationRecord {
        FindingRefutationRecord {
            id: 0,
            finding_id: id.to_string(),
            ts_ms: 10,
            verdict,
            reason: reason.to_string(),
            evidence_ids: vec![3, 4],
            reviewer_provider: "p".into(),
            reviewer_model: "m".into(),
            turns: 2,
            prompt_tokens: 5,
            completion_tokens: 6,
        }
    }

    #[test]
    fn a_review_sets_the_triage_status_and_a_later_one_replaces_its_note() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        store.upsert_finding(&finding("F-1"))?;
        store.record_refutation(&review("F-1", RefuteVerdict::Refute, "control matched"))?;
        let triage = store
            .list_finding_triages()?
            .into_iter()
            .find(|t| t.finding_id == "F-1")
            .ok_or("no triage row")?;
        assert_eq!(triage.triage_status, "disputed");
        assert!(triage.verification_note.contains("control matched"));

        store.record_refutation(&review("F-1", RefuteVerdict::Confirm, "held up"))?;
        let triage = store
            .list_finding_triages()?
            .into_iter()
            .find(|t| t.finding_id == "F-1")
            .ok_or("no triage row")?;
        assert_eq!(triage.triage_status, "confirmed");
        assert!(triage.verification_note.contains("held up"));
        assert!(!triage.verification_note.contains("control matched"));

        let all = store.list_refutations(Some("F-1"))?;
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].verdict, RefuteVerdict::Confirm);
        assert_eq!(all[1].evidence_ids, vec![3, 4]);
        Ok(())
    }

    #[test]
    fn a_review_never_replaces_what_the_operator_decided() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        store.upsert_finding(&finding("F-1"))?;
        store.record_refutation(&review("F-1", RefuteVerdict::Confirm, "held up"))?;
        for state in ["false_positive", "fixed", "duplicate"] {
            store.set_findings_triage_state(&["F-1".to_string()], state)?;
            store.record_refutation(&review("F-1", RefuteVerdict::Refute, "control matched"))?;
            let triage = store
                .list_finding_triages()?
                .into_iter()
                .find(|t| t.finding_id == "F-1")
                .ok_or("no triage row")?;
            assert_eq!(triage.triage_status, state);
            assert!(triage.verification_note.contains("control matched"));
        }
        Ok(())
    }

    #[test]
    fn a_review_of_a_missing_finding_is_refused() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let err = store
            .record_refutation(&review("nope", RefuteVerdict::Unsure, "x"))
            .err();
        assert!(matches!(err, Some(StoreError::FindingNotFound(_))));
        Ok(())
    }

    #[test]
    fn agent_nodes_update_in_place_and_list_by_run() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let mut node = AgentNodeRecord {
            root_id: "r".into(),
            agent_id: "a1".into(),
            parent_id: Some("a0".into()),
            specialist: "web".into(),
            objective: "o".into(),
            status: "running".into(),
            model: "m".into(),
            tokens: 0,
            started_ms: 1,
            ended_ms: None,
            summary: String::new(),
            task_json: r#"{"objective":"o"}"#.into(),
            report_json: None,
        };
        store.upsert_agent_node(&node)?;
        node.status = "done".into();
        node.tokens = 42;
        node.ended_ms = Some(9);
        node.report_json = Some(r#"{"summary":"s"}"#.into());
        store.upsert_agent_node(&node)?;
        // A later status write that carries no report keeps the one already saved.
        node.report_json = None;
        store.upsert_agent_node(&node)?;
        let rows = store.list_agent_nodes(Some("r"))?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "done");
        assert_eq!(rows[0].tokens, 42);
        assert_eq!(rows[0].task_json, r#"{"objective":"o"}"#);
        assert_eq!(rows[0].report_json.as_deref(), Some(r#"{"summary":"s"}"#));
        assert!(store.list_agent_nodes(Some("other"))?.is_empty());
        Ok(())
    }
}
