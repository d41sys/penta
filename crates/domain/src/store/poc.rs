//! Proofs of concept and what was learned from them (`0034_poc`): the normalised artifact, one
//! row per report (reproduction, fix check, detection test, variant sweep, CVE intelligence)
//! and the cited root cause of a finding. Bodies are JSON owned by the crates that write them;
//! the store keeps them verbatim next to the columns that are queried.

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::{StoreError, WorkspaceStore};

pub(super) const MIGRATION_0034_NAME: &str = "0034_poc";
pub(super) const MIGRATION_0034_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS poc_artifacts (
    id TEXT PRIMARY KEY,
    source_sha256 TEXT NOT NULL,
    kind TEXT NOT NULL,
    -- `lead` came from an advisory and is never run; `ready` may be run.
    status TEXT NOT NULL DEFAULT 'ready' CHECK (status IN ('lead', 'ready')),
    artifact_json TEXT NOT NULL,
    finding_id TEXT,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_poc_artifacts_finding ON poc_artifacts(finding_id);

CREATE TABLE IF NOT EXISTS poc_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    poc_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    report_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_poc_reports_poc ON poc_reports(poc_id, kind, id);

CREATE TABLE IF NOT EXISTS root_causes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT,
    poc_id TEXT,
    root_cause_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_root_causes_finding ON root_causes(finding_id, id);
CREATE INDEX IF NOT EXISTS idx_root_causes_poc ON root_causes(poc_id, id);
"#;

/// A stored proof of concept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocArtifactRow {
    pub id: String,
    pub source_sha256: String,
    pub kind: String,
    /// `lead` or `ready`.
    pub status: String,
    pub artifact_json: String,
    pub finding_id: Option<String>,
    pub created_at_ms: i64,
}

/// A stored report about a proof of concept. `kind` is `repro`, `fix_check`, `detection`,
/// `variant` or `cve_intel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocReportRow {
    pub id: i64,
    pub poc_id: String,
    pub kind: String,
    pub status: String,
    pub report_json: String,
    pub created_at_ms: i64,
}

/// A stored root-cause trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCauseRow {
    pub id: i64,
    pub finding_id: Option<String>,
    pub poc_id: Option<String>,
    pub root_cause_json: String,
    pub created_at_ms: i64,
}

impl WorkspaceStore {
    /// Store a proof of concept; an id that exists keeps its row (the id is content-derived).
    pub fn put_poc_artifact(&self, row: &PocArtifactRow) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO poc_artifacts
                (id, source_sha256, kind, status, artifact_json, finding_id, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                finding_id = COALESCE(excluded.finding_id, poc_artifacts.finding_id)",
            params![
                row.id,
                row.source_sha256,
                row.kind,
                row.status,
                row.artifact_json,
                row.finding_id,
                row.created_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn get_poc_artifact(&self, id: &str) -> Result<Option<PocArtifactRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn
            .query_row(
                "SELECT id, source_sha256, kind, status, artifact_json, finding_id, created_at_ms
                 FROM poc_artifacts WHERE id = ?1",
                params![id],
                |r| {
                    Ok(PocArtifactRow {
                        id: r.get(0)?,
                        source_sha256: r.get(1)?,
                        kind: r.get(2)?,
                        status: r.get(3)?,
                        artifact_json: r.get(4)?,
                        finding_id: r.get(5)?,
                        created_at_ms: r.get(6)?,
                    })
                },
            )
            .optional()?)
    }

    /// Every proof of concept, newest first.
    pub fn list_poc_artifacts(&self) -> Result<Vec<PocArtifactRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, source_sha256, kind, status, artifact_json, finding_id, created_at_ms
             FROM poc_artifacts ORDER BY created_at_ms DESC, id LIMIT 500",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(PocArtifactRow {
                id: r.get(0)?,
                source_sha256: r.get(1)?,
                kind: r.get(2)?,
                status: r.get(3)?,
                artifact_json: r.get(4)?,
                finding_id: r.get(5)?,
                created_at_ms: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn put_poc_report(
        &self,
        poc_id: &str,
        kind: &str,
        status: &str,
        report_json: &str,
        created_at_ms: i64,
    ) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO poc_reports (poc_id, kind, status, report_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![poc_id, kind, status, report_json, created_at_ms],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Reports of `poc_id` of one `kind`, newest first.
    pub fn list_poc_reports(
        &self,
        poc_id: &str,
        kind: &str,
    ) -> Result<Vec<PocReportRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, poc_id, kind, status, report_json, created_at_ms
             FROM poc_reports WHERE poc_id = ?1 AND kind = ?2 ORDER BY id DESC LIMIT 100",
        )?;
        let rows = stmt.query_map(params![poc_id, kind], |r| {
            Ok(PocReportRow {
                id: r.get(0)?,
                poc_id: r.get(1)?,
                kind: r.get(2)?,
                status: r.get(3)?,
                report_json: r.get(4)?,
                created_at_ms: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn put_root_cause(
        &self,
        finding_id: Option<&str>,
        poc_id: Option<&str>,
        root_cause_json: &str,
        created_at_ms: i64,
    ) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO root_causes (finding_id, poc_id, root_cause_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![finding_id, poc_id, root_cause_json, created_at_ms],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// The newest root cause of a finding or a proof of concept.
    pub fn latest_root_cause(
        &self,
        finding_id: Option<&str>,
        poc_id: Option<&str>,
    ) -> Result<Option<RootCauseRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn
            .query_row(
                "SELECT id, finding_id, poc_id, root_cause_json, created_at_ms FROM root_causes
                 WHERE (?1 IS NOT NULL AND finding_id = ?1) OR (?2 IS NOT NULL AND poc_id = ?2)
                 ORDER BY id DESC LIMIT 1",
                params![finding_id, poc_id],
                |r| {
                    Ok(RootCauseRow {
                        id: r.get(0)?,
                        finding_id: r.get(1)?,
                        poc_id: r.get(2)?,
                        root_cause_json: r.get(3)?,
                        created_at_ms: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifacts_reports_and_root_causes_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let s = WorkspaceStore::open_in_memory()?;
        let row = PocArtifactRow {
            id: "poc-1".into(),
            source_sha256: "ab".into(),
            kind: "curl".into(),
            status: "ready".into(),
            artifact_json: "{}".into(),
            finding_id: None,
            created_at_ms: 5,
        };
        s.put_poc_artifact(&row)?;
        let mut linked = row.clone();
        linked.finding_id = Some("F-1".into());
        s.put_poc_artifact(&linked)?;
        let got = s.get_poc_artifact("poc-1")?.ok_or("row")?;
        assert_eq!(got.finding_id.as_deref(), Some("F-1"));
        assert_eq!(s.list_poc_artifacts()?.len(), 1);

        s.put_poc_report("poc-1", "repro", "reproduced", "{}", 6)?;
        s.put_poc_report("poc-1", "repro", "not_reproduced", "{}", 7)?;
        let reports = s.list_poc_reports("poc-1", "repro")?;
        assert_eq!(reports[0].status, "not_reproduced");
        assert!(s.list_poc_reports("poc-1", "fix_check")?.is_empty());

        s.put_root_cause(Some("F-1"), Some("poc-1"), "{\"a\":1}", 8)?;
        let rc = s.latest_root_cause(Some("F-1"), None)?.ok_or("row")?;
        assert_eq!(rc.poc_id.as_deref(), Some("poc-1"));
        assert!(s.latest_root_cause(Some("F-2"), None)?.is_none());
        Ok(())
    }
}
