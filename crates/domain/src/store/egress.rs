//! The per-job egress log (`0030_egress_log`): one row per allow or block decision of the
//! proxy, with the job and tool call that made the connection and, for a request that was
//! let through and recorded, the History row (`traffic_id`) it produced.

use rusqlite::params;
use serde::{Deserialize, Serialize};

use super::{StoreError, WorkspaceStore};

pub(super) const MIGRATION_0030_NAME: &str = "0030_egress_log";
pub(super) const MIGRATION_0030_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS egress_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms INTEGER NOT NULL,
    job_id TEXT,
    tool_call_id TEXT,
    method TEXT,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    path TEXT,
    decision TEXT NOT NULL,
    reason TEXT,
    addrs_json TEXT NOT NULL DEFAULT '[]',
    system INTEGER NOT NULL DEFAULT 0 CHECK (system IN (0, 1)),
    traffic_id INTEGER
);

CREATE INDEX IF NOT EXISTS idx_egress_log_job ON egress_log(job_id, id);
CREATE INDEX IF NOT EXISTS idx_egress_log_traffic ON egress_log(traffic_id);
"#;

/// A stored egress decision. `decision` is the policy crate's snake_case name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressLogRow {
    pub id: i64,
    pub at_ms: i64,
    pub job_id: Option<String>,
    pub tool_call_id: Option<String>,
    pub method: Option<String>,
    pub host: String,
    pub port: u16,
    pub path: Option<String>,
    pub decision: String,
    pub reason: Option<String>,
    pub addrs: Vec<String>,
    pub system: bool,
    pub traffic_id: Option<i64>,
}

impl WorkspaceStore {
    /// Append an egress decision; returns its row id (`id` of `row` is ignored).
    pub fn record_egress(&self, row: &EgressLogRow) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO egress_log
                (at_ms, job_id, tool_call_id, method, host, port, path, decision, reason,
                 addrs_json, system, traffic_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                row.at_ms,
                row.job_id,
                row.tool_call_id,
                row.method,
                row.host,
                i64::from(row.port),
                row.path,
                row.decision,
                row.reason,
                serde_json::to_string(&row.addrs)?,
                i64::from(row.system),
                row.traffic_id,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Every decision of `job_id`, oldest first.
    pub fn egress_for_job(&self, job_id: &str) -> Result<Vec<EgressLogRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, at_ms, job_id, tool_call_id, method, host, port, path, decision, reason,
                    addrs_json, system, traffic_id
             FROM egress_log WHERE job_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![job_id], |r| {
            let addrs_json: String = r.get(10)?;
            Ok(EgressLogRow {
                id: r.get(0)?,
                at_ms: r.get(1)?,
                job_id: r.get(2)?,
                tool_call_id: r.get(3)?,
                method: r.get(4)?,
                host: r.get(5)?,
                port: u16::try_from(r.get::<_, i64>(6)?).unwrap_or(0),
                path: r.get(7)?,
                decision: r.get(8)?,
                reason: r.get(9)?,
                addrs: serde_json::from_str(&addrs_json).unwrap_or_default(),
                system: r.get::<_, i64>(11)? != 0,
                traffic_id: r.get(12)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The History rows that `job_id` made: the exchanges its allowed requests produced.
    pub fn traffic_ids_for_job(&self, job_id: &str) -> Result<Vec<i64>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT traffic_id FROM egress_log
             WHERE job_id = ?1 AND traffic_id IS NOT NULL ORDER BY traffic_id ASC",
        )?;
        let rows = stmt.query_map(params![job_id], |r| r.get::<_, i64>(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(job: &str, decision: &str, traffic_id: Option<i64>) -> EgressLogRow {
        EgressLogRow {
            id: 0,
            at_ms: 5,
            job_id: Some(job.to_string()),
            tool_call_id: Some("call-1".to_string()),
            method: Some("GET".to_string()),
            host: "lab.example".to_string(),
            port: 8080,
            path: Some("/x".to_string()),
            decision: decision.to_string(),
            reason: None,
            addrs: vec!["127.0.0.1".to_string()],
            system: false,
            traffic_id,
        }
    }

    #[test]
    fn decisions_are_kept_per_job_and_link_to_history() -> Result<(), StoreError> {
        let store = WorkspaceStore::open_in_memory()?;
        store.record_egress(&row("job-a", "allowed", Some(7)))?;
        store.record_egress(&row("job-a", "blocked_scope", None))?;
        store.record_egress(&row("job-b", "allowed", Some(9)))?;
        let a = store.egress_for_job("job-a")?;
        assert_eq!(
            a.iter().map(|r| r.decision.as_str()).collect::<Vec<_>>(),
            ["allowed", "blocked_scope"]
        );
        assert_eq!(a[0].addrs, ["127.0.0.1"]);
        assert_eq!(store.traffic_ids_for_job("job-a")?, [7]);
        assert_eq!(store.traffic_ids_for_job("job-b")?, [9]);
        Ok(())
    }
}
