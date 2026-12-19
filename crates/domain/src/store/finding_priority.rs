//! Stored CVSS v4.0 base vectors per finding and the on-demand KEV and EPSS catalogs
//! (`0028_finding_priority`).
//!
//! A finding stores only its base vector; score and severity are computed on read. The catalogs
//! keep the time they were fetched so a reader can tell a stale one from a fresh one.

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::cti::{EpssEntry, KevEntry};
use crate::export::validate_cvss4_vector;

use super::{StoreError, WorkspaceStore};

pub(super) const MIGRATION_0028_NAME: &str = "0028_finding_priority";
pub(super) const MIGRATION_0028_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS finding_cvss4 (
    finding_id TEXT PRIMARY KEY,
    vector TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kev_catalog (
    cve_id TEXT PRIMARY KEY,
    entry_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS epss_scores (
    cve_id TEXT PRIMARY KEY,
    epss REAL NOT NULL CHECK (epss >= 0.0 AND epss <= 1.0),
    percentile REAL,
    score_date TEXT
);

CREATE TABLE IF NOT EXISTS cti_catalog_meta (
    name TEXT PRIMARY KEY,
    fetched_at_ms INTEGER NOT NULL
);
"#;

/// Catalog names used in `cti_catalog_meta`.
pub const KEV_CATALOG: &str = "kev";
pub const EPSS_CATALOG: &str = "epss";

/// A finding's stored CVSS v4.0 base vector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingCvss4Record {
    pub finding_id: String,
    pub vector: String,
}

/// When a catalog was last fetched and whether it is past `max_age_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogStatus {
    pub fetched_at_ms: Option<i64>,
    /// True when never fetched or older than the limit.
    pub stale: bool,
}

impl WorkspaceStore {
    /// Store the base vector of a finding. The vector must be a valid CVSS v4.0 vector.
    pub fn set_finding_cvss4_vector(
        &self,
        finding_id: &str,
        vector: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let assessed =
            validate_cvss4_vector(vector).map_err(|e| StoreError::InvalidInput(e.to_string()))?;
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
            "INSERT INTO finding_cvss4 (finding_id, vector, updated_at_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(finding_id) DO UPDATE SET
                vector = excluded.vector, updated_at_ms = excluded.updated_at_ms",
            params![finding_id, assessed.vector, now_ms],
        )?;
        Ok(())
    }

    pub fn list_finding_cvss4_vectors(&self) -> Result<Vec<FindingCvss4Record>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt =
            conn.prepare("SELECT finding_id, vector FROM finding_cvss4 ORDER BY finding_id")?;
        let rows = stmt.query_map([], |r| {
            Ok(FindingCvss4Record {
                finding_id: r.get(0)?,
                vector: r.get(1)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Replace the whole KEV catalog in one transaction and record its fetch time.
    pub fn replace_kev_catalog(
        &self,
        entries: &[KevEntry],
        fetched_at_ms: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM kev_catalog", [])?;
        {
            let mut ins =
                tx.prepare("INSERT INTO kev_catalog (cve_id, entry_json) VALUES (?1, ?2)")?;
            for e in entries {
                ins.execute(params![e.cve_id, serde_json::to_string(e)?])?;
            }
        }
        set_fetched(&tx, KEV_CATALOG, fetched_at_ms)?;
        tx.commit()?;
        Ok(())
    }

    pub fn load_kev_catalog(&self) -> Result<Vec<KevEntry>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare("SELECT entry_json FROM kev_catalog ORDER BY cve_id")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn is_in_kev(&self, cve_id: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let hit: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM kev_catalog WHERE cve_id = ?1",
                params![cve_id.trim().to_ascii_uppercase()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(hit.is_some())
    }

    /// Merge scores for the CVEs a feed returned and record the fetch time. EPSS is fetched per
    /// CVE, so rows for other CVEs stay as they were.
    pub fn upsert_epss_scores(
        &self,
        entries: &[EpssEntry],
        fetched_at_ms: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut up = tx.prepare(
                "INSERT INTO epss_scores (cve_id, epss, percentile, score_date)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(cve_id) DO UPDATE SET
                    epss = excluded.epss,
                    percentile = excluded.percentile,
                    score_date = excluded.score_date",
            )?;
            for e in entries {
                up.execute(params![e.cve_id, e.epss, e.percentile, e.date])?;
            }
        }
        set_fetched(&tx, EPSS_CATALOG, fetched_at_ms)?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_epss_score(&self, cve_id: &str) -> Result<Option<EpssEntry>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn
            .query_row(
                "SELECT cve_id, epss, percentile, score_date FROM epss_scores WHERE cve_id = ?1",
                params![cve_id.trim().to_ascii_uppercase()],
                |r| {
                    Ok(EpssEntry {
                        cve_id: r.get(0)?,
                        epss: r.get(1)?,
                        percentile: r.get(2)?,
                        date: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn catalog_status(
        &self,
        name: &str,
        now_ms: i64,
        max_age_ms: i64,
    ) -> Result<CatalogStatus, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fetched_at_ms: Option<i64> = conn
            .query_row(
                "SELECT fetched_at_ms FROM cti_catalog_meta WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()?;
        Ok(CatalogStatus {
            fetched_at_ms,
            stale: fetched_at_ms.is_none_or(|t| now_ms.saturating_sub(t) > max_age_ms),
        })
    }
}

fn set_fetched(tx: &rusqlite::Transaction<'_>, name: &str, at_ms: i64) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO cti_catalog_meta (name, fetched_at_ms) VALUES (?1, ?2)
         ON CONFLICT(name) DO UPDATE SET fetched_at_ms = excluded.fetched_at_ms",
        params![name, at_ms],
    )?;
    Ok(())
}
