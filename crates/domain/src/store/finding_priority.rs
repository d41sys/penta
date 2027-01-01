//! Stored CVSS v4.0 base vectors per finding and the on-demand KEV and EPSS catalogs
//! (`0029_finding_priority`).
//!
//! A finding stores only its base vector; score and severity are computed on read. The catalogs
//! keep the time they were fetched so a reader can tell a stale one from a fresh one.

use super::identity::{adopt_by_fingerprint, same_finding};
use super::tries::{TryActor, finding_stand, follow_finding};
use super::verdicts::{self, MachineEffect, MachineResult, State, VerdictEffect, VerdictSource};
use super::{is_dismissed_by_gate, write_triage};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::cti::{EpssEntry, KevEntry};
use crate::export::validate_cvss4_vector;

use super::issues::FindingLane;
use super::{
    FindingEvidenceRecord, FindingRecord, FindingTriageRecord, PocReplayRecord, StoreError,
    WorkspaceStore, known_by_fingerprint,
};

pub(super) const MIGRATION_0029_NAME: &str = "0029_finding_priority";
pub(super) const MIGRATION_0029_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS finding_cvss4 (
    finding_id TEXT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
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

/// Everything the proof gate records for one finding, written together.
#[derive(Debug)]
pub struct ProvenFinding<'a> {
    pub finding: &'a FindingRecord,
    /// The CVSS v4.0 vector the finding's severity was computed from; `None` when a person
    /// set the severity, and for a finding that keeps what it has.
    pub cvss4_vector: Option<&'a str>,
    pub lane: FindingLane,
    pub triage: &'a FindingTriageRecord,
    pub evidence: &'a [FindingEvidenceRecord],
    pub replay: Option<&'a PocReplayRecord>,
    /// The check a retest of this finding runs, saved with it or not at all.
    pub retest_check: Option<&'a str>,
}

/// Where [`WorkspaceStore::record_proven_finding`] put a proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenWrite {
    /// The finding given, or the judged one with its fingerprint.
    pub finding_id: String,
    pub effect: MachineEffect,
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

    /// Take away the stored CVSS vector of a finding.
    ///
    /// # Errors
    /// When the write fails.
    pub fn clear_finding_cvss4_vector(&self, finding_id: &str) -> Result<(), StoreError> {
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .execute(
                "DELETE FROM finding_cvss4 WHERE finding_id = ?1",
                params![finding_id],
            )?;
        Ok(())
    }

    /// Write a gated finding and everything that belongs to it in one transaction: the finding,
    /// its CVSS vector, lane, triage row, evidence bindings and the PoC replay row. Either all of
    /// it is stored or none of it is.
    ///
    /// A finding a person judged keeps its row, vector, lane and triage: it only takes the
    /// evidence, the replay and the retest check, and the result is noted on it. So does a
    /// verified proof under a new id whose fingerprint is that of a judged finding with no PoC
    /// or the same one.
    ///
    /// # Errors
    /// For an invalid vector or a failed write.
    pub fn record_proven_finding(&self, p: &ProvenFinding<'_>) -> Result<ProvenWrite, StoreError> {
        self.write_proof(p, false)
    }

    /// [`Self::record_proven_finding`] for a proof that was asked for under an id the asker
    /// chose, which another proof may have taken while this one ran.
    ///
    /// # Errors
    /// [`StoreError::FindingHeld`], with nothing written, when the finding given is stored, was
    /// not just dismissed by the gate, and either the proof failed, it is another bug's, or the
    /// proof verifies nothing and the finding is past being a candidate. Else when the write
    /// fails.
    pub fn record_gated_finding(&self, p: &ProvenFinding<'_>) -> Result<ProvenWrite, StoreError> {
        self.write_proof(p, true)
    }

    fn write_proof(&self, p: &ProvenFinding<'_>, gated: bool) -> Result<ProvenWrite, StoreError> {
        let assessed = p
            .cvss4_vector
            .map(validate_cvss4_vector)
            .transpose()
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        let f = p.finding;
        let t = p.triage;
        // A proof that did not hold says nothing for or against a person's verdict.
        let result = match f.status.as_str() {
            "verified" => Some(MachineResult::Shown),
            "dismissed" => None,
            _ => Some(MachineResult::Found),
        };
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Decided here, where no other process writes in between: a proof may have been
        // running while another finished.
        if gated
            && !is_dismissed_by_gate(&tx, &f.id)?
            && let Some((stored, past_candidate)) = tx
                .query_row(
                    "SELECT COALESCE(t.fingerprint, ''),
                            f.status <> 'candidate' OR f.lane <> 'candidate'
                                OR COALESCE(t.triage_status, 'pending') <> 'pending'
                     FROM findings f LEFT JOIN finding_triage t ON t.finding_id = f.id
                     WHERE f.id = ?1",
                    params![f.id],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)),
                )
                .optional()?
        {
            let same_bug = same_finding(&tx, &f.id, &stored, &t.fingerprint)?;
            let replaces = match f.status.as_str() {
                "verified" => same_bug,
                "dismissed" => false,
                _ => same_bug && !past_candidate,
            };
            if !replaces {
                return Err(StoreError::FindingHeld {
                    id: f.id.clone(),
                    same_bug,
                });
            }
        }
        let mut id = f.id.clone();
        if result == Some(MachineResult::Shown)
            && State::read(&tx, &id)?.is_none()
            && let Some(known) = known_by_fingerprint(&tx, &t.fingerprint)?
            && verdicts::is_judged(&tx, &known)?
            && same_proof(&tx, &known, f.poc_script.as_deref())?
        {
            // Only now is it one finding, to be kept under what the proof says of it.
            adopt_by_fingerprint(&tx, &t.fingerprint)?;
            id = known;
        }
        let note = &t.verification_note;
        let judged = verdicts::guard(
            &tx,
            &id,
            result,
            VerdictSource::Proof,
            note,
            t.updated_at_ms,
        )?;
        let before = finding_stand(&tx, &id)?;
        let state_before = State::read(&tx, &id)?;
        if judged.is_none() {
            tx.execute(
                "INSERT INTO findings
                    (id, title, severity, vuln_class, status, asset_id, traffic_id, summary, poc_script, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(id) DO UPDATE SET
                    title = excluded.title, severity = excluded.severity, status = excluded.status,
                    traffic_id = excluded.traffic_id, summary = excluded.summary,
                    poc_script = excluded.poc_script",
                params![
                    f.id, f.title, f.severity, f.vuln_class, f.status, f.asset_id, f.traffic_id,
                    f.summary, f.poc_script, f.created_at_ms
                ],
            )?;
            tx.execute(
                "UPDATE findings SET lane = ?2 WHERE id = ?1",
                params![f.id, p.lane.as_str()],
            )?;
            if let Some(assessed) = &assessed {
                tx.execute(
                    "INSERT INTO finding_cvss4 (finding_id, vector, updated_at_ms) VALUES (?1, ?2, ?3)
                     ON CONFLICT(finding_id) DO UPDATE SET
                        vector = excluded.vector, updated_at_ms = excluded.updated_at_ms",
                    params![f.id, assessed.vector, t.updated_at_ms],
                )?;
            }
            write_triage(&tx, t)?;
        }
        // What names the finding given follows it to the judged one.
        let own = |named: &str| {
            if named == f.id {
                id.clone()
            } else {
                named.to_string()
            }
        };
        for e in p.evidence {
            // A judged finding is proven again and again: an exchange is bound to it once.
            tx.execute(
                "INSERT INTO finding_evidence (finding_id, traffic_id, poe_level, note, created_at_ms)
                 SELECT ?1, ?2, ?3, ?4, ?5
                 WHERE NOT ?6 OR NOT EXISTS (SELECT 1 FROM finding_evidence
                                             WHERE finding_id = ?1 AND traffic_id = ?2)",
                params![
                    own(&e.finding_id),
                    e.traffic_id,
                    e.poe_level,
                    e.note,
                    e.created_at_ms,
                    judged.is_some()
                ],
            )?;
        }
        if let Some(r) = p.replay {
            tx.execute(
                "INSERT INTO poc_replays (finding_id, timestamp_ms, passed, exit_code, evidence_blob_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    own(&r.finding_id),
                    r.timestamp_ms,
                    i64::from(r.passed),
                    i64::from(r.exit_code),
                    r.evidence_blob_hash
                ],
            )?;
        }
        if let Some(spec) = p.retest_check {
            super::retest::put_retest_check(&tx, &id, spec, t.updated_at_ms)?;
        }
        if judged.is_none() {
            if result.is_none() {
                // A proof that did not hold is history even when nothing changed with it.
                verdicts::add_row(
                    &tx,
                    &id,
                    VerdictSource::Proof,
                    None,
                    VerdictEffect::Applied,
                    note,
                    t.updated_at_ms,
                )?;
            } else {
                verdicts::record_change(
                    &tx,
                    &id,
                    state_before.as_ref(),
                    result,
                    VerdictSource::Proof,
                    note,
                    t.updated_at_ms,
                )?;
            }
            follow_finding(&tx, &id, &TryActor::Proof, before)?;
        }
        tx.commit()?;
        drop(conn);
        if let Some(spec) = p.retest_check {
            self.record_retest_check(&id, spec)?;
        }
        Ok(ProvenWrite {
            finding_id: id,
            effect: judged.unwrap_or(MachineEffect::Unjudged),
        })
    }

    pub fn list_finding_cvss4_vectors(&self) -> Result<Vec<FindingCvss4Record>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        read_cvss4_vectors(&conn)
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

/// Whether a proof by `poc` can be of the finding `id`: the finding has no PoC of its own, or
/// that one. A fingerprint does not tell two flaws of one class on one endpoint apart.
fn same_proof(conn: &Connection, id: &str, poc: Option<&str>) -> Result<bool, StoreError> {
    let own: Option<String> = conn.query_row(
        "SELECT poc_script FROM findings WHERE id = ?1",
        [id],
        |row| row.get(0),
    )?;
    Ok(own.is_none_or(|own| poc == Some(own.as_str())))
}

pub(super) fn read_cvss4_vectors(conn: &Connection) -> Result<Vec<FindingCvss4Record>, StoreError> {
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
