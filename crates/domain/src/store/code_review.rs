//! Code review file coverage and line-anchored annotations ledger (`0020_code_review_ledger`).

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::code_review::{
    CodeReviewAnnotationInput, CodeReviewAnnotationRecord, CodeReviewCoverageSummary,
    CodeReviewFileRecord, CodeReviewStatus, HotspotCategory, HotspotScore,
    validate_confined_relative_path,
};

use super::{StoreError, WorkspaceStore, clamp_query_limit};

pub(super) const MIGRATION_0020_NAME: &str = "0020_code_review_ledger";
pub(super) const MIGRATION_0020_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS code_review_files (
    file_path TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'unreviewed'
        CHECK (status IN ('unreviewed', 'in_review', 'clean', 'flagged')),
    hotspot_score INTEGER NOT NULL DEFAULT 0
        CHECK (hotspot_score >= 0 AND hotspot_score <= 100),
    hotspot_categories_json TEXT NOT NULL DEFAULT '[]',
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_code_review_files_score
    ON code_review_files(hotspot_score DESC, file_path ASC);

CREATE INDEX IF NOT EXISTS idx_code_review_files_status
    ON code_review_files(status, hotspot_score DESC, file_path ASC);

CREATE TABLE IF NOT EXISTS code_review_annotations (
    id TEXT PRIMARY KEY,
    file_path TEXT NOT NULL,
    line_start INTEGER NOT NULL CHECK (line_start >= 1),
    line_end INTEGER NOT NULL CHECK (line_end >= line_start),
    severity TEXT NOT NULL DEFAULT 'medium',
    category TEXT NOT NULL DEFAULT 'general',
    body TEXT NOT NULL,
    linked_finding_id TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_code_review_annotations_file
    ON code_review_annotations(file_path, line_start ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_code_review_annotations_finding
    ON code_review_annotations(linked_finding_id);

CREATE TRIGGER IF NOT EXISTS trg_findings_after_delete_unlink_annotations
AFTER DELETE ON findings
BEGIN
    UPDATE code_review_annotations
    SET linked_finding_id = NULL
    WHERE linked_finding_id = OLD.id;
END;
"#;

static CODE_REVIEW_ANNOTATION_SEQ: AtomicU64 = AtomicU64::new(1);

/// Maximum UTF-8 byte length accepted for a code review annotation body (16 KiB, CWE-400).
pub const MAX_CODE_REVIEW_ANNOTATION_BODY_BYTES: usize = 16 * 1024;
/// Maximum UTF-8 byte length accepted for a code review annotation category (128 B, CWE-400).
pub const MAX_CODE_REVIEW_ANNOTATION_CATEGORY_BYTES: usize = 128;

impl WorkspaceStore {
    /// Insert or update a file coverage entry in `code_review_files`.
    pub fn upsert_code_review_file(&self, record: &CodeReviewFileRecord) -> Result<(), StoreError> {
        let normalized_path = validate_code_review_file_path(&record.file_path)?;
        if record.hotspot_score > 100 {
            return Err(StoreError::InvalidInput(format!(
                "hotspot_score {} exceeds maximum 100",
                record.hotspot_score
            )));
        }
        let categories_json = serde_json::to_string(&record.hotspot_categories)?;
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO code_review_files
                (file_path, status, hotspot_score, hotspot_categories_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(file_path) DO UPDATE SET
                status = excluded.status,
                hotspot_score = excluded.hotspot_score,
                hotspot_categories_json = excluded.hotspot_categories_json,
                updated_at_ms = excluded.updated_at_ms",
            params![
                normalized_path,
                record.status.as_str(),
                i64::from(record.hotspot_score),
                categories_json,
                record.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    /// Update the coverage status of a single repository file (inserting it with score 0 if new).
    pub fn set_code_review_file_status(
        &self,
        file_path: &str,
        status: CodeReviewStatus,
        updated_at_ms: i64,
    ) -> Result<CodeReviewFileRecord, StoreError> {
        let normalized_path = validate_code_review_file_path(file_path)?;
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO code_review_files
                (file_path, status, hotspot_score, hotspot_categories_json, updated_at_ms)
             VALUES (?1, ?2, 0, '[]', ?3)
             ON CONFLICT(file_path) DO UPDATE SET
                status = excluded.status,
                updated_at_ms = excluded.updated_at_ms",
            params![normalized_path, status.as_str(), updated_at_ms],
        )?;
        let row = tx.query_row(
            "SELECT file_path, status, hotspot_score, hotspot_categories_json, updated_at_ms
             FROM code_review_files
             WHERE file_path = ?1",
            params![normalized_path],
            map_code_review_file_row,
        )?;
        tx.commit()?;
        parse_code_review_file_row(row)
    }

    /// Bulk-upsert ranked [`HotspotScore`] entries into `code_review_files`.
    ///
    /// New files start as [`CodeReviewStatus::Unreviewed`]; existing files keep their
    /// reviewer-assigned status while refreshing `hotspot_score` and `hotspot_categories`.
    pub fn ingest_code_review_hotspots(
        &self,
        scores: &[HotspotScore],
        updated_at_ms: i64,
    ) -> Result<usize, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut upserted = 0_usize;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO code_review_files
                    (file_path, status, hotspot_score, hotspot_categories_json, updated_at_ms)
                 VALUES (?1, 'unreviewed', ?2, ?3, ?4)
                 ON CONFLICT(file_path) DO UPDATE SET
                    hotspot_score = excluded.hotspot_score,
                    hotspot_categories_json = excluded.hotspot_categories_json,
                    updated_at_ms = excluded.updated_at_ms",
            )?;
            for item in scores {
                let normalized_path = validate_code_review_file_path(&item.file_path)?;
                let clamped_score = item.score.min(100);
                let categories_json = serde_json::to_string(&item.categories)?;
                stmt.execute(params![
                    normalized_path,
                    i64::from(clamped_score),
                    categories_json,
                    updated_at_ms,
                ])?;
                upserted = upserted.saturating_add(1);
            }
        }
        tx.commit()?;
        Ok(upserted)
    }

    /// Fetch a single file coverage record by repository-relative path.
    pub fn get_code_review_file(
        &self,
        file_path: &str,
    ) -> Result<Option<CodeReviewFileRecord>, StoreError> {
        let trimmed = file_path.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let raw = conn
            .query_row(
                "SELECT file_path, status, hotspot_score, hotspot_categories_json, updated_at_ms
                 FROM code_review_files
                 WHERE file_path = ?1",
                params![trimmed],
                map_code_review_file_row,
            )
            .optional()?;
        raw.map(parse_code_review_file_row).transpose()
    }

    /// List code review file coverage records ordered deterministically by
    /// `hotspot_score DESC`, status priority (`flagged` > `in_review` > `unreviewed` > `clean`),
    /// and `file_path ASC`.
    pub fn list_code_review_files(
        &self,
        status_filter: Option<CodeReviewStatus>,
        limit: usize,
    ) -> Result<Vec<CodeReviewFileRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lim = clamp_query_limit(limit);
        let raw_rows = match status_filter {
            Some(status) => {
                let mut stmt = conn.prepare(
                    "SELECT file_path, status, hotspot_score, hotspot_categories_json, updated_at_ms
                     FROM code_review_files
                     WHERE status = ?1
                     ORDER BY hotspot_score DESC, file_path ASC
                     LIMIT ?2",
                )?;
                stmt.query_map(params![status.as_str(), lim], map_code_review_file_row)?
                    .collect::<Result<Vec<_>, _>>()?
            }
            None => {
                let mut stmt = conn.prepare(
                    "SELECT file_path, status, hotspot_score, hotspot_categories_json, updated_at_ms
                     FROM code_review_files
                     ORDER BY hotspot_score DESC,
                        CASE status
                            WHEN 'flagged' THEN 0
                            WHEN 'in_review' THEN 1
                            WHEN 'unreviewed' THEN 2
                            WHEN 'clean' THEN 3
                            ELSE 4
                        END ASC,
                        file_path ASC
                     LIMIT ?1",
                )?;
                stmt.query_map(params![lim], map_code_review_file_row)?
                    .collect::<Result<Vec<_>, _>>()?
            }
        };
        raw_rows
            .into_iter()
            .map(parse_code_review_file_row)
            .collect()
    }

    /// Delete a file coverage record from `code_review_files`.
    pub fn delete_code_review_file(&self, file_path: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = conn.execute(
            "DELETE FROM code_review_files WHERE file_path = ?1",
            params![file_path.trim()],
        )?;
        Ok(changed > 0)
    }

    /// Create or update a line-anchored code review annotation.
    ///
    /// If `input.id` is `None` or blank, a deterministic unique ID is generated.
    /// If `linked_finding_id` is supplied, the referenced finding must exist in `findings`.
    pub fn add_code_review_annotation(
        &self,
        input: &CodeReviewAnnotationInput,
        timestamp_ms: i64,
    ) -> Result<CodeReviewAnnotationRecord, StoreError> {
        let file_path = validate_code_review_file_path(&input.file_path)?;
        if input.line_start == 0 {
            return Err(StoreError::InvalidInput(
                "line_start must be >= 1".to_string(),
            ));
        }
        if input.line_end < input.line_start {
            return Err(StoreError::InvalidInput(format!(
                "line_end ({}) must be >= line_start ({})",
                input.line_end, input.line_start
            )));
        }
        let body = validate_annotation_body(&input.body)?;
        let severity = normalize_annotation_severity(&input.severity)?;
        let category = validate_annotation_category(&input.category)?;
        let id = match input.id.as_deref().map(str::trim) {
            Some(existing) if !existing.is_empty() => existing.to_string(),
            _ => {
                let seq = CODE_REVIEW_ANNOTATION_SEQ.fetch_add(1, Ordering::Relaxed);
                format!("cra-{timestamp_ms}-{seq}")
            }
        };
        let linked_finding_id = input
            .linked_finding_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(ref fid) = linked_finding_id {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM findings WHERE id = ?1",
                    params![fid],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(StoreError::FindingNotFound(fid.clone()));
            }
        }

        tx.execute(
            "INSERT INTO code_review_annotations
                (id, file_path, line_start, line_end, severity, category, body, linked_finding_id, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
             ON CONFLICT(id) DO UPDATE SET
                file_path = excluded.file_path,
                line_start = excluded.line_start,
                line_end = excluded.line_end,
                severity = excluded.severity,
                category = excluded.category,
                body = excluded.body,
                linked_finding_id = excluded.linked_finding_id,
                updated_at_ms = excluded.updated_at_ms",
            params![
                id,
                file_path,
                i64::from(input.line_start),
                i64::from(input.line_end),
                severity,
                category,
                body,
                linked_finding_id,
                timestamp_ms,
            ],
        )?;

        let saved = tx.query_row(
            "SELECT id, file_path, line_start, line_end, severity, category, body, linked_finding_id, created_at_ms, updated_at_ms
             FROM code_review_annotations
             WHERE id = ?1",
            params![id],
            map_code_review_annotation_row,
        )?;
        tx.commit()?;
        Ok(saved)
    }

    /// Fetch a single code review annotation by ID.
    pub fn get_code_review_annotation(
        &self,
        id: &str,
    ) -> Result<Option<CodeReviewAnnotationRecord>, StoreError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let row = conn
            .query_row(
                "SELECT id, file_path, line_start, line_end, severity, category, body, linked_finding_id, created_at_ms, updated_at_ms
                 FROM code_review_annotations
                 WHERE id = ?1",
                params![trimmed],
                map_code_review_annotation_row,
            )
            .optional()?;
        Ok(row)
    }

    /// List line-anchored code review annotations, optionally filtered to a single file.
    pub fn list_code_review_annotations(
        &self,
        file_path: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CodeReviewAnnotationRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lim = clamp_query_limit(limit);
        match file_path.map(str::trim).filter(|s| !s.is_empty()) {
            Some(path) => {
                let mut stmt = conn.prepare(
                    "SELECT id, file_path, line_start, line_end, severity, category, body, linked_finding_id, created_at_ms, updated_at_ms
                     FROM code_review_annotations
                     WHERE file_path = ?1
                     ORDER BY line_start ASC, line_end ASC, created_at_ms ASC, id ASC
                     LIMIT ?2",
                )?;
                let rows = stmt
                    .query_map(params![path, lim], map_code_review_annotation_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            }
            None => {
                let mut stmt = conn.prepare(
                    "SELECT id, file_path, line_start, line_end, severity, category, body, linked_finding_id, created_at_ms, updated_at_ms
                     FROM code_review_annotations
                     ORDER BY file_path ASC, line_start ASC, line_end ASC, id ASC
                     LIMIT ?1",
                )?;
                let rows = stmt
                    .query_map(params![lim], map_code_review_annotation_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            }
        }
    }

    /// Delete a line-anchored code review annotation by ID.
    pub fn delete_code_review_annotation(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = conn.execute(
            "DELETE FROM code_review_annotations WHERE id = ?1",
            params![id.trim()],
        )?;
        Ok(changed > 0)
    }

    /// Compute aggregate file coverage and annotation counts across the code review ledger.
    pub fn code_review_coverage_summary(&self) -> Result<CodeReviewCoverageSummary, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (total_files, unreviewed, in_review, clean, flagged, highest_score) = conn.query_row(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN status = 'unreviewed' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'in_review' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'clean' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'flagged' THEN 1 ELSE 0 END), 0),
                COALESCE(MAX(hotspot_score), 0)
             FROM code_review_files",
            [],
            |row| {
                Ok((
                    usize::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    usize::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                    usize::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                    usize::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                    usize::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    u8::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                ))
            },
        )?;
        let total_annotations: usize =
            conn.query_row("SELECT COUNT(*) FROM code_review_annotations", [], |row| {
                Ok(usize::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
            })?;
        Ok(CodeReviewCoverageSummary {
            total_files,
            unreviewed,
            in_review,
            clean,
            flagged,
            total_annotations,
            highest_hotspot_score: highest_score,
        })
    }
}

type RawCodeReviewFileRow = (String, String, i64, String, i64);

fn map_code_review_file_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawCodeReviewFileRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
    ))
}

fn parse_code_review_file_row(
    raw: RawCodeReviewFileRow,
) -> Result<CodeReviewFileRecord, StoreError> {
    let (file_path, status_raw, score_raw, categories_json, updated_at_ms) = raw;
    let status = CodeReviewStatus::parse(&status_raw)
        .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
    let hotspot_score = u8::try_from(score_raw.clamp(0, 100)).unwrap_or(0);
    let hotspot_categories: Vec<HotspotCategory> = serde_json::from_str(&categories_json)?;
    Ok(CodeReviewFileRecord {
        file_path,
        status,
        hotspot_score,
        hotspot_categories,
        updated_at_ms,
    })
}

fn map_code_review_annotation_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<CodeReviewAnnotationRecord> {
    let line_start = u32::try_from(row.get::<_, i64>(2)?).unwrap_or(1).max(1);
    let line_end = u32::try_from(row.get::<_, i64>(3)?)
        .unwrap_or(line_start)
        .max(line_start);
    Ok(CodeReviewAnnotationRecord {
        id: row.get(0)?,
        file_path: row.get(1)?,
        line_start,
        line_end,
        severity: row.get(4)?,
        category: row.get(5)?,
        body: row.get(6)?,
        linked_finding_id: row.get(7)?,
        created_at_ms: row.get(8)?,
        updated_at_ms: row.get(9)?,
    })
}

fn validate_code_review_file_path(raw: &str) -> Result<String, StoreError> {
    let trimmed = raw.trim();
    validate_confined_relative_path(Path::new(trimmed))
        .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
    Ok(trimmed.to_string())
}

fn normalize_annotation_severity(raw: &str) -> Result<String, StoreError> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "critical" | "high" | "medium" | "low" | "info" => Ok(norm),
        "" => Ok("medium".to_string()),
        _ => Err(StoreError::InvalidInput(format!(
            "invalid annotation severity '{raw}': expected critical, high, medium, low, or info"
        ))),
    }
}

fn validate_annotation_body(raw: &str) -> Result<&str, StoreError> {
    if raw.len() > MAX_CODE_REVIEW_ANNOTATION_BODY_BYTES {
        return Err(StoreError::InvalidInput(format!(
            "annotation body exceeds maximum length of {MAX_CODE_REVIEW_ANNOTATION_BODY_BYTES} bytes"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidInput(
            "annotation body must not be empty".to_string(),
        ));
    }
    Ok(trimmed)
}

fn validate_annotation_category(raw: &str) -> Result<String, StoreError> {
    if raw.len() > MAX_CODE_REVIEW_ANNOTATION_CATEGORY_BYTES {
        return Err(StoreError::InvalidInput(format!(
            "annotation category exceeds maximum length of {MAX_CODE_REVIEW_ANNOTATION_CATEGORY_BYTES} bytes"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(StoreError::InvalidInput(
            "annotation category must not contain control characters".to_string(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidInput(
            "annotation category must not be empty".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}
