//! Code review findings, the reviewer's decision on each and the files kept from a model
//! (`0027_review_findings`).
//!
//! A scan replaces the findings of its source for one folder: a finding that is no longer there
//! stays as `fixed`. Triage is keyed by the finding's fingerprint, not its row, so a decision
//! survives a rescan, an edit that moves the line and a reload.

use std::collections::{HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::review::{DismissReason, MAX_REVIEW_FINDINGS, ReviewFinding, Triage, TriageState};

use super::{StoreError, WorkspaceStore};

pub(super) const MIGRATION_0027_NAME: &str = "0027_review_findings";
pub(super) const MIGRATION_0027_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS review_findings (
    root TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    source_key TEXT NOT NULL,
    file TEXT NOT NULL,
    finding_json TEXT NOT NULL,
    fixed INTEGER NOT NULL DEFAULT 0 CHECK (fixed IN (0, 1)),
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    PRIMARY KEY (root, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_review_findings_source
    ON review_findings(root, source_key, fixed);

CREATE TABLE IF NOT EXISTS review_triage (
    root TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('open', 'confirmed', 'dismissed')),
    reason TEXT,
    note TEXT NOT NULL DEFAULT '',
    linked_finding_id TEXT,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (root, fingerprint)
);

CREATE TABLE IF NOT EXISTS review_excluded_files (
    root TEXT NOT NULL,
    file TEXT NOT NULL,
    PRIMARY KEY (root, file)
);
"#;

/// Longest triage note kept (UTF-8 bytes).
pub const MAX_REVIEW_NOTE_BYTES: usize = 16 * 1024;

impl WorkspaceStore {
    /// Stores `findings` as the current findings of `source_key` (`builtin`,
    /// `opengrep:<rule>`, `sarif:<tool>:<path>`) for the folder `root`, and marks the ones that
    /// source had before and no longer reports as fixed. A finding in a file the scan did not
    /// read, as `unread` says, stays as it was. Returns how many became fixed.
    pub fn save_review_scan(
        &self,
        root: &str,
        source_key: &str,
        findings: &[ReviewFinding],
        now_ms: i64,
        unread: &dyn Fn(&str) -> bool,
    ) -> Result<usize, StoreError> {
        if findings.len() > MAX_REVIEW_FINDINGS {
            return Err(StoreError::InvalidInput(format!(
                "{} findings; at most {MAX_REVIEW_FINDINGS} are kept",
                findings.len()
            )));
        }
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Every Opengrep rule's results were once kept as one source: a rule takes its own over.
        // The tool may write the folder of the rule file before the rule's id.
        if let Some(rule) = source_key.strip_prefix("opengrep:") {
            tx.execute(
                "UPDATE review_findings SET source_key = ?2
                 WHERE root = ?1 AND source_key = 'opengrep'
                   AND (json_extract(finding_json, '$.rule_id') = ?3
                        OR substr(json_extract(finding_json, '$.rule_id'), -length(?3) - 1)
                           = '.' || ?3)",
                params![root, source_key, rule],
            )?;
        }
        reopen_changed_groups(&tx, root, findings, now_ms, unread)?;
        let before: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT fingerprint, file FROM review_findings
                 WHERE root = ?1 AND source_key = ?2 AND fixed = 0",
            )?;
            stmt.query_map(params![root, source_key], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?
        };
        let now: HashSet<&str> = findings.iter().map(|f| f.fingerprint.as_str()).collect();
        let mut fixed = 0;
        {
            let mut fix = tx.prepare(
                "UPDATE review_findings SET fixed = 1 WHERE root = ?1 AND fingerprint = ?2",
            )?;
            for (fingerprint, file) in &before {
                if !now.contains(fingerprint.as_str()) && !unread(file) {
                    fixed += fix.execute(params![root, fingerprint])?;
                }
            }
            let mut upsert = tx.prepare(
                "INSERT INTO review_findings
                    (root, fingerprint, source_key, file, finding_json, fixed, first_seen_ms, last_seen_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?6)
                 ON CONFLICT(root, fingerprint) DO UPDATE SET
                    source_key = excluded.source_key,
                    file = excluded.file,
                    -- A file read in part says nothing of how many lines it has.
                    finding_json = CASE WHEN ?7 THEN json_set(
                        excluded.finding_json, '$.group',
                        json(json_extract(review_findings.finding_json, '$.group')))
                        ELSE excluded.finding_json END,
                    fixed = 0,
                    last_seen_ms = excluded.last_seen_ms",
            )?;
            for f in findings {
                let partial = f.group.is_some() && unread(&f.file);
                let json = if partial {
                    serde_json::to_string(&ReviewFinding {
                        group: None,
                        ..f.clone()
                    })?
                } else {
                    serde_json::to_string(f)?
                };
                upsert.execute(params![
                    root,
                    f.fingerprint,
                    source_key,
                    f.file,
                    json,
                    now_ms,
                    partial
                ])?;
            }
        }
        tx.commit()?;
        Ok(fixed)
    }

    /// The findings kept for `root`: the current ones, then the fixed ones if asked, as
    /// `(finding, fixed)`.
    pub fn list_review_findings(
        &self,
        root: &str,
        include_fixed: bool,
    ) -> Result<Vec<(ReviewFinding, bool)>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT finding_json, fixed FROM review_findings
             WHERE root = ?1 AND (fixed = 0 OR ?2 = 1)
             ORDER BY fixed ASC, file ASC, rowid ASC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![root, i64::from(include_fixed), MAX_REVIEW_FINDINGS as i64],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0)),
        )?;
        let mut out = Vec::new();
        for row in rows {
            let (json, fixed) = row?;
            if let Ok(f) = serde_json::from_str::<ReviewFinding>(&json) {
                out.push((f, fixed));
            }
        }
        Ok(out)
    }

    /// Keeps the reviewer's decision on one finding.
    pub fn set_review_triage(
        &self,
        root: &str,
        fingerprint: &str,
        triage: &Triage,
    ) -> Result<(), StoreError> {
        if triage.note.len() > MAX_REVIEW_NOTE_BYTES {
            return Err(StoreError::InvalidInput(format!(
                "note exceeds {MAX_REVIEW_NOTE_BYTES} bytes"
            )));
        }
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO review_triage
                (root, fingerprint, state, reason, note, linked_finding_id, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(root, fingerprint) DO UPDATE SET
                state = excluded.state,
                reason = excluded.reason,
                note = excluded.note,
                linked_finding_id = excluded.linked_finding_id,
                updated_at_ms = excluded.updated_at_ms",
            params![
                root,
                fingerprint,
                triage.state.as_str(),
                triage.reason.map(DismissReason::as_str),
                triage.note,
                triage.linked_finding_id,
                triage.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn get_review_triage(
        &self,
        root: &str,
        fingerprint: &str,
    ) -> Result<Option<Triage>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn
            .query_row(
                "SELECT state, reason, note, linked_finding_id, updated_at_ms
                 FROM review_triage WHERE root = ?1 AND fingerprint = ?2",
                params![root, fingerprint],
                triage_row,
            )
            .optional()?
            .flatten())
    }

    /// Every decision kept for `root`, by fingerprint.
    pub fn list_review_triage(&self, root: &str) -> Result<HashMap<String, Triage>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT fingerprint, state, reason, note, linked_finding_id, updated_at_ms
             FROM review_triage WHERE root = ?1",
        )?;
        let rows = stmt.query_map(params![root], |r| {
            let fp: String = r.get(0)?;
            let state: String = r.get(1)?;
            let reason: Option<String> = r.get(2)?;
            Ok((
                fp,
                state,
                reason,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = HashMap::new();
        for row in rows {
            let (fp, state, reason, note, linked, at) = row?;
            if let Some(state) = TriageState::parse(&state) {
                out.insert(
                    fp,
                    Triage {
                        state,
                        reason: reason.as_deref().and_then(DismissReason::parse),
                        note,
                        linked_finding_id: linked,
                        updated_at_ms: at,
                    },
                );
            }
        }
        Ok(out)
    }

    /// Marks a file as kept from any model (or clears the mark).
    pub fn set_review_file_excluded(
        &self,
        root: &str,
        file: &str,
        excluded: bool,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if excluded {
            conn.execute(
                "INSERT OR IGNORE INTO review_excluded_files (root, file) VALUES (?1, ?2)",
                params![root, file],
            )?;
        } else {
            conn.execute(
                "DELETE FROM review_excluded_files WHERE root = ?1 AND file = ?2",
                params![root, file],
            )?;
        }
        Ok(())
    }

    pub fn list_review_excluded_files(&self, root: &str) -> Result<Vec<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt =
            conn.prepare("SELECT file FROM review_excluded_files WHERE root = ?1 ORDER BY file")?;
        let rows = stmt.query_map(params![root], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

fn triage_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Option<Triage>> {
    let state: String = r.get(0)?;
    let reason: Option<String> = r.get(1)?;
    let Some(state) = TriageState::parse(&state) else {
        return Ok(None);
    };
    Ok(Some(Triage {
        state,
        reason: reason.as_deref().and_then(DismissReason::parse),
        note: r.get(2)?,
        linked_finding_id: r.get(3)?,
        updated_at_ms: r.get(4)?,
    }))
}

/// What is kept of one [`crate::review::LineGroup`].
#[derive(Default)]
struct KeptGroup {
    /// As the latest scan to see it counted it.
    size: usize,
    fingerprints: Vec<String>,
}

/// Opens again the dismissals on every line of a group whose number of lines is not what it was.
fn reopen_changed_groups(
    conn: &Connection,
    scope: &str,
    findings: &[ReviewFinding],
    now_ms: i64,
    unread: &dyn Fn(&str) -> bool,
) -> Result<(), StoreError> {
    // Decisions are the folder's; a reviewed range of it keeps findings of its own.
    let root = scope
        .rsplit_once('#')
        .filter(|(_, range)| range.contains(".."))
        .map_or(scope, |(root, _)| root);
    let mut kept: HashMap<String, KeptGroup> = HashMap::new();
    // Findings an older workspace kept, which counted nothing.
    let mut uncounted: HashSet<String> = HashSet::new();
    {
        let mut stmt = conn.prepare(
            "SELECT fingerprint, fixed, json_extract(finding_json, '$.group.key'),
                    json_extract(finding_json, '$.group.size')
             FROM review_findings
             WHERE root = ?1 OR (root >= ?1 || '#' AND root < ?1 || '$')
             ORDER BY last_seen_ms DESC, fixed",
        )?;
        let mut rows = stmt.query(params![root])?;
        while let Some(row) = rows.next()? {
            let fingerprint: String = row.get(0)?;
            match row.get::<_, Option<String>>(2)? {
                Some(key) => {
                    let group = kept.entry(key).or_default();
                    if group.fingerprints.is_empty() {
                        group.size = row.get::<_, i64>(3)?.try_into().unwrap_or_default();
                    }
                    group.fingerprints.push(fingerprint);
                }
                None if row.get::<_, i64>(1)? == 0 => {
                    uncounted.insert(fingerprint);
                }
                None => {}
            }
        }
    }
    let mut groups: HashMap<&str, Vec<&ReviewFinding>> = HashMap::new();
    for f in findings {
        if let Some(group) = &f.group
            && !group.next.is_empty()
            && !unread(&f.file)
        {
            groups.entry(&group.key).or_default().push(f);
        }
    }
    let mut open = conn.prepare(
        "UPDATE review_triage SET state = 'open', reason = NULL, updated_at_ms = ?3
         WHERE root = ?1 AND fingerprint = ?2 AND state = 'dismissed'",
    )?;
    for (key, found) in groups {
        let Some(group) = found.first().and_then(|f| f.group.as_ref()) else {
            continue;
        };
        let mut lines: HashSet<&str> = found.iter().map(|f| f.fingerprint.as_str()).collect();
        lines.insert(&group.next);
        let before = match kept.get(key) {
            Some(kept) => {
                lines.extend(kept.fingerprints.iter().map(String::as_str));
                kept.size
            }
            None => lines.iter().filter(|fp| uncounted.contains(**fp)).count(),
        };
        if before != 0 && before != group.size {
            for fingerprint in lines {
                open.execute(params![root, fingerprint, now_ms])?;
            }
        }
    }
    Ok(())
}
