//! Keyword search over what earlier agent runs left in the workspace: findings, the notes on
//! their evidence, and the replies of past model turns.

use rusqlite::{Row, params};

use super::{StoreError, WorkspaceStore, clamp_query_limit, search_terms};

/// How many of the newest turns a search reads. A turn is stored after the whole request it
/// answered, so each one read costs the size of that request.
pub const RUN_HISTORY_TURN_WINDOW: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunHistoryKind {
    Finding,
    /// A note on a finding's evidence.
    Note,
    /// What the model said in a turn.
    Reply,
}

impl RunHistoryKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Finding => "finding",
            Self::Note => "note",
            Self::Reply => "reply",
        }
    }
}

/// One record that holds every keyword, with its text as it may be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunHistoryHit {
    pub kind: RunHistoryKind,
    /// The finding's id, or the row id of a note or a turn.
    pub id: String,
    /// The finding a note belongs to or the session of a reply; a finding's own id.
    pub parent: String,
    pub timestamp_ms: i64,
    pub text: String,
}

/// The turns a search leaves out: those of `session_id` from `from_ms` on.
#[derive(Debug, Clone, Copy)]
pub struct HiddenTurns<'a> {
    pub session_id: &'a str,
    pub from_ms: i64,
}

impl WorkspaceStore {
    /// The findings, evidence notes and replies that hold every word of `query`, in any case.
    /// The newest of each kind come first, then the second newest of each, and so on, so that
    /// many of one kind do not push out the others. Only the newest [`RUN_HISTORY_TURN_WINDOW`]
    /// turns are read.
    ///
    /// `shown` masks what the reader must not see. A record is a hit only when what is left
    /// still holds every word; otherwise a search could confirm a masked secret piece by piece.
    /// It runs while the store is locked, so it must not use the store.
    pub fn search_run_history(
        &self,
        query: &str,
        hidden: HiddenTurns<'_>,
        limit: usize,
        shown: impl Fn(&str) -> String,
    ) -> Result<Vec<RunHistoryHit>, StoreError> {
        let terms: Vec<String> = search_terms(query)
            .iter()
            .map(|t| t.trim_matches(['"', '\'', '(', ')', '*']).to_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        let limit = usize::try_from(clamp_query_limit(limit)).unwrap_or(0);
        if terms.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let holds_all = |text: &str| {
            let lower = text.to_lowercase();
            terms.iter().all(|term| lower.contains(term))
        };
        let search = |kind: RunHistoryKind, sql: &str, args: &[&dyn rusqlite::ToSql]| {
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map(args, |row: &Row<'_>| {
                Ok(RunHistoryHit {
                    kind,
                    id: row.get(0)?,
                    parent: row.get(1)?,
                    timestamp_ms: row.get(2)?,
                    text: row.get(3)?,
                })
            })?;
            let mut hits = Vec::new();
            for hit in rows {
                let mut hit = hit?;
                if !holds_all(&hit.text) {
                    continue;
                }
                hit.text = shown(&hit.text);
                if holds_all(&hit.text) {
                    hits.push(hit);
                    if hits.len() == limit {
                        break;
                    }
                }
            }
            Ok::<_, StoreError>(hits)
        };
        let window = i64::try_from(RUN_HISTORY_TURN_WINDOW).unwrap_or(i64::MAX);
        let kinds = [
            search(
                RunHistoryKind::Finding,
                "SELECT f.id, f.id, MAX(f.created_at_ms, COALESCE(t.updated_at_ms, 0)) AS at,
                        f.title || ' [' || f.vuln_class || ', ' || f.severity || ', ' || f.status
                        || ', ' || f.lane || '] ' || COALESCE(t.verification_note, '')
                        || ' ' || f.summary
                 FROM findings f LEFT JOIN finding_triage t ON t.finding_id = f.id
                 ORDER BY at DESC, f.id",
                params![],
            )?,
            search(
                RunHistoryKind::Note,
                "SELECT CAST(id AS TEXT), finding_id, created_at_ms, note
                 FROM finding_evidence WHERE note != '' ORDER BY id DESC",
                params![],
            )?,
            search(
                RunHistoryKind::Reply,
                "SELECT CAST(id AS TEXT), session_id, timestamp_ms,
                        CASE WHEN json_valid(response_json)
                             THEN COALESCE(json_extract(response_json, '$.content'), '')
                             ELSE '' END
                 FROM llm_sessions
                 WHERE NOT (session_id = ?1 AND timestamp_ms >= ?2)
                 ORDER BY id DESC LIMIT ?3",
                params![hidden.session_id, hidden.from_ms, window],
            )?,
        ];
        let mut ranked: Vec<(usize, RunHistoryHit)> = kinds
            .into_iter()
            .flat_map(|hits| hits.into_iter().enumerate())
            .collect();
        ranked.sort_by_key(|(rank, _)| *rank);
        ranked.truncate(limit);
        Ok(ranked.into_iter().map(|(_, hit)| hit).collect())
    }
}
