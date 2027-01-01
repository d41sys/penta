//! What a person said of a finding stays. The finding's stored state is the verdict in force;
//! this is where its writers keep that rule, and where the history of verdicts is kept.
//!
//! Every write of a finding's status, lane or triage state goes through here: a machine asks
//! [`guard`] first and records what it changed with [`record_change`]; a person's act is written
//! by [`apply`] and recorded with [`person_row`].

use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::tries::{TryActor, end_fixed_finding, finding_stand, follow_finding};
use super::{FindingLane, RESOLVED_FINDING_STATUSES, StoreError, WorkspaceStore, current_epoch_ms};
use crate::export::utc_minute;

pub(super) const MIGRATION_0037_NAME: &str = "0037_finding_verdicts";
/// Old data: only a person can have rejected, accepted or called a finding a duplicate, and
/// only a person or a retest run can have fixed one. A person's row is seeded for what a person
/// said; the proof gate's own dismissal is not one.
pub(super) const MIGRATION_0037_SQL: &str = r#"
CREATE TABLE finding_verdicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    given_by TEXT NOT NULL
        CHECK (given_by IN ('person', 'retest', 'proof', 'scan', 'import', 'agent')),
    result TEXT CHECK (result IN ('shown', 'found', 'gone')),
    effect TEXT NOT NULL CHECK (effect IN ('applied', 'agrees', 'disagrees')),
    status TEXT NOT NULL,
    lane TEXT NOT NULL CHECK (lane IN ('candidate', 'exploited', 'refuted')),
    triage_status TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    at_ms INTEGER NOT NULL
);
CREATE INDEX idx_finding_verdicts_finding ON finding_verdicts(finding_id, id);
INSERT INTO finding_verdicts
    (finding_id, given_by, effect, status, lane, triage_status, note, at_ms)
SELECT f.id, 'person', 'applied', f.status, f.lane, COALESCE(t.triage_status, 'pending'),
       'Set before verdicts were recorded',
       COALESCE(t.updated_at_ms, f.closed_at_ms, f.created_at_ms)
FROM findings f LEFT JOIN finding_triage t ON t.finding_id = f.id
WHERE f.status IN ('false_positive', 'accepted_risk', 'duplicate', 'ignored', 'wont_fix')
   OR t.triage_status IN ('false_positive', 'accepted_risk', 'duplicate', 'ignored', 'wont_fix')
   OR (f.lane = 'refuted'
       AND NOT (f.status = 'dismissed' AND COALESCE(t.triage_status, 'pending') = 'pending'))
   OR (t.triage_status = 'fixed'
       AND (COALESCE((SELECT r.given_by FROM finding_retests r
                      WHERE r.finding_id = f.id AND r.verdict IN ('fixed', 'still_vulnerable')
                      ORDER BY r.timestamp_ms DESC, r.id DESC LIMIT 1), '') = 'person'
            OR NOT EXISTS (SELECT 1 FROM finding_retests r
                           WHERE r.finding_id = f.id AND r.verdict = 'fixed')));
"#;

pub(super) const MIGRATION_0038_NAME: &str = "0038_retest_applied";
/// 0 for a retest run whose result was not applied to a finding a person had judged.
pub(super) const MIGRATION_0038_SQL: &str =
    "ALTER TABLE finding_retests ADD COLUMN applied INTEGER NOT NULL DEFAULT 1;";

/// Who gave a verdict. Everything but a person is a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictSource {
    Person,
    /// A retest run.
    Retest,
    /// The proof gate.
    Proof,
    Scan,
    Import,
    Agent,
}

impl VerdictSource {
    const ALL: [Self; 6] = [
        Self::Person,
        Self::Retest,
        Self::Proof,
        Self::Scan,
        Self::Import,
        Self::Agent,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Retest => "retest",
            Self::Proof => "proof",
            Self::Scan => "scan",
            Self::Import => "import",
            Self::Agent => "agent",
        }
    }

    pub(super) const fn actor(self) -> TryActor {
        match self {
            Self::Person => TryActor::Person,
            Self::Retest => TryActor::Retest,
            Self::Proof => TryActor::Proof,
            Self::Scan => TryActor::Scanner,
            Self::Import => TryActor::Import,
            Self::Agent => TryActor::Agent,
        }
    }
}

/// What a machine result says of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineResult {
    /// Proven: it can be done.
    Shown,
    /// Seen again, not proven.
    Found,
    /// No longer there.
    Gone,
}

impl MachineResult {
    const ALL: [Self; 3] = [Self::Shown, Self::Found, Self::Gone];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shown => "shown",
            Self::Found => "found",
            Self::Gone => "gone",
        }
    }
}

/// What a verdict row did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictEffect {
    /// It set the finding's state.
    Applied,
    /// It came to a judged finding and says the same.
    Agrees,
    /// It came to a judged finding and says otherwise; nothing changed.
    Disagrees,
}

impl VerdictEffect {
    const ALL: [Self; 3] = [Self::Applied, Self::Agrees, Self::Disagrees];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Agrees => "agrees",
            Self::Disagrees => "disagrees",
        }
    }
}

/// What became of a machine result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineEffect {
    /// Nobody judged the finding: the result applies as it always did.
    Unjudged,
    /// A person judged it, and the result says nothing about that.
    Silent,
    Agrees,
    Disagrees,
}

/// A person's answer to a result that disagrees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictAnswer {
    KeepMine,
    UseNew,
}

/// One row of a finding's verdict history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingVerdict {
    pub id: i64,
    pub finding_id: String,
    pub given_by: VerdictSource,
    /// The machine's result; of a person's row, the kind "Keep mine" answered.
    pub result: Option<MachineResult>,
    pub effect: VerdictEffect,
    /// The finding's state after this row.
    pub status: String,
    pub lane: FindingLane,
    pub triage_status: String,
    pub note: String,
    pub at_ms: i64,
}

/// Where a finding with a verdict history stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictStanding {
    /// Who gave the state in force, and when.
    pub given_by: VerdictSource,
    pub at_ms: i64,
    /// A person decided it, so no machine changes it.
    pub judged: bool,
    /// The newer result that disagrees, when nobody has answered it: the one "Use new result"
    /// would apply, which is the newest proof among the open ones, else the newest.
    pub disagrees: Option<FindingVerdict>,
}

/// What a finding stores of its verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct State {
    pub(super) status: String,
    pub(super) lane: FindingLane,
    pub(super) triage: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Duplicate,
    Fixed,
    Rejected,
    Accepted,
    Real,
    Other,
}

impl State {
    pub(super) fn read(conn: &Connection, id: &str) -> Result<Option<Self>, StoreError> {
        conn.prepare_cached(
            "SELECT f.status, f.lane, COALESCE(t.triage_status, 'pending')
             FROM findings f LEFT JOIN finding_triage t ON t.finding_id = f.id WHERE f.id = ?1",
        )?
        .query_row([id], |row| {
            Ok((row.get(0)?, row.get::<_, String>(1)?, row.get(2)?))
        })
        .optional()?
        .map(|(status, lane, triage)| {
            Ok(Self {
                status,
                lane: FindingLane::parse(&lane)?,
                triage,
            })
        })
        .transpose()
    }

    fn says(&self, words: &[&str]) -> bool {
        [&self.status, &self.triage]
            .iter()
            .any(|said| words.iter().any(|w| said.trim().eq_ignore_ascii_case(w)))
    }

    fn class(&self) -> Class {
        if self.says(&["duplicate"]) {
            Class::Duplicate
        } else if self.says(&["fixed"]) {
            Class::Fixed
        } else if self.says(&["false_positive"]) || self.lane == FindingLane::Refuted {
            Class::Rejected
        } else if self.says(&["accepted_risk", "ignored", "wont_fix", "closed", "resolved"]) {
            Class::Accepted
        } else if self.says(&["confirmed", "verified"]) || self.lane == FindingLane::Exploited {
            Class::Real
        } else {
            Class::Other
        }
    }

    fn resolved_status(&self) -> bool {
        RESOLVED_FINDING_STATUSES.contains(&self.status.trim().to_ascii_lowercase().as_str())
    }

    /// The state that hands a finding back to the machine.
    fn is_the_machines(&self) -> bool {
        self.lane == FindingLane::Candidate
            && self.triage == "pending"
            && !self.resolved_status()
            // Not a status the store calls resolved, yet only a person says it.
            && !self.says(&["wont_fix"])
    }

    /// Whether this state closes the finding, as the store's triggers decide it.
    fn closes(&self) -> bool {
        self.resolved_status()
            || matches!(
                self.triage.as_str(),
                "fixed" | "false_positive" | "duplicate"
            )
    }

    fn new(status: &str, lane: FindingLane, triage: &str) -> Self {
        Self {
            status: status.to_string(),
            lane,
            triage: triage.to_string(),
        }
    }

    /// The one coherent state a person means by putting a finding in `lane`.
    fn moved_to(&self, lane: FindingLane) -> Self {
        let settled = matches!(
            self.class(),
            Class::Fixed | Class::Duplicate | Class::Accepted
        );
        match lane {
            FindingLane::Exploited | FindingLane::Candidate if settled => Self {
                lane,
                ..self.clone()
            },
            FindingLane::Exploited => Self::new("verified", lane, "confirmed"),
            FindingLane::Candidate => Self::new("candidate", lane, "pending"),
            FindingLane::Refuted => {
                let triage = match self.triage.as_str() {
                    "confirmed" | "fixed" | "duplicate" => "pending",
                    other => other,
                };
                // The gate's own dismissal becomes the person's "not exploitable".
                let status = if self.status != "false_positive"
                    && (matches!(self.status.as_str(), "verified" | "dismissed")
                        || self.resolved_status())
                {
                    "candidate"
                } else {
                    &self.status
                };
                Self::new(status, lane, triage)
            }
        }
    }

    /// The one coherent state a person means by the triage state `triage`.
    pub(super) fn triaged(&self, triage: &str) -> Self {
        let reopened = |lane: FindingLane| {
            if !self.resolved_status() && self.status != "dismissed" {
                self.status.as_str()
            } else if lane == FindingLane::Exploited {
                "verified"
            } else {
                "candidate"
            }
        };
        match triage {
            "pending" => Self::new("candidate", FindingLane::Candidate, triage),
            "confirmed" => {
                let lane = if self.lane == FindingLane::Refuted {
                    FindingLane::Candidate
                } else {
                    self.lane
                };
                Self::new(reopened(lane), lane, triage)
            }
            "fixed" | "false_positive" | "duplicate" => Self::new(triage, self.lane, triage),
            _ => Self::new(reopened(self.lane), self.lane, triage),
        }
    }

    /// What "Use new result" makes of a finding in this state.
    fn showing(&self, result: MachineResult) -> Self {
        match result {
            MachineResult::Shown => Self::new("verified", FindingLane::Exploited, "confirmed"),
            MachineResult::Found => Self::new("candidate", FindingLane::Candidate, "pending"),
            MachineResult::Gone => Self::new("fixed", self.lane, "fixed"),
        }
    }
}

/// One word for people for a finding's status, triage state and lane.
#[must_use]
pub fn finding_verdict_label(status: &str, triage: &str, lane: FindingLane) -> &'static str {
    let said = |word: &str| {
        status.trim().eq_ignore_ascii_case(word) || triage.trim().eq_ignore_ascii_case(word)
    };
    if said("duplicate") {
        "Duplicate"
    } else if said("fixed") {
        "Fixed"
    } else if said("false_positive") {
        "False positive"
    } else if said("accepted_risk") {
        "Accepted risk"
    } else if said("ignored") {
        "Ignored"
    } else if said("wont_fix") {
        "Won't fix"
    } else if said("closed") || said("resolved") {
        "Closed"
    } else if lane == FindingLane::Refuted {
        // The proof gate's own dismissal; a person's move drops that status.
        if said("dismissed") {
            "Dismissed"
        } else {
            "Not exploitable"
        }
    } else if lane == FindingLane::Exploited {
        "Exploited"
    } else if said("confirmed") || said("verified") {
        "Confirmed"
    } else if said("dismissed") {
        "Dismissed"
    } else {
        "New"
    }
}

const COLUMNS: &str =
    "id, finding_id, given_by, result, effect, status, lane, triage_status, note, at_ms";

fn verdict_row(row: &Row<'_>) -> rusqlite::Result<FindingVerdict> {
    let unknown = |column: usize, text: String| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Text,
            format!("unknown verdict word '{text}'").into(),
        )
    };
    let given_by: String = row.get(2)?;
    let result: Option<String> = row.get(3)?;
    let effect: String = row.get(4)?;
    let lane: String = row.get(6)?;
    Ok(FindingVerdict {
        id: row.get(0)?,
        finding_id: row.get(1)?,
        given_by: VerdictSource::ALL
            .into_iter()
            .find(|s| s.as_str() == given_by)
            .ok_or_else(|| unknown(2, given_by))?,
        result: result
            .map(|text| {
                MachineResult::ALL
                    .into_iter()
                    .find(|r| r.as_str() == text)
                    .ok_or_else(|| unknown(3, text))
            })
            .transpose()?,
        effect: VerdictEffect::ALL
            .into_iter()
            .find(|e| e.as_str() == effect)
            .ok_or_else(|| unknown(4, effect))?,
        status: row.get(5)?,
        lane: FindingLane::parse(&lane).map_err(|_| unknown(6, lane))?,
        triage_status: row.get(7)?,
        note: row.get(8)?,
        at_ms: row.get(9)?,
    })
}

/// The person's last row on the finding `id`, when it left the finding judged.
fn judgement(conn: &Connection, id: &str) -> Result<Option<FindingVerdict>, StoreError> {
    let last = conn
        .prepare_cached(&format!(
            "SELECT {COLUMNS} FROM finding_verdicts
             WHERE finding_id = ?1 AND given_by = 'person' ORDER BY id DESC LIMIT 1"
        ))?
        .query_row([id], verdict_row)
        .optional()?;
    Ok(last.filter(judges))
}

fn judges(person: &FindingVerdict) -> bool {
    !State::new(&person.status, person.lane, &person.triage_status).is_the_machines()
}

/// Whether a person decided the finding `id`.
pub(super) fn is_judged(conn: &Connection, id: &str) -> Result<bool, StoreError> {
    Ok(judgement(conn, id)?.is_some())
}

/// Whether the last thing a machine made of the finding `id` is a proof that failed.
pub(super) fn last_failed_its_proof(conn: &Connection, id: &str) -> Result<bool, StoreError> {
    Ok(conn
        .query_row(
            "SELECT given_by = 'proof' AND status = 'dismissed' FROM finding_verdicts
             WHERE finding_id = ?1 AND given_by <> 'person' AND effect = 'applied'
             ORDER BY id DESC LIMIT 1",
            [id],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(false))
}

/// Add a row for the finding `id` in the state it is in now. A machine row that says what the
/// newest row says, from the same source and with the same effect, only moves that row.
#[allow(clippy::too_many_arguments)]
pub(super) fn add_row(
    conn: &Connection,
    id: &str,
    given_by: VerdictSource,
    result: Option<MachineResult>,
    effect: VerdictEffect,
    note: &str,
    at_ms: i64,
) -> Result<(), StoreError> {
    let Some(state) = State::read(conn, id)? else {
        return Err(StoreError::FindingNotFound(id.to_string()));
    };
    let result = result.map(MachineResult::as_str);
    if given_by != VerdictSource::Person {
        let moved = conn.execute(
            "UPDATE finding_verdicts
             SET at_ms = ?5, note = ?6, status = ?7, lane = ?8, triage_status = ?9
             WHERE id = (SELECT MAX(id) FROM finding_verdicts WHERE finding_id = ?1)
               AND given_by = ?2 AND result IS ?3 AND effect = ?4",
            params![
                id,
                given_by.as_str(),
                result,
                effect.as_str(),
                at_ms,
                note,
                state.status,
                state.lane.as_str(),
                state.triage
            ],
        )?;
        if moved > 0 {
            return Ok(());
        }
    }
    conn.execute(
        "INSERT INTO finding_verdicts
            (finding_id, given_by, result, effect, status, lane, triage_status, note, at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            id,
            given_by.as_str(),
            result,
            effect.as_str(),
            state.status,
            state.lane.as_str(),
            state.triage,
            note,
            at_ms
        ],
    )?;
    Ok(())
}

/// The one guard of a machine write. `None` when nobody judged the finding `id`: the caller may
/// write, and records the change with [`record_change`]. Otherwise the caller must leave the
/// finding, its triage, CVSS vector and lane as they are; what `result` says about the person's
/// verdict is recorded here.
pub(super) fn guard(
    conn: &Connection,
    id: &str,
    result: Option<MachineResult>,
    source: VerdictSource,
    note: &str,
    at_ms: i64,
) -> Result<Option<MachineEffect>, StoreError> {
    let Some(person) = judgement(conn, id)? else {
        return Ok(None);
    };
    let (Some(result), Some(state)) = (result, State::read(conn, id)?) else {
        return Ok(Some(MachineEffect::Silent));
    };
    use MachineResult::{Found, Gone, Shown};
    let class = state.class();
    // What "Keep mine" answered stays answered, but a fix can break again.
    let effect = if person.result == Some(result) && class != Class::Fixed {
        None
    } else {
        match (class, result) {
            (Class::Fixed, Shown | Found)
            | (Class::Rejected, Shown)
            | (Class::Accepted | Class::Real, Gone) => Some(VerdictEffect::Disagrees),
            (Class::Fixed | Class::Rejected, Gone) | (Class::Accepted | Class::Real, Shown) => {
                Some(VerdictEffect::Agrees)
            }
            (Class::Duplicate | Class::Other, Shown | Found | Gone)
            | (Class::Rejected | Class::Accepted | Class::Real, Found) => None,
        }
    };
    let Some(effect) = effect else {
        return Ok(Some(MachineEffect::Silent));
    };
    add_row(conn, id, source, Some(result), effect, note, at_ms)?;
    Ok(Some(if effect == VerdictEffect::Agrees {
        MachineEffect::Agrees
    } else {
        MachineEffect::Disagrees
    }))
}

/// Record a machine write to a finding nobody judged, when it changed the status, lane or
/// triage the finding had `before`.
pub(super) fn record_change(
    conn: &Connection,
    id: &str,
    before: Option<&State>,
    result: Option<MachineResult>,
    source: VerdictSource,
    note: &str,
    at_ms: i64,
) -> Result<(), StoreError> {
    if before.is_some() && State::read(conn, id)?.as_ref() != before {
        add_row(
            conn,
            id,
            source,
            result,
            VerdictEffect::Applied,
            note,
            at_ms,
        )?;
    }
    Ok(())
}

/// Record a person's act on the finding `id`, after it was written. It answers any open mark.
pub(super) fn person_row(
    conn: &Connection,
    id: &str,
    answered: Option<MachineResult>,
    note: &str,
    at_ms: i64,
) -> Result<(), StoreError> {
    add_row(
        conn,
        id,
        VerdictSource::Person,
        answered,
        VerdictEffect::Applied,
        note,
        at_ms,
    )
}

/// Write `target` as the finding's lane, status and triage state, with its close and reopen
/// times.
fn apply(conn: &Connection, id: &str, target: &State, at_ms: i64) -> Result<(), StoreError> {
    let was_closed: bool = conn.query_row(
        "SELECT closed_at_ms IS NOT NULL FROM findings WHERE id = ?1",
        [id],
        |row| row.get(0),
    )?;
    let was_closed = was_closed || State::read(conn, id)?.is_some_and(|s| s.resolved_status());
    conn.execute(
        "INSERT INTO finding_triage
            (finding_id, fingerprint, poe_level, triage_status, verification_note, updated_at_ms)
         VALUES (?1, '', 'L1', ?2, '', ?3)
         ON CONFLICT(finding_id) DO UPDATE SET
            triage_status = excluded.triage_status, updated_at_ms = excluded.updated_at_ms",
        params![id, target.triage, at_ms],
    )?;
    // After the triage triggers, which only follow a change of its state.
    conn.execute(
        "UPDATE findings SET status = ?2, lane = ?3 WHERE id = ?1",
        params![id, target.status, target.lane.as_str()],
    )?;
    let closes = target.closes();
    let reopens = was_closed && !closes && target.lane != FindingLane::Refuted;
    conn.execute(
        "UPDATE findings SET
            closed_at_ms = CASE WHEN ?2 THEN COALESCE(closed_at_ms, ?4) END,
            reopened_at_ms = CASE WHEN ?3 THEN ?4 ELSE reopened_at_ms END
         WHERE id = ?1",
        params![id, closes, reopens, at_ms],
    )?;
    Ok(())
}

/// A person gives the finding `id` the triage state `triage`.
pub(super) fn person_triages(
    conn: &Connection,
    id: &str,
    triage: &str,
    note: &str,
    at_ms: i64,
) -> Result<(), StoreError> {
    let Some(now) = State::read(conn, id)? else {
        return Err(StoreError::FindingNotFound(id.to_string()));
    };
    let before = finding_stand(conn, id)?;
    apply(conn, id, &now.triaged(triage), at_ms)?;
    person_row(conn, id, None, note, at_ms)?;
    follow_finding(conn, id, &TryActor::Person, before)
}

/// A person moves the finding `id` to `lane`.
pub(super) fn person_moves(
    conn: &Connection,
    id: &str,
    lane: FindingLane,
    at_ms: i64,
) -> Result<(), StoreError> {
    let Some(now) = State::read(conn, id)? else {
        return Ok(());
    };
    let before = finding_stand(conn, id)?;
    let target = now.moved_to(lane);
    if target.status == now.status && target.triage == now.triage {
        conn.execute(
            "UPDATE findings SET lane = ?2 WHERE id = ?1",
            params![id, lane.as_str()],
        )?;
    } else {
        apply(conn, id, &target, at_ms)?;
    }
    person_row(conn, id, None, "", at_ms)?;
    follow_finding(conn, id, &TryActor::Person, before)
}

impl WorkspaceStore {
    /// The finding's verdict history, oldest first.
    ///
    /// # Errors
    /// When the read fails.
    pub fn finding_verdicts(&self, finding_id: &str) -> Result<Vec<FindingVerdict>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM finding_verdicts WHERE finding_id = ?1 ORDER BY id"
        ))?;
        let rows = stmt.query_map([finding_id], verdict_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Where every finding with a verdict history stands. One without rows was given by a
    /// machine and has no mark.
    ///
    /// # Errors
    /// When the read fails.
    pub fn verdict_standings(&self) -> Result<HashMap<String, VerdictStanding>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        read_standings(&conn, None)
    }

    /// Note a machine result for a finding the caller writes nothing else of: a scan or import
    /// that only matched it. The finding itself never changes.
    ///
    /// # Errors
    /// For an unknown finding, for [`VerdictSource::Person`], or when the write fails.
    pub fn note_machine_result(
        &self,
        finding_id: &str,
        result: MachineResult,
        source: VerdictSource,
        note: &str,
        now_ms: i64,
    ) -> Result<MachineEffect, StoreError> {
        machine_only(source)?;
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if State::read(&tx, finding_id)?.is_none() {
            return Err(StoreError::FindingNotFound(finding_id.to_string()));
        }
        let effect = guard(&tx, finding_id, Some(result), source, note, now_ms)?;
        tx.commit()?;
        Ok(effect.unwrap_or(MachineEffect::Unjudged))
    }

    /// Answer the newer result that disagrees with the person's verdict; `false` when none is
    /// open.
    ///
    /// # Errors
    /// When a read or write fails.
    pub fn answer_new_result(
        &self,
        finding_id: &str,
        answer: VerdictAnswer,
    ) -> Result<bool, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(result) = read_standings(&tx, Some(finding_id))?
            .remove(finding_id)
            .and_then(|standing| standing.disagrees)
            .and_then(|row| row.result)
        else {
            return Ok(false);
        };
        let Some(now) = State::read(&tx, finding_id)? else {
            return Ok(false);
        };
        let before = finding_stand(&tx, finding_id)?;
        let at_ms = current_epoch_ms();
        let answered = match answer {
            VerdictAnswer::KeepMine => Some(result),
            VerdictAnswer::UseNew => {
                apply(&tx, finding_id, &now.showing(result), at_ms)?;
                if result == MachineResult::Shown {
                    // A fix that did not hold is no longer a verified one.
                    tx.execute(
                        "UPDATE finding_triage SET poe_level = 'L3'
                         WHERE finding_id = ?1 AND poe_level = 'L4'",
                        [finding_id],
                    )?;
                }
                None
            }
        };
        person_row(&tx, finding_id, answered, "", at_ms)?;
        follow_finding(&tx, finding_id, &TryActor::Person, before)?;
        let state = State::read(&tx, finding_id)?;
        if state.is_some_and(|s| matches!(s.class(), Class::Fixed | Class::Rejected)) {
            end_fixed_finding(&tx, finding_id, &TryActor::Person)?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// What to tell an agent whose result about a judged finding came to `effect`; `None` when
    /// nobody judged the finding.
    ///
    /// # Errors
    /// When the read fails.
    pub fn judged_reply(
        &self,
        finding_id: &str,
        effect: MachineEffect,
    ) -> Result<Option<String>, StoreError> {
        if effect == MachineEffect::Unjudged {
            return Ok(None);
        }
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(person) = judgement(&conn, finding_id)? else {
            return Ok(None);
        };
        let label = finding_verdict_label(&person.status, &person.triage_status, person.lane);
        let date = utc_minute(person.at_ms);
        let date = date.split(' ').next().unwrap_or_default();
        let mut reply = format!(
            "A person marked this {label} on {date}. That stays. Your result was recorded."
        );
        if effect == MachineEffect::Disagrees {
            reply.push_str(" The person is shown that it disagrees.");
        }
        Ok(Some(reply))
    }
}

/// A machine write cannot claim to be a person's.
pub(super) fn machine_only(source: VerdictSource) -> Result<(), StoreError> {
    if source == VerdictSource::Person {
        return Err(StoreError::InvalidInput(
            "a person's finding is saved by hand, and a person's verdict by triage, lane or retest"
                .to_string(),
        ));
    }
    Ok(())
}

/// Where every finding with a history stands, or only the finding `only`.
pub(super) fn read_standings(
    conn: &Connection,
    only: Option<&str>,
) -> Result<HashMap<String, VerdictStanding>, StoreError> {
    let filter = if only.is_some() {
        "WHERE finding_id = ?1"
    } else {
        ""
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM finding_verdicts {filter} ORDER BY finding_id, id"
    ))?;
    let rows = stmt.query_map(rusqlite::params_from_iter(only), verdict_row)?;
    let mut out: HashMap<String, VerdictStanding> = HashMap::new();
    for row in rows {
        let row = row?;
        let standing = out
            .entry(row.finding_id.clone())
            .or_insert_with(|| VerdictStanding {
                given_by: row.given_by,
                at_ms: row.at_ms,
                judged: false,
                disagrees: None,
            });
        if row.effect == VerdictEffect::Applied {
            standing.given_by = row.given_by;
            standing.at_ms = row.at_ms;
        }
        if row.given_by == VerdictSource::Person {
            standing.judged = judges(&row);
            standing.disagrees = None;
        } else if row.effect == VerdictEffect::Agrees {
            standing.disagrees = None;
        } else if row.effect == VerdictEffect::Disagrees
            // A later "found again" takes no proof away.
            && (row.result == Some(MachineResult::Shown)
                || !standing
                    .disagrees
                    .as_ref()
                    .is_some_and(|open| open.result == Some(MachineResult::Shown)))
        {
            standing.disagrees = Some(row);
        }
    }
    Ok(out)
}
