//! Retesting a finding: what a run observed, the verdict that follows, and the one transaction
//! that records it and moves the finding.

use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::tries::{TryActor, end_fixed_finding, finding_stand, follow_finding};
use super::verdicts::{self, MachineEffect, MachineResult, State, VerdictSource};
use super::{StoreError, WorkspaceStore};
use crate::events::{Actor, EventBus, EventKind};

pub(super) const MIGRATION_0033_NAME: &str = "0033_retest_oracle";
/// `recorded_as` keeps what a row said when it was written, so rewriting the old verdict name
/// loses nothing. A missing request body was only said in `state_reason` before.
pub(super) const MIGRATION_0033_SQL: &str = r#"
ALTER TABLE finding_retests ADD COLUMN recorded_as TEXT NOT NULL DEFAULT '';
-- 'person' or 'run'; empty for a row from before this was kept.
ALTER TABLE finding_retests ADD COLUMN given_by TEXT NOT NULL DEFAULT '';
UPDATE finding_retests SET recorded_as = verdict, verdict = 'still_vulnerable'
 WHERE verdict = 'reproduced';

ALTER TABLE findings ADD COLUMN reopened_at_ms INTEGER;

CREATE TABLE finding_retest_checks (
    finding_id TEXT PRIMARY KEY,
    spec_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE TRIGGER finding_retest_checks_go_with_the_finding AFTER DELETE ON findings
BEGIN
    DELETE FROM finding_retest_checks WHERE finding_id = OLD.id;
END;

ALTER TABLE traffic_exchanges ADD COLUMN request_body_missing INTEGER NOT NULL DEFAULT 0;
UPDATE traffic_exchanges SET request_body_missing = 1
 WHERE request_blob_hash IS NULL AND state_reason LIKE '%request body not stored%';
"#;

/// What a retest found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetestVerdict {
    StillVulnerable,
    Fixed,
    Inconclusive,
    AuthFailed,
    ExecutionFailed,
}

impl RetestVerdict {
    pub const ALL: [Self; 5] = [
        Self::StillVulnerable,
        Self::Fixed,
        Self::Inconclusive,
        Self::AuthFailed,
        Self::ExecutionFailed,
    ];

    /// Every verdict name, for a message that says what may be typed.
    #[must_use]
    pub fn names() -> String {
        Self::ALL.map(|verdict| verdict.as_str()).join(", ")
    }

    /// The verdict in plain words, the same wherever one is shown.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::StillVulnerable => "Still vulnerable",
            Self::Fixed => "Fixed",
            Self::Inconclusive => "Inconclusive",
            Self::AuthFailed => "Sign-in failed",
            Self::ExecutionFailed => "Could not run",
        }
    }

    /// What a person can do after a verdict that changed nothing.
    #[must_use]
    pub const fn next_step(self) -> Option<&'static str> {
        match self {
            Self::Inconclusive => Some(
                "Next: compare the answers in History, then record still_vulnerable or fixed yourself.",
            ),
            Self::AuthFailed => Some("Next: sign in again, then retest."),
            Self::ExecutionFailed => Some("Next: check that the target is reachable, then retest."),
            Self::StillVulnerable | Self::Fixed => None,
        }
    }

    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::StillVulnerable => "still_vulnerable",
            Self::Fixed => "fixed",
            Self::Inconclusive => "inconclusive",
            Self::AuthFailed => "auth_failed",
            Self::ExecutionFailed => "execution_failed",
        }
    }

    /// Parse a verdict name, ignoring case and surrounding space.
    ///
    /// # Errors
    /// [`StoreError::InvalidRetestVerdict`] for any other word.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        let name = raw.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|verdict| verdict.as_str() == name)
            .ok_or_else(|| StoreError::InvalidRetestVerdict(raw.to_string()))
    }

    /// The verdict of a run: `control` is what the authenticated control request showed, and
    /// `attack` what the finding's own request showed, `None` when it was not sent.
    ///
    /// Only a passing control and a clear answer can say `Fixed`; every doubt keeps the
    /// finding as it was.
    #[must_use]
    pub const fn judge(control: ControlCheck, attack: Option<AttackCheck>) -> Self {
        use AttackCheck as A;
        use ControlCheck as C;
        match (control, attack) {
            (
                C::ExecutionFailed,
                None
                | Some(
                    A::Reproduced
                    | A::NotReproduced
                    | A::AuthFailed
                    | A::ExecutionFailed
                    | A::Ambiguous,
                ),
            )
            | (
                C::Passed | C::AuthFailed | C::Ambiguous | C::NotConfigured,
                Some(A::ExecutionFailed),
            )
            // The control passed and the request that matters never left.
            | (C::Passed, None) => Self::ExecutionFailed,
            (C::AuthFailed, None | Some(A::Reproduced | A::NotReproduced | A::AuthFailed | A::Ambiguous))
            | (C::Passed, Some(A::AuthFailed)) => Self::AuthFailed,
            (C::Passed, Some(A::Reproduced)) => Self::StillVulnerable,
            (C::Passed, Some(A::NotReproduced)) => Self::Fixed,
            (C::Passed, Some(A::Ambiguous))
            | (
                C::Ambiguous | C::NotConfigured,
                None | Some(A::Reproduced | A::NotReproduced | A::AuthFailed | A::Ambiguous),
            ) => Self::Inconclusive,
        }
    }
}

impl FromStr for RetestVerdict {
    type Err = StoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for RetestVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the authenticated control request of a retest showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlCheck {
    /// The session works and the target behaves as it should.
    Passed,
    /// Refused or sent to sign in.
    AuthFailed,
    /// No answer to judge: not sent, a transport failure, a timeout, a 5xx or a 429.
    ExecutionFailed,
    /// An answer that says neither.
    Ambiguous,
    /// The finding has no control request.
    NotConfigured,
}

/// What the finding's own request showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackCheck {
    /// The oracle holds.
    Reproduced,
    /// The oracle does not hold, in an answer that can show it.
    NotReproduced,
    AuthFailed,
    ExecutionFailed,
    /// An answer that cannot show either: a block page, a cut or empty body, an oracle that
    /// cannot tell.
    Ambiguous,
}

/// Who gave a retest verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictBy {
    Person,
    /// A retest run, from what the target answered.
    Run,
}

impl VerdictBy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Run => "run",
        }
    }
}

/// Who a recorded `given_by` says gave a verdict; `None` for a row older than that.
#[must_use]
pub fn given_by_words(given_by: &str) -> Option<&'static str> {
    [
        (VerdictBy::Person, "given by a person"),
        (VerdictBy::Run, "given by a retest run"),
    ]
    .into_iter()
    .find_map(|(by, words)| (by.as_str() == given_by).then_some(words))
}

/// Input payload for recording a finding retest verification run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingRetestInput<'a> {
    pub finding_id: &'a str,
    pub timestamp_ms: i64,
    pub verdict: &'a str,
    pub status_code: Option<u16>,
    pub summary: &'a str,
    pub evidence_blob_hash: Option<&'a str>,
    /// A run's `fixed` was reached by a control and an oracle, not only said by someone.
    pub given_by: VerdictBy,
}

/// Deterministic outcome of recording a finding retest and updating finding lifecycle status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetestTransitionOutcome {
    pub retest_id: i64,
    pub finding_id: String,
    pub verdict: RetestVerdict,
    pub previous_status: String,
    pub new_status: String,
    /// `Unjudged` for a person's retest and for a finding nobody judged.
    pub effect: MachineEffect,
}

pub(super) fn put_retest_check(
    conn: &rusqlite::Connection,
    finding_id: &str,
    spec_json: &str,
    now_ms: i64,
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO finding_retest_checks (finding_id, spec_json, updated_at_ms)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(finding_id) DO UPDATE SET
            spec_json = excluded.spec_json, updated_at_ms = excluded.updated_at_ms",
        params![finding_id, spec_json, now_ms],
    )?;
    Ok(())
}

impl WorkspaceStore {
    /// [`Self::record_finding_retest_with_events`] without the event.
    ///
    /// # Errors
    /// As that method.
    pub fn record_finding_retest(
        &self,
        finding_id: &str,
        timestamp_ms: i64,
        verdict: &str,
        status_code: Option<u16>,
        summary: &str,
        evidence_blob_hash: Option<&str>,
    ) -> Result<i64, StoreError> {
        let input = FindingRetestInput {
            finding_id,
            timestamp_ms,
            verdict,
            status_code,
            summary,
            evidence_blob_hash,
            given_by: VerdictBy::Person,
        };
        Ok(self
            .record_finding_retest_with_events(&input, None)?
            .retest_id)
    }

    /// Record a retest and move the finding, its triage and its times in one transaction:
    /// `still_vulnerable` reopens it as verified and confirmed, `fixed` closes it, and every
    /// other verdict leaves it as it was. A finding marked a duplicate stays one: the finding
    /// it duplicates carries the state. A run's retest of a finding a person judged is recorded
    /// and moves nothing.
    ///
    /// # Errors
    /// For an unknown verdict or finding, or when the database refuses the write; then nothing
    /// is changed.
    pub fn record_finding_retest_with_events(
        &self,
        input: &FindingRetestInput<'_>,
        bus: Option<&EventBus>,
    ) -> Result<RetestTransitionOutcome, StoreError> {
        let verdict = RetestVerdict::parse(input.verdict)?;
        let outcome = {
            let mut conn = self
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (previous_status, closed_at, triage): (String, Option<i64>, Option<String>) = tx
                .query_row(
                    "SELECT f.status, f.closed_at_ms, t.triage_status
                     FROM findings f LEFT JOIN finding_triage t ON t.finding_id = f.id
                     WHERE f.id = ?1",
                    params![input.finding_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?
                .ok_or_else(|| StoreError::FindingNotFound(input.finding_id.to_string()))?;
            let before = finding_stand(&tx, input.finding_id)?;
            let state_before = State::read(&tx, input.finding_id)?;
            let result = match verdict {
                RetestVerdict::StillVulnerable => Some(MachineResult::Shown),
                RetestVerdict::Fixed => Some(MachineResult::Gone),
                RetestVerdict::Inconclusive
                | RetestVerdict::AuthFailed
                | RetestVerdict::ExecutionFailed => None,
            };
            // What a run saw is noted on a finding a person judged, and changes nothing of it.
            let judged = match input.given_by {
                VerdictBy::Person => None,
                VerdictBy::Run => verdicts::guard(
                    &tx,
                    input.finding_id,
                    result,
                    VerdictSource::Retest,
                    input.summary,
                    input.timestamp_ms,
                )?,
            };
            let duplicate =
                previous_status == "duplicate" || triage.as_deref() == Some("duplicate");
            let applies = result.filter(|_| judged.is_none() && !duplicate);
            let written =
                input.given_by == VerdictBy::Person || result.is_none() || applies.is_some();
            // A run that agrees with the person counts as applied, though it writes nothing.
            let applied = written || judged == Some(MachineEffect::Agrees);

            tx.execute(
                "INSERT INTO finding_retests
                    (finding_id, timestamp_ms, verdict, status_code, summary, evidence_blob_hash,
                     recorded_as, given_by, applied)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?3, ?7, ?8)",
                params![
                    input.finding_id,
                    input.timestamp_ms,
                    verdict.as_str(),
                    input.status_code.map(i64::from),
                    input.summary,
                    input.evidence_blob_hash,
                    input.given_by.as_str(),
                    applied
                ],
            )?;
            let retest_id = tx.last_insert_rowid();

            let was_closed = closed_at.is_some()
                || super::RESOLVED_FINDING_STATUSES.contains(&previous_status.as_str());
            let set_triage = |state: &str| {
                tx.execute(
                    "INSERT INTO finding_triage
                        (finding_id, fingerprint, poe_level, triage_status, verification_note,
                         updated_at_ms)
                     VALUES (?1, '', 'L1', ?2, '', ?3)
                     ON CONFLICT(finding_id) DO UPDATE SET
                        triage_status = excluded.triage_status,
                        updated_at_ms = excluded.updated_at_ms",
                    params![input.finding_id, state, input.timestamp_ms],
                )
            };
            let new_status = match applies {
                Some(MachineResult::Gone) => {
                    tx.execute(
                        "UPDATE findings
                         SET closed_at_ms = COALESCE(closed_at_ms, ?2), status = 'fixed'
                         WHERE id = ?1",
                        params![input.finding_id, input.timestamp_ms],
                    )?;
                    set_triage("fixed")?;
                    if input.given_by == VerdictBy::Run {
                        tx.execute(
                            "UPDATE finding_triage SET poe_level = 'L4' WHERE finding_id = ?1",
                            params![input.finding_id],
                        )?;
                    }
                    "fixed".to_string()
                }
                Some(MachineResult::Shown) => {
                    set_triage("confirmed")?;
                    // A fix that did not hold is no longer a verified one.
                    tx.execute(
                        "UPDATE finding_triage SET poe_level = 'L3'
                         WHERE finding_id = ?1 AND poe_level = 'L4'",
                        params![input.finding_id],
                    )?;
                    tx.execute(
                        "UPDATE findings SET status = 'verified', lane = 'exploited'
                         WHERE id = ?1",
                        params![input.finding_id],
                    )?;
                    // After the triggers, which only follow a change of state.
                    tx.execute(
                        "UPDATE findings SET closed_at_ms = NULL,
                            reopened_at_ms = CASE WHEN ?2 THEN ?3 ELSE reopened_at_ms END
                         WHERE id = ?1",
                        params![input.finding_id, was_closed, input.timestamp_ms],
                    )?;
                    "verified".to_string()
                }
                Some(MachineResult::Found) | None => previous_status.clone(),
            };

            let actor = match input.given_by {
                VerdictBy::Person => TryActor::Person,
                VerdictBy::Run => TryActor::Retest,
            };
            match input.given_by {
                VerdictBy::Person => {
                    if result.is_some() {
                        verdicts::person_row(
                            &tx,
                            input.finding_id,
                            None,
                            input.summary,
                            input.timestamp_ms,
                        )?;
                    }
                }
                VerdictBy::Run if judged.is_none() => verdicts::record_change(
                    &tx,
                    input.finding_id,
                    state_before.as_ref(),
                    result,
                    VerdictSource::Retest,
                    input.summary,
                    input.timestamp_ms,
                )?,
                VerdictBy::Run => {}
            }
            follow_finding(&tx, input.finding_id, &actor, before)?;
            // A fix that was shown ends what was found again since the finding was closed.
            if verdict == RetestVerdict::Fixed && written {
                end_fixed_finding(&tx, input.finding_id, &actor)?;
            }
            tx.commit()?;
            RetestTransitionOutcome {
                retest_id,
                finding_id: input.finding_id.to_string(),
                verdict,
                previous_status,
                new_status,
                effect: judged.unwrap_or(MachineEffect::Unjudged),
            }
        };

        if let Some(bus) = bus {
            bus.publish_with_payload(
                Actor::Operator,
                EventKind::FindingVerified,
                format!(
                    "Retest #{} for {} recorded verdict '{}': {} -> {}",
                    outcome.retest_id,
                    outcome.finding_id,
                    outcome.verdict,
                    outcome.previous_status,
                    outcome.new_status
                ),
                serde_json::json!({
                    "event": "finding_retest_recorded",
                    "retest_id": outcome.retest_id,
                    "finding_id": outcome.finding_id,
                    "verdict": outcome.verdict.as_str(),
                    "previous_status": outcome.previous_status,
                    "new_status": outcome.new_status,
                    "status_code": input.status_code,
                    "summary": input.summary,
                }),
            );
        }

        Ok(outcome)
    }

    /// Keep the check a retest of `finding_id` runs: its attack, control and oracle.
    ///
    /// # Errors
    /// When the write fails.
    pub fn set_finding_retest_check(
        &self,
        finding_id: &str,
        spec_json: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        put_retest_check(&conn, finding_id, spec_json, now_ms)?;
        drop(conn);
        self.record_retest_check(finding_id, spec_json)
    }

    /// The check a retest of `finding_id` runs; `None` when none was configured, or when the
    /// one stored was not set on this machine.
    ///
    /// # Errors
    /// When the read fails.
    pub fn finding_retest_check(&self, finding_id: &str) -> Result<Option<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stored: Option<String> = conn
            .query_row(
                "SELECT spec_json FROM finding_retest_checks WHERE finding_id = ?1",
                params![finding_id],
                |row| row.get(0),
            )
            .optional()?;
        drop(conn);
        Ok(stored.and_then(|spec| self.filter_retest_check(finding_id, spec)))
    }

    pub(super) fn stored_retest_checks(&self) -> Result<Vec<(String, String)>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT finding_id, spec_json FROM finding_retest_checks ORDER BY finding_id",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// When a retest last reopened `finding_id` after it was closed.
    ///
    /// # Errors
    /// When the read fails.
    pub fn finding_reopened_at(&self, finding_id: &str) -> Result<Option<i64>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn
            .query_row(
                "SELECT reopened_at_ms FROM findings WHERE id = ?1",
                params![finding_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten())
    }
}

/// The retest runs whose result was not applied to their finding.
pub(super) fn read_not_applied(conn: &Connection) -> Result<HashSet<i64>, StoreError> {
    let mut stmt = conn.prepare("SELECT id FROM finding_retests WHERE applied = 0")?;
    let rows = stmt.query_map([], |row| row.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}
