//! Tries: each time something was tried on a subject, by whom, as whom, and what came of it.
//! Appended, never changed. What stands is worked out when it is read.

use std::collections::{BTreeMap, HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use super::links::LinkId;
use super::subjects::{SubjectRecord, subject_for};
use super::{StoreError, WorkspaceStore, unix_ms};
use crate::endpoint::{EndpointKey, SubjectId};
use crate::path_fold::is_certain_value;
use crate::text_enum::text_enum;

text_enum! {
    /// Who tried.
    TryActor {
        Person = "person",
        Agent = "agent",
        Scanner = "scanner",
        Authz = "authz",
        Proof = "proof",
        Import = "import",
        /// A retest of a finding the try made.
        Retest = "retest",
    }
}

text_enum! {
    /// Why a try has no conclusion.
    TryReason {
        NoAnswer = "no_answer",
        /// Whether the target called back is not known.
        CallbacksUnknown = "callbacks_unknown",
        RateLimited = "rate_limited",
        /// A gateway answered in the server's place.
        GatewayError = "gateway_error",
        SessionExpired = "session_expired",
        BudgetSpent = "budget_spent",
        Stopped = "stopped",
        /// Scope, policy, the vault or a session rule refused the request.
        Blocked = "blocked",
        BaselineUnauthorized = "baseline_401",
        BaselineForbidden = "baseline_403",
        BaselineNotFound = "baseline_404",
        /// `400` or `422` to a form as it was sent.
        BaselineRejected = "baseline_rejected",
        NotApplicable = "not_applicable",
        OverRequestLimit = "over_request_limit",
        Repeated = "repeated",
        RarelyUseful = "rarely_useful",
        UnstableResponse = "unstable_response",
        /// Something was seen that does not confirm the issue.
        LeadOnly = "lead_only",
        ProofDidNotHold = "proof_did_not_hold",
        NeedsFollowup = "needs_followup",
        ResponsesDiffer = "responses_differ",
        BodyWithheld = "body_withheld",
        CredentialInRequest = "credential_in_request",
        CsrfRemoved = "csrf_token_removed",
        UnsafeMethod = "method_changes_state",
        /// The finding made of an issue is gone, so nobody can judge it.
        FindingDeleted = "finding_deleted",
    }
}

impl TryReason {
    /// The reason in words, for a person.
    #[must_use]
    pub fn words(&self) -> &str {
        match self {
            Self::NoAnswer => "no answer",
            Self::CallbacksUnknown => "its callbacks could not be fetched",
            Self::RateLimited => "turned away for too many requests",
            Self::GatewayError => "a gateway answered in the server's place",
            Self::SessionExpired => "the session had expired",
            Self::BudgetSpent => "the request budget was spent",
            Self::Stopped => "the run was stopped",
            Self::Blocked => "blocked by scope or policy",
            Self::BaselineUnauthorized => "the request itself got 401",
            Self::BaselineForbidden => "the request itself got 403",
            Self::BaselineNotFound => "the request itself got 404",
            Self::BaselineRejected => "the request itself got 400 or 422",
            Self::NotApplicable => "it cannot apply here",
            Self::OverRequestLimit => "over the number of inputs tested in one request",
            Self::Repeated => "this input was tried often enough on this route",
            Self::RarelyUseful => "an input that is rarely useful",
            Self::UnstableResponse => "the answer changes by itself",
            Self::LeadOnly => "a lead that was not confirmed",
            Self::ProofDidNotHold => "the proof did not hold",
            Self::NeedsFollowup => "needs follow-up",
            Self::ResponsesDiffer => "the answers cannot be compared",
            Self::BodyWithheld => "a response body was withheld",
            Self::CredentialInRequest => "the request holds a credential that cannot be removed",
            Self::CsrfRemoved => "the CSRF token was removed, so the refusal may be only of that",
            Self::UnsafeMethod => "the method changes state and was not allowed",
            Self::FindingDeleted => "the finding was deleted",
            Self::Other(text) => text,
        }
    }
}

/// What came of a try. A missing conclusion always says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Issue,
    NoIssue,
    Unclear(TryReason),
    NotRun(TryReason),
    /// A person's own request: no conclusion drawn.
    Sent,
    /// Written by a newer version.
    Other {
        outcome: String,
        reason: String,
    },
}

impl Verdict {
    #[must_use]
    pub fn outcome(&self) -> &str {
        match self {
            Self::Issue => "issue",
            Self::NoIssue => "no_issue",
            Self::Unclear(_) => "unclear",
            Self::NotRun(_) => "not_run",
            Self::Sent => "sent",
            Self::Other { outcome, .. } => outcome,
        }
    }

    #[must_use]
    pub fn reason(&self) -> Option<TryReason> {
        match self {
            Self::Unclear(reason) | Self::NotRun(reason) => Some(reason.clone()),
            Self::Other { reason, .. } if !reason.is_empty() => {
                Some(TryReason::from_stored(reason))
            }
            Self::Issue | Self::NoIssue | Self::Sent | Self::Other { .. } => None,
        }
    }

    #[must_use]
    pub const fn is_conclusion(&self) -> bool {
        matches!(self, Self::Issue | Self::NoIssue)
    }

    fn from_stored(outcome: String, reason: String) -> Self {
        match outcome.as_str() {
            "issue" => Self::Issue,
            "no_issue" => Self::NoIssue,
            "unclear" => Self::Unclear(TryReason::from_stored(&reason)),
            "not_run" => Self::NotRun(TryReason::from_stored(&reason)),
            "sent" => Self::Sent,
            _ => Self::Other { outcome, reason },
        }
    }
}

text_enum! {
    /// Where a parameter is.
    ParamLocation {
        Query = "query",
        Form = "form",
        Json = "json",
        Xml = "xml",
        Cookie = "cookie",
        Header = "header",
    }
}

/// What of a request a try was on. Names only, never a value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParamRef {
    /// The request as a whole.
    Whole,
    Named {
        location: ParamLocation,
        name: String,
    },
    /// A segment of the path, by its position.
    PathSegment(u32),
}

impl ParamRef {
    /// A parameter by name. A part of the name that reads as a value, as in a JSON object keyed
    /// by addresses, is not kept.
    #[must_use]
    pub fn named(location: ParamLocation, name: &str) -> Self {
        Self::Named {
            location,
            name: masked(name),
        }
    }

    fn stored(&self) -> (&str, std::borrow::Cow<'_, str>) {
        match self {
            Self::Whole => ("request", "".into()),
            Self::Named { location, name } => (location.as_str(), name.as_str().into()),
            Self::PathSegment(position) => ("path", position.to_string().into()),
        }
    }

    fn from_stored(location: &str, name: String) -> Self {
        match location {
            "request" => Self::Whole,
            "path" => name.parse().map_or_else(
                |_| Self::Named {
                    location: ParamLocation::from_stored(location),
                    name,
                },
                Self::PathSegment,
            ),
            _ => Self::Named {
                location: ParamLocation::from_stored(location),
                name,
            },
        }
    }
}

impl std::fmt::Display for ParamRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Whole => f.write_str("the request"),
            Self::Named { location, name } => write!(f, "{location} {name}"),
            Self::PathSegment(position) => write!(f, "path segment {position}"),
        }
    }
}

impl ParamRef {
    /// The segment of `template` this is, when it is one of the path.
    fn segment<'a>(&self, template: &'a str) -> Option<&'a str> {
        match self {
            Self::PathSegment(position) => template.split('/').nth(*position as usize),
            Self::Whole | Self::Named { .. } => None,
        }
    }

    /// As a person reads it on an endpoint of `template`: a segment with what stands there, a
    /// word of the path or the name of a parameter, never a value that was folded into it.
    #[must_use]
    pub fn shown(&self, template: &str) -> String {
        match self.segment(template) {
            Some(segment) => format!("{self} `{segment}`"),
            None => self.to_string(),
        }
    }

    /// Whether it is a word of the path every request to `template` has: nothing a client fills
    /// in.
    #[must_use]
    pub fn is_fixed_word(&self, template: &str) -> bool {
        self.segment(template)
            .is_some_and(|segment| !segment.contains('{'))
    }
}

/// `name` with every part that reads as a value replaced by `{}`.
fn masked(name: &str) -> String {
    name.split('/')
        .map(|part| if is_certain_value(part) { "{}" } else { part })
        .collect::<Vec<_>>()
        .join("/")
}

/// The check that was run and its version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub version: String,
}

/// As whom. A result as one role says nothing about another, and `Unknown` closes no other's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// With whatever session the request carried.
    Unknown,
    /// Without a session.
    Anonymous,
    /// A named identity. A name, never a token.
    Named(String),
}

impl Role {
    fn stored(&self) -> (&str, &str) {
        match self {
            Self::Unknown => ("unknown", ""),
            Self::Anonymous => ("anonymous", ""),
            Self::Named(name) => ("named", name),
        }
    }

    fn from_stored(kind: &str, name: String) -> Self {
        match kind {
            "anonymous" => Self::Anonymous,
            "named" => Self::Named(name),
            _ => Self::Unknown,
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown => f.write_str("unknown role"),
            Self::Anonymous => f.write_str("anonymous"),
            Self::Named(name) => f.write_str(name),
        }
    }
}

text_enum! {
    /// What an exchange is to a try.
    EvidenceRole {
        /// The request the try is about, as it was before anything was changed in it.
        Base = "base",
        Attack = "attack",
        Control = "control",
        Repeat = "repeat",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TryId(String);

impl TryId {
    #[must_use]
    pub fn from_stored(id: String) -> Self {
        Self(id)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for TryId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A try to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTry {
    pub param: ParamRef,
    pub check: Option<Check>,
    pub role: Role,
    pub actor: TryActor,
    pub verdict: Verdict,
    /// An earlier try this one settles: a retest that shows the fix, or a person's decision.
    pub supersedes: Option<TryId>,
    pub run: String,
    pub at_ms: i64,
    /// History ids.
    pub exchanges: Vec<(EvidenceRole, i64)>,
    /// The finding made of this try. A verdict on the finding settles the try.
    pub finding: Option<String>,
}

/// An exchange of a try.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub role: EvidenceRole,
    pub traffic_id: i64,
    /// The exchange is no longer in History.
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TryRecord {
    pub id: TryId,
    pub subject: SubjectId,
    pub param: ParamRef,
    pub check: Option<Check>,
    pub role: Role,
    pub actor: TryActor,
    pub verdict: Verdict,
    pub supersedes: Option<TryId>,
    pub run: String,
    pub at_ms: i64,
    pub exchanges: Vec<Evidence>,
}

/// What stands for one parameter, check and role of an endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub param: ParamRef,
    pub check: String,
    pub role: Role,
    /// The issue nothing superseded, else the newest conclusion, else the newest try. The end of
    /// a deleted finding's issue counts as a conclusion here: nothing older stands over it.
    pub standing: TryRecord,
    /// The newest `no_issue` after a standing issue: shown beside it, never in its place.
    pub later_no_issue: Option<TryRecord>,
}

/// An endpoint with what is known to have been tried on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointLedger {
    pub subject: SubjectRecord,
    /// The concrete endpoints linked to this route, each with the number of its link.
    pub linked: Vec<(SubjectRecord, LinkId)>,
    /// Empty when nothing was tried.
    pub cells: Vec<Cell>,
}

/// The cells of the tries of one endpoint, oldest try first.
fn cells(tries: Vec<TryRecord>) -> Vec<Cell> {
    let superseded: HashSet<TryId> = tries.iter().filter_map(|t| t.supersedes.clone()).collect();
    let mut groups: BTreeMap<(ParamRef, String, Role), Vec<TryRecord>> = BTreeMap::new();
    for tried in tries {
        let check = tried.check.as_ref().map_or("", |c| &c.name).to_string();
        groups
            .entry((tried.param.clone(), check, tried.role.clone()))
            .or_default()
            .push(tried);
    }
    groups
        .into_iter()
        .filter_map(|((param, check, role), mut tries)| {
            let issue = tries
                .iter()
                .rposition(|t| t.verdict == Verdict::Issue && !superseded.contains(&t.id));
            let at = issue
                .or_else(|| {
                    tries.iter().rposition(|t| {
                        (t.verdict.is_conclusion()
                            || t.verdict == Verdict::Unclear(TryReason::FindingDeleted))
                            && !superseded.contains(&t.id)
                    })
                })
                .or_else(|| tries.len().checked_sub(1))?;
            let later_no_issue = issue.and_then(|at| {
                tries[at + 1..]
                    .iter()
                    .rev()
                    .find(|t| t.verdict == Verdict::NoIssue)
                    .cloned()
            });
            Some(Cell {
                param,
                check,
                role,
                standing: tries.swap_remove(at),
                later_no_issue,
            })
        })
        .collect()
}

/// What a finding says of the issues it was made of.
#[derive(Clone, Copy)]
pub(super) struct FindingStand {
    /// Fixed, a false positive or refuted. A dismissal by the proof gate is none of these: its
    /// proof is a try of its own.
    gone: bool,
    /// Verified or exploited.
    proven: bool,
}

/// Where the finding `id` stands. Read it before a write, for [`follow_finding`].
pub(super) fn finding_stand(
    conn: &Connection,
    id: &str,
) -> Result<Option<FindingStand>, StoreError> {
    let stand: Option<(bool, bool, bool)> = conn
        .prepare_cached(
            "SELECT f.lane = 'refuted',
                 lower(trim(f.status)) IN ('fixed', 'false_positive')
                 OR lower(trim(COALESCE(t.triage_status, ''))) IN ('fixed', 'false_positive'),
                 f.lane = 'exploited' OR lower(trim(f.status)) = 'verified'
                 OR lower(trim(COALESCE(t.triage_status, ''))) = 'confirmed'
             FROM findings f LEFT JOIN finding_triage t ON t.finding_id = f.id WHERE f.id = ?1",
        )?
        .query_row([id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .optional()?;
    let Some((refuted, closed, proven)) = stand else {
        return Ok(None);
    };
    Ok(Some(FindingStand {
        gone: closed || (refuted && !super::is_dismissed_by_gate(conn, id)?),
        proven,
    }))
}

/// Make the tries behind the finding `id` say what was just said of it, in the transaction that
/// said it. Only a change from `before` acts: a finding that becomes gone ends the issues it was
/// made of, one that is open again brings them back, and one that becomes verified or exploited
/// makes its leads issues. Any other write leaves what was observed since.
pub(super) fn follow_finding(
    conn: &Connection,
    id: &str,
    actor: &TryActor,
    before: Option<FindingStand>,
) -> Result<(), StoreError> {
    let (Some(before), Some(now)) = (before, finding_stand(conn, id)?) else {
        return Ok(());
    };
    if now.gone && !before.gone {
        end_fixed_finding(conn, id, actor)?;
    } else if !now.gone && before.gone {
        let ended = "t.outcome = 'no_issue' AND t.supersedes IS NOT NULL";
        settle(conn, id, ended, "issue", "", actor)?;
    }
    if !now.gone && now.proven && !before.proven {
        let lead = "t.outcome = 'unclear' AND t.reason = 'lead_only'";
        settle(conn, id, lead, "issue", "", actor)?;
    }
    Ok(())
}

/// End the issues of the finding `id`: what it says of them is that they are gone.
pub(super) fn end_fixed_finding(
    conn: &Connection,
    id: &str,
    actor: &TryActor,
) -> Result<(), StoreError> {
    settle(conn, id, "t.outcome = 'issue'", "no_issue", "", actor)
}

/// End the issues of the finding `id`, which is being deleted: nobody can judge them any more.
pub(super) fn end_deleted_finding(conn: &Connection, id: &str) -> Result<(), StoreError> {
    let reason = TryReason::FindingDeleted;
    settle(
        conn,
        id,
        "t.outcome = 'issue'",
        "unclear",
        reason.as_str(),
        &TryActor::Person,
    )
}

/// Supersede each try linked to the finding `id` that is `held` and that nothing superseded with
/// one of `outcome`, linked to the finding in turn.
fn settle(
    conn: &Connection,
    id: &str,
    held: &str,
    outcome: &str,
    reason: &str,
    actor: &TryActor,
) -> Result<(), StoreError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT t.id FROM links l JOIN tries t ON t.id = l.to_id
         WHERE l.from_kind = 'finding' AND l.from_id = ?1 AND l.to_kind = 'try'
             AND l.state <> 'rejected' AND {held}
             AND NOT EXISTS (SELECT 1 FROM tries s WHERE s.supersedes = t.id)"
    ))?;
    let old: Vec<String> = stmt
        .query_map([id], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    for old in old {
        let new: String = conn.query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))?;
        conn.execute(
            "INSERT INTO tries (id, subject_id, location, param, check_name, check_version,
                 role_kind, role, actor, outcome, reason, supersedes, run, at_ms)
             SELECT ?1, subject_id, location, param, check_name, check_version, role_kind, role,
                 ?3, ?4, ?5, id, '', ?6 FROM tries WHERE id = ?2",
            params![new, old, actor.as_str(), outcome, reason, unix_ms()],
        )?;
        // It rests on what the try it settles rested on.
        conn.execute(
            "INSERT INTO try_exchanges (try_id, traffic_id, traffic_ms, role, deleted)
             SELECT ?1, traffic_id, traffic_ms, role, deleted FROM try_exchanges WHERE try_id = ?2",
            params![new, old],
        )?;
        conn.execute(
            "INSERT INTO links (from_kind, from_id, to_kind, to_id, relation, reason, made_by,
                 state, created_at_ms)
             VALUES ('finding', ?1, 'try', ?2, 'found_by', 'verdict', 'rule', 'inferred', ?3)",
            params![id, new, unix_ms()],
        )?;
    }
    Ok(())
}

impl WorkspaceStore {
    /// Append `tries` on the endpoint of `key`, in one transaction. `label` is the client's name
    /// for an operation.
    ///
    /// # Errors
    /// [`StoreError::Ledger`] when a base exchange is not a request to this endpoint: nothing is
    /// recorded then.
    pub fn record_tries(
        &self,
        key: &EndpointKey,
        label: Option<&str>,
        tries: &[NewTry],
    ) -> Result<Vec<TryId>, StoreError> {
        if tries.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let subject = subject_for(&tx, key, label)?;
        // The exchange alone does not say its operation.
        let bare = key.clone().with_operation(None);
        let mut ids = Vec::with_capacity(tries.len());
        for tried in tries {
            let id: String = tx
                .prepare_cached("SELECT lower(hex(randomblob(16)))")?
                .query_row([], |row| row.get(0))?;
            let (location, param) = tried.param.stored();
            let (role_kind, role) = tried.role.stored();
            let reason = tried.verdict.reason();
            if let Some(finding) = &tried.finding {
                tx.prepare_cached(
                    "INSERT INTO links (from_kind, from_id, to_kind, to_id, relation, reason,
                         made_by, state, created_at_ms)
                     VALUES ('finding', ?1, 'try', ?2, 'found_by', 'recorded', 'rule',
                         'inferred', ?3)",
                )?
                .execute(params![finding, id, tried.at_ms])?;
            }
            tx.prepare_cached(
                "INSERT INTO tries (id, subject_id, location, param, check_name, check_version,
                     role_kind, role, actor, outcome, reason, supersedes, run, at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?
            .execute(params![
                id,
                subject.as_str(),
                location,
                param,
                tried.check.as_ref().map_or("", |c| &c.name),
                tried.check.as_ref().map_or("", |c| &c.version),
                role_kind,
                role,
                tried.actor.as_str(),
                tried.verdict.outcome(),
                reason.as_ref().map_or("", TryReason::as_str),
                tried.supersedes.as_ref().map(TryId::as_str),
                tried.run,
                tried.at_ms,
            ])?;
            for (role, traffic_id) in &tried.exchanges {
                let found: Option<(i64, String, String, String, String)> = tx
                    .prepare_cached(
                        "SELECT timestamp_ms, method, scheme, host, path
                         FROM traffic_exchanges WHERE id = ?1",
                    )?
                    .query_row([traffic_id], |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    })
                    .optional()?;
                if *role == EvidenceRole::Base
                    && let Some((_, method, scheme, host, path)) = &found
                {
                    let sent = EndpointKey::of_stored(method, scheme, host, path);
                    if !sent.is_some_and(|sent| sent == bare || bare.covers(&sent)) {
                        return Err(StoreError::Ledger(format!(
                            "exchange {traffic_id} is not a request to the endpoint of the try"
                        )));
                    }
                }
                tx.prepare_cached(
                    "INSERT OR IGNORE INTO try_exchanges (try_id, traffic_id, traffic_ms, role,
                         deleted)
                     SELECT ?1, ?2, ?3, ?4, ?5 WHERE NOT EXISTS (SELECT 1 FROM try_exchanges
                         WHERE try_id = ?1 AND traffic_id = ?2 AND role = ?4)",
                )?
                .execute(params![
                    id,
                    traffic_id,
                    found.as_ref().map_or(0, |found| found.0),
                    role.as_str(),
                    found.is_none(),
                ])?;
            }
            ids.push(TryId(id));
        }
        tx.commit()?;
        Ok(ids)
    }

    /// Every try, oldest first. An exchange counts as there only when both its id and its time
    /// fit: an id that is in use again is another exchange.
    pub fn tries(&self) -> Result<Vec<TryRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut exchanges: HashMap<String, Vec<Evidence>> = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT e.try_id, e.role, e.traffic_id, e.deleted = 1 OR t.id IS NULL
                 FROM try_exchanges e LEFT JOIN traffic_exchanges t
                     ON t.id = e.traffic_id AND t.timestamp_ms = e.traffic_ms
                 ORDER BY e.rowid",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                exchanges.entry(row.get(0)?).or_default().push(Evidence {
                    role: EvidenceRole::from_stored(&row.get::<_, String>(1)?),
                    traffic_id: row.get(2)?,
                    deleted: row.get(3)?,
                });
            }
        }
        let mut stmt = conn.prepare(
            "SELECT id, subject_id, location, param, check_name, check_version, role_kind, role,
                 actor, outcome, reason, supersedes, run, at_ms
             FROM tries ORDER BY at_ms, rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let name: String = row.get(4)?;
            Ok(TryRecord {
                exchanges: exchanges.remove(&id).unwrap_or_default(),
                id: TryId(id),
                subject: SubjectId::from_stored(row.get(1)?),
                param: ParamRef::from_stored(&row.get::<_, String>(2)?, row.get(3)?),
                check: (!name.is_empty())
                    .then(|| {
                        Ok::<_, rusqlite::Error>(Check {
                            name,
                            version: row.get(5)?,
                        })
                    })
                    .transpose()?,
                role: Role::from_stored(&row.get::<_, String>(6)?, row.get(7)?),
                actor: TryActor::from_stored(&row.get::<_, String>(8)?),
                verdict: Verdict::from_stored(row.get(9)?, row.get(10)?),
                supersedes: row.get::<_, Option<String>>(11)?.map(TryId),
                run: row.get(12)?,
                at_ms: row.get(13)?,
            })
        })?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// Every endpoint with what stands on it, by server and path. A route is shown with the
    /// tries of the concrete endpoints linked to it; a rejected link takes them out. `host`
    /// (`name`, `name:port` or an origin) keeps that host's endpoints.
    pub fn ledger(&self, host: Option<&str>) -> Result<Vec<EndpointLedger>, StoreError> {
        let subjects = self.subjects(None)?;
        let wanted: Option<HashSet<SubjectId>> = match host {
            Some(host) => Some(
                self.subjects(Some(host))?
                    .into_iter()
                    .map(|s| s.id)
                    .collect(),
            ),
            None => None,
        };
        let routes = self.route_links()?;
        let root = |id: &SubjectId| routes.get(id).map_or(id, |(route, _)| route).clone();
        let mut tries: HashMap<SubjectId, Vec<TryRecord>> = HashMap::new();
        for tried in self.tries()? {
            tries.entry(root(&tried.subject)).or_default().push(tried);
        }
        let mut linked: HashMap<SubjectId, Vec<(SubjectRecord, LinkId)>> = HashMap::new();
        let mut roots = Vec::new();
        for subject in subjects {
            match routes.get(&subject.id) {
                Some((route, link)) => linked
                    .entry(route.clone())
                    .or_default()
                    .push((subject, *link)),
                None => roots.push(subject),
            }
        }
        let mut ledger: Vec<EndpointLedger> = roots
            .into_iter()
            .filter(|s| wanted.as_ref().is_none_or(|wanted| wanted.contains(&s.id)))
            .map(|subject| EndpointLedger {
                cells: cells(tries.remove(&subject.id).unwrap_or_default()),
                linked: linked.remove(&subject.id).unwrap_or_default(),
                subject,
            })
            .collect();
        ledger.sort_by_cached_key(|entry| {
            entry.subject.endpoint.as_ref().map(|e| {
                (
                    e.server().map(ToString::to_string),
                    e.template().to_string(),
                    e.method().to_string(),
                )
            })
        });
        Ok(ledger)
    }

    /// The subjects a test has concluded on: a try that says `issue` or `no_issue`, that stands,
    /// and has a base exchange, which was held to be a request to the subject when it was
    /// recorded. A superseded try does not stand, nor does a `no_issue` older than the end of a
    /// deleted finding's issue on the same input.
    pub fn tested_subjects(&self) -> Result<HashSet<SubjectId>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT DISTINCT t.subject_id FROM tries t
             WHERE t.outcome IN ('issue', 'no_issue')
                 AND EXISTS (SELECT 1 FROM try_exchanges e
                     WHERE e.try_id = t.id AND e.role = 'base')
                 AND NOT EXISTS (SELECT 1 FROM tries s WHERE s.supersedes = t.id)
                 AND (t.outcome = 'issue' OR NOT EXISTS (SELECT 1 FROM tries d
                     WHERE d.subject_id = t.subject_id AND d.reason = 'finding_deleted'
                         AND d.location = t.location AND d.param = t.param
                         AND d.check_name = t.check_name AND d.role_kind = t.role_kind
                         AND d.role = t.role AND d.rowid > t.rowid
                         AND NOT EXISTS (SELECT 1 FROM tries s WHERE s.supersedes = d.id)))",
        )?;
        let rows = stmt.query_map([], |row| Ok(SubjectId::from_stored(row.get(0)?)))?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }
}
