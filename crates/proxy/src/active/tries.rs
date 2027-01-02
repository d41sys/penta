//! What the audit writes into the ledger of tries: one answer for each check on each input,
//! and a reason for every input it did not get to. A check is clean only when an attack was sent
//! and answered.

use domain::{
    Check, EvidenceRole, NewTry, ParamLocation, ParamRef, Role, TryActor, TryReason, Verdict,
    WorkspaceStore,
};

use super::{AuditRequest, InsertionKind, InsertionPoint, ProofExchange};
use crate::authz::{SavedIdentities, request_role};
use crate::scan_report::UntestedReason;
use crate::traffic_schema::{RequestSubject, request_subjects};

/// Attack exchanges one try cites.
const MAX_CITED: usize = 16;

/// What one check saw while it ran.
#[derive(Debug, Default)]
pub(super) struct Watch {
    /// The exchanges of its probes that were answered.
    pub attacks: Vec<i64>,
    /// Why a probe got no answer.
    pub missed: Option<UntestedReason>,
    /// Why an answered probe says nothing: see [`unanswered`].
    pub unheard: Option<TryReason>,
    /// The answers change by themselves, so there was nothing to compare with.
    pub unstable: bool,
}

pub(super) fn param_of(point: Option<&InsertionPoint>) -> ParamRef {
    let Some(point) = point else {
        return ParamRef::Whole;
    };
    let location = match point.kind {
        InsertionKind::Query => ParamLocation::Query,
        InsertionKind::Form | InsertionKind::Multipart => ParamLocation::Form,
        InsertionKind::Json => ParamLocation::Json,
        InsertionKind::Xml => ParamLocation::Xml,
        InsertionKind::Cookie => ParamLocation::Cookie,
        InsertionKind::Header => ParamLocation::Header,
        InsertionKind::PathSegment => {
            return ParamRef::PathSegment(u32::try_from(point.position).unwrap_or(u32::MAX));
        }
    };
    ParamRef::named(location, &point.name)
}

const fn reason_of(reason: UntestedReason) -> TryReason {
    match reason {
        UntestedReason::NoAnswer => TryReason::NoAnswer,
        UntestedReason::CallbacksUnknown => TryReason::CallbacksUnknown,
        UntestedReason::BudgetSpent => TryReason::BudgetSpent,
        UntestedReason::Stopped => TryReason::Stopped,
        UntestedReason::NotSent
        | UntestedReason::UnsafeAsAccount
        | UntestedReason::FormAsAccount
        | UntestedReason::Refused
        | UntestedReason::FormDestroys
        | UntestedReason::RequestDestroys
        | UntestedReason::Unreadable
        | UntestedReason::Gone
        | UntestedReason::NotRead
        | UntestedReason::AnswerNotFound => TryReason::Blocked,
        UntestedReason::Unstable | UntestedReason::Untimed => TryReason::UnstableResponse,
        UntestedReason::OverRequestLimit => TryReason::OverRequestLimit,
        UntestedReason::Repeated => TryReason::Repeated,
        UntestedReason::RarelyUseful => TryReason::RarelyUseful,
        UntestedReason::SignInFailed => TryReason::SessionExpired,
    }
}

/// The tries of one request, written together.
pub(super) struct RequestTries {
    subjects: Vec<RequestSubject>,
    run: String,
    /// The exchange of the request as it was, once one was answered.
    pub base: Option<i64>,
    /// Why a negative result on this request says nothing.
    pub refusal: Option<TryReason>,
    /// As whom the request was sent.
    pub role: Role,
    tries: Vec<NewTry>,
}

impl RequestTries {
    pub(super) fn new(request: &AuditRequest, run: &str, identities: &SavedIdentities) -> Self {
        Self::of(
            request_subjects(&request.method, &request.url, &request.body),
            run,
            request_role(
                &request.method,
                &request.url,
                &request.headers,
                &request.body,
                identities,
            ),
        )
    }

    /// The tries of a request known by what it asked for.
    pub(super) fn of(subjects: Vec<RequestSubject>, run: &str, role: Role) -> Self {
        Self {
            role,
            subjects,
            run: run.to_string(),
            base: None,
            refusal: None,
            tries: Vec::new(),
        }
    }

    /// Append a try of `check` on `point`, whose attack exchanges are `exchanges`.
    fn add(
        &mut self,
        point: Option<&InsertionPoint>,
        check: Option<&str>,
        verdict: Verdict,
        exchanges: impl IntoIterator<Item = (EvidenceRole, i64)>,
    ) {
        let base = self.base.map(|id| (EvidenceRole::Base, id));
        self.tries.push(NewTry {
            param: param_of(point),
            check: check.map(|name| Check {
                name: name.to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            }),
            role: Role::Unknown,
            actor: TryActor::Scanner,
            verdict,
            supersedes: None,
            finding: None,
            run: self.run.clone(),
            at_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
            exchanges: base.into_iter().chain(exchanges).collect(),
        });
    }

    /// The inputs no check got to.
    pub(super) fn not_run(&mut self, points: &[InsertionPoint], reason: UntestedReason) {
        for point in points {
            self.add(Some(point), None, Verdict::NotRun(reason_of(reason)), []);
        }
    }

    /// The request as a whole was not got to.
    pub(super) fn request_not_run(&mut self, reason: UntestedReason) {
        self.add(None, None, Verdict::NotRun(reason_of(reason)), []);
    }

    /// An issue `check` found, proven by `proof`.
    pub(super) fn issue(
        &mut self,
        point: Option<&InsertionPoint>,
        check: &str,
        lead: bool,
        proof: &[ProofExchange],
    ) {
        let verdict = if lead {
            Verdict::Unclear(TryReason::LeadOnly)
        } else {
            Verdict::Issue
        };
        let exchanges = proof.iter().map(|exchange| {
            let role = match exchange.role {
                super::ExchangeRole::Attack => EvidenceRole::Attack,
                super::ExchangeRole::Control => EvidenceRole::Control,
                super::ExchangeRole::Repeat => EvidenceRole::Repeat,
                super::ExchangeRole::Base => EvidenceRole::Base,
            };
            (role, exchange.traffic_id)
        });
        self.add(point, Some(check), verdict, exchanges);
    }

    /// The finding made of the issue last added.
    pub(super) fn found(&mut self, finding: Option<String>) {
        if let Some(tried) = self.tries.last_mut()
            && tried.verdict == Verdict::Issue
        {
            tried.finding = finding;
        }
    }

    /// What `check` came to when it found nothing. A check that sent nothing and missed nothing
    /// did not apply: that is no try.
    pub(super) fn clean(&mut self, point: Option<&InsertionPoint>, check: &str, watch: &Watch) {
        let answered = !watch.attacks.is_empty();
        let verdict = if let Some(missed) = watch.missed {
            if answered {
                Verdict::Unclear(reason_of(missed))
            } else {
                Verdict::NotRun(reason_of(missed))
            }
        } else if watch.unstable {
            Verdict::Unclear(TryReason::UnstableResponse)
        } else if !answered {
            return;
        } else if let Some(refusal) = &self.refusal {
            Verdict::Unclear(refusal.clone())
        } else if let Some(reason) = &watch.unheard {
            Verdict::Unclear(reason.clone())
        } else {
            Verdict::NoIssue
        };
        let cited = watch.attacks.iter().take(MAX_CITED);
        self.add(
            point,
            Some(check),
            verdict,
            cited.map(|id| (EvidenceRole::Attack, *id)),
        );
    }

    /// Write what there is for every endpoint of the request, each in one transaction, and
    /// start over. `Err` says why it could not be written.
    pub(super) fn write(&mut self, store: &WorkspaceStore) -> Result<(), String> {
        let mut tries = std::mem::take(&mut self.tries);
        for tried in &mut tries {
            tried.role = self.role.clone();
        }
        for subject in &self.subjects {
            store
                .record_tries(&subject.key, subject.label.as_deref(), &tries)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}
