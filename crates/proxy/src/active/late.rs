//! Callbacks that come once the scan that caused them is over: each payload a scan sends is
//! written down with what it tests, so the issue is made of its callback hours later, or after a
//! restart, as it would have been in time.

use std::sync::{Mutex, PoisonError};

use domain::{
    Actor, EventBus, EventKind, OastAttempt, OastCallbackRecord, OastPayload, ParamRef, Role,
    StoreError, WorkspaceStore,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::tries::param_of;
use super::{
    AuditIssue, AuditRequest, CheckId, ProofExchange, RequestTries, insertion_points, persist,
};
use crate::oast_hit::shown_received;
use crate::traffic_schema::RequestSubject;

/// A callback this long after its payload was last sent is told of: nobody waits for it any more.
const LATE_AFTER_MS: i64 = 2 * 60 * 1000;
/// A payload that is called again and again is told of once in this time.
const TOLD_FOR_MS: u64 = 60 * 60 * 1000;
/// Inputs of one request looked through for a payload.
const MAX_INPUTS: usize = 10_000;
/// How far the clock of a callback server may be from this computer's.
const CLOCKS_APART_MS: i64 = 10 * 60 * 1000;
/// Requests an issue cites when any of several may have caused its callback.
const MAX_CARRIERS: usize = 5;
/// Received text an issue quotes.
const MAX_QUOTED: usize = 300;

/// What a payload tests, as the scan that made it wrote it down.
#[derive(Serialize, Deserialize)]
pub(super) struct Tested {
    /// The issue a callback makes, with what follows in its detail and without its exchange.
    pub issue: AuditIssue,
    /// What the request asked for, which the ledger knows it by.
    pub subjects: Vec<RequestSubject>,
    /// The exchange of the request as it was.
    pub base: Option<i64>,
    /// The input was moved to another place than the request has it in.
    pub moved: bool,
    pub role: TestedAs,
}

#[derive(Serialize, Deserialize)]
pub(super) enum TestedAs {
    Unknown,
    Anonymous,
    Named(String),
}

impl From<&Role> for TestedAs {
    fn from(role: &Role) -> Self {
        match role {
            Role::Unknown => Self::Unknown,
            Role::Anonymous => Self::Anonymous,
            Role::Named(name) => Self::Named(name.clone()),
        }
    }
}

impl From<TestedAs> for Role {
    fn from(role: TestedAs) -> Self {
        match role {
            TestedAs::Unknown => Self::Unknown,
            TestedAs::Anonymous => Self::Anonymous,
            TestedAs::Named(name) => Self::Named(name),
        }
    }
}

/// The first callback the payload `id` caused. One that only repeats the id in what it says was
/// not caused by it.
pub(super) fn called(
    store: &WorkspaceStore,
    id: &str,
) -> Result<Option<OastCallbackRecord>, StoreError> {
    Ok(store
        .oast_hits_of(id)?
        .into_iter()
        .rev()
        .map(|hit| hit.callback)
        .find(|hit| {
            hit.token.eq_ignore_ascii_case(id) || hit.path.to_ascii_lowercase().contains(id)
        }))
}

/// What an issue says of the callback that proves it. `server` is the callback server it came
/// to, empty for this computer's own listeners.
pub(super) fn detail_of(hit: &OastCallbackRecord, server: &str) -> String {
    let quote = |text: &str| shown_received(text, MAX_QUOTED);
    let (path, method) = (quote(&hit.path), quote(&hit.method));
    let from = if hit.remote_addr.is_empty() {
        "an address that is not known".to_string()
    } else {
        quote(&hit.remote_addr)
    };
    let (dns, other) = if server.is_empty() {
        (
            "the DNS callback catcher".to_string(),
            "the callback catcher".to_string(),
        )
    } else {
        let server = format!("the callback server {}", quote(server));
        (server.clone(), server)
    };
    if hit.label == "dns" {
        format!("The server looked up {path} ({method}) at {dns} from {from}.")
    } else {
        format!("The server made a {method} request for {path} to {other} from {from}.")
    }
}

/// The proof of an issue the callback `hit` makes: every request that may have caused it. None is
/// left where History lost them; the callback still says what it says.
pub(super) fn proof(
    store: &WorkspaceStore,
    id: &str,
    hit: &OastCallbackRecord,
    of_server: bool,
) -> Result<Vec<ProofExchange>, StoreError> {
    let attempts = store.oast_attempts(&[id])?;
    Ok(possible_attempts(hit, &attempts, of_server)
        .into_iter()
        .take(MAX_CARRIERS)
        .map(|sent| ProofExchange::attack(sent.traffic_id))
        .collect())
}

/// Make of a callback to `payload` what its scan would have made of it.
fn settle(store: &WorkspaceStore, payload: &OastPayload) -> Option<String> {
    static SETTLING: Mutex<()> = Mutex::new(());
    let _settling = SETTLING.lock().unwrap_or_else(PoisonError::into_inner);
    let payload = store.oast_payload(&payload.id).ok()??;
    if payload.settled {
        return None;
    }
    let hit = called(store, &payload.id).ok()??;
    let tested: Tested = serde_json::from_str(&payload.probe_json).ok()?;
    let mut issue = tested.issue;
    issue.exchanges = proof(store, &payload.id, &hit, !payload.server.is_empty()).ok()?;
    issue.detail = detail_of(&hit, &payload.server) + &issue.detail;
    // An exchange that was erased since cannot be cited.
    let base = tested
        .base
        .filter(|id| matches!(store.get_traffic_by_id(*id), Ok(Some(_))));
    if let Some(base) = base {
        issue = issue.beside(base);
    }
    let (finding, stored) = persist(store, &issue)?;
    // Evidence that could not be attached is tried again with the next callback.
    if stored.is_ok() {
        store.settle_oast_payload(&payload.id).ok()?;
    }

    let mut ledger = RequestTries::of(tested.subjects, &payload.run, tested.role.into());
    ledger.base = base.filter(|_| !tested.moved);
    ledger.issue(
        Some(&issue.insertion_point),
        issue.check.slug(),
        false,
        &issue.exchanges,
    );
    ledger.found(Some(finding.clone()));
    // The issue stands without its line in the ledger.
    let _ = ledger.write(store);
    Some(finding)
}

fn announce(bus: &EventBus, finding: &str) {
    bus.publish_with_payload(
        Actor::System,
        EventKind::FindingCandidate,
        "A late callback proved an issue of an earlier scan".to_string(),
        json!({ "finding_id": finding }),
    );
}

/// Make the issues of every callback that came to a scan no longer under way.
pub fn settle_callbacks(store: &WorkspaceStore, bus: Option<&EventBus>) {
    for payload in store.unsettled_oast_payloads().unwrap_or_default() {
        if store.is_oast_run_under_way(&payload.run) {
            continue;
        }
        if let (Some(finding), Some(bus)) = (settle(store, &payload), bus) {
            announce(bus, &finding);
        }
    }
}

/// See to the callback just written as `id`: an issue of a scan that is over is made now.
/// `true` when the callback is late and the person is to be told.
pub(crate) fn callback_came(store: &WorkspaceStore, bus: &EventBus, id: i64) -> bool {
    let Ok(Some(hit)) = store.oast_hit(id) else {
        return false;
    };
    let payload = hit
        .payload_id
        .and_then(|payload| store.oast_payload(&payload).ok().flatten());
    let Some(payload) = payload else {
        return false;
    };
    if store.is_oast_run_under_way(&payload.run) {
        return false;
    }
    if !payload.run.is_empty()
        && let Some(finding) = settle(store, &payload)
    {
        announce(bus, &finding);
    }
    // By when they came, not when they were read: several may be fetched together.
    let came = hit.callback.timestamp_ms;
    let told = store.oast_hits_of(&payload.id).is_ok_and(|hits| {
        hits.iter().any(|earlier| {
            earlier.callback.id < id && came.abs_diff(earlier.callback.timestamp_ms) < TOLD_FOR_MS
        })
    });
    let sent = store
        .oast_attempts(&[&payload.id])
        .ok()
        .and_then(|attempts| attempts.first().map(|sent| sent.sent_ms))
        .unwrap_or(payload.created_at_ms);
    !told && (!payload.run.is_empty() || crate::now_ms() - sent > LATE_AFTER_MS)
}

/// What a scan tested with a payload, and where it put it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallbackTest {
    pub check: CheckId,
    pub param: ParamRef,
}

/// What the scan that made `payload` tested; `None` for a payload a person asked for.
#[must_use]
pub fn callback_test(payload: &OastPayload) -> Option<CallbackTest> {
    let tested: Tested = serde_json::from_str(&payload.probe_json).ok()?;
    Some(CallbackTest {
        check: tested.issue.check,
        param: param_of(Some(&tested.issue.insertion_point)),
    })
}

/// The input of `request` that holds the payload `id`; `None` where none is seen to.
#[must_use]
pub fn payload_place(request: &AuditRequest, id: &str) -> Option<ParamRef> {
    let headers: Vec<String> = request
        .headers
        .iter()
        .map(|(name, _)| name.to_string())
        .collect();
    insertion_points(request, &headers, MAX_INPUTS)
        .into_iter()
        .find(|point| point.base_value.to_ascii_lowercase().contains(id))
        .map(|point| param_of(Some(&point)))
}

/// The requests the callback `hit` may come from, newest first: those sent before it came. A
/// callback server (`of_server`) says when by its own clock, so one sent shortly after that is
/// possible too. All of them when none was: then a clock was set back.
#[must_use]
pub fn possible_attempts<'a>(
    hit: &OastCallbackRecord,
    attempts: &'a [OastAttempt],
    of_server: bool,
) -> Vec<&'a OastAttempt> {
    let by = hit
        .timestamp_ms
        .saturating_add(if of_server { CLOCKS_APART_MS } else { 0 });
    let before: Vec<_> = attempts.iter().filter(|sent| sent.sent_ms <= by).collect();
    if before.is_empty() {
        attempts.iter().collect()
    } else {
        before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_is_ruled_out_only_by_clocks_that_can_tell() {
        let sent = |traffic_id, sent_ms| OastAttempt {
            payload_id: "aaaaaaaaaaaaaaaaaaa1".to_string(),
            traffic_id,
            tool: domain::TrafficTool::Repeater,
            sent_ms,
            method: "GET".to_string(),
            host: "app.test".to_string(),
            path: "/".to_string(),
        };
        let minute = 60_000;
        let attempts = [sent(3, 30 * minute), sent(2, 11 * minute), sent(1, minute)];
        let at = |timestamp_ms, of_server| {
            let hit = OastCallbackRecord {
                id: 1,
                token: String::new(),
                label: String::new(),
                method: String::new(),
                path: String::new(),
                headers_json: String::new(),
                body_preview: String::new(),
                remote_addr: String::new(),
                timestamp_ms,
            };
            possible_attempts(&hit, &attempts, of_server)
                .iter()
                .map(|sent| sent.traffic_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(at(10 * minute, false), [1]);
        assert_eq!(at(10 * minute, true), [2, 1], "its clock may be behind");
        assert_eq!(at(0, false), [3, 2, 1]);
    }
}
