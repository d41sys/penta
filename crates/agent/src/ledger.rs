//! What the agent's own claims and proofs write into the ledger of tries.

use std::time::{SystemTime, UNIX_EPOCH};

use domain::blobs::BlobStore;
use domain::{
    Check, EndpointKey, EvidenceRole, HeaderList, NewTry, ParamRef, Role, StoreError,
    TrafficRecord, TryActor, TryReason, Verdict, WorkspaceStore,
};
use protect::AgentVaultBroker;
use proxy::encoding::unpack_body;
use proxy::traffic_schema::{
    MAX_BODY_BYTES, RequestSubject, baseline_refusal, record_url, request_subjects,
};

use crate::proof_gate::{FindingDraft, GateError, GateOutcome};
use crate::verifier::VerifyError;

/// The endpoints the recorded exchange was a request to. A body that cannot be read leaves the
/// operation unsaid.
pub(crate) fn exchange_subjects(
    blobs: Option<&BlobStore>,
    exchange: &TrafficRecord,
) -> Vec<RequestSubject> {
    let mut body = exchange
        .request_blob_hash
        .as_deref()
        .zip(blobs)
        .and_then(|(hash, blobs)| blobs.get(hash).ok())
        .unwrap_or_default();
    // A body kept compressed names its operation once unpacked.
    if let Ok(mut headers) = HeaderList::from_json(&exchange.request_headers_json) {
        unpack_body(&mut headers, &mut body, MAX_BODY_BYTES);
    }
    request_subjects(&exchange.method, &record_url(exchange), &body)
}

/// The server of `exchange`, as an endpoint key shows it.
fn record_url_server(exchange: &TrafficRecord) -> Option<String> {
    EndpointKey::of_record(exchange)?
        .server()
        .map(ToString::to_string)
}

/// Why the server refused the request of `exchange` itself, when it did.
fn refusal_of(exchange: &TrafficRecord) -> Option<TryReason> {
    let headers = HeaderList::from_json(&exchange.response_headers_json).ok();
    let location = headers.as_ref().and_then(|headers| headers.get("location"));
    baseline_refusal(
        &record_url(exchange),
        exchange.status_code,
        location.unwrap_or_default(),
    )
}

/// As whom a claim or a proof was tried.
pub(crate) enum TriedAs<'a> {
    /// The role the call named.
    Stated(&'a Role),
    /// Whatever role's handle the cited exchanges carry, which this vault can name.
    Carried(&'a AgentVaultBroker),
}

impl TriedAs<'_> {
    /// The role of `sent`: the one every one of them was sent as, unknown otherwise.
    fn role(&self, sent: &[&TrafficRecord]) -> Role {
        let vault = match self {
            Self::Stated(role) => return (*role).clone(),
            Self::Carried(vault) => vault,
        };
        let as_whom = |exchange: &&TrafficRecord| {
            let headers = HeaderList::from_json(&exchange.request_headers_json).ok()?;
            headers
                .iter()
                .find_map(|(_, value)| vault.role_of(value))
                .map(Role::Named)
                .or_else(|| {
                    vault
                        .sent_anonymously(exchange.id)
                        .then_some(Role::Anonymous)
                })
        };
        let mut roles = sent.iter().map(as_whom);
        match roles.next().flatten() {
            Some(role) if roles.all(|other| other.as_ref() == Some(&role)) => role,
            _ => Role::Unknown,
        }
    }
}

/// What a claim or a proof came to.
pub(crate) struct Claimed<'a> {
    pub role: TriedAs<'a>,
    pub check: &'a str,
    pub actor: TryActor,
    pub verdict: Verdict,
    /// The finding it reports, which a verdict on it settles the try by.
    pub finding: Option<&'a str>,
}

/// Write one try for each endpoint the `bases` were requests to, citing them as its base and the
/// `attacks` on the same server as attacks. Without a base there is no endpoint to say it of,
/// and nothing is written.
pub(crate) fn record_on(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bases: &[TrafficRecord],
    attacks: &[TrafficRecord],
    claimed: &Claimed<'_>,
) -> Result<(), StoreError> {
    let mut groups: Vec<(RequestSubject, Vec<&TrafficRecord>)> = Vec::new();
    for exchange in bases {
        for subject in exchange_subjects(blobs, exchange) {
            match groups.iter_mut().find(|(s, _)| s.key == subject.key) {
                Some((_, cited)) => cited.push(exchange),
                None => groups.push((subject, vec![exchange])),
            }
        }
    }
    let at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    for (subject, cited) in groups {
        // "No issue" read off nothing but refusals says nothing of the endpoint.
        let mut verdict = claimed.verdict.clone();
        if verdict == Verdict::NoIssue
            && let Some(refusals) = cited
                .iter()
                .map(|exchange| refusal_of(exchange))
                .collect::<Option<Vec<_>>>()
            && let Some(refusal) = refusals.into_iter().next()
        {
            verdict = Verdict::Unclear(refusal);
        }
        let same_server: Vec<&TrafficRecord> = attacks
            .iter()
            .filter(|e| record_url_server(e) == subject.key.server().map(ToString::to_string))
            .collect();
        // What was attacked with says who tried; a claim that cites only the request as it
        // was sent was tried as that request.
        let role = claimed.role.role(if same_server.is_empty() {
            &cited
        } else {
            &same_server
        });
        let tried = NewTry {
            param: ParamRef::Whole,
            check: Some(Check {
                name: claimed.check.to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            }),
            role,
            actor: claimed.actor.clone(),
            verdict,
            supersedes: None,
            finding: claimed.finding.map(str::to_string),
            run: String::new(),
            at_ms,
            exchanges: cited
                .iter()
                .map(|e| (EvidenceRole::Base, e.id))
                .chain(same_server.iter().map(|e| (EvidenceRole::Attack, e.id)))
                .collect(),
        };
        store.record_tries(&subject.key, subject.label.as_deref(), &[tried])?;
    }
    Ok(())
}

/// What the proof gate's answer says was tried. Nothing when the proof did not run.
fn proof_verdict(outcome: &Result<GateOutcome, GateError>) -> Option<Verdict> {
    let unproven = Verdict::Unclear(TryReason::ProofDidNotHold);
    match outcome {
        Ok(GateOutcome::Verified { .. }) => Some(Verdict::Issue),
        Ok(GateOutcome::Dismissed { report, .. }) => report.as_ref().map(|_| unproven),
        Ok(GateOutcome::Open { note, .. }) => {
            crate::proof_gate::proof_ran(note).then_some(unproven)
        }
        Err(GateError::Verify(VerifyError::PolicyDenied(_))) => {
            Some(Verdict::NotRun(TryReason::Blocked))
        }
        Err(GateError::Verify(VerifyError::Http(_) | VerifyError::Replay(_))) => {
            Some(Verdict::NotRun(TryReason::NoAnswer))
        }
        Err(_) => None,
    }
}

/// Record what the proof of `draft` came to, on the endpoint of its control request: the
/// request without the payload.
pub(crate) fn record_proof(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    draft: &FindingDraft,
    outcome: &Result<GateOutcome, GateError>,
    tried_as: &Role,
) -> Result<(), StoreError> {
    let finding = match outcome {
        Ok(GateOutcome::Verified { finding, .. }) => Some(finding.id.as_str()),
        _ => None,
    };
    let (Some(verdict), Some(cited)) = (proof_verdict(outcome), &draft.counterevidence) else {
        return Ok(());
    };
    let Some(control) = store.get_traffic_by_id(cited.control_traffic_id)? else {
        return Ok(());
    };
    record_on(
        store,
        blobs,
        std::slice::from_ref(&control),
        &[],
        &Claimed {
            role: TriedAs::Stated(tried_as),
            check: &draft.cwe,
            actor: TryActor::Proof,
            verdict,
            finding,
        },
    )
}

/// What to add to an answer whose result stands although the ledger of tries refused it.
pub(crate) fn not_recorded(why: &StoreError) -> String {
    format!(" What was tried could not be recorded: {why}")
}

#[cfg(test)]
mod tests {
    use domain::TrafficScheme;

    use super::*;

    #[test]
    fn no_issue_read_off_refusals_only_is_unclear() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let answered = |path: &str, status_code, location: &str| {
            let id = store.record_traffic(&TrafficRecord {
                method: "GET".into(),
                host: "a.test".into(),
                path: path.into(),
                scheme: TrafficScheme::Https,
                status_code,
                request_headers_json: "[]".into(),
                response_headers_json: format!(r#"[["location","{location}"]]"#),
                ..TrafficRecord::default()
            })?;
            store.get_traffic_by_id(id)
        };
        for (path, exchanges, expected) in [
            ("/a", vec![(401, "")], "unclear baseline_401"),
            ("/b", vec![(403, ""), (404, "")], "unclear baseline_403"),
            ("/c", vec![(302, "/login")], "unclear session_expired"),
            ("/d", vec![(403, ""), (200, "")], "no_issue "),
        ] {
            let mut cited = Vec::new();
            for (status, location) in exchanges {
                cited.extend(answered(path, status, location)?);
            }
            let claimed = Claimed {
                role: TriedAs::Stated(&Role::Unknown),
                check: "IDOR",
                actor: TryActor::Agent,
                verdict: Verdict::NoIssue,
                finding: None,
            };
            record_on(&store, None, &cited, &[], &claimed)?;
            let tried = store.tries()?.pop().ok_or("no try")?;
            let reason = tried.verdict.reason();
            let said = format!(
                "{} {}",
                tried.verdict.outcome(),
                reason.as_ref().map_or("", TryReason::as_str)
            );
            assert_eq!(said, expected, "{path}");
        }
        Ok(())
    }

    #[test]
    fn a_compressed_body_still_names_its_operation() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("penta-ledger-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let blobs = BlobStore::open(&dir)?;
        // `{"query":"{ me }"}`, gzipped.
        let body = [
            31, 139, 8, 0, 0, 0, 0, 0, 0, 255, 171, 86, 42, 44, 77, 45, 170, 84, 178, 82, 170, 86,
            200, 77, 85, 168, 85, 170, 5, 0, 170, 158, 223, 37, 18, 0, 0, 0,
        ];
        let exchange = TrafficRecord {
            method: "POST".into(),
            host: "a.test".into(),
            path: "/graphql".into(),
            scheme: TrafficScheme::Https,
            request_blob_hash: Some(blobs.put(&body, &domain::blobs::pin())?),
            request_headers_json: r#"[["content-encoding","gzip"]]"#.into(),
            ..TrafficRecord::default()
        };
        let subjects = exchange_subjects(Some(&blobs), &exchange);
        assert!(
            subjects.iter().all(|s| s.key.operation().is_some()),
            "{subjects:?}"
        );
        Ok(())
    }
}
