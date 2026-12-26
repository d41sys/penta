//! What an authorization check writes into the ledger: one try for each identity it was asked
//! to run, also for those nothing was sent for.

use domain::{
    Check, EvidenceRole, NewTry, ParamRef, Role, StoreError, TryActor, TryReason, Verdict,
    WorkspaceStore,
};

use super::{AuthzConfig, AuthzIdentity, AuthzOriginal};
use crate::replay::ReplayError;
use crate::traffic_schema::request_subjects;

fn role(identity: Option<&AuthzIdentity>) -> Role {
    identity.map_or(Role::Anonymous, |i| Role::Named(i.name.clone()))
}

/// The tries of one check, in the order the identities are run.
#[derive(Default)]
pub(super) struct Recorder {
    tries: Vec<(Role, Verdict, Option<i64>)>,
}

impl Recorder {
    pub(super) fn add(
        &mut self,
        identity: Option<&AuthzIdentity>,
        verdict: Verdict,
        replayed: Option<i64>,
    ) {
        self.tries.push((role(identity), verdict, replayed));
    }

    /// Say `reason` of every identity that was not come to, and write them all.
    pub(super) fn finish(
        mut self,
        store: &WorkspaceStore,
        original: &AuthzOriginal<'_>,
        runs: &[Option<&AuthzIdentity>],
        reason: TryReason,
    ) -> Result<(), String> {
        for identity in runs.iter().skip(self.tries.len()) {
            self.add(*identity, Verdict::NotRun(reason.clone()), None);
        }
        let at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        let tries: Vec<NewTry> = self
            .tries
            .into_iter()
            .map(|(role, verdict, replayed)| {
                let base = original.traffic_id.map(|id| (EvidenceRole::Base, id));
                let attack = replayed.map(|id| (EvidenceRole::Attack, id));
                NewTry {
                    param: ParamRef::Whole,
                    check: Some(Check {
                        name: "authorization".into(),
                        version: env!("CARGO_PKG_VERSION").into(),
                    }),
                    role,
                    actor: TryActor::Authz,
                    verdict,
                    supersedes: None,
                    finding: None,
                    run: String::new(),
                    at_ms,
                    exchanges: base.into_iter().chain(attack).collect(),
                }
            })
            .collect();
        let request = original.request;
        for subject in request_subjects(&request.method, &request.url, &request.body) {
            let write = |tries: &[NewTry]| {
                store.record_tries(&subject.key, subject.label.as_deref(), tries)
            };
            match write(&tries) {
                // The request to test is not the one the named exchange holds, as after an edit:
                // the exchange is no evidence of these tries.
                Err(StoreError::Ledger(_)) => {
                    let mut without = tries.clone();
                    for tried in &mut without {
                        tried
                            .exchanges
                            .retain(|(role, _)| *role != EvidenceRole::Base);
                    }
                    write(&without)
                }
                written => written,
            }
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// The check was refused before any identity was run.
pub(super) fn refused(
    store: &WorkspaceStore,
    original: &AuthzOriginal<'_>,
    identities: &[AuthzIdentity],
    config: &AuthzConfig,
    reason: TryReason,
) -> Result<(), ReplayError> {
    let runs: Vec<Option<&AuthzIdentity>> = identities
        .iter()
        .map(Some)
        .chain(config.test_unauthenticated.then_some(None))
        .collect();
    Recorder::default()
        .finish(store, original, &runs, reason)
        .map_err(ReplayError::Store)
}
