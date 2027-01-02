//! The requests of a proof that act as an account that signs in by itself. They go by
//! [`send_as`], and every answer a verdict rests on has to come from a session that is still
//! signed in: right after it, and once more when all has been sent. Without that the verdict
//! would be about a visitor, so there is none ([`VerifyError::NotSignedIn`]).

use std::sync::{Mutex, PoisonError};

use domain::{BlobStore, WorkspaceStore};
use policy::ScopePolicy;
use proxy::{
    AccountLogin, AccountSend, AnsweredBy, Caller, LoginContext, LoginUsers, ReplayError,
    ReplayOptions, ReplayRequest, SessionRegistry, SignInMode, Standing, ToolSource, Upstream,
    account_login, confirm_standing, login_users, send_as,
};
use url::Url;

use super::{
    Observation, PocProof, PocRequest, REQUEST_TIMEOUT, VerifyError, observed, time_for,
    wire_request,
};

/// Who a proof's account requests are sent as, and what has answered them.
pub(crate) struct Acting<'a> {
    store: &'a WorkspaceStore,
    blobs: Option<&'a BlobStore>,
    sessions: &'a SessionRegistry,
    caller: Caller,
    answered: Mutex<Vec<Answered>>,
    /// The first account that could not be used, so a caller that reads every failed send
    /// alike still knows.
    refused: Mutex<Option<String>>,
}

#[derive(Clone)]
struct Answered {
    account: std::sync::Arc<AccountLogin>,
    by: AnsweredBy,
    url: Url,
}

fn not_signed_in(account: &str, why: impl Into<String>) -> VerifyError {
    VerifyError::NotSignedIn {
        account: account.to_string(),
        why: why.into(),
    }
}

/// Why an answer is not known to be the account's.
fn unconfirmed(standing: Standing, doubt: Option<&'static str>) -> &'static str {
    match (standing, doubt) {
        (_, Some(doubt)) => doubt,
        (Standing::Dead, None) => "its session ended before the check was done",
        _ => "its check page did not say whether it was still signed in",
    }
}

/// The accounts the requests of `proof` are sent as.
fn accounts(proof: &PocProof) -> impl Iterator<Item = (&str, &str)> {
    [&proof.attack, &proof.control]
        .into_iter()
        .filter_map(|request| Some((request.account.as_deref()?, request.url.as_str())))
        .chain(
            proof
                .victim
                .as_ref()
                .and_then(|victim| Some((victim.account.as_deref()?, proof.attack.url.as_str()))),
        )
}

/// Whether any request of `proof` is sent as an account.
pub(super) fn acts(proof: &PocProof) -> bool {
    accounts(proof).next().is_some()
}

impl<'a> Acting<'a> {
    pub(crate) fn new(
        store: &'a WorkspaceStore,
        blobs: Option<&'a BlobStore>,
        sessions: &'a SessionRegistry,
        caller: Caller,
    ) -> Self {
        Self {
            store,
            blobs,
            sessions,
            caller,
            answered: Mutex::default(),
            refused: Mutex::default(),
        }
    }

    /// Why an account could not be used, when one could not.
    pub(super) fn refusal(&self) -> Option<String> {
        self.refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn account(&self, name: &str, url: &Url) -> Result<AccountLogin, VerifyError> {
        account_login(self.store, name, url)
            .map_err(|why| not_signed_in(name, why.to_string()))?
            .ok_or_else(|| not_signed_in(name, "no enabled login names it any more"))
    }

    /// Whose users the logins of the two accounts sign in.
    pub(super) fn users(&self, first: &str, second: &str) -> Result<LoginUsers, VerifyError> {
        login_users(self.store, first, second).map_err(VerifyError::InvalidSpec)
    }

    /// Every account `proof` names can still be taken up, so that nothing is sent for a proof
    /// that cannot be run whole.
    pub(super) fn check(&self, proof: &PocProof) -> Result<(), VerifyError> {
        for (name, url) in accounts(proof) {
            let url = Url::parse(url)
                .map_err(|e| VerifyError::InvalidSpec(format!("invalid target URL: {e}")))?;
            self.account(name, &url)?;
        }
        Ok(())
    }

    fn send_with<'s>(&'s self, policy: &'s ScopePolicy) -> AccountSend<'s> {
        AccountSend {
            ctx: LoginContext {
                policy,
                store: self.store,
                blobs: self.blobs,
                bus: None,
                vault_broker: None,
            },
            sessions: self.sessions,
            caller: self.caller.clone(),
            sign_in: SignInMode::May,
            refused: &|_| false,
            tested: &[],
        }
    }

    /// Send `req` as the account `name`, and keep the answer only while it is known to be the
    /// account's. Returns it with its History row.
    pub(super) async fn send(
        &self,
        policy: &ScopePolicy,
        name: &str,
        req: &PocRequest,
        upstream: Option<&Upstream>,
    ) -> Result<(Observation, i64), VerifyError> {
        let sent = self.send_confirmed(policy, name, req, upstream).await;
        if let Err(error @ VerifyError::NotSignedIn { .. }) = &sent {
            self.refused
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_or_insert_with(|| error.to_string());
        }
        sent
    }

    async fn send_confirmed(
        &self,
        policy: &ScopePolicy,
        name: &str,
        req: &PocRequest,
        upstream: Option<&Upstream>,
    ) -> Result<(Observation, i64), VerifyError> {
        let url = Url::parse(&req.url)
            .map_err(|e| VerifyError::InvalidSpec(format!("invalid target URL: {e}")))?;
        let account = std::sync::Arc::new(self.account(name, &url)?);
        let request: ReplayRequest = wire_request(req);
        let options = ReplayOptions {
            blobs: self.blobs,
            actor_label: "verify_poc",
            tool_source: ToolSource::Agent,
            upstream,
            ..ReplayOptions::default()
        };
        let answer = proxy::timeout_paced(
            time_for(REQUEST_TIMEOUT, self.store, upstream),
            send_as(&account, &request, self.send_with(policy), options),
        )
        .await
        .map_err(|_| VerifyError::Replay("the request timed out".to_string()))?
        .map_err(|error| match error {
            ReplayError::SignIn { why, .. } => not_signed_in(name, why.to_string()),
            other => VerifyError::Replay(other.to_string()),
        })?;
        let (standing, doubt) = match answer.standing {
            Some(standing) => (standing, answer.doubt),
            None => confirm_standing(&account, answer.by, &url, &self.send_with(policy)).await,
        };
        if standing != Standing::Alive {
            return Err(not_signed_in(name, unconfirmed(standing, doubt)));
        }
        self.answered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Answered {
                account,
                by: answer.by,
                url,
            });
        observed(answer.response)
    }

    /// Ask once more, when everything has been sent, whether each session that answered is
    /// still the account's. One account may have ended another's.
    pub(crate) async fn confirm_all(&self, policy: &ScopePolicy) -> Result<(), VerifyError> {
        let mut answered = self
            .answered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        // One question for each session and origin.
        answered.dedup_by(|a, b| {
            a.by == b.by && a.account.name() == b.account.name() && a.url.origin() == b.url.origin()
        });
        for Answered { account, by, url } in &answered {
            let (standing, doubt) =
                confirm_standing(account, *by, url, &self.send_with(policy)).await;
            if standing != Standing::Alive {
                return Err(not_signed_in(account.name(), unconfirmed(standing, doubt)));
            }
        }
        Ok(())
    }
}
