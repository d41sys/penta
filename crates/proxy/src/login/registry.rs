//! One session per login, shared by everything that sends in a workspace.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use domain::{HeaderList, WorkspaceStore};
use policy::{Effect, request_effect};
use protect::ResponseRedactor;
use url::{Origin, Url};

use super::engine::{self, CheckResult, Session};
use super::wire::Overlay;
use super::{Login, LoginContext, LoginUse, SignIn, SignInWhy, Slot, can_prove, select};
use crate::replay::{ReplayRequest, ReplayResponse};

/// Longest wait for the answer to one step or check of a login.
const STEP_TIMEOUT: Duration = Duration::from_secs(30);

type Clock = dyn Fn() -> i64 + Send + Sync;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
pub(crate) struct State {
    session: Option<Arc<Session>>,
    /// Counts every change of the session.
    revision: u64,
    /// Counts the logins that ran.
    epoch: u64,
    /// Why the last login failed.
    failed: Option<SignInWhy>,
    /// Neither a check page nor a resend has shown the session to work.
    unproven: bool,
    /// The check page fails without a session, so passing it says something.
    page_needs_session: bool,
    /// The failed login this session stands for is counted, when it was not at sign-in.
    counted: bool,
    /// The origins earlier sessions were made for.
    origins: Vec<Origin>,
    signed_in_at: i64,
    /// Requests that failed their check again after a resend: they cause no more logins.
    refused: HashSet<blake3::Hash>,
    /// A request that failed, was sent again under this session and passed: known to need it,
    /// it is the check page of a login that has none.
    passed: Option<ReplayRequest>,
    /// Every value a session of this login has had.
    past: HashSet<String>,
}

impl State {
    /// The session held is one nothing has proven, and is about to be dropped or was refused:
    /// count the failed login it stands for, once. One counted when it signed in is not
    /// counted again ([`Login::counts_at_sign_in`]).
    fn count_unproven(&mut self, store: &WorkspaceStore, login: &Login, now_ms: i64) {
        if !login.counts_at_sign_in()
            && self.session.is_some()
            && self.unproven
            && !std::mem::replace(&mut self.counted, true)
        {
            let _ = store.count_failed_login(&login.key, now_ms);
        }
    }

    fn remember(&mut self) {
        if let Some(session) = &self.session {
            self.past
                .extend(session.values().map(|value| value.to_string()));
        }
    }
}

/// The shared state of one rule's login.
pub(crate) struct Entry {
    digest: blake3::Hash,
    /// Held while signing in: one at a time.
    pub gate: tokio::sync::Mutex<()>,
    state: Mutex<State>,
}

impl Entry {
    /// Counts the logins that ran.
    pub(super) fn epoch(&self) -> u64 {
        locked(&self.state).epoch
    }

    /// Why a login that ran after `epoch` failed.
    pub(super) fn failed_since(&self, epoch: u64) -> Option<SignInWhy> {
        let state = locked(&self.state);
        state.failed.clone().filter(|_| state.epoch != epoch)
    }

    /// There is a session, and it is not the one of `revision`.
    pub(super) fn has_session_after(&self, revision: u64) -> bool {
        let state = locked(&self.state);
        state.session.is_some() && state.revision != revision
    }

    /// `request` failed again after a resend: it causes no more logins under this session.
    pub(super) fn refuse(&self, request: blake3::Hash) {
        locked(&self.state).refused.insert(request);
    }

    pub(super) fn is_refused(&self, request: &blake3::Hash) -> bool {
        locked(&self.state).refused.contains(request)
    }

    /// The check page turned the session of `revision` away: it is not sent again, and the
    /// next request signs in.
    pub(super) fn expire(&self, revision: u64) {
        let mut state = locked(&self.state);
        if state.revision == revision {
            state.session = None;
            state.revision += 1;
        }
    }

    /// The check page has been seen to fail without a session.
    pub(super) fn page_needs_session(&self) -> bool {
        locked(&self.state).page_needs_session
    }

    pub(super) fn saw_page_needs_session(&self) {
        locked(&self.state).page_needs_session = true;
    }

    /// When the login that gave the session ran, by the registry's clock; `None` when `revision` is no longer the session held: how old it is, is not known.
    pub(super) fn signed_in_at(&self, revision: u64) -> Option<i64> {
        let state = locked(&self.state);
        (state.revision == revision).then_some(state.signed_in_at)
    }

    pub(crate) fn hold(&self, mut session: Session, now_ms: i64, proven: bool) {
        let mut state = locked(&self.state);
        // Another origin's login does not take the session from those signed in before.
        for origin in std::mem::take(&mut session.origins) {
            if !state.origins.contains(&origin) {
                state.origins.push(origin);
            }
        }
        session.origins.clone_from(&state.origins);
        state.session = Some(Arc::new(session));
        state.revision += 1;
        state.epoch += 1;
        state.failed = None;
        state.unproven = !proven;
        state.counted = false;
        state.signed_in_at = now_ms;
        state.refused.clear();
        state.passed = None;
        state.remember();
    }
}

/// The sessions of a workspace's logins, held in memory by whoever holds the workspace.
pub struct SessionRegistry {
    clock: Box<Clock>,
    logins: Mutex<HashMap<String, Arc<Entry>>>,
    pub(crate) step_timeout: Duration,
}

impl fmt::Debug for SessionRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRegistry").finish_non_exhaustive()
    }
}

impl Default for SessionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// A request's hold on a login: the session it goes out with.
pub struct Lease<'a> {
    pub(super) ctx: LoginContext<'a>,
    pub(super) login: Arc<Login>,
    pub(super) entry: Arc<Entry>,
    url: String,
    pub(super) session: Option<Arc<Session>>,
    pub(super) revision: u64,
    pub(super) epoch: u64,
    /// The session was signed in for this request.
    fresh: bool,
    /// This is the second send of the request.
    resent: bool,
    /// The request keeps a credential the person typed: its answer says nothing against the
    /// login.
    pub(crate) typed: bool,
}

impl fmt::Debug for Lease<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("login", &self.login.name)
            .finish_non_exhaustive()
    }
}

/// What to do with a judged answer.
#[derive(Debug)]
pub enum Next<'a> {
    /// Keep the answer.
    Keep,
    /// Send the request once more with this session, and judge that answer too.
    Resend(Lease<'a>),
}

/// [`Next`], telling apart an answer that failed the check and was not cleared.
pub(crate) enum Judged<'a> {
    Clean,
    Dead,
    Resend(Lease<'a>),
}

impl Lease<'_> {
    /// What the lease puts on a request that has these headers. `past` marks one a person
    /// typed.
    pub(crate) fn overlay(&self, request: &HeaderList, tested: &[Slot], typed: bool) -> Overlay {
        let Some(session) = &self.session else {
            return Overlay::default();
        };
        let past = typed.then(|| locked(&self.entry.state).past.clone());
        session.overlay(
            &self.login.label,
            &self.url,
            request,
            tested,
            past.as_ref(),
            false,
        )
    }

    /// The certificate of the lease's URL must verify before the session goes to it.
    pub(crate) fn must_verify(&self) -> bool {
        Url::parse(&self.url)
            .is_ok_and(|url| self.login.certificate(&url) == protect::HostCertificate::MustVerify)
    }

    /// Put the session on `headers`, over nothing in `tested`, and return what scrubs its
    /// values from anything that comes back.
    pub fn apply(&self, headers: &mut HeaderList, tested: &[Slot]) -> ResponseRedactor {
        let overlay = self.overlay(headers, tested, false);
        overlay.put(&mut HeaderList::new(), headers);
        ResponseRedactor::from_secrets(overlay.scrub)
    }

    /// A covered answer that sets a session cookie again changes the session.
    pub(crate) fn absorb(&mut self, set_cookies: &HeaderList, now_ms: i64) {
        let (Ok(url), Some(_)) = (Url::parse(&self.url), &self.session) else {
            return;
        };
        let mut state = locked(&self.entry.state);
        let Some(held) = &state.session else {
            return;
        };
        let mut next = Session::clone(held);
        if next.absorb(&url, set_cookies.get_all("set-cookie"), now_ms, true) {
            let same = state.revision == self.revision;
            if next.is_empty() {
                state.count_unproven(self.ctx.store, &self.login, now_ms);
            }
            state.session = (!next.is_empty()).then(|| Arc::new(next));
            state.revision += 1;
            state.remember();
            // Its own change is not another's: a failed answer still calls for a login.
            if same {
                self.revision = state.revision;
                self.session = state.session.clone();
            }
        }
    }

    /// The session has been seen to work: it counts for no failed login.
    pub(super) fn proven(&self) {
        let mut state = locked(&self.entry.state);
        if state.unproven && state.revision == self.revision {
            state.unproven = false;
            let _ = self.ctx.store.reset_login(&self.login.key);
        }
    }

    /// Whether `tested` names a part of the request the session fills.
    pub(super) fn tests_filled(&self, tested: &[Slot]) -> bool {
        tested.iter().any(|slot| {
            let session = self.session.as_deref();
            match slot {
                Slot::Cookie(name) => session.is_some_and(|s| s.has_cookie(name)),
                Slot::Header(name) if name.eq_ignore_ascii_case("cookie") => {
                    session.is_some_and(|s| s.values().next().is_some())
                }
                Slot::Header(name) => {
                    session.is_some_and(|s| s.has_header(name))
                        || self.login.steps.iter().any(|step| {
                            step.extractor
                                .injects()
                                .is_some_and(|(filled, _)| filled.eq_ignore_ascii_case(name))
                        })
                }
                Slot::Query(_) | Slot::Body(_) => false,
            }
        })
    }
}

pub(super) fn digest_of(request: &ReplayRequest) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    for part in [
        request.method.as_bytes(),
        request.url.as_bytes(),
        request.headers.to_json().as_bytes(),
        &request.body,
    ] {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize()
}

pub(super) fn reads(request: &ReplayRequest) -> bool {
    matches!(
        request_effect(
            &request.method,
            &request.url,
            request.headers.iter(),
            &request.body,
        ),
        Effect::Read
    )
}

impl SessionRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        })
    }

    /// A registry that takes the time, in milliseconds since 1970, from `clock`.
    #[must_use]
    pub fn with_clock(clock: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        Self {
            clock: Box::new(clock),
            logins: Mutex::default(),
            step_timeout: STEP_TIMEOUT,
        }
    }

    pub(crate) fn now(&self) -> i64 {
        (self.clock)()
    }

    /// The state of `login`; a changed login starts with none.
    pub(crate) fn entry(&self, login: &Login) -> Arc<Entry> {
        let mut logins = locked(&self.logins);
        if let Some(entry) = logins.get(&login.rule_id)
            && entry.digest == login.digest
        {
            return Arc::clone(entry);
        }
        let entry = Arc::new(Entry {
            digest: login.digest,
            gate: tokio::sync::Mutex::new(()),
            state: Mutex::default(),
        });
        logins.insert(login.rule_id.clone(), Arc::clone(&entry));
        entry
    }

    /// Whether `headers` carry a value of the session `account`'s login holds now: a cookie
    /// or a token, whole. Values under 8 characters are shared by too much to tell by.
    #[must_use]
    pub fn holds_session_of(&self, account: &super::AccountLogin, headers: &HeaderList) -> bool {
        let login = account.login();
        let Some(entry) = locked(&self.logins).get(&login.rule_id).cloned() else {
            return false;
        };
        if entry.digest != login.digest {
            return false;
        }
        let Some(session) = locked(&entry.state).session.clone() else {
            return false;
        };
        let sent: Vec<&str> = headers
            .iter()
            .flat_map(|(_, value)| value.split(';'))
            .flat_map(|part| {
                let part = part.trim();
                [
                    Some(part),
                    part.split_once('=').map(|(_, value)| value),
                    part.split_once(' ').map(|(_, token)| token.trim()),
                ]
            })
            .flatten()
            .collect();
        session
            .values()
            .any(|held| held.len() >= 8 && sent.contains(&held))
    }

    pub(crate) fn signed_in_at(&self, login: &Login) -> Option<(i64, bool)> {
        let entry = locked(&self.logins).get(&login.rule_id).cloned()?;
        if entry.digest != login.digest {
            return None;
        }
        let state = locked(&entry.state);
        state
            .session
            .is_some()
            .then_some((state.signed_in_at, !state.unproven))
    }

    /// The session to send a request for `url` with, or `None` when no login covers it. By
    /// account it signs in first; under the rules a request without a session goes as it is.
    ///
    /// # Errors
    /// When the account's login cannot sign in, or does not reach `url`.
    pub async fn lease<'a>(
        &self,
        ctx: &LoginContext<'a>,
        who: LoginUse<'_>,
        url: &str,
    ) -> Result<Option<Lease<'a>>, SignIn> {
        if who == LoginUse::Off {
            return Ok(None);
        }
        let rules = crate::session_rules::load_session_rules(ctx.store).map_err(|_| SignIn {
            account: match who {
                LoginUse::Account(account) => account.to_string(),
                _ => String::new(),
            },
            why: SignInWhy::Policy,
            answer: None,
        })?;
        let Some(login) = select(&rules, who, None, url, None)? else {
            return Ok(None);
        };
        let first = matches!(who, LoginUse::Account(_));
        self.lease_for(ctx, Arc::new(login), url, first)
            .await
            .map(Some)
    }

    /// The lease of `login` for `url`; with `sign_in`, a session is there before it returns.
    pub(crate) async fn lease_for<'a>(
        &self,
        ctx: &LoginContext<'a>,
        login: Arc<Login>,
        url: &str,
        sign_in: bool,
    ) -> Result<Lease<'a>, SignIn> {
        let entry = self.entry(&login);
        let (session, revision, epoch) = {
            let state = locked(&entry.state);
            (state.session.clone(), state.revision, state.epoch)
        };
        let mut lease = Lease {
            ctx: *ctx,
            login,
            entry,
            url: url.to_string(),
            session,
            revision,
            epoch,
            fresh: false,
            resent: false,
            typed: false,
        };
        let parsed = Url::parse(url).ok();
        if lease.session.is_none() && sign_in {
            let entry = Arc::clone(&lease.entry);
            let _gate = entry.gate.lock().await;
            if locked(&entry.state).epoch == lease.epoch {
                lease.fresh = true;
                self.sign_in(&lease, parsed.as_ref())
                    .await
                    .map_err(|why| lease.login.refused(why))?;
            } else if let Some(why) = locked(&entry.state).failed.clone() {
                return Err(lease.login.refused(why));
            }
            self.refresh(&mut lease);
        }
        // Without hosts the session stays with the origins it was made for.
        if let (Some(url), Some(session)) = (&parsed, &lease.session)
            && !lease.login.covers(url, Some(session))
        {
            lease.session = None;
        }
        Ok(lease)
    }

    pub(super) fn refresh(&self, lease: &mut Lease<'_>) {
        let state = locked(&lease.entry.state);
        lease.session.clone_from(&state.session);
        lease.revision = state.revision;
        lease.epoch = state.epoch;
    }

    /// Run the login and keep what it gave. The caller holds the entry's gate.
    pub(super) async fn sign_in(
        &self,
        lease: &Lease<'_>,
        url: Option<&Url>,
    ) -> Result<(), SignInWhy> {
        // Counted before the next one is made.
        locked(&lease.entry.state).count_unproven(lease.ctx.store, &lease.login, self.now());
        let ran = Box::pin(engine::run(
            &lease.ctx,
            self,
            &lease.login,
            url.map(Url::origin),
            false,
        ))
        .await;
        match ran.outcome {
            Ok((session, proven)) => {
                if proven {
                    let _ = lease.ctx.store.reset_login(&lease.login.key);
                }
                lease.entry.hold(session, self.now(), proven);
                Ok(())
            }
            // Refused by this caller's scope, which another's may allow.
            Err(SignInWhy::Policy) => Err(SignInWhy::Policy),
            Err(why) => {
                let mut state = locked(&lease.entry.state);
                state.session = None;
                state.revision += 1;
                state.epoch += 1;
                state.failed = Some(why.clone());
                Err(why)
            }
        }
    }

    /// Judge the answer to `sent`, which went out under `lease`: keep it, or send again with a
    /// new session.
    ///
    /// # Errors
    /// When the session is gone and the login cannot sign in again.
    pub async fn judge<'a>(
        &self,
        lease: Lease<'a>,
        sent: &ReplayRequest,
        answer: &ReplayResponse,
    ) -> Result<Next<'a>, SignIn> {
        Ok(match self.judged(lease, sent, answer, &[]).await? {
            Judged::Clean | Judged::Dead => Next::Keep,
            Judged::Resend(lease) => Next::Resend(lease),
        })
    }

    pub(crate) async fn judged<'a>(
        &self,
        lease: Lease<'a>,
        sent: &ReplayRequest,
        answer: &ReplayResponse,
        tested: &[Slot],
    ) -> Result<Judged<'a>, SignIn> {
        // An answer to a test of what the session fills says nothing of the session.
        if lease.tests_filled(tested) {
            return Ok(Judged::Clean);
        }
        let login = Arc::clone(&lease.login);
        let entry = Arc::clone(&lease.entry);
        if !login.fails(answer.status_code, &answer.headers, &answer.body_utf8) {
            // Only the request that failed, sent again, shows anything about the session.
            if lease.resent && !lease.typed && lease.session.is_some() {
                let mut state = locked(&entry.state);
                if lease.fresh
                    && state.unproven
                    && state.revision == lease.revision
                    && can_prove(answer.status_code)
                {
                    state.unproven = false;
                    let _ = lease.ctx.store.reset_login(&login.key);
                }
                if login.check.page.is_none() && state.passed.is_none() && reads(sent) {
                    state.passed = Some(sent.clone());
                }
            }
            return Ok(Judged::Clean);
        }
        let digest = digest_of(sent);
        {
            let mut state = locked(&entry.state);
            // A session made for this request, or resent under, that nothing has proven: the
            // login failed. Counted once a session, and no second login for this request.
            if (lease.fresh || lease.resent) && state.unproven && lease.session.is_some() {
                state.refused.insert(digest);
                if !lease.typed && state.epoch == lease.epoch {
                    state.count_unproven(lease.ctx.store, &login, self.now());
                }
                return Ok(Judged::Dead);
            }
            if lease.resent {
                // The check page showed the session works: the refusal is the request's own.
                return Ok(if state.unproven {
                    Judged::Dead
                } else {
                    Judged::Clean
                });
            }
        }
        let again = reads(sent) || matches!(answer.status_code, 401 | 403);
        let _gate = entry.gate.lock().await;
        let (changed, refused, probe) = {
            let state = locked(&entry.state);
            if state.epoch != lease.epoch
                && let Some(why) = &state.failed
            {
                return Err(login.refused(why.clone()));
            }
            let probe = login
                .check
                .page
                .as_ref()
                .map(|page| (page.url.clone(), page.holds.clone()))
                .or_else(|| {
                    state
                        .passed
                        .as_ref()
                        .map(|passed| (passed.url.clone(), String::new()))
                });
            (
                state.session.is_some() && state.revision != lease.revision,
                state.refused.contains(&digest),
                probe,
            )
        };
        let url = Url::parse(&lease.url).ok();
        let mut next = Lease {
            fresh: false,
            resent: true,
            session: None,
            url: lease.url.clone(),
            login: Arc::clone(&login),
            entry: Arc::clone(&entry),
            ..lease
        };
        if !changed {
            if refused {
                return Ok(Judged::Dead);
            }
            let (session, unproven) = {
                let state = locked(&entry.state);
                (state.session.clone(), state.unproven)
            };
            // One that does not go to this origin was not on the request: nothing to ask of it.
            let session = session.filter(|session| {
                url.as_ref()
                    .is_none_or(|url| login.covers(url, Some(session)))
            });
            // Signing in again for a request that would not be sent again proves nothing, nor does
            // one that keeps what the person typed, whose answer is never counted.
            if session.is_some() && unproven && (!again || lease.typed) {
                return Ok(Judged::Dead);
            }
            if let Some(session) = &session {
                match &probe {
                    Some((page, holds)) => {
                        let policy = next.ctx.policy.for_login_step();
                        let said =
                            engine::ask(&next.ctx, &policy, self, &login, session, page, holds)
                                .await;
                        match said {
                            CheckResult::Passed => {
                                // Without a check page a passed request was asked, which
                                // is not what counts such a login.
                                if login.counts_at_sign_in() {
                                    next.proven();
                                }
                                return Ok(Judged::Clean);
                            }
                            CheckResult::Failed => {}
                            _ => return Ok(Judged::Dead),
                        }
                    }
                    // Without a page a refusal costs at most the logins that are to spare:
                    // the last strike is never spent on one.
                    None => {
                        let record =
                            next.ctx
                                .store
                                .login_record(&login.key, self.now(), login.max_per_hour);
                        if record
                            .is_ok_and(|r| r.failures_in_a_row + 1 >= domain::LOGIN_STOPS_AFTER)
                        {
                            return Err(login.refused(SignInWhy::StillSignedOut));
                        }
                    }
                }
            }
            // With no check page only the request sent again can show the login works.
            if login.check.page.is_none() && !again {
                return Ok(Judged::Dead);
            }
            self.sign_in(&next, url.as_ref())
                .await
                .map_err(|why| login.refused(why))?;
            next.fresh = true;
        }
        self.refresh(&mut next);
        if let (Some(url), Some(session)) = (&url, &next.session)
            && !login.covers(url, Some(session))
        {
            return Ok(Judged::Dead);
        }
        Ok(if again {
            Judged::Resend(next)
        } else {
            Judged::Dead
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::WorkspaceStore;
    use policy::ScopePolicy;

    #[test]
    fn a_replaced_session_does_not_take_the_age_of_the_new_one() {
        let entry = Entry {
            digest: blake3::hash(b""),
            gate: tokio::sync::Mutex::new(()),
            state: Mutex::default(),
        };
        entry.hold(Session::default(), 1_000, true);
        let old = locked(&entry.state).revision;
        assert_eq!(entry.signed_in_at(old), Some(1_000));

        entry.hold(Session::default(), 90_000, true);
        let new = locked(&entry.state).revision;

        assert_eq!(entry.signed_in_at(old), None);
        assert_eq!(entry.signed_in_at(new), Some(90_000));
    }

    #[tokio::test]
    async fn a_step_that_never_answers_ends_at_its_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let rule = serde_json::from_value(serde_json::json!({
            "id": "r", "name": "slow", "enabled": true, "tools": ["repeater"], "url_scope": "",
            "actions": [{
                "kind": "login_macro",
                "steps": [{
                    "method": "GET", "url": format!("http://{addr}/login"), "headers": [],
                    "body": "", "extractor": {"kind": "set_cookie_only"}
                }],
                "check": {"invalid_statuses": [401], "invalid_body_regex": ""}
            }]
        }))?;
        crate::session_rules::save_session_rules(&store, &[rule])?;
        let mut registry = SessionRegistry::new();
        registry.step_timeout = Duration::from_millis(100);
        let ctx = LoginContext {
            policy: &policy,
            store: &store,
            blobs: None,
            bus: None,
            vault_broker: None,
        };

        let report = tokio::time::timeout(
            Duration::from_secs(5),
            crate::login::test_login(&ctx, &registry, "r"),
        )
        .await?;

        assert_eq!(report.outcome, Err(SignInWhy::NoAnswer { step: 1 }));
        Ok(())
    }

    #[tokio::test]
    async fn waiting_for_the_pace_is_not_part_of_a_steps_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.read(&mut [0_u8; 4096]).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nSet-Cookie: s=1\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let rule = serde_json::from_value(serde_json::json!({
            "id": "r", "name": "busy", "enabled": true, "tools": ["repeater"], "url_scope": "",
            "actions": [{
                "kind": "login_macro",
                "steps": [{
                    "method": "GET", "url": format!("http://{addr}/login"), "headers": [],
                    "body": "", "extractor": {"kind": "set_cookie_only"}
                }],
                "check": {"invalid_statuses": [401], "invalid_body_regex": ""}
            }]
        }))?;
        crate::session_rules::save_session_rules(&store, &[rule])?;
        let mut registry = SessionRegistry::new();
        registry.step_timeout = Duration::from_millis(500);
        let ctx = LoginContext {
            policy: &policy,
            store: &store,
            blobs: None,
            bus: None,
            vault_broker: None,
        };
        let pacer = policy::EgressPacer::new(policy::PaceConfig::default());
        pacer.record_status(&addr.to_string(), 429, Some("1"));
        let controls =
            crate::ProxyPipelineControls::default().with_pacer(std::sync::Arc::new(pacer));

        let report = crate::with_workspace_controls(
            controls,
            crate::login::test_login(&ctx, &registry, "r"),
        )
        .await;

        assert!(report.outcome.is_ok());
        Ok(())
    }
}
