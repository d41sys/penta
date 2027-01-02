//! Running a login's steps and its check, and the session they give.

use protect::WrittenHandles;
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use domain::{
    HeaderList, LoginGate, LoginOutcome, SessionCookieRecord, WorkspaceStore, is_csrf_name,
};
use policy::{ActionRisk, PolicyDecision, ScopePolicy};
use protect::HostCertificate;
use serde::Serialize;
use url::{Origin, Url};
use zeroize::Zeroizing;

use super::wire::{Overlay, Secret, marker};
use super::{Login, LoginContext, SessionRegistry, SignInWhy, Slot, secrets};
use crate::audit_config::TokenExtractor;
use crate::group_send::holds_handle;
use crate::replay::{ReplayError, ReplayOptions, ReplayRequest, Wire, replay_once};
use crate::session::{build_cookie_header_for_url, parse_set_cookie};
use crate::suite::ToolSource;
use crate::upstream::ListenerSettings;

/// How often a login waiting on another process looks again.
const BUSY_POLL: Duration = Duration::from_millis(100);

/// How one step of a test went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepResult {
    pub method: String,
    /// The step's URL as stored: a secret in it is a placeholder.
    pub url: String,
    /// The status of its answer, when there was one.
    pub status: Option<u16>,
    pub passed: bool,
}

/// What the check page said.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CheckResult {
    Passed,
    Failed,
    /// No answer, or one that says nothing of the session (429, 5xx).
    Unknown,
    /// The steps did not get that far.
    NotRun,
    /// The login has no check page, so nothing proves it.
    NotProven,
}

/// How far a login whose steps passed is shown to work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Proof {
    /// The check page passed.
    Proven,
    /// There is no check page: a wrong password may look just the same.
    NotProven,
}

/// What "Test login" did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestReport {
    pub steps: Vec<StepResult>,
    pub check: CheckResult,
    pub outcome: Result<Proof, SignInWhy>,
}

/// A signed-in session, in memory only.
#[derive(Clone, Default)]
pub(crate) struct Session {
    jar: BTreeMap<String, SessionCookieRecord>,
    /// Headers the steps' extractors gave.
    headers: Vec<(String, Secret)>,
    /// The extracted tokens without their prefixes.
    extracted: Vec<Secret>,
    pub origins: Vec<Origin>,
}

impl Session {
    pub(crate) fn is_empty(&self) -> bool {
        self.jar.is_empty() && self.headers.is_empty()
    }

    /// The login filled a header that is a credential, not an anti-forgery token, and set a
    /// cookie.
    pub(crate) fn fills_both(&self) -> bool {
        self.headers.iter().any(|(name, _)| !is_csrf_name(name)) && !self.jar.is_empty()
    }

    pub(crate) fn has_cookie(&self, name: &str) -> bool {
        self.jar.values().any(|cookie| cookie.name == name)
    }

    pub(crate) fn has_header(&self, name: &str) -> bool {
        self.headers
            .iter()
            .any(|(held, _)| held.eq_ignore_ascii_case(name))
    }

    /// Every value the session holds, as it is sent.
    pub(crate) fn values(&self) -> impl Iterator<Item = &str> {
        self.jar
            .values()
            .map(|cookie| cookie.value.as_str())
            .chain(self.headers.iter().map(|(_, value)| value.as_str()))
            .chain(self.extracted.iter().map(|value| value.as_str()))
    }

    /// Take the `Set-Cookie` lines of an answer from `url`. With `only_held`, a cookie the
    /// session does not have is left out. Returns whether anything changed.
    pub(crate) fn absorb<'a>(
        &mut self,
        url: &Url,
        lines: impl Iterator<Item = &'a str>,
        now_ms: i64,
        only_held: bool,
    ) -> bool {
        let Some(host) = url.host_str() else {
            return false;
        };
        let mut changed = false;
        for line in lines {
            let Some((name, _)) = line.split(';').next().and_then(|p| p.split_once('=')) else {
                continue;
            };
            let name = name.trim();
            if only_held && !self.has_cookie(name) {
                continue;
            }
            match parse_set_cookie(host, line, now_ms) {
                Some(cookie) => {
                    let held = self.jar.get(&cookie.id).map(|c| c.value.as_str());
                    changed |= held != Some(cookie.value.as_str());
                    self.jar.insert(cookie.id.clone(), cookie);
                }
                // Expired or unreadable: earlier values of the name are gone.
                None => {
                    let before = self.jar.len();
                    self.jar.retain(|_, c| c.name != name);
                    changed |= before != self.jar.len();
                }
            }
        }
        changed
    }

    /// What this session puts on a request to `url` that has these headers. With `past`, a
    /// person typed the request: a value of theirs stays unless the session had it before.
    /// With `keep_own`, a header the request has stays.
    pub(crate) fn overlay(
        &self,
        name: &str,
        url: &str,
        request: &HeaderList,
        tested: &[Slot],
        past: Option<&HashSet<String>>,
        keep_own: bool,
    ) -> Overlay {
        let typed_over = |own: &str| {
            !own.trim().is_empty() && past.is_some_and(|past| !past.contains(own.trim()))
        };
        let mut kept_typed = false;
        let headers =
            self.headers
                .iter()
                .filter(|(header, _)| {
                    if tested.iter().any(
                        |slot| matches!(slot, Slot::Header(t) if t.eq_ignore_ascii_case(header)),
                    ) {
                        return false;
                    }
                    let own = request.get(header).unwrap_or_default();
                    let typed = typed_over(own);
                    kept_typed |= typed;
                    !(keep_own && !own.is_empty()) && !typed
                })
                .cloned()
                .collect();
        let jar: Vec<SessionCookieRecord> = self.jar.values().cloned().collect();
        let own_cookies: Vec<(&str, &str)> = request
            .get_all("cookie")
            .flat_map(|line| line.split(';'))
            .filter_map(|pair| pair.split_once('='))
            .map(|(n, v)| (n.trim(), v.trim()))
            .collect();
        let cookie_tested = |cookie: &str| {
            tested.iter().any(|slot| match slot {
                Slot::Cookie(t) => t == cookie,
                Slot::Header(t) => t.eq_ignore_ascii_case("cookie"),
                Slot::Query(_) | Slot::Body(_) => false,
            })
        };
        let cookies = build_cookie_header_for_url(&jar, url)
            .iter()
            .flat_map(|header| header.split(';'))
            .filter_map(|pair| pair.split_once('='))
            .map(|(n, v)| (n.trim(), v.trim()))
            .filter(|(cookie, _)| {
                if cookie_tested(cookie) {
                    return false;
                }
                let typed = own_cookies
                    .iter()
                    .any(|(n, v)| n == cookie && typed_over(v));
                kept_typed |= typed;
                !typed
            })
            .map(|(n, v)| (n.to_string(), Zeroizing::new(v.to_string())))
            .collect();
        Overlay {
            marker: marker(name),
            headers,
            cookies,
            scrub: self
                .values()
                .map(|value| Zeroizing::new(value.to_string()))
                .collect(),
            cookie_names: self.jar.values().map(|c| c.name.clone()).collect(),
            kept_typed,
        }
    }
}

/// An attempt written down as open; closed when dropped, however the login ends.
struct Attempt<'a> {
    store: &'a WorkspaceStore,
    registry: &'a SessionRegistry,
    key: &'a str,
    id: i64,
    /// A step that may have carried a password may have reached the server: any but a GET or
    /// HEAD with no body and no secret.
    counts: bool,
    open: bool,
}

impl Attempt<'_> {
    fn close(&mut self, ok: bool) {
        if !std::mem::replace(&mut self.open, false) {
            return;
        }
        let outcome = match (ok, self.counts) {
            (true, _) => LoginOutcome::Ok,
            (false, true) => LoginOutcome::Failed,
            (false, false) => LoginOutcome::Cut,
        };
        // An attempt that stays open counts as failed once it is old.
        let _ = self
            .store
            .finish_login(self.id, self.key, outcome, self.registry.now());
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        self.close(false);
    }
}

/// Everything a run gave: each step, the check, and the session or why there is none.
pub(crate) struct Run {
    pub steps: Vec<StepResult>,
    pub check: CheckResult,
    /// The session, and whether the check page proved it.
    pub outcome: Result<(Session, bool), SignInWhy>,
}

impl Run {
    fn refused(why: SignInWhy) -> Self {
        Self {
            steps: Vec::new(),
            check: CheckResult::NotRun,
            outcome: Err(why),
        }
    }
}

/// Whether the scope lets every request of the login go.
fn in_scope(login: &Login, policy: &ScopePolicy) -> bool {
    let steps = login
        .steps
        .iter()
        .map(|step| (step.method.as_str(), step.url.as_str()));
    let page = login
        .check
        .page
        .iter()
        .map(|page| ("GET", page.url.as_str()));
    steps.chain(page).all(|(method, url)| {
        let risk = match method.trim().to_ascii_uppercase().as_str() {
            "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
            _ => ActionRisk::Active,
        };
        matches!(policy.evaluate_url(url, risk), PolicyDecision::Allow)
    })
}

fn step_options<'a>(ctx: &LoginContext<'a>) -> ReplayOptions<'a> {
    ReplayOptions {
        blobs: ctx.blobs,
        bus: ctx.bus,
        vault_broker: ctx.vault_broker,
        actor_label: "operator",
        tool_source: ToolSource::Login,
        ..ReplayOptions::default()
    }
}

/// How long one step may take: what is built in, or longer where the workspace's limits are.
fn step_timeout(registry: &SessionRegistry, store: &WorkspaceStore) -> Duration {
    // Settings that cannot be read stop the step itself.
    ListenerSettings::load(store)
        .map(|settings| settings.timeouts)
        .unwrap_or_default()
        .total(registry.step_timeout)
}

/// Sign in: write the attempt down, run the steps, ask the check page. `trigger` is the origin
/// whose request caused it; `test` is a person's Test login, which a stop does not refuse.
pub(crate) async fn run(
    ctx: &LoginContext<'_>,
    registry: &SessionRegistry,
    login: &Login,
    trigger: Option<Origin>,
    test: bool,
) -> Run {
    let mut values = Vec::with_capacity(login.steps.len());
    for (step, literals) in login.steps.iter().zip(&login.literals) {
        match secrets::values_for(ctx.store, &login.rule_id, step, literals) {
            Ok(Some(held)) => values.push(held),
            // No value, or none that can be read: typing it again says which.
            Ok(None) | Err(_) => return Run::refused(SignInWhy::NeedsSecret),
        }
    }
    let policy = ctx.policy.for_login_step();
    if !in_scope(login, &policy) {
        return Run::refused(SignInWhy::Policy);
    }
    let step_timeout = step_timeout(registry, ctx.store);
    let requests = u32::try_from(login.steps.len() + 1).unwrap_or(u32::MAX);
    // A step's time starts when the pacer lets it go, so one back-off can lie on top.
    let open = step_timeout * requests + Duration::from_millis(policy::MAX_BACKOFF_MS);
    let open_ms = i64::try_from(open.as_millis()).unwrap_or(i64::MAX);
    let id = loop {
        match ctx.store.begin_login(
            &login.key,
            registry.now(),
            open_ms,
            login.max_per_hour,
            test,
        ) {
            Ok(LoginGate::Open(id)) => break id,
            Ok(LoginGate::Busy) => tokio::time::sleep(BUSY_POLL).await,
            Ok(LoginGate::Stopped) => return Run::refused(SignInWhy::Stopped),
            Ok(LoginGate::HourlyLimit { until_ms }) => {
                return Run::refused(SignInWhy::HourlyLimit { until_ms });
            }
            Err(_) => return Run::refused(SignInWhy::Policy),
        }
    };
    let mut attempt = Attempt {
        store: ctx.store,
        registry,
        key: &login.key,
        id,
        counts: false,
        open: true,
    };
    let mut session = Session {
        origins: login
            .steps
            .iter()
            .filter_map(|step| Url::parse(&step.url).ok())
            .map(|url| url.origin())
            .chain(trigger)
            .collect(),
        ..Session::default()
    };
    let mut steps = Vec::with_capacity(login.steps.len());
    let ran = run_steps(
        ctx,
        &policy,
        registry,
        login,
        &values,
        &mut attempt,
        &mut session,
        &mut steps,
    )
    .await;
    let mut check = if login.check.page.is_some() {
        CheckResult::NotRun
    } else {
        CheckResult::NotProven
    };
    let mut outcome = ran;
    if outcome.is_ok()
        && let Some(page) = &login.check.page
    {
        check = ask(
            ctx,
            &policy,
            registry,
            login,
            &session,
            &page.url,
            &page.holds,
        )
        .await;
        if check == CheckResult::Failed {
            outcome = Err(SignInWhy::StillSignedOut);
        }
    }
    // Written with the attempt's end, so that a process that ends has not forgotten it. A
    // person's test adds no failure.
    let unconfirmed = !test && login.counts_at_sign_in() && check != CheckResult::Passed;
    attempt.close(outcome.is_ok() && !unconfirmed);
    Run {
        steps,
        check,
        outcome: outcome.map(|()| (session, check == CheckResult::Passed)),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_steps(
    ctx: &LoginContext<'_>,
    policy: &ScopePolicy,
    registry: &SessionRegistry,
    login: &Login,
    values: &[Vec<(String, Secret)>],
    attempt: &mut Attempt<'_>,
    session: &mut Session,
    results: &mut Vec<StepResult>,
) -> Result<(), SignInWhy> {
    for (index, (step, secrets)) in login.steps.iter().zip(values).enumerate() {
        let number = index + 1;
        results.push(StepResult {
            method: step.method.trim().to_ascii_uppercase(),
            url: step.url.clone(),
            status: None,
            passed: false,
        });
        let url = Url::parse(&step.url).map_err(|_| SignInWhy::Policy)?;
        let request = ReplayRequest {
            method: step.method.trim().to_ascii_uppercase(),
            url: step.url.clone(),
            headers: HeaderList::from_iter(step.headers.iter().cloned()),
            body: step.body.as_bytes().to_vec(),
        };
        let overlay = session.overlay(&login.label, &step.url, &request.headers, &[], None, true);
        let counted_before = attempt.counts;
        // A password need not be in a field known for one.
        attempt.counts |= !matches!(request.method.as_str(), "GET" | "HEAD")
            || !request.body.is_empty()
            || !secrets.is_empty()
            || url.query().is_some()
            || holds_handle(&request.url, &request.headers, &request.body);
        let wire = Wire {
            session: Some(&overlay),
            secrets,
            seal: Some(&step.extractor),
            must_verify: login.certificate(&url) == HostCertificate::MustVerify
                && (!secrets.is_empty() || overlay.sends()),
        };
        let sent = crate::egress::timeout_paced(
            step_timeout(registry, ctx.store),
            replay_once(
                &request,
                policy,
                ctx.store,
                step_options(ctx),
                wire,
                WrittenHandles::of(&request.url, &request.headers, &request.body),
            ),
        )
        .await;
        let (response, received) = match sent {
            // A token may be in the part that never came.
            Ok(Ok((response, _))) if response.cut.is_some() => {
                return Err(SignInWhy::NoAnswer { step: number });
            }
            Ok(Ok(answer)) => answer,
            Ok(Err(
                ReplayError::PolicyDenied(_) | ReplayError::Vault(_) | ReplayError::InvalidUrl(..),
            )) => {
                // Refused before anything was written.
                attempt.counts = counted_before;
                return Err(SignInWhy::Policy);
            }
            Ok(Err(_)) | Err(_) => return Err(SignInWhy::NoAnswer { step: number }),
        };
        if let Some(result) = results.last_mut() {
            result.status = Some(response.status_code);
        }
        let accepted = if step.accept_statuses.is_empty() {
            response.status_code < 400
        } else {
            step.accept_statuses.contains(&response.status_code)
        };
        if !accepted {
            return Err(SignInWhy::Status {
                step: number,
                status: response.status_code,
            });
        }
        let received = received.unwrap_or_default();
        session.absorb(
            &url,
            received.headers.get_all("set-cookie"),
            registry.now(),
            false,
        );
        let token = step
            .extractor
            .extract(&received.headers, &received.body)
            .map_err(|_| SignInWhy::NoToken { step: number })?;
        if let Some((name, value)) = token {
            let prefix = step.extractor.injects().map_or("", |(_, prefix)| prefix);
            let bare = value.strip_prefix(prefix).unwrap_or(&value);
            session.extracted.push(Zeroizing::new(bare.to_string()));
            session
                .headers
                .retain(|(held, _)| !held.eq_ignore_ascii_case(&name));
            session.headers.push((name, Zeroizing::new(value)));
        }
        if let Some(result) = results.last_mut() {
            result.passed = true;
        }
    }
    if session.is_empty() {
        return Err(SignInWhy::NoToken {
            step: login.steps.len(),
        });
    }
    Ok(())
}

/// Ask `url` once, signed in with `session`. `holds` is what only a signed-in page holds;
/// empty when a passed request stands for the check page.
pub(crate) async fn ask(
    ctx: &LoginContext<'_>,
    policy: &ScopePolicy,
    registry: &SessionRegistry,
    login: &Login,
    session: &Session,
    url: &str,
    holds: &str,
) -> CheckResult {
    let request = ReplayRequest {
        method: "GET".to_string(),
        url: url.to_string(),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let Ok(parsed) = Url::parse(url) else {
        return CheckResult::Unknown;
    };
    let overlay = session.overlay(&login.label, url, &request.headers, &[], None, false);
    // Recorded and masked as the answer to a login step is: an account's page holds tokens.
    let wire = Wire {
        session: Some(&overlay),
        must_verify: login.certificate(&parsed) == HostCertificate::MustVerify && overlay.sends(),
        seal: Some(&TokenExtractor::SetCookieOnly),
        ..Wire::default()
    };
    let sent = crate::egress::timeout_paced(
        step_timeout(registry, ctx.store),
        replay_once(
            &request,
            policy,
            ctx.store,
            step_options(ctx),
            wire,
            WrittenHandles::of(&request.url, &request.headers, &request.body),
        ),
    )
    .await;
    let Ok(Ok((response, received))) = sent else {
        return CheckResult::Unknown;
    };
    if response.cut.is_some() {
        return CheckResult::Unknown;
    }
    // Judged as it came: the text the page holds may be a value the record masks.
    let received = received.unwrap_or_default();
    let body = String::from_utf8_lossy(&received.body);
    let status = response.status_code;
    if status == 429 || status >= 500 {
        CheckResult::Unknown
    } else if login.fails(status, &received.headers, &body)
        || (!holds.is_empty() && !((200..300).contains(&status) && body.contains(holds)))
    {
        CheckResult::Failed
    } else {
        CheckResult::Passed
    }
}

/// Run the login of the rule `rule_id` for a person: each step, then the check. It runs while
/// the login is stopped, counts like any attempt, and on success gives the session to use.
/// Only a check page that passes ends a stop.
pub async fn test_login(
    ctx: &LoginContext<'_>,
    registry: &SessionRegistry,
    rule_id: &str,
) -> TestReport {
    let login = crate::session_rules::load_session_rules(ctx.store)
        .ok()
        .and_then(|rules| rules.into_iter().find(|rule| rule.id == rule_id))
        // A rule that is not enabled here was not allowed here.
        .filter(|rule| rule.enabled)
        .and_then(|rule| Login::of(&rule).ok().flatten());
    let Some(login) = login else {
        return TestReport {
            steps: Vec::new(),
            check: CheckResult::NotRun,
            outcome: Err(SignInWhy::Policy),
        };
    };
    let login = std::sync::Arc::new(login);
    let entry = registry.entry(&login);
    let _gate = entry.gate.lock().await;
    let ran = run(ctx, registry, &login, None, true).await;
    // A send as the account refuses a page that passes without a session, so the test does.
    let anyone_passes = match &login.check.page {
        Some(page) if ran.outcome.is_ok() && ran.check == CheckResult::Passed => {
            let policy = ctx.policy.for_login_step();
            let said = ask(
                ctx,
                &policy,
                registry,
                &login,
                &Session::default(),
                &page.url,
                &page.holds,
            )
            .await;
            if said == CheckResult::Failed {
                entry.saw_page_needs_session();
            }
            said == CheckResult::Passed
        }
        _ => false,
    };
    let outcome = match ran.outcome {
        Ok(_) if anyone_passes => Err(SignInWhy::PageProvesNothing),
        // A page that gave no verdict proves nothing.
        Ok(_) if ran.check == CheckResult::Unknown => Err(SignInWhy::StillSignedOut),
        Ok((session, proven)) => {
            if proven {
                let _ = ctx.store.reset_login(&login.key);
            }
            entry.hold(session, registry.now(), proven);
            Ok(if proven {
                Proof::Proven
            } else {
                Proof::NotProven
            })
        }
        Err(why) => Err(why),
    };
    TestReport {
        steps: ran.steps,
        check: ran.check,
        outcome,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cookie_goes_only_where_secure_and_domain_let_it() -> Result<(), url::ParseError> {
        let mut session = Session::default();
        let set_by = Url::parse("https://a.example.test/login")?;
        session.absorb(
            &set_by,
            [
                "locked=1; Secure; Path=/",
                "wide=2; Domain=example.test; Path=/",
            ]
            .into_iter(),
            0,
            false,
        );
        let names = |url: &str| {
            let overlay = session.overlay("n", url, &HeaderList::new(), &[], None, false);
            let mut names: Vec<String> = overlay.cookies.into_iter().map(|(n, _)| n).collect();
            names.sort();
            names
        };

        assert_eq!(names("https://a.example.test/"), ["locked", "wide"]);
        assert_eq!(names("http://a.example.test/"), ["wide"]);
        assert_eq!(names("https://b.example.test/"), ["wide"]);
        assert!(names("https://example.org/").is_empty());
        Ok(())
    }
}
