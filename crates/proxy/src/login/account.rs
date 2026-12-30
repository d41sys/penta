//! Acting as an account that stays signed in: a saved identity or vault role that an enabled
//! login names. [`send_as`] is the one way to send as such an account. It takes everyone else's
//! session off the request, puts the account's own on at the wire, and says what is known of that
//! session after the answer.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use domain::{HeaderList, WorkspaceStore, is_credential_header, is_csrf_name};
use url::Url;

use super::engine::{self, CheckResult, Session};
use super::registry::{Lease, digest_of, reads};
use super::wire::{is_form, marker, strip_markers, text_has_marker as holds_marker_text};
use super::{
    Login, LoginContext, LoginState, SessionRegistry, SignInWhy, Slot, action_of, can_prove,
    login_state,
};
use crate::audit_config::TokenExtractor;
use crate::authz::roles::{self, ANONYMOUS, fits};
use crate::authz::says_token_invalid;
use crate::credential_names::{is_credential_name, normalized_name};
use crate::egress::ProxyPipelineControls;
use crate::group_send::holds_handle;
use crate::intercept::STATIC_FILE_EXTENSIONS;
use crate::replay::{
    ReplayError, ReplayOptions, ReplayRequest, ReplayResponse, Wire, replay_once, stoppable,
};
use crate::session_rules::{LoginStep, SessionAction, SessionRule, load_session_rules};

/// How often one agent run, or an MCP server in any hour, may sign one account in.
const RUN_SIGN_INS: u32 = 3;
const HOUR_MS: i64 = 3_600_000;

/// How long a session may be taken to hold on the word of a check page that passes, when the
/// login fills a header and a cookie and the answer is a bare 401: the page may look only at
/// the cookie, which can outlive a token.
const FRESH_MS: i64 = 60_000;

const PAGE_NOT_PROVEN: &str = "whether its check page needs a session is not known yet";
const PAGE_ELSEWHERE: &str = "its check page is not on the same site as the tested address \
                              (scheme, host and port): pick a check page there";
const PAGE_BY_COOKIE: &str = "its check page may have passed by the session cookie alone: name a \
                              check page that needs the token";
const TOKEN_INVALID: &str = "the answer says its token is not valid, though its check page passes";

/// An account that signs in by itself, taken up for one URL.
pub struct AccountLogin {
    login: Arc<Login>,
    /// The hosts its role is held to; empty when it has no entry.
    role_hosts: Vec<String>,
    /// The headers its saved identity sends that are no credential.
    pub(crate) headers: Vec<(String, String)>,
    foreign: Foreign,
    /// Another login rule has its rule's name, so the two write one marker.
    shares_marker: bool,
}

impl fmt::Debug for AccountLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountLogin")
            .field("name", &self.login.name)
            .finish_non_exhaustive()
    }
}

impl AccountLogin {
    /// The account's name, as its login writes it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.login.name
    }

    /// Whether the login gives an anti-forgery token of its own.
    pub(crate) fn fills_anti_forgery(&self) -> bool {
        self.login
            .steps
            .iter()
            .filter_map(header_filled)
            .any(is_csrf_name)
    }

    /// The name of the account's login rule, when another login rule has it too: a recorded
    /// request then does not say which of the two sent it.
    #[must_use]
    pub fn shared_rule_name(&self) -> Option<&str> {
        self.shares_marker.then_some(self.login.label.as_str())
    }

    /// Whether a call may not set the header `name` beside this account: it says who is
    /// asking, or the saved identity's own value would replace it.
    #[must_use]
    pub fn refuses_header(&self, name: &str, value: &str) -> bool {
        if is_csrf_name(name) {
            return false;
        }
        if name.eq_ignore_ascii_case("cookie") {
            return value
                .split(';')
                .filter(|pair| !pair.trim().is_empty())
                .any(|pair| {
                    !pair
                        .split_once('=')
                        .is_some_and(|(cookie, _)| is_csrf_name(cookie.trim()))
                });
        }
        self.foreign.is_credential(name, value)
            || self.foreign.saved.contains(&name.to_ascii_lowercase())
    }

    /// The names of the headers its saved identity sends beside the session.
    pub(crate) fn header_names(&self) -> Vec<String> {
        self.headers.iter().map(|(name, _)| name.clone()).collect()
    }

    /// The hosts it may be sent to: the role's, else the login's.
    pub(crate) fn hosts(&self) -> &[String] {
        if self.role_hosts.is_empty() {
            &self.login.hosts
        } else {
            &self.role_hosts
        }
    }

    /// Whose request the recorded one with these headers was, as far as they say. What a
    /// login filled is taken out of `headers`.
    pub fn sent_as(&self, headers: &mut HeaderList) -> SentAs {
        let mine = marker(&self.login.label);
        let (mut marked, mut other, mut untold) = (false, false, false);
        let mut kept = HeaderList::new();
        for (name, value) in headers.iter() {
            let cookie = name.eq_ignore_ascii_case("cookie");
            let parts: Vec<&str> = if cookie {
                value.split(';').map(str::trim).collect()
            } else {
                vec![value]
            };
            let mut left = Vec::new();
            for part in parts {
                if holds_marker_text(part) {
                    if part.contains(&mine) {
                        marked = true;
                    } else {
                        other = true;
                    }
                    continue;
                }
                let said = if cookie {
                    part.split_once('=')
                        .is_some_and(|(cookie, _)| !is_csrf_name(cookie.trim()))
                } else {
                    self.foreign.is_credential(name, part) && !is_csrf_name(name)
                };
                untold |= said;
                left.push(part);
            }
            if !left.is_empty() {
                kept.push(name, left.join("; "));
            }
        }
        *headers = kept;
        if other {
            SentAs::Other
        } else if untold || marked && self.shares_marker {
            SentAs::Untold
        } else if marked {
            SentAs::Same
        } else {
            SentAs::Nobody
        }
    }

    fn reaches(&self, url: &Url) -> bool {
        fits(&self.login.hosts, url).is_some()
            && (self.role_hosts.is_empty() || fits(&self.role_hosts, url).is_some())
    }
}

/// Whose a recorded request was, seen from one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentAs {
    /// It carried the session of the account's login.
    Same,
    /// It carried no session and no credential.
    Nobody,
    /// It carried another login's session.
    Other,
    /// It carried a credential that says nothing of whose it is.
    Untold,
}

/// Why a login that names an account cannot be used for it, whatever its session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotUsable {
    /// No check page that only a signed-in user passes, on a host the account may go to.
    NeedsCheckPage,
    /// The login, or the role, does not reach the URL's host.
    Host,
    Invalid(String),
}

impl fmt::Display for NotUsable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NeedsCheckPage => f.write_str(
                "its login has no check page, on a host it covers, with a text that only a \
                 signed-in user sees: add one in Sessions",
            ),
            Self::Host => f.write_str("its login and role hosts do not cover this host"),
            Self::Invalid(why) => write!(f, "its login cannot be read: {why}"),
        }
    }
}

/// How often the agents that share this may still sign each account in: three times in all,
/// for one agent run, or three times in any hour ([`Self::hourly`]).
#[derive(Debug, Default)]
pub struct LoginBudget {
    hourly: bool,
    /// When each sign-in was taken, by the registry's clock.
    used: Mutex<HashMap<String, Vec<i64>>>,
}

impl LoginBudget {
    /// For a server that has no run and may live for days: three sign-ins in any hour.
    #[must_use]
    pub fn hourly() -> Self {
        Self {
            hourly: true,
            used: Mutex::default(),
        }
    }

    /// How often a run may still sign `account` in.
    #[must_use]
    pub fn left(&self, account: &AccountLogin) -> u32 {
        let used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let taken = used.get(&account.login.key).map_or(0, Vec::len);
        RUN_SIGN_INS.saturating_sub(u32::try_from(taken).unwrap_or(u32::MAX))
    }

    fn take(&self, key: &str, now_ms: i64) -> bool {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let taken = used.entry(key.to_string()).or_default();
        if self.hourly {
            taken.retain(|at| now_ms - at < HOUR_MS);
        }
        let free = taken.len() < RUN_SIGN_INS as usize;
        if free {
            taken.push(now_ms);
        }
        free
    }

    /// Nothing was sent for the one taken.
    fn give_back(&self, key: &str) {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(taken) = used.get_mut(key) {
            taken.pop();
        }
    }
}

/// Who sends as an account.
#[derive(Debug, Clone)]
pub enum Caller {
    Operator,
    /// An agent run: it has no vault of the person's, sends nothing that looks like signing out or deleting,
    /// is shown no secret, and signs in only as often as its budget allows.
    Agent(Arc<LoginBudget>),
    /// A crawl or a scan the person started: theirs, with their vault, and by itself: it
    /// sends nothing that looks like signing out or deleting, stores no secret of an answer,
    /// and signs in only as often as its budget allows.
    Run(Arc<LoginBudget>),
    /// A retest the person asked for: theirs as [`Self::Operator`] is, but what it is answered
    /// is kept as evidence, so no secret of it is stored.
    Retest,
}

/// Whether a send may sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInMode {
    May,
    /// Only a session that is already held is used.
    HeldOnly,
}

/// What is known of an account's session after an answer that refused it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The check page passed after the answer: the refusal is the request's own.
    Alive,
    Dead,
    Unknown,
}

/// What an account was answered.
#[derive(Debug, Clone)]
pub struct AccountAnswer {
    pub response: ReplayResponse,
    /// `None` when the answer was no refusal and the check page was not asked.
    pub standing: Option<Standing>,
    /// Why a passing check page leaves the standing [`Standing::Unknown`].
    pub doubt: Option<&'static str>,
    pub signed_in_again: bool,
    pub sent_twice: bool,
    /// Which session answered, for [`confirm_standing`].
    pub by: AnsweredBy,
}

/// The session an answer came from, and what the answer was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnsweredBy {
    /// The logins that had run when it was taken up.
    epoch: u64,
    status: u16,
}

/// What a tool is told when an account cannot be used now.
#[must_use]
pub fn not_signed_in(account: &str, why: &str) -> String {
    format!(
        "Not signed in as {account}: {why}. This says nothing about the site. Stop work as this \
         account and tell the person."
    )
}

/// [`send_as`]'s error, as a tool that acts as `account` is told it.
#[must_use]
pub fn agent_send_error(account: &AccountLogin, error: &ReplayError) -> String {
    match error {
        ReplayError::SignIn { why, .. } => not_signed_in(account.name(), &why.to_string()),
        other => other.to_string(),
    }
}

impl AccountAnswer {
    /// The answer as a tool is given it, with what is not known of the session it came from.
    ///
    /// # Errors
    /// The session is gone: the answer says nothing and is not given.
    pub fn for_agent(
        self,
        account: &AccountLogin,
    ) -> Result<(ReplayResponse, Option<String>), String> {
        match self.standing {
            Some(Standing::Dead) => Err(not_signed_in(
                account.name(),
                "its session ends on this request, and signing in again did not keep it",
            )),
            Some(Standing::Unknown) => Ok((
                self.response,
                Some(format!(
                    "not known to be signed in ({})",
                    self.doubt.unwrap_or("its check page gave no answer")
                )),
            )),
            Some(Standing::Alive) => Ok((self.response, None)),
            // Asking the check page after every answer would double what an agent sends.
            None => Ok((
                self.response,
                Some(
                    "not checked: the answer does not read as a refusal, so the check page was \
                     not asked"
                        .to_string(),
                ),
            )),
        }
    }
}

/// What one send as an account goes with.
pub struct AccountSend<'a> {
    pub ctx: LoginContext<'a>,
    pub sessions: &'a SessionRegistry,
    pub caller: Caller,
    pub sign_in: SignInMode,
    /// The caller's own reading of a refusal, besides the login's check.
    pub refused: &'a (dyn Fn(&ReplayResponse) -> bool + Sync),
    pub tested: &'a [Slot],
}

impl fmt::Debug for AccountSend<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountSend")
            .field("caller", &self.caller)
            .field("sign_in", &self.sign_in)
            .finish_non_exhaustive()
    }
}

fn account_of(rule: &SessionRule) -> Option<&str> {
    named_account(rule).filter(|_| rule.enabled)
}

/// The account a login rule names, whether or not the rule is enabled.
fn named_account(rule: &SessionRule) -> Option<&str> {
    match action_of(rule) {
        Some(SessionAction::LoginMacro { account, .. }) => account.as_deref(),
        _ => None,
    }
}

fn header_filled(step: &LoginStep) -> Option<&str> {
    step.extractor.injects().map(|(header_name, _)| header_name)
}

/// The headers that the logins among `rules` fill.
fn headers_filled(rules: &[SessionRule]) -> impl Iterator<Item = &str> {
    rules
        .iter()
        .filter_map(|rule| match action_of(rule) {
            Some(SessionAction::LoginMacro { steps, .. }) => Some(steps),
            _ => None,
        })
        .flatten()
        .filter_map(header_filled)
}

/// The header names that carry a login's session, whatever they are called: every one a login
/// fills, anti-forgery ones aside.
///
/// # Errors
/// The session rules cannot be read.
pub(crate) fn login_headers(store: &WorkspaceStore) -> Result<Vec<String>, String> {
    Ok(headers_filled(&load_session_rules(store)?)
        .filter(|name| !is_csrf_name(name))
        .map(str::to_string)
        .collect())
}

/// Headers that say how to read a body, which no identity's saving one makes a credential.
fn is_representation(name: &str) -> bool {
    [
        "content-type",
        "content-length",
        "accept",
        "accept-encoding",
        "accept-language",
        "user-agent",
    ]
    .iter()
    .any(|h| name.eq_ignore_ascii_case(h))
}

/// The header names that carry someone's session in this workspace.
#[derive(Debug, Default, Clone)]
struct Foreign {
    /// Listed as session headers, or filled by a login.
    session: BTreeSet<String>,
    /// Set by a saved identity.
    saved: BTreeSet<String>,
}

impl Foreign {
    fn load(rules: &[SessionRule], saved: &roles::Saved) -> Self {
        Self {
            session: saved
                .session_headers()
                .iter()
                .map(String::as_str)
                .chain(headers_filled(rules))
                .map(|name| name.trim().to_ascii_lowercase())
                .collect(),
            saved: saved
                .identities()
                .iter()
                .flat_map(|identity| identity.headers.keys())
                .filter(|name| !is_representation(name))
                .map(|name| name.trim().to_ascii_lowercase())
                .collect(),
        }
    }

    /// Whether this header, with this value, says who sent a request.
    fn is_credential(&self, name: &str, value: &str) -> bool {
        is_credential_header(name)
            || is_credential_name(name) && !is_csrf_name(name)
            || self.session.contains(&name.to_ascii_lowercase())
            || value.contains("{{vault:")
    }

    /// Take every session off `request`: what a tested slot holds, and anti-forgery headers and
    /// cookies, stay.
    fn strip(&self, request: &mut ReplayRequest, tested: &[Slot]) {
        let header_tested = |name: &str| {
            tested
                .iter()
                .any(|slot| matches!(slot, Slot::Header(t) if t.eq_ignore_ascii_case(name)))
        };
        let cookie_tested = |name: &str| {
            tested
                .iter()
                .any(|slot| matches!(slot, Slot::Cookie(t) if t == name))
        };
        strip_markers(&mut request.url, &mut request.headers, &mut request.body);
        request.headers = request
            .headers
            .iter()
            .filter_map(|(name, value)| {
                let kept = (name.to_string(), value.to_string());
                if header_tested(name) {
                    return Some(kept);
                }
                if name.eq_ignore_ascii_case("cookie") {
                    let pairs: Vec<&str> = value
                        .split(';')
                        .map(str::trim)
                        .filter(|pair| {
                            pair.split_once('=').is_some_and(|(cookie, _)| {
                                let cookie = cookie.trim();
                                is_csrf_name(cookie) || cookie_tested(cookie)
                            })
                        })
                        .collect();
                    return (!pairs.is_empty()).then(|| (kept.0, pairs.join("; ")));
                }
                let lower = name.to_ascii_lowercase();
                let foreign = !is_csrf_name(name)
                    && (self.is_credential(name, value) || self.saved.contains(&lower));
                (!foreign).then_some(kept)
            })
            .collect();
        if let Ok(mut url) = Url::parse(&request.url)
            && (!url.username().is_empty() || url.password().is_some())
            && url.set_username("").is_ok()
            && url.set_password(None).is_ok()
        {
            request.url = url.into();
        }
    }
}

/// Take every session off `request`, whoever's it is: every credential header and cookie, every
/// header a saved identity or a login sets, and every session marker. For the visitor and for any
/// identity without a login, before its own credential goes on.
///
/// # Errors
/// The session rules or the saved identities cannot be read.
pub fn strip_all_sessions(
    store: &WorkspaceStore,
    request: &mut ReplayRequest,
) -> Result<(), String> {
    Foreign::load(&load_session_rules(store)?, &roles::saved(store)?).strip(request, &[]);
    Ok(())
}

/// The login that signs `name` in, taken up for `url`. `None` when no enabled login names it.
///
/// # Errors
/// A login names it and cannot be used for `url`; nothing is to be sent as the account then.
pub fn account_login(
    store: &WorkspaceStore,
    name: &str,
    url: &Url,
) -> Result<Option<AccountLogin>, NotUsable> {
    let name = name.trim();
    let rules = load_session_rules(store).map_err(NotUsable::Invalid)?;
    let Some(rule) = rules
        .iter()
        .find(|rule| account_of(rule).is_some_and(|held| held.eq_ignore_ascii_case(name)))
    else {
        return Ok(None);
    };
    // A rule saved before the save refused it, or written by someone else.
    if name.eq_ignore_ascii_case(ANONYMOUS) {
        return Err(NotUsable::Invalid(format!(
            "'{ANONYMOUS}' is no login, so no login may sign it in"
        )));
    }
    let Some(mut login) = Login::of(rule).map_err(NotUsable::Invalid)? else {
        return Ok(None);
    };
    let saved = roles::saved(store).map_err(NotUsable::Invalid)?;
    let role_hosts = saved.hosts(name).to_vec();
    login.role_hosts.clone_from(&role_hosts);
    let foreign = Foreign::load(&rules, &saved);
    let headers = saved
        .identities()
        .iter()
        .find(|identity| identity.name.eq_ignore_ascii_case(name))
        .into_iter()
        .flat_map(|identity| &identity.headers)
        .filter(|(header, value)| !value.is_empty() && !foreign.is_credential(header, value))
        .map(|(header, value)| (header.clone(), value.clone()))
        .collect();
    let account = AccountLogin {
        login: Arc::new(login),
        role_hosts,
        headers,
        foreign,
        shares_marker: rules.iter().any(|other| {
            other.id != rule.id && other.name == rule.name && action_of(other).is_some()
        }),
    };
    if !account.reaches(url) {
        return Err(NotUsable::Host);
    }
    let page_covered = account.login.check.page.as_ref().is_some_and(|page| {
        !page.holds.trim().is_empty()
            && Url::parse(&page.url).is_ok_and(|page| account.reaches(&page))
    });
    if !page_covered {
        return Err(NotUsable::NeedsCheckPage);
    }
    Ok(Some(account))
}

/// Where the account `name` stands for an agent, whatever it is sent to: `Err` says why it
/// cannot sign in now. `None` when no enabled login names it.
///
/// # Errors
/// The session rules cannot be read.
pub fn account_state(
    store: &WorkspaceStore,
    sessions: &SessionRegistry,
    name: &str,
) -> Result<Option<Result<(), String>>, String> {
    let rules = load_session_rules(store)?;
    let Some(rule) = rules
        .iter()
        .find(|rule| account_of(rule).is_some_and(|held| held.eq_ignore_ascii_case(name.trim())))
    else {
        return Ok(None);
    };
    let page = match action_of(rule) {
        Some(SessionAction::LoginMacro { check, .. }) => check
            .page
            .as_ref()
            .and_then(|page| Url::parse(&page.url).ok()),
        _ => None,
    };
    // The check page says where the login goes: without one the account is unusable anyway.
    let taken = match &page {
        Some(page) => account_login(store, name, page),
        None => Err(NotUsable::NeedsCheckPage),
    };
    let account = match taken {
        Ok(Some(account)) => account,
        Ok(None) => return Ok(None),
        // The page is on a host the account may not go to.
        Err(NotUsable::Host) => return Ok(Some(Err(NotUsable::NeedsCheckPage.to_string()))),
        Err(why) => return Ok(Some(Err(why.to_string()))),
    };
    let vault = account.login.steps.iter().any(|step| {
        holds_handle(
            &step.url,
            &step.headers.iter().cloned().collect::<HeaderList>(),
            step.body.as_bytes(),
        )
    });
    let why = if vault {
        Some(SignInWhy::NeedsVault)
    } else {
        match login_state(store, sessions, rule) {
            // A session still held is used; only signing in again is stopped.
            LoginState::Stopped => Login::of(rule)
                .ok()
                .flatten()
                .is_none_or(|login| sessions.signed_in_at(&login).is_none())
                .then_some(SignInWhy::Stopped),
            LoginState::Waiting { until_ms } => Some(SignInWhy::HourlyLimit { until_ms }),
            LoginState::NeedsSecret => Some(SignInWhy::NeedsSecret),
            LoginState::Never | LoginState::SignedIn { .. } => None,
        }
    };
    Ok(Some(why.map_or(Ok(()), |why| Err(why.to_string()))))
}

/// A login that names an account, as the person is told of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRule {
    pub account: String,
    pub rule_id: String,
    /// It has no check page, so the account cannot be used.
    pub needs_check_page: bool,
    /// Other accounts whose login sends the same user name to the same server.
    pub same_user_as: Vec<String>,
}

/// The server and the user names a login types: the literal values of the fields that name a
/// user. Passwords are sealed and never looked at.
fn user_names(steps: &[LoginStep]) -> BTreeSet<(String, String)> {
    const FIELDS: &[&str] = &["user", "username", "userid", "loginid", "email", "phone"];
    // Also a submit button or a tenant: user names only where a step has no field above.
    const WEAK_FIELDS: &[&str] = &["login", "account"];
    let mut names = BTreeSet::new();
    for step in steps {
        let Ok(url) = Url::parse(&step.url) else {
            continue;
        };
        let origin = url.origin().ascii_serialization();
        let mut typed: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        if let Ok(serde_json::Value::Object(fields)) = serde_json::from_str(&step.body) {
            typed.extend(fields.into_iter().filter_map(|(field, value)| match value {
                serde_json::Value::String(value) => Some((field, value)),
                _ => None,
            }));
        } else {
            typed.extend(url::form_urlencoded::parse(step.body.as_bytes()).into_owned());
        }
        let strong = typed
            .iter()
            .any(|(field, _)| FIELDS.contains(&normalized_name(field).as_str()));
        let fields = if strong { FIELDS } else { WEAK_FIELDS };
        for (field, value) in &typed {
            let value = value.trim();
            if fields.contains(&normalized_name(field).as_str())
                && !value.is_empty()
                && !value.contains("{{")
            {
                names.insert((origin.clone(), value.to_lowercase()));
            }
        }
    }
    names
}

/// The account a recorded request for `url` was sent as, when its headers carry the session of
/// an account's login, and those headers without what that login filled in. `None` when they
/// carry no session, or one of a login without an account.
///
/// # Errors
/// They carry a session that cannot be put on again: its login is gone, its account cannot be
/// used, or two login rules have its name. The request is not to be sent then: without the
/// session, or with another's, it is another request.
pub fn recorded_account(
    store: &WorkspaceStore,
    url: &Url,
    headers: &HeaderList,
) -> Result<Option<(AccountLogin, HeaderList)>, String> {
    if !headers.iter().any(|(_, value)| holds_marker_text(value)) {
        return Ok(None);
    }
    let rules = load_session_rules(store)?;
    let carried: Vec<&SessionRule> = rules
        .iter()
        .filter(|rule| action_of(rule).is_some())
        .filter(|rule| {
            let mark = marker(&rule.name);
            headers.iter().any(|(_, value)| value.contains(&mark))
        })
        .collect();
    if carried.iter().all(|rule| named_account(rule).is_none()) && !carried.is_empty() {
        return Ok(None);
    }
    let [rule] = carried.as_slice() else {
        return Err(match carried.first() {
            None => "it was sent with a signed-in session that no login rule stands for now".into(),
            Some(first) if carried.iter().all(|rule| rule.name == first.name) => {
                two_rules_named(&first.name)
            }
            Some(_) => "it was sent with the sessions of more than one login".into(),
        });
    };
    // A disabled rule's account is still the row's: it cannot be used, so nothing is sent.
    let Some(name) = named_account(rule) else {
        return Ok(None);
    };
    let account = account_login(store, name, url)
        .map_err(|why| format!("account {name} cannot be used: {why}"))?
        .ok_or_else(|| format!("account {name} cannot be used: no login signs it in"))?;
    let mut rest = headers.clone();
    if account.sent_as(&mut rest) != SentAs::Same {
        return Err(format!(
            "account {name} cannot be used: the request does not say it sent it"
        ));
    }
    Ok(Some((account, rest)))
}

/// What a person is told when a marker names two login rules.
#[must_use]
pub fn two_rules_named(name: &str) -> String {
    format!("two login rules are named '{name}', so History cannot say which sent it: rename one")
}

/// Whether two accounts' logins sign in one user, by the user names they type: the reading
/// [`AccountRule::same_user_as`] is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginUsers {
    Same,
    Different,
    /// A login types no user name that can be read.
    Unknown,
}

/// Whose users the logins of the accounts `first` and `second` sign in.
///
/// # Errors
/// The session rules cannot be read.
pub fn login_users(
    store: &WorkspaceStore,
    first: &str,
    second: &str,
) -> Result<LoginUsers, String> {
    let rules = load_session_rules(store)?;
    let users = |name: &str| {
        rules
            .iter()
            .find(|rule| account_of(rule).is_some_and(|held| held.eq_ignore_ascii_case(name)))
            .and_then(|rule| match action_of(rule) {
                Some(SessionAction::LoginMacro { steps, .. }) => Some(user_names(steps)),
                _ => None,
            })
            .unwrap_or_default()
    };
    let (first, second) = (users(first), users(second));
    Ok(if first.is_empty() || second.is_empty() {
        LoginUsers::Unknown
    } else if first.is_disjoint(&second) {
        LoginUsers::Different
    } else {
        LoginUsers::Same
    })
}

/// Every account that signs in by itself.
///
/// # Errors
/// The session rules or the saved identities cannot be read.
pub fn account_rules(store: &WorkspaceStore) -> Result<Vec<AccountRule>, String> {
    let rules = load_session_rules(store)?;
    let saved = roles::saved(store)?;
    let mut found = Vec::new();
    for rule in &rules {
        let Some(account) = account_of(rule) else {
            continue;
        };
        let Some(SessionAction::LoginMacro {
            steps,
            check,
            hosts,
            ..
        }) = action_of(rule)
        else {
            continue;
        };
        let role = saved.hosts(account);
        let needs_check_page = !check.page.as_ref().is_some_and(|page| {
            !page.holds.trim().is_empty()
                && Url::parse(&page.url).is_ok_and(|page| {
                    fits(hosts, &page).is_some() && (role.is_empty() || fits(role, &page).is_some())
                })
        });
        found.push((
            AccountRule {
                account: account.to_string(),
                rule_id: rule.id.clone(),
                needs_check_page,
                same_user_as: Vec::new(),
            },
            user_names(steps),
        ));
    }
    Ok(found
        .iter()
        .map(|(rule, users)| AccountRule {
            same_user_as: found
                .iter()
                .filter(|(other, theirs)| {
                    !other.account.eq_ignore_ascii_case(&rule.account) && !users.is_disjoint(theirs)
                })
                .map(|(other, _)| other.account.clone())
                .collect(),
            ..rule.clone()
        })
        .collect())
}

/// Path segments and action values that sign out: a segment that starts with one does.
const SIGN_OUT: &[&str] = &["logout", "signout", "logoff", "signoff"];

/// Path segments and action values that take something away.
const DESTROYS: &[&str] = &[
    "delete",
    "remove",
    "destroy",
    "revoke",
    "deactivate",
    "disable",
    "reset",
];

/// The words of [`DESTROYS`] that count as one part of an action's value too.
const DESTROYS_IN_PART: &[&str] = &["delete", "destroy", "revoke", "deactivate"];

/// Parameter names (as [`normalized_name`] writes them) whose value says what to do.
const ACTION_PARAMS: &[&str] = &[
    "action",
    "act",
    "cmd",
    "command",
    "do",
    "op",
    "operation",
    "method",
    "task",
    "mode",
];

fn signs_out_or_destroys(word: &str) -> bool {
    let word = normalized_name(word);
    DESTROYS.contains(&word.as_str()) || SIGN_OUT.iter().any(|out| word.starts_with(out))
}

/// Whether a path segment, or a part of it between `-`, `_` and `.`, is such a word.
fn segment_signs_out_or_destroys(segment: &str) -> bool {
    signs_out_or_destroys(segment.split(['.', ';']).next().unwrap_or_default())
        || segment
            .split(['-', '_', '.', ';'])
            .any(signs_out_or_destroys)
}

fn is_static_file(segment: &str) -> bool {
    segment.rsplit_once('.').is_some_and(|(_, extension)| {
        STATIC_FILE_EXTENSIONS
            .iter()
            .any(|known| extension.eq_ignore_ascii_case(known))
    })
}

/// The words of an action's value: split at `-`, `_`, `.`, `:` and before a capital.
fn value_words(value: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut low = false;
    for c in value.chars() {
        let parts = !c.is_alphanumeric();
        if parts || (low && c.is_uppercase()) {
            words.push(String::new());
        }
        low = c.is_lowercase() || c.is_numeric();
        if let Some(word) = words.last_mut()
            && !parts
        {
            word.extend(c.to_lowercase());
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

/// Whether an action's value signs out or deletes: as a whole, or by one of its words.
/// `remove`, `reset` and `disable` name too much of a screen's own (`remove-filter`) to
/// count as a part.
fn action_signs_out_or_destroys(value: &str) -> bool {
    let words = value_words(value);
    let signs_out = |word: &str| SIGN_OUT.iter().any(|out| word.starts_with(out));
    signs_out_or_destroys(value)
        || words
            .iter()
            .any(|word| DESTROYS_IN_PART.contains(&word.as_str()) || signs_out(word))
        || words.windows(2).any(|two| signs_out(&two.concat()))
}

fn names_the_action(name: &str, value: &str) -> bool {
    ACTION_PARAMS.contains(&normalized_name(name).as_str()) && action_signs_out_or_destroys(value)
}

/// Whether a request signs out or looks like it deletes, by the names in its method and
/// address: an automatic tool never sends such a one as an account. A check of names, so a
/// request that does either under other words passes.
#[must_use]
pub fn unsafe_to_follow(method: &str, url: &Url) -> bool {
    let method = method.trim();
    if method.eq_ignore_ascii_case("delete") {
        return true;
    }
    let path = percent_encoding::percent_decode_str(url.path()).decode_utf8_lossy();
    let mut segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    // Reading a file such as `reset-styles.css` does nothing.
    if ["get", "head", "options"]
        .iter()
        .any(|read| method.eq_ignore_ascii_case(read))
        && segments.last().is_some_and(|last| is_static_file(last))
    {
        segments.pop();
    }
    segments.into_iter().any(segment_signs_out_or_destroys)
        || url
            .query_pairs()
            .any(|(name, value)| names_the_action(&name, &value))
}

/// [`unsafe_to_follow`], and the action a form body names.
pub(crate) fn request_unsafe_to_follow(
    method: &str,
    url: &Url,
    headers: &HeaderList,
    body: &[u8],
) -> bool {
    unsafe_to_follow(method, url)
        || is_form(headers)
            && url::form_urlencoded::parse(body)
                .any(|(name, value)| names_the_action(&name, &value))
}

/// A value's words longer than this are prose, not the name of an action.
const MAX_VALUE_WORDS: usize = 4;

/// What a control says when using it signs out or takes something away, in lower case. A form
/// that says one is not submitted, and the browser crawl does not click what does. Addresses
/// that account scans skip are judged by the shorter lists above.
pub(crate) const DESTRUCTIVE_WORDS: &[&str] = &[
    "delete",
    "remove",
    "destroy",
    "drop",
    "revoke",
    "deactivate",
    "unsubscribe",
    "purge",
    "erase",
    "terminate",
    "cancel account",
    "close account",
    "logout",
    "log out",
    "signout",
    "sign out",
    "xóa",
    "xoá",
    "hủy tài khoản",
    "huỷ tài khoản",
    "đăng xuất",
];

/// Whether `text` holds one of [`DESTRUCTIVE_WORDS`] as whole words.
fn says_destructive(text: &str) -> bool {
    let said = format!(" {} ", value_words(text).join(" "));
    DESTRUCTIVE_WORDS
        .iter()
        .any(|word| said.contains(&format!(" {word} ")))
}

/// Whether submitting a form signs out or looks like deleting: by its method and address
/// ([`unsafe_to_follow`]), the name or value of a field or button (a method override among
/// them), or the words on a button.
pub(crate) fn form_signs_out_or_destroys(
    method: &str,
    action: &Url,
    names: &[String],
    values: &[(String, String)],
    buttons: &[String],
) -> bool {
    let path = percent_encoding::percent_decode_str(action.path()).decode_utf8_lossy();
    unsafe_to_follow(method, action)
        || says_destructive(&path)
        || names.iter().any(|name| action_signs_out_or_destroys(name))
        || values.iter().any(|(name, value)| {
            names_the_action(name, value)
                || value_words(value).len() <= MAX_VALUE_WORDS
                    && (action_signs_out_or_destroys(value) || says_destructive(value))
        })
        // A button is a command, so any word of the lists counts: `Yes, remove my account`.
        || buttons.iter().any(|label| {
            says_destructive(label)
                || action_signs_out_or_destroys(label)
                || value_words(label).iter().any(|word| signs_out_or_destroys(word))
        })
}

fn refused_before_sending(why: &str) -> ReplayError {
    ReplayError::PolicyDenied(why.to_string())
}

/// Send `request` as `account`.
///
/// Every session but the account's is taken off it; the saved identity's other headers and the
/// session go on. No session rule, cookie jar or pipeline adds anything. After a refusal the
/// login's check page is asked under the same session: if that fails too, the account is signed
/// in again and the request, where a second send is allowed, is sent once more.
///
/// # Errors
/// [`ReplayError::SignIn`] when there is no session to send with, [`ReplayError::PolicyDenied`]
/// when the request may not be sent as this account. Nothing is sent in either case, unless the
/// sign-in failed after a first send, whose answer the error then carries.
pub async fn send_as(
    account: &AccountLogin,
    request: &ReplayRequest,
    send: AccountSend<'_>,
    options: ReplayOptions<'_>,
) -> Result<AccountAnswer, ReplayError> {
    stoppable(Box::pin(act(account, request, send, options))).await
}

async fn act(
    account: &AccountLogin,
    request: &ReplayRequest,
    send: AccountSend<'_>,
    options: ReplayOptions<'_>,
) -> Result<AccountAnswer, ReplayError> {
    let login = &account.login;
    let agent = matches!(send.caller, Caller::Agent(_));
    let by_itself = matches!(send.caller, Caller::Agent(_) | Caller::Run(_));
    let url = Url::parse(&request.url)
        .map_err(|e| ReplayError::InvalidUrl(request.url.clone(), e.to_string()))?;
    let method = request.method.trim();
    if login.is_step(Some(method), &url) {
        return Err(refused_before_sending(
            "this is a step of the account's own login, which is not sent as the account",
        ));
    }
    if !account.reaches(&url) {
        return Err(refused_before_sending(&NotUsable::Host.to_string()));
    }
    // The server may route by the name it is given.
    for (_, host) in request
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        let named = Url::parse(&format!("{}://{}", url.scheme(), host.trim()));
        if !named.is_ok_and(|named| account.reaches(&named)) {
            return Err(refused_before_sending(
                "the Host header names a host the account may not go to",
            ));
        }
    }
    if by_itself {
        if ["range", "if-range", "request-range"]
            .iter()
            .any(|header| request.headers.contains(header))
        {
            return Err(refused_before_sending(
                "part of an answer cannot be asked for as an account: a part can cut a secret in \
                 two",
            ));
        }
        if request_unsafe_to_follow(method, &url, &request.headers, &request.body) {
            return Err(refused_before_sending(
                "this looks like signing out or deleting, which is not done as an account",
            ));
        }
    }

    let mut prepared = request.clone();
    account.foreign.strip(&mut prepared, send.tested);
    for (name, value) in &account.headers {
        prepared.headers.set(name.as_str(), value.as_str());
    }
    // A session jar, hooks and a connection some other login was made on could put another
    // login beside this one.
    let controls = options.pipeline.map(ProxyPipelineControls::as_given);
    let options = ReplayOptions {
        // A handle left in the request names a credential that is not the account's.
        vault_broker: None,
        pipeline: controls.as_ref(),
        connection: None,
        ..options
    };
    let ctx = LoginContext {
        vault_broker: send.ctx.vault_broker.filter(|_| !agent),
        ..send.ctx
    };
    let registry = send.sessions;
    let why_not = |why: SignInWhy| ReplayError::from(login.refused(why));

    let mut lease = registry
        .lease_for(&ctx, Arc::clone(login), &prepared.url, false)
        .await?;
    if lease.session.is_none() && send.sign_in == SignInMode::HeldOnly {
        return Err(why_not(SignInWhy::NotSignedIn));
    }
    check_page_needs_session(registry, &lease).await?;
    if lease.session.is_none() {
        let entry = Arc::clone(&lease.entry);
        let _gate = entry.gate.lock().await;
        if let Some(why) = entry.failed_since(lease.epoch) {
            return Err(why_not(why));
        }
        if entry.epoch() == lease.epoch {
            sign_in(registry, &lease, &send.caller, &url)
                .await
                .map_err(why_not)?;
        }
        registry.refresh(&mut lease);
    }

    let digest = digest_of(&prepared);
    let again = reads(&prepared);
    let mut signed_in_again = false;
    let mut sent_twice = false;
    loop {
        let overlay = lease.overlay(&prepared.headers, send.tested, false);
        let tests_filled = lease.tests_filled(send.tested);
        let signed_in_at = lease.entry.signed_in_at(lease.revision);
        // Without the session on it the answer would be a visitor's, taken for the account's.
        if !overlay.sends() && !tests_filled {
            return Err(refused_before_sending(
                "the account's session does not go to this address, so nothing was sent",
            ));
        }
        let wire = Wire {
            session: Some(&overlay),
            must_verify: overlay.sends() && lease.must_verify(),
            seal: (!matches!(send.caller, Caller::Operator))
                .then_some(&TokenExtractor::SetCookieOnly),
            ..Wire::default()
        };
        let (response, received) =
            replay_once(&prepared, ctx.policy, ctx.store, options.clone(), wire).await?;
        if let Some(received) = received {
            lease.absorb(&received.headers, registry.now());
        }
        let epoch = lease.epoch;
        let by = AnsweredBy {
            epoch,
            status: response.status_code,
        };
        let answer =
            |response: ReplayResponse, standing, signed_in_again, sent_twice| AccountAnswer {
                by,
                response,
                standing,
                doubt: None,
                signed_in_again,
                sent_twice,
            };
        // An answer to a test of what the session fills says nothing of the session.
        if tests_filled {
            return Ok(answer(response, None, signed_in_again, sent_twice));
        }
        if !login.fails(response.status_code, &response.headers, &response.body_utf8)
            && !(send.refused)(&response)
        {
            if sent_twice && can_prove(response.status_code) {
                lease.proven();
            }
            return Ok(answer(response, None, signed_in_again, sent_twice));
        }
        // A token called invalid is not cleared by a page that passes.
        let invalid = says_token_invalid(response.status_code, &response.headers);
        let page = ask_page(registry, &lease).await;
        let passed = page == CheckResult::Passed;
        if passed && lease.entry.page_needs_session() {
            lease.proven();
        }
        let may_try_again = !sent_twice && send.sign_in == SignInMode::May;
        let standing = match page {
            CheckResult::Passed if invalid => {
                (!may_try_again).then_some((Standing::Unknown, Some(TOKEN_INVALID)))
            }
            CheckResult::Passed => {
                let doubt =
                    doubt_of_a_passing_page(registry, &lease, &url, by.status, signed_in_at);
                let standing = if doubt.is_some() {
                    Standing::Unknown
                } else {
                    Standing::Alive
                };
                Some((standing, doubt))
            }
            CheckResult::Failed => None,
            _ => Some((Standing::Unknown, None)),
        };
        // What is left of an answer that no further login follows.
        let left = |response, signed_in_again, sent_twice| {
            let (standing, doubt) = if passed {
                (Standing::Unknown, Some(TOKEN_INVALID))
            } else {
                (Standing::Dead, None)
            };
            Ok(AccountAnswer {
                by,
                response,
                standing: Some(standing),
                doubt,
                signed_in_again,
                sent_twice,
            })
        };
        if sent_twice && (standing.is_none() || invalid) {
            // A request that ends the session it is sent with, or whose token is turned away
            // twice, causes no further logins.
            lease.entry.refuse(digest);
        }
        if let Some((standing, doubt)) = standing {
            return Ok(AccountAnswer {
                doubt,
                ..answer(response, Some(standing), signed_in_again, sent_twice)
            });
        }
        if !may_try_again {
            return left(response, signed_in_again, sent_twice);
        }
        {
            let entry = Arc::clone(&lease.entry);
            let _gate = entry.gate.lock().await;
            let failed = entry.failed_since(lease.epoch);
            if let Some(why) = failed {
                let mut refused = login.refused(why);
                refused.answer = Some(Box::new(response));
                return Err(refused.into());
            }
            if entry.has_session_after(lease.revision) {
                registry.refresh(&mut lease);
            } else if entry.is_refused(&digest) {
                return left(response, signed_in_again, sent_twice);
            } else {
                if let Err(why) = sign_in(registry, &lease, &send.caller, &url).await {
                    let mut refused = login.refused(why);
                    refused.answer = Some(Box::new(response));
                    return Err(refused.into());
                }
                registry.refresh(&mut lease);
            }
        }
        signed_in_again = true;
        if !(again || matches!(response.status_code, 401 | 403)) {
            // A write the server turns away by ending the session: the same one again causes
            // no more logins.
            lease.entry.refuse(digest);
            return left(response, signed_in_again, sent_twice);
        }
        sent_twice = true;
    }
}

/// Why a check page that passed does not show the session is alive for `url`, answered
/// `status`; `None` when it does.
fn doubt_of_a_passing_page(
    registry: &SessionRegistry,
    lease: &Lease<'_>,
    url: &Url,
    status: u16,
    signed_in_at: Option<i64>,
) -> Option<&'static str> {
    let here =
        lease.login.check.page.as_ref().is_some_and(|page| {
            Url::parse(&page.url).is_ok_and(|page| page.origin() == url.origin())
        });
    let by_cookie = status == 401
        && lease.session.as_ref().is_some_and(|s| s.fills_both())
        && signed_in_at.is_none_or(|at| registry.now() - at > FRESH_MS);
    if !lease.entry.page_needs_session() {
        Some(PAGE_NOT_PROVEN)
    } else if !here {
        Some(PAGE_ELSEWHERE)
    } else {
        by_cookie.then_some(PAGE_BY_COOKIE)
    }
}

/// Whether the session that gave the answer `by` to a request for `url` is still the
/// account's and still signed in, asked of the login's check page now, and why it is not known
/// when that says nothing. Nothing is signed in: a session replaced since is
/// [`Standing::Dead`], and one the page turns away is ended, so the next send signs in.
pub async fn confirm_standing(
    account: &AccountLogin,
    by: AnsweredBy,
    url: &Url,
    send: &AccountSend<'_>,
) -> (Standing, Option<&'static str>) {
    let registry = send.sessions;
    let Ok(lease) = registry
        .lease_for(&send.ctx, Arc::clone(&account.login), url.as_str(), false)
        .await
    else {
        return (Standing::Unknown, None);
    };
    if lease.session.is_none() || lease.epoch != by.epoch {
        return (Standing::Dead, None);
    }
    let signed_in_at = lease.entry.signed_in_at(lease.revision);
    let page = stoppable_page(registry, &lease).await;
    if lease.entry.epoch() != by.epoch {
        return (Standing::Dead, None);
    }
    match page {
        CheckResult::Passed => {
            if lease.entry.page_needs_session() {
                lease.proven();
            }
            match doubt_of_a_passing_page(registry, &lease, url, by.status, signed_in_at) {
                None => (Standing::Alive, None),
                doubt => (Standing::Unknown, doubt),
            }
        }
        CheckResult::Failed => {
            lease.entry.expire(lease.revision);
            (Standing::Dead, None)
        }
        _ => (Standing::Unknown, None),
    }
}

/// [`ask_page`], which a Global Stop ends.
async fn stoppable_page(registry: &SessionRegistry, lease: &Lease<'_>) -> CheckResult {
    policy::stop::run(
        policy::stop::WorkKind::Replay,
        Box::pin(ask_page(registry, lease)),
    )
    .await
    .unwrap_or(CheckResult::Unknown)
}

/// Before an account's first session is relied on, the check page is asked without one: a page
/// that passes anyway would call every refusal the request's own.
async fn check_page_needs_session(
    registry: &SessionRegistry,
    lease: &Lease<'_>,
) -> Result<(), ReplayError> {
    let _gate = lease.entry.gate.lock().await;
    let Some(page) = &lease.login.check.page else {
        return Ok(());
    };
    if lease.entry.page_needs_session() {
        return Ok(());
    }
    let policy = lease.ctx.policy.for_login_step();
    let said = engine::ask(
        &lease.ctx,
        &policy,
        registry,
        &lease.login,
        &Session::default(),
        &page.url,
        &page.holds,
    )
    .await;
    match said {
        CheckResult::Passed => Err(lease.login.refused(SignInWhy::PageProvesNothing).into()),
        CheckResult::Failed => {
            // Signed out, not throttled or broken: those are [`CheckResult::Unknown`].
            lease.entry.saw_page_needs_session();
            Ok(())
        }
        // No answer says nothing: asked again the next time.
        _ => Ok(()),
    }
}

/// Ask the check page under the lease's session. No session to ask under is a dead one.
async fn ask_page(registry: &SessionRegistry, lease: &Lease<'_>) -> CheckResult {
    let (Some(page), Some(session)) = (&lease.login.check.page, &lease.session) else {
        return CheckResult::Failed;
    };
    let policy = lease.ctx.policy.for_login_step();
    engine::ask(
        &lease.ctx,
        &policy,
        registry,
        &lease.login,
        session,
        &page.url,
        &page.holds,
    )
    .await
}

/// Sign the account in for `caller`. The caller of this holds the entry's gate.
async fn sign_in(
    registry: &SessionRegistry,
    lease: &Lease<'_>,
    caller: &Caller,
    url: &Url,
) -> Result<(), SignInWhy> {
    let budget = match caller {
        Caller::Operator | Caller::Retest => None,
        Caller::Agent(budget) | Caller::Run(budget) => Some(budget),
    };
    // Refused before the first step: a try that cannot fill its secret is no failed login.
    if lease.ctx.vault_broker.is_none() {
        let vault = lease.login.steps.iter().any(|step| {
            holds_handle(
                &step.url,
                &step.headers.iter().cloned().collect::<HeaderList>(),
                step.body.as_bytes(),
            )
        });
        if vault {
            return Err(SignInWhy::NeedsVault);
        }
    }
    if let Some(budget) = budget
        && !budget.take(&lease.login.key, registry.now())
    {
        return Err(SignInWhy::RunLimit);
    }
    let ran = registry.sign_in(lease, Some(url)).await;
    if let (
        Some(budget),
        Err(
            SignInWhy::Stopped
            | SignInWhy::HourlyLimit { .. }
            | SignInWhy::NeedsSecret
            | SignInWhy::Policy,
        ),
    ) = (budget, &ran)
    {
        budget.give_back(&lease.login.key);
    }
    ran
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_that_signs_out_or_deletes_is_seen_in_parts_and_form_bodies() {
        let unsafe_to = |method: &str, path: &str, body: &str| {
            let headers: HeaderList = [("Content-Type", "application/x-www-form-urlencoded")]
                .into_iter()
                .collect();
            Url::parse(&format!("http://app.test{path}"))
                .is_ok_and(|url| request_unsafe_to_follow(method, &url, &headers, body.as_bytes()))
        };
        for (method, path, body) in [
            ("GET", "/delete-account", ""),
            ("GET", "/account_remove", ""),
            ("POST", "/users/password.reset", ""),
            ("GET", "/items?_method=delete", ""),
            ("GET", "/items?cmd=destroy", ""),
            ("POST", "/items/5", "_method=delete"),
            ("POST", "/items/5", "name=x&action=remove"),
            ("GET", "/items?op=delete-user", ""),
            ("GET", "/items?op=deleteUser", ""),
            ("GET", "/items?action=user_revoke", ""),
            ("GET", "/items?action=user-log-out", ""),
            ("POST", "/items", "cmd=userSignOut"),
            ("GET", "/items?do=user:logout", ""),
            ("POST", "/static/delete.png", ""),
        ] {
            assert!(unsafe_to(method, path, body), "{method} {path} {body}");
        }
        for (method, path, body) in [
            ("GET", "/undelete", ""),
            ("GET", "/reset-styles.css", ""),
            ("GET", "/img/delete.png", ""),
            ("GET", "/reports/deleted-items", ""),
            ("POST", "/notes", "title=delete"),
            ("GET", "/items?op=remove-filter", ""),
            ("GET", "/items?action=resetPage", ""),
            ("GET", "/items?mode=disable_preview", ""),
            ("GET", "/items?action=undelete", ""),
        ] {
            assert!(!unsafe_to(method, path, body), "{method} {path} {body}");
        }
    }

    #[test]
    fn the_stricter_certificate_rule_of_login_and_role_holds() -> Result<(), String> {
        let store = WorkspaceStore::open_in_memory().map_err(|e| e.to_string())?;
        let rule: SessionRule = serde_json::from_value(serde_json::json!({
            "id": "r", "name": "login", "enabled": true, "tools": ["scanner"], "url_scope": "",
            "actions": [{
                "kind": "login_macro",
                "steps": [{ "method": "POST", "url": "https://app.test/login", "headers": [],
                            "body": "", "extractor": { "kind": "set_cookie_only" } }],
                "check": {
                    "invalid_statuses": [401],
                    "page": { "url": "https://app.test/me", "holds": "signed in" }
                },
                "account": "alice",
                "hosts": ["https+insecure://app.test"]
            }]
        }))
        .map_err(|e| e.to_string())?;
        crate::session_rules::save_session_rules(&store, &[rule])?;
        let url = Url::parse("https://app.test/orders").map_err(|e| e.to_string())?;
        let certificate = |role: &str| {
            let saved = serde_json::json!({ "config": { "roleHosts": { "alice": [role] } } });
            store
                .set_kv(domain::AUTHZ_SETTINGS_KEY, &saved.to_string(), 1)
                .map_err(|e| e.to_string())?;
            account_login(&store, "alice", &url)
                .map_err(|e| e.to_string())?
                .map(|account| account.login.certificate(&url))
                .ok_or_else(|| "no login names alice".to_string())
        };

        assert_eq!(
            certificate("https+insecure://app.test")?,
            protect::HostCertificate::Any
        );
        assert_eq!(
            certificate("https://app.test")?,
            protect::HostCertificate::MustVerify
        );
        Ok(())
    }

    #[test]
    fn a_login_types_its_user_name_and_no_password_is_compared() {
        let step = |url: &str, body: &str| LoginStep {
            method: "POST".into(),
            url: url.into(),
            headers: Vec::new(),
            body: body.into(),
            extractor: TokenExtractor::SetCookieOnly,
            accept_statuses: Vec::new(),
        };
        let form = user_names(&[step(
            "https://app.test/login",
            "username=Alice&password={{secret:password}}",
        )]);
        let json = user_names(&[step(
            "https://app.test/api/session",
            r#"{"userName":"alice","password":"{{secret:password}}"}"#,
        )]);
        assert_eq!(form, json);
        assert_eq!(form.len(), 1);
        assert!(user_names(&[step("https://app.test/login", "user={{vault:a/b}}")]).is_empty());
    }
}
