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
use super::wire::{is_form, strip_markers};
use super::{Login, LoginContext, SessionRegistry, SignInWhy, Slot, action_of};
use crate::audit_config::TokenExtractor;
use crate::authz::roles::{self, ANONYMOUS, fits};
use crate::authz::says_token_invalid;
use crate::credential_names::{is_credential_name, normalized_name};
use crate::group_send::holds_handle;
use crate::intercept::STATIC_FILE_EXTENSIONS;
use crate::replay::{
    ReplayError, ReplayOptions, ReplayRequest, ReplayResponse, Wire, replay_once, stoppable,
};
use crate::session_rules::{LoginStep, SessionAction, SessionRule, load_session_rules};

/// How often one agent run may sign one account in.
const RUN_SIGN_INS: u32 = 3;

/// How long a session may be taken to hold on the word of a check page that passes, when the
/// login fills a header and a cookie and the answer is a bare 401: the page may look only at
/// the cookie, which can outlive a token.
const FRESH_MS: i64 = 60_000;

const PAGE_NOT_PROVEN: &str = "whether its check page needs a session is not known yet";
const PAGE_ELSEWHERE: &str = "its check page is of another origin than the request";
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

    fn reaches(&self, url: &Url) -> bool {
        fits(&self.login.hosts, url).is_some()
            && (self.role_hosts.is_empty() || fits(&self.role_hosts, url).is_some())
    }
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

/// How often the agent runs that share this may still sign each account in.
#[derive(Debug, Default)]
pub struct LoginBudget {
    used: Mutex<HashMap<String, u32>>,
}

impl LoginBudget {
    /// How often the run may still sign `account` in.
    #[must_use]
    pub fn left(&self, account: &AccountLogin) -> u32 {
        let used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        RUN_SIGN_INS.saturating_sub(used.get(&account.login.key).copied().unwrap_or(0))
    }

    fn take(&self, key: &str) -> bool {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let count = used.entry(key.to_string()).or_default();
        let free = *count < RUN_SIGN_INS;
        *count += u32::from(free);
        free
    }

    /// Nothing was sent for the one taken.
    fn give_back(&self, key: &str) {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = used.get_mut(key) {
            *count = count.saturating_sub(1);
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
    match action_of(rule) {
        Some(SessionAction::LoginMacro { account, .. }) if rule.enabled => account.as_deref(),
        _ => None,
    }
}

fn header_filled(step: &LoginStep) -> Option<&str> {
    match &step.extractor {
        TokenExtractor::SetCookieOnly => None,
        TokenExtractor::JsonPointer { header_name, .. }
        | TokenExtractor::PrefixSuffix { header_name, .. } => Some(header_name),
    }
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
    const FIELDS: &[&str] = &[
        "user", "username", "userid", "login", "loginid", "email", "account", "phone",
    ];
    let mut names = BTreeSet::new();
    let mut take = |origin: &str, field: &str, value: &str| {
        let value = value.trim();
        if FIELDS.contains(&normalized_name(field).as_str())
            && !value.is_empty()
            && !value.contains("{{")
        {
            names.insert((origin.to_string(), value.to_lowercase()));
        }
    };
    for step in steps {
        let Ok(url) = Url::parse(&step.url) else {
            continue;
        };
        let origin = url.origin().ascii_serialization();
        for (field, value) in url.query_pairs() {
            take(&origin, &field, &value);
        }
        if let Ok(serde_json::Value::Object(fields)) = serde_json::from_str(&step.body) {
            for (field, value) in &fields {
                if let Some(value) = value.as_str() {
                    take(&origin, field, value);
                }
            }
        } else {
            for (field, value) in url::form_urlencoded::parse(step.body.as_bytes()) {
                take(&origin, &field, &value);
            }
        }
    }
    names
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

fn names_the_action(name: &str, value: &str) -> bool {
    ACTION_PARAMS.contains(&normalized_name(name).as_str()) && signs_out_or_destroys(value)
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
    if agent {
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
    let options = ReplayOptions {
        // A handle left in the request names a credential that is not the account's.
        vault_broker: None,
        // A pipeline's session jar and hooks, and a connection some other login was made on,
        // could put another login beside this one.
        pipeline: None,
        connection: None,
        ..options
    };
    let ctx = LoginContext {
        vault_broker: send
            .ctx
            .vault_broker
            .filter(|_| matches!(send.caller, Caller::Operator)),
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
            seal: agent.then_some(&TokenExtractor::SetCookieOnly),
            ..Wire::default()
        };
        let (response, received) =
            replay_once(&prepared, ctx.policy, ctx.store, options.clone(), wire).await?;
        if let Some(received) = received {
            lease.absorb(&received.headers, registry.now());
        }
        let answer = |response, standing, signed_in_again, sent_twice| AccountAnswer {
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
            if sent_twice {
                lease.proven();
            }
            return Ok(answer(response, None, signed_in_again, sent_twice));
        }
        // A token called invalid is not cleared by a page that passes.
        let invalid = says_token_invalid(response.status_code, &response.headers);
        let page = ask_page(registry, &lease).await;
        let passed = page == CheckResult::Passed;
        let may_try_again = !sent_twice && send.sign_in == SignInMode::May;
        let standing = match page {
            CheckResult::Passed if invalid => {
                (!may_try_again).then_some((Standing::Unknown, Some(TOKEN_INVALID)))
            }
            CheckResult::Passed => {
                let here = login.check.page.as_ref().is_some_and(|page| {
                    Url::parse(&page.url).is_ok_and(|page| page.origin() == url.origin())
                });
                let by_cookie = response.status_code == 401
                    && lease.session.as_ref().is_some_and(|s| s.fills_both())
                    && signed_in_at.is_none_or(|at| registry.now() - at > FRESH_MS);
                let doubt = if !lease.entry.page_needs_session() {
                    Some(PAGE_NOT_PROVEN)
                } else if !here {
                    Some(PAGE_ELSEWHERE)
                } else {
                    by_cookie.then_some(PAGE_BY_COOKIE)
                };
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
        Caller::Operator => None,
        Caller::Agent(budget) => Some(budget),
    };
    if let Some(budget) = budget {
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
        if !budget.take(&lease.login.key) {
            return Err(SignInWhy::RunLimit);
        }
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
