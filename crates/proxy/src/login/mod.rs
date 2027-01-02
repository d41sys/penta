//! Staying signed in: the login of a session rule, run once and shared by every sender that
//! asks for it, again when the session ends, and never so often that it locks the account.
//!
//! The session is put on at the wire only ([`wire`]); what is recorded holds a marker. A login's
//! passwords are kept beside the workspace ([`secrets`]), the attempts in its database, so that
//! the limits hold across processes.

mod account;
mod destructive;
mod engine;
mod registry;
mod secrets;
mod send;
pub(crate) mod wire;

use std::borrow::Cow;
use std::fmt;

use domain::{BlobStore, EventBus, HeaderList, LoginRecord, WorkspaceStore};
use policy::ScopePolicy;
use protect::{AgentVaultBroker, HostCertificate};
use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

pub(crate) use account::login_headers;
pub use account::{
    AccountAnswer, AccountLogin, AccountRule, AccountSend, AnsweredBy, Caller, LoginBudget,
    LoginUsers, NotUsable, SentAs, SignInMode, Standing, account_login, account_rules,
    account_state, agent_send_error, confirm_standing, login_users, not_signed_in,
    recorded_account, send_as, strip_all_sessions, two_rules_named,
};
pub(crate) use destructive::found_address_unsafe;
pub(crate) use destructive::{
    DESTRUCTIVE_WORDS, METHOD_OVERRIDES, form_signs_out_or_destroys, request_unsafe_to_follow,
};
pub use destructive::{may_sign_out_or_destroy, unsafe_to_follow};
pub(crate) use engine::Session;
pub use engine::{CheckResult, Proof, StepResult, TestReport, test_login};
pub use registry::{Lease, Next, SessionRegistry};

/// Whether `text` holds the marker that stands for a signed-in session. A sender that cannot
/// fill it in refuses the request.
#[must_use]
pub fn holds_session_marker(text: &str) -> bool {
    wire::text_has_marker(text)
}
pub(crate) use secrets::{drop_unused, keep, seal_rule};
pub use secrets::{missing_login_secrets, seal_stored_logins, set_login_secret};
pub(crate) use send::{covers_hop, send};

use crate::authz::roles::fits;
use crate::replay::{ReplayResponse, is_redirect_status};
use crate::session_rules::{
    LoginStep, SessionAction, SessionCheck, SessionRule, SessionRuleTool, build_regex,
};

/// What every login needs of the workspace it runs in.
#[derive(Clone, Copy)]
pub struct LoginContext<'a> {
    pub policy: &'a ScopePolicy,
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    pub bus: Option<&'a EventBus>,
    /// Fills `{{vault:}}` handles in the steps; only the person's own sends have it.
    pub vault_broker: Option<&'a AgentVaultBroker>,
}

impl std::fmt::Debug for LoginContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginContext").finish_non_exhaustive()
    }
}

/// Whether a send is signed in, and as whom.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LoginUse<'a> {
    /// The request goes as it is.
    #[default]
    Off,
    /// The login of the first session rule that names the tool and matches the URL. Signs in
    /// when an answer fails its check.
    Rules,
    /// The login of this account. Signs in before the first send.
    Account(&'a str),
}

/// A part of a request that is being tested: a session never fills it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Slot {
    Header(String),
    Cookie(String),
    Query(String),
    Body(String),
}

/// Why a login could not sign in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SignInWhy {
    /// Too many failures in a row.
    Stopped,
    /// The hour's limit is reached until `until_ms`.
    HourlyLimit {
        until_ms: i64,
    },
    /// A password of a step is not saved on this machine.
    NeedsSecret,
    /// Scope or policy refused it.
    Policy,
    NoAnswer {
        step: usize,
    },
    Status {
        step: usize,
        status: u16,
    },
    NoToken {
        step: usize,
    },
    /// Every step passed and the check still says signed out.
    StillSignedOut,
    /// An account's check page passes without a session.
    PageProvesNothing,
    /// A step takes a secret from the vault, which only the person's own sends have.
    NeedsVault,
    /// The agent run has signed the account in as often as it may.
    RunLimit,
    /// No session is held, and this send may not make one.
    NotSignedIn,
}

impl fmt::Display for SignInWhy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => f.write_str(
                "the login is stopped: three sign-ins in a row failed, or its check page did not \
                 confirm them. Check the password, and the check page if it has one, then run Test \
                 login or save a changed login",
            ),
            Self::HourlyLimit { .. } => {
                f.write_str("the login has signed in as often as its hourly limit allows")
            }
            Self::NeedsSecret => f.write_str("the login needs its password again"),
            Self::Policy => f.write_str("the scope or policy refused it"),
            Self::NoAnswer { step } => write!(f, "login step {step} got no answer"),
            Self::Status { step, status } => {
                write!(f, "login step {step} was answered {status}")
            }
            Self::NoToken { step } => {
                write!(
                    f,
                    "login step {step} did not give the session it was to give"
                )
            }
            Self::StillSignedOut => f.write_str(
                "the login steps passed and the check still says signed out; a login without a \
                     check page stops signing in after refusals, so add one",
            ),
            Self::PageProvesNothing => f.write_str(
                "its check page passes without a session, so it proves nothing: choose a page \
                 that only a signed-in user sees",
            ),
            Self::NeedsVault => f.write_str(
                "a login step takes a secret from your vault, which this send does not have",
            ),
            Self::RunLimit => f.write_str(
                "it has been signed in as often as an agent run may, or a server in one hour",
            ),
            Self::NotSignedIn => f.write_str("not signed in: run the batch check or Test login"),
        }
    }
}

/// A send that needed a login that could not sign in.
#[derive(Debug, Clone)]
pub struct SignIn {
    /// The account, or the rule's name when its login names none.
    pub account: String,
    pub why: SignInWhy,
    /// The answer that failed the check, when the request was sent.
    pub answer: Option<Box<ReplayResponse>>,
}

/// Where a login stands, for a person to see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum LoginState {
    Never,
    SignedIn {
        at_ms: i64,
        /// A request or the check page has shown the session works.
        proven: bool,
    },
    Stopped,
    Waiting {
        until_ms: i64,
    },
    NeedsSecret,
}

/// The login of one rule, ready to run.
pub(crate) struct Login {
    pub rule_id: String,
    /// The account, or the rule's name.
    pub name: String,
    /// The rule's name, which the marker shows.
    pub label: String,
    /// What attempts are counted under.
    pub key: String,
    pub digest: blake3::Hash,
    pub hosts: Vec<String>,
    /// The hosts an account's role is held to, whose certificate rule holds too; empty when
    /// it is not sent as one.
    pub role_hosts: Vec<String>,
    pub check: SessionCheck,
    body_check: Option<Regex>,
    pub max_per_hour: u32,
    /// Sealed, whatever the stored rule holds.
    pub steps: Vec<LoginStep>,
    pub literals: Vec<secrets::Literals>,
}

/// Whether an answer with this status says anything about the session: a rate limit or a
/// server error is no proof that it works.
pub(crate) fn can_prove(status: u16) -> bool {
    status != 429 && status < 500
}

impl Login {
    /// Whether a sign-in that nothing confirmed is counted as failed when it is made. With a
    /// check page that gave no verdict it is; without one, only the session being replaced,
    /// cleared or refused says so, and it is counted then. The one place that decides.
    pub(crate) fn counts_at_sign_in(&self) -> bool {
        self.check.page.is_some()
    }
}

fn action_of(rule: &SessionRule) -> Option<&SessionAction> {
    rule.actions
        .iter()
        .find(|action| matches!(action, SessionAction::LoginMacro { .. }))
}

/// What a login's attempts and stop are counted under: the account, else the rule.
pub(crate) fn login_key(rule: &SessionRule) -> Cow<'_, str> {
    match action_of(rule) {
        Some(SessionAction::LoginMacro {
            account: Some(account),
            ..
        }) => Cow::Owned(format!("account:{}", account.trim().to_lowercase())),
        _ => Cow::Borrowed(rule.id.as_str()),
    }
}

impl Login {
    pub(crate) fn of(rule: &SessionRule) -> Result<Option<Self>, String> {
        let Some(
            action @ SessionAction::LoginMacro {
                steps,
                check,
                account,
                hosts,
                max_per_hour,
            },
        ) = action_of(rule)
        else {
            return Ok(None);
        };
        let body_check = (!check.invalid_body_regex.is_empty())
            .then(|| build_regex(&check.invalid_body_regex))
            .transpose()?;
        let (steps, literals) = steps.iter().map(secrets::seal_step).unzip();
        let digest = blake3::hash(&serde_json::to_vec(action).map_err(|e| e.to_string())?);
        Ok(Some(Self {
            rule_id: rule.id.clone(),
            name: account.clone().unwrap_or_else(|| rule.name.clone()),
            label: rule.name.clone(),
            key: login_key(rule).into_owned(),
            digest,
            hosts: hosts.clone(),
            role_hosts: Vec::new(),
            check: check.clone(),
            body_check,
            max_per_hour: *max_per_hour,
            steps,
            literals,
        }))
    }

    pub(crate) fn refused(&self, why: SignInWhy) -> SignIn {
        SignIn {
            account: self.name.clone(),
            why,
            answer: None,
        }
    }

    /// Whether a `method` request to `url` is one of the login's own steps, which is never
    /// covered. Without a method, the address alone says.
    pub(crate) fn is_step(&self, method: Option<&str>, url: &Url) -> bool {
        self.steps.iter().any(|step| {
            method.is_none_or(|method| step.method.trim().eq_ignore_ascii_case(method.trim()))
                && Url::parse(&step.url)
                    .is_ok_and(|step| step.origin() == url.origin() && step.path() == url.path())
        })
    }

    /// What the certificate of `url` has to be before a secret goes to it.
    pub(crate) fn certificate(&self, url: &Url) -> HostCertificate {
        // The stricter of the two wins.
        match fits(&self.hosts, url) {
            Some(HostCertificate::Any)
                if fits(&self.role_hosts, url) != Some(HostCertificate::MustVerify) =>
            {
                HostCertificate::Any
            }
            _ => HostCertificate::MustVerify,
        }
    }

    /// Whether the session may go to `url`: the hosts decide, and without them the origins the
    /// session holds. With neither, the origin asking is the one that may.
    pub(crate) fn covers(&self, url: &Url, session: Option<&Session>) -> bool {
        if !self.hosts.is_empty() {
            return fits(&self.hosts, url).is_some();
        }
        session.is_none_or(|session| session.origins.contains(&url.origin()))
    }

    /// Whether this answer says the session is gone.
    pub(crate) fn fails(&self, status: u16, headers: &HeaderList, body: &str) -> bool {
        self.check.invalid_statuses.contains(&status)
            || self.body_check.as_ref().is_some_and(|re| re.is_match(body))
            || self.check.sign_in_redirect
                && is_redirect_status(status)
                && headers
                    .get("location")
                    .is_some_and(|location| self.signs_in(location))
    }

    /// Whether a redirect to `location` leads to signing in.
    fn signs_in(&self, location: &str) -> bool {
        let path = location
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let path = path
            .find("://")
            .and_then(|at| {
                path[at + 3..]
                    .find('/')
                    .map(|slash| &path[at + 3 + slash..])
            })
            .unwrap_or(&path);
        [
            "login", "log-in", "signin", "sign-in", "sign_in", "/sso", "/auth",
        ]
        .iter()
        .any(|word| path.contains(word))
            || self.steps.iter().any(|step| {
                Url::parse(&step.url)
                    .is_ok_and(|step| step.path() != "/" && step.path().eq_ignore_ascii_case(path))
            })
    }
}

/// The login a send of `tool` to `url` uses, among `rules` in order.
pub(crate) fn select(
    rules: &[SessionRule],
    who: LoginUse<'_>,
    method: Option<&str>,
    url: &str,
    tool: Option<SessionRuleTool>,
) -> Result<Option<Login>, SignIn> {
    let refused = |name: &str| SignIn {
        account: name.to_string(),
        why: SignInWhy::Policy,
        answer: None,
    };
    let parsed = Url::parse(url).ok();
    match who {
        LoginUse::Off => Ok(None),
        LoginUse::Account(account) => {
            let rule = rules
                .iter()
                .filter(|rule| rule.enabled)
                .find(|rule| {
                    matches!(action_of(rule), Some(SessionAction::LoginMacro {
                        account: Some(held), ..
                    }) if held.eq_ignore_ascii_case(account))
                })
                .ok_or_else(|| refused(account))?;
            let login = Login::of(rule)
                .map_err(|_| refused(account))?
                .ok_or_else(|| refused(account))?;
            let url = parsed.ok_or_else(|| refused(account))?;
            if login.is_step(method, &url) {
                return Ok(None);
            }
            if fits(&login.hosts, &url).is_none() {
                return Err(refused(&login.name));
            }
            Ok(Some(login))
        }
        LoginUse::Rules => {
            for rule in rules {
                if !rule.enabled || action_of(rule).is_none() {
                    continue;
                }
                let applies = match tool {
                    Some(tool) => rule.applies_to(tool, url),
                    None => rule.matches(url),
                }
                .map_err(|_| refused(&rule.name))?;
                if !applies {
                    continue;
                }
                let Some(login) = Login::of(rule).map_err(|_| refused(&rule.name))? else {
                    continue;
                };
                let covered = parsed.as_ref().is_some_and(|url| {
                    !login.is_step(method, url)
                        && (login.hosts.is_empty() || fits(&login.hosts, url).is_some())
                });
                return Ok(covered.then_some(login));
            }
            Ok(None)
        }
    }
}

/// Where the login of `rule` stands.
#[must_use]
pub fn login_state(
    store: &WorkspaceStore,
    registry: &SessionRegistry,
    rule: &SessionRule,
) -> LoginState {
    let Ok(Some(login)) = Login::of(rule) else {
        return LoginState::Never;
    };
    let now = registry.now();
    let record = store
        .login_record(&login.key, now, login.max_per_hour)
        .unwrap_or(LoginRecord {
            failures_in_a_row: 0,
            stopped: false,
            wait_until_ms: None,
        });
    if record.stopped {
        return LoginState::Stopped;
    }
    let missing = login
        .steps
        .iter()
        .zip(&login.literals)
        .any(|(step, literals)| {
            !matches!(
                secrets::values_for(store, &login.rule_id, step, literals),
                Ok(Some(_))
            )
        });
    if missing {
        LoginState::NeedsSecret
    } else if let Some((at_ms, proven)) = registry.signed_in_at(&login) {
        LoginState::SignedIn { at_ms, proven }
    } else if let Some(until_ms) = record.wait_until_ms {
        LoginState::Waiting { until_ms }
    } else {
        LoginState::Never
    }
}
