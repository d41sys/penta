//! Access control: an answer that holds an oracle's text shows a flaw only when it also shows
//! whose data came back, and that somebody without a login does not get it. After the proof held,
//! the attack is sent once as a visitor and once as the account the data belongs to, and
//! the three answers are judged.
//!
//! What a visitor's request is, and which values say whose an answer is, are the
//! authorization check's own ([`proxy::authz`]).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use domain::{
    BlobStore, HeaderList, TrafficRecord, TrafficScheme, TrafficState, TrafficTool, WorkspaceStore,
    is_csrf_name,
};
use policy::{Effect, ScopePolicy};
use protect::{AgentVaultBroker, WrittenHandles};
use proxy::LoginUsers;
use proxy::ReplayRequest;
use proxy::authz::{
    AuthzConfig, AuthzIdentity, Reading, Visitor, counted, holds_token, owner_values, sent_text,
    shown, without_login,
};
use proxy::traffic_schema::unanswered;
use serde::{Deserialize, Serialize};
use url::{Position, Url};

use crate::proof_gate::normalize_cwe;

use super::{
    Acting, CompiledOracle, Observation, PocProof, PocRequest, REQUEST_TIMEOUT, ReadAs, SendVia,
    Sending, VerifyError, Via, account_behind_proxy, no_acting, refuse_range, send_recorded,
    send_vaulted, uncached,
};

/// The weaknesses of access control, which are shown only by whose data came back.
const ACCESS_CONTROL: [&str; 7] = [
    "CWE-284", "CWE-285", "CWE-306", "CWE-425", "CWE-639", "CWE-862", "CWE-863",
];

pub(crate) fn is_access_control(cwe: &str) -> bool {
    ACCESS_CONTROL.contains(&cwe)
}

/// Whether `request` only reads, so it may be sent again as others: its method, and nothing on
/// it that makes a server treat it as a write.
pub(crate) fn only_reads(request: &PocRequest) -> bool {
    matches!(
        request.method.trim().to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    ) && policy::request_effect(
        &request.method,
        &request.url,
        request
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str())),
        request.body.as_deref().unwrap_or_default().as_bytes(),
    ) == Effect::Read
}

/// The requests the proof gate sends for a `verify_poc` call besides the attack and the control,
/// by name: none unless the call is about access control and its attack only reads.
#[must_use]
pub fn further_sends(arguments: &serde_json::Value) -> Vec<&'static str> {
    let access = arguments["cwe"]
        .as_str()
        .and_then(normalize_cwe)
        .is_some_and(|cwe| is_access_control(&cwe));
    let attack = &arguments["attack"];
    let text = |key: &str| attack[key].as_str().map(str::to_string);
    let attack = PocRequest {
        account: None,
        method: text("method").unwrap_or_else(|| "GET".to_string()),
        url: text("url").unwrap_or_default(),
        headers: attack["headers"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
            .collect(),
        body: text("body"),
    };
    if !access || !only_reads(&attack) {
        return Vec::new();
    }
    let mut sends = vec!["visitor"];
    if arguments["victim_role"].is_string() {
        sends.push("victim");
    }
    sends
}

/// The account the data an attack gave away belongs to (`victim_role`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Victim {
    pub role: String,
    /// The headers the role sends, as vault handles.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Set when the role is an account that signs in by itself: it has no `headers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// The role the attack is sent as, when one was named: its values are no sign of another's
    /// data.
    #[serde(default)]
    pub attacker: Option<String>,
}

/// What the judgement uses of the saved settings of authorization checks, without any
/// credential. A retest judges by what was saved when the finding was proven.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedAccounts {
    session_headers: Vec<String>,
    /// The names of the headers each saved identity sends.
    identities: BTreeMap<String, Vec<String>>,
    /// The values a person named, by account.
    values: BTreeMap<String, Vec<String>>,
    original_values: Vec<String>,
}

impl SavedAccounts {
    pub(crate) fn of(config: AuthzConfig) -> Self {
        Self {
            session_headers: config.session_headers,
            identities: config
                .identities
                .into_iter()
                .map(|identity| (identity.name, identity.headers.into_keys().collect()))
                .collect(),
            values: config
                .accounts
                .into_iter()
                .filter(|(_, account)| !account.values.is_empty())
                .map(|(name, account)| (name, account.values))
                .collect(),
            original_values: config.original_values,
        }
    }

    /// `request` without its login.
    fn strip(&self, request: &ReplayRequest) -> Visitor {
        let identities: Vec<AuthzIdentity> = self
            .identities
            .iter()
            .map(|(name, headers)| AuthzIdentity {
                name: name.clone(),
                headers: headers
                    .iter()
                    .map(|header| (header.clone(), String::new()))
                    .collect(),
            })
            .collect();
        without_login(request, &self.session_headers, &identities)
    }

    /// The values named for `account`, whose name is compared without case, as roles are.
    fn named(&self, account: &str) -> Vec<String> {
        self.values
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(account))
            .flat_map(|(_, values)| counted(values))
            .collect()
    }

    /// Both accounts have values named for them, and none is the other's.
    fn named_apart(&self, first: &str, second: &str) -> bool {
        let (first, second) = (self.named(first), self.named(second));
        !first.is_empty() && !second.is_empty() && first.iter().all(|v| !second.contains(v))
    }

    /// The values named for accounts other than `account`, without those named for it too.
    fn named_for_others(&self, account: &str) -> Vec<String> {
        let own = self.named(account);
        self.values
            .keys()
            .filter(|name| !name.eq_ignore_ascii_case(account))
            .flat_map(|name| self.named(name))
            .filter(|value| !own.contains(value))
            .collect()
    }

    /// What `request` sends that says who asks. An anti-forgery token says nothing of that, and
    /// neither does the page the request came from.
    fn credentials(&self, request: &ReplayRequest) -> BTreeSet<String> {
        let mut request = request.clone();
        request.headers = request
            .headers
            .iter()
            .filter(|(name, _)| !is_csrf_name(name) && !name.eq_ignore_ascii_case("referer"))
            .map(|(name, value)| {
                let value = if name.eq_ignore_ascii_case("cookie") {
                    value
                        .split(';')
                        .filter(|pair| {
                            !is_csrf_name(pair.split('=').next().unwrap_or_default().trim())
                        })
                        .collect::<Vec<_>>()
                        .join(";")
                } else {
                    value.to_string()
                };
                (name.to_string(), value)
            })
            .collect();
        if let Ok(mut url) = Url::parse(&request.url)
            && let Some(query) = url.query()
        {
            let kept = query
                .split('&')
                .filter(|pair| !is_csrf_name(pair.split('=').next().unwrap_or_default()))
                .collect::<Vec<_>>()
                .join("&");
            url.set_query(Some(&kept));
            request.url = url.into();
        }
        // A body's credential makes the request unsendable: what is left there is a token.
        request.body.clear();
        self.strip(&request)
            .sent
            .iter()
            .map(|secret| secret.to_string())
            .collect()
    }

    /// Every value a person named, for any account and for the captured one.
    fn all_named(&self) -> impl Iterator<Item = String> + '_ {
        self.values
            .values()
            .chain([&self.original_values])
            .flat_map(|values| counted(values))
    }
}

// What a finding held by these rules says is missing.
pub(crate) const ANYONE: &str = "Not verified: anyone gets this without a login. Whether it should be open \
    is for a person to say.";
/// [`ANYONE`] when the visitor's request kept a field taken as the thing asked for.
pub(crate) const CARRIED: &str = "Not verified: the request sent without a login still carried a parameter \
    taken as the thing asked for, so it does not show that anyone gets this. If that parameter \
    is a login, list it under Session headers in Authorization. Else submit the proof with role \
    and victim_role, and match a value named for the victim's account.";
pub(crate) const WHOSE: &str = "Not verified: whose data came back is not shown. Name the account it belongs \
    to in victim_role, and match a value of that account: one a person named for it in \
    Authorization, or its e-mail address or owner field. A value the request itself sends does \
    not count.";
pub(crate) const WHOSE_NAMED: &str = "Not verified: whose data came back is not shown. Only the values \
    named in Authorization tell these two accounts apart, so the match has to hold one named there \
    for the account in victim_role.";
pub(crate) const CHANGES: &str = "Not verified: a request that changes data is not repeated as others. If \
    the change can be read back, submit that GET.";

/// What the answers show.
#[derive(Debug)]
pub(crate) enum Shown {
    /// The flaw, and what of it was seen.
    Flaw(String),
    /// Not the flaw, or not enough of it, and what is missing.
    Held(Cow<'static, str>),
}

#[derive(Debug)]
pub(crate) struct Looked {
    pub shown: Shown,
    /// The History rows of the extra requests, each with what it was.
    pub exchanges: Vec<(String, i64)>,
}

/// Where the extra exchanges are recorded when the route does not record them itself.
#[derive(Debug, Clone, Copy)]
pub(super) struct Keep<'a> {
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
}

/// The proof that held, and what to send and judge it with.
pub(super) struct Held<'a> {
    pub policy: &'a ScopePolicy,
    pub proof: &'a PocProof,
    pub oracle: &'a CompiledOracle,
    /// The answers to the attack and the control, as they came.
    pub attack: &'a Observation,
    pub control: &'a Observation,
    pub vault: Option<&'a AgentVaultBroker>,
    /// Who sends what is sent as an account.
    pub acting: Option<&'a Acting<'a>>,
    pub accounts: &'a SavedAccounts,
}

fn held(note: impl Into<Cow<'static, str>>) -> Looked {
    Looked {
        shown: Shown::Held(note.into()),
        exchanges: Vec::new(),
    }
}

fn not_known(why: &str) -> Cow<'static, str> {
    format!("Not verified: what a visitor gets is not known: {why}.").into()
}

fn replayed(request: &PocRequest) -> ReplayRequest {
    ReplayRequest {
        method: request.method.trim().to_ascii_uppercase(),
        url: request.url.clone(),
        headers: request
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        body: request.body.clone().unwrap_or_default().into_bytes(),
    }
}

/// An answer with its body decoded.
struct Seen {
    obs: Observation,
    reading: Reading<'static>,
}

impl Seen {
    /// `None` when the body cannot be decoded.
    fn of(mut obs: Observation) -> Option<Self> {
        let headers: HeaderList = obs.headers.iter().cloned().collect();
        let body = std::mem::take(&mut obs.body);
        let reading = Reading::replayed(obs.status, &headers, body, obs.status, &[])?;
        obs.body = reading.body.to_vec();
        obs.read_as = ReadAs::AsSent;
        Some(Self { obs, reading })
    }

    /// Body and header values, in small letters.
    fn text(&self) -> String {
        let mut text = String::from_utf8_lossy(&self.obs.body).to_lowercase();
        for (_, value) in &self.obs.headers {
            text.push('\n');
            text.push_str(&value.to_lowercase());
        }
        text
    }

    fn success(&self) -> bool {
        (200..300).contains(&self.obs.status)
    }
}

impl CompiledOracle {
    /// Whether it holds on one answer, taking what one send cannot show (a time, a script that
    /// ran) as holding: an answer is never cleared by what was not looked at.
    fn holds_on_one_send(&self, obs: &Observation) -> bool {
        match self {
            Self::Time(_) | Self::Timed | Self::Script => true,
            Self::All(all) => all.iter().all(|o| o.holds_on_one_send(obs)),
            other => other.holds(obs),
        }
    }

    /// The texts of `obs` its patterns matched, in small letters.
    fn matched(&self, obs: &Observation, found: &mut Vec<String>) {
        match self {
            Self::Body(pattern) => found.extend(
                pattern
                    .find_iter(&String::from_utf8_lossy(&obs.body))
                    .map(|m| m.as_str().to_lowercase()),
            ),
            Self::Header(name, pattern) => found.extend(
                obs.headers
                    .iter()
                    .filter(|(of, _)| of.eq_ignore_ascii_case(name))
                    .flat_map(|(_, value)| pattern.find_iter(value))
                    .map(|m| m.as_str().to_lowercase()),
            ),
            Self::All(all) => all.iter().for_each(|o| o.matched(obs, found)),
            _ => {}
        }
    }
}

/// The text an oracle matched in one answer.
struct Match {
    matched: Vec<String>,
    text: String,
}

impl Match {
    fn of(oracle: &CompiledOracle, seen: &Seen) -> Self {
        let mut matched = Vec::new();
        oracle.matched(&seen.obs, &mut matched);
        Self {
            matched,
            text: seen.text(),
        }
    }

    /// Whether `value`, in small letters, stands in what matched, as a whole token.
    fn holds(&self, value: &str) -> bool {
        holds_token(&self.text, value) && self.matched.iter().any(|m| holds_token(m, value))
    }
}

/// `request` with the vault's handles filled in, to tell what it really sends.
fn on_the_wire(held: &Held<'_>, request: ReplayRequest) -> Result<ReplayRequest, VerifyError> {
    let Some(vault) = held.vault else {
        return Ok(request);
    };
    let injected = vault
        .inject_http_request(
            "verify_poc",
            &request.method,
            &request.url,
            &request.headers,
            &request.body,
            held.policy,
            None,
            &WrittenHandles::of(&request.url, &request.headers, &request.body),
        )
        .map_err(|e| VerifyError::PolicyDenied(e.to_string()))?;
    Ok(ReplayRequest {
        method: request.method,
        url: injected.url.clone(),
        headers: injected.headers.clone(),
        body: injected.body.clone(),
    })
}

/// What the victim's answer can show of the attacker having read another's data.
enum Whose {
    /// The victim is another user than the attacker.
    Another,
    /// Only the values a person named say the two are two users, so only a match of the
    /// victim's named value proves it.
    NamedApart,
    /// Nothing: why.
    Own(String),
}

/// What the logins of the accounts `attacker` and `victim` say of the two being two users.
fn not_two_users(held: &Held<'_>, attacker: &str, victim: &str) -> Result<Whose, VerifyError> {
    let acting = held.acting.ok_or_else(|| no_acting(victim))?;
    Ok(match acting.users(attacker, victim)? {
        LoginUsers::Different => Whose::Another,
        LoginUsers::Same => Whose::Own(format!(
            "Not verified: the logins of '{attacker}' and '{victim}' sign in the same user, so \
             what '{victim}' can read is the attacker's own."
        )),
        LoginUsers::Unknown if held.accounts.named_apart(attacker, victim) => Whose::NamedApart,
        LoginUsers::Unknown => Whose::Own(format!(
            "Not verified: nothing shows that the logins of '{attacker}' and '{victim}' sign in \
             different users. A person can name a value in Authorization that is each \
             account's own."
        )),
    })
}

/// Whose the victim's answer is beside the attack's.
fn attacks_own(
    held: &Held<'_>,
    victim: &Victim,
    attack: &ReplayRequest,
    attack_login: &Visitor,
) -> Result<Whose, VerifyError> {
    let own = |own: bool| {
        Ok(if own {
            Whose::Own(WHOSE.to_string())
        } else {
            Whose::Another
        })
    };
    if victim.attacker.as_deref() == Some(victim.role.as_str()) {
        return own(true);
    }
    // An account is another's only when its login is another user's: two roles of one user
    // would read its own data as the victim's.
    if let Some(account) = &victim.account {
        return match &held.proof.attack.account {
            None => own(false),
            Some(attacker) if attacker.eq_ignore_ascii_case(account) => own(true),
            Some(attacker) => not_two_users(held, attacker, account),
        };
    }
    if held.proof.attack.account.is_some() {
        return own(false);
    }
    let mut theirs = on_the_wire(
        held,
        ReplayRequest {
            method: attack.method.clone(),
            url: attack.url.clone(),
            headers: victim
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            body: Vec::new(),
        },
    )?;
    // What the address carries is the attack's, not a part of the victim's login.
    if let Ok(url) = Url::parse(&theirs.url) {
        theirs.url = url[..Position::BeforePath].to_string();
    }
    let same_headers = theirs.headers.iter().all(|(name, value)| {
        attack
            .headers
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case(name) && v == value)
    });
    let secrets = held.accounts.strip(&theirs).sent;
    let same_secrets = !secrets.is_empty()
        && secrets
            .iter()
            .all(|secret| attack_login.sent.contains(secret));
    own(same_headers || same_secrets)
}

/// Send one of the extra requests the way the proof's own went, and have it in History.
async fn send(
    held: &Held<'_>,
    request: &PocRequest,
    via: Via<'_>,
    keep: Option<Keep<'_>>,
) -> Result<(Observation, Option<i64>), VerifyError> {
    refuse_range(request)?;
    if let Some(account) = &request.account {
        let upstream = match via {
            Via::Send(SendVia::Direct(upstream)) => Some(upstream),
            Via::Send(SendVia::Proxy(..)) => return Err(account_behind_proxy()),
            Via::Recorded(..) => None,
        };
        let acting = held.acting.ok_or_else(|| no_acting(account))?;
        let (obs, id) = acting.send(held.policy, account, request, upstream).await?;
        return Ok((obs, Some(id)));
    }
    let (store, blobs, upstream) = match (via, keep) {
        (Via::Recorded(store, blobs), _) => (store, blobs, None),
        (Via::Send(SendVia::Direct(upstream)), Some(keep)) => {
            (keep.store, keep.blobs, Some(upstream))
        }
        (via, keep) => {
            let obs = send_vaulted(
                held.policy,
                request,
                Sending {
                    via,
                    vault: held.vault,
                    acting: held.acting,
                },
            )
            .await?;
            let id = keep
                .map(|keep| record(keep, request, &obs))
                .transpose()
                .map_err(|e| VerifyError::Replay(e.to_string()))?;
            return Ok((obs, id));
        }
    };
    let (obs, id) = send_recorded(
        held.policy,
        request,
        held.vault,
        store,
        blobs,
        upstream,
        REQUEST_TIMEOUT,
    )
    .await?;
    Ok((obs, Some(id)))
}

/// Put an exchange that went through a configured proxy into History. It holds no secret: a
/// request with a vault handle is never given to such a proxy.
fn record(
    keep: Keep<'_>,
    request: &PocRequest,
    obs: &Observation,
) -> Result<i64, Box<dyn std::error::Error + Send + Sync>> {
    let url = Url::parse(&request.url)?;
    let pin = domain::blobs::pin();
    let put = |body: &[u8]| keep.blobs.map(|blobs| blobs.put(body, &pin)).transpose();
    let headers: HeaderList = replayed(request).headers;
    let answered: HeaderList = obs.headers.iter().cloned().collect();
    let id = keep.store.record_traffic(&TrafficRecord {
        timestamp_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
        method: request.method.to_ascii_uppercase(),
        host: url[Position::BeforeHost..Position::AfterPort].to_string(),
        path: url[Position::BeforePath..Position::AfterQuery].to_string(),
        status_code: obs.status,
        request_blob_hash: put(request.body.as_deref().unwrap_or_default().as_bytes())?,
        response_blob_hash: put(&obs.body)?,
        request_headers_json: headers.to_json(),
        response_headers_json: answered.to_json(),
        scheme: TrafficScheme::from_scheme(url.scheme()),
        tool: TrafficTool::Agent,
        state: TrafficState::Complete,
        ..TrafficRecord::default()
    })?;
    Ok(id)
}

/// Send what is still to be sent for a proof of access control that held, and judge.
pub(super) async fn look(
    held_proof: Held<'_>,
    via: Via<'_>,
    keep: Option<Keep<'_>>,
) -> Result<Looked, VerifyError> {
    let proof = held_proof.proof;
    let accounts = held_proof.accounts;
    let attack = held_proof.attack.filled.apply(&proof.attack);
    if !only_reads(&attack) {
        return Ok(held(CHANGES));
    }
    let visitor = accounts.strip(&replayed(&attack));
    let wire = on_the_wire(&held_proof, replayed(&attack))?;
    let login = accounts.strip(&wire);
    let handle_left = visitor.request.url.contains("{{vault:")
        || String::from_utf8_lossy(&visitor.request.body).contains("{{vault:");
    if let Some(why) = visitor
        .unsendable
        .or(login.unsendable)
        .or_else(|| handle_left.then_some("the request itself names a stored credential"))
    {
        return Ok(held(not_known(why)));
    }
    // Where the control carries the same credential, a value the two differ in says what is
    // asked for. Without one it may be the login itself.
    let control = held_proof.control.filled.apply(&proof.control);
    let control_wire = on_the_wire(&held_proof, replayed(&control))?;
    let own_login = accounts.credentials(&wire);
    let one_login = !own_login.is_empty() && own_login == accounts.credentials(&control_wire)
        || attack.account.is_some() && attack.account == control.account;
    let names = if one_login {
        visitor.unknown_names_besides(&accounts.strip(&replayed(&control)))
    } else {
        visitor.unknown_names()
    };
    if let Some(names) = names {
        return Ok(held(format!(
            "Not verified: the request may still carry a login under {names}, so what a visitor \
             gets is not known. List that name under Session headers in Authorization only if it \
             is a login, not the thing asked for."
        )));
    }
    // What was taken for the thing asked for may yet be a session: the visitor is then the
    // attacker, whose own values are no leak.
    let exempted = visitor.unknown_names().is_some();

    let as_visitor = uncached(&PocRequest {
        account: None,
        method: visitor.request.method.clone(),
        url: visitor.request.url.clone(),
        headers: visitor
            .request
            .headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: attack
            .body
            .as_ref()
            .map(|_| String::from_utf8_lossy(&visitor.request.body).into_owned()),
    });
    let mut exchanges = Vec::new();
    let (mut answer, id) = send(&held_proof, &as_visitor, via, keep).await?;
    exchanges.extend(id.map(|id| ("The attack sent without a login.".to_string(), id)));
    answer.filled.calc = held_proof.attack.filled.calc;
    let location = answer
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("location"))
        .map_or("", |(_, value)| value.as_str());
    let no_answer = unanswered(&as_visitor.url, answer.status, location).filter(|reason| {
        matches!(
            reason,
            domain::TryReason::RateLimited | domain::TryReason::GatewayError
        )
    });
    if let Some(reason) = no_answer {
        return Ok(Looked {
            shown: Shown::Held(not_known(reason.words())),
            exchanges,
        });
    }
    let Some(anyone) = Seen::of(answer) else {
        return Ok(Looked {
            shown: Shown::Held(not_known("its answer cannot be decoded")),
            exchanges,
        });
    };

    let victim = proof
        .victim
        .as_ref()
        .filter(|victim| !victim.headers.is_empty() || victim.account.is_some());
    let mut named_only = false;
    let (other, whose) = match victim {
        Some(victim) => match attacks_own(&held_proof, victim, &wire, &login)? {
            Whose::Another => (Some(victim), None),
            Whose::NamedApart => {
                named_only = true;
                (Some(victim), None)
            }
            Whose::Own(why) => (None, Some(why)),
        },
        None => (None, None),
    };
    let theirs = if let Some(victim) = other {
        let mut request = as_visitor.clone();
        request.account.clone_from(&victim.account);
        for (name, value) in &victim.headers {
            request
                .headers
                .retain(|own, _| !own.eq_ignore_ascii_case(name));
            request.headers.insert(name.clone(), value.clone());
        }
        let (answer, id) = send(&held_proof, &request, via, keep).await?;
        let role = &victim.role;
        exchanges.extend(id.map(|id| {
            let what = format!("The attack sent as {role}, the account named in victim_role.");
            (what, id)
        }));
        Seen::of(answer).map(|seen| (victim, seen))
    } else {
        None
    };
    let shown = judge(
        &held_proof,
        &sent_text(&wire.url, &wire.headers, &wire.body),
        Login {
            had: visitor.had_login || attack.account.is_some(),
            exempted,
            named_only,
        },
        &anyone,
        other.ok_or_else(|| whose.unwrap_or_else(|| WHOSE.to_string())),
        theirs.as_ref().map(|(_, seen)| seen),
    );
    Ok(Looked { shown, exchanges })
}

/// What is known of the attack's login.
#[derive(Debug, Clone, Copy)]
struct Login {
    had: bool,
    /// A field was sent on to the visitor as the thing asked for.
    exempted: bool,
    /// Only a match of the victim's named value shows whose data came back.
    named_only: bool,
}

/// `anyone` is the visitor's answer. `victim` is the named account when its login is not the
/// attack's, else why there is none, and `theirs` its answer.
fn judge(
    held_proof: &Held<'_>,
    sent: &str,
    login: Login,
    anyone: &Seen,
    victim: Result<&Victim, String>,
    theirs: Option<&Seen>,
) -> Shown {
    let accounts = held_proof.accounts;
    let oracle = held_proof.oracle;
    let whose = || Shown::Held(WHOSE.into());
    let Some(attack) = Seen::of(held_proof.attack.clone()) else {
        return whose();
    };
    let found = Match::of(oracle, &attack);
    let public = anyone.text();
    let anyone_gets = || Shown::Held(if login.exempted { CARRIED } else { ANYONE }.into());
    let leaked: Vec<String> = if login.exempted {
        let attacker = held_proof
            .proof
            .victim
            .as_ref()
            .and_then(|victim| victim.attacker.as_deref());
        attacker.map_or_else(Vec::new, |attacker| accounts.named_for_others(attacker))
    } else {
        accounts.all_named().collect()
    };
    if let Some(value) = leaked.into_iter().find(|value| {
        !holds_token(sent, value) && found.holds(value) && holds_token(&public, value)
    }) {
        return Shown::Flaw(format!(
            "A visitor without a login gets {}, a value named for an account: a leak to \
             everyone.",
            shown(&value)
        ));
    }
    if oracle.holds_on_one_send(&anyone.obs) || !login.had {
        return anyone_gets();
    }
    let victim = match victim {
        Ok(victim) => victim,
        Err(why) => return Shown::Held(why.into()),
    };
    let own = victim
        .attacker
        .as_deref()
        .map_or_else(Vec::new, |attacker| accounts.named(attacker));
    let tells = |value: &str| {
        !own.iter().any(|own| own == value) && !holds_token(sent, value) && found.holds(value)
    };
    let flaw = |value: String| {
        Shown::Flaw(format!(
            "The match holds {value}, a value of the account '{}' named in victim_role, and a \
             visitor without a login does not get what the attack got.",
            victim.role
        ))
    };
    if let Some(value) = accounts.named(&victim.role).iter().find(|v| tells(v)) {
        return flaw(shown(value));
    }
    if login.named_only {
        return Shown::Held(WHOSE_NAMED.into());
    }
    let (Some(theirs), Some(control)) = (
        theirs.filter(|seen| seen.success()),
        Seen::of(held_proof.control.clone()),
    ) else {
        return whose();
    };
    let in_theirs = owner_values(&theirs.reading);
    let control_text = control.text();
    let owned = owner_values(&attack.reading);
    let mut told = owned.iter().filter(|value| {
        in_theirs.contains(value)
            && !holds_token(&control_text, value.text())
            && tells(value.text())
    });
    // What a visitor gets too is not the victim's alone to see.
    match told
        .clone()
        .find(|value| !holds_token(&public, value.text()))
    {
        Some(value) => flaw(value.masked()),
        None if told.next().is_some() => anyone_gets(),
        None => whose(),
    }
}
