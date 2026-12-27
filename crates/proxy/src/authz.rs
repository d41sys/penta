//! Authorization testing: replay a captured request as other identities (and with no session)
//! and compare each response with the original to flag broken access control.
//!
//! A variant counts as **enforced** when the server refuses it (401/403, a configured denial
//! marker, or a redirect the original did not get), as **bypassed** when it gets the original's
//! status and a near-identical body, and as **uncertain** otherwise.
//!
//! Each identity is its own session. A replay carries that identity's credentials and no other
//! session's: the captured request's cookies, its headers, query and path parameters whose
//! names say credential ([`is_credential_name`]), its CSRF form field and URL user info are
//! removed first, nothing a server sets is kept, and redirects are not followed. A request that
//! still holds what was removed (in any common encoding), a credential field in its body, or a
//! token of a known format is not sent at all and is left uncertain. A credential under a name
//! the rule does not know is sent on, so a bypass lists the unknown names it was sent with.
//! There is no way to sign an identity in again, so one
//! whose credential is missing or no longer valid is reported as **expired**, never replayed
//! with another's ([`AuthzSessions`]).

use domain::{is_csrf_name, is_ordinary_value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use domain::{HeaderList, Role, TryReason, Verdict, WorkspaceStore};
use policy::PolicyDecision;
use protect::{ResponseRedactor, ScanSurface, SecretScanner, secret_parts};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

pub mod roles;
mod tries;

use crate::audit_config::action_risk_for_method;
use crate::credential_names::{
    is_credential_name, is_password_field, is_secret_field, normalized_name,
};
use crate::intruder::{AttackContext, AttackControl};
use crate::is_withheld_body;
use crate::replay::{
    ForeignHost, ReplayError, ReplayOptions, ReplayRequest, replay_with_options,
    token_jaccard_similarity,
};
use crate::suite::ToolSource;
use crate::traffic_schema::{
    baseline_refusal, is_sensitive_header_name, is_standard_transport_header, unanswered,
};

/// How a variant's note starts to name the parameters taken off its request.
pub const SENT_WITHOUT: &str = "it was sent without ";

/// Body similarity at or above which a same-status variant counts as a bypass.
pub const DEFAULT_SIMILARITY_THRESHOLD: f64 = 0.9;
/// Only this much of each body is compared.
const MAX_COMPARED_BODY_BYTES: usize = 512 * 1024;

/// Another user's session: the headers to send instead of the original session headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthzIdentity {
    pub name: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuthzConfig {
    pub identities: Vec<AuthzIdentity>,
    /// The hosts each role's credential may go to, by role name ([`roles::parse_binding`]). A
    /// role without an entry is not an agent's to use, and is sent by Authz as before.
    pub role_hosts: BTreeMap<String, Vec<String>>,
    /// Also replay with every session header removed.
    pub test_unauthenticated: bool,
    /// Headers that carry the session besides the credential headers
    /// ([`domain::CREDENTIAL_HEADERS`]).
    pub session_headers: Vec<String>,
    /// Case-insensitive text that marks a refusal when found in the body or `Location`.
    pub enforced_markers: Vec<String>,
    pub similarity_threshold: f64,
    /// Replay methods other than GET, HEAD and OPTIONS (they may change server state).
    pub include_unsafe_methods: bool,
}

impl Default for AuthzConfig {
    fn default() -> Self {
        Self {
            role_hosts: BTreeMap::new(),
            identities: Vec::new(),
            test_unauthenticated: true,
            session_headers: Vec::new(),
            enforced_markers: Vec::new(),
            similarity_threshold: DEFAULT_SIMILARITY_THRESHOLD,
            include_unsafe_methods: false,
        }
    }
}

impl AuthzConfig {
    /// Whether `method` may be replayed under this config.
    #[must_use]
    pub fn allows_method(&self, method: &str) -> bool {
        self.include_unsafe_methods
            || matches!(
                method.trim().to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "OPTIONS"
            )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthzVerdict {
    Bypassed,
    Enforced,
    Uncertain,
    /// The identity has no credential that is still good, so it says nothing about access.
    Expired,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthzVariant {
    /// Identity name, or `Unauthenticated`.
    pub identity: String,
    pub status: u16,
    pub length: usize,
    pub similarity: f64,
    pub verdict: AuthzVerdict,
    /// The recorded replay; `None` when nothing was sent.
    pub traffic_id: Option<i64>,
    /// Why nothing was sent, or why the responses could not be compared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthzResult {
    pub original_traffic_id: Option<i64>,
    pub method: String,
    pub url: String,
    pub original_status: u16,
    pub original_length: usize,
    pub variants: Vec<AuthzVariant>,
    pub checked_at_ms: i64,
    /// Why what was tried is not in the ledger of tries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unrecorded: Option<String>,
}

impl AuthzResult {
    /// The worst verdict across variants: bypassed, uncertain, expired, then enforced.
    #[must_use]
    pub fn worst(&self) -> Option<AuthzVerdict> {
        let rank = |v: AuthzVerdict| match v {
            AuthzVerdict::Bypassed => 3,
            AuthzVerdict::Uncertain => 2,
            AuthzVerdict::Expired => 1,
            AuthzVerdict::Enforced => 0,
        };
        self.variants
            .iter()
            .map(|v| v.verdict)
            .max_by_key(|v| rank(*v))
    }
}

/// A captured exchange to test.
#[derive(Debug, Clone)]
pub struct AuthzOriginal<'a> {
    pub request: &'a ReplayRequest,
    pub status: u16,
    pub body: &'a [u8],
    pub traffic_id: Option<i64>,
}

/// The identities a server has refused as no longer valid. A refusal holds for one origin and
/// for one identity as it was sent, its name and its headers (vault handles, in the app): it says
/// nothing about another server, about any other identity, or about the same one once its
/// credential changes.
#[derive(Debug, Default)]
pub struct AuthzSessions {
    refused: Mutex<Vec<(String, AuthzIdentity)>>,
}

impl AuthzSessions {
    fn refused(&self) -> MutexGuard<'_, Vec<(String, AuthzIdentity)>> {
        self.refused.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Try every identity again.
    pub fn forget(&self) {
        self.refused().clear();
    }

    fn is_refused(&self, origin: &str, identity: &AuthzIdentity) -> bool {
        self.refused()
            .iter()
            .any(|(at, who)| at == origin && who == identity)
    }

    /// Why `identity` is not to be sent to `origin`, if it is not.
    fn expired(
        &self,
        origin: &str,
        identity: &AuthzIdentity,
        vault: Option<&protect::AgentVaultBroker>,
    ) -> Option<&'static str> {
        if identity.headers.values().all(String::is_empty) {
            return Some("no credential is stored for this identity");
        }
        if self.is_refused(origin, identity) {
            return Some(REFUSED);
        }
        // Only the vault can read the expiry of a credential it holds.
        identity
            .headers
            .values()
            .any(|value| vault.is_some_and(|vault| vault.credential_expired(value)))
            .then_some("its token has expired")
    }

    fn refuse(&self, origin: &str, identity: &AuthzIdentity) {
        if !self.is_refused(origin, identity) {
            self.refused().push((origin.to_string(), identity.clone()));
        }
    }
}

const REFUSED: &str = "the server says its token is no longer valid";

/// Whether a response says the credential it was sent is no good (RFC 6750 `invalid_token`).
fn says_token_invalid(status: u16, headers: &HeaderList) -> bool {
    status == 401
        && headers
            .get_all("www-authenticate")
            .any(|v| v.to_ascii_lowercase().contains("invalid_token"))
}

/// Shorter values are too likely to turn up by chance to be told apart from ordinary text.
const MIN_CREDENTIAL_LEN: usize = 6;

/// Request headers that are neither standard nor anyone's credential.
const HARMLESS_HEADERS: &[&str] = &[
    "accept-charset",
    "accept-language",
    "api-version",
    "baggage",
    "expect",
    "idempotency-key",
    "if-match",
    "if-range",
    "if-unmodified-since",
    "max-forwards",
    "range",
    "save-data",
    "sec-gpc",
    "traceparent",
    "tracestate",
    "x-amz-date",
    "x-api-version",
    "x-correlation-id",
    "x-request-id",
    "x-requested-with",
];

/// Parameter names (as [`normalized_name`] writes them) that page, sort and filter.
const HARMLESS_PARAMS: &[&str] = &[
    "",
    "callback",
    "count",
    "cursor",
    "expand",
    "fields",
    "filter",
    "format",
    "from",
    "id",
    "include",
    "lang",
    "limit",
    "locale",
    "nexttoken",
    "offset",
    "order",
    "orderby",
    "page",
    "pagesize",
    "pagetoken",
    "perpage",
    "q",
    "query",
    "search",
    "since",
    "size",
    "sort",
    "sortkey",
    "to",
    "until",
    "v",
    "version",
];

/// Whether `value` is long and mixed enough to be a generated secret rather than a word or a
/// number.
fn looks_random(value: &str, min_len: usize) -> bool {
    if value.len() < min_len
        || !value.bytes().any(|b| b.is_ascii_digit())
        || !value.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return false;
    }
    let mut counts = [0u32; 256];
    for byte in value.bytes() {
        counts[usize::from(byte)] += 1;
    }
    let len = f64::from(u32::try_from(value.len()).unwrap_or(u32::MAX));
    let entropy: f64 = counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = f64::from(n) / len;
            -p * p.log2()
        })
        .sum();
    entropy >= 3.3
}

/// The captured request without its session.
struct Stripped {
    request: ReplayRequest,
    /// Every value it sent as a credential.
    sent: Vec<Zeroizing<String>>,
    /// An anti-forgery header or form field was removed.
    lost_csrf: bool,
    /// Why it cannot be made free of the session.
    unremovable: Option<&'static str>,
    /// Names sent on that no rule knows.
    unknown: BTreeSet<String>,
    /// Parameters and fields taken off.
    removed: BTreeSet<String>,
}

const BODY_FIELD: &str = "the request body holds a credential that cannot be removed";

/// What is removed besides what a name says by itself.
struct Removal<'a> {
    /// Session headers the operator listed; parameters of these names go too.
    listed: BTreeSet<String>,
    /// Headers an identity sets itself.
    own: &'a [&'a str],
}

impl Removal<'_> {
    fn is_credential(&self, name: &str) -> bool {
        is_credential_name(name) || self.listed.contains(&normalized_name(name))
    }
}

/// Whether a cookie of this name says which thing is being looked at: a user, a tenant, a
/// project. However random, such an id is not a secret.
fn names_a_thing(name: &str) -> bool {
    let name = normalized_name(name);
    [
        "id",
        "account",
        "org",
        "organisation",
        "organization",
        "project",
        "team",
        "tenant",
        "workspace",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
}

/// Cookies all go; only what is plausibly secret is then looked for elsewhere, so that the ids
/// and preferences a cookie also holds do not stop the request that names them.
fn cookie_secrets(header: &str, removal: &Removal<'_>, sent: &mut Vec<Zeroizing<String>>) {
    for piece in header.split(';') {
        let Some((name, value)) = piece.split_once('=') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim().trim_matches('"'));
        let secret =
            removal.is_credential(name) || (!names_a_thing(name) && looks_random(value, 24));
        if secret {
            sent.push(Zeroizing::new(value.to_string()));
        }
    }
}

fn strip_headers(out: &mut Stripped, removal: &Removal<'_>) {
    let Stripped {
        request,
        sent,
        lost_csrf,
        unknown,
        ..
    } = out;
    request.headers.retain(|name, value| {
        let lower = name.to_ascii_lowercase();
        let credential = is_sensitive_header_name(name) || removal.is_credential(name);
        if lower == "cookie" {
            cookie_secrets(value, removal, sent);
        } else if credential {
            sent.extend(secret_parts(value.trim()));
        }
        *lost_csrf |= is_csrf_name(name);
        let own = removal.own.iter().any(|o| o.eq_ignore_ascii_case(name));
        let kept = !credential && !own && !value.contains("{{vault:");
        if kept && !is_standard_transport_header(&lower) && !HARMLESS_HEADERS.contains(&&*lower) {
            unknown.insert(lower);
        }
        kept
    });
}

/// Note a parameter that stays on the request.
fn note_unknown(name: &str, unknown: &mut BTreeSet<String>) {
    if !HARMLESS_PARAMS.contains(&normalized_name(name).as_str()) {
        unknown.insert(name.to_string());
    }
}

/// The request's own URL, and the one in `Referer`, which repeats the page's.
fn strip_urls(out: &mut Stripped, removal: &Removal<'_>) {
    let mut unknown = std::mem::take(&mut out.unknown);
    if let Some(url) = strip_url(out, &out.request.url.clone(), removal, &mut unknown) {
        out.request.url = url;
    }
    out.unknown = unknown;
    let referer = out.request.headers.get("referer").map(str::to_string);
    // What the page's address holds is not a parameter this request sends, and it names what
    // the page shows: only a value there that could be a secret is looked for elsewhere.
    let before = out.sent.len();
    if let Some(url) = referer.and_then(|url| strip_url(out, &url, removal, &mut BTreeSet::new())) {
        out.request.headers.set("Referer", url);
    }
    for value in out.sent.split_off(before) {
        if looks_random(&value, 16) {
            out.sent.push(value);
        }
    }
}

/// `url` without its user info and credential query and path parameters, if it has any. What
/// stays is written as it was.
fn strip_url(
    out: &mut Stripped,
    url: &str,
    removal: &Removal<'_>,
    unknown: &mut BTreeSet<String>,
) -> Option<String> {
    let mut parsed = Url::parse(url).ok()?;
    let mut changed = false;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        for part in [Some(parsed.username()), parsed.password()] {
            out.sent.extend(part.map(|p| Zeroizing::new(p.to_string())));
        }
        changed = parsed.set_username("").is_ok() && parsed.set_password(None).is_ok();
    }
    // `/users;jsessionid=…`: parameters of a path segment.
    if parsed.path().contains(';') {
        let mut removed = false;
        let path: Vec<String> = parsed
            .path()
            .split('/')
            .map(|segment| {
                let mut parts = segment.split(';');
                let mut kept = parts.next().unwrap_or_default().to_string();
                for part in parts {
                    match part.split_once('=') {
                        Some((name, value)) if removal.is_credential(name) => {
                            out.sent.push(Zeroizing::new(value.to_string()));
                            out.removed.insert(name.to_string());
                            removed = true;
                        }
                        _ => {
                            kept.push(';');
                            kept.push_str(part);
                        }
                    }
                }
                kept
            })
            .collect();
        if removed {
            parsed.set_path(&path.join("/"));
            changed = true;
        }
    }
    if let Some(query) = parsed.query() {
        let kept: Vec<&str> = query
            .split('&')
            .filter(|pair| {
                let Some((key, value)) = url::form_urlencoded::parse(pair.as_bytes()).next() else {
                    return true;
                };
                // `code` and `key` are ordinary names, except around a long random value.
                let credential = removal.is_credential(&key)
                    || (matches!(normalized_name(&key).as_str(), "code" | "key")
                        && looks_random(&value, 16));
                if !credential {
                    note_unknown(&key, unknown);
                    return true;
                }
                out.removed.insert(key.into_owned());
                out.sent.push(Zeroizing::new(value.into_owned()));
                if let Some((_, raw)) = pair.split_once('=') {
                    out.sent.push(Zeroizing::new(raw.to_string()));
                }
                false
            })
            .collect();
        if kept.len() != query.split('&').count() {
            let query = kept.join("&");
            parsed.set_query((!query.is_empty()).then_some(query.as_str()));
            changed = true;
        }
    }
    changed.then(|| parsed.to_string())
}

/// Whether the field `name` holds a credential as `value`. A password or a one-time code is one
/// however weak, unless it only says yes or no. A sentence, a number, a flag or a short word is
/// none under another name, except that a field which holds a secret and nothing else is judged
/// by its length alone.
fn is_credential_field(name: &str, value: &str, removal: &Removal<'_>) -> bool {
    if is_password_field(name) {
        return !matches!(value, "" | "true" | "false");
    }
    if value.contains(char::is_whitespace) || value.len() < MIN_CREDENTIAL_LEN {
        return false;
    }
    if is_secret_field(name) {
        return true;
    }
    // A generated value nearly always has a capital among small letters; a word does not.
    let mixed =
        value.chars().skip(1).any(char::is_uppercase) && value.chars().any(char::is_lowercase);
    removal.is_credential(name) && (mixed || !is_ordinary_value(value))
}

fn json_holds_credential(value: &serde_json::Value, removal: &Removal<'_>) -> bool {
    match value {
        serde_json::Value::Object(members) => members.iter().any(|(name, value)| {
            let held = match value {
                serde_json::Value::String(text) => is_credential_field(name, text, removal),
                // A code or a password may be written as a number.
                serde_json::Value::Number(n) => {
                    is_password_field(name) && is_credential_field(name, &n.to_string(), removal)
                }
                _ => false,
            };
            held || json_holds_credential(value, removal)
        }),
        serde_json::Value::Array(items) => items.iter().any(|v| json_holds_credential(v, removal)),
        _ => false,
    }
}

/// The `name="value"` pairs of an XML start tag, without the namespace declarations.
fn xml_attributes(tag: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut rest = tag.split_once(char::is_whitespace).map_or("", |(_, r)| r);
    std::iter::from_fn(move || {
        loop {
            let (name, after) = rest.split_once('=')?;
            let after = after.trim_start();
            let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''))?;
            let (value, next) = after[1..].split_once(quote)?;
            rest = next;
            let name = name.trim();
            if !name.starts_with("xmlns") {
                return Some((name.rsplit(':').next().unwrap_or(name), value));
            }
        }
    })
}

/// Whether an XML element or attribute named for a credential, such as `<wsse:Password>`,
/// holds one.
fn xml_holds_credential(body: &str, removal: &Removal<'_>) -> bool {
    body.match_indices('<').any(|(at, _)| {
        let Some((tag, after)) = body[at + 1..].split_once('>') else {
            return false;
        };
        if tag.starts_with(['/', '!', '?']) {
            return false;
        }
        if xml_attributes(tag).any(|(name, value)| is_credential_field(name, value, removal)) {
            return true;
        }
        if tag.ends_with('/') {
            return false;
        }
        let name = tag.split_whitespace().next().unwrap_or_default();
        let name = name.rsplit(':').next().unwrap_or(name);
        let text = match after.trim_start().strip_prefix("<![CDATA[") {
            Some(data) => data.split_once("]]>").map_or("", |(data, _)| data),
            None => after.split('<').next().unwrap_or_default(),
        }
        .trim();
        is_credential_field(name, text, removal)
    })
}

/// Look through the body's fields. An anti-forgery form field is removed; any other credential
/// is part of what the request does, so the request cannot be sent without it.
fn strip_body(out: &mut Stripped, removal: &Removal<'_>) {
    let kind = out
        .request
        .headers
        .get("content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let Ok(body) = std::str::from_utf8(&out.request.body) else {
        return;
    };
    // A byte-order mark is not part of what the body says.
    let body = body.trim_start_matches('\u{feff}');
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(body) {
        if json_holds_credential(&json, removal) {
            out.unremovable = Some(BODY_FIELD);
        }
        return;
    }
    if body.trim_start().starts_with('<') {
        if xml_holds_credential(body, removal) {
            out.unremovable = Some(BODY_FIELD);
        }
        return;
    }
    if kind.contains("multipart/") {
        let holds = body.split("name=\"").skip(1).any(|part| {
            let Some((name, rest)) = part.split_once('"') else {
                return false;
            };
            let value = rest
                .split_once("\r\n\r\n")
                .and_then(|(_, v)| v.split("\r\n").next())
                .unwrap_or_default();
            is_credential_field(name, value, removal)
        });
        if holds {
            out.unremovable = Some(BODY_FIELD);
        }
        return;
    }
    let form = kind.contains("x-www-form-urlencoded");
    if !form && (!body.contains('=') || body.contains(char::is_whitespace)) {
        return;
    }
    let mut removed = false;
    let kept: Vec<&str> = body
        .split('&')
        .filter(|pair| {
            let Some((name, value)) = url::form_urlencoded::parse(pair.as_bytes()).next() else {
                return true;
            };
            if form && is_csrf_name(&name) {
                out.sent.push(Zeroizing::new(value.into_owned()));
                out.lost_csrf = true;
                out.removed.insert(name.into_owned());
                removed = true;
                return false;
            }
            if is_credential_field(&name, &value, removal) {
                out.unremovable = Some(BODY_FIELD);
            } else if form {
                note_unknown(&name, &mut out.unknown);
            }
            true
        })
        .collect();
    if removed {
        out.request.body = kept.join("&").into_bytes();
        out.request.headers.remove("content-length");
    }
}

/// `original` without its session: see the module documentation.
fn without_session(original: &ReplayRequest, removal: &Removal<'_>) -> Stripped {
    let mut out = Stripped {
        request: original.clone(),
        sent: Vec::new(),
        lost_csrf: false,
        unremovable: None,
        unknown: BTreeSet::new(),
        removed: BTreeSet::new(),
    };
    strip_headers(&mut out, removal);
    strip_urls(&mut out, removal);
    strip_body(&mut out, removal);
    out.sent.retain(|value| value.len() >= MIN_CREDENTIAL_LEN);
    out
}

/// The identities saved for authorization checks, and the headers listed as carrying a session.
#[derive(Debug, Default)]
pub(crate) struct SavedIdentities(AuthzConfig);

impl SavedIdentities {
    /// None when nothing is saved, or what is saved cannot be read.
    pub(crate) fn load(store: &WorkspaceStore) -> Self {
        Self(
            store
                .get_kv(domain::AUTHZ_SETTINGS_KEY)
                .ok()
                .flatten()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .and_then(|saved| serde_json::from_value(saved.get("config")?.clone()).ok())
                .unwrap_or_default(),
        )
    }
}

/// As whom a request with these parts is sent: anonymous when it carries no credential at all,
/// a saved identity when its headers are the only credential, and unknown otherwise, also when
/// it carries a header nothing is known of.
pub(crate) fn request_role(
    method: &str,
    url: &str,
    headers: &HeaderList,
    body: &[u8],
    saved: &SavedIdentities,
) -> Role {
    let listed: BTreeSet<String> = saved
        .0
        .session_headers
        .iter()
        .map(|name| normalized_name(name))
        .collect();
    let bare = |headers: HeaderList| {
        let request = ReplayRequest {
            method: method.to_string(),
            url: url.to_string(),
            headers,
            body: body.to_vec(),
        };
        let removal = Removal {
            listed: listed.clone(),
            own: &[],
        };
        let stripped = without_session(&request, &removal);
        stripped.request.url == request.url
            && stripped.request.body == request.body
            && stripped.request.headers.len() == request.headers.len()
            && stripped.unremovable.is_none()
            && carries_credential(
                &stripped.request,
                &ResponseRedactor::from_secrets(stripped.sent),
            )
            .is_none()
            && request.headers.iter().all(|(name, _)| {
                let name = name.to_ascii_lowercase();
                is_standard_transport_header(&name) || HARMLESS_HEADERS.contains(&name.as_str())
            })
    };
    if bare(headers.clone()) {
        return Role::Anonymous;
    }
    let mut matching = saved.0.identities.iter().filter(|identity| {
        let own = |name: &str| {
            identity
                .headers
                .keys()
                .any(|own| own.eq_ignore_ascii_case(name))
        };
        let carried = identity.headers.iter().all(|(name, value)| {
            headers
                .iter()
                .any(|(n, v)| n.eq_ignore_ascii_case(name) && v == value)
        });
        let mut rest = headers.clone();
        rest.retain(|name, _| !own(name));
        !identity.headers.is_empty() && carried && bare(rest)
    });
    match (matching.next(), matching.next()) {
        (Some(identity), None) => Role::Named(identity.name.clone()),
        _ => Role::Unknown,
    }
}

/// Why `stripped` cannot be sent as someone else: it still holds a credential the capture
/// `sent`, in any common encoding, or a token of a known format.
fn carries_credential(stripped: &ReplayRequest, sent: &ResponseRedactor) -> Option<&'static str> {
    let headers: String = stripped
        .headers
        .iter()
        .map(|(name, value)| format!("{name}: {value}\n"))
        .collect();
    let parts = [
        stripped.url.as_bytes(),
        headers.as_bytes(),
        stripped.body.as_slice(),
    ];
    if parts.iter().any(|part| {
        let decoded: Vec<u8> = percent_encoding::percent_decode(part).collect();
        sent.redact_bytes(part).1 || sent.redact_bytes(&decoded).1
    }) {
        return Some(
            "the request repeats a credential of the captured session where it cannot be removed",
        );
    }
    let scanner = SecretScanner { include_pii: false };
    parts
        .iter()
        .any(|part| {
            let text = String::from_utf8_lossy(part);
            scanner
                .scan_text(&text, ScanSurface::HttpProxyTraffic, "", None, None)
                .iter()
                // A "name = value" guess takes prose for a secret; fields are judged above.
                .any(|hit| hit.detector_id != "SEC-GENERIC-ASSIGN")
        })
        .then_some("the request holds what reads as a credential and cannot be removed")
}

/// The first few of `names`, and how many there are.
fn listed(names: &BTreeSet<String>) -> Option<String> {
    const SHOWN: usize = 5;
    if names.is_empty() {
        return None;
    }
    let shown: Vec<&str> = names.iter().take(SHOWN).map(String::as_str).collect();
    let more = if names.len() > SHOWN { ", …" } else { "" };
    Some(format!("{}{more} ({})", shown.join(", "), names.len()))
}

/// What a bypass may owe to: the names it was sent with that no rule knows.
fn unknown_note(unknown: &BTreeSet<String>) -> Option<String> {
    listed(unknown).map(|names| {
        format!(
            "it was also sent {names}; if one of these is a session, add it under Session headers"
        )
    })
}

/// Put `identity`'s headers on `req`, in place of any it has of the same names.
fn with_identity(req: &mut ReplayRequest, identity: &AuthzIdentity) {
    req.headers.retain(|name, _| {
        !identity
            .headers
            .keys()
            .any(|own| own.eq_ignore_ascii_case(name))
    });
    for (name, value) in &identity.headers {
        req.headers.push(name.as_str(), value.as_str());
    }
}

/// Query parameters that say where to go after signing in.
const RETURN_PARAMS: &[&str] = &[
    "continue",
    "goto",
    "next",
    "redirect",
    "redirectto",
    "redirecturi",
    "redirecturl",
    "relaystate",
    "return",
    "returnto",
    "returnurl",
    "service",
];

/// Whether a redirect from `from` to `location` sends the caller to sign in.
pub fn is_login_redirect(from: &str, location: &str) -> bool {
    let Ok(from) = Url::parse(from) else {
        return false;
    };
    let Ok(to) = from.join(location) else {
        return false;
    };
    let elsewhere = to.origin() != from.origin();
    let host = to.host_str().filter(|_| elsewhere).unwrap_or_default();
    let segments: Vec<String> = to.path().split('/').map(normalized_name).collect();
    let signs_in = |part: &str| {
        part.starts_with("login")
            || part.ends_with("login")
            || part.starts_with("signin")
            || part.ends_with("signin")
            || part.starts_with("oauth")
            || matches!(part, "auth" | "authorize" | "logon" | "sso" | "saml")
    };
    host.split('.').any(signs_in)
        // `wp-login.php` is `wp-login` and `php`.
        || to
            .path()
            .split(['/', '.'])
            .any(|part| signs_in(&normalized_name(part)))
        || segments
            .windows(2)
            .any(|w| matches!(w[0].as_str(), "session" | "sessions") && w[1] == "new")
        || (elsewhere
            && to
                .query_pairs()
                .any(|(name, _)| RETURN_PARAMS.contains(&normalized_name(&name).as_str())))
}

fn compared(body: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(&body[..body.len().min(MAX_COMPARED_BODY_BYTES)])
}

/// Classify one variant response against the original.
#[must_use]
pub fn classify(
    original_status: u16,
    original_body: &[u8],
    status: u16,
    headers: &HeaderList,
    body: &[u8],
    config: &AuthzConfig,
) -> (AuthzVerdict, f64) {
    let similarity = token_jaccard_similarity(&compared(original_body), &compared(body));
    let location = headers.get("location").unwrap_or_default();
    let text = compared(body).to_ascii_lowercase();
    let marker_hit = config.enforced_markers.iter().any(|m| {
        let m = m.trim().to_ascii_lowercase();
        !m.is_empty() && (text.contains(&m) || location.to_ascii_lowercase().contains(&m))
    });
    let refused_redirect = (300..400).contains(&status) && !(300..400).contains(&original_status);
    let verdict = if matches!(status, 401 | 403) || marker_hit || refused_redirect {
        AuthzVerdict::Enforced
    } else if is_withheld_body(original_body) || is_withheld_body(body) {
        // Placeholders match each other whatever the server sent.
        return (AuthzVerdict::Uncertain, 0.0);
    } else if status == original_status && similarity >= config.similarity_threshold {
        AuthzVerdict::Bypassed
    } else {
        AuthzVerdict::Uncertain
    };
    (verdict, similarity)
}

fn not_sent(identity: String, verdict: AuthzVerdict, why: &str) -> AuthzVariant {
    AuthzVariant {
        identity,
        status: 0,
        length: 0,
        similarity: 0.0,
        verdict,
        traffic_id: None,
        note: Some(why.to_string()),
    }
}

/// Headers that say how to read the body, not who sends it: an identity setting one does not
/// make the captured one part of a session.
fn is_representation_header(name: &str) -> bool {
    [
        "content-type",
        "content-length",
        "accept",
        "accept-encoding",
        "accept-language",
    ]
    .iter()
    .any(|h| name.eq_ignore_ascii_case(h))
}

/// Replay `original` once per identity (and once unauthenticated, if enabled) and classify each
/// response. An identity `sessions` or the vault knows to be expired is not sent. Returns `None` when the original is not a successful response, its method is not
/// allowed, nothing is configured to test, or the run was stopped before any variant was sent.
///
/// # Errors
/// [`ReplayError::Unrecorded`] when a variant was sent but History could not record it, and
/// [`ReplayError::Vault`] when a handle names no credential; the variants after it are not sent.
/// `vault` fills in the `{{vault:...}}` handles that identity headers carry.
pub async fn check_authorization(
    original: AuthzOriginal<'_>,
    identities: &[AuthzIdentity],
    vault: Option<&protect::AgentVaultBroker>,
    sessions: &AuthzSessions,
    config: &AuthzConfig,
    ctx: AttackContext<'_>,
    control: &AttackControl,
) -> Result<Option<AuthzResult>, ReplayError> {
    let _work = policy::stop::begin(policy::stop::WorkKind::Authz);
    let refusal = if (200..300).contains(&original.status) {
        (!config.allows_method(&original.request.method)).then_some(TryReason::UnsafeMethod)
    } else {
        // Any other answer is not one to compare with, and says nothing of the endpoint.
        let Some(reason) = baseline_refusal(&original.request.url, original.status, "") else {
            return Ok(None);
        };
        Some(reason)
    };
    if let Some(reason) = refusal {
        tries::refused(ctx.store, &original, identities, config, reason)?;
        return Ok(None);
    }
    // What one identity sends, no other replay may carry over from the captured request.
    let own: Vec<&str> = identities
        .iter()
        .flat_map(|i| i.headers.keys())
        .map(String::as_str)
        .filter(|name| !is_representation_header(name))
        .collect();
    let removal = Removal {
        listed: config
            .session_headers
            .iter()
            .map(|name| normalized_name(name))
            .collect(),
        own: &own,
    };
    let Stripped {
        request: stripped,
        sent,
        lost_csrf,
        unremovable,
        unknown,
        removed,
    } = without_session(original.request, &removal);
    let unsendable = unremovable
        .or_else(|| carries_credential(&stripped, &ResponseRedactor::from_secrets(sent)));
    let unknown = unknown_note(&unknown);
    // Said of every verdict: an ordinary parameter such as `?sid=17` may be what was taken off.
    let removed = listed(&removed).map(|names| format!("{SENT_WITHOUT}{names}"));
    let runs: Vec<Option<&AuthzIdentity>> = identities
        .iter()
        .map(Some)
        .chain(config.test_unauthenticated.then_some(None))
        .collect();
    if runs.is_empty() {
        return Ok(None);
    }
    let risk = action_risk_for_method(&original.request.method);
    if !matches!(
        ctx.policy.evaluate_url(&original.request.url, risk),
        PolicyDecision::Allow
    ) {
        tries::refused(ctx.store, &original, identities, config, TryReason::Blocked)?;
        return Ok(None);
    }
    let url = Url::parse(&original.request.url).ok();
    let host = url.as_ref().and_then(|u| u.host_str().map(str::to_string));
    let origin = url.map_or_else(String::new, |u| u.origin().ascii_serialization());
    // A vault handle outside the headers names a credential whoever sends it.
    let names_handle = [
        stripped.url.as_str(),
        &String::from_utf8_lossy(&stripped.body),
    ]
    .iter()
    .any(|part| part.contains("{{vault:"));
    let reads = matches!(
        original.request.method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    );
    let mut variants = Vec::with_capacity(runs.len());
    let mut tried = tries::Recorder::default();
    for &identity in &runs {
        if !control.proceed().await {
            break;
        }
        let name = identity
            .map_or("Unauthenticated", |i| i.name.as_str())
            .to_string();
        if let Some(why) = identity.and_then(|i| sessions.expired(&origin, i, vault)) {
            tried.add(identity, Verdict::NotRun(TryReason::SessionExpired), None);
            variants.push(not_sent(name, AuthzVerdict::Expired, why));
            continue;
        }
        // Without a session there is no vault, so there the replay itself refuses a handle.
        let why = unsendable.or_else(|| {
            (identity.is_some() && names_handle)
                .then_some("the request itself names a stored credential")
        });
        if let Some(why) = why {
            tried.add(
                identity,
                Verdict::NotRun(TryReason::CredentialInRequest),
                None,
            );
            variants.push(not_sent(name, AuthzVerdict::Uncertain, why));
            continue;
        }
        if let Some(identity) = identity
            && let Some(hosts) = roles::hosts_of(&config.role_hosts, &identity.name)
            && !Url::parse(&stripped.url).is_ok_and(|url| roles::fits(hosts, &url).is_some())
        {
            variants.push(not_sent(
                name,
                AuthzVerdict::Uncertain,
                "left out: this role is not bound to this host",
            ));
            continue;
        }
        let mut req = stripped.clone();
        if let Some(identity) = identity {
            with_identity(&mut req, identity);
        }
        if let Some(host) = &host
            && !control.paced(ctx.pacer, host).await
        {
            break;
        }
        let options = ReplayOptions {
            blobs: ctx.blobs,
            bus: ctx.bus,
            tool_source: ToolSource::Authz,
            // Without a session there is nothing for the vault to fill in.
            vault_broker: identity.and(vault),
            actor_label: "authz",
            foreign_host: ForeignHost::IfInScope,
            ..ReplayOptions::default()
        };
        let resp = match control
            .in_flight(replay_with_options(&req, ctx.policy, ctx.store, options))
            .await
        {
            Ok(resp) => resp,
            Err(ReplayError::Vault(_)) if identity.is_none() => {
                tried.add(
                    identity,
                    Verdict::NotRun(TryReason::CredentialInRequest),
                    None,
                );
                variants.push(not_sent(
                    name,
                    AuthzVerdict::Uncertain,
                    "the request itself names a stored credential",
                ));
                continue;
            }
            Err(err @ (ReplayError::Unrecorded { .. } | ReplayError::Vault(_))) => return Err(err),
            Err(ReplayError::PolicyDenied(reason)) => {
                tried.add(identity, Verdict::NotRun(TryReason::Blocked), None);
                variants.push(not_sent(name, AuthzVerdict::Uncertain, &reason));
                continue;
            }
            Err(_) => {
                tried.add(identity, Verdict::Unclear(TryReason::NoAnswer), None);
                continue;
            }
        };
        if let Some(host) = &host {
            ctx.pacer
                .record_status(host, resp.status_code, resp.headers.get("retry-after"));
        }
        let (mut verdict, similarity) = classify(
            original.status,
            original.body,
            resp.status_code,
            &resp.headers,
            &resp.body,
            config,
        );
        let withheld = is_withheld_body(original.body) || is_withheld_body(&resp.body);
        let mut note = withheld
            .then(|| "a response body was withheld, so the two cannot be compared".to_string());
        let mut unclear = if withheld {
            TryReason::BodyWithheld
        } else {
            TryReason::ResponsesDiffer
        };
        if let Some(identity) = identity {
            if says_token_invalid(resp.status_code, &resp.headers) {
                // The refusal is of the credential, not of the access it was to test.
                sessions.refuse(&origin, identity);
                verdict = AuthzVerdict::Expired;
                note = Some(REFUSED.to_string());
            } else if verdict == AuthzVerdict::Enforced {
                let location = resp.headers.get("location").unwrap_or_default();
                let why = if unanswered(&req.url, resp.status_code, location)
                    == Some(TryReason::SessionExpired)
                {
                    Some((
                        "it was asked to sign in, so its session may have expired",
                        TryReason::SessionExpired,
                    ))
                } else if lost_csrf && !reads && !identity.headers.keys().any(|n| is_csrf_name(n)) {
                    Some((
                        "the captured CSRF token was removed, so the refusal may be only of that",
                        TryReason::CsrfRemoved,
                    ))
                } else {
                    None
                };
                if let Some((why, reason)) = why {
                    unclear = reason;
                    verdict = AuthzVerdict::Uncertain;
                    note = Some(why.to_string());
                }
            }
        }
        // Too many requests or a gateway's page is no answer of the server's, refusal or not.
        if let Some(reason @ (TryReason::RateLimited | TryReason::GatewayError)) =
            unanswered(&req.url, resp.status_code, "")
        {
            note = Some(reason.words().to_string());
            unclear = reason;
            verdict = AuthzVerdict::Uncertain;
        }
        if verdict == AuthzVerdict::Bypassed {
            note = note.or_else(|| unknown.clone());
        }
        if let Some(removed) = &removed {
            note = Some(note.map_or_else(|| removed.clone(), |note| format!("{note}; {removed}")));
        }
        let outcome = match verdict {
            AuthzVerdict::Bypassed => Verdict::Issue,
            AuthzVerdict::Enforced => Verdict::NoIssue,
            AuthzVerdict::Uncertain => Verdict::Unclear(unclear),
            AuthzVerdict::Expired => Verdict::Unclear(TryReason::SessionExpired),
        };
        tried.add(identity, outcome, Some(resp.traffic_id));
        variants.push(AuthzVariant {
            note,
            identity: name,
            status: resp.status_code,
            length: resp.body.len(),
            similarity,
            verdict,
            traffic_id: Some(resp.traffic_id),
        });
    }
    // A stop leaves the identities after it unrun.
    let unrecorded = tried
        .finish(ctx.store, &original, &runs, TryReason::Stopped)
        .err();
    if variants.is_empty() {
        return match unrecorded {
            Some(why) => Err(ReplayError::Store(why)),
            None => Ok(None),
        };
    }
    Ok(Some(AuthzResult {
        unrecorded: unrecorded.map(|why| format!("What was tried could not be recorded: {why}")),
        original_traffic_id: original.traffic_id,
        method: original.request.method.clone(),
        url: original.request.url.clone(),
        original_status: original.status,
        original_length: original.body.len(),
        variants,
        checked_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(headers: &[(&str, &str)]) -> ReplayRequest {
        ReplayRequest {
            method: "POST".into(),
            url: "https://shop.test/api/orders/7".into(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            body: b"{\"note\":\"x\"}".to_vec(),
        }
    }

    #[test]
    fn variant_swaps_only_the_session_and_keeps_the_rest_of_the_request() {
        let original = req(&[
            ("cookie", "sid=admin"),
            ("Authorization", "Bearer admin"),
            ("X-CSRF-Token", "t1"),
            ("Content-Type", "application/json"),
        ]);
        let user = AuthzIdentity {
            name: "user".into(),
            headers: BTreeMap::from([("Cookie".into(), "sid=user".into())]),
        };
        let removal = Removal {
            listed: BTreeSet::new(),
            own: &[],
        };
        let anon = without_session(&original, &removal).request;
        let mut v = anon.clone();
        with_identity(&mut v, &user);
        assert_eq!(
            v.headers.get_all("cookie").collect::<Vec<_>>(),
            vec!["sid=user"]
        );
        assert!(!v.headers.contains("Authorization"));
        // The CSRF token belongs to the captured session.
        assert!(!v.headers.contains("X-CSRF-Token"));
        assert_eq!(v.headers.get("Content-Type"), Some("application/json"));
        assert_eq!(v.body, original.body);
        assert_eq!(v.method, "POST");

        assert_eq!(
            anon.headers.iter().collect::<Vec<_>>(),
            [("Content-Type", "application/json")]
        );
    }

    #[test]
    fn classification_covers_refusals_bypasses_and_differences() {
        let cfg = AuthzConfig {
            enforced_markers: vec!["please log in".into()],
            ..AuthzConfig::default()
        };
        let none = HeaderList::new();
        let body = br#"{"id":7,"owner":"alice","total":42}"#;
        assert_eq!(
            classify(200, body, 403, &none, b"no", &cfg).0,
            AuthzVerdict::Enforced
        );
        assert_eq!(
            classify(200, body, 200, &none, body, &cfg).0,
            AuthzVerdict::Bypassed
        );
        assert_eq!(
            classify(200, body, 200, &none, b"<p>Please log in</p>", &cfg).0,
            AuthzVerdict::Enforced
        );
        let login = HeaderList::from_iter([("Location", "/login")]);
        assert_eq!(
            classify(200, body, 302, &login, b"", &cfg).0,
            AuthzVerdict::Enforced
        );
        assert_eq!(
            classify(
                200,
                body,
                200,
                &none,
                br#"{"id":8,"owner":"bob","total":1,"x":2}"#,
                &cfg
            )
            .0,
            AuthzVerdict::Uncertain
        );
    }

    #[test]
    fn unsafe_methods_need_opt_in() {
        let cfg = AuthzConfig::default();
        assert!(cfg.allows_method("get"));
        assert!(!cfg.allows_method("DELETE"));
        let cfg = AuthzConfig {
            include_unsafe_methods: true,
            ..cfg
        };
        assert!(cfg.allows_method("DELETE"));
    }
}
