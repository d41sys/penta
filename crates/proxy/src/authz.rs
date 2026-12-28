//! Authorization testing: replay a captured request as other identities (and with no session)
//! and say of each only what was seen ([`judge`]).
//!
//! An account is **bypassed** when its answer holds the captured account's data and a visitor's
//! does not, or the visitor's holds a value named for that account; **public** when a visitor
//! gets it all anyway; **enforced** when it is turned away with a login known to work; and
//! **uncertain** otherwise. A read is sent once without a login first, to know what anyone gets.
//!
//! Each identity is its own session. A replay carries that identity's credentials and no other
//! session's: the captured request's cookies, its headers, query and path parameters whose
//! names say credential ([`is_credential_name`]), its CSRF form field and URL user info are
//! removed first, nothing a server sets is kept, and redirects are not followed. A request that
//! still holds what was removed (in any common encoding), a credential field in its body, or a
//! token of a known format is not sent at all and is left uncertain. A credential under a name
//! the rule does not know is sent on, so a bypass lists the unknown names it was sent with.
//! An identity whose credential is stored and is missing or no longer valid is reported as
//! **expired**, never replayed with another's ([`AuthzSessions`]).
//!
//! An identity that a login names signs in by itself and is sent by
//! [`crate::login::send_as`]: what it says of its session after a refusal decides between
//! enforced, expired and uncertain.

use domain::{is_csrf_name, is_ordinary_value};
use std::collections::{BTreeMap, BTreeSet};

use domain::{HeaderList, Role, WorkspaceStore};
use protect::{ResponseRedactor, ScanSurface, SecretScanner, secret_parts};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

mod judge;
pub mod roles;
mod run;
mod sessions;
mod tries;

pub use judge::{
    MIN_VALUE_LEN, Reading, Value as OwnerValue, counted, holds_token, owner_values, sent_text,
    shown,
};
pub use run::{check_authorization, turns_away};
pub use sessions::AuthzSessions;

use crate::credential_names::{
    is_credential_name, is_password_field, is_secret_field, normalized_name,
};
use crate::login::{Caller, SignInMode};
use crate::replay::ReplayRequest;
use crate::traffic_schema::{is_sensitive_header_name, is_standard_transport_header};

/// How a variant's note starts to name the parameters taken off its request.
pub const SENT_WITHOUT: &str = "it was sent without ";

/// Body similarity at or above which two answers hold the same content.
pub const DEFAULT_SIMILARITY_THRESHOLD: f64 = 0.9;

/// Another user's session: the headers to send instead of the original session headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthzIdentity {
    pub name: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// What a person saved about one account, by identity or role name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuthzAccount {
    /// Text that only this account's data holds, such as a name or an invoice number.
    pub values: Vec<String>,
    /// A page that shows one of them while the account's login works.
    pub check_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuthzConfig {
    pub identities: Vec<AuthzIdentity>,
    /// The hosts each role's credential may go to, by role name ([`roles::parse_binding`]). A
    /// role without an entry is not an agent's to use, and is sent by Authz as before.
    pub role_hosts: BTreeMap<String, Vec<String>>,
    /// Values and check pages of the accounts tested, by identity or role name.
    pub accounts: BTreeMap<String, AuthzAccount>,
    /// Values of the account the traffic was captured as.
    pub original_values: Vec<String>,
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
            accounts: BTreeMap::new(),
            original_values: Vec::new(),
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
    /// Anyone gets the answer without a login, so no account got past anything.
    Public,
    /// The server gave no answer.
    NoAnswer,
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
    /// What the verdict rests on, or why nothing was sent.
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
    /// The worst verdict across variants: bypassed, uncertain, no answer, expired, public, then
    /// enforced.
    #[must_use]
    pub fn worst(&self) -> Option<AuthzVerdict> {
        let rank = |v: AuthzVerdict| match v {
            AuthzVerdict::Bypassed => 5,
            AuthzVerdict::Uncertain => 4,
            AuthzVerdict::NoAnswer => 3,
            AuthzVerdict::Expired => 2,
            AuthzVerdict::Public => 1,
            AuthzVerdict::Enforced => 0,
        };
        self.variants
            .iter()
            .map(|v| v.verdict)
            .max_by_key(|v| rank(*v))
    }
}

/// How a check acts as the identities that have a login.
#[derive(Debug, Clone)]
pub struct AccountUse {
    pub caller: Caller,
    /// A check nobody asked for is [`SignInMode::HeldOnly`], so that it never fights the
    /// person's own browser over a session.
    pub sign_in: SignInMode,
}

/// A captured exchange to test.
#[derive(Debug, Clone)]
pub struct AuthzOriginal<'a> {
    pub request: &'a ReplayRequest,
    pub status: u16,
    pub body: &'a [u8],
    pub traffic_id: Option<i64>,
}

/// Whether a response says the credential it was sent is no good (RFC 6750 `invalid_token`).
pub(crate) fn says_token_invalid(status: u16, headers: &HeaderList) -> bool {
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
    /// Every parameter and field sent on, with its value.
    asked: BTreeSet<(String, String)>,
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

/// Whether a stranger could type `value`: a short string of words and small numbers. A login
/// is not such a thing, so a parameter holding one of these says nothing of who asks.
fn could_be_typed(value: &str) -> bool {
    value.len() <= 64
        && value.split(|c: char| !c.is_alphanumeric()).all(|piece| {
            let length = piece.chars().count();
            (length <= 6 && piece.bytes().all(|b| b.is_ascii_digit()))
                || (length <= 16 && piece.chars().all(char::is_alphabetic))
        })
}

/// Note a parameter or field that stays on the request.
fn note_field(name: &str, value: &str, asked: &mut BTreeSet<(String, String)>) {
    asked.insert((name.to_string(), value.to_string()));
}

/// Whether a parameter or field may be the captured login.
fn may_be_login(name: &str, value: &str) -> bool {
    !could_be_typed(value) && !HARMLESS_PARAMS.contains(&normalized_name(name).as_str())
}

/// [`note_unknown`] for every value of a JSON body, under the key it is held by.
fn note_json_fields(
    json: &serde_json::Value,
    name: &str,
    unknown: &mut BTreeSet<(String, String)>,
) {
    match json {
        serde_json::Value::Object(members) => {
            for (name, value) in members {
                note_json_fields(value, name, unknown);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                note_json_fields(item, name, unknown);
            }
        }
        serde_json::Value::String(text) => note_field(name, text, unknown),
        serde_json::Value::Number(number) => note_field(name, &number.to_string(), unknown),
        _ => {}
    }
}

/// The request's own URL, and the one in `Referer`, which repeats the page's.
fn strip_urls(out: &mut Stripped, removal: &Removal<'_>) {
    let mut asked = std::mem::take(&mut out.asked);
    if let Some(url) = strip_url(out, &out.request.url.clone(), removal, &mut asked) {
        out.request.url = url;
    }
    out.asked = asked;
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
    unknown: &mut BTreeSet<(String, String)>,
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
                    note_field(&key, &value, unknown);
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
        note_json_fields(&json, "", &mut out.asked);
        return;
    }
    if body.trim_start().starts_with('<') {
        if xml_holds_credential(body, removal) {
            out.unremovable = Some(BODY_FIELD);
        }
        return;
    }
    if kind.contains("multipart/") {
        for part in body.split("name=\"").skip(1) {
            let Some((name, rest)) = part.split_once('"') else {
                continue;
            };
            let value = rest
                .split_once("\r\n\r\n")
                .and_then(|(_, v)| v.split("\r\n").next())
                .unwrap_or_default();
            if is_credential_field(name, value, removal) {
                out.unremovable = Some(BODY_FIELD);
            } else {
                note_field(name, value, &mut out.asked);
            }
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
                note_field(&name, &value, &mut out.asked);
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
        asked: BTreeSet::new(),
        removed: BTreeSet::new(),
    };
    strip_headers(&mut out, removal);
    strip_urls(&mut out, removal);
    strip_body(&mut out, removal);
    out.unknown.extend(
        out.asked
            .iter()
            .filter(|(name, value)| may_be_login(name, value))
            .map(|(name, _)| name.clone()),
    );
    out.sent.retain(|value| value.len() >= MIN_CREDENTIAL_LEN);
    out
}

/// The saved settings of authorization checks: the defaults when nothing is saved, or what is
/// saved cannot be read.
#[must_use]
pub fn saved_config(store: &WorkspaceStore) -> AuthzConfig {
    store
        .get_kv(domain::AUTHZ_SETTINGS_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|saved| serde_json::from_value(saved.get("config")?.clone()).ok())
        .unwrap_or_default()
}

/// The identities saved for authorization checks, and the headers listed as carrying a session.
#[derive(Debug, Default)]
pub(crate) struct SavedIdentities(AuthzConfig);

impl SavedIdentities {
    pub(crate) fn load(store: &WorkspaceStore) -> Self {
        Self(saved_config(store))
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

/// A captured request as someone with no login would send it.
#[derive(Debug)]
pub struct Visitor {
    pub request: ReplayRequest,
    /// Why nobody else may be sent it: the captured login cannot be taken out.
    pub unsendable: Option<&'static str>,
    /// Every value that was taken off as a credential.
    pub sent: Vec<Zeroizing<String>>,
    /// Something that says who asks was taken off.
    pub had_login: bool,
    /// An anti-forgery header or form field was taken off.
    lost_csrf: bool,
    /// Names sent on that no rule knows: one of them may be the login.
    unknown: BTreeSet<String>,
    asked: BTreeSet<(String, String)>,
    /// Parameters and fields taken off.
    removed: BTreeSet<String>,
}

impl Visitor {
    /// The first of the names sent on that may be the login, when there are any.
    #[must_use]
    pub fn unknown_names(&self) -> Option<String> {
        listed(&self.unknown)
    }

    /// [`Self::unknown_names`] without the parameters and fields that say what is asked for: a
    /// name of a thing (`…id`, `account`) that `other`, a request of the same login, carries with
    /// another value.
    #[must_use]
    pub fn unknown_names_besides(&self, other: &Visitor) -> Option<String> {
        let values = |visitor: &'_ Visitor, name: &str| {
            visitor
                .asked
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, value)| value.clone())
                .collect::<BTreeSet<_>>()
        };
        let names = self
            .unknown
            .iter()
            .filter(|name| {
                let theirs = values(other, name);
                self.request.headers.get(name).is_some()
                    || !names_a_thing(name)
                    || theirs.is_empty()
                    || !theirs.is_disjoint(&values(self, name))
            })
            .cloned()
            .collect();
        listed(&names)
    }
}

/// `original` without its session: credential headers and parameters, the headers listed in
/// `session_headers` and those the `identities` set are taken off (see the module
/// documentation).
#[must_use]
pub fn without_login(
    original: &ReplayRequest,
    session_headers: &[String],
    identities: &[AuthzIdentity],
) -> Visitor {
    // What one identity sends, no other replay may carry over from the captured request.
    let own: Vec<&str> = identities
        .iter()
        .flat_map(|i| i.headers.keys())
        .map(String::as_str)
        .filter(|name| !is_representation_header(name))
        .collect();
    let removal = Removal {
        listed: session_headers
            .iter()
            .map(|name| normalized_name(name))
            .collect(),
        own: &own,
    };
    let Stripped {
        mut request,
        sent,
        lost_csrf,
        unremovable,
        unknown,
        asked,
        removed,
    } = without_session(original, &removal);
    let had_login = request.headers.len() < original.headers.len()
        || request.url != original.url
        || request.body != original.body
        || !removed.is_empty();
    // A 304 would say nothing: every send asks for the whole answer.
    request.headers.remove("if-none-match");
    request.headers.remove("if-modified-since");
    // Only what can be undone here: a browser also offers zstd.
    if request.headers.get("accept-encoding").is_some() {
        request.headers.set("Accept-Encoding", "gzip, br");
    }
    let redactor = ResponseRedactor::from_secrets(sent.clone());
    let unsendable = unremovable.or_else(|| carries_credential(&request, &redactor));
    Visitor {
        request,
        unsendable,
        sent,
        had_login,
        lost_csrf,
        unknown,
        asked,
        removed,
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

    /// The names a request without the session still sends and a login may be under.
    fn left_on(url: &str, content_type: &str, body: &str) -> Vec<String> {
        let mut request = req(&[("Content-Type", content_type)]);
        request.url = url.into();
        request.body = body.into();
        let removal = Removal {
            listed: BTreeSet::new(),
            own: &[],
        };
        without_session(&request, &removal)
            .unknown
            .into_iter()
            .collect()
    }

    #[test]
    fn a_name_no_rule_knows_blocks_only_with_a_value_a_stranger_could_not_type() {
        let typed =
            "https://shop.test/o?tab=orders&page=2&next=%2Forders&date=2025-01-01&lang=en-US";
        assert_eq!(left_on(typed, "text/plain", ""), [""; 0]);
        let held =
            "https://shop.test/o?s=s123&k=a8f3&u=6f1c2b7e-9d4a-4c1f-8e2b-1a2b3c4d5e6f&n=1234567";
        assert_eq!(left_on(held, "text/plain", ""), ["k", "n", "s", "u"]);

        // A long word, or a long run of short ones, is nothing a person types here.
        let long = format!(
            "https://shop.test/o?w=abcdefghijklmnopq&z={}",
            "ab-".repeat(22)
        );
        assert_eq!(left_on(&long, "text/plain", ""), ["w", "z"]);

        let url = "https://shop.test/o";
        let json =
            r#"{"who":{"sess":"a8f3k2"},"ids":[12345678],"tab":"orders","qty":2,"gift":true}"#;
        assert_eq!(left_on(url, "application/json", json), ["ids", "sess"]);
        assert_eq!(
            left_on(
                url,
                "application/x-www-form-urlencoded",
                "sess=a8f3k2&tab=orders"
            ),
            ["sess"]
        );
        let part = |name: &str, value: &str| {
            format!("--x\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
        };
        let parts = part("sess", "a8f3k2") + &part("tab", "orders");
        assert_eq!(
            left_on(url, "multipart/form-data; boundary=x", &parts),
            ["sess"]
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
