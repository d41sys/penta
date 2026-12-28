//! What a check says, from the answers it got. Nothing is sent from here.
//!
//! A word is said only when it was seen. An answer holds the captured account's data when it
//! holds a value of that account: one a person named ([`super::AuthzAccount`]), or else the
//! e-mail addresses and the owner fields of the original answer. A visitor without a login is
//! the measure of what anyone gets.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};

use domain::{HeaderList, TryReason};

use super::{AuthzVerdict, looks_random};
use crate::credential_names::normalized_name;
use crate::encoding::{DEFAULT_MAX_DECODED_BYTES, decode_http_body, is_likely_binary};
use crate::replay::token_jaccard_similarity;

/// A named value shorter than this turns up by chance, and is ignored.
pub const MIN_VALUE_LEN: usize = 4;

/// Only this much of each body is compared for likeness and searched for refusal markers.
const MAX_COMPARED_BODY_BYTES: usize = 512 * 1024;

/// JSON keys (as [`normalized_name`] writes them) whose value says whose the data is.
const OWNER_KEYS: &[&str] = &[
    "email",
    "username",
    "login",
    "phone",
    "owner",
    "ownerid",
    "userid",
    "customerid",
    "accountid",
];

/// Objects whose `id` says whose the data is.
const OWNER_OBJECTS: &[(&str, &str)] = &[
    ("user", "user.id"),
    ("owner", "owner.id"),
    ("customer", "customer.id"),
    ("account", "account.id"),
];

/// Mailboxes of a role, not of a person: such an address stands on everyone's pages, so it
/// does not say whose a page is.
const ROLE_MAILBOXES: &[&str] = &[
    "admin", "billing", "contact", "hello", "help", "info", "no-reply", "noreply", "sales",
    "security", "support",
];

/// A file such as `logo@2x.png` is no address.
const IMAGE_ENDINGS: &[&str] = &["png", "jpg", "jpeg", "gif", "svg", "webp"];

/// What is said of one row.
#[derive(Debug)]
pub(super) struct Finding {
    pub verdict: AuthzVerdict,
    pub reason: String,
    /// Why the ledger keeps it unclear; `None` for a verdict that concludes.
    pub open: Option<TryReason>,
}

impl Finding {
    pub(super) fn uncertain(open: TryReason, reason: impl Into<String>) -> Self {
        Self {
            verdict: AuthzVerdict::Uncertain,
            reason: reason.into(),
            open: Some(open),
        }
    }

    fn says(verdict: AuthzVerdict, reason: impl Into<String>) -> Self {
        Self {
            verdict,
            reason: reason.into(),
            open: None,
        }
    }
}

/// What the rules say of an account's answer.
#[derive(Debug)]
pub(super) enum Judged {
    Said(Finding),
    /// It was turned away, and what that means depends on whether its login still works.
    Refused,
}

/// An answer, its body decoded.
#[derive(Debug)]
pub struct Reading<'a> {
    pub status: u16,
    pub body: Cow<'a, [u8]>,
    /// `Location`, percent-decoded, and `Content-Disposition`: values are looked for there too.
    in_headers: String,
    /// 401, 403, a denial marker, or a redirect the original did not get.
    pub refused: bool,
}

impl<'a> Reading<'a> {
    /// The captured answer, whose body is already decoded.
    pub(super) fn original(status: u16, body: &'a [u8]) -> Self {
        Self {
            status,
            body: Cow::Borrowed(body),
            in_headers: String::new(),
            refused: false,
        }
    }

    /// The answer to a replay. `None` when its body cannot be decoded.
    #[must_use]
    pub fn replayed(
        status: u16,
        headers: &HeaderList,
        body: Vec<u8>,
        original_status: u16,
        markers: &[String],
    ) -> Option<Self> {
        let body = match decoded_body(headers, &body)? {
            Cow::Borrowed(_) => body,
            Cow::Owned(decoded) => decoded,
        };
        let location = headers.get("location").unwrap_or_default();
        let refused = refuses(status, location, &body, original_status, markers);
        let mut in_headers: String = percent_encoding::percent_decode_str(location)
            .decode_utf8_lossy()
            .into_owned();
        for value in headers.get_all("content-disposition") {
            in_headers.push('\n');
            in_headers.push_str(value);
        }
        Some(Self {
            status,
            body: Cow::Owned(body),
            in_headers,
            refused,
        })
    }

    fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Where values are looked for, in small letters.
    fn searched(&self) -> String {
        let mut text = String::from_utf8_lossy(&self.body).to_lowercase();
        text.push('\n');
        text.push_str(&self.in_headers.to_lowercase());
        text
    }
}

/// `body` as it reads: borrowed when it was not compressed, `None` when it cannot be decoded.
pub(super) fn decoded_body<'a>(headers: &HeaderList, body: &'a [u8]) -> Option<Cow<'a, [u8]>> {
    let encoding = headers.get_joined("content-encoding");
    let plain = encoding.as_deref().is_none_or(|e| {
        e.split(',')
            .all(|e| matches!(e.trim().to_ascii_lowercase().as_str(), "" | "identity"))
    });
    if plain || body.is_empty() {
        return Some(Cow::Borrowed(body));
    }
    decode_http_body(encoding.as_deref(), body, DEFAULT_MAX_DECODED_BYTES)
        .ok()
        .map(|decoded| Cow::Owned(decoded.bytes))
}

/// Whether an answer turns its sender away: 401, 403, a denial marker, or a redirect the
/// original did not get. `body` is decoded.
pub(super) fn refuses(
    status: u16,
    location: &str,
    body: &[u8],
    original_status: u16,
    markers: &[String],
) -> bool {
    let marked = |text: &str| {
        markers.iter().any(|m| {
            let m = m.trim().to_ascii_lowercase();
            !m.is_empty() && text.to_ascii_lowercase().contains(&m)
        })
    };
    let redirected =
        (300..400).contains(&status) && status != 304 && !(300..400).contains(&original_status);
    matches!(status, 401 | 403)
        || redirected
        || (!markers.is_empty() && (marked(&compared(body)) || marked(location)))
}

fn compared(body: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(&body[..body.len().min(MAX_COMPARED_BODY_BYTES)])
}

/// A value of an account that an answer itself holds.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    Email(String),
    /// Found in another answer only under the same key.
    Field(&'static str, String),
}

/// Enough of `value` to tell which one, without repeating it.
#[must_use]
pub fn shown(value: &str) -> String {
    let (name, domain) = value.split_once('@').unwrap_or((value, ""));
    let kept = if domain.is_empty() { 4 } else { 3 };
    if name.chars().count() <= kept && domain.is_empty() {
        return format!("\"{name}\"");
    }
    let start: String = name.chars().take(kept).collect();
    if domain.is_empty() {
        format!("\"{start}…\"")
    } else {
        format!("\"{start}…@{domain}\"")
    }
}

impl Value {
    /// The value itself, in small letters.
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Self::Email(value) | Self::Field(_, value) => value,
        }
    }

    /// Too short a value, as an id of `1`, turns up by chance: it proves nothing alone.
    fn tells(&self) -> bool {
        self.text().chars().count() >= MIN_VALUE_LEN
    }

    fn of_a_role(&self) -> bool {
        matches!(self, Self::Email(address)
            if address.split_once('@').is_some_and(|(name, _)| ROLE_MAILBOXES.contains(&name)))
    }

    /// Which value this is, masked.
    #[must_use]
    pub fn masked(&self) -> String {
        match self {
            Self::Email(address) => format!("the address {}", shown(address)),
            Self::Field(key, value) => format!("the {key} {}", shown(value)),
        }
    }
}

/// The e-mail addresses in `text`, in small letters.
fn emails(text: &str, found: &mut BTreeSet<Value>) {
    let bytes = text.as_bytes();
    let local = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-');
    let host = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-');
    for (at, _) in text.match_indices('@') {
        let start = at - bytes[..at].iter().rev().take_while(|b| local(b)).count();
        let mut end = at + 1 + bytes[at + 1..].iter().take_while(|b| host(b)).count();
        while end > at + 1 && matches!(bytes[end - 1], b'.' | b'-') {
            end -= 1;
        }
        let Some((_, ending)) = text[at + 1..end].rsplit_once('.') else {
            continue;
        };
        let ending = ending.to_ascii_lowercase();
        if start < at
            && ending.len() >= 2
            && ending.bytes().all(|b| b.is_ascii_alphabetic())
            && !IMAGE_ENDINGS.contains(&ending.as_str())
        {
            found.insert(Value::Email(text[start..end].to_ascii_lowercase()));
        }
    }
}

fn leaf(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(text) => Some(text.trim().to_lowercase()),
        serde_json::Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
    .filter(|text| !text.is_empty())
}

fn fields(json: &serde_json::Value, parent: &str, found: &mut BTreeSet<Value>) {
    match json {
        serde_json::Value::Object(members) => {
            for (name, value) in members {
                let name = normalized_name(name);
                let key = if name == "id" {
                    OWNER_OBJECTS
                        .iter()
                        .find(|(object, _)| *object == parent)
                        .map(|(_, key)| *key)
                } else {
                    OWNER_KEYS.iter().find(|key| **key == name).copied()
                };
                // An address counts anywhere, under any key or none.
                if let Some(key) = key
                    && let Some(value) = leaf(value)
                    && !value.contains('@')
                {
                    found.insert(Value::Field(key, value));
                }
                fields(value, &name, found);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                fields(item, parent, found);
            }
        }
        _ => {}
    }
}

/// The values an answer holds that say whose it is.
fn values_of(reading: &Reading<'_>) -> BTreeSet<Value> {
    let mut found = BTreeSet::new();
    emails(&String::from_utf8_lossy(&reading.body), &mut found);
    emails(&reading.in_headers, &mut found);
    if let Ok(json) = serde_json::from_slice(&reading.body) {
        fields(&json, "", &mut found);
    }
    found
}

/// The values of `reading` that can say on their own whose it is: long enough not to turn up
/// by chance, and no mailbox of a role.
#[must_use]
pub fn owner_values(reading: &Reading<'_>) -> BTreeSet<Value> {
    let mut found = values_of(reading);
    found.retain(|value| value.tells() && !value.of_a_role());
    found
}

/// Whether `text` holds `value` as a whole token. Both are in small letters.
#[must_use]
pub fn holds_token(text: &str, value: &str) -> bool {
    let starts = value.starts_with(char::is_alphanumeric);
    let ends = value.ends_with(char::is_alphanumeric);
    let mut from = 0;
    while let Some(at) = text[from..].find(value) {
        let at = from + at;
        let end = at + value.len();
        if !(starts && text[..at].ends_with(char::is_alphanumeric))
            && !(ends && text[end..].starts_with(char::is_alphanumeric))
        {
            return true;
        }
        from = at + text[at..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// The named values that are long enough to tell, in small letters.
#[must_use]
pub fn counted(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|value| value.trim())
        .filter(|value| value.chars().count() >= MIN_VALUE_LEN)
        .map(str::to_lowercase)
        .collect()
}

/// The first of `named` that `reading` holds, out of those `wanted`.
fn first_named<'v>(
    reading: &Reading<'_>,
    named: &[&'v str],
    wanted: impl Fn(&str) -> bool,
) -> Option<&'v str> {
    if named.is_empty() {
        return None;
    }
    let text = reading.searched();
    named
        .iter()
        .copied()
        .find(|value| holds_token(&text, value) && wanted(value))
}

/// Whether `reading` holds one of `values`, which are in small letters.
pub(super) fn holds_any(reading: &Reading<'_>, values: &[String]) -> bool {
    let values: Vec<&str> = values.iter().map(String::as_str).collect();
    first_named(reading, &values, |_| true).is_some()
}

/// Everything the request sends without a login, decoded and in small letters: an answer that
/// repeats it shows nothing.
#[must_use]
pub fn sent_text(url: &str, headers: &HeaderList, body: &[u8]) -> String {
    let mut text = String::new();
    let decoded = |part: &[u8]| {
        percent_encoding::percent_decode(part)
            .decode_utf8_lossy()
            .to_lowercase()
    };
    for part in [url.as_bytes(), body] {
        let part = decoded(part);
        text.push_str(&part);
        text.push('\n');
        if part.contains('+') {
            // As a form writes a space.
            text.push_str(&part.replace('+', " "));
            text.push('\n');
        }
    }
    for (_, value) in headers.iter() {
        text.push_str(&decoded(value.as_bytes()));
        text.push('\n');
    }
    // JSON may escape what it sends.
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        text.push_str(&json.to_string().to_lowercase());
    }
    text
}

/// Whether `token` differs from one answer to the next by itself: a date, a time, or a long
/// random string.
fn changes_by_itself(token: &str) -> bool {
    let shaped = |shape: &str| {
        token.len() >= shape.len()
            && token.bytes().zip(shape.bytes()).all(|(b, s)| match s {
                b'0' => b.is_ascii_digit(),
                s => b == s,
            })
    };
    let epoch = matches!(token.len(), 10 | 13) && token.bytes().all(|b| b.is_ascii_digit());
    epoch || shaped("0000-00-00") || shaped("00:00") || looks_random(token, 16)
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
}

/// `text` cut where neither a date, a time nor a random string is.
fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '_' | ':' | '.' | '+')))
        .filter(|token| !token.is_empty())
}

fn is_binary(a: &Reading<'_>, b: &Reading<'_>) -> bool {
    is_likely_binary(&a.body) || is_likely_binary(&b.body)
}

/// Whether `whole` holds every word of `part`. A token that changes by itself is not asked for
/// when `whole` has one in its place; where it has none, as `null` for a key, it is. A `part`
/// with no word to ask for is held only by the same bytes.
fn holds_all(whole: &Reading<'_>, part: &Reading<'_>) -> bool {
    if part.body.is_empty() || is_binary(whole, part) {
        return whole.body == part.body;
    }
    let whole_text = String::from_utf8_lossy(&whole.body);
    let part_text = String::from_utf8_lossy(&part.body);
    let changing = |text: &str| tokens(text).filter(|t| changes_by_itself(t)).count();
    let replaced = changing(&whole_text) >= changing(&part_text);
    let held: HashSet<&str> = words(&whole_text).collect();
    let mut asked = tokens(&part_text)
        .filter(|token| !(replaced && changes_by_itself(token)))
        .flat_map(words)
        .peekable();
    if asked.peek().is_none() {
        return whole.body == part.body;
    }
    asked.all(|word| held.contains(word))
}

/// How alike two bodies are, from 0 to 1.
pub(super) fn likeness(a: &Reading<'_>, b: &Reading<'_>) -> f64 {
    if a.body == b.body {
        1.0
    } else if is_binary(a, b) {
        0.0
    } else {
        token_jaccard_similarity(&compared(&a.body), &compared(&b.body))
    }
}

/// The captured account's answer, and what of it says whose it is.
pub(super) struct Judge<'a> {
    original: Reading<'a>,
    threshold: f64,
    /// The named values that count, in small letters.
    named: Vec<String>,
    /// The values read from the answer that count: none when any is named.
    auto: Vec<Value>,
    /// A named value is not counted because the request itself sends it.
    named_sent: bool,
}

impl<'a> Judge<'a> {
    pub(super) fn new(
        original: Reading<'a>,
        original_values: &[String],
        sent: &str,
        threshold: f64,
    ) -> Self {
        let mut named = counted(original_values);
        let all = named.len();
        named.retain(|value| !holds_token(sent, value));
        let auto = if named.is_empty() {
            values_of(&original)
                .into_iter()
                // A short value is in a request by chance, and cannot prove a bypass, so it
                // stays: the others still have to agree with it.
                .filter(|value| {
                    !(value.of_a_role() || value.tells() && holds_token(sent, value.text()))
                })
                .collect()
        } else {
            Vec::new()
        };
        Self {
            named_sent: named.len() < all,
            original,
            threshold,
            named,
            auto,
        }
    }

    pub(super) fn likeness(&self, got: &Reading<'_>) -> f64 {
        likeness(&self.original, got)
    }

    fn like(&self, got: &Reading<'_>) -> bool {
        self.likeness(got) >= self.threshold
    }

    /// Whether an answer to an account shows its login at work, in a check where the visitor
    /// was turned away.
    pub(super) fn shows_login(&self, got: &Reading<'_>, own: &[String]) -> bool {
        got.is_success() && !got.refused && (self.like(got) || holds_any(got, own))
    }

    /// Whether the visitor got everything the original holds.
    pub(super) fn open_to_all(&self, visitor: &Reading<'_>) -> bool {
        visitor.is_success()
            && visitor.status == self.original.status
            && !visitor.refused
            && holds_all(visitor, &self.original)
    }

    /// Whether this account and the visitor got the same page, which is the original's as it
    /// is now: it holds nothing of the original that the visitor's lacks.
    pub(super) fn same_for_both(&self, got: &Reading<'_>, visitor: &Reading<'_>) -> bool {
        if !(got.is_success()
            && got.status == visitor.status
            && !visitor.refused
            && self.like(visitor)
            && holds_all(got, visitor)
            && holds_all(visitor, got))
        {
            return false;
        }
        let original = String::from_utf8_lossy(&self.original.body);
        let ours = String::from_utf8_lossy(&got.body);
        let theirs = String::from_utf8_lossy(&visitor.body);
        let theirs: HashSet<&str> = words(&theirs).collect();
        let ours: HashSet<&str> = words(&ours).filter(|w| !theirs.contains(w)).collect();
        !words(&original).any(|word| ours.contains(word))
    }

    /// Whether an account was given a token of the original that the visitor was not: a key,
    /// say. A fresh nonce never comes back on a later send.
    pub(super) fn holds_original(&self, got: &Reading<'_>, visitor: &Reading<'_>) -> bool {
        let original = String::from_utf8_lossy(&self.original.body);
        let ours = String::from_utf8_lossy(&got.body);
        let theirs = String::from_utf8_lossy(&visitor.body);
        let ours: HashSet<&str> = tokens(&ours).collect();
        let theirs: HashSet<&str> = tokens(&theirs).collect();
        tokens(&original).any(|token| {
            changes_by_itself(token) && ours.contains(token) && !theirs.contains(token)
        })
    }

    /// `held_back` says an account got something of the original that the visitor did not.
    fn public(&self, visitor: &Reading<'_>, held_back: bool) -> Finding {
        let mut finding = Finding::says(AuthzVerdict::Public, "anyone gets this without a login");
        if let Some(value) = values_of(visitor).first() {
            finding.reason = format!(
                "{}, and it holds {}: check whether it should be open",
                finding.reason,
                value.masked()
            );
            finding.open = Some(TryReason::NeedsFollowup);
        }
        // Said when only an account's page was the visitor's: it may be an account with
        // nothing of its own, and the captured one may be private.
        if held_back || !holds_all(visitor, &self.original) {
            finding
                .reason
                .push_str("; the captured answer held text a visitor does not get");
            finding.open = Some(TryReason::NeedsFollowup);
        }
        finding
    }

    fn anyone_gets(value: &str) -> Finding {
        Finding::says(
            AuthzVerdict::Bypassed,
            format!(
                "anyone gets the original account's {} without a login",
                shown(value)
            ),
        )
    }

    fn differs(&self, got: &Reading<'_>) -> Option<Finding> {
        got.body.is_empty().then(|| {
            Finding::uncertain(
                TryReason::ResponsesDiffer,
                "the answer has no body to compare with the original's",
            )
        })
    }

    /// The row of the visitor, whose answer is known. `open` says it or an account got what
    /// anyone gets; `held_back` that an account got a token of the original the visitor did not.
    pub(super) fn visitor(&self, visitor: &Reading<'_>, open: bool, held_back: bool) -> Finding {
        let named: Vec<&str> = self.named.iter().map(String::as_str).collect();
        if let Some(value) = first_named(visitor, &named, |_| true) {
            return Self::anyone_gets(value);
        }
        if open {
            return self.public(visitor, held_back);
        }
        if visitor.refused {
            let held = values_of(visitor);
            return match self.auto.iter().find(|value| held.contains(value)) {
                Some(value) => Finding::uncertain(
                    TryReason::LeadOnly,
                    format!(
                        "a visitor is turned away, but the answer holds {}",
                        value.masked()
                    ),
                ),
                None => Finding::says(
                    AuthzVerdict::Enforced,
                    "a visitor without a login is turned away",
                ),
            };
        }
        self.differs(visitor).unwrap_or_else(|| {
            Finding::uncertain(
                TryReason::ResponsesDiffer,
                if self.like(visitor) {
                    "the answers differ: a visitor gets much of the original account's, not all of it"
                } else {
                    "the answers differ"
                },
            )
        })
    }

    /// What an account's answer says. `own` are the values named for it: they are no sign of
    /// the original account. `open` says the visitor got what the original holds, or what this
    /// account got too.
    pub(super) fn account(
        &self,
        got: &Reading<'_>,
        own: &[String],
        visitor: Result<&Reading<'_>, &str>,
        open: bool,
    ) -> Judged {
        let not_own = |value: &str| !own.iter().any(|own| own == value);
        let named: Vec<&str> = self
            .named
            .iter()
            .map(String::as_str)
            .filter(|value| not_own(value))
            .collect();
        let auto: Vec<&Value> = self
            .auto
            .iter()
            .filter(|value| not_own(value.text()))
            .collect();
        let held_values = if auto.is_empty() {
            BTreeSet::new()
        } else {
            values_of(got)
        };
        let held: Vec<&Value> = auto
            .iter()
            .copied()
            .filter(|value| held_values.contains(value))
            .collect();
        match visitor {
            Ok(visitor) => {
                let public_text = if named.is_empty() {
                    String::new()
                } else {
                    visitor.searched()
                };
                if let Some(value) = first_named(got, &named, |v| holds_token(&public_text, v)) {
                    return Judged::Said(Self::anyone_gets(value));
                }
                if let Some(value) = first_named(got, &named, |v| !holds_token(&public_text, v)) {
                    return Judged::Said(Finding::says(
                        AuthzVerdict::Bypassed,
                        format!(
                            "its answer holds the original account's {}, which a visitor does not get",
                            shown(value)
                        ),
                    ));
                }
                if !held.is_empty() {
                    let public = values_of(visitor);
                    let text = visitor.searched();
                    // Under whatever key the visitor shows it, a visitor gets it.
                    let unseen = || {
                        held.iter().copied().filter(|value| {
                            !public.contains(value) && !holds_token(&text, value.text())
                        })
                    };
                    if let Some(value) = unseen().find(|v| v.tells()).or_else(|| unseen().next()) {
                        let finding = if held.len() < auto.len() {
                            Finding::uncertain(
                                TryReason::LeadOnly,
                                format!(
                                    "its answer holds {} of the original, but not everything that says whose it is",
                                    value.masked()
                                ),
                            )
                        } else if value.tells() {
                            Finding::says(
                                AuthzVerdict::Bypassed,
                                format!(
                                    "its answer holds {} of the original, which a visitor does not get",
                                    value.masked()
                                ),
                            )
                        } else {
                            Finding::uncertain(
                                TryReason::LeadOnly,
                                format!(
                                    "its answer holds {} of the original, which is too short to say whose it is: name a value",
                                    value.masked()
                                ),
                            )
                        };
                        return Judged::Said(finding);
                    }
                }
                if open {
                    return Judged::Said(self.public(visitor, false));
                }
            }
            Err(why) => {
                let value = first_named(got, &named, |_| true)
                    .map(shown)
                    .or_else(|| held.first().map(|value| value.masked()));
                if let Some(value) = value {
                    return Judged::Said(Finding::uncertain(
                        TryReason::LeadOnly,
                        format!(
                            "its answer holds {value} of the original, but what a visitor gets is not known: {why}"
                        ),
                    ));
                }
            }
        }
        if got.refused {
            return match held.first() {
                Some(value) => Judged::Said(Finding::uncertain(
                    TryReason::LeadOnly,
                    format!("it is turned away, but the answer holds {}", value.masked()),
                )),
                None => Judged::Refused,
            };
        }
        if let Some(finding) = self.differs(got) {
            return Judged::Said(finding);
        }
        if !self.like(got) {
            return Judged::Said(Finding::uncertain(
                TryReason::ResponsesDiffer,
                "the answers differ",
            ));
        }
        let mut reason = match visitor {
            Ok(_) => "the same answer as the original account's, which a visitor does not get. \
                      It is a bypass if this data is not for every account: name a value of the \
                      original account that is not in the request"
                .to_string(),
            Err(why) => format!(
                "the same answer as the original account's, but what a visitor gets is not \
                 known: {why}"
            ),
        };
        if self.named_sent {
            reason.push_str("; a value you named is in the request, so it does not count");
        }
        Judged::Said(Finding::uncertain(TryReason::LeadOnly, reason))
    }
}
