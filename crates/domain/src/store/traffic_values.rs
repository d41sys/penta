//! Values taken out of exchanges: a header, a cookie, a parameter, a JSON path or a regex,
//! in the request or the response. A [`ValueRule`] is plain data, saved with the workspace;
//! the filter language, the grid's own columns and the value table all read exchanges through
//! it.
//!
//! Everything read here came from a target: a body is read up to [`VALUE_BODY_LIMIT`], a value
//! kept up to [`VALUE_CHARS`], and one exchange gives at most [`MAX_MATCHES`] values. Each
//! limit is reported when it is reached.

use std::collections::{BTreeSet, HashMap};

use rusqlite::{OptionalExtension as _, params};
use serde::{Deserialize, Serialize};

use super::traffic_query::{CAPTURE_CUT_REASON, CUT_BODY_REASON};
use super::{StoreError, WorkspaceStore};
use crate::HeaderList;

/// The most of one body that is read for values.
pub const VALUE_BODY_LIMIT: usize = 4 << 20;
/// The most of one value that is kept, in characters.
pub const VALUE_CHARS: usize = 256;
/// The most values one exchange gives.
pub const MAX_MATCHES: usize = 1000;
/// The most distinct values a [`ValueTally`] counts.
pub const MAX_DISTINCT: usize = 10_000;
/// The most (value, exchange) pairs a [`ValueTally`] remembers.
const MAX_PAIRS: usize = 1_000_000;
/// The longest header, cookie or parameter name, JSON path or regex of a rule.
pub const MAX_RULE_BYTES: usize = 512;
const MAX_REGEX_BYTES: usize = 1 << 20;
const MAX_PATH_STEPS: usize = 32;

/// Which message of an exchange a rule reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueSide {
    Request,
    Response,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueKind {
    /// The values of the headers of that name.
    Header,
    /// The values of the cookies of that name (`Cookie`, or `Set-Cookie`).
    Cookie,
    /// The values of the request's parameters of that name: URL query, form, multipart and
    /// JSON body.
    Param,
    /// What a path such as `data.items[*].id` selects in a JSON body.
    Json,
    /// Every match of a regex over the header lines and the body; its capture group, if any.
    Regex,
}

impl ValueKind {
    const fn word(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::Param => "param",
            Self::Json => "json",
            Self::Regex => "regex",
        }
    }
}

/// Where a value comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ValueRule {
    pub side: ValueSide,
    pub kind: ValueKind,
    /// The header, cookie or parameter name, the JSON path, or the regex.
    pub name: String,
}

impl ValueRule {
    /// `resp.header.server`, `req.cookie.sid`, `req.param.user_id`, `resp.json.data.id` or
    /// `resp.regex:id=(\d+)`.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let usage = || {
            format!(
                "'{spec}' is not a value: use req. or resp. with header.<name>, cookie.<name>, \
                 param.<name> (request only), json.<path> or regex:<pattern>"
            )
        };
        let (side, rest) = spec.split_once('.').ok_or_else(usage)?;
        let side = match side.to_ascii_lowercase().as_str() {
            "req" => ValueSide::Request,
            "resp" => ValueSide::Response,
            _ => return Err(usage()),
        };
        let (kind, name) = rest.split_once(['.', ':']).ok_or_else(usage)?;
        let kind = [
            ValueKind::Header,
            ValueKind::Cookie,
            ValueKind::Param,
            ValueKind::Json,
            ValueKind::Regex,
        ]
        .into_iter()
        .find(|k| k.word().eq_ignore_ascii_case(kind))
        .ok_or_else(usage)?;
        Ok(Self {
            side,
            kind,
            name: name.to_string(),
        })
    }

    /// The rule as [`ValueRule::parse`] reads it.
    #[must_use]
    pub fn spec(&self) -> String {
        let side = match self.side {
            ValueSide::Request => "req",
            ValueSide::Response => "resp",
        };
        let sep = if self.kind == ValueKind::Regex {
            ':'
        } else {
            '.'
        };
        format!("{side}.{}{sep}{}", self.kind.word(), self.name)
    }

    /// The filter expression field that reads the same values, for the start of a condition.
    #[must_use]
    pub fn filter_field(&self) -> String {
        if self.kind == ValueKind::Regex {
            let side = match self.side {
                ValueSide::Request => "req",
                ValueSide::Response => "resp",
            };
            format!("{side} matches /{}/", self.name.replace('/', "\\/"))
        } else {
            self.spec()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Key(String),
    Index(usize),
    Each,
}

/// `$.a.b[0][*].c`, the `$` optional.
fn parse_path(path: &str) -> Result<Vec<Step>, String> {
    let bad = || format!("'{path}' is not a JSON path: write it as data.items[0].id or items[*]");
    let rest = path.strip_prefix('$').unwrap_or(path);
    let mut steps = Vec::new();
    for (at, part) in rest.split('.').enumerate() {
        let (key, mut indexes) = part.split_at(part.find('[').unwrap_or(part.len()));
        match key {
            "" if at == 0 || !indexes.is_empty() => {}
            "" => return Err(bad()),
            "*" => steps.push(Step::Each),
            key => steps.push(Step::Key(key.to_string())),
        }
        while !indexes.is_empty() {
            let (inside, after) = indexes
                .strip_prefix('[')
                .and_then(|s| s.split_once(']'))
                .ok_or_else(bad)?;
            steps.push(match inside {
                "*" => Step::Each,
                n => Step::Index(n.parse().map_err(|_| bad())?),
            });
            indexes = after;
        }
        if steps.len() > MAX_PATH_STEPS {
            return Err(bad());
        }
    }
    if steps.is_empty() {
        return Err(bad());
    }
    Ok(steps)
}

/// A [`ValueRule`] ready to run: its regex compiled, its path read.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    rule: ValueRule,
    regex: Option<regex::bytes::Regex>,
    path: Vec<Step>,
}

impl CompiledRule {
    /// # Errors
    /// An empty or too long name, a parameter of a response, a path or regex that does not
    /// read, or a regex with more than one capture group.
    pub fn new(rule: ValueRule) -> Result<Self, String> {
        if rule.name.trim().is_empty() {
            return Err("the rule is empty".to_string());
        }
        if rule.name.len() > MAX_RULE_BYTES {
            return Err(format!("the rule is longer than {MAX_RULE_BYTES} bytes"));
        }
        if rule.kind == ValueKind::Param && rule.side == ValueSide::Response {
            return Err("only a request has parameters".to_string());
        }
        let mut compiled = Self {
            regex: None,
            path: Vec::new(),
            rule,
        };
        match compiled.rule.kind {
            ValueKind::Json => compiled.path = parse_path(&compiled.rule.name)?,
            ValueKind::Regex => {
                let regex = regex::bytes::RegexBuilder::new(&compiled.rule.name)
                    .size_limit(MAX_REGEX_BYTES)
                    .build()
                    .map_err(|e| format!("bad regex: {e}"))?;
                if regex.captures_len() > 2 {
                    return Err("use one capture group, and (?:…) for the others".to_string());
                }
                compiled.regex = Some(regex);
            }
            ValueKind::Header | ValueKind::Cookie | ValueKind::Param => {}
        }
        Ok(compiled)
    }

    #[must_use]
    pub const fn rule(&self) -> &ValueRule {
        &self.rule
    }

    /// Whether the rule reads the body of its side.
    #[must_use]
    pub const fn needs_body(&self) -> bool {
        matches!(
            self.rule.kind,
            ValueKind::Param | ValueKind::Json | ValueKind::Regex
        )
    }

    /// The values `message` holds, each cut to `chars` characters. `message.body` is read up
    /// to [`VALUE_BODY_LIMIT`].
    #[must_use]
    pub fn values(&self, message: &Message<'_>, chars: usize) -> Found {
        let mut out = Collect::new(chars);
        let body = message.body;
        let body = &body[..body.len().min(VALUE_BODY_LIMIT)];
        if self.needs_body() && body.len() < message.body.len() {
            out.found.body_cut = true;
        }
        let name = self.rule.name.as_str();
        match self.rule.kind {
            ValueKind::Header => {
                for (key, value) in message.headers.iter() {
                    if key.eq_ignore_ascii_case(name) {
                        out.push(value);
                    }
                }
            }
            ValueKind::Cookie => {
                for (key, value) in cookies(message.side, message.headers) {
                    if key.eq_ignore_ascii_case(name) {
                        out.push(value);
                    }
                }
            }
            ValueKind::Param => {
                params_of(message.path, message.headers, body, &mut |key, value| {
                    if key.eq_ignore_ascii_case(name) {
                        out.push(value);
                    }
                });
            }
            ValueKind::Json => {
                if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
                    select(&json, &self.path, &mut out);
                }
            }
            ValueKind::Regex => {
                if let Some(regex) = &self.regex {
                    let head = head_lines(message.headers);
                    for text in [head.as_bytes(), body] {
                        for found in regex.captures_iter(text) {
                            if let Some(group) = found.get(usize::from(regex.captures_len() > 1)) {
                                out.push_bytes(group.as_bytes());
                            }
                            if out.found.more {
                                break;
                            }
                        }
                    }
                }
            }
        }
        out.found
    }
}

/// One side of an exchange as a rule reads it.
#[derive(Debug, Clone, Copy)]
pub struct Message<'a> {
    pub side: ValueSide,
    /// The request's path with its query.
    pub path: &'a str,
    pub headers: &'a HeaderList,
    /// The decoded body, or what there is of it.
    pub body: &'a [u8],
}

/// What a rule found in one exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    pub values: Vec<String>,
    /// There were more than [`MAX_MATCHES`].
    pub more: bool,
    /// The body was longer than what was read of it.
    pub body_cut: bool,
    /// The body is not held, so the rule could not look.
    pub unread: bool,
}

pub(super) struct Collect {
    pub found: Found,
    chars: usize,
}

impl Collect {
    pub fn new(chars: usize) -> Self {
        Self {
            found: Found::default(),
            chars,
        }
    }

    pub fn push(&mut self, value: &str) {
        if self.found.values.len() >= MAX_MATCHES {
            self.found.more = true;
            return;
        }
        let end = value
            .char_indices()
            .nth(self.chars)
            .map_or(value.len(), |(at, _)| at);
        self.found.values.push(value[..end].to_string());
    }

    fn push_bytes(&mut self, value: &[u8]) {
        // No more bytes than `chars` characters can take are converted.
        let most = self.chars.saturating_add(1).saturating_mul(4);
        self.push(&String::from_utf8_lossy(&value[..value.len().min(most)]));
    }
}

fn head_lines(headers: &HeaderList) -> String {
    headers.iter().map(|(k, v)| format!("{k}: {v}\n")).collect()
}

/// `(name, value)` of the request's `Cookie` pairs, or of each response `Set-Cookie`.
pub(super) fn cookies(side: ValueSide, headers: &HeaderList) -> Vec<(&str, &str)> {
    let pair = |s| str::split_once(s, '=').map(|(k, v): (&str, &str)| (k.trim(), v.trim()));
    let mut out = Vec::new();
    for (key, value) in headers.iter() {
        match side {
            ValueSide::Request if key.eq_ignore_ascii_case("cookie") => {
                out.extend(value.split(';').filter_map(pair));
            }
            ValueSide::Response if key.eq_ignore_ascii_case("set-cookie") => {
                out.extend(value.split(';').next().and_then(pair));
            }
            _ => {}
        }
    }
    out
}

/// The attributes (`secure`, `httponly`, `samesite`) that at least one cookie the response
/// sets lacks.
pub(super) fn cookies_without(headers: &HeaderList) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    for (key, value) in headers.iter() {
        if !key.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let has = |attribute: &str| {
            value.split(';').skip(1).any(|part| {
                part.split('=')
                    .next()
                    .is_some_and(|name| name.trim().eq_ignore_ascii_case(attribute))
            })
        };
        out.extend(
            ["secure", "httponly", "samesite"]
                .into_iter()
                .filter(|a| !has(a)),
        );
    }
    out
}

/// `%XX` and `+` of a query or form part, invalid UTF-8 replaced.
fn percent_decode(text: &[u8]) -> String {
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let hex = |i: usize| text.get(i).and_then(|b| char::from(*b).to_digit(16));
        match (text[at], hex(at + 1), hex(at + 2)) {
            (b'%', Some(hi), Some(lo)) => {
                out.push(u8::try_from(hi * 16 + lo).unwrap_or(b'?'));
                at += 3;
                continue;
            }
            (b'+', ..) => out.push(b' '),
            (b, ..) => out.push(b),
        }
        at += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// The most parameters of one request that are looked at.
const MAX_PARAMS: usize = 10_000;

/// Every parameter of a request: the URL query, then the body read as a form, a multipart form
/// or JSON (each leaf under its own key).
pub(super) fn params_of(
    path: &str,
    headers: &HeaderList,
    body: &[u8],
    each: &mut dyn FnMut(&str, &str),
) {
    let mut left = MAX_PARAMS;
    let pairs = |text: &[u8], each: &mut dyn FnMut(&str, &str), left: &mut usize| {
        for pair in text.split(|&b| b == b'&').filter(|p| !p.is_empty()) {
            let Some(rest) = left.checked_sub(1) else {
                return;
            };
            *left = rest;
            let mut halves = pair.splitn(2, |&b| b == b'=');
            let name = percent_decode(halves.next().unwrap_or_default());
            each(&name, &percent_decode(halves.next().unwrap_or_default()));
        }
    };
    let query = path.split('#').next().unwrap_or_default();
    if let Some((_, query)) = query.split_once('?') {
        pairs(query.as_bytes(), each, &mut left);
    }
    if body.is_empty() {
        return;
    }
    let content_type = headers.get("content-type").unwrap_or_default();
    let kind = content_type.to_ascii_lowercase();
    let first = body.iter().find(|b| !b.is_ascii_whitespace());
    if kind.contains("x-www-form-urlencoded") {
        pairs(body, each, &mut left);
    } else if kind.contains("multipart/form-data") {
        multipart(content_type, body, each, &mut left);
    } else if (kind.contains("json") || matches!(first, Some(b'{' | b'[')))
        && let Ok(json) = serde_json::from_slice::<serde_json::Value>(body)
    {
        leaves(&json, "", each, &mut left);
    }
}

fn multipart(content_type: &str, body: &[u8], each: &mut dyn FnMut(&str, &str), left: &mut usize) {
    let Some(boundary) = content_type
        .split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| k.eq_ignore_ascii_case("boundary"))
        .map(|(_, v)| v.trim_matches('"'))
        .filter(|v| !v.is_empty() && v.len() <= 200)
    else {
        return;
    };
    let Ok(delimiter) = regex::bytes::Regex::new(&regex::escape(&format!("--{boundary}"))) else {
        return;
    };
    for part in delimiter.split(body).skip(1) {
        let Some(head_end) = part.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&part[..head_end.min(4096)]);
        let Some(name) = head
            .split(['\r', '\n', ';'])
            .filter_map(|p| p.trim().split_once('='))
            .find(|(k, _)| k.eq_ignore_ascii_case("name"))
            .map(|(_, v)| v.trim_matches('"'))
        else {
            continue;
        };
        let Some(rest) = left.checked_sub(1) else {
            return;
        };
        *left = rest;
        let value = &part[head_end + 4..];
        let value = value.strip_suffix(b"\r\n").unwrap_or(value);
        each(name, &String::from_utf8_lossy(value));
    }
}

/// The text of a JSON value as it is shown and compared: a string as it is, the rest as JSON.
fn json_text(value: &serde_json::Value) -> std::borrow::Cow<'_, str> {
    match value {
        serde_json::Value::String(s) => s.into(),
        other => other.to_string().into(),
    }
}

/// serde_json refuses nesting past 128, so the recursion is bounded.
fn leaves(
    value: &serde_json::Value,
    key: &str,
    each: &mut dyn FnMut(&str, &str),
    left: &mut usize,
) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                leaves(v, k, each, left);
            }
        }
        serde_json::Value::Array(items) => {
            for v in items {
                leaves(v, key, each, left);
            }
        }
        scalar => {
            if let Some(rest) = left.checked_sub(1) {
                *left = rest;
                each(key, &json_text(scalar));
            }
        }
    }
}

fn select(value: &serde_json::Value, path: &[Step], out: &mut Collect) {
    if out.found.more {
        return;
    }
    let Some((step, rest)) = path.split_first() else {
        out.push(&json_text(value));
        return;
    };
    match (step, value) {
        (Step::Key(key), serde_json::Value::Object(map)) => {
            if let Some(v) = map.get(key) {
                select(v, rest, out);
            }
        }
        (Step::Index(at), serde_json::Value::Array(items)) => {
            if let Some(v) = items.get(*at) {
                select(v, rest, out);
            }
        }
        (Step::Each, serde_json::Value::Array(items)) => {
            for v in items {
                select(v, rest, out);
            }
        }
        (Step::Each, serde_json::Value::Object(map)) => {
            for v in map.values() {
                select(v, rest, out);
            }
        }
        _ => {}
    }
}

/// One distinct value of a [`ValueTally`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueCount {
    pub value: String,
    /// How many times it was found.
    pub count: u64,
    /// The exchanges it was found in, in the order they were added.
    pub ids: Vec<i64>,
}

/// Distinct values over many exchanges, with the limits reached on the way.
#[derive(Debug, Clone, Default)]
pub struct ValueTally {
    at: HashMap<String, usize>,
    entries: Vec<ValueCount>,
    pairs: usize,
    /// Exchanges looked at.
    pub rows: u64,
    /// New values were left out past [`MAX_DISTINCT`], or exchanges past the pair limit.
    pub values_cut: bool,
    /// Exchanges that had more than [`MAX_MATCHES`] matches.
    pub matches_cut: u64,
    /// Exchanges whose body was read only up to [`VALUE_BODY_LIMIT`].
    pub bodies_cut: u64,
    /// Exchanges whose body is not held.
    pub unread: u64,
}

impl ValueTally {
    pub fn add(&mut self, id: i64, found: &Found) {
        self.rows += 1;
        self.matches_cut += u64::from(found.more);
        self.bodies_cut += u64::from(found.body_cut);
        self.unread += u64::from(found.unread);
        for value in &found.values {
            let at = match self.at.get(value) {
                Some(&at) => at,
                None if self.entries.len() >= MAX_DISTINCT => {
                    self.values_cut = true;
                    continue;
                }
                None => {
                    self.at.insert(value.clone(), self.entries.len());
                    self.entries.push(ValueCount {
                        value: value.clone(),
                        count: 0,
                        ids: Vec::new(),
                    });
                    self.entries.len() - 1
                }
            };
            let entry = &mut self.entries[at];
            entry.count += 1;
            if entry.ids.last() != Some(&id) {
                if self.pairs >= MAX_PAIRS {
                    self.values_cut = true;
                } else {
                    self.pairs += 1;
                    entry.ids.push(id);
                }
            }
        }
    }

    /// The values, the most found first.
    #[must_use]
    pub fn sorted(&self) -> Vec<ValueCount> {
        let mut out = self.entries.clone();
        out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
        out
    }

    /// `value,count,exchanges`, cells a spreadsheet would run kept as text.
    #[must_use]
    pub fn csv(entries: &[ValueCount]) -> String {
        let mut out = String::from("value,count,exchanges\r\n");
        for e in entries {
            let ids: Vec<String> = e.ids.iter().map(i64::to_string).collect();
            out.push_str(&crate::export::csv_escape(&e.value));
            out.push_str(&format!(",{},{}\r\n", e.count, ids.join(" ")));
        }
        out
    }
}

/// The columns of one exchange a rule reads.
#[derive(Debug, Hash)]
struct Stored {
    id: i64,
    path: String,
    status: i64,
    method: String,
    headers: [String; 2],
    blobs: [Option<String>; 2],
    request_body_missing: bool,
    response_cut: bool,
}

/// Rows read from the database at one taking of its lock.
const READ_CHUNK: usize = 500;

impl WorkspaceStore {
    fn stored_rows(&self, ids: &[i64]) -> Result<Vec<Stored>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare_cached(
            "SELECT path, status_code, method, request_headers_json, response_headers_json,
                    request_blob_hash, response_blob_hash, request_body_missing,
                    instr(state_reason, ?2) > 0 OR instr(state_reason, ?3) > 0
             FROM traffic_exchanges WHERE id = ?1",
        )?;
        let mut out = Vec::with_capacity(ids.len());
        for &id in ids {
            out.extend(
                stmt.query_row(params![id, CUT_BODY_REASON, CAPTURE_CUT_REASON], |row| {
                    Ok(Stored {
                        id,
                        path: row.get(0)?,
                        status: row.get(1)?,
                        method: row.get(2)?,
                        headers: [row.get(3)?, row.get(4)?],
                        blobs: [row.get(5)?, row.get(6)?],
                        request_body_missing: row.get(7)?,
                        response_cut: row.get(8)?,
                    })
                })
                .optional()?,
            );
        }
        Ok(out)
    }

    fn found_in(&self, row: &Stored, rule: &CompiledRule) -> Found {
        let at = usize::from(rule.rule.side == ValueSide::Response);
        let headers = HeaderList::from_json(&row.headers[at]).unwrap_or_default();
        let mut unread = false;
        let mut body = Vec::new();
        // A `HEAD` or `304` answer names a body it does not send.
        if rule.needs_body() {
            match (&row.blobs[at], &self.body_reader) {
                (Some(hash), Some(reader)) => {
                    let encoding = headers.get_joined("content-encoding");
                    match reader(hash, encoding.as_deref()) {
                        Some(bytes) => body = bytes,
                        None => unread = true,
                    }
                }
                (Some(_), None) => unread = true,
                (None, _) => {
                    unread = at == 0 && row.request_body_missing
                        || at == 1
                            && row.status != 304
                            && !row.method.eq_ignore_ascii_case("HEAD")
                            && headers
                                .get("content-length")
                                .is_some_and(|n| n.trim() != "0");
                }
            }
        }
        let mut found = rule.values(
            &Message {
                side: rule.rule.side,
                path: &row.path,
                headers: &headers,
                body: &body,
            },
            VALUE_CHARS,
        );
        found.unread = unread;
        found.body_cut |= at == 1 && row.response_cut && rule.needs_body();
        found
    }

    /// What each of `rules` finds in each of the exchanges `ids`, in their order; one that is
    /// gone is left out. Bodies are read whole, one at a time, with the database free.
    pub fn exchange_values(
        &self,
        ids: &[i64],
        rules: &[CompiledRule],
    ) -> Result<Vec<(i64, Vec<Found>)>, StoreError> {
        let mut out = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(READ_CHUNK) {
            for row in self.stored_rows(chunk)? {
                let found = rules.iter().map(|r| self.found_in(&row, r)).collect();
                out.push((row.id, found));
            }
        }
        Ok(out)
    }

    /// The first value `rule` finds in each of `ids`, remembered until the row changes.
    pub(super) fn first_values(
        &self,
        ids: &[i64],
        rule: &CompiledRule,
    ) -> Result<HashMap<i64, String>, StoreError> {
        let asked = super::traffic_query::hash_of(&rule.rule);
        let mut out = HashMap::with_capacity(ids.len());
        for chunk in ids.chunks(READ_CHUNK) {
            for row in self.stored_rows(chunk)? {
                let seen = super::traffic_query::hash_of(&row);
                let key = (asked, row.id);
                let cache = || {
                    self.first_values
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                };
                let known = cache()
                    .get(&key)
                    .filter(|(at, _)| *at == seen)
                    .map(|(_, value)| value.clone());
                let value = known.unwrap_or_else(|| {
                    let value = self.found_in(&row, rule).values.into_iter().next();
                    let mut cache = cache();
                    super::traffic_query::make_room(&mut cache);
                    cache.insert(key, (seen, value.clone()));
                    value
                });
                out.extend(value.map(|v| (row.id, v)));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::store::{
        ScopeCheck, TrafficAnnotationPatch, TrafficPage, TrafficQueryFilter, TrafficRecord,
        TrafficScheme, TrafficSort, TrafficTool,
    };

    type Blobs = Arc<Mutex<HashMap<String, Vec<u8>>>>;
    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Bench {
        store: WorkspaceStore,
        blobs: Blobs,
    }

    struct Seed {
        method: &'static str,
        host: &'static str,
        path: &'static str,
        status: u16,
        request: &'static [(&'static str, &'static str)],
        response: &'static [(&'static str, &'static str)],
        request_body: Vec<u8>,
        response_body: Vec<u8>,
        tool: TrafficTool,
        duration: u64,
    }

    impl Default for Seed {
        fn default() -> Self {
            Self {
                method: "GET",
                host: "app.test",
                path: "/",
                status: 200,
                request: &[],
                response: &[],
                request_body: Vec::new(),
                response_body: Vec::new(),
                tool: TrafficTool::Proxy,
                duration: 1,
            }
        }
    }

    impl Bench {
        fn new() -> Result<Self, StoreError> {
            let blobs: Blobs = Blobs::default();
            let held = Arc::clone(&blobs);
            let store =
                WorkspaceStore::open_in_memory()?.with_body_reader(Arc::new(move |hash, _| {
                    held.lock().ok()?.get(hash).cloned()
                }));
            Ok(Self { store, blobs })
        }

        fn add(&self, account: &str, seed: &Seed) -> Result<i64, StoreError> {
            let keep = |body: &[u8]| {
                (!body.is_empty()).then(|| {
                    let hash = blake3::hash(body).to_hex().to_string();
                    self.blobs
                        .lock()
                        .unwrap()
                        .insert(hash.clone(), body.to_vec());
                    hash
                })
            };
            let headers =
                |pairs: &[(&str, &str)]| pairs.iter().copied().collect::<HeaderList>().to_json();
            let store = if account.is_empty() {
                self.store.clone()
            } else {
                self.store.recording_as(account)
            };
            store.record_traffic_timed(
                &TrafficRecord {
                    method: seed.method.into(),
                    host: seed.host.into(),
                    path: seed.path.into(),
                    status_code: seed.status,
                    request_blob_hash: keep(&seed.request_body),
                    response_blob_hash: keep(&seed.response_body),
                    request_headers_json: headers(seed.request),
                    response_headers_json: headers(seed.response),
                    scheme: TrafficScheme::Https,
                    tool: seed.tool,
                    ..TrafficRecord::default()
                },
                &String::from_utf8_lossy(&seed.request_body),
                &String::from_utf8_lossy(&seed.response_body),
                Some(seed.duration),
            )
        }

        fn ids(&self, expression: &str) -> Result<Vec<i64>, StoreError> {
            let scope = |url: &str| url.starts_with("https://app.test");
            let filter = TrafficQueryFilter {
                expression: Some(expression.into()),
                ..TrafficQueryFilter::default()
            };
            let (mut ids, unread) = self.store.matching_traffic_ids(
                &filter,
                TrafficSort::default(),
                Some(ScopeCheck {
                    contains: &scope,
                    only: false,
                }),
            )?;
            assert_eq!(unread, 0, "{expression}");
            ids.sort_unstable();
            Ok(ids)
        }
    }

    /// A login, an admin page and a third party's script.
    fn three() -> Result<Bench, StoreError> {
        let bench = Bench::new()?;
        bench.add(
            "alice",
            &Seed {
                method: "POST",
                path: "/api/login?next=%2Fhome&user_id=7",
                request: &[
                    ("Content-Type", "application/x-www-form-urlencoded"),
                    ("Cookie", "theme=dark; sid=abc"),
                    ("X-Tenant", "north"),
                ],
                request_body: b"password=p%40ss&user_id=8".to_vec(),
                response: &[
                    ("Content-Type", "application/json"),
                    ("Set-Cookie", "sid=xyz; Path=/; HttpOnly"),
                    ("Set-Cookie", "pref=secure; Secure; HttpOnly; SameSite=Lax"),
                ],
                response_body: br#"{"user":{"id":7,"role":"admin"},"items":[{"id":1},{"id":20}]}"#
                    .to_vec(),
                duration: 900,
                ..Seed::default()
            },
        )?;
        bench.add(
            "bob",
            &Seed {
                path: "/admin",
                status: 403,
                request: &[("Content-Type", "application/json")],
                request_body: br#"{"filter":{"owner":"carol"}}"#.to_vec(),
                response: &[("Content-Type", "text/html"), ("Server", "nginx/1.25")],
                response_body: b"<h1>Forbidden</h1> user_id=9".to_vec(),
                tool: TrafficTool::Repeater,
                duration: 5,
                ..Seed::default()
            },
        )?;
        bench.add(
            "",
            &Seed {
                host: "cdn.test",
                path: "/lib.js",
                response: &[
                    ("Content-Type", "application/javascript"),
                    ("Set-Cookie", "t=1; Secure; HttpOnly; SameSite=None"),
                ],
                response_body: b"var a\xff = 1; // user_id=10".to_vec(),
                ..Seed::default()
            },
        )?;
        bench.store.patch_traffic_annotations(
            &[2],
            &TrafficAnnotationPatch {
                note: Some("IDOR here".into()),
                color: Some("red".into()),
                ..TrafficAnnotationPatch::default()
            },
            1,
        )?;
        Ok(bench)
    }

    #[test]
    fn every_condition_holds_negated_and_combined() -> TestResult {
        let bench = three()?;
        let all = [1, 2, 3];
        let cases: &[(&str, &[i64])] = &[
            ("host == cdn.test", &[3]),
            ("path contains admin", &[2]),
            ("method:POST", &[1]),
            ("status >= 400", &[2]),
            ("size > 40", &[1]),
            ("duration > 100", &[1]),
            ("mime == json", &[1]),
            ("tool == repeater", &[2]),
            ("account == alice", &[1]),
            ("tls", &[1, 2, 3]),
            ("req.header.x-tenant:north", &[1]),
            ("req.header.X-Tenant", &[1]),
            ("resp.header.server contains nginx", &[2]),
            ("resp.header_name == server", &[2]),
            ("req.header_value == north", &[1]),
            ("req.cookie.sid == abc", &[1]),
            ("req.cookie_name == theme", &[1]),
            ("resp.cookie.sid == xyz", &[1]),
            ("resp.cookie_without:secure", &[1]),
            ("resp.cookie_without:samesite", &[1]),
            ("resp.cookie_without:httponly", &[]),
            ("req.param.user_id == 8", &[1]),
            ("req.param.user_id == 7", &[1]),
            ("req.param.password == p@ss", &[1]),
            ("req.param.next == \"/home\"", &[1]),
            ("req.param.owner == carol", &[2]),
            ("req.param_name == owner", &[2]),
            ("req.param_value == carol", &[2]),
            ("req.body contains password", &[1]),
            ("req.json.filter.owner == carol", &[2]),
            ("resp.body matches /user_id=\\d+/", &[2, 3]),
            ("resp.body contains forbidden", &[2]),
            ("resp.json.user.role == admin", &[1]),
            ("resp.json.items[*].id > 9", &[1]),
            ("resp.json.items[0].id == 1", &[1]),
            ("resp.json.$.user.id < 10", &[1]),
            ("resp.json.user.id.eq:7", &[1]),
            ("resp matches /set-cookie: sid=/i", &[1]),
            ("note contains idor", &[2]),
            ("color == red", &[2]),
            ("in_scope", &[1, 2]),
        ];
        for (expression, expected) in cases {
            assert_eq!(bench.ids(expression)?, *expected, "{expression}");
            let rest: Vec<i64> = all
                .into_iter()
                .filter(|id| !expected.contains(id))
                .collect();
            assert_eq!(
                bench.ids(&format!("not ({expression})"))?,
                rest,
                "{expression}"
            );
            let and: Vec<i64> = expected.iter().copied().filter(|&id| id != 3).collect();
            assert_eq!(
                bench.ids(&format!("{expression} and host != cdn.test"))?,
                and,
                "{expression}"
            );
            let mut or = expected.to_vec();
            if !or.contains(&3) {
                or.push(3);
            }
            assert_eq!(
                bench.ids(&format!("{expression} or host == cdn.test"))?,
                or,
                "{expression}"
            );
        }
        // `!=` on several values: none of them equals.
        assert_eq!(bench.ids("resp.cookie.sid != xyz")?, [2, 3]);
        // Without a scope the condition is refused rather than guessed.
        let filter = TrafficQueryFilter {
            expression: Some("in_scope".into()),
            ..TrafficQueryFilter::default()
        };
        let err = bench
            .store
            .query_traffic(&filter, TrafficSort::default(), TrafficPage::default())
            .unwrap_err();
        assert!(err.to_string().contains("filter: in_scope"), "{err}");
        Ok(())
    }

    #[test]
    fn a_mistake_is_said_at_its_column() {
        let err = |src: &str| {
            crate::store::FilterExpr::parse(src)
                .err()
                .unwrap_or_default()
        };
        assert!(err("status > 1 and resp.json.a[x] == 1").contains("(column 16)"));
        assert!(err("resp.param.a == 1").contains("only a request has parameters"));
        assert!(err("resp.header. == 1").contains("unknown field"));
        let other = err("req.cookie_without == secure");
        assert!(other.contains("unknown field"), "{other:?}");
        let long = format!("req.header.{} == 1", "a".repeat(600));
        assert!(err(&long).contains("longer than 512"));
    }

    #[test]
    fn what_is_typed_never_reaches_sql_as_sql() -> TestResult {
        let bench = three()?;
        let attack = "x'); DROP TABLE traffic_exchanges;--";
        for field in [
            "host",
            "path",
            "method",
            "account",
            "note",
            "req.header.x-tenant",
            "resp.header_name",
            "req.param.user_id",
            "req.cookie.sid",
            "resp.json.user.role",
            "resp.body",
            "color",
        ] {
            assert_eq!(
                bench.ids(&format!("{field} == \"{attack}\""))?,
                [] as [i64; 0]
            );
        }
        let _ = bench.ids(&format!("req.header.{attack} == 1"));
        let filter = TrafficQueryFilter {
            show_extensions: vec![attack.into()],
            methods: vec![attack.into()],
            accounts: vec![attack.into()],
            colors: vec![attack.into()],
            ..TrafficQueryFilter::default()
        };
        bench
            .store
            .query_traffic(&filter, TrafficSort::default(), TrafficPage::default())?;
        let rule = ValueRule {
            side: ValueSide::Response,
            kind: ValueKind::Header,
            name: attack.into(),
        };
        let found = bench.store.query_traffic_by_value(
            &TrafficQueryFilter::default(),
            &rule,
            false,
            TrafficPage::default(),
            None,
        )?;
        assert_eq!(found.total, 3);
        Ok(())
    }

    fn rule(spec: &str) -> CompiledRule {
        CompiledRule::new(ValueRule::parse(spec).unwrap()).unwrap()
    }

    #[test]
    fn values_are_tallied_with_their_exchanges() -> TestResult {
        let bench = three()?;
        let mut tally = ValueTally::default();
        for (id, found) in bench
            .store
            .exchange_values(&[1, 2, 3], &[rule(r"resp.regex:user_id=(\d+)")])?
        {
            tally.add(id, &found[0]);
        }
        let values: Vec<(String, u64, Vec<i64>)> = tally
            .sorted()
            .into_iter()
            .map(|v| (v.value, v.count, v.ids))
            .collect();
        assert_eq!(
            values,
            [("10".into(), 1, vec![3]), ("9".into(), 1, vec![2])]
        );
        let found = bench.store.exchange_values(
            &[1],
            &[rule("resp.json.items[*].id"), rule("req.param.user_id")],
        )?;
        assert_eq!(found[0].1[0].values, ["1", "20"]);
        assert_eq!(found[0].1[1].values, ["7", "8"]);
        let mut tally = ValueTally::default();
        let many = Found {
            values: vec!["=1+1".into(), "a,b".into(), "=1+1".into()],
            ..Found::default()
        };
        tally.add(4, &many);
        assert_eq!(
            ValueTally::csv(&tally.sorted()),
            "value,count,exchanges\r\n\"'=1+1\",2,4\r\n\"a,b\",1,4\r\n"
        );
        Ok(())
    }

    #[test]
    fn a_hostile_body_is_bounded_and_said_to_be() -> TestResult {
        let bench = Bench::new()?;
        let mut big = vec![b'a'; 10 << 20];
        big.extend_from_slice(b" token=last");
        bench.add(
            "",
            &Seed {
                response_body: big,
                ..Seed::default()
            },
        )?;
        let deep = format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000));
        bench.add(
            "",
            &Seed {
                response_body: deep.into_bytes(),
                ..Seed::default()
            },
        )?;
        bench.add(
            "",
            &Seed {
                response_body: b"id=a\xfe\xff\x00 id=ok".to_vec(),
                ..Seed::default()
            },
        )?;
        let rules = [
            rule("resp.regex:a"),
            rule(r"resp.regex:token=(\w+)"),
            rule("resp.json.[0][0][0]"),
            rule(r"resp.regex:id=(\S+)"),
        ];
        let found = bench.store.exchange_values(&[1, 2, 3], &rules)?;
        let big = &found[0].1;
        assert_eq!(big[0].values.len(), MAX_MATCHES);
        assert!(big[0].more && big[0].body_cut);
        assert!(big[1].values.is_empty() && big[1].body_cut);
        assert_eq!(found[1].1[2], Found::default());
        assert_eq!(found[2].1[3].values, ["a", "ok"]);
        let long = rule("resp.regex:(?s)(a.*)").values(
            &Message {
                side: ValueSide::Response,
                path: "/",
                headers: &HeaderList::new(),
                body: &[b'a'; 10_000],
            },
            VALUE_CHARS,
        );
        assert_eq!(long.values[0].len(), VALUE_CHARS);
        // A regex that compiles to too much, and one with two groups, are refused.
        assert!(CompiledRule::new(ValueRule::parse(r"resp.regex:\w{100000}").unwrap()).is_err());
        assert!(CompiledRule::new(ValueRule::parse("resp.regex:(a)(b)").unwrap()).is_err());
        // The filter reads the whole body; values past the limit leave the row undecided.
        let filter = |expression: &str| TrafficQueryFilter {
            expression: Some(expression.into()),
            ..TrafficQueryFilter::default()
        };
        let (ids, unread) = bench.store.matching_traffic_ids(
            &filter("resp.body contains token=last"),
            TrafficSort::default(),
            None,
        )?;
        assert_eq!((ids, unread), (vec![1], 0));
        let (ids, unread) = bench.store.matching_traffic_ids(
            &filter("resp.json.user.id == 1"),
            TrafficSort::default(),
            None,
        )?;
        assert_eq!((ids, unread), (vec![], 1));
        Ok(())
    }

    #[test]
    fn a_sort_by_value_orders_numbers_then_words_and_leaves_the_rest_last() -> TestResult {
        let bench = Bench::new()?;
        for body in [
            &br#"{"n":9}"#[..],
            br#"{"n":100}"#,
            br#"{"n":"beta"}"#,
            br#"{}"#,
            br#"{"n":"Alpha"}"#,
        ] {
            bench.add(
                "",
                &Seed {
                    response_body: body.to_vec(),
                    ..Seed::default()
                },
            )?;
        }
        let rule = ValueRule::parse("resp.json.n").unwrap();
        let sorted = |descending, offset| {
            bench
                .store
                .query_traffic_by_value(
                    &TrafficQueryFilter::default(),
                    &rule,
                    descending,
                    TrafficPage { offset, limit: 3 },
                    None,
                )
                .map(|r| r.rows.iter().map(|r| r.record.id).collect::<Vec<_>>())
        };
        assert_eq!(sorted(false, 0)?, [1, 2, 5]);
        assert_eq!(sorted(false, 3)?, [3, 4]);
        assert_eq!(sorted(true, 0)?, [3, 5, 2]);
        assert_eq!(sorted(true, 3)?, [1, 4]);
        Ok(())
    }

    /// Run with `--run-ignored all --no-capture` for the times.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn time_over_twenty_thousand_exchanges() -> TestResult {
        let bench = Bench::new()?;
        for i in 0..20_000_u32 {
            let cookie = if i % 7 == 0 { "sid=1" } else { "sid=1; Secure" };
            let body = format!(
                r#"{{"user":{{"id":{},"role":"member"}},"pad":"{}"}}"#,
                i % 500,
                "x".repeat(2000)
            );
            let blob = blake3::hash(body.as_bytes()).to_hex().to_string();
            bench
                .blobs
                .lock()
                .unwrap()
                .insert(blob.clone(), body.clone().into_bytes());
            bench.store.record_traffic_with_fts(
                &TrafficRecord {
                    method: "GET".into(),
                    host: "app.test".into(),
                    path: format!("/api/item/{i}?user_id={i}"),
                    status_code: 200,
                    response_blob_hash: Some(blob),
                    response_headers_json: [("Set-Cookie", cookie)]
                        .into_iter()
                        .collect::<HeaderList>()
                        .to_json(),
                    ..TrafficRecord::default()
                },
                "",
                &body,
            )?;
        }
        for expression in [
            "resp.cookie_without:secure",
            "req.param.user_id == 19999",
            "resp.json.user.id == 7",
            "resp.body contains member",
        ] {
            let started = std::time::Instant::now();
            let n = bench.ids(expression)?.len();
            println!("filter {expression}: {n} in {:?}", started.elapsed());
        }
        let ids: Vec<i64> = (1..=20_000).collect();
        let started = std::time::Instant::now();
        let mut tally = ValueTally::default();
        for (id, found) in bench
            .store
            .exchange_values(&ids, &[rule("resp.json.user.id")])?
        {
            tally.add(id, &found[0]);
        }
        println!(
            "extract resp.json.user.id: {} values in {:?}",
            tally.sorted().len(),
            started.elapsed()
        );
        Ok(())
    }
}
