//! Sigma rules run over captured traffic.
//!
//! Rules are parsed and evaluated by `sigma-rust`. Each exchange becomes a log-like event
//! (see [`FIELD_MAP`]); the rule's `logsource` is not checked, so every rule runs against every
//! event. Rule files come from the user, so they are bounded: size, document count, YAML
//! anchors and aliases (refused), and the time a scan may take.

use std::time::{Duration, Instant};

use std::collections::HashMap;

use domain::{BlobStore, HeaderList, TrafficRecord, TrafficScheme, TrafficState, WorkspaceStore};
use proxy::decode_body_for_text;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sigma_rust::{Event, Rule, rule_from_yaml};

/// Largest rule text accepted, in bytes.
pub const MAX_RULE_BYTES: usize = 256 * 1024;
/// Most rule documents read from one text.
pub const MAX_RULES: usize = 200;
/// The most one rule document may hold: it bounds every pattern a rule can compile.
pub const MAX_RULE_DOC_BYTES: usize = 32 * 1024;
/// Most bytes of a body put in an event field.
pub const MAX_BODY_FIELD_BYTES: usize = 64 * 1024;
/// Largest event JSON accepted for a test case, in bytes.
pub const MAX_EVENT_JSON_BYTES: usize = 64 * 1024;
/// Most match rows a scan keeps.
pub const MAX_MATCH_ROWS: usize = 5_000;

/// The event fields an exchange gets: `(field, what it holds)`. Header fields are one per header
/// name, lower case; repeated headers are joined with `, `.
pub const FIELD_MAP: &[(&str, &str)] = &[
    ("id", "traffic id"),
    ("method, cs-method", "request method"),
    ("scheme", "http or https"),
    ("host, cs-host", "host and port as recorded"),
    ("path, c-uri", "request target: path and query"),
    ("cs-uri-stem", "path without the query"),
    ("cs-uri-query", "query without the ?"),
    ("url", "scheme, host and path"),
    ("status_code, sc-status", "response status, a number"),
    ("http_version", "protocol version"),
    ("tool", "the tool that sent it"),
    ("cs-user-agent", "request User-Agent"),
    ("cs-referer", "request Referer"),
    ("request.header.<name>", "each request header"),
    ("response.header.<name>", "each response header"),
    ("request.body, response.body", "first 64 KiB, UTF-8 lossy"),
    (
        "request.body_bytes, response.body_bytes",
        "size of the body as read, at most 64 KiB",
    ),
];

/// One rule that loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleInfo {
    pub title: String,
    pub id: Option<String>,
    pub level: Option<String>,
    /// The ATT&CK techniques its tags name.
    pub techniques: Vec<String>,
    /// The hash of its text, which tells whether it was changed.
    pub text: String,
}

/// A document that did not load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// 1-based position of the document in the text.
    pub document: usize,
    pub message: String,
}

/// Why a whole text was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LoadError {
    #[error("rule text is {0} bytes; the limit is {MAX_RULE_BYTES}")]
    TooLarge(usize),
    #[error("rule text is not text: it holds a NUL byte")]
    Binary,
}

/// Rules that parsed, and the documents that did not.
pub struct RuleSet {
    rules: Vec<(RuleInfo, Rule)>,
    pub errors: Vec<RuleError>,
    /// More than [`MAX_RULES`] documents were present; the rest were not read.
    pub truncated: bool,
}

impl std::fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleSet")
            .field(
                "rules",
                &self.rules.iter().map(|r| &r.0).collect::<Vec<_>>(),
            )
            .field("errors", &self.errors)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Splits a text on YAML document markers (`---` on a line of its own).
fn documents(text: &str) -> Vec<&str> {
    let mut docs = Vec::new();
    let mut start = 0;
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if line.trim_end() == "---" {
            docs.push(&text[start..at]);
            start = at + line.len();
        }
        at += line.len();
    }
    docs.push(&text[start..]);
    docs.retain(|d| !d.trim().is_empty());
    docs
}

/// YAML anchors (`&a`), aliases (`*a`) and merge keys (`<<:`) expand when parsed: a few
/// lines can ask for gigabytes. The text is scanned token by token, in block style and in
/// flow style (`[&a x, *a]`, `{k: *a}`), and an indicator that starts a token outside quoted
/// strings, comments and block scalars (`|`, `>`) is refused.
pub(crate) fn uses_anchor(doc: &str) -> bool {
    let mut quote: Option<char> = None;
    // The indent a running block scalar's lines must exceed.
    let mut block: Option<usize> = None;
    for line in doc.lines() {
        let indent = line.len() - line.trim_start().len();
        if quote.is_none()
            && let Some(parent) = block
        {
            if line.trim().is_empty() || indent > parent {
                continue;
            }
            block = None;
        }
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        let mut starts = true;
        while i < chars.len() {
            let c = chars[i];
            if let Some(q) = quote {
                if q == '"' && c == '\\' {
                    i += 2;
                    continue;
                }
                if c == q {
                    if q == '\'' && chars.get(i + 1) == Some(&'\'') {
                        i += 2;
                        continue;
                    }
                    quote = None;
                }
                i += 1;
                continue;
            }
            let after_break = starts;
            starts =
                matches!(c, ' ' | '\t' | '[' | '{' | ',' | ':' | '?') || (after_break && c == '-');
            match c {
                '#' if i == 0 || chars[i - 1].is_whitespace() => break,
                '"' | '\'' if after_break || i == 0 => quote = Some(c),
                '&' | '*'
                    if after_break && chars.get(i + 1).is_some_and(|n| !n.is_whitespace()) =>
                {
                    return true;
                }
                '<' if after_break && chars[i..].starts_with(&['<', '<']) => {
                    let rest: String = chars[i + 2..].iter().collect();
                    if rest.trim_start().starts_with(':') {
                        return true;
                    }
                }
                '|' | '>' if after_break => {
                    let rest: String = chars[i + 1..].iter().collect();
                    let rest = rest.split('#').next().unwrap_or_default();
                    if rest
                        .trim()
                        .chars()
                        .all(|r| r.is_ascii_digit() || r == '-' || r == '+')
                    {
                        block = Some(indent);
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    false
}

/// The hash of a rule's text, whatever blank lines are round it.
pub(crate) fn text_hash(rule: &str) -> String {
    blake3::hash(rule.trim().as_bytes()).to_hex().to_string()
}

impl RuleSet {
    /// Parses every document of `text` as a Sigma rule.
    pub fn load(text: &str) -> Result<Self, LoadError> {
        if text.len() > MAX_RULE_BYTES {
            return Err(LoadError::TooLarge(text.len()));
        }
        if text.contains('\0') {
            return Err(LoadError::Binary);
        }
        let docs = documents(text);
        let truncated = docs.len() > MAX_RULES;
        let mut rules = Vec::new();
        let mut errors = Vec::new();
        for (i, doc) in docs.iter().take(MAX_RULES).enumerate() {
            let document = i + 1;
            if doc.len() > MAX_RULE_DOC_BYTES {
                errors.push(RuleError {
                    document,
                    message: format!("a rule is over {MAX_RULE_DOC_BYTES} bytes"),
                });
                continue;
            }
            if uses_anchor(doc) {
                errors.push(RuleError {
                    document,
                    message: "YAML anchors, aliases and merge keys are refused: they can expand \
                              a small file into a huge one"
                        .to_string(),
                });
                continue;
            }
            match rule_from_yaml(doc) {
                Ok(rule) => {
                    let info = RuleInfo {
                        title: rule.title.clone(),
                        id: rule.id.clone(),
                        level: rule.level.as_ref().map(|l| format!("{l:?}").to_lowercase()),
                        techniques: domain::attack_techniques_in(
                            &rule.tags.as_deref().unwrap_or_default().join(" "),
                        ),
                        text: text_hash(doc),
                    };
                    rules.push((info, rule));
                }
                Err(e) => errors.push(RuleError {
                    document,
                    message: e.to_string(),
                }),
            }
        }
        Ok(Self {
            rules,
            errors,
            truncated,
        })
    }

    #[must_use]
    pub fn infos(&self) -> Vec<RuleInfo> {
        self.rules.iter().map(|r| r.0.clone()).collect()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Whether rule `index` matches `event`.
    #[must_use]
    pub fn is_match(&self, index: usize, event: &Event) -> bool {
        self.rules.get(index).is_some_and(|r| r.1.is_match(event))
    }
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_BODY_FIELD_BYTES)]).into_owned()
}

fn put_headers(fields: &mut Map<String, Value>, prefix: &str, json: &str) {
    let list = HeaderList::from_json(json).unwrap_or_default();
    let mut joined: Vec<(String, String)> = Vec::new();
    for (name, value) in &list {
        let key = format!("{prefix}.header.{}", name.to_ascii_lowercase());
        match joined.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => {
                v.push_str(", ");
                v.push_str(value);
            }
            None => joined.push((key, value.to_string())),
        }
    }
    for (k, v) in joined {
        fields.insert(k, Value::String(v));
    }
}

/// The event an exchange becomes. Bodies are the stored request and response bodies.
#[must_use]
pub fn exchange_event(record: &TrafficRecord, request_body: &[u8], response_body: &[u8]) -> Event {
    let mut f = Map::new();
    let s = |v: &str| Value::String(v.to_string());
    let scheme = match record.scheme {
        TrafficScheme::Https => "https",
        TrafficScheme::Http => "http",
        TrafficScheme::Unknown if record.host.ends_with(":443") => "https",
        TrafficScheme::Unknown => "http",
    };
    let (stem, query) = record
        .path
        .split_once('?')
        .map_or((record.path.as_str(), ""), |(a, b)| (a, b));
    f.insert("id".into(), Value::from(record.id));
    for k in ["method", "cs-method"] {
        f.insert(k.into(), s(&record.method));
    }
    f.insert("scheme".into(), s(scheme));
    for k in ["host", "cs-host"] {
        f.insert(k.into(), s(&record.host));
    }
    for k in ["path", "c-uri"] {
        f.insert(k.into(), s(&record.path));
    }
    f.insert("cs-uri-stem".into(), s(stem));
    f.insert("cs-uri-query".into(), s(query));
    f.insert(
        "url".into(),
        Value::String(format!("{scheme}://{}{}", record.host, record.path)),
    );
    for k in ["status_code", "sc-status"] {
        f.insert(k.into(), Value::from(record.status_code));
    }
    f.insert("http_version".into(), s(&record.http_version));
    f.insert(
        "tool".into(),
        Value::String(format!("{:?}", record.tool).to_ascii_lowercase()),
    );
    put_headers(&mut f, "request", &record.request_headers_json);
    put_headers(&mut f, "response", &record.response_headers_json);
    for (from, to) in [
        ("request.header.user-agent", "cs-user-agent"),
        ("request.header.referer", "cs-referer"),
    ] {
        if let Some(v) = f.get(from).cloned() {
            f.insert(to.into(), v);
        }
    }
    f.insert("request.body".into(), Value::String(lossy(request_body)));
    f.insert("response.body".into(), Value::String(lossy(response_body)));
    f.insert("request.body_bytes".into(), Value::from(request_body.len()));
    f.insert(
        "response.body_bytes".into(),
        Value::from(response_body.len()),
    );
    Event::try_from(Value::Object(f)).unwrap_or_default()
}

/// A test case's event, from a JSON object of fields.
pub fn event_from_json(text: &str) -> Result<Event, String> {
    if text.len() > MAX_EVENT_JSON_BYTES {
        return Err(format!("event JSON is over {MAX_EVENT_JSON_BYTES} bytes"));
    }
    let value: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    Event::try_from(value).map_err(|e| e.to_string())
}

/// One match: rule `rule` (an index into [`RuleSet::infos`]) matched exchange `traffic_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match {
    pub traffic_id: i64,
    pub rule: usize,
}

/// The result of running rules over events.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scan {
    pub scanned: usize,
    pub matches: Vec<Match>,
    /// The match list reached [`MAX_MATCH_ROWS`] and was cut.
    pub capped: bool,
    /// The time budget ran out before every event was read.
    pub timed_out: bool,
}

/// Runs every rule over each `(traffic id, event)`, stopping at `budget` or once
/// [`MAX_MATCH_ROWS`] matches are held.
pub fn scan(rules: &RuleSet, events: impl Iterator<Item = (i64, Event)>, budget: Duration) -> Scan {
    let started = Instant::now();
    let mut out = Scan::default();
    for (traffic_id, event) in events {
        if started.elapsed() > budget {
            out.timed_out = true;
            break;
        }
        out.scanned += 1;
        for rule in 0..rules.len() {
            if rules.is_match(rule, &event) {
                if out.matches.len() >= MAX_MATCH_ROWS {
                    out.capped = true;
                    return out;
                }
                out.matches.push(Match { traffic_id, rule });
            }
        }
    }
    out
}

// ---- Reading stored exchanges -------------------------------------------------------------

/// Newest exchanges a scan reads.
pub const MAX_SCAN_EXCHANGES: usize = 20_000;
/// How long a scan may run.
pub const SCAN_BUDGET: Duration = Duration::from_secs(20);

/// A stored exchange read for analysis: header lists and bodies decoded to text, each body cut
/// at [`MAX_BODY_FIELD_BYTES`].
#[derive(Debug, Clone)]
pub struct Exchange {
    pub record: TrafficRecord,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub request_body: Vec<u8>,
    pub response_body: Vec<u8>,
}

fn header_pairs(json: &str) -> Vec<(String, String)> {
    HeaderList::from_json(json)
        .unwrap_or_default()
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

fn read_body(blobs: &BlobStore, hash: Option<&str>, headers: &[(String, String)]) -> Vec<u8> {
    let Some(raw) = hash.and_then(|h| blobs.get(h).ok()) else {
        return Vec::new();
    };
    let encoding = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.as_str());
    let mut text = decode_body_for_text(encoding, &raw).into_bytes();
    if text.is_empty() {
        // Binary or undecodable: the bytes as stored.
        text = raw;
    }
    text.truncate(MAX_BODY_FIELD_BYTES);
    text
}

/// Reads `record`'s headers, and its bodies when `bodies`.
#[must_use]
pub fn read_exchange(blobs: &BlobStore, record: TrafficRecord, bodies: bool) -> Exchange {
    let request_headers = header_pairs(&record.request_headers_json);
    let response_headers = header_pairs(&record.response_headers_json);
    let (request_body, response_body) = if bodies {
        (
            read_body(blobs, record.request_blob_hash.as_deref(), &request_headers),
            read_body(
                blobs,
                record.response_blob_hash.as_deref(),
                &response_headers,
            ),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    Exchange {
        record,
        request_headers,
        response_headers,
        request_body,
        response_body,
    }
}

// ---- Running rules over a workspace -------------------------------------------------------

/// Why no server saw the exchange, if none did.
fn never_sent(record: &TrafficRecord) -> Option<&'static str> {
    if record.answered_by_penta() {
        Some("Penta answered it itself")
    } else if record.state == TrafficState::Dropped && record.status_code == 0 {
        Some("it was dropped at Intercept")
    } else {
        None
    }
}

/// A test case: what one rule should or should not match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    /// The title of the rule.
    pub rule: String,
    pub label: String,
    pub expect_match: bool,
    /// A captured exchange, by id; or
    pub exchange: Option<i64>,
    /// an event written as a JSON object of fields.
    pub event: Option<String>,
}

/// One rule matching one exchange, with what a row shows of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchRow {
    pub traffic_id: i64,
    pub rule: String,
    /// Which of [`Run::rules`] it is: two can have one title.
    pub rule_at: usize,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: u16,
}

/// How a case came out: whether its rule matched the event, or why that is not known.
pub type CaseOutcome = Result<bool, String>;

/// What one run of the rules found.
#[derive(Debug)]
pub struct Run {
    pub rules: Vec<RuleInfo>,
    pub errors: Vec<RuleError>,
    pub truncated: bool,
    pub scanned: usize,
    pub matches: Vec<MatchRow>,
    pub capped: bool,
    pub timed_out: bool,
    /// The cases that were run, and how each came out.
    pub cases: Vec<(Case, CaseOutcome)>,
}

/// Parses the rules in `text`, scans the newest `max_exchanges` exchanges of the workspace and
/// runs `cases`. An exchange that no server saw, because Penta answered it itself or it was
/// dropped at Intercept, is left out: it is no record of anything. Blocking: call it off the UI
/// thread. Bodies are read only when the rule text names one, since reading them is most of a
/// scan's cost.
pub fn run_sigma(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    text: &str,
    cases: &[Case],
    max_exchanges: usize,
    budget: Duration,
) -> Result<Run, String> {
    let set = RuleSet::load(text).map_err(|e| e.to_string())?;
    let rules = set.infos();
    let with_bodies = text.contains("body");
    let records = store
        .list_traffic(max_exchanges)
        .map_err(|e| e.to_string())?;
    let mut meta: HashMap<i64, (String, String, String, u16)> = HashMap::new();
    let sent = records.into_iter().filter(|r| never_sent(r).is_none());
    let events = sent.map(|record| {
        let ex = read_exchange(blobs, record, with_bodies);
        meta.insert(
            ex.record.id,
            (
                ex.record.method.clone(),
                ex.record.host.clone(),
                ex.record.path.clone(),
                ex.record.status_code,
            ),
        );
        (
            ex.record.id,
            exchange_event(&ex.record, &ex.request_body, &ex.response_body),
        )
    });
    let found = scan(&set, events, budget);
    let matches = found
        .matches
        .iter()
        .filter_map(|m| {
            let (method, host, path, status) = meta.get(&m.traffic_id)?.clone();
            Some(MatchRow {
                traffic_id: m.traffic_id,
                rule: rules.get(m.rule)?.title.clone(),
                rule_at: m.rule,
                method,
                host,
                path,
                status,
            })
        })
        .collect();
    let outcomes = cases
        .iter()
        .map(|case| (case.clone(), run_case(&set, &rules, store, blobs, case)))
        .collect();
    Ok(Run {
        rules,
        errors: set.errors,
        truncated: set.truncated,
        scanned: found.scanned,
        matches,
        capped: found.capped,
        timed_out: found.timed_out,
        cases: outcomes,
    })
}

fn run_case(
    set: &RuleSet,
    rules: &[RuleInfo],
    store: &WorkspaceStore,
    blobs: &BlobStore,
    case: &Case,
) -> CaseOutcome {
    let mut titled = (0..rules.len()).filter(|i| rules[*i].title == case.rule);
    let rule = titled
        .next()
        .ok_or_else(|| format!("no rule is titled {}", case.rule))?;
    if titled.next().is_some() {
        return Err(format!(
            "two rules are titled {}; give each its own title",
            case.rule
        ));
    }
    let event = match (&case.exchange, &case.event) {
        (Some(id), _) => {
            let record = store
                .get_traffic_by_id(*id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("exchange #{id} is not in the workspace"))?;
            if let Some(why) = never_sent(&record) {
                return Err(format!("no server saw exchange #{id}: {why}"));
            }
            let ex = read_exchange(blobs, record, true);
            exchange_event(&ex.record, &ex.request_body, &ex.response_body)
        }
        (None, Some(json)) => event_from_json(json)?,
        (None, None) => return Err("the case has no event".to_string()),
    };
    Ok(set.is_match(rule, &event))
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::TrafficTool;

    const RULE: &str = r#"
title: Admin path probed with a scanner agent
id: 0c2f7c2e-0000-4000-8000-000000000001
level: high
logsource:
  category: webserver
detection:
  admin:
    cs-uri-stem|startswith: /admin
  scanner:
    cs-user-agent|contains: sqlmap
  condition: admin and scanner
"#;

    fn exchange(id: i64, path: &str, agent: &str, status: u16) -> TrafficRecord {
        TrafficRecord {
            id,
            method: "GET".to_string(),
            host: "shop.test:80".to_string(),
            path: path.to_string(),
            status_code: status,
            request_headers_json: format!(r#"[["User-Agent","{agent}"],["Accept","*/*"]]"#),
            response_headers_json: r#"[["Set-Cookie","a=1"],["Set-Cookie","b=2"]]"#.to_string(),
            tool: TrafficTool::Proxy,
            ..TrafficRecord::default()
        }
    }

    #[test]
    fn events_carry_headers_bodies_and_numeric_status() {
        let rule = r#"
title: body and status
logsource:
  category: webserver
detection:
  s:
    sc-status: 500
    response.body|contains: Traceback
    response.header.set-cookie|contains: b=2
  condition: s
"#;
        let rules = RuleSet::load(rule).unwrap_or_else(|e| panic!("{e}"));
        let r = exchange(9, "/", "x", 500);
        assert!(rules.is_match(0, &exchange_event(&r, b"", b"Traceback (most recent")));
        assert!(!rules.is_match(0, &exchange_event(&r, b"", b"fine")));
        let ok = exchange(9, "/", "x", 200);
        assert!(!rules.is_match(0, &exchange_event(&ok, b"", b"Traceback")));
    }

    #[test]
    fn hostile_rule_text_is_refused_or_reported_and_never_run_away() {
        assert!(matches!(
            RuleSet::load(&"a: b\n".repeat(MAX_RULE_BYTES)),
            Err(LoadError::TooLarge(_))
        ));
        assert_eq!(RuleSet::load("title: x\0\n").err(), Some(LoadError::Binary));
        let bomb = "a: &a [x,x,x,x]\nb: &b [*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b]\n";
        let r = RuleSet::load(bomb).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.len(), 0);
        assert!(r.errors[0].message.contains("anchors"));
        let many =
            "title: t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    a: b\n  condition: s\n---\n".repeat(MAX_RULES + 50);
        let r = RuleSet::load(&many).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.len(), MAX_RULES);
        assert!(r.truncated);
        let deep = format!("{}x{}", "[".repeat(5_000), "]".repeat(5_000));
        let r = RuleSet::load(&deep).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.len(), 0);
        assert_eq!(r.errors.len(), 1);
        let regex_bomb = "title: r\nlogsource:\n  category: webserver\ndetection:\n  s:\n    f|re: '((a{1000}){1000}){1000}'\n  condition: s\n";
        let r = RuleSet::load(regex_bomb).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.len(), 0);
        let garbage = RuleSet::load("\u{1}\u{2}not yaml: [").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(garbage.len(), 0);
    }

    #[test]
    fn anchors_aliases_and_merge_keys_are_refused_in_any_style_and_data_is_not() {
        let head = "title: t\nlogsource:\n  category: webserver\ndetection:\n";
        for hostile in [
            "  s:\n    f: [&a x, *a]\n  condition: s\n",
            "  s: {f: *a}\n  condition: s\n",
            "  s:\n    f: &a x\n  condition: s\n",
            "  s:\n    <<: *base\n  condition: s\n",
            "  s:\n    - &a {f: x}\n    - *a\n  condition: s\n",
            "  s:\n    f: [ \"ok\", &a x ]\n  condition: s\n",
        ] {
            assert!(uses_anchor(&format!("{head}{hostile}")), "{hostile}");
        }
        for data in [
            "  s:\n    f: 'a &b *c <<: d'\n  condition: s\n",
            "  s:\n    f|contains: \"x [&a, *a]\"\n  condition: s\n",
            "  s:\n    f: a&b*c\n  condition: s # *a &a\n",
            "  s:\n    f: |\n      &a *a <<: x\n    g: y\n  condition: s\n",
            "  s:\n    f: [\"*\", 'a']\n  condition: s\n",
        ] {
            assert!(!uses_anchor(&format!("{head}{data}")), "{data}");
        }
        let big = format!(
            "{head}  s:\n    f: {}\n  condition: s\n",
            "a".repeat(MAX_RULE_DOC_BYTES)
        );
        let r = RuleSet::load(&big).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.len(), 0);
        assert!(r.errors[0].message.contains("over"));
    }

    #[test]
    fn an_exchange_no_server_saw_is_neither_scanned_nor_a_test_case() {
        let store = WorkspaceStore::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let blobs = BlobStore::open(dir.path()).unwrap_or_else(|e| panic!("{e}"));
        let record = |reason: &str, state, status| {
            store
                .record_traffic(&TrafficRecord {
                    state_reason: reason.to_string(),
                    state,
                    ..exchange(0, "/admin", "sqlmap", status)
                })
                .unwrap_or_else(|e| panic!("{e}"))
        };
        let sent = record("", TrafficState::Complete, 200);
        let answered = record(domain::ANSWERED_REASON, TrafficState::Complete, 200);
        let dropped = record("", TrafficState::Dropped, 0);
        let case = |id| Case {
            rule: "Admin path probed with a scanner agent".to_string(),
            label: String::new(),
            expect_match: true,
            exchange: Some(id),
            event: None,
        };
        let run = |text: &str| {
            let cases = [case(sent), case(answered), case(dropped)];
            run_sigma(&store, &blobs, text, &cases, 10, Duration::from_secs(30))
                .unwrap_or_else(|e| panic!("{e}"))
        };
        let once = run(RULE);
        assert_eq!(once.scanned, 1);
        let matched: Vec<i64> = once.matches.iter().map(|m| m.traffic_id).collect();
        assert_eq!(matched, [sent]);
        assert_eq!(once.cases[0].1, Ok(true));
        assert!(once.cases[1].1.is_err() && once.cases[2].1.is_err());
        // Of two rules with the case's title, nobody knows which it is about.
        let twice = run(&format!("{RULE}---{RULE}"));
        assert_eq!(twice.rules.len(), 2);
        assert!(twice.cases[0].1.is_err());
    }

    #[test]
    fn a_scan_stops_at_its_budget_and_at_the_match_cap() {
        let rules = RuleSet::load(RULE).unwrap_or_else(|e| panic!("{e}"));
        let r = exchange(1, "/admin", "sqlmap", 200);
        let many = (0..10_000).map(|i| (i, exchange_event(&r, b"", b"")));
        let capped = scan(&rules, many, Duration::from_secs(30));
        assert!(capped.capped);
        assert_eq!(capped.matches.len(), MAX_MATCH_ROWS);
        let slow = (0..).map(|i| (i, exchange_event(&r, b"", b"")));
        let timed = scan(
            &RuleSet::load("").unwrap_or_else(|e| panic!("{e}")),
            slow,
            Duration::from_millis(30),
        );
        assert!(timed.timed_out);
    }
}
