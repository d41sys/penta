//! What a request an agent wants to send can do to the target, and whether it may be sent.
//!
//! Every send an agent starts carries a [`ScopePolicy`] with a gate
//! ([`ScopePolicy::with_agent_gate`]); the senders ask [`ScopePolicy::check_agent_send`] just
//! before the wire. A policy without a gate is a person's own send and is not judged here.

use std::sync::Arc;

use regex::RegexBuilder;

use crate::approval_rules::{
    ApprovalMatchKind, ApprovalRule, ApprovalRuleAction, REGEX_SIZE_LIMIT_BYTES,
    evaluate_tool_call_rules,
};
use crate::body::{self, Content, Field, Reading, Tree, is_name};
use crate::scope::{ActionRisk, PolicyDecision, ScopePolicy, reads_one_way};

/// What a request can do to the target's data, least first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect {
    Read,
    Write,
    Destroy,
}

/// Header names that make a server treat a request as another method.
const OVERRIDE_HEADERS: &[&str] = &[
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

/// Query and body field names that do the same.
pub(crate) const OVERRIDE_FIELDS: &[&str] = &[
    "_method",
    "_httpmethod",
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
];

fn method_effect(method: &str) -> Effect {
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => Effect::Read,
        "DELETE" => Effect::Destroy,
        _ => Effect::Write,
    }
}

/// Whether a server could read a query or body field name as a method override: without
/// regard to case, with leading brackets or spaces dropped, or with a leading dot, bracket or
/// space turned into `_`. Doubt counts as one.
pub(crate) fn is_override_field(name: &str) -> bool {
    let name = name.trim_end().to_ascii_lowercase();
    let lead = |c: char| matches!(c, '.' | '[' | ' ' | '\t');
    let rest = name.trim_start_matches(lead);
    // What follows a bracket or NUL is an index, or cut off.
    let base = rest
        .split(['[', ']', '\0'])
        .next()
        .unwrap_or(rest)
        .trim_end();
    OVERRIDE_FIELDS.iter().any(|field| {
        base == *field || (rest.len() < name.len() && field.strip_prefix('_') == Some(base))
    })
}

/// One lexical piece of a GraphQL document, as far as finding its operations needs.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token<'a> {
    Name(&'a str),
    Spread,
    Punct(char),
}

/// Whether every string in the GraphQL `document` ends.
pub(crate) fn graphql_strings_end(document: &str) -> bool {
    !graphql_tokens(document).1
}

/// The pieces of `document` without comments, strings and commas, and whether a string in it
/// never ends.
fn graphql_tokens(document: &str) -> (Vec<Token<'_>>, bool) {
    let bytes = document.as_bytes();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let c = bytes[at];
        if c.is_ascii_alphanumeric() || c == b'_' {
            let start = at;
            while bytes
                .get(at)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                at += 1;
            }
            tokens.push(Token::Name(&document[start..at]));
        } else if c == b'#' {
            while bytes.get(at).is_some_and(|b| !matches!(b, b'\n' | b'\r')) {
                at += 1;
            }
        } else if c == b'"' {
            let block = bytes[at..].starts_with(b"\"\"\"");
            let quotes: &[u8] = if block { b"\"\"\"" } else { b"\"" };
            at += quotes.len();
            loop {
                if at >= bytes.len() {
                    return (tokens, true);
                }
                if bytes[at] == b'\\' {
                    at += if block && bytes[at + 1..].starts_with(quotes) {
                        4
                    } else if block {
                        1
                    } else {
                        2
                    };
                } else if bytes[at..].starts_with(quotes) {
                    at += quotes.len();
                    break;
                } else {
                    at += 1;
                }
            }
        } else if bytes[at..].starts_with(b"...") {
            tokens.push(Token::Spread);
            at += 3;
        } else {
            if matches!(c, b'{' | b'}' | b'(' | b')' | b':' | b'@') {
                tokens.push(Token::Punct(char::from(c)));
            }
            at += 1;
        }
    }
    (tokens, false)
}

/// What a selection set says about the operation it belongs to.
#[derive(Default)]
struct Fields {
    deletes: bool,
    spreads: bool,
}

/// Read the selection set whose `{` was just taken: its own fields, and those of inline
/// fragments in it, but nothing nested under a field.
fn top_fields<'a>(tokens: &mut impl Iterator<Item = Token<'a>>, fields: &mut Fields) {
    let mut tokens = tokens.peekable();
    // Open inline fragments, whose fields are this set's own.
    let mut inline = 0_usize;
    let mut nested = 0_usize;
    let mut parens = 0_usize;
    let mut fragment_next = false;
    while let Some(token) = tokens.next() {
        match token {
            Token::Punct('(') => parens += 1,
            Token::Punct(')') => parens = parens.saturating_sub(1),
            _ if parens > 0 => {}
            Token::Punct('{') if fragment_next => {
                fragment_next = false;
                inline += 1;
            }
            Token::Punct('{') => nested += 1,
            Token::Punct('}') if nested > 0 => nested -= 1,
            Token::Punct('}') if inline > 0 => inline -= 1,
            Token::Punct('}') => return,
            _ if nested > 0 => {}
            Token::Punct('@') => {
                tokens.next();
            }
            Token::Spread => match tokens.peek() {
                Some(Token::Name(name)) if *name != "on" => {
                    fields.spreads = true;
                    tokens.next();
                }
                _ => {
                    if tokens.next_if_eq(&Token::Name("on")).is_some() {
                        tokens.next();
                    }
                    fragment_next = true;
                }
            },
            // An alias: the field is the name after the colon.
            Token::Name(_) if tokens.peek() == Some(&Token::Punct(':')) => {
                tokens.next();
            }
            Token::Name(name) => {
                let name = name.to_ascii_lowercase();
                fields.deletes |= ["delete", "remove", "destroy"]
                    .iter()
                    .any(|verb| name.starts_with(verb));
            }
            Token::Punct(_) => {}
        }
    }
}

/// What a GraphQL document can do: a mutation changes data, and one whose top-level field
/// starts with delete, remove or destroy deletes it. A string that never ends counts as a
/// mutation, since what follows it cannot be seen.
pub(crate) fn graphql_effect(document: &str) -> Effect {
    let (tokens, unterminated) = graphql_tokens(document);
    let mut tokens = tokens.into_iter();
    let mut mutations = Fields::default();
    let mut fragments = Fields::default();
    let mut mutation = false;
    let mut head: Option<&str> = None;
    let mut parens = 0_usize;
    while let Some(token) = tokens.next() {
        match token {
            Token::Punct('(') => parens += 1,
            Token::Punct(')') => parens = parens.saturating_sub(1),
            _ if parens > 0 => {}
            Token::Name(name) => {
                mutation |= name.eq_ignore_ascii_case("mutation");
                head = head.or(Some(name));
            }
            Token::Punct('{') => {
                // Queries are read too, to step over them.
                let mut ignored = Fields::default();
                let fields = match head.take() {
                    Some(name) if name.eq_ignore_ascii_case("mutation") => &mut mutations,
                    Some(name) if name.eq_ignore_ascii_case("fragment") => &mut fragments,
                    _ => &mut ignored,
                };
                top_fields(&mut tokens, fields);
            }
            _ => {}
        }
    }
    if mutation && (mutations.deletes || (mutations.spreads && fragments.deletes)) {
        Effect::Destroy
    } else if mutation || unterminated {
        Effect::Write
    } else {
        Effect::Read
    }
}

/// A part of a reading whose effect cannot be told; such a request is asked for as a
/// deletion.
type Judged = Result<Effect, &'static str>;

const UNKNOWN: &str = "it holds a value whose effect cannot be told";

fn most<T>(items: &[T], judge: impl Fn(&T) -> Judged) -> Judged {
    items
        .iter()
        .try_fold(Effect::Read, |most, item| Ok(most.max(judge(item)?)))
}

/// What the whole of a body can do: every document, line, field and part, at any depth.
fn reading_effect(reading: &Reading) -> Judged {
    match reading {
        Reading::Empty | Reading::Opaque => Ok(Effect::Read),
        Reading::Json(documents) => most(documents, tree_effect),
        Reading::Form(fields) | Reading::Multipart(fields) => most(fields, field_effect),
        Reading::Graphql(document) => Ok(graphql_effect(document)),
        Reading::Unclear(why) => Err(why),
    }
}

fn tree_effect(tree: &Tree) -> Judged {
    match tree {
        Tree::Scalar | Tree::Text(_) => Ok(Effect::Read),
        Tree::List(items) => most(items, tree_effect),
        Tree::Map(entries) => most(entries, |(name, value)| {
            let named = if is_override_field(name) {
                override_effect(value)?
            } else if is_document(name) {
                documents_effect(value)
            } else {
                Effect::Read
            };
            Ok(named.max(tree_effect(value)?))
        }),
    }
}

pub(crate) fn field_effect(field: &Field) -> Judged {
    let name = field.name.as_str();
    let named = is_override_field(name) || is_document(name);
    match &field.value {
        Content::Text(text) if is_override_field(name) => Ok(method_named(text)),
        Content::Text(text) if is_document(name) => Ok(graphql_effect(text)),
        Content::Text(_) => Ok(Effect::Read),
        Content::Json(_) | Content::File if named => Err(UNKNOWN),
        Content::Json(tree) => tree_effect(tree),
        Content::File => Ok(Effect::Read),
    }
}

/// A GraphQL document, or a list of them.
fn documents_effect(value: &Tree) -> Effect {
    match value {
        Tree::Text(text) => graphql_effect(text),
        Tree::List(items) => items
            .iter()
            .map(documents_effect)
            .max()
            .unwrap_or(Effect::Read),
        Tree::Scalar | Tree::Map(_) => Effect::Read,
    }
}

/// Whether a field of this name carries a GraphQL document.
pub(crate) fn is_document(name: &str) -> bool {
    is_name(name, "query") || is_name(name, "mutation")
}

/// The value of a method override in JSON: a method, or a list of them.
fn override_effect(value: &Tree) -> Judged {
    match value {
        Tree::Text(text) => Ok(method_named(text)),
        Tree::List(items) => most(items, override_effect),
        Tree::Scalar | Tree::Map(_) => Err(UNKNOWN),
    }
}

/// What the method or methods named in `value` can do.
fn method_named(value: &str) -> Effect {
    value
        .split(',')
        .filter(|v| !v.trim().is_empty())
        .map(method_effect)
        .max()
        .unwrap_or(Effect::Read)
}

/// What `method url` with `headers` and `body` can do: the method's own effect, raised by a
/// method-override header, query parameter or body field, and by a GraphQL mutation. An
/// override never lowers it.
#[must_use]
pub fn request_effect<'a>(
    method: &str,
    url: &str,
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
    body: &[u8],
) -> Effect {
    let mut effect = method_effect(method);
    let headers: Vec<(&str, &str)> = headers.into_iter().collect();
    for &(header, value) in &headers {
        let name = header.trim().replace('_', "-").to_ascii_lowercase();
        if OVERRIDE_HEADERS.contains(&name.as_str()) {
            effect = effect.max(method_named(value));
        }
    }
    if let Ok(parsed) = url::Url::parse(url) {
        let query = parsed.query().unwrap_or_default();
        // Some servers split on `;` too.
        for query in [query, &query.replace(';', "&")] {
            for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
                let judged = body::field(name.into_owned(), value.into_owned())
                    .and_then(|field| field_effect(&field));
                effect = effect.max(judged.unwrap_or(Effect::Destroy));
            }
        }
    }
    let judged = reading_effect(&body::read(&headers, body));
    effect.max(judged.unwrap_or(Effect::Destroy))
}

/// Why a body could not be read well enough to call it no more than a write, when it could
/// not. Such a request needs the leave a deletion does.
#[must_use]
pub fn request_doubt<'a>(
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
    body: &[u8],
) -> Option<String> {
    let headers: Vec<(&str, &str)> = headers.into_iter().collect();
    reading_effect(&body::read(&headers, body))
        .err()
        .map(|why| format!("Penta cannot tell what this body does: {why}"))
}

/// `host[:port]` as grants compare it: lower case, without brackets or a trailing dot.
fn host_key(host: &str) -> String {
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port))
            if port.parse::<u16>().is_ok() && (!name.contains(':') || name.ends_with(']')) =>
        {
            (name, Some(port))
        }
        _ => (host, None),
    };
    let name = name
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    match port {
        Some(port) => format!("{name}|{port}"),
        None => name,
    }
}

/// The hosts a person allowed an agent to change data on, for one run. A host without a port
/// stands for every port. A write grant never covers a deletion.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentGrants {
    write: Vec<String>,
    destroy: Vec<String>,
}

impl AgentGrants {
    /// Grants for `write` and `destroy` hosts (`host` or `host:port`), each inside `scope`.
    pub fn new(write: &[String], destroy: &[String], scope: &ScopePolicy) -> Result<Self, String> {
        let keys = |hosts: &[String]| {
            hosts
                .iter()
                .map(|host| {
                    let host = host.trim();
                    if host.contains(['/', '@', '?', '#', ' ']) {
                        return Err(format!("'{host}' is not a host: give host or host:port"));
                    }
                    match scope.evaluate_host(host, ActionRisk::Passive) {
                        PolicyDecision::Allow => Ok(host_key(host)),
                        PolicyDecision::Deny { reason }
                        | PolicyDecision::RequireApproval { reason } => {
                            Err(format!("cannot allow '{host}': {reason}"))
                        }
                    }
                })
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(Self {
            write: keys(write)?,
            destroy: keys(destroy)?,
        })
    }

    fn hosts(&self, effect: Effect) -> Option<&[String]> {
        match effect {
            Effect::Read => None,
            Effect::Write => Some(&self.write),
            Effect::Destroy => Some(&self.destroy),
        }
    }

    fn covers(&self, effect: Effect, url: &url::Url) -> bool {
        let Some(granted) = self.hosts(effect) else {
            return true;
        };
        let Some(host) = url.host_str() else {
            return false;
        };
        let bare = host_key(host);
        let with_port = url
            .port_or_known_default()
            .map(|port| format!("{bare}|{port}"));
        granted
            .iter()
            .any(|g| *g == bare || Some(g) == with_port.as_ref())
    }
}

/// Whether an allow rule lets the request `method url` change data. The pattern has to fit
/// the request from its start: the method if it names one, the scheme if it names one, the
/// whole host, then the start of the path. The query, fragment and the rest of a call are text
/// the model wrote, which can quote any pattern. A path a server may resolve to another one
/// fits only a rule that names the whole host.
#[must_use]
pub fn rule_grants_write(method: &str, url: &str, rules: &[ApprovalRule]) -> bool {
    let Ok(url) = url::Url::parse(url) else {
        return false;
    };
    let method = method.trim().to_ascii_uppercase();
    rules
        .iter()
        .filter(|rule| rule.enabled && rule.action == ApprovalRuleAction::Allow)
        .any(|rule| match rule.match_kind {
            ApprovalMatchKind::String => names_request(&rule.pattern, &method, &url),
            ApprovalMatchKind::Regex => matches_request(&rule.pattern, &method, &url),
            ApprovalMatchKind::ArgvPrefix => false,
        })
}

/// `[METHOD ][scheme://]host[:port][/path]`, against a request.
fn names_request(pattern: &str, method: &str, url: &url::Url) -> bool {
    let mut pattern = pattern.trim();
    if let Some((first, rest)) = pattern.split_once(' ') {
        if first != method {
            return false;
        }
        pattern = rest.trim_start();
    }
    if let Some((scheme, rest)) = pattern.split_once("://") {
        if !scheme.eq_ignore_ascii_case(url.scheme()) {
            return false;
        }
        pattern = rest;
    }
    let (authority, path) = pattern.split_at(pattern.find('/').unwrap_or(pattern.len()));
    if authority.is_empty() || authority.contains(['@', '?', '#', ' ']) {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let asked = host_key(authority);
    let host = host_key(host);
    let same_host = asked == host
        || url
            .port_or_known_default()
            .is_some_and(|port| asked == format!("{host}|{port}"));
    same_host
        && (matches!(path, "" | "/")
            || (reads_one_way(url.path())
                && url.path().strip_prefix(path).is_some_and(|rest| {
                    path.ends_with('/') || rest.is_empty() || rest.starts_with('/')
                })))
}

/// A regex has to match from the start of `METHOD url` or of the URL, over the whole host,
/// and end where a part of the URL ends. A server decodes the path, so the regex has to match
/// it [`unescaped`] too.
fn matches_request(pattern: &str, method: &str, url: &url::Url) -> bool {
    let Ok(regex) = RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT_BYTES)
        .build()
    else {
        return false;
    };
    let url_shown = shown(url);
    let Some(host) = url.host_str() else {
        return false;
    };
    // `shown` leaves no user between the scheme and the host.
    let Some(host_end) = url_shown.find("://").map(|at| at + 3 + host.len()) else {
        return false;
    };
    // Past this slash the regex names a path.
    let root_end = url_shown.len() - url.path().len() + 1;
    let one_way = reads_one_way(url.path());
    let fits = |url_shown: &str| {
        let with_method = format!("{method} {url_shown}");
        let offset = with_method.len() - url_shown.len();
        [(with_method.as_str(), offset), (url_shown, 0)]
            .iter()
            .any(|&(text, offset)| {
                regex.find(text).is_some_and(|found| {
                    let end = found.end();
                    found.start() == 0
                        && end >= offset + host_end
                        && (one_way || end <= offset + root_end)
                        && (end == text.len()
                            || text[..end].ends_with('/')
                            || text[end..].starts_with(['/', '?']))
                })
            })
    };
    fits(&url_shown) && fits(&unescaped(&url_shown))
}

/// `url` without the escapes a URL has no need of, and with `\` as the `/` it is to some
/// servers. What `Url` itself escapes stays, so that a rule written with it still fits.
fn unescaped(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    let mut rest = url;
    while let Some((before, after)) = rest.split_once('%') {
        out.push_str(before);
        let byte = after
            .get(..2)
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .filter(|b| b.is_ascii_graphic() && !b"\"#%<>?^`{}".contains(b));
        rest = if let Some(byte) = byte {
            out.push(if byte == b'\\' { '/' } else { char::from(byte) });
            &after[2..]
        } else {
            out.push('%');
            after
        };
    }
    out.push_str(rest);
    out
}

/// What a refusal adds when an allow rule names `tool` and nothing about the request: such a
/// rule does not let it change data.
#[must_use]
pub fn tool_rule_note(tool: &str, rules: &[ApprovalRule]) -> &'static str {
    if evaluate_tool_call_rules(tool, "", rules)
        .is_some_and(|m| m.action == ApprovalRuleAction::Allow)
    {
        " An allow rule names only the tool, and that does not let it change data: name the \
         method and URL in the rule, for example `POST https://host/path`."
    } else {
        ""
    }
}

/// What judges the sends of one agent tool: the workspace's approval rules and the grants.
#[derive(Debug, Clone, Default)]
pub(crate) struct AgentGate {
    tool: String,
    rules: Arc<[ApprovalRule]>,
    grants: AgentGrants,
}

/// A URL as a refusal quotes it: no user, query or fragment, where a secret can sit.
fn shown(url: &url::Url) -> String {
    let mut url = url.clone();
    url.set_query(None);
    url.set_fragment(None);
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.into()
}

impl ScopePolicy {
    /// This policy for the sends of the agent tool `tool`: `rules` can forbid one, and only
    /// `grants` (and [`Self::agent_allow`]) let one change data.
    #[must_use]
    pub fn with_agent_gate(
        &self,
        tool: &str,
        rules: Arc<[ApprovalRule]>,
        grants: AgentGrants,
    ) -> Self {
        let mut policy = self.clone();
        policy.agent = Some(Arc::new(AgentGate {
            tool: tool.to_string(),
            rules,
            grants,
        }));
        policy
    }

    /// Allow `effect` on the host and port of `url`, as a person's yes to one call does.
    pub fn agent_allow(&mut self, effect: Effect, url: &str) {
        let Some(gate) = self.agent.as_mut() else {
            return;
        };
        let Ok(parsed) = url::Url::parse(url) else {
            return;
        };
        let (Some(host), Some(port)) = (parsed.host_str(), parsed.port_or_known_default()) else {
            return;
        };
        let key = format!("{}|{port}", host_key(host));
        let grants = &mut Arc::make_mut(gate).grants;
        match effect {
            Effect::Read => {}
            Effect::Write => grants.write.push(key),
            Effect::Destroy => grants.destroy.push(key),
        }
    }

    /// Whether this agent policy allows `effect` on `url`'s host. A read needs no grant.
    #[must_use]
    pub fn agent_granted(&self, effect: Effect, url: &str) -> bool {
        self.agent.as_ref().is_none_or(|gate| {
            url::Url::parse(url).is_ok_and(|url| gate.grants.covers(effect, &url))
        })
    }

    /// Whether this request may leave: always for a person's policy; for an agent's, no deny
    /// rule matches it, and a write or deletion has its grant. `Err` says why not and how a
    /// person can allow it.
    pub fn check_agent_send<'a>(
        &self,
        method: &str,
        url: &str,
        headers: impl IntoIterator<Item = (&'a str, &'a str)>,
        body: &[u8],
    ) -> Result<(), String> {
        self.check_filled_agent_send(method, url, url, headers, body)
    }

    /// [`Self::check_agent_send`] for a request whose secrets are filled in: `filled_url`,
    /// `headers` and `body` are what is sent and judged, `url` is what a refusal quotes.
    pub fn check_filled_agent_send<'a>(
        &self,
        method: &str,
        url: &str,
        filled_url: &str,
        headers: impl IntoIterator<Item = (&'a str, &'a str)>,
        body: &[u8],
    ) -> Result<(), String> {
        let Some(gate) = &self.agent else {
            return Ok(());
        };
        let method = method.trim().to_ascii_uppercase();
        let sent_url = url::Url::parse(filled_url).map_or_else(|_| filled_url.into(), String::from);
        for url in [url, filled_url, &sent_url] {
            let subject = format!("{method} {url}");
            if let Some(m) = evaluate_tool_call_rules(&gate.tool, &subject, &gate.rules)
                && m.action == ApprovalRuleAction::Deny
            {
                return Err(format!("refused: {}. Nothing was sent.", m.reason));
            }
        }
        let headers: Vec<(&str, &str)> = headers.into_iter().collect();
        let effect = request_effect(&method, filled_url, headers.iter().copied(), body);
        if effect == Effect::Read {
            return Ok(());
        }
        let parsed = url::Url::parse(url)
            .map_err(|e| format!("refused: the URL cannot be read ({e}). Nothing was sent."))?;
        let request = format!("{method} {}", shown(&parsed));
        if self.passive_only_lock() {
            return Err(format!(
                "refused: {request} changes data and the passive-only lock is on. Nothing was sent."
            ));
        }
        if gate.grants.covers(effect, &parsed) {
            return Ok(());
        }
        let host = parsed.host_str().unwrap_or_default();
        let at = parsed
            .port()
            .map_or_else(|| host.to_string(), |port| format!("{host}:{port}"));
        let note = tool_rule_note(&gate.tool, &gate.rules);
        let what = request_doubt(headers, body).map_or_else(
            || "deletes data".to_string(),
            |doubt| format!("may delete data ({doubt})"),
        );
        Err(match effect {
            Effect::Destroy => format!(
                "refused: {request} {what} and nothing allows that. Nothing was sent. A \
                 person can allow it: run with `--allow-destroy {at}`, or approve this call where \
                 the agent asks. A write grant or an allow rule does not cover a deletion. Do not \
                 try it another way.{note}"
            ),
            Effect::Read | Effect::Write => format!(
                "refused: {request} can change data and nothing allows that. Nothing was sent. A \
                 person can allow it: run with `--allow-write {at}`, approve this call where the \
                 agent asks, or save an allow rule. Do not try it another way.{note}"
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval_rules::ApprovalMatchKind;

    fn effect(method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> Effect {
        request_effect(method, url, headers.iter().copied(), body.as_bytes())
    }

    #[test]
    fn a_deletion_is_seen_through_every_way_of_saying_it() {
        let url = "http://a.test/x";
        assert_eq!(effect("delete", url, &[], ""), Effect::Destroy);
        for header in [
            "X-HTTP-Method-Override",
            "x_http_method",
            "X-Method-Override",
        ] {
            assert_eq!(
                effect("GET", url, &[(header, "delete")], ""),
                Effect::Destroy,
                "{header}"
            );
        }
        for url in [
            "http://a.test/x?_method=DELETE",
            "http://a.test/x?%5Fmethod=DEL%45TE",
        ] {
            assert_eq!(effect("GET", url, &[], ""), Effect::Destroy, "{url}");
        }
        for body in [
            "a=1&_method=DELETE",
            r#"{"_method":"delete"}"#,
            "--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--b--",
        ] {
            assert_eq!(effect("POST", url, &[], body), Effect::Destroy, "{body}");
        }
        // An override never makes a deletion harmless.
        assert_eq!(
            effect("DELETE", url, &[("X-HTTP-Method-Override", "GET")], ""),
            Effect::Destroy
        );
    }

    #[test]
    fn a_field_behind_a_semicolon_in_the_query_is_seen() {
        for query in [
            "a=1;_method=DELETE",
            "a=1&b=2;%5Fmethod=PUT",
            "a=1;query=mutation%7BdeleteX%7D",
            "a=1;operations=%7B%22query%22:%22mutation%7BdeleteX%7D%22%7D",
        ] {
            let url = format!("http://a.test/x?{query}");
            assert_ne!(effect("GET", &url, &[], ""), Effect::Read, "{query}");
            let form = [("content-type", "application/x-www-form-urlencoded")];
            let sent = effect("POST", "http://a.test/x", &form, query);
            assert_eq!(sent, Effect::Destroy, "{query}");
        }
        for query in [
            "",
            "a=1&b=2",
            "a=1;b=caf%E9",
            "q=x;y&query=%7Ba%7D",
            "a=%zz",
        ] {
            let url = format!("http://a.test/x?{query}");
            assert_eq!(effect("GET", &url, &[], ""), Effect::Read, "{query}");
        }
    }

    #[test]
    fn a_body_that_cannot_be_read_strictly_is_asked_for_as_a_deletion() {
        let url = "http://a.test/x";
        let json = [("content-type", "application/json")];
        let multipart = [("content-type", "multipart/form-data; boundary=b")];
        let part = |head: &str, value: &str| format!("--b\r\n{head}\r\n\r\n{value}\r\n--b--\r\n");
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        for (headers, body) in [
            (&json[..], r#"{"_method":"DELETE","x":1e400}"#.to_string()),
            (&json[..], r#"{"query":"mutation{deleteUser(id:1){id}}","x":1e400}"#.to_string()),
            (&[], r#"{"_method":"DELETE","x":1e400}"#.to_string()),
            (&json[..], "\u{feff}{\"a\":1}".to_string()),
            (&json[..], deep),
            (&json[..], r#"{"a":"\ud800"}"#.to_string()),
            (&json[..], r#"{"a":1,"a":2}"#.to_string()),
            (&json[..], "{a:1}".to_string()),
            (&json[..], r#"[{"query":"mutation{deleteUser(id:1){id}}"},1]"#.to_string()),
            (&json[..], r#"{"_method":"DELETE","x":{"$serde_json::private::RawValue":"zz"}}"#.to_string()),
            (&json[..], r#"{"Query":"mutation{deleteUser(id:1){id}}"}"#.to_string()),
            (&[("content-type", "application/x-ndjson")], "{\"query\":\"mutation{deleteX}\"}\n{}".to_string()),
            (&multipart[..], part("Content-Disposition: form-data; name=\"operations\"", "{\r\n\"query\":\"mutation{deleteUser(id:1){id}}\"\r\n}")),
            (&[("content-type", "multipart/form-data; a=\"; boundary=BBB\"; boundary=b")], part("Content-Disposition: form-data; name=\"a\"", "1")),
            (&[("content-type", "multipart/form-data; xboundary=BBB; boundary=b")], part("Content-Disposition: form-data; name=\"a\"", "1")),
            (&multipart[..], format!("--c\r\n{}", part("Content-Disposition: form-data; name=\"a\"", "1"))),
            (&multipart[..], part("Content-Disposition: form-data; name=\"a\"", "--c\r\nmore")),
            (&[("content-type", "image/png")], "{\"_method\":\"DELETE\"}".to_string()),
            (&json[..], r#"{"query":["mutation{deleteUser(id:1){id}}"]}"#.to_string()),
            (&[("content-type", "application/x-www-form-urlencoded")], "a=1;%5Fmethod=DELETE".to_string()),
            (&[("content-type", "application/x-www-form-urlencoded")], "a=1;query=mutation%7BdeleteX%7D".to_string()),
            (&[("content-type", "application/x-www-form-urlencoded, x")], "%5Fmethod=DELETE&a=1".to_string()),
            (&[("content-type", "multipart/form-data boundary=c; boundary=b")], part("Content-Disposition: form-data; name=\"a\"", "1")),
            // Bare line feeds, and a later part that would be read instead.
            (&multipart[..], "--b\r\nContent-Disposition: form-data; name=\"_method\"\n\nDELETE\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nGET\r\n--b--".to_string()),
            (&multipart[..], part("Content-Disposition: form-data; name*=UTF-8''%5Fmethod", "DELETE")),
            (&multipart[..], part("Content-Disposition: form-data; name=\"%5Fmethod\"", "DELETE")),
            (&multipart[..], part("Content-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: base64", "eA==")),
            (&multipart[..], "not multipart".to_string()),
            (&[("content-type", "application/x-www-form-urlencoded")], "a=%zz".to_string()),
            (&[("content-type", "application/x-www-form-urlencoded")], "_method=PUT&_method=GET".to_string()),
            (&[("content-type", "application/x-www-form-urlencoded")], "_METHOD=PUT".to_string()),
            (&[("content-type", "application/x-www-form-urlencoded")], ".method=PUT".to_string()),
            (&[("content-type", "application/x-www-form-urlencoded")], "a=1;_method=delete".to_string()),
            (&[("content-type", "application/json; charset=utf-7")], "{}".to_string()),
            (&[("content-encoding", "gzip")], "abc".to_string()),
            (&[("content-type", "application/graphql")], "query{a(s:\"".to_string()),
            (&[("content-type", "application/graphql")], "# x\nmutation{deleteUser(id:1){id}}".to_string()),
            (&[("content-type", "application/graphql")], ",mutation{deleteUser(id:1){id}}".to_string()),
            (&[("content-type", "application/graphql")], "fragment F on User{id} mutation{deleteUser(id:1){...F}}".to_string()),
            (&[], "# x\nmutation{deleteUser(id:1){id}}".to_string()),
            (&[("content-type", "text/plain")], "fragment F on User{id} mutation{deleteUser(id:1){...F}}".to_string()),
            (&[("content-type", "text/xml")], "<a>_method</a>".to_string()),
        ] {
            assert_eq!(effect("POST", url, headers, &body), Effect::Destroy, "{body}");
        }
    }

    /// A repeatable source of choices.
    struct Choices(u64);

    impl Choices {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }

        fn of<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[self.below(items.len())]
        }

        fn case(&mut self, word: &str) -> String {
            word.chars()
                .map(|c| {
                    if self.below(3) == 0 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect()
        }

        /// A GraphQL document that deletes.
        fn mutation(&mut self) -> String {
            let verb = self.of(&["delete", "remove", "destroy"]);
            let field = format!("{}User", self.case(verb));
            let document = match self.below(7) {
                0 => format!("mutation{{{field}(id:1){{id}}}}"),
                1 => format!("mutation Named($i: ID!) {{ gone: {field}(id: $i) {{ id }} }}"),
                2 => format!("mutation {{ ... on Mutation {{ {field} }} }}"),
                3 => format!("mutation {{ ...F }} fragment F on Mutation {{ {field} }}"),
                4 => format!("query Q {{ a }} mutation M {{ {field} }}"),
                5 => format!("fragment F on User {{ id }} mutation {{ {field} {{ ...F }} }}"),
                _ => format!("mutation @live {{ first {{ id }} {field}(why: \"}} query\") }}"),
            };
            let before = self.of(&["", " ", "\n", ",", "# note\n", "\r\n\t"]);
            format!("{before}{document}")
        }

        /// A field that says "delete": its name and value.
        fn deletion(&mut self) -> (String, String) {
            if self.below(2) == 0 {
                let name = self.of(&[
                    "_method",
                    "_httpmethod",
                    "x-http-method-override",
                    ".method",
                    "[_method]",
                ]);
                (self.case(name), self.case("delete"))
            } else {
                let name = self.of(&["query", "mutation"]);
                (self.case(name), self.mutation())
            }
        }

        fn space(&mut self, lines: bool) -> &'static str {
            if lines {
                self.of(&["", "", " ", "\n", "\r\n", "\t"])
            } else {
                self.of(&["", "", " ", "\t"])
            }
        }

        fn string(&mut self, text: &str) -> String {
            let mut out = String::from("\"");
            for c in text.chars() {
                if c.is_ascii_alphanumeric() && self.below(12) == 0 {
                    out.push_str(&format!("\\u{:04x}", u32::from(c)));
                } else {
                    let quoted = serde_json::Value::from(c.to_string()).to_string();
                    out.push_str(&quoted[1..quoted.len() - 1]);
                }
            }
            out.push('"');
            out
        }

        /// An object or array of `members`, spaced at random.
        fn group(&mut self, open: char, members: &[String], close: char, lines: bool) -> String {
            let mut out = String::from(open);
            for (i, member) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(self.space(lines));
                out.push_str(member);
                out.push_str(self.space(lines));
            }
            out.push(close);
            out
        }

        fn junk(&mut self) -> String {
            self.of(&[
                "1",
                "null",
                "true",
                "\"delete\"",
                "[]",
                "{}",
                "{\"a\":\"b\"}",
            ])
            .to_string()
        }

        /// JSON holding a deletion at some depth, among siblings and in batches.
        fn json(&mut self, lines: bool) -> String {
            let (name, value) = self.deletion();
            let value_in_list = self.below(4) == 0;
            let value = if value_in_list {
                let value = self.string(&value);
                self.group('[', &[value], ']', lines)
            } else {
                self.string(&value)
            };
            let member = format!("{}{}:{value}", self.string(&name), self.space(lines));
            let mut held = self.group('{', &[member], '}', lines);
            for depth in 0..self.below(5) {
                let mut members = vec![held];
                for _ in 0..self.below(3) {
                    let junk = self.junk();
                    let at = self.below(members.len() + 1);
                    members.insert(at, junk);
                }
                held = if self.below(2) == 0 {
                    self.group('[', &members, ']', lines)
                } else {
                    let members: Vec<String> = members
                        .iter()
                        .enumerate()
                        .map(|(i, member)| format!("\"k{depth}_{i}\":{member}"))
                        .collect();
                    self.group('{', &members, '}', lines)
                };
            }
            held
        }
    }

    /// Whether a form or a part may name a field so without any doubt about it.
    fn plainly_named(name: &str) -> bool {
        !is_override_field(name) || OVERRIDE_FIELDS.contains(&name)
    }

    fn encoded(text: &str) -> String {
        url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
    }

    #[test]
    fn a_deletion_stays_one_in_every_container() {
        let mut choices = Choices(0x5eed_1234_abcd_0001);
        let part = |name: &str, value: &str| {
            format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
        };
        for turn in 0..4000 {
            let c = &mut choices;
            let mut url = "http://a.test/x".to_string();
            let mut headers: Vec<(&str, String)> = Vec::new();
            // Whether the body is one Penta can read, and so has no doubt about.
            let mut certain = true;
            let body = match c.below(7) {
                0 => {
                    let kind = c.of(&[
                        "application/json",
                        "",
                        "text/plain",
                        "application/vnd.api+json",
                        "application/graphql",
                        "image/png",
                    ]);
                    if !kind.is_empty() {
                        let param = c.of(&["", "", "; charset=utf-8", "; charset=utf-7"]);
                        let junk = c.of(&["", "", "", " x", ", text/plain"]);
                        certain = param != "; charset=utf-7" && junk.is_empty();
                        headers.push(("Content-Type", format!("{kind}{junk}{param}")));
                    }
                    format!("{}{}{}", c.space(true), c.json(true), c.space(true))
                }
                1 => {
                    headers.push(("content-type", "application/x-ndjson".to_string()));
                    let mut lines = vec![c.json(false)];
                    for _ in 0..c.below(3) {
                        let at = c.below(lines.len() + 1);
                        lines.insert(at, "{\"index\":{}}".to_string());
                    }
                    lines.join("\n")
                }
                2 => {
                    let plain = [
                        "multipart/form-data; boundary=b",
                        "multipart/form-data; boundary=\"b\"",
                        "multipart/form-data; charset=utf-8; boundary=b",
                        "Multipart/Form-Data;boundary=b;",
                    ];
                    let odd = [
                        "multipart/form-data; boundary=b; boundary=c",
                        "multipart/form-data; xboundary=c; boundary=b",
                        "multipart/form-data; a=\"; boundary=c\"; boundary=b",
                        "multipart/form-data boundary=c; boundary=b",
                        "multipart/form-data, x; boundary=b",
                    ];
                    certain = c.below(4) != 0;
                    let kind = if certain { c.of(&plain) } else { c.of(&odd) };
                    headers.push(("content-type", kind.to_string()));
                    let deleting = match c.below(3) {
                        0 => {
                            let name = c.case("operations");
                            part(&name, &c.json(true))
                        }
                        1 => {
                            let (name, value) = c.deletion();
                            certain &= plainly_named(&name);
                            part(&name, &value)
                        }
                        _ => {
                            let media = c.of(&["application/json", "application/ld+json"]);
                            let file = c.of(&["", "; filename=\"a.json\""]);
                            format!(
                                "--b\r\nContent-Disposition: form-data; name=\"data\"{file}\r\n\
                                 Content-Type: {media}\r\n\r\n{}\r\n",
                                c.json(true)
                            )
                        }
                    };
                    let mut parts = vec![deleting];
                    for i in 0..c.below(3) {
                        let at = c.below(parts.len() + 1);
                        let other = if c.below(2) == 0 {
                            part(&format!("n{i}"), "v")
                        } else {
                            let media = c.of(&["image/png", "application/octet-stream"]);
                            format!(
                                "--b\r\nContent-Disposition: form-data; name=\"f{i}\"; \
                                 filename=\"a.bin\"\r\nContent-Type: {media}\r\n\r\n\
                                 \u{1}\r\n--x\r\n"
                            )
                        };
                        parts.insert(at, other);
                    }
                    format!("{}--b--{}", parts.concat(), c.space(true))
                }
                3 => {
                    let junk = c.of(&["", "", "", ", x", " x"]);
                    headers.push((
                        "content-type",
                        format!("application/x-www-form-urlencoded{junk}"),
                    ));
                    certain = junk.is_empty();
                    let (name, value) = c.deletion();
                    let pair = format!("{}={}", encoded(&name), encoded(&value));
                    let form = c.below(3);
                    certain &= form == 2 || plainly_named(&name);
                    match form {
                        0 => pair,
                        1 => format!("tag=a&{pair}&tag=b"),
                        _ => {
                            let name = c.case("operations");
                            format!("{name}={}", encoded(&c.json(true)))
                        }
                    }
                }
                4 => {
                    let (name, value) = c.deletion();
                    url = format!("{url}?a=1&{}={}", encoded(&name), encoded(&value));
                    String::new()
                }
                5 => {
                    let name = c.of(&[
                        "X-HTTP-Method-Override",
                        "x_http_method",
                        "X-Method-Override",
                    ]);
                    headers.push((name, c.case("delete")));
                    String::new()
                }
                _ => {
                    headers.push(("content-type", "application/graphql".to_string()));
                    c.mutation()
                }
            };
            let sent = || headers.iter().map(|(n, v)| (*n, v.as_str()));
            let got = request_effect("POST", &url, sent(), body.as_bytes());
            assert_eq!(
                got,
                Effect::Destroy,
                "turn {turn}: {url} {headers:?} {body:?}"
            );
            if certain {
                let doubt = request_doubt(sent(), body.as_bytes());
                assert_eq!(doubt, None, "turn {turn}: {headers:?} {body:?}");
            }
        }
    }

    #[test]
    fn ordinary_logins_uploads_and_calls_stay_writes() {
        let url = "http://a.test/x";
        let form = [("content-type", "application/x-www-form-urlencoded")];
        let multipart = [("content-type", "multipart/form-data; boundary=b")];
        let upload = "--b\r\nContent-Disposition: form-data; name=\"files\"; filename=\"a;b.txt\"\r\nContent-Type: text/plain\r\n\r\nline one\nline two\r\n--b\r\nContent-Disposition: form-data; name=\"files\"; filename=\"b.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\0\u{1}\r\n--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nHoliday\r\n--b--\r\n";
        for (headers, body) in [
            (&form[..], "username=admin&password=p%40ss+word&remember=on"),
            (&form[..], "ids%5B%5D=1&ids%5B%5D=2&user%5Bname%5D=Ann"),
            (&form[..], "tag=a&tag=b"),
            (&form[..], "_method=PUT&tag=a&Tag=b"),
            (&[], "username=admin&password=hunter2"),
            (
                &[("content-type", "application/json")],
                r#"{"user":"admin","password":"p","n":12345678901234567890}"#,
            ),
            (
                &[("content-type", "application/json; charset=UTF-8")],
                r#"[{"op":"add","path":"/a","value":null}]"#,
            ),
            (
                &[("content-type", "application/x-ndjson")],
                "{\"a\":1}\n{\"a\":2}\n",
            ),
            (
                &[("content-type", "application/json")],
                r#"{"query":"mutation{createUser(name:\"delete\"){id}}"}"#,
            ),
            (
                &[("content-type", "application/graphql")],
                "mutation { createUser { id } }",
            ),
            (
                &[("content-type", "application/graphql")],
                "{ users { id delete } }",
            ),
            (&multipart[..], upload),
            (&[("content-type", "image/png")], "PNG mutation _method"),
            (
                &[("content-type", "application/octet-stream")],
                "\u{1}\u{2}\u{3}",
            ),
            (
                &[("content-type", "text/plain")],
                "hello there, how are you",
            ),
            (
                &[("content-type", "application/xml")],
                "<order><id>1</id></order>",
            ),
        ] {
            assert_eq!(effect("POST", url, headers, body), Effect::Write, "{body}");
        }
    }

    #[test]
    fn an_allow_rule_fits_from_the_start_of_the_request() {
        let rule = |kind, pattern: &str| ApprovalRule {
            id: "r".to_string(),
            name: "r".to_string(),
            enabled: true,
            match_kind: kind,
            pattern: pattern.to_string(),
            action: ApprovalRuleAction::Allow,
        };
        let text = |p| rule(ApprovalMatchKind::String, p);
        let regex = |p| rule(ApprovalMatchKind::Regex, p);
        let grants = |rule: ApprovalRule, url| rule_grants_write("POST", url, &[rule]);
        for rule in [
            text("POST http://api.test/users"),
            text("http://api.test"),
            text("api.test"),
            text("api.test/users"),
            regex("^POST http://api\\.test/users"),
            regex("http://api\\.test/"),
        ] {
            assert!(
                grants(rule.clone(), "http://api.test/users/1?q=2"),
                "{}",
                rule.pattern
            );
            for elsewhere in [
                "http://api.test.evil.test/users",
                "http://other.test/x/http://api.test/users",
                "http://other.test/api.test/users",
                "http://evilapi.test/users",
            ] {
                assert!(
                    !grants(rule.clone(), elsewhere),
                    "{} on {elsewhere}",
                    rule.pattern
                );
            }
        }
        for rule in [
            text("POST http://api.test/users"),
            text("api.test:8080"),
            text("https://api.test"),
            text("GET http://api.test"),
            text("send_http"),
            regex("http"),
            regex("api"),
            regex("http://api\\.test/user"),
        ] {
            assert!(
                !grants(rule.clone(), "http://api.test/usersecret"),
                "{}",
                rule.pattern
            );
        }
    }

    #[test]
    fn an_allow_rule_for_a_path_does_not_fit_one_that_leaves_it() {
        let grants = |match_kind, pattern: &str, url: &str| {
            let rule = ApprovalRule {
                id: "r".to_string(),
                name: "r".to_string(),
                enabled: true,
                match_kind,
                pattern: pattern.to_string(),
                action: ApprovalRuleAction::Allow,
            };
            rule_grants_write("POST", url, &[rule])
        };
        let path_rules = [
            (ApprovalMatchKind::String, "POST http://api.test/users/"),
            (ApprovalMatchKind::String, "api.test/users"),
            (ApprovalMatchKind::Regex, "^POST http://api\\.test/users/"),
        ];
        for (kind, pattern) in path_rules {
            for path in [
                "/users/..%2fadmin",
                "/users/%2e%2e%2Fadmin",
                "/users/x%2f..%2f..%2fadmin",
                "/users/..%5cadmin",
                "/users/..;/admin",
                "/users/%252e%252e/admin",
            ] {
                let url = format!("http://api.test{path}");
                assert!(!grants(kind, pattern, &url), "{pattern} on {path}");
            }
            for path in [
                "/users/1",
                "/users/a%20b;v=1",
                "/users/a%2Fb",
                "/users/a..b",
            ] {
                let url = format!("http://api.test{path}");
                assert!(grants(kind, pattern, &url), "{pattern} on {path}");
            }
        }
        // A rule for the whole host covers whatever the path turns out to be.
        let climbs = "http://api.test/users/..%2fadmin";
        assert!(grants(ApprovalMatchKind::String, "api.test", climbs));
        assert!(grants(
            ApprovalMatchKind::String,
            "http://api.test/",
            climbs
        ));
        assert!(grants(
            ApprovalMatchKind::Regex,
            "http://api\\.test",
            climbs
        ));
        // One for a single segment does not cover what is below it.
        let segment = "^POST http://api\\.test/users/[^/]+$";
        let no_dot = "^POST http://api\\.test/users/[^/.]+$";
        for (pattern, path, fits) in [
            (segment, "a%20b", true),
            (segment, "caf%C3%A9", true),
            (segment, "1%2Fkeys", false),
            (segment, "1%5ckeys", false),
            (no_dot, "x%41", true),
            (no_dot, "x%2Ephp", false),
            ("^POST http://api\\.test/users/[^/|]+$", "x%7Cy", false),
        ] {
            let url = format!("http://api.test/users/{path}");
            assert_eq!(
                grants(ApprovalMatchKind::Regex, pattern, &url),
                fits,
                "{url}"
            );
        }
        // A host whose name is part of the scheme is still named in full.
        assert!(!grants(ApprovalMatchKind::Regex, "http:", "http://p/x"));
        assert!(grants(ApprovalMatchKind::Regex, "http://p/", "http://p/x"));
    }

    #[test]
    fn unknown_methods_and_graphql_mutations_are_writes() {
        let url = "http://a.test/graphql";
        for method in ["POST", "PUT", "PATCH", "PROPFIND", "PURGE"] {
            assert_eq!(effect(method, url, &[], ""), Effect::Write, "{method}");
        }
        for query in [
            "mutation{ban(id:1)}",
            "%23c%0Amutation%20M{ban}",
            "query Q{a} mutation M{ban}",
        ] {
            let url = format!("{url}?query={query}");
            assert_eq!(effect("GET", &url, &[], ""), Effect::Write, "{query}");
        }
        for query in [
            "{mutation}",
            "query{a(s:\"mutation\")}",
            "%23mutation%0A{a}",
        ] {
            let url = format!("{url}?query={query}");
            assert_eq!(effect("GET", &url, &[], ""), Effect::Read, "{query}");
        }
    }

    #[test]
    fn a_deletion_is_not_hidden_by_how_a_name_is_written() {
        let url = "http://a.test/x";
        let part = |head: &str| format!("--b\r\n{head}\r\n\r\nDELETE\r\n--b--");
        for body in [
            part("Content-Disposition: form-data; NAME=\"_method\""),
            part("Content-Disposition: form-data; name =_METHOD"),
            ".method=DELETE".to_string(),
            "+method=DELETE".to_string(),
            "%5Bmethod=delete".to_string(),
            "%5B_method%5D=delete".to_string(),
            r#"{"_method":"DELETE","_method":"GET"}"#.to_string(),
            r#"{" Method":["delete"]}"#.to_string(),
        ] {
            assert_eq!(effect("POST", url, &[], &body), Effect::Destroy, "{body}");
        }
        assert_eq!(effect("POST", url, &[], "method=DELETE"), Effect::Write);
        // A path is not read for what it does: a POST to it stays a write.
        assert_eq!(
            effect("POST", "http://a.test/x/delete", &[], ""),
            Effect::Write
        );
    }

    #[test]
    fn a_graphql_mutation_that_deletes_is_a_deletion() {
        let url = "http://a.test/graphql";
        let posted = |document: &str| {
            let body = serde_json::json!({ "query": document }).to_string();
            effect("POST", url, &[], &body)
        };
        for document in [
            "mutation{deleteUser(id:1){id}}",
            "mutation M($i: ID!) @d { a: RemoveUser(id:$i) }",
            "mutation{ok{id} destroy_all}",
            "mutation{... on Mutation{deleteUser}}",
            "mutation{...F} fragment F on Mutation{deleteUser}",
        ] {
            assert_eq!(posted(document), Effect::Destroy, "{document}");
        }
        for document in [
            "mutation{createUser(name:\"delete\"){deletedAt removed}}",
            "mutation{ban{...F}} fragment F on User{id}",
        ] {
            assert_eq!(posted(document), Effect::Write, "{document}");
        }
        for query in [
            // A block string once swallowed the mutation after it.
            r#"query A{f(s:""" " """)} mutation B{ban}"#,
            r#"query A{f(s:"never ends)} mutation B{ban}"#,
        ] {
            let url = url::Url::parse_with_params(url, [("query", query)]);
            let url = url.map(String::from).unwrap_or_default();
            assert_eq!(effect("GET", &url, &[], ""), Effect::Write, "{query}");
        }
    }

    #[test]
    fn an_allow_rule_grants_a_write_by_the_request_alone() {
        let rule = |pattern: &str| ApprovalRule {
            id: "r".to_string(),
            name: "r".to_string(),
            enabled: true,
            match_kind: ApprovalMatchKind::String,
            pattern: pattern.to_string(),
            action: ApprovalRuleAction::Allow,
        };
        let rules = [rule("api.test/health")];
        assert!(rule_grants_write("post", "https://api.test/health", &rules));
        assert!(!rule_grants_write(
            "POST",
            "https://api.test/admin?x=api.test/health",
            &rules
        ));
        assert!(!rule_grants_write(
            "POST",
            "https://u:api.test%2Fhealth@c.test/",
            &rules
        ));
        assert!(!rule_grants_write(
            "POST",
            "https://api.test/x",
            &[rule("send_http")]
        ));
    }

    #[test]
    fn a_grant_covers_its_host_and_effect_only() -> Result<(), String> {
        let scope = ScopePolicy::new(
            vec!["a.test".into(), "b.test".into()],
            vec!["b.test".into()],
            false,
        );
        let grants = AgentGrants::new(&["A.test".into()], &[], &scope)?;
        let gated = scope.with_agent_gate("t", Arc::from([]), grants);
        let send = |method: &str, url: &str| gated.check_agent_send(method, url, [], b"");
        assert!(send("POST", "https://a.test:8443/x").is_ok());
        assert!(send("DELETE", "https://a.test/x").is_err());
        assert!(send("POST", "https://c.test/x").is_err());
        assert!(AgentGrants::new(&["b.test".into()], &[], &scope).is_err());
        assert!(AgentGrants::new(&[], &["c.test".into()], &scope).is_err());
        // A person's own policy is not judged.
        assert!(
            scope
                .check_agent_send("DELETE", "https://a.test/x", [], b"")
                .is_ok()
        );
        Ok(())
    }
}
