//! HTTPQL: the History filter language, a boolean expression over exchange fields, e.g.
//! `method == "POST" and status >= 400 and not resp.body matches /stack trace/i`.
//!
//! Grammar:
//! ```text
//! expr  := or
//! or    := and (("or" | "||") and)*
//! and   := unary (("and" | "&&") unary)*
//! unary := ("not" | "!") unary | "(" expr ")" | field op value | field:value | field | text
//! op    := = ~ == != < <= > >= contains startswith endswith matches
//! caido := field "." (eq|ne|cont|ncont|like|nlike|regex|nregex|gt|gte|lt|lte) ":" value
//! value := "string" | 'string' | bare-word | number | true | false | /regex/flags
//! ```
//! `=`, `~` and `field:value` mean "contains" for text and "equals" for numbers and booleans;
//! `==`/`!=` compare whole values. A regex literal follows `matches`, `==` or `!=`. A bare
//! field is true when it is non-empty (text), non-zero (number) or true; a bare word that is not
//! a field, and a quoted string, searches the request and response (and the note and tags).
//! String comparisons are case-insensitive. Caido's `req.method.eq:"GET"` form is read too
//! (`req.raw` and `resp.raw` are the whole messages; `like` takes `%` and `_`).
//! A body that could not be read whole answers only what its readable part proves; an exchange
//! the expression cannot be decided for is left out.
//!
//! Fields with several values (`req.header.<name>`, `resp.header_name`, `resp.cookie.<name>`,
//! `req.param.<name>`, `req.param_value`, `resp.json.<path>`, `resp.cookie_without`) hold when
//! any value satisfies the condition; `!=` and `not` hold when none does.

use std::ops::ControlFlow;

use regex::{Regex, RegexBuilder};

use super::traffic_values::{
    CompiledRule, Each, Message, ValueRule, ValueSide, cookies, cookies_without, params_of,
};
use crate::HeaderList;

const MAX_EXPRESSION_BYTES: usize = 4096;
const MAX_REGEX_BYTES: usize = 1 << 20;
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Field {
    Id,
    Method,
    Host,
    Path,
    Url,
    Query,
    Tls,
    Status,
    Length,
    Mime,
    Title,
    Ext,
    Tool,
    Duration,
    Params,
    Color,
    Note,
    Bookmarked,
    HasNote,
    Tags,
    ReqHeaders,
    RespHeaders,
    ReqBody,
    RespBody,
    Req,
    Resp,
    Account,
    InScope,
    /// Several values of the exchange, as [`Picker`] number `.0` of the expression reads them.
    Values(u16),
}

/// What a field with several values reads.
#[derive(Debug, Clone)]
enum Picker {
    Rule(CompiledRule),
    HeaderNames(ValueSide),
    HeaderValues(ValueSide),
    CookieNames(ValueSide),
    ParamNames,
    ParamValues,
    CookieWithout,
}

impl Picker {
    /// `None` when `name` is not such a field; `Err` when its rule does not read.
    fn parse(name: &str) -> Option<Result<Self, String>> {
        let (side, rest) = name.split_once('.')?;
        let side = match side.to_ascii_lowercase().as_str() {
            "req" => ValueSide::Request,
            "resp" => ValueSide::Response,
            _ => return None,
        };
        let request = side == ValueSide::Request;
        Some(Ok(match rest.to_ascii_lowercase().as_str() {
            "header_name" => Self::HeaderNames(side),
            "header_value" => Self::HeaderValues(side),
            "cookie_name" => Self::CookieNames(side),
            "param_name" if request => Self::ParamNames,
            "param_value" if request => Self::ParamValues,
            "cookie_without" if !request => Self::CookieWithout,
            _ => {
                let (kind, value) = rest.split_once('.')?;
                if value.is_empty()
                    || !["header", "cookie", "param", "json"]
                        .iter()
                        .any(|k| k.eq_ignore_ascii_case(kind))
                {
                    return None;
                }
                return Some(
                    ValueRule::parse(name)
                        .and_then(CompiledRule::new)
                        .map(Self::Rule),
                );
            }
        }))
    }

    /// Whether it reads the request body, or the response body.
    fn bodies(&self) -> (bool, bool) {
        match self {
            Self::ParamNames | Self::ParamValues => (true, false),
            Self::Rule(rule) if rule.needs_body() => (
                rule.rule().side == ValueSide::Request,
                rule.rule().side == ValueSide::Response,
            ),
            _ => (false, false),
        }
    }

    /// Gives `each` the values until it breaks; whether everything that could hold one was
    /// looked at.
    fn visit(&self, view: &ExchangeView<'_>, each: Each<'_>) -> bool {
        let headers = |side| {
            let json = match side {
                ValueSide::Request => view.req_headers_json,
                ValueSide::Response => view.resp_headers_json,
            };
            HeaderList::from_json(json).unwrap_or_default()
        };
        match self {
            Self::Rule(rule) => {
                let side = rule.rule().side;
                let body = match side {
                    ValueSide::Request => view.req_body,
                    ValueSide::Response => view.resp_body,
                };
                let message = Message {
                    side,
                    path: view.path,
                    headers: &headers(side),
                    body: body.as_bytes(),
                };
                return !rule.visit(&message, usize::MAX, each).any();
            }
            Self::HeaderNames(side) => {
                let _ = headers(*side).iter().try_for_each(|(k, _)| each(k));
            }
            Self::HeaderValues(side) => {
                let _ = headers(*side).iter().try_for_each(|(_, v)| each(v));
            }
            Self::CookieNames(side) => {
                let _ = cookies(*side, &headers(*side))
                    .into_iter()
                    .try_for_each(|(name, _)| each(name));
            }
            Self::ParamNames | Self::ParamValues => {
                let names = matches!(self, Self::ParamNames);
                let read = params_of(
                    view.path,
                    &headers(ValueSide::Request),
                    view.req_body.as_bytes(),
                    &mut |name, value| each(if names { name } else { value }),
                );
                return !(read.cut || read.unparsed);
            }
            Self::CookieWithout => {
                let _ = cookies_without(&headers(ValueSide::Response))
                    .into_iter()
                    .try_for_each(each);
            }
        }
        true
    }
}

/// Whether `name` names a field.
fn is_field(name: &str) -> bool {
    Field::parse(name).is_some() || Picker::parse(name).is_some()
}

impl Field {
    fn parse(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "id" => Self::Id,
            "method" | "req.method" => Self::Method,
            "host" | "req.host" => Self::Host,
            "path" | "req.path" => Self::Path,
            "url" | "req.url" => Self::Url,
            "tls" | "https" => Self::Tls,
            "status" | "resp.status" | "resp.code" | "code" => Self::Status,
            "length" | "resp.length" | "size" => Self::Length,
            "mime" | "resp.mime" => Self::Mime,
            "title" | "resp.title" => Self::Title,
            "ext" | "extension" => Self::Ext,
            "tool" | "source" => Self::Tool,
            "duration" | "time" => Self::Duration,
            "params" | "has_params" => Self::Params,
            "color" => Self::Color,
            "note" | "comment" => Self::Note,
            "bookmarked" | "bookmark" => Self::Bookmarked,
            "has_note" => Self::HasNote,
            "tag" | "tags" => Self::Tags,
            "req.headers" | "req.header" => Self::ReqHeaders,
            "resp.headers" | "resp.header" => Self::RespHeaders,
            "req.body" => Self::ReqBody,
            "resp.body" => Self::RespBody,
            "req" | "request" | "req.raw" => Self::Req,
            "resp" | "response" | "resp.raw" => Self::Resp,
            "req.query" => Self::Query,
            "req.ext" => Self::Ext,
            "req.tls" => Self::Tls,
            "resp.len" => Self::Length,
            "resp.roundtrip" => Self::Duration,
            "row.id" => Self::Id,
            "account" => Self::Account,
            "in_scope" => Self::InScope,
            _ => return None,
        })
    }

    /// Whether the field reads the request body, or the response body.
    const fn bodies(self) -> (bool, bool) {
        (
            matches!(self, Self::ReqBody | Self::Req),
            matches!(self, Self::RespBody | Self::Resp),
        )
    }

    /// Fields read from the full-text index rather than the exchange row.
    pub(crate) const fn needs_text(self) -> bool {
        matches!(
            self,
            Self::ReqHeaders
                | Self::RespHeaders
                | Self::ReqBody
                | Self::RespBody
                | Self::Req
                | Self::Resp
        )
    }

    const fn numeric(self) -> bool {
        matches!(
            self,
            Self::Id | Self::Status | Self::Length | Self::Duration
        )
    }

    const fn boolean(self) -> bool {
        matches!(
            self,
            Self::Tls | Self::Params | Self::Bookmarked | Self::HasNote | Self::InScope
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// `=`, `~`, `field:value`: contains for text, equals otherwise.
    Like,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    StartsWith,
    EndsWith,
    Matches,
}

#[derive(Debug, Clone)]
enum Value {
    Text(String),
    Number(f64),
    Bool(bool),
    Regex(Regex),
}

#[derive(Debug, Clone)]
enum Node {
    And(Box<Node>, Box<Node>),
    Or(Box<Node>, Box<Node>),
    Not(Box<Node>),
    Truthy(Field),
    Compare(Field, Op, Value),
    /// Bare word or string: lowercase text searched in the exchange, note and tags.
    Text(String),
}

/// Parsed filter expression.
#[derive(Debug, Clone)]
pub struct FilterExpr {
    root: Node,
    pickers: Vec<Picker>,
    needs_text: bool,
    needs_headers: bool,
    uses_scope: bool,
}

/// Field values of one exchange. Text fields are empty when not loaded.
#[derive(Debug, Default)]
pub(crate) struct ExchangeView<'a> {
    pub id: i64,
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub scheme: &'a str,
    pub status: i64,
    pub length: Option<i64>,
    pub mime: &'a str,
    pub title: &'a str,
    pub ext: &'a str,
    pub tool: &'a str,
    pub duration: Option<i64>,
    pub params: bool,
    pub color: &'a str,
    pub note: &'a str,
    pub bookmarked: bool,
    /// Annotation tags as stored (JSON array text).
    pub tags: &'a str,
    pub req_headers: &'a str,
    pub resp_headers: &'a str,
    pub req_body: &'a str,
    pub resp_body: &'a str,
    pub account: &'a str,
    /// Whether the scope allows the URL; read only by `in_scope`.
    pub in_scope: bool,
    /// The headers as stored, for the fields that read one header, cookie or parameter.
    pub req_headers_json: &'a str,
    pub resp_headers_json: &'a str,
    /// The body given is only the readable start of the real one.
    pub req_partial: bool,
    pub resp_partial: bool,
}

enum FieldValue<'a> {
    Text(std::borrow::Cow<'a, str>),
    Number(f64),
    Bool(bool),
}

impl ExchangeView<'_> {
    #[allow(clippy::cast_precision_loss)]
    fn get(&self, field: Field) -> FieldValue<'_> {
        use std::borrow::Cow::{Borrowed, Owned};
        let num = |v: i64| FieldValue::Number(v as f64);
        match field {
            Field::Id => num(self.id),
            Field::Status => num(self.status),
            Field::Length => num(self.length.unwrap_or(0)),
            Field::Duration => num(self.duration.unwrap_or(0)),
            Field::Tls => FieldValue::Bool(self.scheme.eq_ignore_ascii_case("https")),
            Field::Params => FieldValue::Bool(self.params),
            Field::Bookmarked => FieldValue::Bool(self.bookmarked),
            Field::HasNote => FieldValue::Bool(!self.note.trim().is_empty()),
            Field::Tags => FieldValue::Text(Borrowed(self.tags)),
            Field::Method => FieldValue::Text(Borrowed(self.method)),
            Field::Host => FieldValue::Text(Borrowed(self.host)),
            Field::Path => FieldValue::Text(Borrowed(self.path)),
            Field::Query => FieldValue::Text(Borrowed(
                self.path.split_once('?').map_or("", |(_, query)| query),
            )),
            Field::Url => FieldValue::Text(Owned(format!(
                "{}://{}{}",
                self.scheme, self.host, self.path
            ))),
            Field::Mime => FieldValue::Text(Borrowed(self.mime)),
            Field::Title => FieldValue::Text(Borrowed(self.title)),
            Field::Ext => FieldValue::Text(Borrowed(self.ext)),
            Field::Tool => FieldValue::Text(Borrowed(self.tool)),
            Field::Color => FieldValue::Text(Borrowed(self.color)),
            Field::Note => FieldValue::Text(Borrowed(self.note)),
            Field::ReqHeaders => FieldValue::Text(Borrowed(self.req_headers)),
            Field::RespHeaders => FieldValue::Text(Borrowed(self.resp_headers)),
            Field::ReqBody => FieldValue::Text(Borrowed(self.req_body)),
            Field::RespBody => FieldValue::Text(Borrowed(self.resp_body)),
            Field::Req => FieldValue::Text(Owned(format!(
                "{} {}\n{}\n\n{}",
                self.method, self.path, self.req_headers, self.req_body
            ))),
            Field::Resp => FieldValue::Text(Owned(format!(
                "{} {}\n\n{}",
                self.status, self.resp_headers, self.resp_body
            ))),
            Field::Account => FieldValue::Text(Borrowed(self.account)),
            Field::InScope => FieldValue::Bool(self.in_scope),
            // Several values: [`eval`] takes them one at a time.
            Field::Values(_) => FieldValue::Text(Borrowed("")),
        }
    }
}

impl FilterExpr {
    /// Parse `source`; errors name the column of the problem.
    pub fn parse(source: &str) -> Result<Self, String> {
        if source.len() > MAX_EXPRESSION_BYTES {
            return Err(format!(
                "filter is longer than {MAX_EXPRESSION_BYTES} bytes"
            ));
        }
        let tokens = tokenize(source)?;
        let mut p = Parser {
            tokens,
            at: 0,
            depth: 0,
            pickers: Vec::new(),
        };
        let root = p.or()?;
        if let Some((tok, col)) = p.tokens.get(p.at) {
            return Err(format!("unexpected {} at column {col}", tok.describe()));
        }
        let pickers = p.pickers;
        let (mut needs_text, mut needs_headers, mut uses_scope) = (false, false, false);
        visit(&root, &mut |f| {
            needs_text |= f.needs_text();
            uses_scope |= f == Field::InScope;
            if let Field::Values(at) = f {
                needs_headers = true;
                needs_text |= pickers
                    .get(usize::from(at))
                    .is_some_and(|p| p.bodies() != (false, false));
            }
        });
        Ok(Self {
            root,
            pickers,
            needs_text,
            needs_headers,
            uses_scope,
        })
    }

    /// Whether evaluation reads the stored headers.
    pub(crate) const fn needs_headers(&self) -> bool {
        self.needs_headers
    }

    /// Whether the expression names `in_scope`.
    #[must_use]
    pub const fn uses_scope(&self) -> bool {
        self.uses_scope
    }

    /// Whether evaluation reads headers or bodies.
    #[must_use]
    pub const fn needs_text(&self) -> bool {
        self.needs_text
    }

    /// Whether the exchange matches; `None` when a body that could not be read whole decides.
    pub(crate) fn matches(&self, view: &ExchangeView<'_>) -> Option<bool> {
        eval(&self.root, view, &self.pickers)
    }
}

fn visit(node: &Node, f: &mut impl FnMut(Field)) {
    match node {
        Node::And(a, b) | Node::Or(a, b) => {
            visit(a, f);
            visit(b, f);
        }
        Node::Not(a) => visit(a, f),
        Node::Truthy(field) | Node::Compare(field, _, _) => f(*field),
        Node::Text(_) => {
            f(Field::Req);
            f(Field::Resp);
        }
    }
}

fn eval(node: &Node, view: &ExchangeView<'_>, pickers: &[Picker]) -> Option<bool> {
    let partial = |field: Field| {
        let (req, resp) = match field {
            Field::Values(at) => pickers
                .get(usize::from(at))
                .map_or((false, false), Picker::bodies),
            other => other.bodies(),
        };
        req && view.req_partial || resp && view.resp_partial
    };
    match node {
        Node::And(a, b) => match (eval(a, view, pickers), eval(b, view, pickers)) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        },
        Node::Or(a, b) => match (eval(a, view, pickers), eval(b, view, pickers)) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        },
        Node::Not(a) => eval(a, view, pickers).map(|hit| !hit),
        Node::Truthy(Field::Values(at)) => {
            let (any, whole) = any_value(view, pickers, *at, |_| true);
            (any || whole && !partial(Field::Values(*at))).then_some(any)
        }
        Node::Truthy(field) => {
            let hit = match view.get(*field) {
                FieldValue::Text(t) => !t.is_empty(),
                FieldValue::Number(n) => n != 0.0,
                FieldValue::Bool(b) => b,
            };
            (hit || !partial(*field)).then_some(hit)
        }
        Node::Compare(Field::Values(at), op, value) => {
            // `!=` is "none equals"; every other operator asks whether any value does.
            let positive = if *op == Op::Ne { Op::Eq } else { *op };
            let (any, whole) = any_value(view, pickers, *at, |v| {
                compare(&FieldValue::Text(v.into()), positive, value)
            });
            (any || whole && !partial(Field::Values(*at))).then_some(any != (*op == Op::Ne))
        }
        Node::Compare(field, op, value) => {
            let hit = compare(&view.get(*field), *op, value);
            if !partial(*field) {
                return Some(hit);
            }
            // What the readable start contains, the whole body contains.
            match (op, value) {
                (Op::Contains | Op::Like | Op::Matches, _) | (Op::Eq, Value::Regex(_)) => {
                    hit.then_some(true)
                }
                (Op::Ne, Value::Regex(_)) => (!hit).then_some(false),
                _ => None,
            }
        }
        Node::Text(q) => {
            let found = |text: &str| text.to_lowercase().contains(q.as_str());
            let hit = [
                view.method,
                view.host,
                view.path,
                view.note,
                view.tags,
                view.req_headers,
                view.req_body,
                view.resp_headers,
                view.resp_body,
            ]
            .iter()
            .any(|t| found(t))
                || found(&format!("{}{}", view.host, view.path));
            (hit || !(view.req_partial || view.resp_partial)).then_some(hit)
        }
    }
}

/// Whether a value of picker `at` passes `test`, stopping at the first, and whether every
/// value was looked at when none does.
fn any_value(
    view: &ExchangeView<'_>,
    pickers: &[Picker],
    at: u16,
    test: impl Fn(&str) -> bool,
) -> (bool, bool) {
    let mut any = false;
    let whole = pickers.get(usize::from(at)).is_none_or(|picker| {
        picker.visit(view, &mut |value| {
            any = test(value);
            if any {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
    });
    (any, whole)
}

fn compare(actual: &FieldValue<'_>, op: Op, value: &Value) -> bool {
    match (actual, value) {
        (FieldValue::Number(a), Value::Number(b)) => match op {
            Op::Eq | Op::Like => (a - b).abs() < f64::EPSILON,
            Op::Ne => (a - b).abs() >= f64::EPSILON,
            Op::Lt => a < b,
            Op::Le => a <= b,
            Op::Gt => a > b,
            Op::Ge => a >= b,
            _ => false,
        },
        (FieldValue::Bool(a), Value::Bool(b)) => match op {
            Op::Eq | Op::Like => a == b,
            Op::Ne => a != b,
            _ => false,
        },
        (FieldValue::Text(t), Value::Regex(re)) => {
            let hit = re.is_match(t);
            match op {
                Op::Matches | Op::Eq | Op::Like => hit,
                Op::Ne => !hit,
                _ => false,
            }
        }
        (FieldValue::Text(t), Value::Text(s)) => {
            // Numbers read out of a message order as numbers: 9 is less than 100.
            if let (Ok(a), Ok(b)) = (t.parse::<f64>(), s.parse::<f64>())
                && let Some(order) = a.partial_cmp(&b)
                && let Some(hit) = match op {
                    Op::Lt => Some(order.is_lt()),
                    Op::Le => Some(order.is_le()),
                    Op::Gt => Some(order.is_gt()),
                    Op::Ge => Some(order.is_ge()),
                    _ => None,
                }
            {
                return hit;
            }
            let (t, s) = (t.to_lowercase(), s.to_lowercase());
            match op {
                Op::Eq => t == s,
                Op::Ne => t != s,
                Op::Contains | Op::Like => t.contains(&s),
                Op::StartsWith => t.starts_with(&s),
                Op::EndsWith => t.ends_with(&s),
                Op::Lt => t < s,
                Op::Le => t <= s,
                Op::Gt => t > s,
                Op::Ge => t >= s,
                Op::Matches => false,
            }
        }
        (FieldValue::Number(a), Value::Text(s)) => match op {
            // `status contains "40"` style text checks on numbers.
            Op::Contains | Op::Like => a.to_string().contains(s.as_str()),
            Op::StartsWith => a.to_string().starts_with(s.as_str()),
            _ => false,
        },
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Str(String),
    /// Parsed value plus the literal as written, used when compared as text.
    Num(f64, String),
    Regex(String, String),
    Op(&'static str),
    LParen,
    RParen,
}

impl Token {
    fn describe(&self) -> String {
        match self {
            Self::Ident(s) => format!("'{s}'"),
            Self::Str(s) => format!("\"{s}\""),
            Self::Num(_, raw) => raw.clone(),
            Self::Regex(r, _) => format!("/{r}/"),
            Self::Op(o) => format!("'{o}'"),
            Self::LParen => "'('".into(),
            Self::RParen => "')'".into(),
        }
    }
}

const CAIDO_OPS: [&str; 12] = [
    "eq", "ne", "cont", "ncont", "like", "nlike", "regex", "nregex", "gt", "gte", "lt", "lte",
];

/// SQL `LIKE`, as Caido's `like` takes it: `%` any run, `_` one character, the whole value.
fn like_pattern(like: &str) -> String {
    let mut pattern = String::from("(?is)^");
    for c in like.chars() {
        match c {
            '%' => pattern.push_str(".*"),
            '_' => pattern.push('.'),
            other => pattern.push_str(&regex::escape(&other.to_string())),
        }
    }
    pattern.push('$');
    pattern
}

fn tokenize(src: &str) -> Result<Vec<(Token, usize)>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    // After a comparison operator a value follows: quoted, a regex (only after `matches`, `==`
    // or `!=`), or a bare word running to the next space or parenthesis.
    let value_expected = |out: &Vec<(Token, usize)>| {
        matches!(out.last(), Some((Token::Op(o), _)) if !matches!(*o, "&&" | "||" | "!"))
            || matches!(out.last(), Some((Token::Ident(w), _)) if ["matches", "contains", "startswith", "endswith"].contains(&w.to_ascii_lowercase().as_str()))
    };
    let regex_allowed = |out: &Vec<(Token, usize)>| {
        matches!(out.last(), Some((Token::Op("==" | "!="), _)))
            || matches!(out.last(), Some((Token::Ident(w), _)) if w.eq_ignore_ascii_case("matches"))
    };
    while i < chars.len() {
        let c = chars[i];
        let col = i + 1;
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '(' || c == ')' {
            out.push((
                if c == '(' {
                    Token::LParen
                } else {
                    Token::RParen
                },
                col,
            ));
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            let mut s = String::new();
            i += 1;
            loop {
                match chars.get(i) {
                    None => return Err(format!("unterminated string starting at column {col}")),
                    Some('\\') => {
                        let next = chars.get(i + 1).ok_or_else(|| {
                            format!("unterminated string starting at column {col}")
                        })?;
                        s.push(match next {
                            'n' => '\n',
                            't' => '\t',
                            'r' => '\r',
                            other => *other,
                        });
                        i += 2;
                    }
                    Some(ch) if *ch == c => {
                        i += 1;
                        break;
                    }
                    Some(ch) => {
                        s.push(*ch);
                        i += 1;
                    }
                }
            }
            out.push((Token::Str(s), col));
            continue;
        }
        if c == '/' && regex_allowed(&out) {
            let mut s = String::new();
            i += 1;
            loop {
                match chars.get(i) {
                    None => return Err(format!("unterminated regex starting at column {col}")),
                    Some('\\') if chars.get(i + 1) == Some(&'/') => {
                        s.push('/');
                        i += 2;
                    }
                    Some('\\') => {
                        s.push('\\');
                        if let Some(n) = chars.get(i + 1) {
                            s.push(*n);
                        }
                        i += 2;
                    }
                    Some('/') => {
                        i += 1;
                        break;
                    }
                    Some(ch) => {
                        s.push(*ch);
                        i += 1;
                    }
                }
            }
            let mut flags = String::new();
            while let Some(f) = chars.get(i).filter(|f| f.is_ascii_alphabetic()) {
                flags.push(*f);
                i += 1;
            }
            out.push((Token::Regex(s, flags), col));
            continue;
        }
        if value_expected(&out) && c != '(' {
            let start = i;
            while chars
                .get(i)
                .is_some_and(|d| !d.is_whitespace() && *d != '(' && *d != ')')
            {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            out.push((
                match word.parse::<f64>() {
                    Ok(n) => Token::Num(n, word),
                    Err(_) => Token::Str(word),
                },
                col,
            ));
            continue;
        }
        let two: String = chars[i..chars.len().min(i + 2)].iter().collect();
        if let Some(op) = ["==", "!=", "<=", ">=", "&&", "||"]
            .iter()
            .find(|o| two == **o)
        {
            out.push((Token::Op(op), col));
            i += 2;
            continue;
        }
        if let Some(op) = ["<", ">", "!", "=", "~"]
            .iter()
            .find(|o| c.to_string() == **o)
        {
            out.push((Token::Op(if *op == "~" { "=" } else { op }), col));
            i += 1;
            continue;
        }
        if c.is_ascii_digit() || (c == '-' && chars.get(i + 1).is_some_and(char::is_ascii_digit)) {
            let start = i;
            i += 1;
            while chars
                .get(i)
                .is_some_and(|d| d.is_ascii_digit() || *d == '.')
            {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            let n = text
                .parse::<f64>()
                .map_err(|_| format!("bad number '{text}' at column {col}"))?;
            out.push((Token::Num(n, text), col));
            continue;
        }
        if c.is_alphanumeric() || c == '_' {
            let start = i;
            while let Some(&d) = chars.get(i) {
                // A JSON path goes on through its brackets.
                let path = matches!(d, '[' | ']' | '*' | '$') && {
                    let word: String = chars[start..i].iter().collect();
                    let word = word.to_ascii_lowercase();
                    word.starts_with("req.json.") || word.starts_with("resp.json.")
                };
                if !(d.is_alphanumeric() || matches!(d, '_' | '.' | '-') || path) {
                    break;
                }
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            // `field:value` shorthand, and Caido's `field.op:value`.
            let colon = chars.get(i) == Some(&':');
            if colon
                && let Some((field, op)) = word.rsplit_once('.')
                && is_field(field)
                && let Some(op) = CAIDO_OPS.iter().find(|o| op.eq_ignore_ascii_case(o))
            {
                out.push((Token::Ident(field.to_string()), col));
                out.push((Token::Op(op), i + 1));
                i += 1;
            } else if colon && is_field(&word) {
                out.push((Token::Ident(word), col));
                out.push((Token::Op("="), i + 1));
                i += 1;
            } else {
                out.push((Token::Ident(word), col));
            }
            continue;
        }
        return Err(format!("unexpected '{c}' at column {col}"));
    }
    Ok(out)
}

struct Parser {
    tokens: Vec<(Token, usize)>,
    at: usize,
    depth: usize,
    pickers: Vec<Picker>,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at).map(|(t, _)| t)
    }

    fn col(&self) -> usize {
        self.tokens
            .get(self.at)
            .map_or_else(|| self.tokens.last().map_or(1, |(_, c)| c + 1), |(_, c)| *c)
    }

    fn keyword(&self, words: &[&str], ops: &[&str]) -> bool {
        match self.peek() {
            Some(Token::Ident(w)) => words.contains(&w.to_ascii_lowercase().as_str()),
            Some(Token::Op(o)) => ops.contains(o),
            _ => false,
        }
    }

    fn or(&mut self) -> Result<Node, String> {
        let mut left = self.and()?;
        while self.keyword(&["or"], &["||"]) {
            self.at += 1;
            left = Node::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Node, String> {
        let mut left = self.unary()?;
        while self.keyword(&["and"], &["&&"]) {
            self.at += 1;
            left = Node::And(Box::new(left), Box::new(self.unary()?));
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Node, String> {
        self.depth += 1;
        let node = self.unary_inner();
        self.depth -= 1;
        node
    }

    fn unary_inner(&mut self) -> Result<Node, String> {
        if self.depth > MAX_DEPTH {
            return Err(format!("filter nests deeper than {MAX_DEPTH} levels"));
        }
        if self.keyword(&["not"], &["!"]) {
            self.at += 1;
            return Ok(Node::Not(Box::new(self.unary()?)));
        }
        let col = self.col();
        match self.tokens.get(self.at).cloned() {
            Some((Token::LParen, _)) => {
                self.at += 1;
                let inner = self.or()?;
                if self.peek() != Some(&Token::RParen) {
                    return Err(format!("expected ')' at column {}", self.col()));
                }
                self.at += 1;
                Ok(inner)
            }
            Some((Token::Str(text), _)) => {
                self.at += 1;
                Ok(Node::Text(text.to_lowercase()))
            }
            Some((Token::Ident(name), _)) => {
                self.at += 1;
                let field = match (Field::parse(&name), Picker::parse(&name)) {
                    (Some(field), _) => field,
                    (None, Some(picker)) => {
                        let picker = picker.map_err(|e| format!("{e} (column {col})"))?;
                        // At most one per token, and the expression is a few KiB.
                        let at = u16::try_from(self.pickers.len())
                            .map_err(|_| format!("too many fields at column {col}"))?;
                        self.pickers.push(picker);
                        Field::Values(at)
                    }
                    (None, None) => {
                        if self.op().is_some() {
                            return Err(format!(
                                "unknown field '{name}' at column {col}; try method, host, path, url, status, length, mime, title, ext, tool, duration, account, in_scope, params, tls, color, note, tag, bookmarked, has_note, req.headers, req.body, resp.headers, resp.body, req, resp, req.header.<name>, req.param.<name>, req.cookie.<name>, resp.header.<name>, resp.json.<path>, resp.cookie_without"
                            ));
                        }
                        return Ok(Node::Text(name.to_lowercase()));
                    }
                };
                // Words older filters search for, not conditions: they are fields only
                // with an operator.
                let newer = field == Field::Account || name.eq_ignore_ascii_case("size");
                if newer && !self.has_op() {
                    return Ok(Node::Text(name.to_lowercase()));
                }
                let negated = matches!(self.peek(), Some(Token::Op("ncont" | "nlike" | "nregex")));
                let like = matches!(self.peek(), Some(Token::Op("like" | "nlike")));
                let Some(op) = self.op() else {
                    return Ok(Node::Truthy(field));
                };
                if like
                    && let Some((Token::Str(text) | Token::Num(_, text), _)) =
                        self.tokens.get_mut(self.at)
                {
                    *text = like_pattern(text);
                }
                let value = self.value(field, op)?;
                let node = Node::Compare(field, op, value);
                Ok(if negated {
                    Node::Not(Box::new(node))
                } else {
                    node
                })
            }
            Some((tok, _)) => Err(format!(
                "expected a field at column {col}, found {}",
                tok.describe()
            )),
            None => Err(format!("expected a field at column {col}")),
        }
    }

    fn has_op(&mut self) -> bool {
        let at = self.at;
        let found = self.op().is_some();
        self.at = at;
        found
    }

    fn op(&mut self) -> Option<Op> {
        let op = match self.peek()? {
            Token::Op("=") => Op::Like,
            Token::Op("==" | "eq") => Op::Eq,
            Token::Op("!=" | "ne") => Op::Ne,
            Token::Op("<" | "lt") => Op::Lt,
            Token::Op("<=" | "lte") => Op::Le,
            Token::Op(">" | "gt") => Op::Gt,
            Token::Op(">=" | "gte") => Op::Ge,
            Token::Op("cont" | "ncont") => Op::Contains,
            Token::Op("like" | "nlike" | "regex" | "nregex") => Op::Matches,
            Token::Ident(w) => match w.to_ascii_lowercase().as_str() {
                "contains" => Op::Contains,
                "startswith" => Op::StartsWith,
                "endswith" => Op::EndsWith,
                "matches" => Op::Matches,
                _ => return None,
            },
            _ => return None,
        };
        self.at += 1;
        Some(op)
    }

    fn value(&mut self, field: Field, op: Op) -> Result<Value, String> {
        let col = self.col();
        let tok = self
            .tokens
            .get(self.at)
            .map(|(t, _)| t.clone())
            .ok_or_else(|| format!("expected a value at column {col}"))?;
        self.at += 1;
        let regex = |pattern: &str, insensitive: bool| {
            RegexBuilder::new(pattern)
                .case_insensitive(insensitive)
                .size_limit(MAX_REGEX_BYTES)
                .build()
                .map(Value::Regex)
                .map_err(|e| format!("bad regex at column {col}: {e}"))
        };
        let bool_word = |w: &str| match w.to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        };
        let value = match tok {
            Token::Regex(pattern, flags) => regex(&pattern, flags.contains('i'))?,
            Token::Str(s) if op == Op::Matches => regex(&s, false)?,
            Token::Str(s) if field.boolean() => {
                Value::Bool(bool_word(&s).ok_or_else(|| {
                    format!("expected true or false at column {col}, found \"{s}\"")
                })?)
            }
            Token::Str(s) => Value::Text(s),
            Token::Num(n, _) if field.numeric() => Value::Number(n),
            Token::Num(_, raw) if field.boolean() => {
                Value::Bool(bool_word(&raw).ok_or_else(|| {
                    format!("expected true or false at column {col}, found {raw}")
                })?)
            }
            Token::Num(_, raw) => Value::Text(raw),
            other => {
                return Err(format!(
                    "expected a value at column {col}, found {}",
                    other.describe()
                ));
            }
        };
        let ok = match (&value, op) {
            (Value::Regex(_), Op::Matches | Op::Eq | Op::Ne) => !field.numeric(),
            (Value::Regex(_), _) | (_, Op::Matches) => false,
            (Value::Number(_), _) => !matches!(op, Op::Contains | Op::StartsWith | Op::EndsWith),
            (Value::Bool(_), Op::Eq | Op::Ne | Op::Like) => field.boolean(),
            (Value::Bool(_), _) => false,
            (Value::Text(_), _) if field.boolean() => false,
            (Value::Text(_), _) => true,
        };
        if ok {
            Ok(value)
        } else {
            Err(format!(
                "this comparison does not apply to that field (column {col})"
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view() -> ExchangeView<'static> {
        ExchangeView {
            id: 7,
            method: "POST",
            host: "shop.test",
            path: "/api/login?next=/home",
            scheme: "https",
            status: 500,
            length: Some(1234),
            mime: "json",
            tool: "proxy",
            params: true,
            resp_body: "Traceback (most recent call last): stack trace",
            req_headers: "Content-Type: application/json",
            note: "found by authz replay",
            tags: r#"["authz","idor"]"#,
            bookmarked: true,
            ..ExchangeView::default()
        }
    }

    fn eval_src(src: &str) -> Result<bool, String> {
        Ok(FilterExpr::parse(src)?.matches(&view()) == Some(true))
    }

    #[test]
    fn expressions_evaluate_with_precedence_and_types() -> Result<(), String> {
        assert!(eval_src(r#"method == "post" and status >= 500"#)?);
        assert!(eval_src(r"resp.body matches /STACK TRACE/i")?);
        assert!(!eval_src(r"resp.body matches /STACK TRACE/")?);
        assert!(eval_src(r#"not path contains "/admin" && tls"#)?);
        assert!(eval_src(
            r#"status == 200 or host endswith ".test" and length > 1000"#
        )?);
        assert!(!eval_src(
            r#"(status == 200 or host endswith ".test") and length > 2000"#
        )?);
        assert!(eval_src(r#"url startswith "https://shop.test/api""#)?);
        assert!(eval_src(
            r#"req contains "application/json" and params == true"#
        )?);
        assert!(eval_src("status = 500")?);
        assert!(eval_src("note")? && !eval_src("title")?);
        Ok(())
    }

    #[test]
    fn errors_point_at_the_problem() {
        let err = |src: &str| FilterExpr::parse(src).err().unwrap_or_default();
        assert!(err("stauts == 200").contains("unknown field 'stauts' at column 1"));
        assert!(err("status == ").contains("expected a value"));
        assert!(err("(status == 200").contains("expected ')'"));
        assert!(err("status matches /x/").contains("does not apply"));
        assert!(err("bookmarked = maybe").contains("expected true or false"));
        assert!(err("req.unknown = foo").contains("unknown field 'req.unknown'"));
        assert!(err(&"(".repeat(4000)).contains("deeper than 64"));
        assert!(err(&format!("{}status{}", "(".repeat(70), ")".repeat(70))).contains("deeper"));
        assert!(err("method == \"GET").contains("unterminated string"));
        assert!(err("status == 200 200").contains("unexpected 200"));
    }

    #[test]
    fn httpql_shorthands_and_bare_words() -> Result<(), String> {
        // `=`, `~` and `field:value` are contains for text, equality for numbers.
        assert!(eval_src(r#"req.host = "shop" AND req.path = "/api""#)?);
        assert!(eval_src("req.host~shop.test")?);
        assert!(eval_src("host:shop.test and path:/api/login?next=/home")?);
        assert!(eval_src("tag:authz AND resp.code:500")?);
        assert!(!eval_src("resp.code:50")?);
        assert!(eval_src("bookmarked = true and has_note = 1")?);
        assert!(!eval_src("bookmarked:false")?);
        assert!(eval_src("!req.method=GET")?);
        // `==` is exact, so a prefix does not match.
        assert!(!eval_src("host == shop")?);
        // Bare words search method, host, path, note and tags.
        assert!(eval_src("replay and idor")?);
        assert!(eval_src(r#""LOGIN" or nothing"#)?);
        assert!(!eval_src("nothing")?);
        // Numbers compared as text keep their literal form: "1.10" must not become "1.1".
        let lib = ExchangeView {
            path: "/static/lib-1.1.js",
            note: "id 007",
            ..ExchangeView::default()
        };
        assert_eq!(
            FilterExpr::parse("path contains 1.10")?.matches(&lib),
            Some(false)
        );
        assert_eq!(
            FilterExpr::parse("path contains 1.1")?.matches(&lib),
            Some(true)
        );
        assert_eq!(FilterExpr::parse("note = 007")?.matches(&lib), Some(true));
        assert_eq!(FilterExpr::parse("note = 7.0")?.matches(&lib), Some(false));
        Ok(())
    }

    #[test]
    fn only_text_fields_need_the_index() -> Result<(), String> {
        assert!(!FilterExpr::parse("status > 1 and host contains \"a\"")?.needs_text());
        assert!(FilterExpr::parse("status > 1 or resp.body contains \"a\"")?.needs_text());
        Ok(())
    }
}
