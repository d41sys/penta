//! GraphQL requests: a JSON body (one or a batch) or a GET query string, its operation named,
//! its document laid out and its variables indented.

use std::fmt;

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::Value;
use serde_json::value::{RawValue, to_raw_value};

use super::{Head, Kind, MAX_LINES, Note, Out};
use crate::graphql_doc::graphql_operations;

/// Operations of one batch shown at most.
const MAX_BATCH: usize = 100;

/// The members GraphQL reads of one request.
const NAMES: [&str; 4] = ["query", "operationName", "variables", "extensions"];

/// A request as it was sent: a name given twice is kept twice, since which one a server takes
/// is its own business, and a value stays the text it was.
#[derive(Default)]
struct Request(Vec<(&'static str, Box<RawValue>)>);

impl Request {
    fn all(&self, name: &str) -> impl Iterator<Item = &RawValue> {
        self.0
            .iter()
            .filter(move |(n, _)| *n == name)
            .map(|(_, v)| &**v)
    }

    fn strings(&self, name: &str) -> impl Iterator<Item = String> {
        self.all(name)
            .filter_map(|v| serde_json::from_str(v.get()).ok())
    }

    fn persisted_hashes(&self) -> impl Iterator<Item = String> {
        self.all("extensions").filter_map(|v| {
            let extensions: Value = serde_json::from_str(v.get()).ok()?;
            Some(
                extensions
                    .get("persistedQuery")?
                    .get("sha256Hash")?
                    .as_str()?
                    .to_string(),
            )
        })
    }
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members;
        impl<'de> Visitor<'de> for Members {
            type Value = Request;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Request, A::Error> {
                let mut request = Request::default();
                while let Some(name) = map.next_key::<String>()? {
                    match NAMES.iter().find(|n| **n == name) {
                        Some(name) => request.0.push((name, map.next_value()?)),
                        None => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(request)
            }
        }
        deserializer.deserialize_map(Members)
    }
}

fn path_names_graphql(head: &Head) -> bool {
    head.target
        .split('?')
        .next()
        .is_some_and(|path| path.to_ascii_lowercase().contains("graphql"))
}

/// Whether the head says the message is a GraphQL request.
pub(super) fn expects(head: &Head) -> bool {
    !head.response && (path_names_graphql(head) || head.media_type() == "application/graphql")
}

pub(super) fn view(head: &Head, body: &[u8]) -> Option<(Kind, Out)> {
    if head.response {
        return None;
    }
    let named = path_names_graphql(head);
    let mut out = Out::default();
    if body.is_empty() {
        let (_, query) = head.target.split_once('?')?;
        let request = from_query(query)?;
        if !is_graphql(&request, named) {
            return None;
        }
        operation(&request, &mut out);
        return Some((Kind::Graphql, out));
    }
    let first = *body.iter().find(|b| !b.is_ascii_whitespace())?;
    let parsed = match first {
        b'[' => serde_json::from_slice::<Vec<Request>>(body).map(|all| (all, true)),
        b'{' => serde_json::from_slice::<Request>(body).map(|one| (vec![one], false)),
        _ => return None,
    };
    match parsed {
        Ok((all, batch)) => {
            if !all.iter().any(|r| is_graphql(r, named)) {
                return None;
            }
            let total = all.len();
            for (i, request) in all.iter().take(MAX_BATCH).enumerate() {
                if batch {
                    out.line(0, &format!("--- {} of {total}", i + 1));
                }
                operation(request, &mut out);
            }
            if total > MAX_BATCH {
                out.note(Note::BatchCut {
                    shown: MAX_BATCH,
                    total,
                });
            }
        }
        // Valid JSON that is not a request or a batch of them is someone else's.
        Err(error) if error.is_data() => return None,
        Err(error) => {
            // What was read of the query is still worth showing.
            let query = partial_query(body).filter(|q| named || starts_like_document(q))?;
            out.note(Note::BadJson {
                line: error.line(),
                column: error.column(),
            });
            out.line(0, "query:");
            document(&query, &mut out);
        }
    }
    Some((Kind::Graphql, out))
}

/// A GET request's `query`, `variables`, `operationName` and `extensions` as the body of a POST
/// would hold them.
fn from_query(query: &str) -> Option<Request> {
    let mut request = Request::default();
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let Some(name) = NAMES.iter().find(|n| **n == name) else {
            continue;
        };
        // `variables` and `extensions` are JSON in the parameter; anything else is its text.
        let json = matches!(*name, "variables" | "extensions")
            .then(|| RawValue::from_string(value.to_string()).ok())
            .flatten();
        request
            .0
            .push((name, json.or_else(|| to_raw_value(&value).ok())?));
    }
    (!request.0.is_empty()).then_some(request)
}

fn starts_like_document(text: &str) -> bool {
    let text = text.trim_start();
    ["{", "query", "mutation", "subscription", "fragment"]
        .iter()
        .any(|start| text.starts_with(start))
}

/// A search phrase in a `query` member of some other API is not taken for GraphQL: the document
/// parses, or the request looks like one in another way.
fn is_graphql(request: &Request, named: bool) -> bool {
    let alike =
        request.all("operationName").next().is_some() || request.all("variables").next().is_some();
    request.persisted_hashes().next().is_some()
        || request.strings("query").any(|query| {
            named
                || !graphql_operations(&query).is_empty()
                || (alike && starts_like_document(&query))
        })
}

fn operation(request: &Request, out: &mut Out) {
    for name in NAMES {
        if request.all(name).nth(1).is_some() {
            out.note(Note::Repeated { name });
        }
    }
    let queries: Vec<(String, _)> = request
        .strings("query")
        .map(|query| {
            let count = graphql_operations(&query).len();
            (query, count)
        })
        .collect();
    for (query, _) in &queries {
        for op in graphql_operations(query) {
            if out.full {
                return;
            }
            match op.name {
                Some(name) => out.line(0, &format!("operation: {} {name}", op.kind)),
                None => out.line(
                    0,
                    &format!(
                        "operation: {} (no name; {})",
                        op.kind,
                        op.root_fields.join(", ")
                    ),
                ),
            }
        }
    }
    for name in request.strings("operationName") {
        out.line(0, &format!("operationName: {name}"));
    }
    for hash in request.persisted_hashes() {
        out.note(Note::Persisted);
        out.line(0, &format!("persisted query sha256: {hash}"));
    }
    for (i, (query, operations)) in queries.iter().enumerate() {
        if *operations == 0 {
            out.note(Note::NotADocument);
        }
        match queries.len() {
            1 => out.line(0, "query:"),
            n => out.line(0, &format!("query {} of {n}:", i + 1)),
        }
        document(query, out);
    }
    for variables in request.all("variables").filter(|v| v.get() != "null") {
        out.line(0, "variables:");
        indented(variables.get(), out);
    }
}

/// Lay valid JSON out two spaces a level, its names and values as they were written, and stop
/// when the view is full: nothing as large as the whole layout is ever built.
fn indented(json: &str, out: &mut Out) {
    let mut line = String::new();
    let mut depth = 1usize;
    let (mut quoted, mut escaped) = (false, false);
    let mut chars = json.chars().peekable();
    while let Some(c) = chars.next() {
        if out.full {
            return;
        }
        if quoted {
            line.push(c);
            quoted = escaped || c != '"';
            escaped = !escaped && c == '\\';
            continue;
        }
        match c {
            '"' => {
                quoted = true;
                line.push(c);
            }
            '{' | '[' => {
                line.push(c);
                while chars.next_if(|c| c.is_ascii_whitespace()).is_some() {}
                match chars.next_if(|c| matches!(c, '}' | ']')) {
                    Some(close) => line.push(close),
                    None => {
                        out.line(depth, &line);
                        line.clear();
                        depth += 1;
                    }
                }
            }
            '}' | ']' => {
                out.line(depth, &line);
                line.clear();
                depth = depth.saturating_sub(1);
                line.push(c);
            }
            ',' => {
                line.push(c);
                out.line(depth, &line);
                line.clear();
            }
            ':' => line.push_str(": "),
            c if c.is_ascii_whitespace() => {}
            c => line.push(c),
        }
    }
    if !line.is_empty() {
        out.line(depth, &line);
    }
}

/// Lay a document out: a line per field, two spaces per selection set, arguments on their
/// field's line. Unbalanced brackets are noted.
fn document(doc: &str, out: &mut Out) {
    let mut line = String::new();
    let mut depth = 0usize;
    // Brackets open inside arguments and variable definitions, which stay on their line.
    let mut args = 0usize;
    let mut extra = false;
    let mut previous = "";
    let tokens = Lex { doc, at: 0 };
    for token in tokens {
        if out.lines.len() >= MAX_LINES {
            out.full = true;
            return;
        }
        match token {
            "{" if args == 0 => {
                if !line.is_empty() {
                    line.push(' ');
                }
                line.push('{');
                out.line(depth + 1, &line);
                line.clear();
                depth += 1;
            }
            "}" if args == 0 => {
                if !line.is_empty() {
                    out.line(depth + 1, &line);
                    line.clear();
                }
                if depth == 0 {
                    extra = true;
                } else {
                    depth -= 1;
                }
                out.line(depth + 1, "}");
            }
            comment if comment.starts_with('#') => {
                if !line.is_empty() {
                    out.line(depth + 1, &line);
                    line.clear();
                }
                out.line(depth + 1, comment);
            }
            _ => {
                // In a selection set a field follows another with only space between them.
                let new_field = depth > 0
                    && args == 0
                    && !line.is_empty()
                    && (starts_word(token) || token == "...")
                    && !matches!(previous, ":" | "..." | "@" | "on");
                if new_field {
                    out.line(depth + 1, &line);
                    line.clear();
                }
                let glued = line.is_empty()
                    || matches!(token, "(" | ")" | ":" | "," | "!" | "]")
                    || matches!(previous, "(" | "[" | "$" | "@")
                    || (previous == "..." && token != "on");
                if !glued {
                    line.push(' ');
                }
                line.push_str(token);
                match token {
                    "(" | "[" | "{" => args += 1,
                    ")" | "]" | "}" => {
                        if args == 0 {
                            extra = true;
                        } else {
                            args -= 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        // A very long list of arguments is cut into lines rather than held in one.
        if line.len() > 400 && token == "," {
            out.line(depth + 1, &line);
            line.clear();
        }
        previous = token;
    }
    if !line.is_empty() {
        out.line(depth + 1, &line);
    }
    if depth + args > 0 {
        out.note(Note::Unclosed { open: depth + args });
    }
    if extra {
        out.note(Note::ExtraClose);
    }
}

fn starts_word(token: &str) -> bool {
    token
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The tokens of a document as written: strings and comments whole.
struct Lex<'a> {
    doc: &'a str,
    at: usize,
}

impl<'a> Iterator for Lex<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let bytes = self.doc.as_bytes();
        while bytes.get(self.at).is_some_and(u8::is_ascii_whitespace) {
            self.at += 1;
        }
        let start = self.at;
        let &first = bytes.get(start)?;
        let rest = &bytes[start..];
        let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || !b.is_ascii();
        let end = if first == b'#' {
            start
                + rest
                    .iter()
                    .position(|b| matches!(b, b'\n' | b'\r'))
                    .unwrap_or(rest.len())
        } else if rest.starts_with(b"...") {
            start + 3
        } else if rest.starts_with(b"\"\"\"") {
            let mut i = start + 3;
            loop {
                let rest = &bytes[i..];
                if rest.is_empty() {
                    break i;
                } else if rest.starts_with(b"\\\"\"\"") {
                    i += 4;
                } else if rest.starts_with(b"\"\"\"") {
                    break i + 3;
                } else {
                    i += 1;
                }
            }
        } else if first == b'"' {
            let mut i = start + 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
            (i + 1).min(bytes.len())
        } else if word(first) || (first == b'-' && rest.get(1).is_some_and(u8::is_ascii_digit)) {
            // A number keeps its point and exponent.
            let number = first == b'-' || first.is_ascii_digit();
            let mut i = start + 1;
            while bytes
                .get(i)
                .is_some_and(|&b| word(b) || (number && matches!(b, b'.' | b'+' | b'-')))
            {
                i += 1;
            }
            i
        } else {
            start + 1
        };
        self.at = end;
        Some(&self.doc[start..end])
    }
}

/// The `query` string of a JSON body that does not parse, as far as it reads.
fn partial_query(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let after = &text[text.find("\"query\"")? + 7..];
    let value = after.trim_start().strip_prefix(':')?.trim_start();
    let mut chars = value.strip_prefix('"')?.chars();
    let mut query = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => match chars.next() {
                Some('n') => query.push('\n'),
                Some('t') => query.push('\t'),
                Some('r') => query.push('\r'),
                Some('u') => {
                    let code: String = chars.by_ref().take(4).collect();
                    let c = u32::from_str_radix(&code, 16).ok().and_then(char::from_u32);
                    query.push(c.unwrap_or('�'));
                }
                Some(other) => query.push(other),
                None => break,
            },
            c => query.push(c),
        }
    }
    Some(query)
}
