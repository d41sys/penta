//! Linear, bounded reading of GraphQL documents: whether one holds a mutation, and which
//! operations it defines. Literals (strings, numbers) are never returned.

use std::iter::Peekable;

/// Maximum root fields kept to name an operation that has no name of its own.
const MAX_ROOT_FIELDS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Name(&'a str),
    Punct(u8),
}

/// Lexer over the tokens that carry structure. Whitespace, commas, comments, string literals,
/// `$variables`, `@directives` and non-ASCII bytes are skipped.
struct Tokens<'a> {
    doc: &'a str,
    at: usize,
}

impl<'a> Tokens<'a> {
    const fn new(doc: &'a str) -> Self {
        Self { doc, at: 0 }
    }

    fn skip_name(&mut self) {
        let bytes = self.doc.as_bytes();
        while bytes
            .get(self.at)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            self.at += 1;
        }
    }

    /// Move past the string literal that starts here; an unterminated one runs to the end.
    fn skip_string(&mut self) {
        let bytes = self.doc.as_bytes();
        let block = bytes[self.at..].starts_with(b"\"\"\"");
        self.at += if block { 3 } else { 1 };
        while self.at < bytes.len() {
            let rest = &bytes[self.at..];
            if block && rest.starts_with(b"\\\"\"\"") {
                self.at += 4;
            } else if block && rest.starts_with(b"\"\"\"") {
                self.at += 3;
                return;
            } else if !block && rest[0] == b'\\' {
                self.at = (self.at + 2).min(bytes.len());
            } else if !block && rest[0] == b'"' {
                self.at += 1;
                return;
            } else {
                self.at += 1;
            }
        }
    }
}

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = self.doc.as_bytes();
        while let Some(&b) = bytes.get(self.at) {
            match b {
                b'#' => {
                    // A lone carriage return ends a comment too.
                    while bytes
                        .get(self.at)
                        .is_some_and(|b| !matches!(b, b'\n' | b'\r'))
                    {
                        self.at += 1;
                    }
                }
                b'"' => self.skip_string(),
                b'$' | b'@' => {
                    self.at += 1;
                    self.skip_name();
                }
                _ if b.is_ascii_alphabetic() || b == b'_' => {
                    let start = self.at;
                    self.skip_name();
                    return Some(Token::Name(&self.doc[start..self.at]));
                }
                _ => {
                    self.at += 1;
                    if b.is_ascii() && !b.is_ascii_whitespace() && b != b',' {
                        return Some(Token::Punct(b));
                    }
                }
            }
        }
        None
    }
}

/// Return `true` if `doc` holds a top-level `mutation` definition followed by a `{` selection
/// set. Reads malformed documents leniently, so that one a server might accept is not missed.
#[must_use]
pub fn is_graphql_mutation_document(doc: &str) -> bool {
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut at_definition_start = true;
    let mut expecting_mutation_body = false;

    for token in Tokens::new(doc) {
        let top_level = brace_depth == 0 && paren_depth == 0;
        match token {
            Token::Punct(b'(') => paren_depth += 1,
            Token::Punct(b')') => paren_depth = paren_depth.saturating_sub(1),
            Token::Punct(b'{') => {
                if top_level && expecting_mutation_body {
                    return true;
                }
                brace_depth += 1;
                at_definition_start = false;
            }
            Token::Punct(b'}') => {
                brace_depth = brace_depth.saturating_sub(1);
                if brace_depth == 0 && paren_depth == 0 {
                    expecting_mutation_body = false;
                    at_definition_start = true;
                }
            }
            Token::Name(name) if top_level && at_definition_start => {
                expecting_mutation_body = name == "mutation";
                at_definition_start = false;
            }
            Token::Name(_) | Token::Punct(_) => {}
        }
    }
    false
}

/// One `query`, `mutation` or `subscription` of a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphqlOperation<'a> {
    /// `query`, `mutation` or `subscription`.
    pub kind: &'a str,
    pub name: Option<&'a str>,
    /// The first fields (aliases resolved) and fragments its selection set asks for, never empty.
    pub root_fields: Vec<&'a str>,
}

/// The operations `doc` defines, in order. Empty when `doc` is not a whole GraphQL document, so a
/// search phrase in a REST `query` member is not taken for one.
#[must_use]
pub fn graphql_operations(doc: &str) -> Vec<GraphqlOperation<'_>> {
    graphql_operations_with_fields(doc, MAX_ROOT_FIELDS, 1)
}

/// [`graphql_operations`], keeping up to `max_fields` fields of each, down to `depth`
/// selection sets (1: the root fields only).
#[must_use]
pub(crate) fn graphql_operations_with_fields(
    doc: &str,
    max_fields: usize,
    depth: usize,
) -> Vec<GraphqlOperation<'_>> {
    let mut operations = Vec::new();
    let mut tokens = Tokens::new(doc).peekable();
    while let Some(token) = tokens.next() {
        let (kind, name) = match token {
            Token::Punct(b'{') => (Some("query"), None),
            Token::Name(kind @ ("query" | "mutation" | "subscription")) => {
                let name = match tokens.peek() {
                    Some(&Token::Name(name)) => Some(name),
                    _ => None,
                };
                (Some(kind), name)
            }
            Token::Name("fragment") => (None, None),
            _ => return Vec::new(),
        };
        if token != Token::Punct(b'{') && !skip_to_selection_set(&mut tokens) {
            return Vec::new();
        }
        let Some(root_fields) = read_selection_set(&mut tokens, max_fields, depth) else {
            return Vec::new();
        };
        if root_fields.is_empty() {
            return Vec::new();
        }
        if let Some(kind) = kind {
            operations.push(GraphqlOperation {
                kind,
                name,
                root_fields,
            });
        }
    }
    operations
}

/// Consume up to and including the `{` that opens a definition's selection set.
fn skip_to_selection_set(tokens: &mut Peekable<Tokens<'_>>) -> bool {
    let mut paren_depth = 0usize;
    for token in tokens {
        match token {
            Token::Punct(b'(') => paren_depth += 1,
            Token::Punct(b')') => paren_depth = paren_depth.saturating_sub(1),
            Token::Punct(b'{') if paren_depth == 0 => return true,
            _ => {}
        }
    }
    false
}

/// Consume a selection set whose `{` is already read. `None` when it is not closed.
fn read_selection_set<'a>(
    tokens: &mut Peekable<Tokens<'a>>,
    max_fields: usize,
    depth: usize,
) -> Option<Vec<&'a str>> {
    let mut fields: Vec<&'a str> = Vec::new();
    let mut brace_depth = 1usize;
    let mut paren_depth = 0usize;
    let mut after_spread = false;
    while let Some(token) = tokens.next() {
        match token {
            Token::Punct(b'(') => paren_depth += 1,
            Token::Punct(b')') => paren_depth = paren_depth.saturating_sub(1),
            _ if paren_depth > 0 => {}
            Token::Punct(b'{') => {
                brace_depth += 1;
                after_spread = false;
            }
            Token::Punct(b'}') => {
                brace_depth -= 1;
                if brace_depth == 0 {
                    return Some(fields);
                }
            }
            Token::Punct(b'.') => after_spread = true,
            // Not after an alias: JSON, whose quoted keys the lexer skips.
            Token::Punct(b':') => return None,
            Token::Name(name) => {
                let inline_fragment = std::mem::take(&mut after_spread) && name == "on";
                if inline_fragment {
                    tokens.next(); // its type
                } else if tokens.peek() == Some(&Token::Punct(b':')) {
                    tokens.next(); // `name` is an alias: the field comes next
                } else if brace_depth <= depth
                    && fields.len() < max_fields
                    && !fields.contains(&name)
                {
                    fields.push(name);
                }
            }
            Token::Punct(_) => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutations_are_found_past_comments_and_strings() {
        assert!(is_graphql_mutation_document(
            "# note\rmutation { purge { ok } }"
        ));
        assert!(!is_graphql_mutation_document(
            r#"query { a(s: "\"} mutation { x }") { b } }"#
        ));
        assert!(!is_graphql_mutation_document(
            r#"query { a(s: """ \""" } mutation { x } """) { b } }"#
        ));
    }

    #[test]
    fn operations_are_named_by_name_or_root_fields() {
        let doc = r#"
            query GetUser($f: F = { a: 1 }) @live { user(id: "secret") { id } }
            fragment P on User { id }
            { me: viewer { key: id } ...P ... on Query { hidden } node(id: 7) { id } }
        "#;
        let operations = graphql_operations(doc);
        assert_eq!(operations.len(), 2);
        assert_eq!(operations[0].name, Some("GetUser"));
        assert_eq!(operations[0].root_fields, ["user"]);
        assert_eq!(operations[1].name, None);
        assert_eq!(operations[1].root_fields, ["viewer", "P", "node"]);
    }

    #[test]
    fn text_that_is_no_document_has_no_operations() {
        for text in [
            "",
            "red shoes",
            "query",
            "query shoes",
            "{",
            "{}",
            r#"{"a":1}"#,
            r#"{"active":true}"#,
            r#"{"owner":{"login":null}}"#,
            "{ viewer { id }",
            "shoes { red }",
        ] {
            assert_eq!(graphql_operations(text), [], "{text}");
        }
    }
}
