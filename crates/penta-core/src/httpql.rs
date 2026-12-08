//! Caido-inspired HTTPQL structured traffic query language (`req.method`, `req.host`,
//! `req.path`, `resp.code`, `tag`, `color`, `bookmarked`, `has_note`, `AND`/`OR`/`!=`/`>=`/parens).

use std::collections::HashMap;

use thiserror::Error;

use crate::store::{TrafficAnnotationRecord, TrafficRecord};

/// Maximum parenthesized nesting depth permitted in HTTPQL queries.
pub const MAX_PARSE_DEPTH: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HttpqlError {
    #[error("empty HTTPQL query")]
    Empty,
    #[error("unexpected token '{0}'")]
    UnexpectedToken(String),
    #[error("unclosed parenthesis in HTTPQL query")]
    UnclosedParen,
    #[error("unclosed quoted string in HTTPQL query")]
    UnclosedQuote,
    #[error("HTTPQL query exceeds maximum nesting depth ({MAX_PARSE_DEPTH})")]
    MaxDepthExceeded,
    #[error("unknown HTTPQL field '{0}'")]
    UnknownField(String),
    #[error("invalid value '{value}' for HTTPQL field '{field}'")]
    InvalidValue { field: String, value: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    And,
    Or,
    LParen,
    RParen,
    Op(Op),
    Word(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    NotEq,
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Debug, Clone)]
enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    StatusCode {
        op: Op,
        target: u16,
    },
    Bookmarked {
        op: Op,
        want: bool,
    },
    HasNote {
        op: Op,
        want: bool,
    },
    Tag {
        op: Op,
        value_lower: String,
    },
    StringPred {
        field: HttpqlStringField,
        op: Op,
        value_lower: String,
    },
    Text(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpqlStringField {
    ReqMethod,
    ReqHost,
    ReqPath,
    ReqHeaders,
    RespHeaders,
    Color,
    Note,
}

fn is_known_field(field_lower: &str) -> bool {
    matches!(
        field_lower,
        "resp.code"
            | "resp.status"
            | "status"
            | "code"
            | "bookmarked"
            | "bookmark"
            | "has_note"
            | "tag"
            | "req.method"
            | "method"
            | "req.host"
            | "host"
            | "req.path"
            | "path"
            | "req.headers"
            | "req.header"
            | "resp.headers"
            | "resp.header"
            | "color"
            | "note"
    )
}

/// Filter traffic exchanges using HTTPQL expressions paired with optional operator annotations.
pub fn filter_traffic_httpql(
    records: &[TrafficRecord],
    annotations: &HashMap<i64, TrafficAnnotationRecord>,
    query: &str,
) -> Result<Vec<i64>, HttpqlError> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Ok(records.iter().map(|r| r.id).collect());
    }
    let toks = tokenize(trimmed)?;
    let mut pos = 0;
    let ast = parse_or(&toks, &mut pos, 0)?;
    if pos < toks.len() {
        return Err(HttpqlError::UnexpectedToken(format!("{:?}", toks[pos])));
    }
    Ok(records
        .iter()
        .filter(|rec| eval(&ast, rec, annotations.get(&rec.id)))
        .map(|r| r.id)
        .collect())
}

fn tokenize(input: &str) -> Result<Vec<Tok>, HttpqlError> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut out: Vec<Tok> = Vec::new();
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '(' {
            out.push(Tok::LParen);
            i += 1;
            continue;
        }
        if ch == ')' {
            out.push(Tok::RParen);
            i += 1;
            continue;
        }
        if ch == '!' {
            if chars.get(i + 1) == Some(&'=') {
                out.push(Tok::Op(Op::NotEq));
                i += 2;
                continue;
            }
            return Err(HttpqlError::UnexpectedToken("!".to_string()));
        }
        if ch == '=' {
            if chars.get(i + 1) == Some(&'=') {
                i += 2;
            } else {
                i += 1;
            }
            out.push(Tok::Op(Op::Eq));
            continue;
        }
        let after_op = matches!(out.last(), Some(Tok::Op(_)));
        if !after_op && ch == '~' {
            i += 1;
            out.push(Tok::Op(Op::Eq));
            continue;
        }
        if ch == '>' {
            if chars.get(i + 1) == Some(&'=') {
                out.push(Tok::Op(Op::Gte));
                i += 2;
            } else {
                out.push(Tok::Op(Op::Gt));
                i += 1;
            }
            continue;
        }
        if ch == '<' {
            if chars.get(i + 1) == Some(&'=') {
                out.push(Tok::Op(Op::Lte));
                i += 2;
            } else {
                out.push(Tok::Op(Op::Lt));
                i += 1;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            let q = ch;
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                if chars[i] == q {
                    i += 1;
                    closed = true;
                    break;
                }
                s.push(chars[i]);
                i += 1;
            }
            if !closed {
                return Err(HttpqlError::UnclosedQuote);
            }
            out.push(Tok::Word(s));
            continue;
        }

        let start = i;
        let mut s = String::new();
        while i < chars.len()
            && !chars[i].is_whitespace()
            && !matches!(chars[i], '(' | ')' | '=' | '!' | '>' | '<' | '"' | '\'')
            && (after_op || chars[i] != '~')
        {
            s.push(chars[i]);
            i += 1;
        }
        if i == start {
            return Err(HttpqlError::UnexpectedToken(ch.to_string()));
        }

        if !after_op
            && let Some((lhs, rhs)) = s.split_once(':')
            && is_known_field(&lhs.to_ascii_lowercase())
        {
            out.push(Tok::Word(lhs.to_string()));
            out.push(Tok::Op(Op::Eq));
            if !rhs.is_empty() {
                out.push(Tok::Word(rhs.to_string()));
            }
            continue;
        }

        if s.eq_ignore_ascii_case("AND") || s == "&&" {
            out.push(Tok::And);
        } else if s.eq_ignore_ascii_case("OR") || s == "||" {
            out.push(Tok::Or);
        } else if !s.is_empty() {
            out.push(Tok::Word(s));
        }
    }
    if out.is_empty() {
        return Err(HttpqlError::Empty);
    }
    Ok(out)
}

fn parse_or(toks: &[Tok], pos: &mut usize, depth: usize) -> Result<Expr, HttpqlError> {
    let first = parse_and(toks, pos, depth)?;
    let mut terms = Vec::new();
    while matches!(toks.get(*pos), Some(Tok::Or)) {
        *pos += 1;
        if terms.is_empty() {
            terms.push(first.clone());
        }
        terms.push(parse_and(toks, pos, depth)?);
    }
    if terms.is_empty() {
        Ok(first)
    } else {
        Ok(Expr::Or(terms))
    }
}

fn parse_and(toks: &[Tok], pos: &mut usize, depth: usize) -> Result<Expr, HttpqlError> {
    let first = parse_primary(toks, pos, depth)?;
    let mut terms = Vec::new();
    while matches!(toks.get(*pos), Some(Tok::And)) {
        *pos += 1;
        if terms.is_empty() {
            terms.push(first.clone());
        }
        terms.push(parse_primary(toks, pos, depth)?);
    }
    if terms.is_empty() {
        Ok(first)
    } else {
        Ok(Expr::And(terms))
    }
}

fn parse_primary(toks: &[Tok], pos: &mut usize, depth: usize) -> Result<Expr, HttpqlError> {
    match toks.get(*pos) {
        Some(Tok::LParen) => {
            if depth >= MAX_PARSE_DEPTH {
                return Err(HttpqlError::MaxDepthExceeded);
            }
            *pos += 1;
            let inner = parse_or(toks, pos, depth + 1)?;
            if !matches!(toks.get(*pos), Some(Tok::RParen)) {
                return Err(HttpqlError::UnclosedParen);
            }
            *pos += 1;
            Ok(inner)
        }
        Some(Tok::Word(w)) => {
            let word = w.clone();
            *pos += 1;
            if let Some(Tok::Op(op)) = toks.get(*pos) {
                let op = *op;
                *pos += 1;
                if let Some(Tok::Word(val)) = toks.get(*pos) {
                    let value = val.clone();
                    *pos += 1;
                    return build_predicate(&word.to_ascii_lowercase(), op, value);
                }
                return Err(HttpqlError::UnexpectedToken(word));
            }
            Ok(Expr::Text(word.to_ascii_lowercase()))
        }
        Some(other) => Err(HttpqlError::UnexpectedToken(format!("{other:?}"))),
        None => Err(HttpqlError::Empty),
    }
}

fn parse_bool_strict(field: &str, value: &str) -> Result<bool, HttpqlError> {
    if value.eq_ignore_ascii_case("true") || value == "1" {
        Ok(true)
    } else if value.eq_ignore_ascii_case("false") || value == "0" {
        Ok(false)
    } else {
        Err(HttpqlError::InvalidValue {
            field: field.to_string(),
            value: value.to_string(),
        })
    }
}

fn build_predicate(field: &str, op: Op, value: String) -> Result<Expr, HttpqlError> {
    match field {
        "resp.code" | "resp.status" | "status" | "code" => {
            let target = value
                .parse::<u16>()
                .map_err(|_| HttpqlError::InvalidValue {
                    field: field.to_string(),
                    value,
                })?;
            Ok(Expr::StatusCode { op, target })
        }
        "bookmarked" | "bookmark" => {
            let want = parse_bool_strict(field, &value)?;
            Ok(Expr::Bookmarked { op, want })
        }
        "has_note" => {
            let want = parse_bool_strict(field, &value)?;
            Ok(Expr::HasNote { op, want })
        }
        "tag" => Ok(Expr::Tag {
            op,
            value_lower: value.to_ascii_lowercase(),
        }),
        "req.method" | "method" => Ok(Expr::StringPred {
            field: HttpqlStringField::ReqMethod,
            op,
            value_lower: value.to_ascii_lowercase(),
        }),
        "req.host" | "host" => Ok(Expr::StringPred {
            field: HttpqlStringField::ReqHost,
            op,
            value_lower: value.to_ascii_lowercase(),
        }),
        "req.path" | "path" => Ok(Expr::StringPred {
            field: HttpqlStringField::ReqPath,
            op,
            value_lower: value.to_ascii_lowercase(),
        }),
        "req.headers" | "req.header" => Ok(Expr::StringPred {
            field: HttpqlStringField::ReqHeaders,
            op,
            value_lower: value.to_ascii_lowercase(),
        }),
        "resp.headers" | "resp.header" => Ok(Expr::StringPred {
            field: HttpqlStringField::RespHeaders,
            op,
            value_lower: value.to_ascii_lowercase(),
        }),
        "color" => Ok(Expr::StringPred {
            field: HttpqlStringField::Color,
            op,
            value_lower: value.to_ascii_lowercase(),
        }),
        "note" => Ok(Expr::StringPred {
            field: HttpqlStringField::Note,
            op,
            value_lower: value.to_ascii_lowercase(),
        }),
        _ => Err(HttpqlError::UnknownField(field.to_string())),
    }
}

fn eval(expr: &Expr, rec: &TrafficRecord, ann: Option<&TrafficAnnotationRecord>) -> bool {
    match expr {
        Expr::And(terms) => terms.iter().all(|t| eval(t, rec, ann)),
        Expr::Or(terms) => terms.iter().any(|t| eval(t, rec, ann)),
        Expr::Text(q) => {
            rec.host.to_ascii_lowercase().contains(q)
                || rec.path.to_ascii_lowercase().contains(q)
                || rec.method.to_ascii_lowercase().contains(q)
                || ann.is_some_and(|a| {
                    a.note.to_ascii_lowercase().contains(q)
                        || a.tags.iter().any(|t| t.to_ascii_lowercase().contains(q))
                })
        }
        Expr::StatusCode { op, target } => match op {
            Op::Eq => rec.status_code == *target,
            Op::NotEq => rec.status_code != *target,
            Op::Gt => rec.status_code > *target,
            Op::Gte => rec.status_code >= *target,
            Op::Lt => rec.status_code < *target,
            Op::Lte => rec.status_code <= *target,
        },
        Expr::Bookmarked { op, want } => {
            let actual = ann.is_some_and(|a| a.bookmarked);
            match op {
                Op::NotEq => actual != *want,
                _ => actual == *want,
            }
        }
        Expr::HasNote { op, want } => {
            let actual = ann.is_some_and(|a| !a.note.trim().is_empty());
            match op {
                Op::NotEq => actual != *want,
                _ => actual == *want,
            }
        }
        Expr::Tag { op, value_lower } => {
            let has = ann.is_some_and(|a| {
                a.tags
                    .iter()
                    .any(|t| t.to_ascii_lowercase().contains(value_lower.as_str()))
            });
            match op {
                Op::NotEq => !has,
                _ => has,
            }
        }
        Expr::StringPred {
            field,
            op,
            value_lower,
        } => {
            let hay = match field {
                HttpqlStringField::ReqMethod => rec.method.as_str(),
                HttpqlStringField::ReqHost => rec.host.as_str(),
                HttpqlStringField::ReqPath => rec.path.as_str(),
                HttpqlStringField::ReqHeaders => rec.request_headers_json.as_str(),
                HttpqlStringField::RespHeaders => rec.response_headers_json.as_str(),
                HttpqlStringField::Color => ann.map_or("", |a| a.color.as_str()),
                HttpqlStringField::Note => ann.map_or("", |a| a.note.as_str()),
            };
            let h = hay.to_ascii_lowercase();
            match op {
                Op::Eq => h.contains(value_lower.as_str()),
                Op::NotEq => !h.contains(value_lower.as_str()),
                Op::Gt => h.as_str() > value_lower.as_str(),
                Op::Gte => h.as_str() >= value_lower.as_str(),
                Op::Lt => h.as_str() < value_lower.as_str(),
                Op::Lte => h.as_str() <= value_lower.as_str(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_records() -> (Vec<TrafficRecord>, HashMap<i64, TrafficAnnotationRecord>) {
        let recs = vec![
            TrafficRecord {
                id: 1,
                timestamp_ms: 1,
                method: "GET".to_string(),
                host: "127.0.0.1:3000".to_string(),
                path: "/api/invoices/101".to_string(),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: "{}".to_string(),
                response_headers_json: "{}".to_string(),
                ..TrafficRecord::default()
            },
            TrafficRecord {
                id: 2,
                timestamp_ms: 2,
                method: "POST".to_string(),
                host: "api.lab.local".to_string(),
                path: "/api/admin/roles".to_string(),
                status_code: 403,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: "{}".to_string(),
                response_headers_json: "{}".to_string(),
                ..TrafficRecord::default()
            },
            TrafficRecord {
                id: 3,
                timestamp_ms: 3,
                method: "GET".to_string(),
                host: "[::1]:3000".to_string(),
                path: "/~status".to_string(),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: "{}".to_string(),
                response_headers_json: "{}".to_string(),
                ..TrafficRecord::default()
            },
        ];
        let mut anns = HashMap::new();
        anns.insert(
            2,
            TrafficAnnotationRecord {
                traffic_id: 2,
                color: "amber".to_string(),
                bookmarked: true,
                tags: vec!["authz".to_string(), "admin".to_string()],
                note: "Returns 403 for user_b".to_string(),
                updated_at_ms: 10,
            },
        );
        (recs, anns)
    }

    #[test]
    fn httpql_filters_by_method_status_bookmark_and_tag() -> Result<(), Box<dyn std::error::Error>>
    {
        let (recs, anns) = sample_records();
        let hits = filter_traffic_httpql(
            &recs,
            &anns,
            "(req.method=POST AND resp.code>=400) AND tag=authz AND bookmarked=true",
        )?;
        assert_eq!(hits, vec![2]);
        Ok(())
    }

    #[test]
    fn httpql_handles_host_port_ipv6_tilde_and_colon_shorthand()
    -> Result<(), Box<dyn std::error::Error>> {
        let (recs, anns) = sample_records();

        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "req.host=127.0.0.1:3000")?,
            vec![1]
        );
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "req.host!=127.0.0.1:3000")?,
            vec![2, 3]
        );
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "req.host~127.0.0.1:3000")?,
            vec![1]
        );
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "req.host=[::1]:3000")?,
            vec![3]
        );
        // field:value shorthand still works for known fields (including host:port values!)
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "req.host:127.0.0.1:3000")?,
            vec![1]
        );
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "req.host:[::1]:3000")?,
            vec![3]
        );
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "tag:authz AND resp.code:403")?,
            vec![2]
        );
        Ok(())
    }

    #[test]
    fn httpql_rejects_standalone_bang_deep_parens_unclosed_quotes_unknown_fields_and_bad_bools() {
        let (recs, anns) = sample_records();

        // Standalone '!' never loops infinitely
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "!"),
            Err(HttpqlError::UnexpectedToken("!".to_string()))
        );
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "!req.method=GET"),
            Err(HttpqlError::UnexpectedToken("!".to_string()))
        );

        // Deep nesting never overflows the stack
        let deep = format!("{}req.method=GET{}", "(".repeat(50_000), ")".repeat(50_000));
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, &deep),
            Err(HttpqlError::MaxDepthExceeded)
        );
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, &"(".repeat(50_000)),
            Err(HttpqlError::MaxDepthExceeded)
        );

        // Unclosed quotes
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "req.path=\"/api/admin"),
            Err(HttpqlError::UnclosedQuote)
        );

        // Unknown field rejected cleanly
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "req.unknown=foo"),
            Err(HttpqlError::UnknownField("req.unknown".to_string()))
        );

        // Invalid boolean / numeric values rejected cleanly
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "bookmarked=maybe"),
            Err(HttpqlError::InvalidValue {
                field: "bookmarked".to_string(),
                value: "maybe".to_string(),
            })
        );
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "has_note=yes"),
            Err(HttpqlError::InvalidValue {
                field: "has_note".to_string(),
                value: "yes".to_string(),
            })
        );
        assert_eq!(
            filter_traffic_httpql(&recs, &anns, "resp.code=notacode"),
            Err(HttpqlError::InvalidValue {
                field: "resp.code".to_string(),
                value: "notacode".to_string(),
            })
        );
    }
}
