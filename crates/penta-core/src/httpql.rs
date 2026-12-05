//! Caido-inspired HTTPQL structured traffic query language (`req.method`, `req.host`,
//! `req.path`, `resp.code`, `tag`, `color`, `bookmarked`, `has_note`, `AND`/`OR`/`!=`/`>=`/parens).

use std::collections::HashMap;

use thiserror::Error;

use crate::store::{TrafficAnnotationRecord, TrafficRecord};

#[derive(Debug, Error)]
pub enum HttpqlError {
    #[error("empty HTTPQL query")]
    Empty,
    #[error("unexpected token '{0}'")]
    UnexpectedToken(String),
    #[error("unclosed parenthesis in HTTPQL query")]
    UnclosedParen,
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
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Pred {
        field: String,
        op: Op,
        value: String,
    },
    Text(String),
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
    let ast = parse_or(&toks, &mut pos)?;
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
    let mut out = Vec::new();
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
        if ch == '!' && chars.get(i + 1) == Some(&'=') {
            out.push(Tok::Op(Op::NotEq));
            i += 2;
            continue;
        }
        if ch == '=' || ch == ':' {
            if ch == '=' && chars.get(i + 1) == Some(&'=') {
                i += 2;
            } else {
                i += 1;
            }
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
            while i < chars.len() && chars[i] != q {
                s.push(chars[i]);
                i += 1;
            }
            if i < chars.len() {
                i += 1;
            }
            out.push(Tok::Word(s));
            continue;
        }
        let mut s = String::new();
        while i < chars.len()
            && !chars[i].is_whitespace()
            && !matches!(chars[i], '(' | ')' | '=' | '!' | '>' | '<' | ':')
        {
            s.push(chars[i]);
            i += 1;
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

fn parse_or(toks: &[Tok], pos: &mut usize) -> Result<Expr, HttpqlError> {
    let mut left = parse_and(toks, pos)?;
    while matches!(toks.get(*pos), Some(Tok::Or)) {
        *pos += 1;
        let right = parse_and(toks, pos)?;
        left = Expr::Or(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_and(toks: &[Tok], pos: &mut usize) -> Result<Expr, HttpqlError> {
    let mut left = parse_primary(toks, pos)?;
    while matches!(toks.get(*pos), Some(Tok::And)) {
        *pos += 1;
        let right = parse_primary(toks, pos)?;
        left = Expr::And(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_primary(toks: &[Tok], pos: &mut usize) -> Result<Expr, HttpqlError> {
    match toks.get(*pos) {
        Some(Tok::LParen) => {
            *pos += 1;
            let inner = parse_or(toks, pos)?;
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
                    return Ok(Expr::Pred {
                        field: word.to_ascii_lowercase(),
                        op,
                        value,
                    });
                }
                return Err(HttpqlError::UnexpectedToken(word));
            }
            Ok(Expr::Text(word.to_ascii_lowercase()))
        }
        Some(other) => Err(HttpqlError::UnexpectedToken(format!("{other:?}"))),
        None => Err(HttpqlError::Empty),
    }
}

fn eval(expr: &Expr, rec: &TrafficRecord, ann: Option<&TrafficAnnotationRecord>) -> bool {
    match expr {
        Expr::And(a, b) => eval(a, rec, ann) && eval(b, rec, ann),
        Expr::Or(a, b) => eval(a, rec, ann) || eval(b, rec, ann),
        Expr::Text(q) => {
            rec.host.to_ascii_lowercase().contains(q)
                || rec.path.to_ascii_lowercase().contains(q)
                || rec.method.to_ascii_lowercase().contains(q)
                || ann.is_some_and(|a| {
                    a.note.to_ascii_lowercase().contains(q)
                        || a.tags.iter().any(|t| t.to_ascii_lowercase().contains(q))
                })
        }
        Expr::Pred { field, op, value } => {
            if matches!(
                field.as_str(),
                "resp.code" | "resp.status" | "status" | "code"
            ) {
                let Ok(target) = value.parse::<u16>() else {
                    return false;
                };
                return match op {
                    Op::Eq => rec.status_code == target,
                    Op::NotEq => rec.status_code != target,
                    Op::Gt => rec.status_code > target,
                    Op::Gte => rec.status_code >= target,
                    Op::Lt => rec.status_code < target,
                    Op::Lte => rec.status_code <= target,
                };
            }
            if matches!(field.as_str(), "bookmarked" | "bookmark") {
                let want = value.eq_ignore_ascii_case("true") || value == "1";
                let actual = ann.is_some_and(|a| a.bookmarked);
                return match op {
                    Op::NotEq => actual != want,
                    _ => actual == want,
                };
            }
            if field == "has_note" {
                let want = value.eq_ignore_ascii_case("true") || value == "1";
                let actual = ann.is_some_and(|a| !a.note.trim().is_empty());
                return match op {
                    Op::NotEq => actual != want,
                    _ => actual == want,
                };
            }
            if field == "tag" {
                let v = value.to_ascii_lowercase();
                let has =
                    ann.is_some_and(|a| a.tags.iter().any(|t| t.to_ascii_lowercase().contains(&v)));
                return match op {
                    Op::NotEq => !has,
                    _ => has,
                };
            }
            let hay = match field.as_str() {
                "req.method" | "method" => rec.method.as_str(),
                "req.host" | "host" => rec.host.as_str(),
                "req.path" | "path" => rec.path.as_str(),
                "req.headers" | "req.header" => rec.request_headers_json.as_str(),
                "resp.headers" | "resp.header" => rec.response_headers_json.as_str(),
                "color" => ann.map_or("", |a| a.color.as_str()),
                "note" => ann.map_or("", |a| a.note.as_str()),
                _ => rec.path.as_str(),
            };
            let h = hay.to_ascii_lowercase();
            let v = value.to_ascii_lowercase();
            match op {
                Op::Eq => h.contains(&v),
                Op::NotEq => !h.contains(&v),
                Op::Gt => h > v,
                Op::Gte => h >= v,
                Op::Lt => h < v,
                Op::Lte => h <= v,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn httpql_filters_by_method_status_bookmark_and_tag() -> Result<(), Box<dyn std::error::Error>>
    {
        let recs = vec![
            TrafficRecord {
                id: 1,
                timestamp_ms: 1,
                method: "GET".to_string(),
                host: "api.lab.local".to_string(),
                path: "/api/invoices/101".to_string(),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: "{}".to_string(),
                response_headers_json: "{}".to_string(),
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
        let hits = filter_traffic_httpql(
            &recs,
            &anns,
            "(req.method=POST AND resp.code>=400) AND tag=authz AND bookmarked=true",
        )?;
        assert_eq!(hits, vec![2]);
        Ok(())
    }
}
