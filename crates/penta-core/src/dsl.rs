//! Boolean Asset Search DSL (`domain=`, `ip=`, `status_code>=`, `method=`, `AND`/`OR`/`!=`/parens)
//! and hierarchical Site Map tree builder inspired by ARTEX (`db/asset_dsl.go`) and Burp/Caido.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::graph::AssetNode;
use crate::store::TrafficRecord;

/// Maximum parenthesized nesting depth permitted in DSL expressions.
pub const MAX_PARSE_DEPTH: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DslError {
    #[error("empty search expression")]
    Empty,
    #[error("unexpected token '{0}'")]
    UnexpectedToken(String),
    #[error("unclosed parenthesis in search expression")]
    UnclosedParen,
    #[error("unclosed quoted string in search expression")]
    UnclosedQuote,
    #[error("search expression exceeds maximum nesting depth ({MAX_PARSE_DEPTH})")]
    MaxDepthExceeded,
    #[error("unknown search field '{0}'")]
    UnknownField(String),
    #[error("invalid value '{value}' for field '{field}'")]
    InvalidValue { field: String, value: String },
    #[error("field '{field}' does not support operator '{op}'")]
    UnsupportedOperator { field: String, op: &'static str },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    And,
    Or,
    LParen,
    RParen,
    Op(CmpOp),
    Word(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    /// `=`: substring match on strings (ARTEX `ILIKE '%v%'`).
    Eq,
    /// `==`: whole-value match on strings.
    Exact,
    NotEq,
    Gt,
    Gte,
    Lt,
    Lte,
}

impl CmpOp {
    const fn symbol(self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::Exact => "==",
            Self::NotEq => "!=",
            Self::Gt => ">",
            Self::Gte => ">=",
            Self::Lt => "<",
            Self::Lte => "<=",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StringOp {
    Contains,
    Exact,
    NotContains,
}

#[derive(Debug, Clone)]
enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    NumericPredicate {
        field: NumericField,
        op: CmpOp,
        target: i64,
    },
    StringPredicate {
        field: StringField,
        op: StringOp,
        value_lower: String,
    },
    FreeText(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NumericField {
    StatusCode,
    Port,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StringField {
    Domain,
    Ip,
    Kind,
    Method,
    Technology,
    Label,
    Id,
}

/// Flattened searchable row representing an asset or endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchableAsset {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub domain: String,
    pub ip: String,
    pub method: String,
    pub technology: String,
    pub status_code: Option<i64>,
    pub port: Option<i64>,
}

impl SearchableAsset {
    #[must_use]
    pub fn from_asset_node(node: &AssetNode) -> Self {
        let kind = format!("{:?}", node.kind).to_ascii_lowercase();
        let meta = &node.metadata;
        let domain = meta["host"]
            .as_str()
            .or_else(|| meta["domain"].as_str())
            .unwrap_or(&node.label)
            .to_string();
        let ip = meta["ip"]
            .as_str()
            .or_else(|| {
                meta["resolved_ips"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
            })
            .unwrap_or("")
            .to_string();
        let method = meta["method"]
            .as_str()
            .or_else(|| node.label.split_whitespace().next())
            .unwrap_or("")
            .to_string();
        let technology = meta["tech"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .or_else(|| meta["server"].as_str().map(ToString::to_string))
            .unwrap_or_default();
        let status_code = meta["status_code"].as_i64();
        let port = meta["port"].as_i64();
        Self {
            id: node.id.clone(),
            kind,
            label: node.label.clone(),
            domain,
            ip,
            method,
            technology,
            status_code,
            port,
        }
    }
}

/// Evaluate an ARTEX-style boolean Asset DSL query over `assets`.
pub fn filter_assets_dsl(
    assets: &[SearchableAsset],
    query: &str,
) -> Result<Vec<SearchableAsset>, DslError> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Ok(assets.to_vec());
    }
    let tokens = tokenize(trimmed)?;
    let mut pos = 0;
    let ast = parse_or(&tokens, &mut pos, 0)?;
    if pos < tokens.len() {
        return Err(DslError::UnexpectedToken(format!("{:?}", tokens[pos])));
    }
    Ok(assets
        .iter()
        .filter(|item| eval_expr(&ast, item))
        .cloned()
        .collect())
}

fn tokenize(input: &str) -> Result<Vec<Token>, DslError> {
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
            out.push(Token::LParen);
            i += 1;
            continue;
        }
        if ch == ')' {
            out.push(Token::RParen);
            i += 1;
            continue;
        }
        if ch == '!' {
            if chars.get(i + 1) == Some(&'=') {
                out.push(Token::Op(CmpOp::NotEq));
                i += 2;
                continue;
            }
            return Err(DslError::UnexpectedToken("!".to_string()));
        }
        if ch == '=' {
            if chars.get(i + 1) == Some(&'=') {
                out.push(Token::Op(CmpOp::Exact));
                i += 2;
            } else {
                out.push(Token::Op(CmpOp::Eq));
                i += 1;
            }
            continue;
        }
        if ch == '>' {
            if chars.get(i + 1) == Some(&'=') {
                out.push(Token::Op(CmpOp::Gte));
                i += 2;
            } else {
                out.push(Token::Op(CmpOp::Gt));
                i += 1;
            }
            continue;
        }
        if ch == '<' {
            if chars.get(i + 1) == Some(&'=') {
                out.push(Token::Op(CmpOp::Lte));
                i += 2;
            } else {
                out.push(Token::Op(CmpOp::Lt));
                i += 1;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            let quote = ch;
            i += 1;
            let mut buf = String::new();
            let mut closed = false;
            while i < chars.len() {
                if chars[i] == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                buf.push(chars[i]);
                i += 1;
            }
            if !closed {
                return Err(DslError::UnclosedQuote);
            }
            out.push(Token::Word(buf));
            continue;
        }

        let start = i;
        let mut buf = String::new();
        while i < chars.len()
            && !chars[i].is_whitespace()
            && !matches!(chars[i], '(' | ')' | '=' | '!' | '>' | '<' | '"' | '\'')
        {
            buf.push(chars[i]);
            i += 1;
        }
        if i == start {
            return Err(DslError::UnexpectedToken(ch.to_string()));
        }
        if buf.eq_ignore_ascii_case("AND") || buf == "&&" {
            out.push(Token::And);
        } else if buf.eq_ignore_ascii_case("OR") || buf == "||" {
            out.push(Token::Or);
        } else if !buf.is_empty() {
            out.push(Token::Word(buf));
        }
    }
    if out.is_empty() {
        return Err(DslError::Empty);
    }
    Ok(out)
}

fn parse_or(tokens: &[Token], pos: &mut usize, depth: usize) -> Result<Expr, DslError> {
    let first = parse_and(tokens, pos, depth)?;
    let mut terms = Vec::new();
    while matches!(tokens.get(*pos), Some(Token::Or)) {
        *pos += 1;
        if terms.is_empty() {
            terms.push(first.clone());
        }
        terms.push(parse_and(tokens, pos, depth)?);
    }
    if terms.is_empty() {
        Ok(first)
    } else {
        Ok(Expr::Or(terms))
    }
}

fn parse_and(tokens: &[Token], pos: &mut usize, depth: usize) -> Result<Expr, DslError> {
    let first = parse_primary(tokens, pos, depth)?;
    let mut terms = Vec::new();
    while matches!(tokens.get(*pos), Some(Token::And)) {
        *pos += 1;
        if terms.is_empty() {
            terms.push(first.clone());
        }
        terms.push(parse_primary(tokens, pos, depth)?);
    }
    if terms.is_empty() {
        Ok(first)
    } else {
        Ok(Expr::And(terms))
    }
}

fn parse_primary(tokens: &[Token], pos: &mut usize, depth: usize) -> Result<Expr, DslError> {
    match tokens.get(*pos) {
        Some(Token::LParen) => {
            if depth >= MAX_PARSE_DEPTH {
                return Err(DslError::MaxDepthExceeded);
            }
            *pos += 1;
            let inner = parse_or(tokens, pos, depth + 1)?;
            if !matches!(tokens.get(*pos), Some(Token::RParen)) {
                return Err(DslError::UnclosedParen);
            }
            *pos += 1;
            Ok(inner)
        }
        Some(Token::Word(w)) => {
            let word = w.clone();
            *pos += 1;
            if let Some(Token::Op(op)) = tokens.get(*pos) {
                let op = *op;
                *pos += 1;
                if let Some(Token::Word(val)) = tokens.get(*pos) {
                    let value = val.clone();
                    *pos += 1;
                    return build_predicate(&word.to_ascii_lowercase(), op, value);
                }
                return Err(DslError::UnexpectedToken(word));
            }
            Ok(Expr::FreeText(word.to_ascii_lowercase()))
        }
        Some(other) => Err(DslError::UnexpectedToken(format!("{other:?}"))),
        None => Err(DslError::Empty),
    }
}

/// Numeric fields take every operator; string fields take `=` (substring), `==` (whole value;
/// any one comma-separated technology) and `!=` (no substring), as in ARTEX `buildLeaf`.
fn build_predicate(field: &str, op: CmpOp, value: String) -> Result<Expr, DslError> {
    let numeric = match field {
        "status_code" | "status" => Some(NumericField::StatusCode),
        "port" => Some(NumericField::Port),
        _ => None,
    };
    if let Some(numeric_field) = numeric {
        let target = value.parse::<i64>().map_err(|_| DslError::InvalidValue {
            field: field.to_string(),
            value,
        })?;
        return Ok(Expr::NumericPredicate {
            field: numeric_field,
            op,
            target,
        });
    }
    let string_field = match field {
        "domain" | "host" | "root_domain" => StringField::Domain,
        "ip" => StringField::Ip,
        "kind" | "category" => StringField::Kind,
        "method" => StringField::Method,
        "technology" | "tech" | "service" => StringField::Technology,
        "label" => StringField::Label,
        "id" => StringField::Id,
        _ => return Err(DslError::UnknownField(field.to_string())),
    };
    let string_op = match op {
        CmpOp::Eq => StringOp::Contains,
        CmpOp::Exact => StringOp::Exact,
        CmpOp::NotEq => StringOp::NotContains,
        CmpOp::Gt | CmpOp::Gte | CmpOp::Lt | CmpOp::Lte => {
            return Err(DslError::UnsupportedOperator {
                field: field.to_string(),
                op: op.symbol(),
            });
        }
    };
    Ok(Expr::StringPredicate {
        field: string_field,
        op: string_op,
        value_lower: value.to_ascii_lowercase(),
    })
}

fn eval_expr(expr: &Expr, item: &SearchableAsset) -> bool {
    match expr {
        Expr::And(terms) => terms.iter().all(|t| eval_expr(t, item)),
        Expr::Or(terms) => terms.iter().any(|t| eval_expr(t, item)),
        Expr::FreeText(q) => {
            item.label.to_ascii_lowercase().contains(q)
                || item.domain.to_ascii_lowercase().contains(q)
                || item.ip.to_ascii_lowercase().contains(q)
                || item.technology.to_ascii_lowercase().contains(q)
                || item.kind.to_ascii_lowercase().contains(q)
        }
        Expr::NumericPredicate { field, op, target } => {
            let actual = match field {
                NumericField::StatusCode => item.status_code,
                NumericField::Port => item.port,
            };
            // An asset without the field does not have the excluded value (ARTEX
            // `IS DISTINCT FROM`), and meets no other comparison.
            let Some(a) = actual else {
                return *op == CmpOp::NotEq;
            };
            match op {
                CmpOp::Eq | CmpOp::Exact => a == *target,
                CmpOp::NotEq => a != *target,
                CmpOp::Gt => a > *target,
                CmpOp::Gte => a >= *target,
                CmpOp::Lt => a < *target,
                CmpOp::Lte => a <= *target,
            }
        }
        Expr::StringPredicate {
            field,
            op,
            value_lower,
        } => {
            let hay = match field {
                StringField::Domain => &item.domain,
                StringField::Ip => &item.ip,
                StringField::Kind => &item.kind,
                StringField::Method => &item.method,
                StringField::Technology => &item.technology,
                StringField::Label => &item.label,
                StringField::Id => &item.id,
            };
            let h = hay.to_ascii_lowercase();
            match op {
                StringOp::Contains => h.contains(value_lower.as_str()),
                StringOp::NotContains => !h.contains(value_lower.as_str()),
                StringOp::Exact if *field == StringField::Technology => {
                    h.split(',').any(|t| t.trim() == value_lower)
                }
                StringOp::Exact => h == *value_lower,
            }
        }
    }
}

/// Hierarchical Site Map endpoint node synthesized from captured traffic & assets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteMapEndpoint {
    pub path: String,
    pub methods: Vec<String>,
    pub status_codes: Vec<u16>,
    pub exchange_count: usize,
    pub latest_traffic_id: Option<i64>,
}

/// Top-level host group in the Site Map tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteMapHost {
    pub host: String,
    pub total_requests: usize,
    pub endpoints: Vec<SiteMapEndpoint>,
}

/// Build a hierarchical host -> path Site Map tree from captured traffic records.
#[must_use]
pub fn build_site_map(traffic: &[TrafficRecord]) -> Vec<SiteMapHost> {
    let mut by_host: BTreeMap<String, BTreeMap<String, SiteMapEndpoint>> = BTreeMap::new();
    let mut host_counts: BTreeMap<String, usize> = BTreeMap::new();

    for rec in traffic {
        let host = if rec.host.trim().is_empty() {
            "unknown".to_string()
        } else {
            rec.host.trim().to_ascii_lowercase()
        };
        let path_only = rec
            .path
            .split(['?', '#'])
            .next()
            .unwrap_or(&rec.path)
            .to_string();
        *host_counts.entry(host.clone()).or_insert(0) += 1;
        let ep = by_host
            .entry(host)
            .or_default()
            .entry(path_only.clone())
            .or_insert_with(|| SiteMapEndpoint {
                path: path_only,
                methods: Vec::new(),
                status_codes: Vec::new(),
                exchange_count: 0,
                latest_traffic_id: None,
            });
        if !ep.methods.contains(&rec.method) {
            ep.methods.push(rec.method.clone());
        }
        if !ep.status_codes.contains(&rec.status_code) {
            ep.status_codes.push(rec.status_code);
        }
        ep.exchange_count += 1;
        ep.latest_traffic_id = Some(ep.latest_traffic_id.map_or(rec.id, |prev| prev.max(rec.id)));
    }

    by_host
        .into_iter()
        .map(|(host, eps)| SiteMapHost {
            total_requests: host_counts.get(&host).copied().unwrap_or(0),
            host,
            endpoints: eps.into_values().collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_assets() -> Vec<SearchableAsset> {
        vec![
            SearchableAsset {
                id: "1".to_string(),
                kind: "origin".to_string(),
                label: "api.lab.local".to_string(),
                domain: "api.lab.local".to_string(),
                ip: "127.0.0.1".to_string(),
                method: "GET".to_string(),
                technology: "nginx,rust".to_string(),
                status_code: Some(200),
                port: Some(3000),
            },
            SearchableAsset {
                id: "2".to_string(),
                kind: "endpoint".to_string(),
                label: "POST /admin".to_string(),
                domain: "admin.lab.local".to_string(),
                ip: "127.0.0.1".to_string(),
                method: "POST".to_string(),
                technology: "node".to_string(),
                status_code: Some(403),
                port: Some(8080),
            },
        ]
    }

    #[test]
    fn dsl_evaluates_boolean_and_numeric_predicates() -> Result<(), Box<dyn std::error::Error>> {
        let items = sample_assets();
        let res = filter_assets_dsl(&items, "(domain=api OR status_code>=400) AND ip!=10.0.0.1")?;
        assert_eq!(res.len(), 2);
        let only_403 = filter_assets_dsl(&items, "status_code>=400 AND method=POST")?;
        assert_eq!(only_403.len(), 1);
        assert_eq!(only_403[0].id, "2");
        Ok(())
    }

    #[test]
    fn double_equals_is_exact_and_not_equal_keeps_assets_missing_the_field()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut items = sample_assets();
        items.push(SearchableAsset {
            id: "3".to_string(),
            kind: "domain".to_string(),
            label: "lab.local".to_string(),
            domain: "lab.local".to_string(),
            ip: String::new(),
            method: String::new(),
            technology: String::new(),
            status_code: None,
            port: None,
        });
        let ids = |q: &str| -> Result<Vec<String>, DslError> {
            Ok(filter_assets_dsl(&items, q)?
                .into_iter()
                .map(|a| a.id)
                .collect())
        };

        assert_eq!(ids("domain=lab.local")?, ["1", "2", "3"]);
        assert_eq!(ids("domain==lab.local")?, ["3"]);
        assert_eq!(ids("domain==API.LAB.LOCAL")?, ["1"]);
        assert_eq!(ids("tech==rust")?, ["1"]);
        assert!(ids("tech==rus")?.is_empty());
        assert_eq!(ids("status_code!=200")?, ["2", "3"]);
        assert_eq!(ids("status_code==403")?, ["2"]);
        assert!(matches!(
            ids("domain>api"),
            Err(DslError::UnsupportedOperator { op: ">", .. })
        ));
        Ok(())
    }

    #[test]
    fn dsl_rejects_standalone_bang_deep_parens_unclosed_quotes_and_unknown_fields() {
        let items = sample_assets();

        // Standalone '!' must return an error immediately (never spin at 100% CPU)
        assert_eq!(
            filter_assets_dsl(&items, "!"),
            Err(DslError::UnexpectedToken("!".to_string()))
        );
        assert_eq!(
            filter_assets_dsl(&items, "!domain=api"),
            Err(DslError::UnexpectedToken("!".to_string()))
        );

        // Extreme parenthesis nesting must fail cleanly instead of overflowing the stack
        let deep = format!("{}domain=api{}", "(".repeat(50_000), ")".repeat(50_000));
        assert_eq!(
            filter_assets_dsl(&items, &deep),
            Err(DslError::MaxDepthExceeded)
        );
        assert_eq!(
            filter_assets_dsl(&items, &"(".repeat(50_000)),
            Err(DslError::MaxDepthExceeded)
        );

        // Unclosed quotes must be rejected
        assert_eq!(
            filter_assets_dsl(&items, "domain=\"api.lab.local"),
            Err(DslError::UnclosedQuote)
        );
        assert_eq!(
            filter_assets_dsl(&items, "domain='api"),
            Err(DslError::UnclosedQuote)
        );

        // Unknown predicate fields must be rejected (never silently fallback to label)
        assert_eq!(
            filter_assets_dsl(&items, "bogus_field=api"),
            Err(DslError::UnknownField("bogus_field".to_string()))
        );

        // Invalid numeric field values must be rejected
        assert_eq!(
            filter_assets_dsl(&items, "status_code=notanumber"),
            Err(DslError::InvalidValue {
                field: "status_code".to_string(),
                value: "notanumber".to_string(),
            })
        );
    }

    #[test]
    fn site_map_groups_traffic_strips_fragments_and_tracks_max_traffic_id() {
        // Records ordered DESC (as returned by SQLite `ORDER BY id DESC`)
        let traffic = vec![
            TrafficRecord {
                id: 42,
                timestamp_ms: 20,
                method: "POST".to_string(),
                host: "api.lab.local".to_string(),
                path: "/api/invoices#section-top".to_string(),
                status_code: 201,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: "{}".to_string(),
                response_headers_json: "{}".to_string(),
                ..TrafficRecord::default()
            },
            TrafficRecord {
                id: 7,
                timestamp_ms: 10,
                method: "GET".to_string(),
                host: "api.lab.local".to_string(),
                path: "/api/invoices?page=1#frag".to_string(),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: "{}".to_string(),
                response_headers_json: "{}".to_string(),
                ..TrafficRecord::default()
            },
        ];
        let map = build_site_map(&traffic);
        assert_eq!(map.len(), 1);
        assert_eq!(map[0].endpoints.len(), 1);
        assert_eq!(map[0].endpoints[0].path, "/api/invoices");
        assert_eq!(map[0].endpoints[0].methods, vec!["POST", "GET"]);
        assert_eq!(map[0].endpoints[0].exchange_count, 2);
        assert_eq!(
            map[0].endpoints[0].latest_traffic_id,
            Some(42),
            "latest_traffic_id must track max id regardless of slice ordering"
        );
    }
}
