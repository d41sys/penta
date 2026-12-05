//! Boolean Asset Search DSL (`domain=`, `ip=`, `status_code>=`, `method=`, `AND`/`OR`/`!=`/parens)
//! and hierarchical Site Map tree builder inspired by ARTEX (`db/asset_dsl.go`) and Burp/Caido.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::graph::AssetNode;
use crate::store::TrafficRecord;

#[derive(Debug, Error)]
pub enum DslError {
    #[error("empty search expression")]
    Empty,
    #[error("unexpected token '{0}'")]
    UnexpectedToken(String),
    #[error("unclosed parenthesis in search expression")]
    UnclosedParen,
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
    Predicate {
        field: String,
        op: CmpOp,
        value: String,
    },
    FreeText(String),
}

/// Flattened searchable row representing an asset or endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    let ast = parse_or(&tokens, &mut pos)?;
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
        if ch == '!' && chars.get(i + 1) == Some(&'=') {
            out.push(Token::Op(CmpOp::NotEq));
            i += 2;
            continue;
        }
        if ch == '=' {
            if chars.get(i + 1) == Some(&'=') {
                i += 2;
            } else {
                i += 1;
            }
            out.push(Token::Op(CmpOp::Eq));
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
            while i < chars.len() && chars[i] != quote {
                buf.push(chars[i]);
                i += 1;
            }
            if i < chars.len() {
                i += 1;
            }
            out.push(Token::Word(buf));
            continue;
        }
        let mut buf = String::new();
        while i < chars.len()
            && !chars[i].is_whitespace()
            && !matches!(chars[i], '(' | ')' | '=' | '!' | '>' | '<')
        {
            buf.push(chars[i]);
            i += 1;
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

fn parse_or(tokens: &[Token], pos: &mut usize) -> Result<Expr, DslError> {
    let mut left = parse_and(tokens, pos)?;
    while matches!(tokens.get(*pos), Some(Token::Or)) {
        *pos += 1;
        let right = parse_and(tokens, pos)?;
        left = Expr::Or(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_and(tokens: &[Token], pos: &mut usize) -> Result<Expr, DslError> {
    let mut left = parse_primary(tokens, pos)?;
    while matches!(tokens.get(*pos), Some(Token::And)) {
        *pos += 1;
        let right = parse_primary(tokens, pos)?;
        left = Expr::And(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_primary(tokens: &[Token], pos: &mut usize) -> Result<Expr, DslError> {
    match tokens.get(*pos) {
        Some(Token::LParen) => {
            *pos += 1;
            let inner = parse_or(tokens, pos)?;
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
                    return Ok(Expr::Predicate {
                        field: word.to_ascii_lowercase(),
                        op,
                        value,
                    });
                }
                return Err(DslError::UnexpectedToken(word));
            }
            Ok(Expr::FreeText(word.to_ascii_lowercase()))
        }
        Some(other) => Err(DslError::UnexpectedToken(format!("{other:?}"))),
        None => Err(DslError::Empty),
    }
}

fn eval_expr(expr: &Expr, item: &SearchableAsset) -> bool {
    match expr {
        Expr::And(a, b) => eval_expr(a, item) && eval_expr(b, item),
        Expr::Or(a, b) => eval_expr(a, item) || eval_expr(b, item),
        Expr::FreeText(q) => {
            item.label.to_ascii_lowercase().contains(q)
                || item.domain.to_ascii_lowercase().contains(q)
                || item.ip.to_ascii_lowercase().contains(q)
                || item.technology.to_ascii_lowercase().contains(q)
                || item.kind.to_ascii_lowercase().contains(q)
        }
        Expr::Predicate { field, op, value } => {
            if matches!(field.as_str(), "status_code" | "status" | "port") {
                let actual = if field == "port" {
                    item.port
                } else {
                    item.status_code
                };
                let target = value.parse::<i64>().ok();
                return match (actual, target) {
                    (Some(a), Some(t)) => match op {
                        CmpOp::Eq => a == t,
                        CmpOp::NotEq => a != t,
                        CmpOp::Gt => a > t,
                        CmpOp::Gte => a >= t,
                        CmpOp::Lt => a < t,
                        CmpOp::Lte => a <= t,
                    },
                    _ => false,
                };
            }
            let hay = match field.as_str() {
                "domain" | "host" | "root_domain" => &item.domain,
                "ip" => &item.ip,
                "kind" | "category" => &item.kind,
                "method" => &item.method,
                "technology" | "tech" | "service" => &item.technology,
                _ => &item.label,
            };
            let h = hay.to_ascii_lowercase();
            let v = value.to_ascii_lowercase();
            match op {
                CmpOp::Eq => h.contains(&v),
                CmpOp::NotEq => !h.contains(&v),
                CmpOp::Gt => h > v,
                CmpOp::Gte => h >= v,
                CmpOp::Lt => h < v,
                CmpOp::Lte => h <= v,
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
        let path_only = rec.path.split('?').next().unwrap_or(&rec.path).to_string();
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
        ep.latest_traffic_id = Some(rec.id);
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

    #[test]
    fn dsl_evaluates_boolean_and_numeric_predicates() -> Result<(), Box<dyn std::error::Error>> {
        let items = vec![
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
        ];

        let res = filter_assets_dsl(&items, "(domain=api OR status_code>=400) AND ip!=10.0.0.1")?;
        assert_eq!(res.len(), 2);
        let only_403 = filter_assets_dsl(&items, "status_code>=400 AND method=POST")?;
        assert_eq!(only_403.len(), 1);
        assert_eq!(only_403[0].id, "2");
        Ok(())
    }

    #[test]
    fn site_map_groups_traffic_by_host_and_path() {
        let traffic = vec![
            TrafficRecord {
                id: 1,
                timestamp_ms: 1,
                method: "GET".to_string(),
                host: "api.lab.local".to_string(),
                path: "/api/invoices?page=1".to_string(),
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
                path: "/api/invoices".to_string(),
                status_code: 201,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: "{}".to_string(),
                response_headers_json: "{}".to_string(),
            },
        ];
        let map = build_site_map(&traffic);
        assert_eq!(map.len(), 1);
        assert_eq!(map[0].endpoints.len(), 1);
        assert_eq!(map[0].endpoints[0].methods, vec!["GET", "POST"]);
        assert_eq!(map[0].endpoints[0].exchange_count, 2);
    }
}
