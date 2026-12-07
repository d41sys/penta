//! Compiled HTTP match & rewrite rule engine with per-exchange execution traces.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RewriteError {
    #[error("invalid regex in rule '{rule_id}': {source}")]
    InvalidRegex {
        rule_id: String,
        #[source]
        source: regex::Error,
    },
    #[error("invalid header {field} in rule '{rule_id}': {reason}")]
    InvalidHeader {
        rule_id: String,
        field: &'static str,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewritePhase {
    Request,
    Response,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RewriteMatcher {
    #[serde(default)]
    pub host_regex: Option<String>,
    #[serde(default)]
    pub path_regex: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub status_code: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RewriteAction {
    SetHeader {
        name: String,
        value: String,
    },
    RemoveHeader {
        name: String,
    },
    ReplaceBodyRegex {
        pattern: String,
        replacement: String,
    },
    ReplacePathRegex {
        pattern: String,
        replacement: String,
    },
    SetStatus {
        code: u16,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    #[serde(default = "default_priority")]
    pub priority: i32,
    pub phase: RewritePhase,
    #[serde(default)]
    pub matcher: RewriteMatcher,
    pub actions: Vec<RewriteAction>,
}

const fn default_priority() -> i32 {
    100
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteTraceEntry {
    pub rule_id: String,
    pub rule_name: String,
    pub phase: RewritePhase,
    pub summary: String,
}

#[derive(Debug, Clone)]
enum CompiledAction {
    SetHeader { name: String, value: String },
    RemoveHeader { name: String },
    ReplaceBodyRegex { regex: Regex, replacement: String },
    ReplacePathRegex { regex: Regex, replacement: String },
    SetStatus { code: u16 },
}

#[derive(Debug, Clone)]
struct CompiledRule {
    raw: RewriteRule,
    host_re: Option<Regex>,
    path_re: Option<Regex>,
    actions: Vec<CompiledAction>,
}

impl CompiledRule {
    fn compile(rule: RewriteRule) -> Result<Self, RewriteError> {
        let host_re = match &rule.matcher.host_regex {
            Some(p) if !p.is_empty() => {
                Some(Regex::new(p).map_err(|source| RewriteError::InvalidRegex {
                    rule_id: rule.id.clone(),
                    source,
                })?)
            }
            _ => None,
        };
        let path_re = match &rule.matcher.path_regex {
            Some(p) if !p.is_empty() => {
                Some(Regex::new(p).map_err(|source| RewriteError::InvalidRegex {
                    rule_id: rule.id.clone(),
                    source,
                })?)
            }
            _ => None,
        };
        let mut compiled_actions = Vec::with_capacity(rule.actions.len());
        for action in &rule.actions {
            match action {
                RewriteAction::SetHeader { name, value } => {
                    validate_header_name(&rule.id, name)?;
                    validate_header_value(&rule.id, value)?;
                    compiled_actions.push(CompiledAction::SetHeader {
                        name: name.clone(),
                        value: value.clone(),
                    });
                }
                RewriteAction::RemoveHeader { name } => {
                    compiled_actions.push(CompiledAction::RemoveHeader { name: name.clone() });
                }
                RewriteAction::ReplaceBodyRegex {
                    pattern,
                    replacement,
                } => {
                    let regex =
                        Regex::new(pattern).map_err(|source| RewriteError::InvalidRegex {
                            rule_id: rule.id.clone(),
                            source,
                        })?;
                    compiled_actions.push(CompiledAction::ReplaceBodyRegex {
                        regex,
                        replacement: replacement.clone(),
                    });
                }
                RewriteAction::ReplacePathRegex {
                    pattern,
                    replacement,
                } => {
                    let regex =
                        Regex::new(pattern).map_err(|source| RewriteError::InvalidRegex {
                            rule_id: rule.id.clone(),
                            source,
                        })?;
                    compiled_actions.push(CompiledAction::ReplacePathRegex {
                        regex,
                        replacement: replacement.clone(),
                    });
                }
                RewriteAction::SetStatus { code } => {
                    compiled_actions.push(CompiledAction::SetStatus { code: *code });
                }
            }
        }
        Ok(Self {
            raw: rule,
            host_re,
            path_re,
            actions: compiled_actions,
        })
    }

    fn matches(
        &self,
        phase: RewritePhase,
        method: &str,
        host: &str,
        path: &str,
        status: Option<u16>,
    ) -> bool {
        if !self.raw.enabled {
            return false;
        }
        if self.raw.phase != RewritePhase::Both && self.raw.phase != phase {
            return false;
        }
        if let Some(m) = &self.raw.matcher.method
            && !m.eq_ignore_ascii_case(method)
        {
            return false;
        }
        if let Some(code) = self.raw.matcher.status_code
            && status != Some(code)
        {
            return false;
        }
        if let Some(re) = &self.host_re
            && !re.is_match(host)
        {
            return false;
        }
        if let Some(re) = &self.path_re
            && !re.is_match(path)
        {
            return false;
        }
        true
    }
}

/// Thread-safe compiled rewrite engine shared by the proxy server and Desktop/CLI controllers.
#[derive(Debug, Clone, Default)]
pub struct RewriteEngine {
    rules: Arc<RwLock<Vec<CompiledRule>>>,
}

impl RewriteEngine {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_rule(&self, rule: RewriteRule) -> Result<(), RewriteError> {
        let compiled = CompiledRule::compile(rule)?;
        let mut guard = self
            .rules
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|r| r.raw.id != compiled.raw.id);
        guard.push(compiled);
        guard.sort_by(|a, b| {
            a.raw
                .priority
                .cmp(&b.raw.priority)
                .then_with(|| a.raw.id.cmp(&b.raw.id))
        });
        Ok(())
    }

    pub fn remove_rule(&self, id: &str) -> bool {
        let mut guard = self
            .rules
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = guard.len();
        guard.retain(|r| r.raw.id != id);
        guard.len() < before
    }

    #[must_use]
    pub fn list_rules(&self) -> Vec<RewriteRule> {
        self.rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|r| r.raw.clone())
            .collect()
    }

    /// Apply matching request-phase rewrite rules in priority order.
    pub fn apply_request(
        &self,
        method: &str,
        host: &str,
        path: &mut String,
        headers: &mut BTreeMap<String, String>,
        body: &mut Vec<u8>,
    ) -> Vec<RewriteTraceEntry> {
        let rules = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut trace = Vec::new();
        for rule in &rules {
            if !rule.matches(RewritePhase::Request, method, host, path, None) {
                continue;
            }
            for action in &rule.actions {
                if let Some(desc) = apply_action(action, path, headers, body, None) {
                    trace.push(RewriteTraceEntry {
                        rule_id: rule.raw.id.clone(),
                        rule_name: rule.raw.name.clone(),
                        phase: RewritePhase::Request,
                        summary: desc,
                    });
                }
            }
        }
        trace
    }

    /// Apply matching response-phase rewrite rules in priority order.
    pub fn apply_response(
        &self,
        method: &str,
        host: &str,
        path: &str,
        status: &mut u16,
        headers: &mut BTreeMap<String, String>,
        body: &mut Vec<u8>,
    ) -> Vec<RewriteTraceEntry> {
        let rules = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut trace = Vec::new();
        let mut dummy_path = path.to_string();
        for rule in &rules {
            if !rule.matches(RewritePhase::Response, method, host, path, Some(*status)) {
                continue;
            }
            for action in &rule.actions {
                if let Some(desc) =
                    apply_action(action, &mut dummy_path, headers, body, Some(status))
                {
                    trace.push(RewriteTraceEntry {
                        rule_id: rule.raw.id.clone(),
                        rule_name: rule.raw.name.clone(),
                        phase: RewritePhase::Response,
                        summary: desc,
                    });
                }
            }
        }
        trace
    }

    /// Apply matching request-phase rewrite rules to an HTTP/2 message safely.
    ///
    /// Matches against `:authority` (`authority`) even when no `Host` header is present,
    /// strips any pseudo-header keys and HTTP/1.1 hop-by-hop headers after rewriting,
    /// and normalizes header names to RFC 9113 lowercase.
    pub fn apply_h2_request(
        &self,
        method: &str,
        authority: &str,
        path: &mut String,
        headers: &mut BTreeMap<String, String>,
        body: &mut Vec<u8>,
    ) -> Vec<RewriteTraceEntry> {
        let trace = self.apply_request(method, authority, path, headers, body);
        normalize_h2_rewritten_headers(headers);
        trace
    }

    /// Apply matching response-phase rewrite rules to an HTTP/2 message safely.
    ///
    /// Preserves RFC 9113 invariants: forbids changing the status to `101 Switching Protocols`,
    /// strips pseudo-header keys and HTTP/1.1 hop-by-hop headers, and lowercases header names.
    pub fn apply_h2_response(
        &self,
        method: &str,
        authority: &str,
        path: &str,
        status: &mut u16,
        headers: &mut BTreeMap<String, String>,
        body: &mut Vec<u8>,
    ) -> Vec<RewriteTraceEntry> {
        let prev_status = *status;
        let trace = self.apply_response(method, authority, path, status, headers, body);
        if *status == 101 || !(100..=599).contains(status) {
            *status = prev_status;
        }
        normalize_h2_rewritten_headers(headers);
        trace
    }
}

fn apply_action(
    action: &CompiledAction,
    path: &mut String,
    headers: &mut BTreeMap<String, String>,
    body: &mut Vec<u8>,
    status: Option<&mut u16>,
) -> Option<String> {
    match action {
        CompiledAction::SetHeader { name, value } => {
            if !is_valid_header_name(name) || !is_valid_header_value(value) {
                return None;
            }
            // Remove case-insensitive duplicates first
            let dup_keys: Vec<String> = headers
                .keys()
                .filter(|k| k.eq_ignore_ascii_case(name))
                .cloned()
                .collect();
            for k in dup_keys {
                headers.remove(&k);
            }
            headers.insert(name.clone(), value.clone());
            Some(format!("set header {name}"))
        }
        CompiledAction::RemoveHeader { name } => {
            if name.trim().starts_with(':') {
                return None;
            }
            let dup_keys: Vec<String> = headers
                .keys()
                .filter(|k| !k.starts_with(':') && k.eq_ignore_ascii_case(name))
                .cloned()
                .collect();
            let removed = !dup_keys.is_empty();
            for k in dup_keys {
                headers.remove(&k);
            }
            removed.then(|| format!("removed header {name}"))
        }
        CompiledAction::ReplacePathRegex { regex, replacement } => {
            let updated = regex.replace_all(path, replacement.as_str());
            if updated.as_ref() != path.as_str() {
                *path = updated.into_owned();
                Some(format!("rewrote path -> {path}"))
            } else {
                None
            }
        }
        CompiledAction::ReplaceBodyRegex { regex, replacement } => {
            if let Ok(text) = std::str::from_utf8(body) {
                let updated = regex.replace_all(text, replacement.as_str());
                if updated.as_ref() != text {
                    *body = updated.into_owned().into_bytes();
                    update_content_length(headers, body.len());
                    return Some("rewrote body via regex".to_string());
                }
            }
            None
        }
        CompiledAction::SetStatus { code } => {
            if let Some(st) = status
                && *st != *code
            {
                let old = *st;
                *st = *code;
                return Some(format!("changed status {old} -> {code}"));
            }
            None
        }
    }
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b > 0x20 && b < 0x7f && b != b':' && b != b'\r' && b != b'\n')
}

fn is_valid_header_value(value: &str) -> bool {
    !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn validate_header_name(rule_id: &str, name: &str) -> Result<(), RewriteError> {
    if !is_valid_header_name(name) {
        return Err(RewriteError::InvalidHeader {
            rule_id: rule_id.to_string(),
            field: "name",
            reason: "header name must be a non-empty ASCII token without CR/LF/colon/whitespace"
                .to_string(),
        });
    }
    Ok(())
}

fn validate_header_value(rule_id: &str, value: &str) -> Result<(), RewriteError> {
    if !is_valid_header_value(value) {
        return Err(RewriteError::InvalidHeader {
            rule_id: rule_id.to_string(),
            field: "value",
            reason: "header value must not contain CR, LF, or NUL bytes".to_string(),
        });
    }
    Ok(())
}

fn update_content_length(headers: &mut BTreeMap<String, String>, new_len: usize) {
    let te_keys: Vec<String> = headers
        .keys()
        .filter(|k| k.eq_ignore_ascii_case("transfer-encoding"))
        .cloned()
        .collect();
    for k in te_keys {
        headers.remove(&k);
    }

    let cl_keys: Vec<String> = headers
        .keys()
        .filter(|k| k.eq_ignore_ascii_case("content-length"))
        .cloned()
        .collect();
    let key = cl_keys
        .first()
        .cloned()
        .unwrap_or_else(|| "content-length".to_string());
    for k in cl_keys {
        headers.remove(&k);
    }
    headers.insert(key, new_len.to_string());
}

fn normalize_h2_rewritten_headers(headers: &mut BTreeMap<String, String>) {
    let mut normalized = BTreeMap::new();
    for (name, value) in std::mem::take(headers) {
        if name.starts_with(':') || !is_valid_header_name(&name) || !is_valid_header_value(&value) {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
        ) {
            continue;
        }
        if lower == "te" && !value.trim().eq_ignore_ascii_case("trailers") {
            continue;
        }
        normalized.insert(lower, value);
    }
    *headers = normalized;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_header_rule(id: &str, name: &str, value: &str) -> RewriteRule {
        RewriteRule {
            id: id.to_string(),
            name: "hdr test".to_string(),
            enabled: true,
            priority: 10,
            phase: RewritePhase::Request,
            matcher: RewriteMatcher::default(),
            actions: vec![RewriteAction::SetHeader {
                name: name.to_string(),
                value: value.to_string(),
            }],
        }
    }

    #[test]
    fn rejects_crlf_and_malformed_set_header_rules() {
        let engine = RewriteEngine::new();
        assert!(matches!(
            engine.upsert_rule(set_header_rule("r1", "X-Bad\r\nInjected", "ok")),
            Err(RewriteError::InvalidHeader { field: "name", .. })
        ));
        assert!(matches!(
            engine.upsert_rule(set_header_rule("r2", "X-Ok", "val\r\nX-Evil: 1")),
            Err(RewriteError::InvalidHeader { field: "value", .. })
        ));
        assert!(matches!(
            engine.upsert_rule(set_header_rule("r3", "X-Ok", "val\nnext")),
            Err(RewriteError::InvalidHeader { field: "value", .. })
        ));
        assert!(matches!(
            engine.upsert_rule(set_header_rule("r4", "X-Ok", "val\rnext")),
            Err(RewriteError::InvalidHeader { field: "value", .. })
        ));
        assert!(matches!(
            engine.upsert_rule(set_header_rule("r5", "", "ok")),
            Err(RewriteError::InvalidHeader { field: "name", .. })
        ));
        assert!(matches!(
            engine.upsert_rule(set_header_rule("r6", "X-Bad:Colon", "ok")),
            Err(RewriteError::InvalidHeader { field: "name", .. })
        ));
        assert!(
            engine
                .upsert_rule(set_header_rule("r7", "X-Clean", "value-123"))
                .is_ok()
        );
    }

    #[test]
    fn replace_body_regex_updates_content_length_for_request_and_response()
    -> Result<(), RewriteError> {
        let engine = RewriteEngine::new();
        engine.upsert_rule(RewriteRule {
            id: "body-rw".to_string(),
            name: "Expand body".to_string(),
            enabled: true,
            priority: 10,
            phase: RewritePhase::Both,
            matcher: RewriteMatcher::default(),
            actions: vec![RewriteAction::ReplaceBodyRegex {
                pattern: "hi".to_string(),
                replacement: "hello-expanded-world".to_string(),
            }],
        })?;

        // Request phase
        let mut req_path = "/submit".to_string();
        let mut req_headers = BTreeMap::new();
        req_headers.insert("Content-Length".to_string(), "2".to_string());
        let mut req_body = b"hi".to_vec();
        let req_trace = engine.apply_request(
            "POST",
            "app.local",
            &mut req_path,
            &mut req_headers,
            &mut req_body,
        );
        assert_eq!(req_trace.len(), 1);
        assert_eq!(req_body, b"hello-expanded-world");
        assert_eq!(
            req_headers.get("Content-Length").map(String::as_str),
            Some("20")
        );

        // Response phase (also strips Transfer-Encoding when setting Content-Length)
        let mut status = 200;
        let mut resp_headers = BTreeMap::new();
        resp_headers.insert("Transfer-Encoding".to_string(), "chunked".to_string());
        let mut resp_body = b"say hi!".to_vec();
        let resp_trace = engine.apply_response(
            "GET",
            "app.local",
            "/page",
            &mut status,
            &mut resp_headers,
            &mut resp_body,
        );
        assert_eq!(resp_trace.len(), 1);
        assert_eq!(resp_body, b"say hello-expanded-world!");
        assert!(!resp_headers.contains_key("Transfer-Encoding"));
        assert_eq!(
            resp_headers.get("content-length").map(String::as_str),
            Some("25")
        );

        // Unmatched body does not alter headers
        let mut untouched_headers = BTreeMap::new();
        untouched_headers.insert("Content-Length".to_string(), "4".to_string());
        let mut untouched_body = b"noop".to_vec();
        let no_trace = engine.apply_response(
            "GET",
            "app.local",
            "/page",
            &mut status,
            &mut untouched_headers,
            &mut untouched_body,
        );
        assert!(no_trace.is_empty());
        assert_eq!(
            untouched_headers.get("Content-Length").map(String::as_str),
            Some("4")
        );
        Ok(())
    }
}
