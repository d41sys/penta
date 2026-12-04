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
            let dup_keys: Vec<String> = headers
                .keys()
                .filter(|k| k.eq_ignore_ascii_case(name))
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
