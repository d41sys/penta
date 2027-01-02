//! Compiled HTTP match & rewrite rule engine with per-exchange execution traces.
//!
//! Header values and regex replacements may use `{{name}}` variables: workspace variables set by
//! the operator, and built-ins computed per exchange: `{{timestamp}}` (Unix seconds),
//! `{{timestamp_ms}}`, `{{uuid}}` (random v4), `{{random}}` (16 hex chars). Unknown names stay
//! as written.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use domain::{HeaderList, WorkspaceStore};
use hyper::Method;
use hyper::header::{HeaderName, HeaderValue};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::answer::{Answer, AnswerBody, header_fault};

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
    #[error("invalid answer in rule '{rule_id}': {reason}")]
    InvalidAnswer { rule_id: String, reason: String },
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
    /// Apply only to exchanges whose URL the workspace scope includes.
    #[serde(default)]
    pub in_scope_only: bool,
}

/// One match & replace step. Pattern actions read `pattern` as a regex (replacement may use
/// `$1`) unless `literal` is set, in which case both are plain text.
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
        #[serde(default)]
        literal: bool,
    },
    ReplacePathRegex {
        pattern: String,
        replacement: String,
        #[serde(default)]
        literal: bool,
    },
    /// Runs over each header line as `Name: value`, ignoring case (names arrive lowercased);
    /// a line replaced by nothing is removed.
    ReplaceHeaderRegex {
        pattern: String,
        replacement: String,
        #[serde(default)]
        literal: bool,
    },
    /// Runs over the request line (`GET /path HTTP/1.1`) or the status line
    /// (`HTTP/1.1 200 OK`); the method, target or status code are taken from the result.
    ReplaceFirstLine {
        pattern: String,
        replacement: String,
        #[serde(default)]
        literal: bool,
    },
    SetStatus {
        code: u16,
    },
    /// The client gets this answer and the request is not sent. The first rule that matches the
    /// request as the client made it answers, whatever its phase.
    AnswerWith {
        code: u16,
        #[serde(default)]
        headers: Vec<(String, String)>,
        body: AnswerBody,
    },
}

impl RewriteAction {
    /// The text the action puts into a message.
    fn text(&self) -> Option<&str> {
        match self {
            Self::SetHeader { value: text, .. }
            | Self::ReplaceBodyRegex {
                replacement: text, ..
            }
            | Self::ReplacePathRegex {
                replacement: text, ..
            }
            | Self::ReplaceHeaderRegex {
                replacement: text, ..
            }
            | Self::ReplaceFirstLine {
                replacement: text, ..
            } => Some(text),
            Self::RemoveHeader { .. } | Self::SetStatus { .. } | Self::AnswerWith { .. } => None,
        }
    }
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

/// A compiled pattern action: the regex (escaped when literal) and its replacement.
#[derive(Debug, Clone)]
struct CompiledReplace {
    regex: Regex,
    replacement: String,
    literal: bool,
}

impl CompiledReplace {
    fn new(
        rule_id: &str,
        pattern: &str,
        replacement: &str,
        literal: bool,
        ignore_case: bool,
    ) -> Result<Self, RewriteError> {
        let source = if literal {
            regex::escape(pattern)
        } else {
            pattern.to_string()
        };
        let regex = RegexBuilder::new(&source)
            .case_insensitive(ignore_case)
            .build()
            .map_err(|source| RewriteError::InvalidRegex {
                rule_id: rule_id.to_string(),
                source,
            })?;
        Ok(Self {
            regex,
            replacement: replacement.to_string(),
            literal,
        })
    }

    fn apply<'h>(&self, text: &'h str, vars: &BTreeMap<String, String>) -> Cow<'h, str> {
        if self.literal {
            let replacement = expand(&self.replacement, vars, false);
            self.regex.replace_all(text, regex::NoExpand(&replacement))
        } else {
            let replacement = expand(&self.replacement, vars, true);
            self.regex.replace_all(text, replacement.as_str())
        }
    }
}

#[derive(Debug, Clone)]
enum CompiledAction {
    SetHeader {
        name: String,
        value: String,
    },
    RemoveHeader {
        name: String,
    },
    /// The body need not be text, so its pattern runs on bytes.
    ReplaceBody(CompiledReplace, regex::bytes::Regex),
    ReplacePath(CompiledReplace),
    ReplaceHeaderLines(CompiledReplace),
    ReplaceFirstLine(CompiledReplace),
    SetStatus {
        code: u16,
    },
    /// Given by [`RewriteEngine::answer`]; it changes no message.
    Answer,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    raw: RewriteRule,
    host_re: Option<Regex>,
    path_re: Option<Regex>,
    actions: Vec<CompiledAction>,
}

fn compile_matcher(rule_id: &str, pattern: Option<&String>) -> Result<Option<Regex>, RewriteError> {
    match pattern {
        Some(p) if !p.is_empty() => {
            Regex::new(p)
                .map(Some)
                .map_err(|source| RewriteError::InvalidRegex {
                    rule_id: rule_id.to_string(),
                    source,
                })
        }
        _ => Ok(None),
    }
}

impl CompiledRule {
    fn compile(rule: RewriteRule) -> Result<Self, RewriteError> {
        let host_re = compile_matcher(&rule.id, rule.matcher.host_regex.as_ref())?;
        let path_re = compile_matcher(&rule.id, rule.matcher.path_regex.as_ref())?;
        let mut compiled_actions = Vec::with_capacity(rule.actions.len());
        for action in &rule.actions {
            compiled_actions.push(match action {
                RewriteAction::SetHeader { name, value } => {
                    validate_header_name(&rule.id, name)?;
                    validate_header_value(&rule.id, value)?;
                    CompiledAction::SetHeader {
                        name: name.clone(),
                        value: value.clone(),
                    }
                }
                RewriteAction::RemoveHeader { name } => {
                    validate_header_name(&rule.id, name)?;
                    CompiledAction::RemoveHeader { name: name.clone() }
                }
                RewriteAction::ReplaceBodyRegex {
                    pattern,
                    replacement,
                    literal,
                } => {
                    let compiled =
                        CompiledReplace::new(&rule.id, pattern, replacement, *literal, false)?;
                    let bytes = regex::bytes::RegexBuilder::new(compiled.regex.as_str())
                        .build()
                        .map_err(|source| RewriteError::InvalidRegex {
                            rule_id: rule.id.clone(),
                            source,
                        })?;
                    CompiledAction::ReplaceBody(compiled, bytes)
                }
                RewriteAction::ReplacePathRegex {
                    pattern,
                    replacement,
                    literal,
                } => CompiledAction::ReplacePath(CompiledReplace::new(
                    &rule.id,
                    pattern,
                    replacement,
                    *literal,
                    false,
                )?),
                RewriteAction::ReplaceHeaderRegex {
                    pattern,
                    replacement,
                    literal,
                } => CompiledAction::ReplaceHeaderLines(CompiledReplace::new(
                    &rule.id,
                    pattern,
                    replacement,
                    *literal,
                    // Header names are case-insensitive and arrive lowercased from the wire.
                    true,
                )?),
                RewriteAction::ReplaceFirstLine {
                    pattern,
                    replacement,
                    literal,
                } => CompiledAction::ReplaceFirstLine(CompiledReplace::new(
                    &rule.id,
                    pattern,
                    replacement,
                    *literal,
                    false,
                )?),
                RewriteAction::SetStatus { code } => CompiledAction::SetStatus { code: *code },
                RewriteAction::AnswerWith {
                    code,
                    headers,
                    body,
                } => {
                    let fault = if (200..=599).contains(code) {
                        headers
                            .iter()
                            .find_map(|(name, value)| header_fault(name, value))
                            .or_else(|| body.fault())
                    } else {
                        Some("the status code must be from 200 to 599".to_string())
                    };
                    if let Some(reason) = fault {
                        return Err(RewriteError::InvalidAnswer {
                            rule_id: rule.id.clone(),
                            reason,
                        });
                    }
                    CompiledAction::Answer
                }
            });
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
        in_scope: bool,
    ) -> bool {
        (self.raw.phase == RewritePhase::Both || self.raw.phase == phase)
            && self.covers(method, host, path, status, in_scope)
    }

    fn covers(
        &self,
        method: &str,
        host: &str,
        path: &str,
        status: Option<u16>,
        in_scope: bool,
    ) -> bool {
        if !self.raw.enabled || (self.raw.matcher.in_scope_only && !in_scope) {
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

/// Compile `rule` without installing it: the error a save would hit, with or without a proxy.
pub fn validate_rewrite_rule(rule: &RewriteRule) -> Result<(), RewriteError> {
    CompiledRule::compile(rule.clone()).map(drop)
}

/// Workspace KV key of the operator's rewrite variables (JSON object).
pub const REWRITE_VARIABLES_KV: &str = "rewrite_variables_json";
const MAX_VARIABLES: usize = 200;
const MAX_VARIABLE_VALUE_BYTES: usize = 8 * 1024;
pub(crate) const BUILTIN_VARIABLES: [&str; 4] = ["timestamp", "timestamp_ms", "uuid", "random"];

/// Check names (`[A-Za-z_][A-Za-z0-9_]*`, at most 64, not a built-in), count and value sizes.
pub fn validate_rewrite_variables(vars: &BTreeMap<String, String>) -> Result<(), String> {
    if vars.len() > MAX_VARIABLES {
        return Err(format!("At most {MAX_VARIABLES} variables"));
    }
    for (name, value) in vars {
        let mut chars = name.chars();
        let valid = name.len() <= 64
            && chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            return Err(format!(
                "Variable name '{name}' must be letters, digits and _, starting with a letter or _"
            ));
        }
        if BUILTIN_VARIABLES.contains(&name.as_str()) {
            return Err(format!("'{name}' is a built-in variable"));
        }
        if value.len() > MAX_VARIABLE_VALUE_BYTES {
            return Err(format!(
                "Variable '{name}' is longer than {MAX_VARIABLE_VALUE_BYTES} bytes"
            ));
        }
    }
    Ok(())
}

#[must_use]
pub fn load_rewrite_variables(store: &WorkspaceStore) -> BTreeMap<String, String> {
    store
        .get_kv(REWRITE_VARIABLES_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn save_rewrite_variables(
    store: &WorkspaceStore,
    vars: &BTreeMap<String, String>,
) -> Result<(), String> {
    validate_rewrite_variables(vars)?;
    let raw = serde_json::to_string(vars).map_err(|e| e.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0));
    store
        .set_kv(REWRITE_VARIABLES_KV, &raw, now)
        .map_err(|e| e.to_string())
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0_u8; N];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut out);
    out
}

/// The value of the [`BUILTIN_VARIABLES`] entry `name`, made now.
pub(crate) fn builtin_value(name: &str) -> Option<String> {
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    };
    Some(match name {
        "timestamp" => now().as_secs().to_string(),
        "timestamp_ms" => now().as_millis().to_string(),
        "uuid" => {
            let mut b = random_bytes::<16>();
            b[6] = (b[6] & 0x0f) | 0x40;
            b[8] = (b[8] & 0x3f) | 0x80;
            let h = hex::encode(b);
            format!(
                "{}-{}-{}-{}-{}",
                &h[..8],
                &h[8..12],
                &h[12..16],
                &h[16..20],
                &h[20..]
            )
        }
        "random" => hex::encode(random_bytes::<8>()),
        _ => return None,
    })
}

/// Replace `{{name}}` with workspace or built-in values. With `escape_dollar`, substituted
/// values have `$` doubled so a regex replacement treats them literally.
fn expand(template: &str, vars: &BTreeMap<String, String>, escape_dollar: bool) -> String {
    if !template.contains("{{") {
        return template.to_string();
    }
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let name = after[..end].trim();
        let value = builtin_value(name).or_else(|| vars.get(name).cloned());
        match value {
            Some(v) if escape_dollar => out.push_str(&v.replace('$', "$$")),
            Some(v) => out.push_str(&v),
            None => out.push_str(&rest[start..start + 2 + end + 2]),
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

/// Thread-safe compiled rewrite engine shared by the proxy server and Desktop/CLI controllers.
#[derive(Debug, Clone, Default)]
pub struct RewriteEngine {
    rules: Arc<RwLock<Vec<CompiledRule>>>,
    variables: Arc<RwLock<BTreeMap<String, String>>>,
}

impl RewriteEngine {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the workspace variables used by `{{name}}` placeholders.
    pub fn set_variables(&self, vars: BTreeMap<String, String>) {
        *self
            .variables
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = vars;
    }

    fn variables(&self) -> BTreeMap<String, String> {
        self.variables
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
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

    /// Compile every rule saved in `store` into the engine. Returns one message per rule that
    /// could not be loaded (unreadable JSON or a pattern that no longer compiles).
    #[must_use]
    pub fn load_from_store(&self, store: &WorkspaceStore) -> Vec<String> {
        let rows = match store.list_rewrite_rules() {
            Ok(rows) => rows,
            Err(err) => return vec![format!("could not read match & replace rules: {err}")],
        };
        let mut failures = Vec::new();
        for row in rows {
            let loaded = serde_json::from_str::<RewriteRule>(&row.rule_json)
                .map_err(|e| e.to_string())
                .and_then(|rule| self.upsert_rule(rule).map_err(|e| e.to_string()));
            if let Err(err) = loaded {
                failures.push(format!(
                    "match & replace rule '{}' was not loaded: {err}",
                    row.name
                ));
            }
        }
        failures
    }

    /// The answer of the first rule that gives one to this request, which is then not sent.
    pub(crate) fn answer(
        &self,
        method: &str,
        host: &str,
        path: &str,
        in_scope: bool,
    ) -> Option<Answer> {
        let (rule, code, headers, body) = {
            let rules = self
                .rules
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rules.iter().find_map(|rule| {
                let (code, headers, body) = rule.raw.actions.iter().find_map(|a| match a {
                    RewriteAction::AnswerWith {
                        code,
                        headers,
                        body,
                    } => Some((*code, headers, body)),
                    _ => None,
                })?;
                rule.covers(method, host, path, None, in_scope)
                    .then(|| (rule.raw.name.clone(), code, headers.clone(), body.clone()))
            })?
        };
        let vars = self.variables();
        let mut filled = HeaderList::new();
        for (name, value) in headers {
            filled.push(name, expand(&value, &vars, false));
        }
        Some(Answer {
            rule,
            code,
            headers: filled,
            body: match body {
                AnswerBody::Text { text } => AnswerBody::Text {
                    text: expand(&text, &vars, false),
                },
                other => other,
            },
        })
    }

    /// Apply matching request-phase rewrite rules in priority order. First-line rules may
    /// change `method` and `path`. `in_scope`: the workspace scope includes the request's URL
    /// (rules marked in-scope only skip it otherwise).
    pub fn apply_request(
        &self,
        method: &mut String,
        host: &str,
        path: &mut String,
        headers: &mut HeaderList,
        body: &mut Vec<u8>,
        in_scope: bool,
    ) -> Vec<RewriteTraceEntry> {
        self.request_rules(method, host, path, headers, Some(body), in_scope)
    }

    /// The actions of [`Self::apply_request`] that leave the body alone, for one that stays
    /// packed: a pattern for its text would damage it.
    pub(crate) fn apply_request_head(
        &self,
        method: &mut String,
        host: &str,
        path: &mut String,
        headers: &mut HeaderList,
        in_scope: bool,
    ) -> Vec<RewriteTraceEntry> {
        self.request_rules(method, host, path, headers, None, in_scope)
    }

    fn request_rules(
        &self,
        method: &mut String,
        host: &str,
        path: &mut String,
        headers: &mut HeaderList,
        body: Option<&mut Vec<u8>>,
        in_scope: bool,
    ) -> Vec<RewriteTraceEntry> {
        let rules = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut trace = Vec::new();
        let vars = self.variables();
        let head_only = body.is_none();
        let mut nothing = Vec::new();
        let body = body.unwrap_or(&mut nothing);
        for rule in &rules {
            if !rule.matches(RewritePhase::Request, method, host, path, None, in_scope) {
                continue;
            }
            for action in &rule.actions {
                if head_only && matches!(action, CompiledAction::ReplaceBody(..)) {
                    continue;
                }
                let message = Message {
                    method: &mut *method,
                    path: &mut *path,
                    headers: &mut *headers,
                    body: &mut *body,
                    status: None,
                };
                if let Some(desc) = apply_action(action, &vars, message) {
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

    /// The `{{vault:…}}` handles each enabled rule for requests has in its own text, by rule ID.
    #[must_use]
    pub(crate) fn request_handles(&self) -> BTreeMap<String, BTreeSet<String>> {
        let rules = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let vars = self.variables();
        let mut by_rule = BTreeMap::new();
        for rule in rules.iter().map(|rule| &rule.raw) {
            if !rule.enabled || rule.phase == RewritePhase::Response {
                continue;
            }
            let handles: BTreeSet<String> = rule
                .actions
                .iter()
                .filter_map(RewriteAction::text)
                .flat_map(|text| protect::extract_vault_handles(&expand(text, &vars, false)))
                .collect();
            if !handles.is_empty() {
                by_rule.insert(rule.id.clone(), handles);
            }
        }
        by_rule
    }

    /// Whether an enabled request rule that reads or writes the body matches this request, so
    /// the proxy must unpack a compressed body before [`Self::apply_request`].
    #[must_use]
    pub fn request_body_rule_applies(
        &self,
        method: &str,
        host: &str,
        path: &str,
        in_scope: bool,
    ) -> bool {
        self.body_rule_applies(RewritePhase::Request, method, host, path, None, in_scope)
    }

    /// Whether an enabled response rule that reads or writes the body matches this exchange,
    /// so the proxy must unpack a compressed body before [`Self::apply_response`].
    #[must_use]
    pub fn response_body_rule_applies(
        &self,
        method: &str,
        host: &str,
        path: &str,
        status: u16,
        in_scope: bool,
    ) -> bool {
        let status = Some(status);
        self.body_rule_applies(RewritePhase::Response, method, host, path, status, in_scope)
    }

    fn body_rule_applies(
        &self,
        phase: RewritePhase,
        method: &str,
        host: &str,
        path: &str,
        status: Option<u16>,
        in_scope: bool,
    ) -> bool {
        self.rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|rule| {
                rule.actions
                    .iter()
                    .any(|a| matches!(a, CompiledAction::ReplaceBody(..)))
                    && rule.matches(phase, method, host, path, status, in_scope)
            })
    }

    /// Apply matching response-phase rewrite rules in priority order; `in_scope` as for
    /// [`Self::apply_request`].
    #[allow(clippy::too_many_arguments)]
    pub fn apply_response(
        &self,
        method: &str,
        host: &str,
        path: &str,
        status: &mut u16,
        headers: &mut HeaderList,
        body: &mut Vec<u8>,
        in_scope: bool,
    ) -> Vec<RewriteTraceEntry> {
        self.response_rules(method, host, path, status, headers, Some(body), in_scope)
    }

    /// The status and header actions of [`Self::apply_response`], for a response whose body is
    /// not here or stays packed: a body pattern that matches nothing (`$`) would still write one.
    pub(crate) fn apply_response_head(
        &self,
        method: &str,
        host: &str,
        path: &str,
        status: &mut u16,
        headers: &mut HeaderList,
        in_scope: bool,
    ) -> Vec<RewriteTraceEntry> {
        self.response_rules(method, host, path, status, headers, None, in_scope)
    }

    #[allow(clippy::too_many_arguments)]
    fn response_rules(
        &self,
        method: &str,
        host: &str,
        path: &str,
        status: &mut u16,
        headers: &mut HeaderList,
        body: Option<&mut Vec<u8>>,
        in_scope: bool,
    ) -> Vec<RewriteTraceEntry> {
        let rules = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut trace = Vec::new();
        let vars = self.variables();
        let mut method = method.to_string();
        let mut path_copy = path.to_string();
        let head_only = body.is_none();
        let mut nothing = Vec::new();
        let body = body.unwrap_or(&mut nothing);
        for rule in &rules {
            if !rule.matches(
                RewritePhase::Response,
                &method,
                host,
                path,
                Some(*status),
                in_scope,
            ) {
                continue;
            }
            for action in &rule.actions {
                if head_only && matches!(action, CompiledAction::ReplaceBody(..)) {
                    continue;
                }
                let message = Message {
                    method: &mut method,
                    path: &mut path_copy,
                    headers: &mut *headers,
                    body: &mut *body,
                    status: Some(&mut *status),
                };
                if let Some(desc) = apply_action(action, &vars, message) {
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

/// The parts of one message an action may change; `status` is `Some` for responses.
struct Message<'a> {
    method: &'a mut String,
    path: &'a mut String,
    headers: &'a mut HeaderList,
    body: &'a mut Vec<u8>,
    status: Option<&'a mut u16>,
}

fn apply_action(
    action: &CompiledAction,
    vars: &BTreeMap<String, String>,
    msg: Message<'_>,
) -> Option<String> {
    match action {
        CompiledAction::Answer => None,
        CompiledAction::SetHeader { name, value } => {
            let value = &expand(value, vars, false);
            if !is_valid_header_name(name) || !is_valid_header_value(value) {
                return None;
            }
            msg.headers.set(name, value.clone());
            Some(format!("set header {name}"))
        }
        CompiledAction::RemoveHeader { name } => {
            (msg.headers.remove(name) > 0).then(|| format!("removed header {name}"))
        }
        CompiledAction::ReplacePath(rep) => {
            let updated = rep.apply(msg.path, vars);
            if updated.as_ref() == msg.path.as_str() {
                return None;
            }
            *msg.path = updated.into_owned();
            Some(format!("rewrote path -> {}", msg.path))
        }
        CompiledAction::ReplaceBody(rep, bytes) => {
            let updated = if rep.literal {
                let replacement = expand(&rep.replacement, vars, false);
                bytes.replace_all(msg.body, regex::bytes::NoExpand(replacement.as_bytes()))
            } else {
                let replacement = expand(&rep.replacement, vars, true);
                bytes.replace_all(msg.body, replacement.as_bytes())
            };
            if updated.as_ref() == msg.body.as_slice() {
                return None;
            }
            *msg.body = updated.into_owned();
            update_content_length(msg.headers, msg.body.len());
            Some("rewrote body".to_string())
        }
        CompiledAction::ReplaceHeaderLines(rep) => replace_header_lines(rep, vars, msg.headers),
        CompiledAction::ReplaceFirstLine(rep) => match msg.status {
            Some(status) => replace_status_line(rep, vars, status),
            None => replace_request_line(rep, vars, msg.method, msg.path),
        },
        CompiledAction::SetStatus { code } => {
            if let Some(st) = msg.status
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

/// Run `rep` over every `Name: value` line, repeats included. An empty result drops the line;
/// a result that is not a valid header line keeps the original.
fn replace_header_lines(
    rep: &CompiledReplace,
    vars: &BTreeMap<String, String>,
    headers: &mut HeaderList,
) -> Option<String> {
    let mut changed = 0_usize;
    let mut out = HeaderList::new();
    for (name, value) in headers.iter() {
        let line = format!("{name}: {value}");
        let updated = rep.apply(&line, vars);
        if updated.as_ref() == line {
            out.push(name, value);
            continue;
        }
        let updated = updated.trim();
        if updated.is_empty() {
            changed += 1;
            continue;
        }
        match updated.split_once(':') {
            Some((new_name, new_value))
                if is_valid_header_name(new_name.trim())
                    && is_valid_header_value(new_value.trim()) =>
            {
                out.push(new_name.trim(), new_value.trim());
                changed += 1;
            }
            _ => out.push(name, value),
        }
    }
    if changed == 0 {
        return None;
    }
    *headers = out;
    Some(format!("rewrote {changed} header line(s)"))
}

/// Run `rep` over `METHOD target HTTP/1.1`; the new method and target apply when the result
/// still has that shape.
fn replace_request_line(
    rep: &CompiledReplace,
    vars: &BTreeMap<String, String>,
    method: &mut String,
    path: &mut String,
) -> Option<String> {
    let line = format!("{method} {path} HTTP/1.1");
    let updated = rep.apply(&line, vars);
    if updated.as_ref() == line {
        return None;
    }
    let mut parts = updated.split_whitespace();
    let (new_method, new_path) = (parts.next()?, parts.next()?);
    if Method::from_bytes(new_method.as_bytes()).is_err() || !new_path.starts_with('/') {
        return None;
    }
    *method = new_method.to_string();
    *path = new_path.to_string();
    Some(format!("rewrote request line -> {method} {path}"))
}

/// Run `rep` over `HTTP/1.1 <code> <reason>`; the status code applies when the result has one.
fn replace_status_line(
    rep: &CompiledReplace,
    vars: &BTreeMap<String, String>,
    status: &mut u16,
) -> Option<String> {
    let reason = hyper::StatusCode::from_u16(*status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("");
    let line = format!("HTTP/1.1 {status} {reason}");
    let updated = rep.apply(line.trim_end(), vars);
    if updated.as_ref() == line.trim_end() {
        return None;
    }
    let code = updated
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()
        .filter(|c| (100..=999).contains(c))?;
    let old = *status;
    *status = code;
    Some(format!("rewrote status line {old} -> {code}"))
}

fn is_valid_header_name(name: &str) -> bool {
    HeaderName::from_bytes(name.as_bytes()).is_ok()
}

fn is_valid_header_value(value: &str) -> bool {
    HeaderValue::from_bytes(value.as_bytes()).is_ok()
}

fn validate_header_name(rule_id: &str, name: &str) -> Result<(), RewriteError> {
    if !is_valid_header_name(name) {
        return Err(RewriteError::InvalidHeader {
            rule_id: rule_id.to_string(),
            field: "name",
            reason: format!("'{name}' cannot be the name of a header"),
        });
    }
    Ok(())
}

fn validate_header_value(rule_id: &str, value: &str) -> Result<(), RewriteError> {
    if !is_valid_header_value(value) {
        return Err(RewriteError::InvalidHeader {
            rule_id: rule_id.to_string(),
            field: "value",
            reason: "header value must not have a line break or a control character".to_string(),
        });
    }
    Ok(())
}

fn update_content_length(headers: &mut HeaderList, new_len: usize) {
    headers.remove("transfer-encoding");
    headers.set("content-length", new_len.to_string());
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
    fn variables_expand_in_headers_and_replacements() -> Result<(), RewriteError> {
        let engine = RewriteEngine::new();
        engine.set_variables(BTreeMap::from([
            ("token".to_string(), "abc$1".to_string()),
            ("evil".to_string(), "x\r\ny".to_string()),
        ]));
        engine.upsert_rule(set_header_rule("h", "Authorization", "Bearer {{token}}"))?;
        engine.upsert_rule(set_header_rule("u", "X-Request-Id", "{{uuid}}"))?;
        engine.upsert_rule(set_header_rule("t", "X-Ts", "{{timestamp}} {{missing}}"))?;
        engine.upsert_rule(set_header_rule("e", "X-Evil", "{{evil}}"))?;
        engine.upsert_rule(RewriteRule {
            actions: vec![RewriteAction::ReplaceBodyRegex {
                pattern: "(user)=\\w+".to_string(),
                replacement: "$1={{token}}".to_string(),
                literal: false,
            }],
            ..set_header_rule("b", "X", "y")
        })?;
        let mut path = "/".to_string();
        let mut headers = HeaderList::new();
        let mut body = b"user=bob".to_vec();
        engine.apply_request(
            &mut "POST".to_string(),
            "h",
            &mut path,
            &mut headers,
            &mut body,
            true,
        );
        assert_eq!(headers.get("Authorization"), Some("Bearer abc$1"));
        let id = headers.get("X-Request-Id").unwrap_or_default().to_string();
        assert_eq!((id.len(), &id[14..15]), (36, "4"), "{id}");
        let ts = headers.get("X-Ts").unwrap_or_default().to_string();
        assert!(ts.ends_with(" {{missing}}") && ts.len() > 12, "{ts}");
        assert!(
            !headers.contains("X-Evil"),
            "a CR/LF variable must not inject a header"
        );
        assert_eq!(
            body, b"user=abc$1",
            "variable $ is literal, $1 still expands"
        );
        Ok(())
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
                literal: false,
            }],
        })?;

        // Request phase
        let mut req_path = "/submit".to_string();
        let mut req_headers: HeaderList = [("Content-Length", "2")].into_iter().collect();
        let mut req_body = b"hi".to_vec();
        let req_trace = engine.apply_request(
            &mut "POST".to_string(),
            "app.local",
            &mut req_path,
            &mut req_headers,
            &mut req_body,
            true,
        );
        assert_eq!(req_trace.len(), 1);
        assert_eq!(req_body, b"hello-expanded-world");
        assert_eq!(req_headers.get("Content-Length"), Some("20"));

        // Response phase (also strips Transfer-Encoding when setting Content-Length)
        let mut status = 200;
        let mut resp_headers: HeaderList = [("Transfer-Encoding", "chunked")].into_iter().collect();
        let mut resp_body = b"say hi!".to_vec();
        let resp_trace = engine.apply_response(
            "GET",
            "app.local",
            "/page",
            &mut status,
            &mut resp_headers,
            &mut resp_body,
            true,
        );
        assert_eq!(resp_trace.len(), 1);
        assert_eq!(resp_body, b"say hello-expanded-world!");
        assert!(!resp_headers.contains("Transfer-Encoding"));
        assert_eq!(resp_headers.get("content-length"), Some("25"));

        // Unmatched body does not alter headers
        let mut untouched_headers: HeaderList = [("Content-Length", "4")].into_iter().collect();
        let mut untouched_body = b"noop".to_vec();
        let no_trace = engine.apply_response(
            "GET",
            "app.local",
            "/page",
            &mut status,
            &mut untouched_headers,
            &mut untouched_body,
            true,
        );
        assert!(no_trace.is_empty());
        assert_eq!(untouched_headers.get("Content-Length"), Some("4"));
        Ok(())
    }

    fn action_rule(id: &str, phase: RewritePhase, action: RewriteAction) -> RewriteRule {
        RewriteRule {
            phase,
            actions: vec![action],
            ..set_header_rule(id, "X", "y")
        }
    }

    #[test]
    fn header_line_rule_rewrites_and_removes_every_repeat() -> Result<(), RewriteError> {
        let engine = RewriteEngine::new();
        engine.upsert_rule(action_rule(
            "ua",
            RewritePhase::Request,
            RewriteAction::ReplaceHeaderRegex {
                pattern: "^User-Agent: .*$".to_string(),
                replacement: "User-Agent: penta".to_string(),
                literal: false,
            },
        ))?;
        engine.upsert_rule(action_rule(
            "drop",
            RewritePhase::Request,
            RewriteAction::ReplaceHeaderRegex {
                pattern: "X-Debug: on".to_string(),
                replacement: String::new(),
                literal: true,
            },
        ))?;
        let mut headers: HeaderList = [
            ("User-Agent", "a"),
            ("x-debug", "on"),
            ("Accept", "*/*"),
            ("user-agent", "b"),
            ("X-Debug", "on"),
        ]
        .into_iter()
        .collect();
        engine.apply_request(
            &mut "GET".to_string(),
            "h",
            &mut "/".to_string(),
            &mut headers,
            &mut Vec::new(),
            true,
        );
        let lines: Vec<(&str, &str)> = headers.iter().collect();
        assert_eq!(
            lines,
            [
                ("User-Agent", "penta"),
                ("Accept", "*/*"),
                ("User-Agent", "penta")
            ],
            "names match in any case; an empty result drops both X-Debug lines"
        );
        Ok(())
    }

    #[test]
    fn literal_pattern_and_first_lines() -> Result<(), RewriteError> {
        let engine = RewriteEngine::new();
        engine.upsert_rule(action_rule(
            "lit",
            RewritePhase::Both,
            RewriteAction::ReplaceBodyRegex {
                pattern: "a.b(".to_string(),
                replacement: "$0".to_string(),
                literal: true,
            },
        ))?;
        engine.upsert_rule(action_rule(
            "line",
            RewritePhase::Both,
            RewriteAction::ReplaceFirstLine {
                pattern: r"^GET /v1/|^HTTP/1\.1 403".to_string(),
                replacement: "DELETE /v2/".to_string(),
                literal: false,
            },
        ))?;
        let (mut method, mut path, mut body) = (
            "GET".to_string(),
            "/v1/users?id=1".to_string(),
            b"a.b( axb(".to_vec(),
        );
        engine.apply_request(
            &mut method,
            "h",
            &mut path,
            &mut HeaderList::new(),
            &mut body,
            true,
        );
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("DELETE", "/v2/users?id=1")
        );
        assert_eq!(body, b"$0 axb(");

        let mut status = 403;
        engine.apply_response(
            "GET",
            "h",
            "/",
            &mut status,
            &mut HeaderList::new(),
            &mut Vec::new(),
            true,
        );
        assert_eq!(status, 403, "a status line left without a code is ignored");
        assert!(matches!(
            validate_rewrite_rule(&action_rule(
                "bad",
                RewritePhase::Request,
                RewriteAction::ReplaceHeaderRegex {
                    pattern: "(".to_string(),
                    replacement: String::new(),
                    literal: false,
                },
            )),
            Err(RewriteError::InvalidRegex { .. })
        ));
        Ok(())
    }
}
