//! Deterministic effect-class gate: every tool call gets one [`EffectClass`] from fixed rules,
//! and the engagement's [`EffectRules`] map the class to allow, ask or block.
//!
//! Classification never looks at model output or free text beyond the call itself: an HTTP
//! method and path, a plugin manifest declaration, or the parsed shell command. Anything it
//! cannot read is `Mutate` (fail closed), never `Read`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::approval_rules::ApprovalRuleAction;
use crate::scope::{ActionRisk, PolicyDecision, ScopePolicy};
use crate::shell_ast::{classify_shell, evaluate_shell_command_with_policy};

/// What a tool call can do to the target. `Ord` is severity, lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectClass {
    Read,
    Mutate,
    Noisy,
    Destructive,
    Irreversible,
}

impl EffectClass {
    pub const ALL: [Self; 5] = [
        Self::Read,
        Self::Mutate,
        Self::Noisy,
        Self::Destructive,
        Self::Irreversible,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Mutate => "mutate",
            Self::Noisy => "noisy",
            Self::Destructive => "destructive",
            Self::Irreversible => "irreversible",
        }
    }

    /// One step more severe, for a call whose endpoint names a dangerous operation.
    const fn raised(self) -> Self {
        match self {
            Self::Read => Self::Mutate,
            Self::Mutate | Self::Noisy => Self::Destructive,
            Self::Destructive | Self::Irreversible => Self::Irreversible,
        }
    }
}

/// What the gate does with a class. `Ord`: `Allow` < `Warn` < `Ask` < `Block`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectAction {
    Allow,
    /// Runs without approval; the run logs the call and tells the model it was flagged.
    Warn,
    Ask,
    Block,
}

/// The action for each class. A class the rules do not name gets the default, never `Allow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "BTreeMap<EffectClass, EffectAction>")]
pub struct EffectRules(BTreeMap<EffectClass, EffectAction>);

const fn default_action(class: EffectClass) -> EffectAction {
    match class {
        EffectClass::Read => EffectAction::Allow,
        EffectClass::Mutate | EffectClass::Noisy => EffectAction::Ask,
        EffectClass::Destructive | EffectClass::Irreversible => EffectAction::Block,
    }
}

impl Default for EffectRules {
    fn default() -> Self {
        Self(EffectClass::ALL.map(|c| (c, default_action(c))).into())
    }
}

impl From<BTreeMap<EffectClass, EffectAction>> for EffectRules {
    fn from(mut given: BTreeMap<EffectClass, EffectAction>) -> Self {
        for class in EffectClass::ALL {
            given.entry(class).or_insert_with(|| default_action(class));
        }
        Self(given)
    }
}

impl EffectRules {
    #[must_use]
    pub fn action(&self, class: EffectClass) -> EffectAction {
        self.0
            .get(&class)
            .copied()
            .unwrap_or_else(|| default_action(class))
    }

    /// These rules with `class` set to `action`.
    #[must_use]
    pub fn with(mut self, class: EffectClass, action: EffectAction) -> Self {
        self.0.insert(class, action);
        self
    }
}

/// One tool call, as the gate sees it before dispatch.
#[derive(Debug, Clone, Copy)]
pub enum ToolAction<'a> {
    Http {
        method: &'a str,
        url: &'a str,
        headers: &'a [(String, String)],
        body: Option<&'a [u8]>,
    },
    /// `manifest_effect` is the highest class the plugin manifest declares for the action;
    /// `None` (undeclared) counts as `Mutate`.
    Plugin {
        manifest_effect: Option<EffectClass>,
        action: &'a str,
        argv: &'a [String],
    },
    Shell {
        command: &'a str,
    },
    /// A remote tool; `declared` is what its server pin says it does.
    Mcp {
        tool: &'a str,
        declared: Option<EffectClass>,
    },
    /// A tool Penta itself provides (a native engine or one action of an installed plugin).
    /// `class` is what the tool's descriptor declares and `lines` what the operator is shown:
    /// the argument values, with secrets already left out.
    Native {
        tool: &'a str,
        class: EffectClass,
        lines: &'a [String],
    },
}

/// What an operator is shown before approving: exactly what will be sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionPreview {
    pub title: String,
    pub lines: Vec<String>,
    /// Something was cut off: the operator did not see all of it.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectVerdict {
    pub class: EffectClass,
    pub action: EffectAction,
    pub reason: String,
    /// Present unless the call is blocked.
    pub preview: Option<ActionPreview>,
}

impl EffectVerdict {
    /// The action after the operator's saved approval rules. A rule can turn `Ask` into
    /// `Allow` (or tighten it to `Block`); it can never turn `Block` into anything else, and it
    /// leaves `Warn` as it is.
    #[must_use]
    pub fn with_approval_rule(&self, rule: Option<ApprovalRuleAction>) -> EffectAction {
        match (self.action, rule) {
            (EffectAction::Block, _) | (_, Some(ApprovalRuleAction::Deny)) => EffectAction::Block,
            (EffectAction::Ask, Some(ApprovalRuleAction::Allow)) => EffectAction::Allow,
            (action, _) => action,
        }
    }
}

const MAX_PREVIEW_URL_BYTES: usize = 2048;
const MAX_PREVIEW_BODY_BYTES: usize = 1024;
const MAX_PREVIEW_HEADERS: usize = 32;
const MAX_PREVIEW_TEXT_BYTES: usize = 4096;

/// Words in a URL path that name an operation that is hard to take back.
const RISKY_PATH_WORDS: &[&str] = &[
    "logout",
    "signout",
    "delete",
    "destroy",
    "drop",
    "reset",
    "remove",
    "purge",
    "wipe",
    "payment",
    "payments",
    "pay",
    "checkout",
    "transfer",
    "refund",
    "terminate",
    "revoke",
];

/// Header names whose value is never shown.
const SECRET_HEADER_WORDS: &[&str] = &[
    "authorization",
    "cookie",
    "token",
    "secret",
    "password",
    "api-key",
    "apikey",
    "x-api",
    "session",
    "credential",
];

/// Header names that make a server treat the request as another method.
const METHOD_OVERRIDE_HEADERS: &[&str] = &[
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

fn method_class(method: &str) -> EffectClass {
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => EffectClass::Read,
        "DELETE" => EffectClass::Destructive,
        _ => EffectClass::Mutate,
    }
}

/// `%`-decoded twice, so a double-encoded `%2564elete` is read as `delete`.
fn percent_decoded(text: &str) -> String {
    fn once(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            let hex = |b: u8| char::from(b).to_digit(16);
            if bytes[i] == b'%'
                && let (Some(&h), Some(&l)) = (bytes.get(i + 1), bytes.get(i + 2))
                && let (Some(h), Some(l)) = (hex(h), hex(l))
                && let Ok(byte) = u8::try_from(h * 16 + l)
            {
                out.push(byte);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    once(&once(text))
}

/// The risky word `path` names, as a whole word: words split at punctuation and at camel-case
/// humps (`deleteUser`, `account_delete`), not inside a longer word (`removable`).
fn risky_word(path: &str) -> Option<&'static str> {
    let decoded = percent_decoded(path);
    let mut spaced = String::with_capacity(decoded.len() + 8);
    let mut prev_lower = false;
    for c in decoded.chars() {
        if c.is_ascii_uppercase() && prev_lower {
            spaced.push(' ');
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        spaced.push(c.to_ascii_lowercase());
    }
    spaced
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find_map(|word| {
            RISKY_PATH_WORDS
                .iter()
                .copied()
                .find(|risky| *risky == word)
        })
}

/// The method a request asks for through a header, the `_method` query parameter or a form or
/// JSON body field, when it names one.
fn overridden_methods(
    parsed: Option<&url::Url>,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (name, value) in headers {
        if METHOD_OVERRIDE_HEADERS.contains(&name.trim().to_ascii_lowercase().as_str()) {
            out.push(value.clone());
        }
    }
    if let Some(u) = parsed {
        out.extend(
            u.query_pairs()
                .filter(|(k, _)| k.eq_ignore_ascii_case("_method"))
                .map(|(_, v)| v.into_owned()),
        );
    }
    if let Some(bytes) = body {
        out.extend(
            url::form_urlencoded::parse(bytes)
                .filter(|(k, _)| k.eq_ignore_ascii_case("_method"))
                .map(|(_, v)| v.into_owned()),
        );
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(bytes) {
            out.extend(
                map.iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("_method"))
                    .filter_map(|(_, v)| v.as_str().map(str::to_string)),
            );
        }
    }
    out
}

fn classify_http(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> (EffectClass, String) {
    let method = method.trim().to_ascii_uppercase();
    let parsed = url::Url::parse(url).ok();
    let mut base = method_class(&method);
    let mut label = format!("{method} request");
    for over in overridden_methods(parsed.as_ref(), headers, body) {
        let class = method_class(&over);
        if class > base {
            base = class;
            label = format!(
                "{method} request that asks to be handled as {}",
                over.trim().to_ascii_uppercase()
            );
        }
    }
    let path = parsed.as_ref().map_or_else(
        || url.split(['?', '#']).next().unwrap_or(url).to_string(),
        |u| u.path().to_string(),
    );
    match risky_word(&path) {
        Some(word) => (
            base.raised(),
            format!("{method} on an endpoint that names '{word}'"),
        ),
        None => (base, label),
    }
}

/// The class of `action` and why. Deterministic.
#[must_use]
pub fn classify(action: &ToolAction<'_>) -> (EffectClass, String) {
    match action {
        ToolAction::Http {
            method,
            url,
            headers,
            body,
        } => classify_http(method, url, headers, *body),
        ToolAction::Plugin {
            manifest_effect,
            action,
            ..
        } => manifest_effect.map_or_else(
            || {
                (
                    EffectClass::Mutate,
                    format!("plugin action '{action}' declares no effect; treated as mutating"),
                )
            },
            |class| {
                (
                    class,
                    format!("plugin action '{action}' declares {}", class.as_str()),
                )
            },
        ),
        ToolAction::Shell { command } => classify_shell(command),
        ToolAction::Native { tool, class, .. } => {
            (*class, format!("tool '{tool}' declares {}", class.as_str()))
        }
        ToolAction::Mcp { tool, declared } => declared.map_or_else(
            || {
                (
                    EffectClass::Mutate,
                    format!("tool '{tool}' declares no effect; treated as mutating"),
                )
            },
            |class| (class, format!("tool '{tool}' declares {}", class.as_str())),
        ),
    }
}

fn cut(text: &str, max: usize) -> (String, bool) {
    if text.len() <= max {
        return (text.to_string(), false);
    }
    let end = (0..=max)
        .rev()
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(0);
    (text[..end].to_string(), true)
}

fn header_is_secret(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SECRET_HEADER_WORDS.iter().any(|w| lower.contains(w))
}

fn preview(action: &ToolAction<'_>, reason: &str) -> ActionPreview {
    let mut truncated = false;
    let mut lines = Vec::new();
    let title = match action {
        ToolAction::Http {
            method,
            url,
            headers,
            body,
        } => {
            let (shown, cut_url) = cut(url, MAX_PREVIEW_URL_BYTES);
            truncated |= cut_url;
            lines.push(format!("{} {shown}", method.trim().to_ascii_uppercase()));
            for (name, value) in headers.iter().take(MAX_PREVIEW_HEADERS) {
                let value = if header_is_secret(name) {
                    "****"
                } else {
                    value
                };
                lines.push(format!("{name}: {value}"));
            }
            truncated |= headers.len() > MAX_PREVIEW_HEADERS;
            if let Some(body) = body.filter(|b| !b.is_empty()) {
                let take = body.len().min(MAX_PREVIEW_BODY_BYTES);
                truncated |= body.len() > take;
                lines.push(format!(
                    "body ({} bytes): {}",
                    body.len(),
                    String::from_utf8_lossy(&body[..take])
                ));
            }
            "HTTP request".to_string()
        }
        ToolAction::Plugin { action, argv, .. } => {
            let (shown, was_cut) = cut(&shell_words::join(argv.iter()), MAX_PREVIEW_TEXT_BYTES);
            truncated |= was_cut;
            lines.push(shown);
            format!("Plugin action {action}")
        }
        ToolAction::Shell { command } => {
            let (shown, was_cut) = cut(command, MAX_PREVIEW_TEXT_BYTES);
            truncated |= was_cut;
            lines.push(shown);
            "Shell command".to_string()
        }
        ToolAction::Mcp { tool, .. } => format!("Remote tool {tool}"),
        ToolAction::Native {
            tool, lines: shown, ..
        } => {
            for line in shown.iter().take(MAX_PREVIEW_HEADERS) {
                let (line, was_cut) = cut(line, MAX_PREVIEW_TEXT_BYTES);
                truncated |= was_cut;
                lines.push(line);
            }
            truncated |= shown.len() > MAX_PREVIEW_HEADERS;
            format!("Tool {tool}")
        }
    };
    lines.push(format!("why: {reason}"));
    ActionPreview {
        title,
        lines,
        truncated,
    }
}

/// Scope's own refusal or approval demand for this call, before any effect rule.
fn scope_decision(action: &ToolAction<'_>, scope: &ScopePolicy) -> PolicyDecision {
    match action {
        ToolAction::Http { method, url, .. } => {
            scope.evaluate_url(url, ActionRisk::from_http_method(method))
        }
        ToolAction::Shell { command } => evaluate_shell_command_with_policy(command, scope),
        ToolAction::Plugin { .. } | ToolAction::Mcp { .. } | ToolAction::Native { .. } => {
            PolicyDecision::Allow
        }
    }
}

/// Classify `action`, then decide it: host scope and the passive lock refuse first, then the
/// `rules` map the class to an action. A call whose preview was cut off is never allowed
/// without asking.
#[must_use]
pub fn evaluate_effect(
    action: &ToolAction<'_>,
    rules: &EffectRules,
    scope: &ScopePolicy,
) -> EffectVerdict {
    let (class, why) = classify(action);
    let blocked = |reason: String| EffectVerdict {
        class,
        action: EffectAction::Block,
        reason,
        preview: None,
    };
    if scope.passive_only_lock() && class != EffectClass::Read {
        return blocked(format!(
            "passive-only lock is active: {} call refused ({why})",
            class.as_str()
        ));
    }
    let scope_ask = match scope_decision(action, scope) {
        PolicyDecision::Deny { reason } => return blocked(reason),
        PolicyDecision::RequireApproval { reason } => Some(reason),
        PolicyDecision::Allow => None,
    };
    let mut chosen = rules.action(class);
    let mut reason = format!("{}: {why}", class.as_str());
    let shown = preview(action, &why);
    if chosen == EffectAction::Block {
        return blocked(format!("{reason}; blocked by the engagement rules"));
    }
    if chosen < EffectAction::Ask && shown.truncated {
        chosen = EffectAction::Ask;
        reason.push_str("; preview truncated");
    }
    if chosen < EffectAction::Ask
        && let Some(why_ask) = scope_ask
    {
        chosen = EffectAction::Ask;
        reason = format!("{reason}; {why_ask}");
    }
    EffectVerdict {
        class,
        action: chosen,
        reason,
        preview: Some(shown),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn lab_scope() -> ScopePolicy {
        ScopePolicy::new(vec!["app.example".into()], vec![], false)
    }

    fn http<'a>(method: &'a str, url: &'a str, body: Option<&'a [u8]>) -> ToolAction<'a> {
        ToolAction::Http {
            method,
            url,
            headers: &[],
            body,
        }
    }

    #[test]
    fn a_method_override_or_an_obfuscated_path_raises_the_class() {
        let class = |method: &str, url: &str, headers: &[(String, String)], body: Option<&[u8]>| {
            classify(&ToolAction::Http {
                method,
                url,
                headers,
                body,
            })
            .0
        };
        let over = [("X-HTTP-Method-Override".to_string(), "DELETE".to_string())];
        assert_eq!(
            class("GET", "https://a.example/x", &[], None),
            EffectClass::Read
        );
        assert_eq!(
            class("GET", "https://a.example/x", &over, None),
            EffectClass::Destructive
        );
        assert_eq!(
            class("GET", "https://a.example/x?_method=DELETE", &[], None),
            EffectClass::Destructive
        );
        assert_eq!(
            class(
                "POST",
                "https://a.example/x",
                &[],
                Some(b"_method=DELETE&a=1")
            ),
            EffectClass::Destructive
        );
        assert!(class("GET", "https://a.example/%64elete/1", &[], None) > EffectClass::Read);
        assert!(class("GET", "https://a.example/%2564elete/1", &[], None) > EffectClass::Read);
        assert!(class("GET", "https://a.example/api/deleteUser", &[], None) > EffectClass::Read);
        assert!(class("GET", "https://a.example/account_delete", &[], None) > EffectClass::Read);
        assert_eq!(
            class("GET", "https://a.example/payload", &[], None),
            EffectClass::Read
        );
        assert_eq!(
            class("GET", "https://a.example/dropdown", &[], None),
            EffectClass::Read
        );
    }

    #[test]
    fn post_asks_with_a_preview_of_what_is_sent() {
        let body = b"name=x";
        let headers = vec![
            ("Content-Type".to_string(), "text/plain".to_string()),
            ("Authorization".to_string(), "Bearer s3cret".to_string()),
        ];
        let call = ToolAction::Http {
            method: "post",
            url: "https://app.example/api/items",
            headers: &headers,
            body: Some(body),
        };
        let v = evaluate_effect(&call, &EffectRules::default(), &lab_scope());
        assert_eq!(v.class, EffectClass::Mutate);
        assert_eq!(v.action, EffectAction::Ask);
        let p = v.preview.expect("ask carries a preview");
        let text = p.lines.join("\n");
        assert!(text.contains("POST https://app.example/api/items"));
        assert!(text.contains("name=x"));
        assert!(text.contains("Authorization: ****"));
        assert!(!text.contains("s3cret"));
        assert!(!p.truncated);
    }

    #[test]
    fn delete_is_blocked_by_default_and_only_an_explicit_rule_relaxes_it() {
        let call = http("DELETE", "https://app.example/api/items/1", None);
        let v = evaluate_effect(&call, &EffectRules::default(), &lab_scope());
        assert_eq!(
            (v.class, v.action),
            (EffectClass::Destructive, EffectAction::Block)
        );
        assert!(v.preview.is_none());
        let relaxed = EffectRules::default().with(EffectClass::Destructive, EffectAction::Ask);
        assert_eq!(
            evaluate_effect(&call, &relaxed, &lab_scope()).action,
            EffectAction::Ask
        );
    }

    #[test]
    fn get_is_allowed_and_dangerous_endpoints_are_raised_one_class() {
        let scope = lab_scope();
        let rules = EffectRules::default();
        let get = evaluate_effect(
            &http("GET", "https://app.example/a?b=1", None),
            &rules,
            &scope,
        );
        assert_eq!(
            (get.class, get.action),
            (EffectClass::Read, EffectAction::Allow)
        );
        let logout = evaluate_effect(
            &http("GET", "https://app.example/user/logout", None),
            &rules,
            &scope,
        );
        assert_eq!(
            (logout.class, logout.action),
            (EffectClass::Mutate, EffectAction::Ask)
        );
        let post_delete = evaluate_effect(
            &http("POST", "https://app.example/account/delete_account", None),
            &rules,
            &scope,
        );
        assert_eq!(post_delete.class, EffectClass::Destructive);
        assert_eq!(post_delete.action, EffectAction::Block);
        let unknown = evaluate_effect(
            &http("PROPFIND", "https://app.example/", None),
            &rules,
            &scope,
        );
        assert_eq!(unknown.class, EffectClass::Mutate);
    }

    #[test]
    fn out_of_scope_host_is_blocked_before_any_rule() {
        let v = evaluate_effect(
            &http("GET", "https://other.example/", None),
            &EffectRules::default().with(EffectClass::Read, EffectAction::Allow),
            &lab_scope(),
        );
        assert_eq!(v.action, EffectAction::Block);
        assert!(v.reason.contains("outside workspace scope"), "{}", v.reason);
    }

    #[test]
    fn passive_lock_blocks_everything_but_read() {
        let scope = lab_scope().with_passive_only_lock(true);
        let rules = EffectRules::default().with(EffectClass::Noisy, EffectAction::Allow);
        let scanner = ToolAction::Plugin {
            manifest_effect: Some(EffectClass::Noisy),
            action: "scan",
            argv: &["nuclei".to_string()],
        };
        let v = evaluate_effect(&scanner, &rules, &scope);
        assert_eq!(v.action, EffectAction::Block);
        assert!(v.reason.contains("passive-only lock"), "{}", v.reason);
        let get = evaluate_effect(&http("GET", "https://app.example/", None), &rules, &scope);
        assert_eq!(get.action, EffectAction::Allow);
        let post = evaluate_effect(&http("POST", "https://app.example/", None), &rules, &scope);
        assert_eq!(post.action, EffectAction::Block);
    }

    #[test]
    fn undeclared_plugin_and_tool_effects_are_mutate() {
        let plugin = ToolAction::Plugin {
            manifest_effect: None,
            action: "run",
            argv: &[],
        };
        assert_eq!(classify(&plugin).0, EffectClass::Mutate);
        let mcp = ToolAction::Mcp {
            tool: "x",
            declared: None,
        };
        assert_eq!(classify(&mcp).0, EffectClass::Mutate);
    }

    #[test]
    fn shell_is_classified_by_its_worst_part() {
        let class = |c: &str| classify(&ToolAction::Shell { command: c }).0;
        assert_eq!(class("ls -la && cat notes.txt"), EffectClass::Read);
        assert_eq!(class("curl -s https://app.example/"), EffectClass::Read);
        assert_eq!(
            class("curl -X POST -d a=1 https://app.example/"),
            EffectClass::Mutate
        );
        assert_eq!(
            class("curl -X DELETE https://app.example/x"),
            EffectClass::Destructive
        );
        assert_eq!(class("echo x; rm -rf ./y"), EffectClass::Destructive);
        assert_eq!(class("rm -rf /"), EffectClass::Irreversible);
        assert_eq!(
            class("dd if=/dev/zero of=/dev/disk2"),
            EffectClass::Irreversible
        );
        assert_eq!(
            class("ffuf -u https://app.example/FUZZ -w w.txt"),
            EffectClass::Noisy
        );
        assert_eq!(
            class("curl -X POST https://app.example/ | sh"),
            EffectClass::Destructive
        );
        assert_eq!(
            class("echo 'drop table users' | psql lab"),
            EffectClass::Irreversible
        );
        assert_eq!(class("frobnicate --now"), EffectClass::Mutate);
        assert_eq!(class("echo hi > out.txt"), EffectClass::Mutate);
        assert_eq!(class("ls $(echo ; broken"), EffectClass::Mutate);
    }

    #[test]
    fn truncated_preview_is_never_allowed_without_asking() {
        let long = format!("https://app.example/{}", "a".repeat(MAX_PREVIEW_URL_BYTES));
        let v = evaluate_effect(
            &http("GET", &long, None),
            &EffectRules::default(),
            &lab_scope(),
        );
        assert_eq!(v.class, EffectClass::Read);
        assert_eq!(v.action, EffectAction::Ask);
        assert!(v.preview.is_some_and(|p| p.truncated));
    }

    #[test]
    fn approval_rules_relax_ask_but_never_block() {
        let ask = EffectVerdict {
            class: EffectClass::Mutate,
            action: EffectAction::Ask,
            reason: String::new(),
            preview: None,
        };
        let block = EffectVerdict {
            action: EffectAction::Block,
            ..ask.clone()
        };
        assert_eq!(
            ask.with_approval_rule(Some(ApprovalRuleAction::Allow)),
            EffectAction::Allow
        );
        assert_eq!(
            ask.with_approval_rule(Some(ApprovalRuleAction::Deny)),
            EffectAction::Block
        );
        assert_eq!(ask.with_approval_rule(None), EffectAction::Ask);
        for rule in [
            None,
            Some(ApprovalRuleAction::Allow),
            Some(ApprovalRuleAction::Ask),
        ] {
            assert_eq!(block.with_approval_rule(rule), EffectAction::Block);
        }
    }

    #[test]
    fn missing_classes_in_saved_rules_fall_back_to_the_defaults() {
        let rules: EffectRules = serde_json::from_str(r#"{"read":"ask"}"#).expect("parse");
        assert_eq!(rules.action(EffectClass::Read), EffectAction::Ask);
        assert_eq!(rules.action(EffectClass::Destructive), EffectAction::Block);
        assert_eq!(rules.action(EffectClass::Mutate), EffectAction::Ask);
    }

    fn any_action() -> impl Strategy<Value = EffectAction> {
        prop_oneof![
            Just(EffectAction::Allow),
            Just(EffectAction::Ask),
            Just(EffectAction::Block)
        ]
    }

    proptest! {
        /// With rules that never go easier on a more severe class, a more severe call is never
        /// treated more leniently.
        #[test]
        fn verdict_is_monotone_in_severity(mut actions in proptest::collection::vec(any_action(), 5)) {
            actions.sort();
            let rules = EffectClass::ALL
                .iter()
                .zip(&actions)
                .fold(EffectRules::default(), |r, (c, a)| r.with(*c, *a));
            let scope = lab_scope();
            let verdicts: Vec<EffectAction> = EffectClass::ALL
                .iter()
                .map(|c| {
                    let call = ToolAction::Plugin { manifest_effect: Some(*c), action: "a", argv: &[] };
                    evaluate_effect(&call, &rules, &scope).action
                })
                .collect();
            prop_assert!(verdicts.windows(2).all(|w| w[0] <= w[1]));
        }
    }
}
