//! HTTP match and replace (`RewriteRulesTab`): the rules in the order the proxy applies them,
//! the selected one edited below the table, and the workspace variables for `{{name}}`
//! placeholders in a dialog. The rules are stored as the Tauri commands store them and handed
//! to the running proxy, which also loads them itself when it starts.

use std::collections::BTreeMap;

use proxy::{RewriteAction, RewriteMatcher, RewritePhase, RewriteRule, validate_rewrite_rule};
use weft::kit::{Dialog, SwitchSize, Tone};
use weft::{Align, Builtin, Cx, El, Role, col, el, row};

use crate::App;
use crate::panes::intercept::table::{
    W, cell, data, empty, fit, head, note, row_of, strip as strip_of, words,
};
use ui::{self, FadeScroll, Kind as Button, Size, Tokens, grid, space, text as role};

/// Placeholders the proxy fills itself (`BUILTIN_VARIABLES` in penta-proxy).
const BUILTIN_VARIABLES: [&str; 4] = ["timestamp", "timestamp_ms", "uuid", "random"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    SetHeader,
    RemoveHeader,
    ReplaceHeaderRegex,
    ReplaceFirstLine,
    ReplacePathRegex,
    ReplaceBodyRegex,
    SetStatus,
}

/// Every action, in the order the editor offers them (`REWRITE_ACTION_KINDS`).
const KINDS: &[(Kind, &str)] = &[
    (Kind::SetHeader, "Set header"),
    (Kind::RemoveHeader, "Remove header"),
    (Kind::ReplaceHeaderRegex, "Replace header line"),
    (Kind::ReplaceFirstLine, "Replace first line"),
    (Kind::ReplacePathRegex, "Replace path"),
    (Kind::ReplaceBodyRegex, "Replace body"),
    (Kind::SetStatus, "Set status code"),
];

const PHASES: &[(RewritePhase, &str)] = &[
    (RewritePhase::Request, "Request"),
    (RewritePhase::Response, "Response"),
    (RewritePhase::Both, "Both"),
];

impl Kind {
    fn label(self) -> &'static str {
        KINDS
            .iter()
            .find(|(k, _)| *k == self)
            .map_or("", |(_, l)| l)
    }

    fn is_pattern(self) -> bool {
        matches!(
            self,
            Kind::ReplaceBodyRegex
                | Kind::ReplacePathRegex
                | Kind::ReplaceHeaderRegex
                | Kind::ReplaceFirstLine
        )
    }

    fn hint(self) -> &'static str {
        match self {
            Kind::ReplaceHeaderRegex => {
                "Runs over each header line as 'Name: value', repeats included. An empty result removes the line."
            }
            Kind::ReplaceFirstLine => {
                "Runs over 'METHOD /path HTTP/1.1' for requests and 'HTTP/1.1 200 OK' for responses."
            }
            Kind::ReplacePathRegex => "Runs over the path and query of the request.",
            Kind::ReplaceBodyRegex => {
                "Runs over text bodies; compressed responses are unpacked first."
            }
            Kind::SetHeader | Kind::RemoveHeader | Kind::SetStatus => "",
        }
    }
}

/// The flat form state of the rule dialog (`RewriteRuleDraft`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    id: Option<String>,
    name: String,
    enabled: bool,
    phase: RewritePhase,
    host_regex: String,
    method: String,
    path_regex: String,
    status_code: String,
    /// Only exchanges whose URL is in the workspace scope.
    in_scope_only: bool,
    kind: Kind,
    /// Header name or pattern.
    target: String,
    /// Header value, replacement or status code.
    value: String,
    literal: bool,
}

impl Default for Draft {
    fn default() -> Self {
        Draft {
            id: None,
            name: String::new(),
            enabled: true,
            phase: RewritePhase::Request,
            host_regex: String::new(),
            method: String::new(),
            path_regex: String::new(),
            status_code: String::new(),
            in_scope_only: false,
            kind: Kind::SetHeader,
            target: String::new(),
            value: String::new(),
            literal: false,
        }
    }
}

/// A bundled rule: Open Suite's stock match and replace rules, in Penta's actions.
struct Preset {
    slug: &'static str,
    name: &'static str,
    phase: RewritePhase,
    /// `(header, Some(value))` sets the header, `(header, None)` removes it.
    headers: &'static [(&'static str, Option<&'static str>)],
}

const PRESETS: [Preset; 10] = [
    Preset {
        slug: "emulate-ie",
        name: "Emulate IE",
        phase: RewritePhase::Request,
        headers: &[(
            "User-Agent",
            Some("Mozilla/4.0 (compatible; MSIE 9.0; Windows NT 6.1; Win64; x64; Trident/5.0)"),
        )],
    },
    Preset {
        slug: "emulate-ios",
        name: "Emulate iOS",
        phase: RewritePhase::Request,
        headers: &[(
            "User-Agent",
            Some(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 14_0_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.0 Mobile/15E148 Safari/604.1",
            ),
        )],
    },
    Preset {
        slug: "emulate-android",
        name: "Emulate Android",
        phase: RewritePhase::Request,
        headers: &[(
            "User-Agent",
            Some(
                "Mozilla/5.0 (Linux; Android 10; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36",
            ),
        )],
    },
    Preset {
        slug: "non-cached",
        name: "Require non-cached response",
        phase: RewritePhase::Request,
        headers: &[("If-Modified-Since", None), ("If-None-Match", None)],
    },
    Preset {
        slug: "hide-referer",
        name: "Hide Referer header",
        phase: RewritePhase::Request,
        headers: &[("Referer", None)],
    },
    Preset {
        slug: "non-compressed",
        name: "Require non-compressed responses",
        phase: RewritePhase::Request,
        headers: &[("Accept-Encoding", None)],
    },
    Preset {
        slug: "ignore-cookies",
        name: "Ignore cookies",
        phase: RewritePhase::Response,
        headers: &[("Set-Cookie", None)],
    },
    Preset {
        slug: "cors-origin",
        name: "Add spoofed CORS origin",
        phase: RewritePhase::Request,
        headers: &[("Origin", Some("foo.example.org"))],
    },
    Preset {
        slug: "remove-hsts",
        name: "Remove HSTS headers",
        phase: RewritePhase::Response,
        headers: &[("Strict-Transport-Security", None)],
    },
    Preset {
        slug: "disable-xss-protection",
        name: "Disable browser XSS protection",
        phase: RewritePhase::Response,
        headers: &[("X-XSS-Protection", Some("0"))],
    },
];

impl Preset {
    fn rule(&self, enabled: bool, priority: i32) -> RewriteRule {
        RewriteRule {
            id: format!("preset-{}", self.slug),
            name: self.name.to_string(),
            enabled,
            priority,
            phase: self.phase,
            matcher: RewriteMatcher::default(),
            actions: self
                .headers
                .iter()
                .map(|&(name, value)| match value {
                    Some(value) => RewriteAction::SetHeader {
                        name: name.to_string(),
                        value: value.to_string(),
                    },
                    None => RewriteAction::RemoveHeader {
                        name: name.to_string(),
                    },
                })
                .collect(),
        }
    }
}

/// The bundled rules as Restore defaults installs them: all off until wanted, in order.
pub fn default_rules() -> Vec<RewriteRule> {
    PRESETS
        .iter()
        .zip(1..)
        .map(|(p, i)| p.rule(false, i * 10))
        .collect()
}

/// The names of the bundled rules, for "Add preset".
pub fn preset_names() -> impl Iterator<Item = &'static str> {
    PRESETS.iter().map(|p| p.name)
}

/// Add bundled rule `at`, on, after the others (replacing an earlier copy of it).
pub fn add_preset(app: &mut App, at: usize) {
    let Some(preset) = PRESETS.get(at) else {
        return;
    };
    let rules = &app.match_replace.http.rules;
    let id = format!("preset-{}", preset.slug);
    let priority = rules
        .iter()
        .filter(|r| r.id != id)
        .map(|r| r.priority)
        .max()
        .unwrap_or(0)
        .max(0)
        + 10;
    let rule = preset.rule(true, priority);
    let name = rule.name.clone();
    app.match_replace.http.editor = Some(draft_from_rule(&rule));
    upsert(app, vec![rule]);
    app.toast(Tone::Neutral, format!("Added \"{name}\"."));
}

/// Ask before Restore defaults replaces every HTTP rule.
pub fn ask_restore(app: &mut App) {
    app.match_replace.http.confirm_restore = true;
}

/// Restore defaults: every HTTP rule deleted, the bundled ones installed off.
fn restore_defaults(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.match_replace.http;
    s.confirm_restore = false;
    s.editor = None;
    s.editor_error = None;
    let old: Vec<String> = s.rules.iter().map(|r| r.id.clone()).collect();
    let defaults = default_rules();
    s.rules.clone_from(&defaults);
    app.spawn(
        async move {
            for id in old {
                host.delete_rewrite_rule(id).await?;
            }
            host.upsert_rewrite_rules(defaults).await
        },
        |app, _, result| {
            match result {
                Ok(()) => app.toast(Tone::Neutral, "Restored the default rules."),
                Err(e) => app.toast(Tone::Danger, format!("Could not restore defaults: {e}")),
            }
            load(app);
        },
    );
}

/// The Restore defaults confirmation, when asked.
pub fn restore_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    if !app.match_replace.http.confirm_restore {
        return Vec::new();
    }
    let bundled = PRESETS.len();
    let had = app.match_replace.http.rules.len();
    let words = if had == 0 {
        format!("This adds the {bundled} bundled HTTP rules, switched off.")
    } else {
        format!(
            "This deletes your {} and adds the {bundled} bundled ones, switched off. It cannot be undone.",
            ui::count_label(had, "HTTP rule", "HTTP rules")
        )
    };
    ui::dialog("match-replace-restore-confirm", "Restore default rules?")
        .field(ui::text::body(cx.theme(), words))
        .primary("Restore defaults", |s: &mut App, _| restore_defaults(s))
        .danger(had > 0)
        .on_dismiss(|s: &mut App, _| s.match_replace.http.confirm_restore = false)
        .build(cx)
}

struct VarRow {
    key: u64,
    name: String,
    value: String,
}

#[derive(Default)]
pub struct State {
    /// Saved rules, in the order the proxy applies them.
    pub rules: Vec<RewriteRule>,
    /// Saved rules the proxy cannot use.
    problems: Vec<String>,
    vars: Vec<VarRow>,
    next_var: u64,
    /// The variables changed since they were saved or read.
    vars_dirty: bool,
    vars_error: Option<String>,
    /// Saved variable names, for the placeholder line.
    var_names: Vec<String>,
    /// The rule shown in the editor (a new one has no id); `None` while none is chosen.
    editor: Option<Draft>,
    editor_error: Option<String>,
    /// The select whose menu is open in the editor.
    open: Option<&'static str>,
    /// The variables dialog is open.
    vars_open: bool,
    /// Rules added this session, so two added in one millisecond differ.
    next_id: u64,
    /// Restore defaults waits on confirmation.
    confirm_restore: bool,
}

/// Read the rules and, unless they are being edited, the variables.
pub fn load(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.rewrite_rules(), |app, _, result| match result {
        Ok(view) => {
            let s = &mut app.match_replace.http;
            s.rules = view.rules;
            s.problems = view.problems;
        }
        Err(e) => {
            let s = &mut app.match_replace.http;
            s.problems = vec![e];
        }
    });
    if !app.match_replace.http.vars_dirty {
        app.spawn(host.rewrite_variables(), |app, _, vars| {
            let s = &mut app.match_replace.http;
            if s.vars_dirty {
                return;
            }
            s.var_names = vars.keys().cloned().collect();
            s.vars = vars
                .into_iter()
                .map(|(name, value)| {
                    s.next_var += 1;
                    VarRow {
                        key: s.next_var,
                        name,
                        value,
                    }
                })
                .collect();
        });
    }
}

/// Store `changed`, then read the rules again.
fn upsert(app: &mut App, changed: Vec<RewriteRule>) {
    let Some(host) = app.host.clone() else { return };
    for rule in &changed {
        let rules = &mut app.match_replace.http.rules;
        rules.retain(|r| r.id != rule.id);
        rules.push(rule.clone());
        rules.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    }
    app.spawn(host.upsert_rewrite_rules(changed), |app, _, result| {
        if let Err(e) = result {
            app.toast(Tone::Danger, e);
        }
        load(app);
    });
}

fn delete(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else { return };
    app.match_replace.http.rules.retain(|r| r.id != id);
    app.spawn(host.delete_rewrite_rule(id), |app, _, result| {
        if let Err(e) = result {
            app.toast(Tone::Danger, e);
        }
        load(app);
    });
}

/// Move rule `id` one place up (-1) or down (+1) and renumber every rule 10, 20, 30… in the new
/// order; only the rules whose priority changed (`moveRewriteRule`).
pub fn move_rule(rules: &[RewriteRule], id: &str, direction: isize) -> Vec<RewriteRule> {
    let mut ordered = rules.to_vec();
    ordered.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    let Some(from) = ordered.iter().position(|r| r.id == id) else {
        return Vec::new();
    };
    let Some(to) = from
        .checked_add_signed(direction)
        .filter(|&to| to < ordered.len())
    else {
        return Vec::new();
    };
    let moved = ordered.remove(from);
    ordered.insert(to, moved);
    ordered
        .into_iter()
        .zip(1..)
        .filter_map(|(mut rule, i)| {
            let priority = i * 10;
            let old = rules.iter().find(|r| r.id == rule.id).map(|r| r.priority);
            rule.priority = priority;
            (old != Some(priority)).then_some(rule)
        })
        .collect()
}

pub fn draft_from_rule(rule: &RewriteRule) -> Draft {
    let m = &rule.matcher;
    let base = Draft {
        id: Some(rule.id.clone()),
        name: rule.name.clone(),
        enabled: rule.enabled,
        phase: rule.phase,
        host_regex: m.host_regex.clone().unwrap_or_default(),
        method: m.method.clone().unwrap_or_default(),
        path_regex: m.path_regex.clone().unwrap_or_default(),
        status_code: m.status_code.map(|s| s.to_string()).unwrap_or_default(),
        in_scope_only: m.in_scope_only,
        ..Draft::default()
    };
    let pattern = |kind, pattern: &str, replacement: &str, literal| Draft {
        kind,
        target: pattern.to_string(),
        value: replacement.to_string(),
        literal,
        ..base.clone()
    };
    match rule.actions.first() {
        None => base,
        Some(RewriteAction::SetHeader { name, value }) => Draft {
            kind: Kind::SetHeader,
            target: name.clone(),
            value: value.clone(),
            ..base
        },
        Some(RewriteAction::RemoveHeader { name }) => Draft {
            kind: Kind::RemoveHeader,
            target: name.clone(),
            ..base
        },
        Some(RewriteAction::SetStatus { code }) => Draft {
            kind: Kind::SetStatus,
            value: code.to_string(),
            ..base
        },
        Some(RewriteAction::ReplaceBodyRegex {
            pattern: p,
            replacement,
            literal,
        }) => pattern(Kind::ReplaceBodyRegex, p, replacement, *literal),
        Some(RewriteAction::ReplacePathRegex {
            pattern: p,
            replacement,
            literal,
        }) => pattern(Kind::ReplacePathRegex, p, replacement, *literal),
        Some(RewriteAction::ReplaceHeaderRegex {
            pattern: p,
            replacement,
            literal,
        }) => pattern(Kind::ReplaceHeaderRegex, p, replacement, *literal),
        Some(RewriteAction::ReplaceFirstLine {
            pattern: p,
            replacement,
            literal,
        }) => pattern(Kind::ReplaceFirstLine, p, replacement, *literal),
    }
}

fn parse_status(raw: &str, label: &str) -> Result<Option<u16>, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(None);
    }
    text.parse::<u16>()
        .ok()
        .filter(|c| (100..=999).contains(c))
        .map(Some)
        .ok_or_else(|| format!("{label} must be a number from 100 to 999"))
}

fn action_from_draft(d: &Draft) -> Result<RewriteAction, String> {
    let target = d.target.trim();
    let pattern = || {
        if d.target.is_empty() {
            Err("Enter a pattern to match".to_string())
        } else {
            Ok((d.target.clone(), d.value.clone(), d.literal))
        }
    };
    Ok(match d.kind {
        Kind::SetHeader if target.is_empty() => return Err("Enter a header name".to_string()),
        Kind::SetHeader => RewriteAction::SetHeader {
            name: target.to_string(),
            value: d.value.clone(),
        },
        Kind::RemoveHeader if target.is_empty() => return Err("Enter a header name".to_string()),
        Kind::RemoveHeader => RewriteAction::RemoveHeader {
            name: target.to_string(),
        },
        Kind::SetStatus => RewriteAction::SetStatus {
            code: parse_status(&d.value, "Status code")?
                .ok_or_else(|| "Enter a status code".to_string())?,
        },
        Kind::ReplaceBodyRegex => {
            let (pattern, replacement, literal) = pattern()?;
            RewriteAction::ReplaceBodyRegex {
                pattern,
                replacement,
                literal,
            }
        }
        Kind::ReplacePathRegex => {
            let (pattern, replacement, literal) = pattern()?;
            RewriteAction::ReplacePathRegex {
                pattern,
                replacement,
                literal,
            }
        }
        Kind::ReplaceHeaderRegex => {
            let (pattern, replacement, literal) = pattern()?;
            RewriteAction::ReplaceHeaderRegex {
                pattern,
                replacement,
                literal,
            }
        }
        Kind::ReplaceFirstLine => {
            let (pattern, replacement, literal) = pattern()?;
            RewriteAction::ReplaceFirstLine {
                pattern,
                replacement,
                literal,
            }
        }
    })
}

/// The rule to save, keeping `id` and `priority` when editing (`ruleFromDraft`), then compiled
/// as the proxy will (`validate_rewrite_rule_draft`). The dialog edits the first action; the
/// rest of a rule saved with several (by the API or the Penta app) stay as they were.
pub fn rule_from_draft(
    d: &Draft,
    rules: &[RewriteRule],
    new_id: String,
) -> Result<RewriteRule, String> {
    let name = d.name.trim();
    if name.is_empty() {
        return Err("Enter a rule name".to_string());
    }
    let existing =
        d.id.as_ref()
            .and_then(|id| rules.iter().find(|r| &r.id == id));
    let optional = |s: &str| {
        let s = s.trim();
        (!s.is_empty()).then(|| s.to_string())
    };
    let rule = RewriteRule {
        id: existing.map_or(new_id, |r| r.id.clone()),
        name: name.to_string(),
        enabled: d.enabled,
        priority: existing.map_or_else(
            || rules.iter().map(|r| r.priority).max().unwrap_or(0).max(0) + 10,
            |r| r.priority,
        ),
        phase: d.phase,
        matcher: RewriteMatcher {
            host_regex: optional(&d.host_regex),
            method: optional(&d.method).map(|m| m.to_ascii_uppercase()),
            path_regex: optional(&d.path_regex),
            status_code: parse_status(&d.status_code, "Status matcher")?,
            in_scope_only: d.in_scope_only,
        },
        actions: std::iter::once(action_from_draft(d)?)
            .chain(
                existing
                    .into_iter()
                    .flat_map(|r| r.actions.iter().skip(1).cloned()),
            )
            .collect(),
    };
    validate_rewrite_rule(&rule).map_err(|e| e.to_string())?;
    Ok(rule)
}

/// One-line summary of an action (`describeRewriteAction`).
pub fn describe_action(action: &RewriteAction) -> String {
    let pattern = |kind: Kind, pattern: &str, replacement: &str, literal: bool| {
        let mode = if literal { "text" } else { "regex" };
        let to = if replacement.is_empty() {
            "(empty)"
        } else {
            replacement
        };
        format!("{} ({mode}) {pattern} → {to}", kind.label())
    };
    match action {
        RewriteAction::SetHeader { name, value } => format!("Set {name}: {value}"),
        RewriteAction::RemoveHeader { name } => format!("Remove {name}"),
        RewriteAction::SetStatus { code } => format!("Status → {code}"),
        RewriteAction::ReplaceBodyRegex {
            pattern: p,
            replacement,
            literal,
        } => pattern(Kind::ReplaceBodyRegex, p, replacement, *literal),
        RewriteAction::ReplacePathRegex {
            pattern: p,
            replacement,
            literal,
        } => pattern(Kind::ReplacePathRegex, p, replacement, *literal),
        RewriteAction::ReplaceHeaderRegex {
            pattern: p,
            replacement,
            literal,
        } => pattern(Kind::ReplaceHeaderRegex, p, replacement, *literal),
        RewriteAction::ReplaceFirstLine {
            pattern: p,
            replacement,
            literal,
        } => pattern(Kind::ReplaceFirstLine, p, replacement, *literal),
    }
}

/// Matcher summary (`describeRewriteMatcher`).
pub fn describe_matcher(m: &RewriteMatcher) -> String {
    let mut parts = Vec::new();
    if let Some(method) = m.method.as_deref().filter(|s| !s.is_empty()) {
        parts.push(method.to_string());
    }
    if let Some(h) = m.host_regex.as_deref().filter(|s| !s.is_empty()) {
        parts.push(format!("host ~ {h}"));
    }
    if let Some(p) = m.path_regex.as_deref().filter(|s| !s.is_empty()) {
        parts.push(format!("path ~ {p}"));
    }
    if let Some(s) = m.status_code {
        parts.push(format!("status {s}"));
    }
    if m.in_scope_only {
        parts.push("in scope".to_string());
    }
    if parts.is_empty() {
        "any".to_string()
    } else {
        parts.join(", ")
    }
}

fn phase_word(phase: RewritePhase) -> &'static str {
    match phase {
        RewritePhase::Request => "request",
        RewritePhase::Response => "response",
        RewritePhase::Both => "both",
    }
}

/// The variables to save, or the first problem (`validateRewriteVariables`, plus the duplicate
/// check the editable table needs).
fn variables(rows: &[VarRow]) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for row in rows {
        let name = row.name.trim();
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
        if BUILTIN_VARIABLES.contains(&name) {
            return Err(format!("'{name}' is a built-in variable"));
        }
        if out.insert(name.to_string(), row.value.clone()).is_some() {
            return Err(format!("Variable '{name}' is defined twice"));
        }
    }
    Ok(out)
}

fn save_variables(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.match_replace.http;
    let vars = match variables(&s.vars) {
        Ok(vars) => vars,
        Err(e) => {
            s.vars_error = Some(e);
            return;
        }
    };
    let count = s.vars.len();
    let names: Vec<String> = vars.keys().cloned().collect();
    app.spawn(
        host.save_rewrite_variables(vars),
        move |app, _, result| match result {
            Ok(()) => {
                let s = &mut app.match_replace.http;
                s.vars_dirty = false;
                s.var_names = names;
                app.toast(
                    Tone::Neutral,
                    format!(
                        "Saved {}.",
                        ui::count_label(count, "rewrite variable", "rewrite variables")
                    ),
                );
            }
            Err(e) => app.match_replace.http.vars_error = Some(e),
        },
    );
}

fn edit_vars(app: &mut App, change: impl FnOnce(&mut Vec<VarRow>)) {
    let s = &mut app.match_replace.http;
    change(&mut s.vars);
    s.vars_dirty = true;
    s.vars_error = None;
}

fn add_var(app: &mut App) {
    let r = &mut app.match_replace.http;
    r.next_var += 1;
    let key = r.next_var;
    edit_vars(app, |rows| {
        rows.push(VarRow {
            key,
            name: String::new(),
            value: String::new(),
        });
    });
}

pub fn open_variables(app: &mut App) {
    app.match_replace.http.vars_open = true;
}

fn close_variables(app: &mut App) {
    app.match_replace.http.vars_open = false;
}

/// The variables dialog: a name and a value per row, Add variable and Save.
pub fn variables_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let s = &app.match_replace.http;
    if !s.vars_open {
        return Vec::new();
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let tools = W::Px(tk.control_h + ink.pad * 2.0);
    let mut body = col()
        .key("intercept-vars")
        .w_full()
        .gap(tk.gap)
        .child(
            role::body(
                t,
                "Rules put a variable's value where they say {{name}}. The proxy fills {{timestamp}}, {{timestamp_ms}}, {{uuid}} and {{random}} itself.",
            )
            .color(t.colors.text_muted),
        );
    if s.vars.is_empty() {
        body = body.child(note(
            cx,
            "intercept-vars-empty",
            "No variables yet.",
            t.colors.text_muted,
        ));
    } else {
        body = body.child(head(
            "intercept-vars-head",
            &ink,
            &[
                ("Name", W::Share(1.0)),
                ("Value", W::Share(1.0)),
                ("", tools),
            ],
        ));
        for v in &s.vars {
            let k = v.key;
            let name = ui::field(
                cx,
                &format!("intercept-var-{k}-name"),
                "Variable name",
                v.name.clone(),
            )
            .placeholder("api_key")
            .on_change(move |s: &mut App, _, name| {
                edit_vars(s, |rows| {
                    if let Some(r) = rows.iter_mut().find(|r| r.key == k) {
                        r.name = name;
                    }
                });
            })
            .build(cx)
            .w_full();
            let value = ui::field(
                cx,
                &format!("intercept-var-{k}-value"),
                &format!(
                    "Value of {}",
                    if v.name.is_empty() {
                        "variable"
                    } else {
                        &v.name
                    }
                ),
                v.value.clone(),
            )
            .on_change(move |s: &mut App, _, value| {
                edit_vars(s, |rows| {
                    if let Some(r) = rows.iter_mut().find(|r| r.key == k) {
                        r.value = value;
                    }
                });
            })
            .build(cx)
            .w_full();
            let remove = ui::icon_button(
                cx,
                &format!("intercept-var-{k}-remove"),
                &format!("Remove variable {}", v.name),
                Builtin::Trash,
            )
            .on_press(move |s: &mut App, _| edit_vars(s, |rows| rows.retain(|r| r.key != k)))
            .build(cx);
            body = body.child(
                row()
                    .key(format!("intercept-var-{k}"))
                    .w_full()
                    .pad_xy(0.0, space::XS)
                    .align(Align::Center)
                    .child(cell(&ink, 0, W::Share(1.0), name))
                    .child(cell(&ink, 1, W::Share(1.0), value))
                    .child(cell(&ink, 2, tools, remove)),
            );
        }
    }
    if let Some(e) = &s.vars_error {
        body = body.child(note(cx, "intercept-vars-error", e.clone(), t.colors.danger));
    }
    body = body.child(
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::button(cx, "intercept-var-add", "Add variable", Button::Ghost)
                    .icon(Builtin::Plus)
                    .on_press(|s: &mut App, _| add_var(s))
                    .build(cx),
            )
            .child(el().grow(1.0))
            .child(
                ui::button(cx, "intercept-var-save", "Save variables", Button::Primary)
                    .disabled(!s.vars_dirty)
                    .on_press(|s: &mut App, _| save_variables(s))
                    .build(cx),
            ),
    );
    Dialog::new("intercept-vars-dialog", "Rewrite variables")
        .size(VARS_W)
        .close_label("Close rewrite variables")
        .child(body)
        .on_dismiss(|s: &mut App, _| close_variables(s))
        .build(cx)
        .into()
}

/// The variables dialog's width.
const VARS_W: f32 = 560.0;

/// Whether `rule` reads as matching `query` (its name, match, actions or phase).
fn matches(rule: &RewriteRule, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let q = query.to_lowercase();
    rule.name.to_lowercase().contains(&q)
        || describe_matcher(&rule.matcher).to_lowercase().contains(&q)
        || rule
            .actions
            .iter()
            .any(|a| describe_action(a).to_lowercase().contains(&q))
}

/// The columns for a pane of `size`: Type, Match and Scope leave a compact pane.
fn columns(ink: &grid::Ink, size: Size) -> Vec<(&'static str, &'static str, W)> {
    let mut out = vec![
        ("on", "On", fit(ink, 0, "Switch")),
        ("name", "Rule", W::Share(0.6)),
    ];
    if size != Size::Compact {
        out.push(("type", "Type", fit(ink, 2, "Replace header line")));
        out.push(("match", "Match", W::Share(0.8)));
    }
    out.push(("action", "Replace", W::Share(1.0)));
    if size != Size::Compact {
        let n = out.len();
        out.push(("phase", "Scope", fit(ink, n, "response")));
    }
    out
}

fn select_rule(app: &mut App, id: &str) {
    let r = &mut app.match_replace.http;
    if let Some(rule) = r.rules.iter().find(|x| x.id == id) {
        r.editor = Some(draft_from_rule(rule));
        r.editor_error = None;
        r.open = None;
    }
}

fn rule_row(app: &App, cx: &Cx, index: usize, rule: &RewriteRule, size: Size) -> El<App> {
    let t = cx.theme();
    let c = &t.colors;
    let ink = grid::Ink::of(t);
    let n = index + 1;
    let key = |s: &str| format!("intercept-rewrite-{n}-{s}");
    let chosen = app
        .match_replace
        .http
        .editor
        .as_ref()
        .and_then(|d| d.id.as_deref())
        == Some(rule.id.as_str());
    let (on_id, pick_id) = (rule.id.clone(), rule.id.clone());
    let actions: Vec<String> = rule.actions.iter().map(describe_action).collect();
    let kind = draft_from_rule(rule).kind.label();
    let mut on = Some(
        ui::switch(key("on"), format!("Enable rule {}", rule.name))
            .on(rule.enabled)
            .size(SwitchSize::Small)
            .hide_label()
            .on_change(move |s: &mut App, _, on| {
                if let Some(r) = s.match_replace.http.rules.iter().find(|r| r.id == on_id) {
                    let mut r = r.clone();
                    r.enabled = on;
                    upsert(s, vec![r]);
                }
            })
            .build(cx),
    );
    let cells = columns(&ink, size)
        .into_iter()
        .enumerate()
        .map(|(i, (col, _, w))| {
            let inner = match col {
                "on" => on.take().unwrap_or_else(el),
                "name" if size == Size::Compact => {
                    // No Match column here: the rule's name keeps what it matches beside it.
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(words(&ink, rule.name.clone(), c.text_strong).key(key("name")))
                        .child(
                            data(&ink, describe_matcher(&rule.matcher), c.text_muted)
                                .key(key("match"))
                                .grow(1.0)
                                .min_w(0.0),
                        )
                }
                "name" => words(&ink, rule.name.clone(), c.text_strong).key(key("name")),
                "type" => words(&ink, kind, c.text_body).key(key("type")),
                "match" => {
                    data(&ink, describe_matcher(&rule.matcher), c.text_body).key(key("match"))
                }
                "action" => data(&ink, actions.join("; "), c.text_body).key(key("action")),
                _ => words(&ink, phase_word(rule.phase), c.text_muted).key(key("phase")),
            };
            cell(&ink, i, w, inner)
        })
        .collect::<Vec<_>>();
    row_of(format!("intercept-rewrite-{n}"), &ink, chosen, cells)
        .opacity(if rule.enabled { 1.0 } else { 0.55 })
        .on_press(move |s: &mut App| select_rule(s, &pick_id))
}

/// The rules table, filtered by `query`; its empty state says how to fill it.
pub fn table(app: &App, cx: &Cx, size: Size, query: &str) -> El<App> {
    let t = cx.theme();
    let s = &app.match_replace.http;
    let mut region = col().key("intercept-rewrite").w_full().h_full();
    if !s.problems.is_empty() {
        region = region.child(
            note(
                cx,
                "intercept-rewrite-problems",
                format!("Not applied: {}", s.problems.join("; ")),
                t.colors.warning,
            )
            .role(Role::Alert),
        );
    }
    if s.rules.is_empty() {
        let add = ui::button(
            cx,
            "intercept-rewrite-empty-add",
            "Add rule",
            Button::Primary,
        )
        .icon(Builtin::Plus)
        .on_press(|s: &mut App, _| add_rule(s))
        .build(cx);
        return region.child(empty(
            "intercept-rewrite-empty",
            "No match and replace rules",
            "Add a rule to rewrite headers, the first line, the path or the body in flight.",
            cx,
            Some(add),
        ));
    }
    let mut rows = col().key("intercept-rewrite-rows").w_full();
    let mut shown = 0;
    for (i, rule) in s.rules.iter().enumerate() {
        if matches(rule, query) {
            rows = rows.child(rule_row(app, cx, i, rule, size));
            shown += 1;
        }
    }
    let list = if shown == 0 {
        empty(
            "intercept-rewrite-none",
            "No rule matches the search",
            "Clear the search to see every rule.",
            cx,
            None,
        )
    } else {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "intercept-rewrite-scroll", ui::Surface::Island)
            .child(rows)
    };
    region.child(list)
}

/// The rules table's column names, the strip of the rules part.
pub fn strip(cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let cols: Vec<(&str, W)> = columns(&ink, size)
        .into_iter()
        .map(|(_, title, w)| (title, w))
        .collect();
    strip_of(t, "intercept-rewrite-head", &ink, &cols)
}

/// Whether the editor has something to show: a saved rule or a new one being written.
pub fn has_rules_or_draft(app: &App) -> bool {
    let s = &app.match_replace.http;
    !s.rules.is_empty() || s.editor.is_some()
}

/// A new rule in the editor.
pub fn add_rule(app: &mut App) {
    let r = &mut app.match_replace.http;
    r.editor = Some(Draft::default());
    r.editor_error = None;
    r.open = None;
}

fn close(app: &mut App) {
    let r = &mut app.match_replace.http;
    r.editor = None;
    r.editor_error = None;
    r.open = None;
}

fn save_editor(app: &mut App) {
    let r = &mut app.match_replace.http;
    r.next_id += 1;
    let Some(draft) = &r.editor else { return };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    match rule_from_draft(draft, &r.rules, format!("rule-{stamp}-{}", r.next_id)) {
        Ok(rule) => {
            let name = rule.name.clone();
            r.editor = Some(draft_from_rule(&rule));
            r.editor_error = None;
            upsert(app, vec![rule]);
            app.toast(
                Tone::Neutral,
                format!("Saved match and replace rule \"{name}\"."),
            );
        }
        Err(e) => r.editor_error = Some(e),
    }
}

fn move_selected(app: &mut App, direction: isize) {
    let Some(id) = app
        .match_replace
        .http
        .editor
        .as_ref()
        .and_then(|d| d.id.clone())
    else {
        return;
    };
    let changed = move_rule(&app.match_replace.http.rules, &id, direction);
    upsert(app, changed);
}

fn delete_selected(app: &mut App) {
    let Some(id) = app
        .match_replace
        .http
        .editor
        .as_ref()
        .and_then(|d| d.id.clone())
    else {
        return;
    };
    close(app);
    delete(app, id);
}

fn with_draft(app: &mut App, change: impl FnOnce(&mut Draft)) {
    if let Some(d) = &mut app.match_replace.http.editor {
        change(d);
    }
}

/// How the editor's rows are laid out in a part `width` wide: their size class and the width a
/// text field has beside its label, which grows with the part up to the form column.
#[derive(Clone, Copy)]
pub(super) struct Rows {
    size: Size,
    field_w: f32,
}

impl Rows {
    pub(super) fn of(cx: &Cx, width: f32) -> Rows {
        let tk = Tokens::of(cx.theme());
        // The page and the group each inset the column once per side.
        let column = width.min(ui::form::COLUMN_W) - 4.0 * tk.inset;
        Rows {
            size: Size::of(width),
            field_w: (column - ui::form::LABEL_MIN_W - tk.inset).clamp(160.0, 480.0),
        }
    }

    /// A row of one text field: `help` under the label, the field at the end (under the words
    /// in a compact part, across the row).
    pub(super) fn text(
        self,
        cx: &Cx,
        key: &str,
        label: &str,
        help: &str,
        control: El<App>,
    ) -> El<App> {
        let control = if self.size == Size::Compact {
            control.w_full()
        } else {
            control.w(self.field_w)
        };
        ui::form::row(cx, &format!("{key}-row"), self.size, label, help, control)
    }
}

/// The editor's page and its bar: the form scrolls, the bar stays at the bottom of the part.
pub(super) fn editor_frame(
    cx: &Cx,
    key: &str,
    sections: Vec<El<App>>,
    error: Option<(&str, &str)>,
    bar: El<App>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut page = col()
        .w_full()
        .gap(space::LG)
        .child(ui::form::sections(&format!("{key}-sections"), sections));
    if let Some((error_key, error)) = error {
        page = page.child(
            role::label(t, error.to_string())
                .key(error_key)
                .role(Role::Alert)
                .color(t.colors.danger),
        );
    }
    col()
        .key(key)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, &format!("{key}-scroll"), ui::Surface::Island)
                .pad_xy(tk.inset, space::LG)
                .child(ui::form::column(&format!("{key}-column"), page)),
        )
        .child(bar)
}

/// The editor's bar: `start` (move and delete) at the start, `actions` at the end.
pub(super) fn editor_bar(cx: &Cx, key: &str, start: Vec<El<App>>, actions: El<App>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    row()
        .key(key)
        .w_full()
        .shrink(0.0)
        .h(tk.control_h + 2.0 * space::SM)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .children(start)
        .child(el().grow(1.0))
        .child(actions)
}

/// A row of a switch: the words at the start, the switch at the end.
pub(super) fn switch_row(
    cx: &Cx,
    key: &str,
    label: &str,
    help: &str,
    on: bool,
    on_change: impl Fn(&mut App, bool) + 'static,
) -> El<App> {
    ui::form::inline(
        cx,
        &format!("{key}-row"),
        label,
        help,
        ui::switch(key, label)
            .on(on)
            .hide_label()
            .on_change(move |s: &mut App, _, v| on_change(s, v))
            .build(cx),
    )
}

fn draft_input(
    cx: &Cx,
    rows: Rows,
    key: &str,
    label: &str,
    help: &str,
    (value, placeholder): (&str, &str),
    set: fn(&mut Draft, String),
) -> El<App> {
    let key = format!("intercept-rewrite-{key}");
    rows.text(
        cx,
        &key,
        label,
        help,
        ui::field(cx, &key, label, value.to_string())
            .placeholder(placeholder.to_string())
            .on_change(move |s: &mut App, _, v| with_draft(s, |d| set(d, v)))
            .on_submit(|s: &mut App, _| save_editor(s))
            .build(cx),
    )
}

fn draft_select<T: Copy + PartialEq + 'static>(
    app: &App,
    cx: &Cx,
    key: &'static str,
    label: &str,
    (options, value): (&'static [(T, &'static str)], T),
    set: fn(&mut Draft, T),
) -> El<App> {
    ui::form::inline(
        cx,
        &format!("{key}-row"),
        label,
        "",
        ui::select(key, label)
            .options(options.iter().map(|(_, words)| *words))
            .selected(options.iter().position(|(v, _)| *v == value))
            .open(app.match_replace.http.open == Some(key))
            .on_open(move |s: &mut App, open| s.match_replace.http.open = open.then_some(key))
            .on_choose(move |s: &mut App, i| {
                if let Some((v, _)) = options.get(i) {
                    with_draft(s, |d| set(d, *v));
                }
            })
            .build(cx),
    )
}

/// What "Only in-scope items" means, on the HTTP and WebSocket rule forms.
pub(super) const IN_SCOPE_HINT: &str =
    "Only URLs the target scope includes. While nothing is in scope, the rule applies to nothing.";

fn draft_switch(
    cx: &Cx,
    key: &str,
    label: &str,
    help: &str,
    on: bool,
    set: fn(&mut Draft, bool),
) -> El<App> {
    switch_row(cx, key, label, help, on, move |s, v| {
        with_draft(s, |d| set(d, v));
    })
}

/// The editor's title: a new rule or the saved one being changed.
pub fn editor_title(app: &App) -> &'static str {
    match &app.match_replace.http.editor {
        Some(d) if d.id.is_some() => "Edit rule",
        Some(_) => "New rule",
        None => "Rule",
    }
}

/// The selected rule's editor: one line per field on the shared rows, the placeholders it may
/// use, the save error, then Move up, Move down, Delete, Cancel and Save.
pub fn editor(app: &App, cx: &Cx, width: f32) -> El<App> {
    let s = &app.match_replace.http;
    let Some(d) = &s.editor else {
        let add = ui::button(
            cx,
            "intercept-rewrite-editor-add",
            "Add rule",
            Button::Quiet,
        )
        .icon(Builtin::Plus)
        .on_press(|s: &mut App, _| add_rule(s))
        .build(cx);
        return empty(
            "intercept-rewrite-editor-empty",
            "No rule selected",
            "Select a rule to edit it, or add one.",
            cx,
            Some(add),
        );
    };
    let rows = Rows::of(cx, width);
    let pattern = d.kind.is_pattern();
    let target_label = match (pattern, d.literal) {
        (true, true) => "Match text",
        (true, false) => "Match regex",
        (false, _) => "Header name",
    };
    let value_label = match (d.kind, pattern) {
        (Kind::SetStatus, _) => "Status code",
        (_, true) => "Replace with (empty removes)",
        _ => "Header value",
    };
    let placeholders: Vec<String> = s
        .var_names
        .iter()
        .map(String::as_str)
        .chain(BUILTIN_VARIABLES)
        .map(|n| format!("{{{{{n}}}}}"))
        .collect();
    let placeholders = format!("Placeholders: {}.", placeholders.join(" "));
    let mut rule = vec![
        draft_input(
            cx,
            rows,
            "name",
            "Name",
            "",
            (&d.name, "Strip tracking"),
            |d, v| d.name = v,
        ),
        draft_select(
            app,
            cx,
            "intercept-rewrite-kind",
            "Action",
            (KINDS, d.kind),
            |d, v| d.kind = v,
        ),
    ];
    if d.kind != Kind::SetStatus {
        rule.push(draft_input(
            cx,
            rows,
            "target",
            target_label,
            d.kind.hint(),
            (&d.target, ""),
            |d, v| d.target = v,
        ));
    }
    if d.kind != Kind::RemoveHeader {
        rule.push(draft_input(
            cx,
            rows,
            "value",
            value_label,
            &placeholders,
            (&d.value, ""),
            |d, v| d.value = v,
        ));
    }
    if pattern {
        rule.push(draft_switch(
            cx,
            "intercept-rewrite-literal",
            "Literal text",
            "",
            d.literal,
            |d, on| d.literal = on,
        ));
    }
    let applies = vec![
        draft_select(
            app,
            cx,
            "intercept-rewrite-phase",
            "Scope",
            (PHASES, d.phase),
            |d, v| d.phase = v,
        ),
        draft_input(
            cx,
            rows,
            "host",
            "Host regex",
            "",
            (&d.host_regex, "any host"),
            |d, v| d.host_regex = v,
        ),
        draft_input(
            cx,
            rows,
            "method",
            "Method",
            "",
            (&d.method, "any method"),
            |d, v| d.method = v,
        ),
        draft_input(
            cx,
            rows,
            "path",
            "Path regex",
            "",
            (&d.path_regex, "any path"),
            |d, v| d.path_regex = v,
        ),
        draft_input(
            cx,
            rows,
            "status",
            "Response status",
            "",
            (&d.status_code, "any status"),
            |d, v| d.status_code = v,
        ),
        draft_switch(
            cx,
            "intercept-rewrite-in-scope",
            "Only in-scope items",
            IN_SCOPE_HINT,
            d.in_scope_only,
            |d, on| d.in_scope_only = on,
        ),
    ];
    let saved = d.id.is_some();
    let at =
        d.id.as_ref()
            .and_then(|id| s.rules.iter().position(|r| &r.id == id));
    let last = s.rules.len().saturating_sub(1);
    let mut start = Vec::new();
    if saved {
        start.extend([
            ui::icon_button(cx, "intercept-rewrite-up", "Move rule up", Builtin::ArrowUp)
                .disabled(at.is_none_or(|i| i == 0))
                .on_press(|s: &mut App, _| move_selected(s, -1))
                .build(cx),
            ui::icon_button(
                cx,
                "intercept-rewrite-down",
                "Move rule down",
                Builtin::ArrowDown,
            )
            .disabled(at.is_none_or(|i| i == last))
            .on_press(|s: &mut App, _| move_selected(s, 1))
            .build(cx),
            ui::icon_button(
                cx,
                "intercept-rewrite-delete",
                "Delete rule",
                Builtin::Trash,
            )
            .on_press(|s: &mut App, _| delete_selected(s))
            .build(cx),
        ]);
    }
    let actions = ui::button_row("intercept-rewrite-actions")
        .button("intercept-rewrite-cancel", "Cancel", Button::Ghost, |b| {
            b.on_press(|s: &mut App, _| close(s))
        })
        .button(
            "intercept-rewrite-save",
            "Save rule",
            Button::Primary,
            |b| b.on_press(|s: &mut App, _| save_editor(s)),
        )
        .build(cx);
    editor_frame(
        cx,
        "intercept-rewrite-editor",
        vec![
            ui::form::section(cx, "intercept-rewrite-rule", "Rule", None, rule),
            ui::form::section(cx, "intercept-rewrite-applies", "Applies to", None, applies),
        ],
        s.editor_error
            .as_deref()
            .map(|e| ("intercept-rewrite-error", e)),
        editor_bar(cx, "intercept-rewrite-bar", start, actions),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn rule(id: &str, priority: i32) -> RewriteRule {
        RewriteRule {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            priority,
            phase: RewritePhase::Request,
            matcher: RewriteMatcher::default(),
            actions: vec![RewriteAction::RemoveHeader {
                name: "x".to_string(),
            }],
        }
    }

    #[test]
    fn moving_renumbers_and_returns_only_what_changed() {
        let rules = [rule("a", 10), rule("b", 20), rule("c", 30)];
        let moved = move_rule(&rules, "c", -1);
        let got: Vec<(&str, i32)> = moved.iter().map(|r| (r.id.as_str(), r.priority)).collect();
        assert_eq!(got, [("c", 20), ("b", 30)]);
        assert!(move_rule(&rules, "a", -1).is_empty());
        assert!(move_rule(&rules, "c", 1).is_empty());
    }

    #[test]
    fn a_draft_saves_as_react_builds_it_and_reads_back() {
        let rules = [rule("a", 10)];
        let draft = Draft {
            name: " Mask token ".to_string(),
            phase: RewritePhase::Response,
            method: "get".to_string(),
            status_code: "200".to_string(),
            kind: Kind::ReplaceBodyRegex,
            target: "token=\\w+".to_string(),
            value: String::new(),
            ..Draft::default()
        };
        let saved = rule_from_draft(&draft, &rules, "new".to_string()).unwrap();
        assert_eq!((saved.id.as_str(), saved.priority), ("new", 20));
        assert_eq!(saved.name, "Mask token");
        assert_eq!(describe_matcher(&saved.matcher), "GET, status 200");
        assert_eq!(
            describe_action(&saved.actions[0]),
            "Replace body (regex) token=\\w+ → (empty)"
        );
        let back = draft_from_rule(&saved);
        let both = [rules[0].clone(), saved.clone()];
        assert_eq!(
            rule_from_draft(&back, &both, "other".to_string()).unwrap(),
            saved
        );
        let bad = Draft {
            target: "(".to_string(),
            ..draft.clone()
        };
        assert!(rule_from_draft(&bad, &rules, "x".to_string()).is_err());
        let mut several = saved.clone();
        several.actions.push(RewriteAction::RemoveHeader {
            name: "X-Debug".to_string(),
        });
        let renamed = Draft {
            name: "Mask".to_string(),
            ..draft_from_rule(&several)
        };
        let edited = rule_from_draft(&renamed, &[several.clone()], "other".to_string()).unwrap();
        assert_eq!(edited.name, "Mask");
        assert_eq!(edited.actions, several.actions);
        let status = Draft {
            status_code: "99".to_string(),
            ..draft
        };
        assert!(
            rule_from_draft(&status, &rules, "x".to_string())
                .unwrap_err()
                .contains("100 to 999")
        );
    }

    #[test]
    fn bundled_rules_compile_start_off_and_strip_what_they_name() {
        let rules = default_rules();
        assert_eq!(rules.len(), PRESETS.len());
        for r in &rules {
            assert!(!r.enabled, "{}", r.name);
            validate_rewrite_rule(r).unwrap();
        }
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), rules.len());
        let non_cached = rules
            .iter()
            .find(|r| r.name == "Require non-cached response")
            .unwrap();
        assert_eq!(
            non_cached.actions,
            vec![
                RewriteAction::RemoveHeader {
                    name: "If-Modified-Since".to_string()
                },
                RewriteAction::RemoveHeader {
                    name: "If-None-Match".to_string()
                },
            ]
        );
        assert!(
            preset_names().any(|n| n == "Emulate Android")
                && preset_names().any(|n| n == "Hide Referer header")
                && preset_names().any(|n| n == "Require non-compressed responses")
        );
    }

    #[test]
    fn only_in_scope_items_saves_and_reads_back() {
        let draft = Draft {
            name: "Scoped".to_string(),
            target: "X-Test".to_string(),
            value: "1".to_string(),
            in_scope_only: true,
            ..Draft::default()
        };
        let rule = rule_from_draft(&draft, &[], "r1".to_string()).unwrap();
        assert!(rule.matcher.in_scope_only);
        assert_eq!(describe_matcher(&rule.matcher), "in scope");
        assert!(draft_from_rule(&rule).in_scope_only);
    }

    #[test]
    fn variables_are_checked_before_they_are_saved() {
        let row = |name: &str| VarRow {
            key: 0,
            name: name.to_string(),
            value: "v".to_string(),
        };
        assert!(variables(&[row("api_key"), row("_x1")]).is_ok());
        assert!(variables(&[row("1a")]).is_err());
        assert!(variables(&[row("uuid")]).unwrap_err().contains("built-in"));
        assert!(
            variables(&[row("a"), row("a")])
                .unwrap_err()
                .contains("twice")
        );
    }
}
