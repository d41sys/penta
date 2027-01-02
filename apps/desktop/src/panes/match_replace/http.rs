//! HTTP match and replace (`RewriteRulesTab`): the rules in the order the proxy applies them,
//! the selected one edited below the table, and the workspace variables for `{{name}}`
//! placeholders in a dialog. The rules are stored as the Tauri commands store them and handed
//! to the running proxy, which also loads them itself when it starts.

use std::collections::BTreeMap;

use proxy::{RewriteAction, RewriteMatcher, RewritePhase, RewriteRule, validate_rewrite_rule};
use weft::kit::{Dialog, SwitchSize, Tone};
use weft::{Align, Builtin, Cx, El, Role, col, el, row};

use super::answer;
use crate::App;
use crate::panes::intercept::host::RewriteProblem;
use crate::panes::intercept::table::{W, cell, head, note};
use ui::form::Width;
use ui::{self, FadeScroll, Kind as Button, Tokens, grid, space, text as role};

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
    AnswerWith,
}

/// Every action, in the order the editor offers them (`REWRITE_ACTION_KINDS`), with the key of
/// its words.
const KINDS: &[(Kind, &str)] = &[
    (Kind::SetHeader, "match_replace.kind.set_header"),
    (Kind::RemoveHeader, "match_replace.kind.remove_header"),
    (Kind::ReplaceHeaderRegex, "match_replace.kind.header_line"),
    (Kind::ReplaceFirstLine, "match_replace.kind.first_line"),
    (Kind::ReplacePathRegex, "match_replace.kind.path"),
    (Kind::ReplaceBodyRegex, "match_replace.kind.body"),
    (Kind::SetStatus, "match_replace.kind.set_status"),
    (Kind::AnswerWith, "match_replace.kind.answer"),
];

const PHASES: &[(RewritePhase, &str)] = &[
    (RewritePhase::Request, "match_replace.phase.request"),
    (RewritePhase::Response, "match_replace.phase.response"),
    (RewritePhase::Both, "match_replace.phase.both"),
];

impl Kind {
    fn label_key(self) -> &'static str {
        KINDS
            .iter()
            .find(|(k, _)| *k == self)
            .map_or("match_replace.kind.set_header", |(_, l)| l)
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

    /// What the pattern runs over; empty for an action without one.
    fn hint<'a>(self, cx: &'a Cx) -> &'a str {
        match self {
            Kind::ReplaceHeaderRegex => cx.text("match_replace.hint.header_line"),
            Kind::ReplaceFirstLine => cx.text("match_replace.hint.first_line"),
            Kind::ReplacePathRegex => cx.text("match_replace.hint.path"),
            Kind::ReplaceBodyRegex => cx.text("match_replace.hint.body"),
            Kind::SetHeader | Kind::RemoveHeader | Kind::SetStatus | Kind::AnswerWith => "",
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
    pub(super) answer: answer::Form,
}

impl Draft {
    pub(super) fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// A new rule that gives `answer` to `method` requests to the host and path of `place`,
    /// two patterns.
    pub(super) fn answering(
        name: String,
        method: String,
        place: (String, String),
        answer: answer::Form,
    ) -> Self {
        Draft {
            name,
            method,
            host_regex: place.0,
            path_regex: place.1,
            kind: Kind::AnswerWith,
            answer,
            ..Draft::default()
        }
    }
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
            answer: answer::Form::default(),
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
    app.toast(
        Tone::Success,
        app.format("match_replace.added", &[("name", &name)]),
    );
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
                Ok(()) => app.toast(Tone::Success, app.text("match_replace.restored")),
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("match_replace.restore_failed", &[("error", &e)]),
                ),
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
    let (had, bundled) = (app.match_replace.http.rules.len(), PRESETS.len());
    // With no rule saved there is nothing to delete and nothing to warn about.
    let words = if had == 0 {
        cx.format("match_replace.restore.body_none", &[("bundled", &bundled)])
    } else {
        cx.plural(
            "match_replace.restore.body",
            had as f64,
            &[("rules", &had), ("bundled", &bundled)],
        )
    };
    ui::dialog(
        "match-replace-restore-confirm",
        cx.text("match_replace.restore.title"),
    )
    .field(ui::text::body(cx.theme(), words).key("match-replace-restore-words"))
    .primary(
        cx.text("match_replace.restore.confirm"),
        |s: &mut App, _| restore_defaults(s),
    )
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
    /// The rules were read: before that the pane has no list and no search.
    read: bool,
    /// Saved rules the proxy cannot use.
    problems: Vec<RewriteProblem>,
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
    app.spawn(host.rewrite_rules(), |app, act, result| match result {
        Ok(view) => {
            let s = &mut app.match_replace.http;
            s.rules = view.rules;
            s.problems = view.problems;
            if !std::mem::replace(&mut s.read, true) && s.editor.is_none() {
                super::focus_search(app, act);
            }
        }
        Err(e) => {
            let s = &mut app.match_replace.http;
            s.problems = vec![RewriteProblem::Read(e)];
            app.read_failed();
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
        Some(RewriteAction::AnswerWith {
            code,
            headers,
            body,
        }) => Draft {
            kind: Kind::AnswerWith,
            answer: answer::Form::of(*code, headers, body),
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
        .ok_or_else(|| crate::i18n::format("match_replace.err.status_range", &[("field", &label)]))
}

fn action_from_draft(d: &Draft) -> Result<RewriteAction, String> {
    let target = d.target.trim();
    let pattern = || {
        if d.target.is_empty() {
            Err(crate::i18n::text("match_replace.err.need_pattern"))
        } else {
            Ok((d.target.clone(), d.value.clone(), d.literal))
        }
    };
    let need_header = || crate::i18n::text("match_replace.err.need_header");
    Ok(match d.kind {
        Kind::AnswerWith => d.answer.action()?,
        Kind::SetHeader if target.is_empty() => return Err(need_header()),
        Kind::SetHeader => RewriteAction::SetHeader {
            name: target.to_string(),
            value: d.value.clone(),
        },
        Kind::RemoveHeader if target.is_empty() => return Err(need_header()),
        Kind::RemoveHeader => RewriteAction::RemoveHeader {
            name: target.to_string(),
        },
        Kind::SetStatus => RewriteAction::SetStatus {
            code: parse_status(
                &d.value,
                &crate::i18n::text("match_replace.field.status_code"),
            )?
            .ok_or_else(|| crate::i18n::text("match_replace.err.need_status"))?,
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
        return Err(crate::i18n::text("match_replace.err.need_name"));
    }
    let existing =
        d.id.as_ref()
            .and_then(|id| rules.iter().find(|r| &r.id == id));
    let optional = |s: &str| {
        let s = s.trim();
        (!s.is_empty()).then(|| s.to_string())
    };
    // The server is not asked: there is no response whose status could match.
    let answers = d.kind == Kind::AnswerWith;
    let rule = RewriteRule {
        id: existing.map_or(new_id, |r| r.id.clone()),
        name: name.to_string(),
        enabled: d.enabled,
        priority: existing.map_or_else(
            || rules.iter().map(|r| r.priority).max().unwrap_or(0).max(0) + 10,
            |r| r.priority,
        ),
        phase: if answers {
            RewritePhase::Request
        } else {
            d.phase
        },
        matcher: RewriteMatcher {
            host_regex: optional(&d.host_regex),
            method: optional(&d.method).map(|m| m.to_ascii_uppercase()),
            path_regex: optional(&d.path_regex),
            status_code: if answers {
                None
            } else {
                parse_status(
                    &d.status_code,
                    &crate::i18n::text("match_replace.field.status_matcher"),
                )?
            },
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
        let mode = if literal {
            crate::i18n::text("match_replace.mode.text")
        } else {
            "regex".to_string()
        };
        let empty;
        let to = if replacement.is_empty() {
            empty = crate::i18n::text("match_replace.empty_value");
            &empty
        } else {
            replacement
        };
        let kind = crate::i18n::text(kind.label_key());
        format!("{kind} ({mode}) {pattern} → {to}")
    };
    match action {
        RewriteAction::SetHeader { name, value } => crate::i18n::format(
            "match_replace.action.set",
            &[("name", name), ("value", value)],
        ),
        RewriteAction::RemoveHeader { name } => {
            crate::i18n::format("match_replace.action.remove", &[("name", name)])
        }
        RewriteAction::SetStatus { code } => format!("Status → {code}"),
        RewriteAction::AnswerWith { code, body, .. } => answer::describe(*code, body),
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
        parts.push(crate::i18n::text("match_replace.match.in_scope"));
    }
    if parts.is_empty() {
        crate::i18n::text("match_replace.match.any")
    } else {
        parts.join(", ")
    }
}

fn phase_word<'a>(cx: &'a Cx, phase: RewritePhase) -> &'a str {
    match phase {
        RewritePhase::Request => "request",
        RewritePhase::Response => "response",
        RewritePhase::Both => cx.text("match_replace.match.both"),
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
            return Err(crate::i18n::format(
                "match_replace.err.variable_name",
                &[("name", &name)],
            ));
        }
        if BUILTIN_VARIABLES.contains(&name) {
            return Err(crate::i18n::format(
                "match_replace.err.variable_builtin",
                &[("name", &name)],
            ));
        }
        if out.insert(name.to_string(), row.value.clone()).is_some() {
            return Err(crate::i18n::format(
                "match_replace.err.variable_twice",
                &[("name", &name)],
            ));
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
                    Tone::Success,
                    app.plural(
                        "match_replace.vars.saved",
                        count as f64,
                        &[("count", &count)],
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
        .child(role::body(t, cx.text("match_replace.vars.help")).color(t.colors.text_muted));
    if s.vars.is_empty() {
        body = body.child(note(
            cx,
            "intercept-vars-empty",
            cx.text("match_replace.vars.none"),
            t.colors.text_muted,
        ));
    } else {
        body = body.child(head(
            "intercept-vars-head",
            &ink,
            &[
                (cx.text("ui.name"), W::Share(1.0)),
                (cx.text("ui.value"), W::Share(1.0)),
                ("", tools),
            ],
            None,
        ));
        for v in &s.vars {
            let k = v.key;
            let name = ui::field(
                cx,
                &format!("intercept-var-{k}-name"),
                cx.text("match_replace.vars.name"),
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
                &cx.format(
                    "match_replace.vars.value_of",
                    &[(
                        "name",
                        &if v.name.is_empty() {
                            cx.text("match_replace.vars.unnamed")
                        } else {
                            v.name.as_str()
                        },
                    )],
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
                &cx.format("match_replace.vars.remove", &[("name", &v.name)]),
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
                ui::button(
                    cx,
                    "intercept-var-add",
                    cx.text("match_replace.vars.add"),
                    Button::Ghost,
                )
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| add_var(s))
                .build(cx),
            )
            .child(el().grow(1.0))
            .child(
                ui::button(
                    cx,
                    "intercept-var-save",
                    cx.text("match_replace.vars.save"),
                    Button::Primary,
                )
                .disabled(!s.vars_dirty)
                .on_press(|s: &mut App, _| save_variables(s))
                .build(cx),
            ),
    );
    Dialog::new("intercept-vars-dialog", cx.text("match_replace.vars.title"))
        .size(VARS_W)
        .close_label(cx.text("match_replace.vars.close"))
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

fn select_rule(app: &mut App, id: &str) {
    let r = &mut app.match_replace.http;
    if let Some(rule) = r.rules.iter().find(|x| x.id == id) {
        r.editor = Some(draft_from_rule(rule));
        r.editor_error = None;
        r.open = None;
    }
}

fn rule_row(app: &App, cx: &Cx, index: usize, rule: &RewriteRule) -> ui::RailRow<App> {
    let n = index + 1;
    let chosen = app
        .match_replace
        .http
        .editor
        .as_ref()
        .and_then(|d| d.id.as_deref())
        == Some(rule.id.as_str());
    let (on_id, pick_id) = (rule.id.clone(), rule.id.clone());
    let on = ui::switch(
        format!("intercept-rewrite-{n}-on"),
        cx.format("match_replace.enable_rule", &[("name", &rule.name)]),
    )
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
    .build(cx);
    let mut detail: Vec<String> = rule.actions.iter().map(describe_action).collect();
    if rule.matcher != RewriteMatcher::default() {
        detail.push(describe_matcher(&rule.matcher));
    }
    let answers = |a: &RewriteAction| matches!(a, RewriteAction::AnswerWith { .. });
    if !rule.actions.iter().any(answers) {
        detail.push(phase_word(cx, rule.phase).to_string());
    }
    ui::rail_row(format!("intercept-rewrite-{n}"), rule.name.clone())
        .detail(detail.join("; "))
        .wrap_name()
        .lead(on)
        .selected(chosen)
        .dim(!rule.enabled)
        .on_press(move |s: &mut App, _| select_rule(s, &pick_id))
}

/// The rows of the rail for the rules that read as matching `query`.
pub fn rows(app: &App, cx: &Cx, query: &str) -> Vec<ui::RailRow<App>> {
    app.match_replace
        .http
        .rules
        .iter()
        .enumerate()
        .filter(|(_, r)| matches(r, query))
        .map(|(i, r)| rule_row(app, cx, i, r))
        .collect()
}

/// The saved rules the proxy cannot use, in red.
pub fn problems(app: &App, cx: &Cx) -> Option<El<App>> {
    let s = &app.match_replace.http;
    (!s.problems.is_empty()).then(|| {
        let list: Vec<String> = s
            .problems
            .iter()
            .map(|p| match p {
                RewriteProblem::Skipped { name, error } => cx.format(
                    "match_replace.problem.skipped",
                    &[("name", name), ("error", error)],
                ),
                RewriteProblem::Unreadable { name, error } => cx.format(
                    "match_replace.problem.unreadable",
                    &[("name", name), ("error", error)],
                ),
                RewriteProblem::Read(error) => error.clone(),
            })
            .collect();
        role::body(
            cx.theme(),
            cx.format(
                "match_replace.problem.not_applied",
                &[("list", &list.join("; "))],
            ),
        )
        .key("intercept-rewrite-problems")
        .color(cx.theme().colors.danger)
        .role(Role::Alert)
        .max_lines(4)
    })
}

/// Whether there is nothing to list and nothing being written.
pub fn nothing(app: &App) -> bool {
    let s = &app.match_replace.http;
    s.rules.is_empty() && s.editor.is_none()
}

impl State {
    /// `draft` in the editor, as a rule not saved yet.
    pub(super) fn edit_new(&mut self, draft: Draft) {
        self.editor = Some(draft);
        self.editor_error = None;
        self.open = None;
    }
}

/// A new rule in the editor.
pub fn add_rule(app: &mut App) {
    app.match_replace.http.edit_new(Draft::default());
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
                Tone::Success,
                app.format("match_replace.saved", &[("name", &name)]),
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

pub(super) fn with_draft(app: &mut App, change: impl FnOnce(&mut Draft)) {
    if let Some(d) = &mut app.match_replace.http.editor {
        change(d);
    }
}

/// A field of the grid: `label` (and `help` behind an icon when there is any) over `control`,
/// what is wrong with it in red under it.
pub(super) fn labelled(
    cx: &Cx,
    key: &str,
    label: &str,
    help: &str,
    control: El<App>,
    error: Option<(&str, &str)>,
) -> El<App> {
    let t = cx.theme();
    let head = row()
        .w_full()
        .gap(space::XS)
        .align(Align::Center)
        .h(20.0)
        .child(role::label(t, label).max_lines(1).min_w(0.0))
        .children((!help.is_empty()).then(|| ui::info(cx, &format!("{key}-info"), help)));
    let mut field = col()
        .key(format!("{key}-field"))
        .min_w(0.0)
        .gap(space::XS)
        .child(head)
        .child(row().w_full().child(control));
    if let Some((error_key, words)) = error {
        field = field.child(ui::form::error(t, error_key, words));
    }
    field
}

/// A switch on its own line of a group, its help behind an icon.
pub(super) fn switch_line(
    cx: &Cx,
    key: &str,
    label: &str,
    help: &str,
    on: bool,
    on_change: impl Fn(&mut App, bool) + 'static,
) -> El<App> {
    row()
        .key(format!("{key}-row"))
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(
            ui::switch(key, label)
                .on(on)
                .on_change(move |s: &mut App, _, v| on_change(s, v))
                .build(cx),
        )
        .children((!help.is_empty()).then(|| ui::info(cx, &format!("{key}-info"), help)))
}

/// The detail's page and its bar: the groups centred and scrolling, the bar at the foot.
pub(super) fn editor_frame(cx: &Cx, key: &str, groups: Vec<El<App>>, bar: El<App>) -> El<App> {
    let tk = Tokens::of(cx.theme());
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
                .pad(tk.inset)
                .child(ui::form::column(
                    &format!("{key}-column"),
                    col().w_full().gap(tk.inset).children(groups),
                )),
        )
        .child(bar)
}

pub(super) fn draft_input(
    cx: &Cx,
    key: &str,
    label: &str,
    help: &str,
    (value, placeholder): (&str, &str),
    set: fn(&mut Draft, String),
    error: Option<&str>,
) -> El<App> {
    let key = format!("intercept-rewrite-{key}");
    let control = ui::field(cx, &key, label, value.to_string())
        .placeholder(placeholder.to_string())
        .on_change(move |s: &mut App, _, v| with_draft(s, |d| set(d, v)))
        .on_submit(|s: &mut App, _| save_editor(s))
        .build(cx)
        .w_full();
    labelled(
        cx,
        &key,
        label,
        help,
        control,
        error.map(|e| ("intercept-rewrite-error", e)),
    )
}

pub(super) fn draft_select<T: Copy + PartialEq + 'static>(
    app: &App,
    cx: &Cx,
    key: &'static str,
    label: &str,
    (options, value): (&'static [(T, &'static str)], T),
    set: fn(&mut Draft, T),
) -> El<App> {
    let control = ui::select(key, label)
        .options(options.iter().map(|(_, words)| cx.text(words)))
        .selected(options.iter().position(|(v, _)| *v == value))
        .max_w(f32::MAX)
        .open(app.match_replace.http.open == Some(key))
        .on_open(move |s: &mut App, open| s.match_replace.http.open = open.then_some(key))
        .on_choose(move |s: &mut App, i| {
            if let Some((v, _)) = options.get(i) {
                with_draft(s, |d| set(d, *v));
            }
        })
        .build(cx)
        .w_full();
    labelled(cx, key, label, "", control, None)
}

/// The key of the editor's title: a new rule or the saved one being changed.
fn editor_title_key(d: &Draft) -> &'static str {
    if d.id.is_some() {
        "match_replace.edit_rule"
    } else {
        "match_replace.new_rule"
    }
}

/// The field a refused draft is about, by what it takes to be accepted, in the order
/// [`rule_from_draft`] looks.
fn faulty_field(d: &Draft, rules: &[RewriteRule]) -> &'static str {
    if d.name.trim().is_empty() {
        return "name";
    }
    if d.kind == Kind::AnswerWith {
        if let Some(field) = d.answer.fault() {
            return field;
        }
    } else if parse_status(&d.status_code, "").is_err() {
        return "status";
    }
    if d.kind == Kind::SetStatus && !matches!(parse_status(&d.value, ""), Ok(Some(_))) {
        return "value";
    }
    let accepted = |draft: Draft| rule_from_draft(&draft, rules, String::new()).is_ok();
    if !d.host_regex.is_empty()
        && accepted(Draft {
            host_regex: String::new(),
            ..d.clone()
        })
    {
        return "host";
    }
    if !d.path_regex.is_empty()
        && accepted(Draft {
            path_regex: String::new(),
            ..d.clone()
        })
    {
        return "path";
    }
    match d.kind {
        Kind::SetStatus => "value",
        // What the proxy finds wrong with an answer that the form does not is in its headers.
        Kind::AnswerWith => "headers",
        _ => "target",
    }
}

/// The selected rule's editor: the rule and what it applies to in two groups, then Move up,
/// Move down, Delete, Cancel and Save.
pub fn editor(app: &App, cx: &Cx, width: f32) -> El<App> {
    let s = &app.match_replace.http;
    let Some(d) = &s.editor else {
        let add = ui::button(
            cx,
            "intercept-rewrite-editor-add",
            cx.text("match_replace.add_rule"),
            Button::Quiet,
        )
        .icon(Builtin::Plus)
        .on_press(super::add_rule)
        .build(cx);
        return ui::empty_state(
            cx,
            "intercept-rewrite-editor-empty",
            cx.text("match_replace.none_selected"),
            Some(cx.text("match_replace.none_selected_body")),
            Some(add),
        );
    };
    let inner = ui::form::group_w(cx.theme(), width);
    let fault = s
        .editor_error
        .as_deref()
        .map(|why| (faulty_field(d, &s.rules), why));
    let error = |field: &str| fault.and_then(|(at, why)| (at == field).then_some(why));
    let pattern = d.kind.is_pattern();
    let target_label = cx.text(match (pattern, d.literal) {
        (true, true) => "match_replace.field.match_text",
        (true, false) => "match_replace.field.match_regex",
        (false, _) => "match_replace.field.header_name",
    });
    let value_label = cx.text(match (d.kind, pattern) {
        (Kind::SetStatus, _) => "match_replace.field.status_code",
        (_, true) => "match_replace.field.replace_or_remove",
        _ => "match_replace.field.header_value",
    });
    let placeholders: Vec<String> = s
        .var_names
        .iter()
        .map(String::as_str)
        .chain(BUILTIN_VARIABLES)
        .map(|n| format!("{{{{{n}}}}}"))
        .collect();
    let placeholders = cx.format(
        "match_replace.placeholders",
        &[("list", &placeholders.join(" "))],
    );
    let mut rule = vec![
        (
            Width::Medium,
            draft_input(
                cx,
                "name",
                cx.text("ui.name"),
                "",
                (&d.name, cx.text("match_replace.name_example")),
                |d, v| d.name = v,
                error("name"),
            ),
        ),
        (
            Width::Medium,
            draft_select(
                app,
                cx,
                "intercept-rewrite-kind",
                cx.text("match_replace.field.action"),
                (KINDS, d.kind),
                |d, v| d.kind = v,
            ),
        ),
    ];
    let answers = d.kind == Kind::AnswerWith;
    if answers {
        rule.extend(answer::fields(app, cx, d, &placeholders, error));
    }
    if !answers && d.kind != Kind::SetStatus {
        rule.push((
            Width::Full,
            draft_input(
                cx,
                "target",
                target_label,
                d.kind.hint(cx),
                (&d.target, ""),
                |d, v| d.target = v,
                error("target"),
            ),
        ));
    }
    if !answers && d.kind != Kind::RemoveHeader {
        rule.push((
            Width::Full,
            draft_input(
                cx,
                "value",
                value_label,
                &placeholders,
                (&d.value, ""),
                |d, v| d.value = v,
                error("value"),
            ),
        ));
    }
    let mut rule = vec![ui::form::grid(cx, inner, rule)];
    if pattern {
        rule.push(switch_line(
            cx,
            "intercept-rewrite-literal",
            cx.text("match_replace.field.literal_text"),
            "",
            d.literal,
            |s, on| with_draft(s, |d| d.literal = on),
        ));
    }
    let phase = || {
        (
            Width::Short,
            draft_select(
                app,
                cx,
                "intercept-rewrite-phase",
                cx.text("match_replace.field.scope"),
                (PHASES, d.phase),
                |d, v| d.phase = v,
            ),
        )
    };
    let status = || {
        (
            Width::Medium,
            draft_input(
                cx,
                "status",
                cx.text("match_replace.field.response_status"),
                "",
                (&d.status_code, cx.text("match_replace.any_status")),
                |d, v| d.status_code = v,
                error("status"),
            ),
        )
    };
    let mut applies: Vec<(Width, El<App>)> = (!answers).then(phase).into_iter().collect();
    applies.push((
        if answers { Width::Full } else { Width::Short },
        draft_input(
            cx,
            "method",
            cx.text("ui.method"),
            "",
            (&d.method, cx.text("match_replace.any_method")),
            |d, v| d.method = v,
            None,
        ),
    ));
    applies.extend((!answers).then(status));
    applies.extend([
        (
            Width::Medium,
            draft_input(
                cx,
                "host",
                cx.text("match_replace.field.host_regex"),
                "",
                (&d.host_regex, cx.text("match_replace.any_host")),
                |d, v| d.host_regex = v,
                error("host"),
            ),
        ),
        (
            Width::Medium,
            draft_input(
                cx,
                "path",
                cx.text("match_replace.field.path_regex"),
                "",
                (&d.path_regex, cx.text("match_replace.any_path")),
                |d, v| d.path_regex = v,
                error("path"),
            ),
        ),
    ]);
    let applies = vec![
        ui::form::grid(cx, inner, applies),
        switch_line(
            cx,
            "intercept-rewrite-in-scope",
            cx.text("match_replace.only_in_scope"),
            cx.text("match_replace.in_scope_hint"),
            d.in_scope_only,
            |s, on| with_draft(s, |d| d.in_scope_only = on),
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
            ui::icon_button(
                cx,
                "intercept-rewrite-up",
                cx.text("match_replace.move_up"),
                Builtin::ArrowUp,
            )
            .disabled(at.is_none_or(|i| i == 0))
            .on_press(|s: &mut App, _| move_selected(s, -1))
            .build(cx),
            ui::icon_button(
                cx,
                "intercept-rewrite-down",
                cx.text("match_replace.move_down"),
                Builtin::ArrowDown,
            )
            .disabled(at.is_none_or(|i| i == last))
            .on_press(|s: &mut App, _| move_selected(s, 1))
            .build(cx),
            ui::icon_button(
                cx,
                "intercept-rewrite-delete",
                cx.text("match_replace.delete_rule"),
                Builtin::Trash,
            )
            .on_press(|s: &mut App, _| delete_selected(s))
            .build(cx),
        ]);
    }
    let actions = ui::button_row("intercept-rewrite-actions")
        .button(
            "intercept-rewrite-cancel",
            cx.text("ui.cancel"),
            Button::Ghost,
            |b| b.on_press(|s: &mut App, _| close(s)),
        )
        .button(
            "intercept-rewrite-save",
            cx.text("match_replace.save_rule"),
            Button::Primary,
            |b| b.on_press(|s: &mut App, _| save_editor(s)),
        )
        .build(cx);
    editor_frame(
        cx,
        "intercept-rewrite-editor",
        vec![
            ui::form::group(
                cx,
                "intercept-rewrite-rule",
                cx.text(editor_title_key(d)),
                answers.then(|| {
                    let words = cx.text("match_replace.answer.help");
                    ui::info(cx, "intercept-rewrite-answer-info", words)
                }),
                rule,
            ),
            ui::form::group(
                cx,
                "intercept-rewrite-applies",
                cx.text("match_replace.applies_to"),
                None,
                applies,
            ),
        ],
        ui::action_bar(cx, "intercept-rewrite-bar", start, [actions]),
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
