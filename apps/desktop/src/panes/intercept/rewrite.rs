//! The Rewrite sub-tab (`RewriteRulesTab`): workspace variables for `{{name}}` placeholders,
//! then the match & replace rules in the order the proxy applies them, edited in a dialog. The
//! rules are stored as the Tauri commands store them and handed to the running proxy, which
//! also loads them itself when it starts.

use std::collections::BTreeMap;

use penta_proxy::{
    RewriteAction, RewriteMatcher, RewritePhase, RewriteRule, validate_rewrite_rule,
};
use weft::kit::{Banner, Checkbox, Dialog, Tone};
use weft::{Align, Builtin, Cx, El, Role, col, el, row};

use super::{W, bar, cell, control_w, data, empty, fit, hint, table_head, table_row, words};
use crate::App;
use crate::ui::{self, Size, Tokens, grid, space, text as role, text_w};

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
            kind: Kind::SetHeader,
            target: String::new(),
            value: String::new(),
            literal: false,
        }
    }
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
    /// The open rule dialog.
    editor: Option<Draft>,
    editor_error: Option<String>,
    /// The select whose menu is open in the dialog.
    open: Option<&'static str>,
    /// Rules added this session, so two added in one millisecond differ.
    next_id: u64,
}

/// Read the rules and, unless they are being edited, the variables.
pub fn load(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.rewrite_rules(), |app, _, result| match result {
        Ok(view) => {
            let s = &mut app.intercept.rewrite;
            s.rules = view.rules;
            s.problems = view.problems;
        }
        Err(e) => {
            let s = &mut app.intercept.rewrite;
            s.problems = vec![e];
        }
    });
    if !app.intercept.rewrite.vars_dirty {
        app.spawn(host.rewrite_variables(), |app, _, vars| {
            let s = &mut app.intercept.rewrite;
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
        let rules = &mut app.intercept.rewrite.rules;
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
    app.intercept.rewrite.rules.retain(|r| r.id != id);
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
    let s = &mut app.intercept.rewrite;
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
                let s = &mut app.intercept.rewrite;
                s.vars_dirty = false;
                s.var_names = names;
                app.toast(
                    Tone::Neutral,
                    format!(
                        "Saved {count} rewrite variable{}.",
                        if count == 1 { "" } else { "s" }
                    ),
                );
            }
            Err(e) => app.intercept.rewrite.vars_error = Some(e),
        },
    );
}

fn edit_vars(app: &mut App, change: impl FnOnce(&mut Vec<VarRow>)) {
    let s = &mut app.intercept.rewrite;
    change(&mut s.vars);
    s.vars_dirty = true;
    s.vars_error = None;
}

fn variables_section(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let s = &app.intercept.rewrite;
    let top = bar(
        "intercept-vars-bar",
        cx,
        row()
            .w(0.0)
            .grow(1.0)
            .child(role::body_strong(t, "Variables").role(Role::Heading)),
        [
            ui::button(cx, "intercept-var-add", "Add variable", ui::Kind::Ghost)
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| {
                    let r = &mut s.intercept.rewrite;
                    r.next_var += 1;
                    let key = r.next_var;
                    edit_vars(s, |rows| {
                        rows.push(VarRow {
                            key,
                            name: String::new(),
                            value: String::new(),
                        });
                    });
                })
                .build(cx),
            ui::button(cx, "intercept-var-save", "Save variables", ui::Kind::Quiet)
                .disabled(!s.vars_dirty)
                .on_press(|s: &mut App, _| save_variables(s))
                .build(cx),
        ],
    );
    let mut section = col().key("intercept-vars").w_full().shrink(0.0).child(top);
    if !s.vars.is_empty() {
        let tools = W::Px(tk.control_h + ink.pad * 2.0);
        section = section.child(table_head(
            "intercept-vars-head",
            cx,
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
            section = section.child(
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
        section = section.child(
            row()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .child(hint("intercept-vars-error", e.clone(), cx).color(t.colors.danger)),
        );
    }
    section
}

/// The columns for a pane of `size`: Phase and Match leave a compact pane.
fn columns(t: &weft::Theme, ink: &grid::Ink, size: Size) -> Vec<(&'static str, &'static str, W)> {
    let tk = Tokens::of(t);
    let mut out = vec![
        ("on", "On", fit(ink, 0, "On")),
        ("name", "Rule", W::Share(0.6)),
    ];
    if size != Size::Compact {
        out.push(("phase", "Phase", fit(ink, 2, "response")));
        out.push(("match", "Match", W::Share(1.0)));
    }
    out.push(("action", "Action", W::Share(1.0)));
    out.push((
        "tools",
        "",
        W::Px(3.0 * tk.control_h + control_w(t, "Edit", false) + 3.0 * space::XS + 2.0 * ink.pad),
    ));
    out
}

fn rule_row(app: &App, cx: &Cx, index: usize, rule: &RewriteRule, size: Size) -> El<App> {
    let t = cx.theme();
    let c = &t.colors;
    let ink = grid::Ink::of(t);
    let last = app.intercept.rewrite.rules.len().saturating_sub(1);
    let n = index + 1;
    let key = |s: &str| format!("intercept-rewrite-{n}-{s}");
    let (up_id, down_id, edit_id, del_id, on_id) = (
        rule.id.clone(),
        rule.id.clone(),
        rule.id.clone(),
        rule.id.clone(),
        rule.id.clone(),
    );
    let tools = row()
        .gap(space::XS)
        .align(Align::Center)
        .child(
            ui::icon_button(
                cx,
                &key("up"),
                &format!("Move rule {} up", rule.name),
                Builtin::ArrowUp,
            )
            .disabled(index == 0)
            .on_press(move |s: &mut App, _| {
                let changed = move_rule(&s.intercept.rewrite.rules, &up_id, -1);
                upsert(s, changed);
            })
            .build(cx),
        )
        .child(
            ui::icon_button(
                cx,
                &key("down"),
                &format!("Move rule {} down", rule.name),
                Builtin::ArrowDown,
            )
            .disabled(index == last)
            .on_press(move |s: &mut App, _| {
                let changed = move_rule(&s.intercept.rewrite.rules, &down_id, 1);
                upsert(s, changed);
            })
            .build(cx),
        )
        .child(
            ui::button(cx, &key("edit"), "Edit", ui::Kind::Ghost)
                .on_press(move |s: &mut App, _| {
                    let r = &mut s.intercept.rewrite;
                    if let Some(rule) = r.rules.iter().find(|x| x.id == edit_id) {
                        r.editor = Some(draft_from_rule(rule));
                        r.editor_error = None;
                    }
                })
                .build(cx),
        )
        .child(
            ui::icon_button(
                cx,
                &key("delete"),
                &format!("Delete rule {}", rule.name),
                Builtin::Trash,
            )
            .on_press(move |s: &mut App, _| delete(s, del_id.clone()))
            .build(cx),
        );
    let actions: Vec<String> = rule.actions.iter().map(describe_action).collect();
    let mut tools = Some(tools);
    let mut on = Some(
        Checkbox::new(key("on"), format!("Enable rule {}", rule.name))
            .state(rule.enabled)
            .hide_label()
            .on_change(move |s: &mut App, _, check| {
                if let Some(r) = s.intercept.rewrite.rules.iter().find(|r| r.id == on_id) {
                    let mut r = r.clone();
                    r.enabled = check.is_on();
                    upsert(s, vec![r]);
                }
            })
            .build(cx),
    );
    let cells = columns(t, &ink, size)
        .into_iter()
        .enumerate()
        .map(|(i, (col, _, w))| {
            let inner = match col {
                "on" => on.take().unwrap_or_else(el),
                "name" => words(&ink, rule.name.clone(), c.text_strong).key(key("name")),
                "phase" => words(&ink, phase_word(rule.phase), c.text_body).key(key("phase")),
                "match" => {
                    data(&ink, describe_matcher(&rule.matcher), c.text_body).key(key("match"))
                }
                "action" => data(&ink, actions.join("; "), c.text_body).key(key("action")),
                _ => tools.take().unwrap_or_else(el),
            };
            cell(&ink, i, w, inner)
        })
        .collect::<Vec<_>>();
    table_row(format!("intercept-rewrite-{n}"), &ink, false, cells)
}

pub fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let s = &app.intercept.rewrite;
    let top = bar(
        "intercept-rewrite-bar",
        cx,
        hint(
            "intercept-rewrite-hint",
            "Rules run top to bottom on every proxied message they match.",
            cx,
        ),
        [
            ui::button(cx, "intercept-rewrite-add", "Add rule", ui::Kind::Primary)
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| {
                    let r = &mut s.intercept.rewrite;
                    r.editor = Some(Draft::default());
                    r.editor_error = None;
                })
                .build(cx),
        ],
    );
    let mut pane = col()
        .key("intercept-rewrite")
        .w_full()
        .h_full()
        .child(variables_section(app, cx))
        .child(ui::divider(t))
        .child(top)
        .child(ui::divider(t));
    if !s.problems.is_empty() {
        pane = pane.child(
            col().w_full().pad_xy(tk.inset, tk.block).child(
                Banner::callout(
                    "intercept-rewrite-problems",
                    Tone::Warning,
                    s.problems.join("\n"),
                )
                .title("Some saved rules are not applied")
                .build(cx),
            ),
        );
    }
    if s.rules.is_empty() {
        return pane.child(empty(
            "intercept-rewrite-empty",
            "No match & replace rules",
            "Add a rule to rewrite headers, the first line, the path or the body in flight.",
            cx,
        ));
    }
    let cols: Vec<(&str, W)> = columns(t, &ink, size)
        .into_iter()
        .map(|(_, title, w)| (title, w))
        .collect();
    let mut rows = col().key("intercept-rewrite-rows").w_full();
    for (i, rule) in s.rules.iter().enumerate() {
        rows = rows.child(rule_row(app, cx, i, rule, size));
    }
    pane.child(table_head("intercept-rewrite-head", cx, &ink, &cols))
        .child(
            col()
                .key("intercept-rewrite-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .child(rows),
        )
}

fn close(app: &mut App) {
    let r = &mut app.intercept.rewrite;
    r.editor = None;
    r.editor_error = None;
    r.open = None;
}

fn save_dialog(app: &mut App) {
    let r = &mut app.intercept.rewrite;
    r.next_id += 1;
    let Some(draft) = &r.editor else { return };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    match rule_from_draft(draft, &r.rules, format!("rule-{stamp}-{}", r.next_id)) {
        Ok(rule) => {
            let name = rule.name.clone();
            close(app);
            upsert(app, vec![rule]);
            app.toast(
                Tone::Neutral,
                format!("Saved match & replace rule \"{name}\"."),
            );
        }
        Err(e) => r.editor_error = Some(e),
    }
}

fn with_draft(app: &mut App, change: impl FnOnce(&mut Draft)) {
    if let Some(d) = &mut app.intercept.rewrite.editor {
        change(d);
    }
}

/// The dialog's labels, for the width of its label column.
const LABELS: [&str; 12] = [
    "Name",
    "Enabled",
    "Phase",
    "Host regex",
    "Method",
    "Path regex",
    "Response status",
    "Action",
    "Header name",
    "Match regex",
    "Replace with (empty removes)",
    "Match mode",
];

/// One `label | control` line of the dialog's grid; in a compact pane the label is above.
fn field(cx: &Cx, size: Size, label: &str, control: El<App>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let words = role::label(t, label.to_string()).color(t.colors.text_body);
    if size == Size::Compact {
        return col()
            .w_full()
            .gap(space::XS)
            .child(words)
            .child(row().w_full().child(control));
    }
    let label_w = LABELS
        .iter()
        .map(|l| text_w(tk.text.label.size, l))
        .fold(0.0, f32::max);
    row()
        .w_full()
        .min_h(tk.control_h)
        .gap(tk.block)
        .align(Align::Center)
        .child(words.w(label_w).shrink(0.0))
        .child(row().grow(1.0).w(0.0).min_w(0.0).child(control))
}

fn draft_input(
    cx: &Cx,
    size: Size,
    key: &str,
    label: &str,
    value: &str,
    placeholder: &str,
    set: fn(&mut Draft, String),
) -> El<App> {
    field(
        cx,
        size,
        label,
        ui::field(
            cx,
            &format!("intercept-rewrite-{key}"),
            label,
            value.to_string(),
        )
        .placeholder(placeholder.to_string())
        .on_change(move |s: &mut App, _, v| with_draft(s, |d| set(d, v)))
        .on_submit(|s: &mut App, _| save_dialog(s))
        .build(cx)
        .w_full(),
    )
}

#[allow(clippy::too_many_arguments)]
fn draft_select<T: Copy + PartialEq + 'static>(
    app: &App,
    cx: &Cx,
    size: Size,
    key: &'static str,
    label: &str,
    options: &'static [(T, &'static str)],
    value: T,
    set: fn(&mut Draft, T),
) -> El<App> {
    field(
        cx,
        size,
        label,
        ui::select(key, label)
            .options(options.iter().map(|(_, words)| *words))
            .selected(options.iter().position(|(v, _)| *v == value))
            .open(app.intercept.rewrite.open == Some(key))
            .on_open(move |s: &mut App, open| s.intercept.rewrite.open = open.then_some(key))
            .on_choose(move |s: &mut App, i| {
                if let Some((v, _)) = options.get(i) {
                    with_draft(s, |d| set(d, *v));
                }
            })
            .build(cx),
    )
}

/// The rule dialog (`RewriteRuleDialog`), as the two overlays the shell puts last.
pub fn dialog(app: &App, cx: &Cx, size: Size) -> Vec<El<App>> {
    let s = &app.intercept.rewrite;
    let Some(d) = &s.editor else {
        return Vec::new();
    };
    let t = cx.theme();
    let tk = Tokens::of(t);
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
    let mut grid = col()
        .key("intercept-rewrite-form")
        .w_full()
        .gap(tk.gap)
        .child(draft_input(
            cx,
            size,
            "name",
            "Name",
            &d.name,
            "",
            |d, v| {
                d.name = v;
            },
        ))
        .child(field(
            cx,
            size,
            "Enabled",
            Checkbox::new("intercept-rewrite-enabled", "Apply this rule")
                .state(d.enabled)
                .on_change(|s: &mut App, _, c| with_draft(s, |d| d.enabled = c.is_on()))
                .build(cx),
        ))
        .child(draft_select(
            app,
            cx,
            size,
            "intercept-rewrite-phase",
            "Phase",
            PHASES,
            d.phase,
            |d, v| d.phase = v,
        ))
        .child(draft_input(
            cx,
            size,
            "host",
            "Host regex",
            &d.host_regex,
            "any host",
            |d, v| d.host_regex = v,
        ))
        .child(draft_input(
            cx,
            size,
            "method",
            "Method",
            &d.method,
            "any method",
            |d, v| d.method = v,
        ))
        .child(draft_input(
            cx,
            size,
            "path",
            "Path regex",
            &d.path_regex,
            "any path",
            |d, v| d.path_regex = v,
        ))
        .child(draft_input(
            cx,
            size,
            "status",
            "Response status",
            &d.status_code,
            "any status (responses only)",
            |d, v| d.status_code = v,
        ))
        .child(draft_select(
            app,
            cx,
            size,
            "intercept-rewrite-kind",
            "Action",
            KINDS,
            d.kind,
            |d, v| d.kind = v,
        ));
    if d.kind != Kind::SetStatus {
        grid = grid.child(draft_input(
            cx,
            size,
            "target",
            target_label,
            &d.target,
            "",
            |d, v| d.target = v,
        ));
    }
    if d.kind != Kind::RemoveHeader {
        grid = grid.child(draft_input(
            cx,
            size,
            "value",
            value_label,
            &d.value,
            "",
            |d, v| d.value = v,
        ));
    }
    if pattern {
        grid = grid.child(field(
            cx,
            size,
            "Match mode",
            Checkbox::new(
                "intercept-rewrite-literal",
                "Literal text (no regex, no $1 groups)",
            )
            .state(d.literal)
            .on_change(|s: &mut App, _, c| with_draft(s, |d| d.literal = c.is_on()))
            .build(cx),
        ));
    }
    let placeholders: Vec<String> = s
        .var_names
        .iter()
        .map(String::as_str)
        .chain(BUILTIN_VARIABLES)
        .map(|n| format!("{{{{{n}}}}}"))
        .collect();
    let hint_words = format!(
        "{} Placeholders: {}.",
        d.kind.hint(),
        placeholders.join(" ")
    );
    let mut body = col()
        .key("intercept-rewrite-dialog-body")
        .w_full()
        .gap(tk.block)
        .child(grid)
        .child(
            role::body(t, hint_words.trim_start().to_string())
                .key("intercept-rewrite-placeholders")
                .color(t.colors.text_muted),
        );
    if let Some(e) = &s.editor_error {
        body = body.child(
            Banner::callout("intercept-rewrite-error", Tone::Danger, e.clone())
                .title("Rule not saved")
                .build(cx),
        );
    }
    body = body.child(
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(el().grow(1.0))
            .child(
                ui::button(cx, "intercept-rewrite-cancel", "Cancel", ui::Kind::Ghost)
                    .on_press(|s: &mut App, _| close(s))
                    .build(cx),
            )
            .child(
                ui::button(cx, "intercept-rewrite-save", "Save rule", ui::Kind::Primary)
                    .on_press(|s: &mut App, _| save_dialog(s))
                    .build(cx),
            ),
    );
    let title = if d.id.is_some() {
        "Edit match & replace rule"
    } else {
        "Add match & replace rule"
    };
    Dialog::new("intercept-rewrite-dialog", title)
        .size(DIALOG_W)
        .close_label("Close rule editor")
        .child(body)
        .initial_focus("intercept-rewrite-name")
        .on_dismiss(|s: &mut App, _| close(s))
        .build(cx)
        .into()
}

/// React's `.modal` width for the rule editor.
const DIALOG_W: f32 = 640.0;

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
