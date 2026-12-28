//! WebSocket match and replace: load, add, edit, switch, reorder and delete `WsRewriteRule`
//! entries, validated and saved via `proxy::save_ws_rewrite_rules` and pushed live to
//! `host.ws_controller()`. The rule being edited is the table's selection.

use proxy::{WsMatchKind, WsRewriteRule, WsRuleDirection};
use weft::kit::{SwitchSize, Tone};
use weft::{Align, Builtin, Cx, El, col};

use super::http;
use crate::App;
use ui::form::Width;
use ui::{self, Kind, space};

const DIRECTIONS: &[(WsRuleDirection, &str)] = &[
    (
        WsRuleDirection::ClientToServer,
        "match_replace.ws.to_server",
    ),
    (
        WsRuleDirection::ServerToClient,
        "match_replace.ws.to_client",
    ),
    (WsRuleDirection::Both, "match_replace.phase.both"),
];

const KINDS: &[(WsMatchKind, &str)] = &[
    (WsMatchKind::Literal, "match_replace.ws.literal"),
    (WsMatchKind::Regex, "match_replace.ws.regex"),
];

#[derive(Clone, Debug)]
pub struct RuleForm {
    /// The id of the rule being edited: an index would move under a delete or a reorder and
    /// the update land on another rule.
    pub editing: Option<String>,
    pub enabled: bool,
    pub direction: WsRuleDirection,
    pub kind: WsMatchKind,
    pub pattern: String,
    pub replacement: String,
    pub comment: String,
    /// Only connections whose URL is in the workspace scope.
    pub in_scope_only: bool,
    /// The form is shown: a rule is being edited or a new one written.
    pub open: bool,
    pub dir_open: bool,
    pub kind_open: bool,
    pub error: Option<String>,
}

impl Default for RuleForm {
    fn default() -> Self {
        Self {
            editing: None,
            enabled: true,
            direction: WsRuleDirection::ClientToServer,
            kind: WsMatchKind::Literal,
            pattern: String::new(),
            replacement: String::new(),
            comment: String::new(),
            in_scope_only: false,
            open: false,
            dir_open: false,
            kind_open: false,
            error: None,
        }
    }
}

#[derive(Default)]
pub struct State {
    pub rules: Vec<WsRewriteRule>,
    pub dirty: bool,
    pub saving: bool,
    pub form: RuleForm,
    pub save_error: Option<String>,
    next_seq: u64,
}

/// Read the saved rules; a list whose save failed (dirty, its error shown) is kept for Save
/// rules to try again rather than replaced on a tab switch.
pub fn load(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.ws_rewrite_rules(), |app, _, rules| {
        let s = &mut app.match_replace.ws;
        if s.dirty {
            return;
        }
        s.rules = rules;
        s.save_error = None;
    });
}

fn dir_label<'a>(cx: &'a Cx, dir: WsRuleDirection) -> &'a str {
    cx.text(
        DIRECTIONS
            .iter()
            .find(|(d, _)| *d == dir)
            .map_or("match_replace.phase.both", |(_, l)| l),
    )
}

fn kind_label<'a>(cx: &'a Cx, kind: WsMatchKind) -> &'a str {
    cx.text(
        KINDS
            .iter()
            .find(|(k, _)| *k == kind)
            .map_or("match_replace.ws.literal", |(_, l)| l),
    )
}

fn save_all(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.match_replace.ws.saving {
        return;
    }
    let rules = app.match_replace.ws.rules.clone();
    app.match_replace.ws.saving = true;
    app.match_replace.ws.save_error = None;
    app.spawn(host.save_ws_rewrite_rules_live(rules), |app, _, res| {
        app.match_replace.ws.saving = false;
        match res {
            Ok(saved) => {
                app.match_replace.ws.rules = saved;
                app.match_replace.ws.dirty = false;
                app.match_replace.ws.save_error = None;
                app.toast(Tone::Success, app.text("match_replace.ws.saved"));
            }
            Err(e) => {
                app.match_replace.ws.save_error = Some(e.clone());
                app.toast(Tone::Danger, e);
            }
        }
    });
}

/// The form into `rules`: the rule it edits takes its values, or a new rule `new_id` joins the
/// end.
fn apply_form(rules: &mut Vec<WsRewriteRule>, form: &RuleForm, new_id: impl FnOnce() -> String) {
    let existing = form
        .editing
        .as_ref()
        .and_then(|id| rules.iter_mut().find(|r| &r.id == id));
    let (id, at) = match existing {
        Some(r) => (r.id.clone(), Some(r)),
        None => (new_id(), None),
    };
    let next = WsRewriteRule {
        id,
        enabled: form.enabled,
        direction: form.direction,
        kind: form.kind,
        pattern: form.pattern.clone(),
        replacement: form.replacement.clone(),
        comment: form.comment.clone(),
        in_scope_only: form.in_scope_only,
    };
    match at {
        Some(r) => *r = next,
        None => rules.push(next),
    }
}

fn submit_form(app: &mut App) {
    let s = &mut app.match_replace.ws;
    if s.form.pattern.is_empty() {
        s.form.error = Some(crate::i18n::text("match_replace.ws.empty_pattern"));
        return;
    }
    s.form.error = None;
    s.next_seq = s.next_seq.wrapping_add(1);
    let seq = s.next_seq;
    apply_form(&mut s.rules, &s.form, || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        format!("ws-rule-{now:x}-{seq}")
    });
    s.form = RuleForm::default();
    s.dirty = true;
    save_all(app);
}

fn edit_rule(app: &mut App, index: usize) {
    let Some(rule) = app.match_replace.ws.rules.get(index).cloned() else {
        return;
    };
    app.match_replace.ws.form = RuleForm {
        editing: Some(rule.id),
        enabled: rule.enabled,
        direction: rule.direction,
        kind: rule.kind,
        pattern: rule.pattern,
        replacement: rule.replacement,
        comment: rule.comment,
        in_scope_only: rule.in_scope_only,
        open: true,
        dir_open: false,
        kind_open: false,
        error: None,
    };
}

fn toggle_rule(app: &mut App, index: usize, enabled: bool) {
    if let Some(rule) = app.match_replace.ws.rules.get_mut(index) {
        rule.enabled = enabled;
        app.match_replace.ws.dirty = true;
        save_all(app);
    }
}

fn move_rule(app: &mut App, index: usize, delta: isize) {
    let len = app.match_replace.ws.rules.len();
    let Ok(target) = usize::try_from(index as isize + delta) else {
        return;
    };
    if index >= len || target >= len {
        return;
    }
    app.match_replace.ws.rules.swap(index, target);
    app.match_replace.ws.dirty = true;
    save_all(app);
}

fn delete_rule(app: &mut App, index: usize) {
    if index >= app.match_replace.ws.rules.len() {
        return;
    }
    let removed = app.match_replace.ws.rules.remove(index);
    if app.match_replace.ws.form.editing.as_ref() == Some(&removed.id) {
        app.match_replace.ws.form = RuleForm::default();
    }
    app.match_replace.ws.dirty = true;
    save_all(app);
}

/// Whether `rule` reads as matching `query` (pattern, replacement or note).
fn matches(rule: &WsRewriteRule, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let q = query.to_lowercase();
    [&rule.pattern, &rule.replacement, &rule.comment]
        .iter()
        .any(|s| s.to_lowercase().contains(&q))
}

fn rule_row(app: &App, cx: &Cx, i: usize, rule: &WsRewriteRule) -> ui::RailRow<App> {
    let selected = app.match_replace.ws.form.editing.as_ref() == Some(&rule.id);
    let on = ui::switch(
        format!("websockets-rule-on-{i}"),
        cx.format("match_replace.enable_rule", &[("name", &rule.pattern)]),
    )
    .on(rule.enabled)
    .size(SwitchSize::Small)
    .hide_label()
    .on_change(move |s: &mut App, _, next| toggle_rule(s, i, next))
    .build(cx);
    let change = format!("{} → {}", rule.pattern, rule.replacement);
    let (name, detail) = if rule.comment.is_empty() {
        (
            change,
            format!(
                "{}, {}",
                kind_label(cx, rule.kind),
                dir_label(cx, rule.direction)
            ),
        )
    } else {
        (rule.comment.clone(), change)
    };
    ui::rail_row(format!("websockets-rule-row-{i}"), name)
        .detail(detail)
        .lead(on)
        .selected(selected)
        .dim(!rule.enabled)
        .on_press(move |s: &mut App, _| edit_rule(s, i))
}

/// The rows of the rail for the rules that read as matching `query`.
pub fn rows(app: &App, cx: &Cx, query: &str) -> Vec<ui::RailRow<App>> {
    app.match_replace
        .ws
        .rules
        .iter()
        .enumerate()
        .filter(|(_, r)| matches(r, query))
        .map(|(i, r)| rule_row(app, cx, i, r))
        .collect()
}

/// The words of a save that failed, with Save again.
pub fn problems(app: &App, cx: &Cx) -> Option<El<App>> {
    let s = &app.match_replace.ws;
    let err = s.save_error.as_ref()?;
    Some(
        col()
            .key("websockets-rules-save-err")
            .w_full()
            .gap(space::XS)
            .align(Align::Start)
            .child(ui::form::error(
                cx.theme(),
                "websockets-rules-save-err-text",
                err,
            ))
            .child(
                ui::button(
                    cx,
                    "websockets-rules-save",
                    cx.text("match_replace.ws.save_again"),
                    Kind::Quiet,
                )
                .disabled(s.saving)
                .on_press(|app: &mut App, _| save_all(app))
                .build(cx),
            ),
    )
}

/// Whether there is nothing to list and nothing being written.
pub fn nothing(app: &App) -> bool {
    let s = &app.match_replace.ws;
    s.rules.is_empty() && !s.form.open
}

/// A new rule in the editor.
pub fn add_rule(app: &mut App) {
    app.match_replace.ws.form = RuleForm {
        open: true,
        ..RuleForm::default()
    };
}

fn input(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    placeholder: &str,
    set: fn(&mut RuleForm, String),
    error: Option<&str>,
) -> El<App> {
    let control = ui::field(cx, key, label, value.to_string())
        .placeholder(placeholder.to_string())
        .on_change(move |s: &mut App, _, v| set(&mut s.match_replace.ws.form, v))
        .on_submit(|s: &mut App, _| submit_form(s))
        .build(cx)
        .w_full();
    http::labelled(
        cx,
        key,
        label,
        "",
        control,
        error.map(|e| ("websockets-rule-form-err", e)),
    )
}

/// The editor of the selected or new rule: its fields, then Move up, Move down, Delete, Cancel
/// and Save.
pub fn editor(app: &App, cx: &Cx, width: f32) -> El<App> {
    let s = &app.match_replace.ws;
    let f = &s.form;
    if !f.open {
        let add = ui::button(
            cx,
            "websockets-rule-editor-add",
            cx.text("match_replace.add_rule"),
            Kind::Quiet,
        )
        .icon(Builtin::Plus)
        .on_press(|s: &mut App, _| add_rule(s))
        .build(cx);
        return ui::empty_state(
            cx,
            "websockets-rule-editor-empty",
            cx.text("match_replace.none_selected"),
            Some(cx.text("match_replace.none_selected_body")),
            Some(add),
        );
    }
    let inner = ui::form::group_w(cx.theme(), width);
    let dir_idx = DIRECTIONS
        .iter()
        .position(|(d, _)| *d == f.direction)
        .unwrap_or(0);
    let kind_idx = KINDS.iter().position(|(k, _)| *k == f.kind).unwrap_or(0);
    let dir_select = ui::select("websockets-rule-dir", cx.text("match_replace.field.scope"))
        .options(DIRECTIONS.iter().map(|(_, l)| cx.text(l)))
        .selected(Some(dir_idx))
        .max_w(f32::MAX)
        .open(f.dir_open)
        .on_open(|s: &mut App, open| s.match_replace.ws.form.dir_open = open)
        .on_choose(|s: &mut App, i| {
            if let Some((dir, _)) = DIRECTIONS.get(i) {
                s.match_replace.ws.form.direction = *dir;
            }
        })
        .build(cx)
        .w_full();
    let kind_select = ui::select("websockets-rule-kind", cx.text("ui.type"))
        .options(KINDS.iter().map(|(_, l)| cx.text(l)))
        .selected(Some(kind_idx))
        .max_w(f32::MAX)
        .open(f.kind_open)
        .on_open(|s: &mut App, open| s.match_replace.ws.form.kind_open = open)
        .on_choose(|s: &mut App, i| {
            if let Some((kind, _)) = KINDS.get(i) {
                s.match_replace.ws.form.kind = *kind;
            }
        })
        .build(cx)
        .w_full();
    let repl_placeholder = cx.text(if f.kind == WsMatchKind::Regex {
        "match_replace.ws.group_hint"
    } else {
        "match_replace.ws.replacement"
    });
    let rule = vec![
        (
            Width::Short,
            http::labelled(
                cx,
                "websockets-rule-kind",
                cx.text("ui.type"),
                "",
                kind_select,
                None,
            ),
        ),
        (
            Width::Full,
            input(
                cx,
                "websockets-rule-pattern",
                cx.text("match_replace.ws.match"),
                &f.pattern,
                cx.text("match_replace.ws.match_hint"),
                |f, v| f.pattern = v,
                f.error.as_deref(),
            ),
        ),
        (
            Width::Full,
            input(
                cx,
                "websockets-rule-replacement",
                cx.text("match_replace.ws.replace_with"),
                &f.replacement,
                repl_placeholder,
                |f, v| f.replacement = v,
                None,
            ),
        ),
        (
            Width::Full,
            input(
                cx,
                "websockets-rule-comment",
                cx.text("ui.note"),
                &f.comment,
                cx.text("match_replace.ws.note_hint"),
                |f, v| f.comment = v,
                None,
            ),
        ),
    ];
    let applies = vec![
        ui::form::grid(
            cx,
            inner,
            vec![(
                Width::Medium,
                http::labelled(
                    cx,
                    "websockets-rule-dir",
                    cx.text("match_replace.field.scope"),
                    "",
                    dir_select,
                    None,
                ),
            )],
        ),
        http::switch_line(
            cx,
            "websockets-rule-in-scope",
            cx.text("match_replace.only_in_scope"),
            cx.text("match_replace.in_scope_hint"),
            f.in_scope_only,
            |s, on| s.match_replace.ws.form.in_scope_only = on,
        ),
    ];
    let at = f
        .editing
        .as_ref()
        .and_then(|id| s.rules.iter().position(|r| &r.id == id));
    let mut start = Vec::new();
    if let Some(i) = at {
        start.extend([
            ui::icon_button(
                cx,
                "websockets-rule-up",
                cx.text("match_replace.move_up"),
                Builtin::ArrowUp,
            )
            .disabled(i == 0)
            .on_press(move |s: &mut App, _| move_rule(s, i, -1))
            .build(cx),
            ui::icon_button(
                cx,
                "websockets-rule-down",
                cx.text("match_replace.move_down"),
                Builtin::ArrowDown,
            )
            .disabled(i + 1 >= s.rules.len())
            .on_press(move |s: &mut App, _| move_rule(s, i, 1))
            .build(cx),
            ui::icon_button(
                cx,
                "websockets-rule-del",
                cx.text("match_replace.delete_rule"),
                Builtin::Trash,
            )
            .on_press(move |s: &mut App, _| delete_rule(s, i))
            .build(cx),
        ]);
    }
    let saving = s.saving;
    let submit_label = cx.text(if at.is_some() {
        "match_replace.save_rule"
    } else {
        "match_replace.add_rule"
    });
    let actions = ui::button_row("websockets-rule-actions")
        .button(
            "websockets-rule-cancel",
            cx.text("ui.cancel"),
            Kind::Ghost,
            |b| b.on_press(|s: &mut App, _| s.match_replace.ws.form = RuleForm::default()),
        )
        .button(
            "websockets-rule-submit",
            submit_label,
            Kind::Primary,
            move |b| b.disabled(saving).on_press(|s: &mut App, _| submit_form(s)),
        )
        .build(cx);
    let title = cx.text(if at.is_some() {
        "match_replace.edit_rule"
    } else {
        "match_replace.new_rule"
    });
    http::editor_frame(
        cx,
        "websockets-rule-editor",
        vec![
            ui::form::group(
                cx,
                "websockets-rule-rule",
                title,
                None,
                [ui::form::grid(cx, inner, rule)],
            ),
            ui::form::group(
                cx,
                "websockets-rule-applies",
                cx.text("match_replace.applies_to"),
                None,
                applies,
            ),
        ],
        ui::action_bar(cx, "websockets-rule-bar", start, [actions]),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn rule(id: &str, pattern: &str) -> WsRewriteRule {
        WsRewriteRule {
            id: id.to_string(),
            enabled: true,
            direction: WsRuleDirection::Both,
            kind: WsMatchKind::Literal,
            pattern: pattern.to_string(),
            replacement: String::new(),
            comment: String::new(),
            in_scope_only: false,
        }
    }

    #[test]
    fn an_edit_lands_on_its_rule_after_a_delete_above_it() {
        let mut rules = vec![rule("a", "alpha"), rule("b", "beta"), rule("c", "gamma")];
        // Edit "beta", then delete "alpha" above it: the update still lands on "beta".
        let form = RuleForm {
            editing: Some("b".to_string()),
            pattern: "beta2".to_string(),
            ..RuleForm::default()
        };
        rules.remove(0);
        apply_form(&mut rules, &form, || "new".to_string());
        let patterns: Vec<&str> = rules.iter().map(|r| r.pattern.as_str()).collect();
        assert_eq!(patterns, ["beta2", "gamma"]);
        assert_eq!(rules[0].id, "b");

        // A form that edits nothing adds a rule at the end.
        let add = RuleForm {
            pattern: "delta".to_string(),
            ..RuleForm::default()
        };
        apply_form(&mut rules, &add, || "new".to_string());
        assert_eq!(rules.last().map(|r| r.id.as_str()), Some("new"));
    }
}
