//! WebSocket match and replace: load, add, edit, switch, reorder and delete `WsRewriteRule`
//! entries, validated and saved via `penta_proxy::save_ws_rewrite_rules` and pushed live to
//! `host.ws_controller()`. The rule being edited is the table's selection.

use penta_proxy::{WsMatchKind, WsRewriteRule, WsRuleDirection};
use weft::kit::{SwitchSize, Tone};
use weft::{Align, Builtin, Cx, El, Role, col, el, row};

use crate::App;
use crate::panes::Pane;
use crate::panes::filter_form as ff;
use crate::panes::intercept::table::{W, cell, data, empty, fit, head, note, row_of, words};
use crate::ui::{self, FadeScroll, Kind, Size, Tokens, grid, text as role};

const DIRECTIONS: &[(WsRuleDirection, &str)] = &[
    (WsRuleDirection::ClientToServer, "Client → server"),
    (WsRuleDirection::ServerToClient, "Server → client"),
    (WsRuleDirection::Both, "Both"),
];

const KINDS: &[(WsMatchKind, &str)] = &[
    (WsMatchKind::Literal, "Literal"),
    (WsMatchKind::Regex, "Regex"),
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

fn dir_label(dir: WsRuleDirection) -> &'static str {
    DIRECTIONS
        .iter()
        .find(|(d, _)| *d == dir)
        .map_or("Both", |(_, l)| l)
}

fn kind_label(kind: WsMatchKind) -> &'static str {
    KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or("Literal", |(_, l)| l)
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
                app.toast(
                    Tone::Success,
                    "WebSocket rewrite rules saved and applied live.",
                );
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
        s.form.error = Some("Pattern cannot be empty.".to_string());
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

fn rule_cols(ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    if size == Size::Compact {
        return vec![
            ("On", fit(ink, 0, "Switch")),
            ("Match", W::Share(1.0)),
            ("Replace", W::Share(1.0)),
        ];
    }
    vec![
        ("On", fit(ink, 0, "Switch")),
        ("Type", fit(ink, 1, "Literal")),
        ("Match", W::Share(1.0)),
        ("Replace", W::Share(1.0)),
        ("Scope", fit(ink, 4, "Client → server")),
        ("Note", W::Share(0.7)),
    ]
}

fn rule_row(app: &App, cx: &Cx, i: usize, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let Some(rule) = app.match_replace.ws.rules.get(i) else {
        return el();
    };
    let selected = app.match_replace.ws.form.editing.as_ref() == Some(&rule.id);
    let cols = rule_cols(&ink, size);
    let sw = ui::switch(
        format!("websockets-rule-on-{i}"),
        format!("Enable rule {}", rule.pattern),
    )
    .on(rule.enabled)
    .size(SwitchSize::Small)
    .hide_label()
    .on_change(move |s: &mut App, _, next| toggle_rule(s, i, next))
    .build(cx);
    let pattern =
        data(&ink, rule.pattern.clone(), ink.body).key(format!("websockets-rule-{i}-match"));
    let replacement = data(&ink, rule.replacement.clone(), ink.body);
    let cells = if size == Size::Compact {
        vec![
            cell(&ink, 0, cols[0].1, sw),
            cell(&ink, 1, cols[1].1, pattern),
            cell(&ink, 2, cols[2].1, replacement),
        ]
    } else {
        vec![
            cell(&ink, 0, cols[0].1, sw),
            cell(
                &ink,
                1,
                cols[1].1,
                words(&ink, kind_label(rule.kind), ink.muted),
            ),
            cell(&ink, 2, cols[2].1, pattern),
            cell(&ink, 3, cols[3].1, replacement),
            cell(
                &ink,
                4,
                cols[4].1,
                words(&ink, dir_label(rule.direction), ink.muted),
            ),
            cell(
                &ink,
                5,
                cols[5].1,
                words(&ink, rule.comment.clone(), ink.muted),
            ),
        ]
    };
    row_of(format!("websockets-rule-row-{i}"), &ink, selected, cells)
        .opacity(if rule.enabled { 1.0 } else { 0.55 })
        .on_press(move |s: &mut App| edit_rule(s, i))
}

/// The rules table, filtered by `query`.
pub fn table(app: &App, cx: &Cx, size: Size, query: &str) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.match_replace.ws;
    let mut region = col().key("websockets-rules").w_full().h_full();
    if let Some(err) = &s.save_error {
        region = region.child(
            row()
                .key("websockets-rules-save-err")
                .w_full()
                .role(Role::Alert)
                .align(Align::Center)
                .child(note(
                    cx,
                    "websockets-rules-save-err-text",
                    err.clone(),
                    t.colors.danger,
                ))
                .child(
                    ui::button(cx, "websockets-rules-save", "Save again", Kind::Quiet)
                        .disabled(s.saving)
                        .on_press(|app: &mut App, _| save_all(app))
                        .build(cx)
                        .shrink(0.0),
                ),
        );
    }
    if s.rules.is_empty() {
        return region.child(empty(
            "websockets-rules-empty",
            "No WebSocket rules yet",
            "Add a rule below to rewrite WebSocket payloads live through the proxy.",
            cx,
            None,
        ));
    }
    let shown: Vec<usize> = s
        .rules
        .iter()
        .enumerate()
        .filter(|(_, r)| matches(r, query))
        .map(|(i, _)| i)
        .collect();
    if shown.is_empty() {
        return region.child(empty(
            "websockets-rules-none",
            "No rule matches the search",
            "Clear the search to see every rule.",
            cx,
            None,
        ));
    }
    let cols = rule_cols(&ink, size);
    region
        .child(head("websockets-rules-head", cx, &ink, &cols))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "websockets-rules-scroll", ui::Surface::Island)
                .child(
                    col()
                        .key("websockets-rules-rows")
                        .w_full()
                        .children(shown.iter().map(|&at| rule_row(app, cx, at, size))),
                ),
        )
}

/// A new rule in the editor.
pub fn add_rule(app: &mut App) {
    app.match_replace.ws.form = RuleForm::default();
}

fn input(
    cx: &Cx,
    fm: ff::Form,
    key: &str,
    label: &str,
    value: &str,
    placeholder: &str,
    set: fn(&mut RuleForm, String),
) -> El<App> {
    ff::line(
        cx,
        fm,
        &format!("{key}-row"),
        label,
        ui::field(cx, key, label, value.to_string())
            .placeholder(placeholder.to_string())
            .on_change(move |s: &mut App, _, v| set(&mut s.match_replace.ws.form, v))
            .on_submit(|s: &mut App, _| submit_form(s))
            .build(cx)
            .w_full(),
    )
}

/// The editor's title: a new rule or the saved one being changed.
pub fn editor_title(app: &App) -> &'static str {
    if app.match_replace.ws.form.editing.is_some() {
        "Edit rule"
    } else {
        "New rule"
    }
}

/// The editor of the selected rule (a new one when none is): its fields, then Move up, Move
/// down, Delete, Cancel and Save.
pub fn editor(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let fm = ff::Form::of(
        cx,
        app.pane_width(cx, Pane::MatchReplace)
            .min(super::http::FORM_W),
    );
    let s = &app.match_replace.ws;
    let f = &s.form;
    let dir_idx = DIRECTIONS
        .iter()
        .position(|(d, _)| *d == f.direction)
        .unwrap_or(0);
    let kind_idx = KINDS.iter().position(|(k, _)| *k == f.kind).unwrap_or(0);
    let dir_select = ui::select("websockets-rule-dir", "Scope")
        .options(DIRECTIONS.iter().map(|(_, l)| *l))
        .selected(Some(dir_idx))
        .open(f.dir_open)
        .on_open(|s: &mut App, open| s.match_replace.ws.form.dir_open = open)
        .on_choose(|s: &mut App, i| {
            if let Some((dir, _)) = DIRECTIONS.get(i) {
                s.match_replace.ws.form.direction = *dir;
            }
        })
        .build(cx);
    let kind_select = ui::select("websockets-rule-kind", "Type")
        .options(KINDS.iter().map(|(_, l)| *l))
        .selected(Some(kind_idx))
        .open(f.kind_open)
        .on_open(|s: &mut App, open| s.match_replace.ws.form.kind_open = open)
        .on_choose(|s: &mut App, i| {
            if let Some((kind, _)) = KINDS.get(i) {
                s.match_replace.ws.form.kind = *kind;
            }
        })
        .build(cx);
    let repl_placeholder = if f.kind == WsMatchKind::Regex {
        "$1 inserts group 1"
    } else {
        "Replacement"
    };
    let fields = [
        ff::line(
            cx,
            fm,
            "websockets-rule-kind-row",
            "Type",
            row().child(kind_select),
        ),
        input(
            cx,
            fm,
            "websockets-rule-pattern",
            "Match",
            &f.pattern,
            "Text or regex to match",
            |f, v| f.pattern = v,
        ),
        input(
            cx,
            fm,
            "websockets-rule-replacement",
            "Replace with",
            &f.replacement,
            repl_placeholder,
            |f, v| f.replacement = v,
        ),
        ff::line(
            cx,
            fm,
            "websockets-rule-dir-row",
            "Scope",
            row().child(dir_select),
        ),
        input(
            cx,
            fm,
            "websockets-rule-comment",
            "Note",
            &f.comment,
            "Optional note",
            |f, v| f.comment = v,
        ),
        ff::line(
            cx,
            fm,
            "websockets-rule-in-scope-row",
            "Items",
            ff::check(
                cx,
                "websockets-rule-in-scope",
                "Only in-scope items",
                f.in_scope_only,
                |s| {
                    let f = &mut s.match_replace.ws.form;
                    f.in_scope_only = !f.in_scope_only;
                },
            )
            .tooltip(super::http::IN_SCOPE_HINT),
        ),
    ];
    let mut body = col()
        .key("websockets-rule-form")
        .w_full()
        .max_w(super::http::FORM_W)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(col().w_full().gap(tk.gap).children(fields));
    if let Some(err) = &f.error {
        body = body.child(
            role::label(t, err.clone())
                .key("websockets-rule-form-err")
                .role(Role::Alert)
                .color(t.colors.danger),
        );
    }
    let at = f
        .editing
        .as_ref()
        .and_then(|id| s.rules.iter().position(|r| &r.id == id));
    let mut tools = row().w_full().gap(tk.gap).align(Align::Center);
    if let Some(i) = at {
        tools = tools
            .child(
                ui::icon_button(cx, "websockets-rule-up", "Move rule up", Builtin::ArrowUp)
                    .disabled(i == 0)
                    .on_press(move |s: &mut App, _| move_rule(s, i, -1))
                    .build(cx),
            )
            .child(
                ui::icon_button(
                    cx,
                    "websockets-rule-down",
                    "Move rule down",
                    Builtin::ArrowDown,
                )
                .disabled(i + 1 >= s.rules.len())
                .on_press(move |s: &mut App, _| move_rule(s, i, 1))
                .build(cx),
            )
            .child(
                ui::icon_button(cx, "websockets-rule-del", "Delete rule", Builtin::Trash)
                    .on_press(move |s: &mut App, _| delete_rule(s, i))
                    .build(cx),
            );
    }
    tools = tools.child(el().grow(1.0));
    if at.is_some() {
        tools = tools.child(
            ui::button(cx, "websockets-rule-cancel", "Cancel", Kind::Ghost)
                .on_press(|s: &mut App, _| add_rule(s))
                .build(cx),
        );
    }
    tools = tools.child(
        ui::button(
            cx,
            "websockets-rule-submit",
            if at.is_some() {
                "Save rule"
            } else {
                "Add rule"
            },
            Kind::Primary,
        )
        .disabled(s.saving)
        .on_press(|s: &mut App, _| submit_form(s))
        .build(cx),
    );
    col()
        .key("websockets-rule-editor")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "websockets-rule-editor-scroll", ui::Surface::Island)
        .child(body.child(tools))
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
