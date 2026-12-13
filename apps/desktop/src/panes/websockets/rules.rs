//! Rewrite Rules sub-tab of WebSockets: load/add/edit/toggle/reorder/delete `WsRewriteRule`
//! entries, validate and save via `penta_proxy::save_ws_rewrite_rules`, and push live to
//! `host.ws_controller()`.

use penta_proxy::{WsMatchKind, WsRewriteRule, WsRuleDirection};
use weft::kit::{Banner, Switch, Tone};
use weft::{Align, Builtin, Cx, El, col, el, list, row};

use super::{W, cell, control_w, data, fit, table_head, table_row, words};
use crate::App;
use crate::ui::{self, Item, Kind, Size, Tokens, grid, space, text as role};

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
        let s = &mut app.websockets.rules;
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
    if app.websockets.rules.saving {
        return;
    }
    let rules = app.websockets.rules.rules.clone();
    app.websockets.rules.saving = true;
    app.websockets.rules.save_error = None;
    app.spawn(host.save_ws_rewrite_rules_live(rules), |app, _, res| {
        app.websockets.rules.saving = false;
        match res {
            Ok(saved) => {
                app.websockets.rules.rules = saved;
                app.websockets.rules.dirty = false;
                app.websockets.rules.save_error = None;
                app.toast(
                    Tone::Success,
                    "WebSocket rewrite rules saved and applied live.",
                );
            }
            Err(e) => {
                app.websockets.rules.save_error = Some(e.clone());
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
    };
    match at {
        Some(r) => *r = next,
        None => rules.push(next),
    }
}

fn submit_form(app: &mut App) {
    let s = &mut app.websockets.rules;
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
    let Some(rule) = app.websockets.rules.rules.get(index).cloned() else {
        return;
    };
    app.websockets.rules.form = RuleForm {
        editing: Some(rule.id),
        enabled: rule.enabled,
        direction: rule.direction,
        kind: rule.kind,
        pattern: rule.pattern,
        replacement: rule.replacement,
        comment: rule.comment,
        dir_open: false,
        kind_open: false,
        error: None,
    };
}

fn toggle_rule(app: &mut App, index: usize, enabled: bool) {
    if let Some(rule) = app.websockets.rules.rules.get_mut(index) {
        rule.enabled = enabled;
        app.websockets.rules.dirty = true;
        save_all(app);
    }
}

fn move_rule(app: &mut App, index: usize, delta: isize) {
    let len = app.websockets.rules.rules.len();
    let Ok(target) = usize::try_from(index as isize + delta) else {
        return;
    };
    if index >= len || target >= len {
        return;
    }
    app.websockets.rules.rules.swap(index, target);
    app.websockets.rules.dirty = true;
    save_all(app);
}

fn delete_rule(app: &mut App, index: usize) {
    if index >= app.websockets.rules.rules.len() {
        return;
    }
    let removed = app.websockets.rules.rules.remove(index);
    if app.websockets.rules.form.editing.as_ref() == Some(&removed.id) {
        app.websockets.rules.form = RuleForm::default();
    }
    app.websockets.rules.dirty = true;
    save_all(app);
}

fn rule_cols(ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    if size == Size::Compact {
        return vec![
            ("On", W::Px(56.0)),
            ("Pattern", W::Share(1.0)),
            ("Actions", W::Px(124.0)),
        ];
    }
    vec![
        ("On", W::Px(56.0)),
        ("Direction", fit(ink, 1, "Client → server")),
        ("Match", fit(ink, 2, "Literal")),
        ("Pattern", W::Share(1.0)),
        ("Replacement", W::Share(1.0)),
        ("Note", W::Share(0.7)),
        ("Actions", W::Px(172.0)),
    ]
}

fn rule_row(app: &App, cx: &Cx, i: usize, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let len = app.websockets.rules.rules.len();
    let Some(rule) = app.websockets.rules.rules.get(i) else {
        return el();
    };
    let selected = app.websockets.rules.form.editing.as_ref() == Some(&rule.id);
    let cols = rule_cols(&ink, size);
    let sw = Switch::new(
        format!("websockets-rule-on-{i}"),
        format!("Toggle rule {}", rule.pattern),
    )
    .on(rule.enabled)
    .hide_label()
    .on_change(move |s: &mut App, _, next| toggle_rule(s, i, next))
    .build(cx);

    let edit_btn = ui::button(
        cx,
        &format!("websockets-rule-edit-{i}"),
        "Edit",
        Kind::Ghost,
    )
    .on_press(move |s: &mut App, _| edit_rule(s, i))
    .build(cx);
    let del_btn = ui::icon_button(
        cx,
        &format!("websockets-rule-del-{i}"),
        "Delete rule",
        Builtin::Trash,
    )
    .on_press(move |s: &mut App, _| delete_rule(s, i))
    .build(cx);

    let actions = if size == Size::Compact {
        row()
            .gap(space::XS)
            .align(Align::Center)
            .child(edit_btn)
            .child(del_btn)
    } else {
        let up_btn = ui::icon_button(
            cx,
            &format!("websockets-rule-up-{i}"),
            "Move rule up",
            Builtin::ArrowUp,
        )
        .disabled(i == 0)
        .on_press(move |s: &mut App, _| move_rule(s, i, -1))
        .build(cx);
        let down_btn = ui::icon_button(
            cx,
            &format!("websockets-rule-down-{i}"),
            "Move rule down",
            Builtin::ArrowDown,
        )
        .disabled(i + 1 >= len)
        .on_press(move |s: &mut App, _| move_rule(s, i, 1))
        .build(cx);
        row()
            .gap(space::XS)
            .align(Align::Center)
            .child(up_btn)
            .child(down_btn)
            .child(edit_btn)
            .child(del_btn)
    };

    let cells = if size == Size::Compact {
        vec![
            cell(&ink, 0, cols[0].1, sw),
            cell(
                &ink,
                1,
                cols[1].1,
                data(
                    &ink,
                    format!("{} → {}", rule.pattern, rule.replacement),
                    ink.body,
                ),
            ),
            cell(&ink, 2, cols[2].1, actions),
        ]
    } else {
        vec![
            cell(&ink, 0, cols[0].1, sw),
            cell(
                &ink,
                1,
                cols[1].1,
                words(&ink, dir_label(rule.direction), ink.muted),
            ),
            cell(
                &ink,
                2,
                cols[2].1,
                words(&ink, kind_label(rule.kind), ink.muted),
            ),
            cell(
                &ink,
                3,
                cols[3].1,
                data(&ink, rule.pattern.clone(), ink.body),
            ),
            cell(
                &ink,
                4,
                cols[4].1,
                data(&ink, rule.replacement.clone(), ink.body),
            ),
            cell(
                &ink,
                5,
                cols[5].1,
                words(&ink, rule.comment.clone(), ink.muted),
            ),
            cell(&ink, 6, cols[6].1, actions),
        ]
    };

    table_row(
        format!("websockets-rule-row-{}", rule.id),
        &ink,
        selected,
        cells,
    )
}

fn form_section(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.websockets.rules.form;
    let dir_idx = DIRECTIONS
        .iter()
        .position(|(d, _)| *d == f.direction)
        .unwrap_or(0);
    let kind_idx = KINDS.iter().position(|(k, _)| *k == f.kind).unwrap_or(0);

    let dir_select = ui::select("websockets-rule-dir", "Direction")
        .options(DIRECTIONS.iter().map(|(_, l)| *l))
        .selected(Some(dir_idx))
        .open(f.dir_open)
        .on_open(|s: &mut App, open| s.websockets.rules.form.dir_open = open)
        .on_choose(|s: &mut App, i| {
            if let Some((dir, _)) = DIRECTIONS.get(i) {
                s.websockets.rules.form.direction = *dir;
            }
        })
        .build(cx);

    let kind_select = ui::select("websockets-rule-kind", "Match")
        .options(KINDS.iter().map(|(_, l)| *l))
        .selected(Some(kind_idx))
        .open(f.kind_open)
        .on_open(|s: &mut App, open| s.websockets.rules.form.kind_open = open)
        .on_choose(|s: &mut App, i| {
            if let Some((kind, _)) = KINDS.get(i) {
                s.websockets.rules.form.kind = *kind;
            }
        })
        .build(cx);

    let pattern_field = ui::field(cx, "websockets-rule-pattern", "Pattern", f.pattern.clone())
        .placeholder("Match text or regex")
        .on_change(|s: &mut App, _, v| s.websockets.rules.form.pattern = v)
        .build(cx);

    let repl_placeholder = if f.kind == WsMatchKind::Regex {
        "$1 inserts group 1"
    } else {
        "Replacement"
    };
    let repl_field = ui::field(
        cx,
        "websockets-rule-replacement",
        "Replacement",
        f.replacement.clone(),
    )
    .placeholder(repl_placeholder)
    .on_change(|s: &mut App, _, v| s.websockets.rules.form.replacement = v)
    .build(cx);

    let comment_field = ui::field(cx, "websockets-rule-comment", "Note", f.comment.clone())
        .placeholder("Optional note")
        .on_change(|s: &mut App, _, v| s.websockets.rules.form.comment = v)
        .build(cx);

    let editing = f.editing.is_some();
    let submit_label = if editing { "Update rule" } else { "Add rule" };
    let submit_btn = ui::button(cx, "websockets-rule-submit", submit_label, Kind::Primary)
        .on_press(|s: &mut App, _| submit_form(s))
        .build(cx);

    let mut action_btns = vec![submit_btn];
    if editing {
        action_btns.push(
            ui::button(cx, "websockets-rule-cancel", "Cancel", Kind::Ghost)
                .on_press(|s: &mut App, _| s.websockets.rules.form = RuleForm::default())
                .build(cx),
        );
    }

    let fields = if size == Size::Compact {
        col()
            .w_full()
            .gap(tk.gap)
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(dir_select)
                    .child(kind_select),
            )
            .child(pattern_field.w_full())
            .child(repl_field.w_full())
            .child(comment_field.w_full())
            .child(ui::controls(cx, action_btns))
    } else {
        col()
            .w_full()
            .gap(tk.gap)
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(dir_select)
                    .child(kind_select)
                    .child(pattern_field.w(0.0).grow(1.0).min_w(140.0))
                    .child(repl_field.w(0.0).grow(1.0).min_w(140.0)),
            )
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(comment_field.w(0.0).grow(1.0).min_w(140.0))
                    .child(ui::controls(cx, action_btns).shrink(0.0)),
            )
    };

    let mut section = col()
        .key("websockets-rule-form")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .child(role::body_strong(
            t,
            if editing {
                "Edit rewrite rule"
            } else {
                "New rewrite rule"
            },
        ))
        .child(fields);

    if let Some(err) = &f.error {
        section = section.child(
            Banner::callout("websockets-rule-form-err", Tone::Danger, err.clone()).build(cx),
        );
    }
    section
}

pub fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let s = &app.websockets.rules;

    let save_btn = ui::button(cx, "websockets-rules-save", "Save rules", Kind::Quiet)
        .disabled(s.saving || !s.dirty)
        .on_press(|app: &mut App, _| save_all(app))
        .build(cx);
    let hint = "Rules apply top to bottom on whole text and binary frames.";
    let bar = ui::toolbar("websockets-rules-bar", width)
        .start(Item::new(
            role::label(t, hint).tooltip(hint).min_w(0.0),
            (width - 2.0 * tk.inset - control_w(t, "Save rules", false) - tk.gap).max(80.0),
        ))
        .end(Item::new(save_btn, control_w(t, "Save rules", false)))
        .build(app, cx);

    let mut out = col()
        .key("websockets-rules")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(bar)
        .child(ui::divider(t))
        .child(form_section(app, cx, size))
        .child(ui::divider(t));

    if let Some(err) = &s.save_error {
        out = out.child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::XS)
                .child(
                    Banner::callout("websockets-rules-save-err", Tone::Danger, err.clone())
                        .build(cx),
                ),
        );
    }

    if s.rules.is_empty() {
        return out.child(ui::empty_state(
            cx,
            "websockets-rules-empty",
            "No rewrite rules yet",
            Some("Add a rule above to rewrite WebSocket payloads live through the proxy."),
            None,
        ));
    }

    let cols = rule_cols(&ink, size);
    let count = s.rules.len();
    out.child(table_head("websockets-rules-head", cx, &ink, &cols))
        .child(
            col()
                .key("websockets-rules-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .child(
                    list(
                        "websockets-rules-rows",
                        count,
                        |i| i as i64,
                        move |a, c, i| rule_row(a, c, i, size),
                    )
                    .w_full(),
                ),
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
