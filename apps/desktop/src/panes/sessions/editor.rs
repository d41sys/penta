//! The rule editor: one part for the chosen rule. Its conditions (name, state, URL scope, tools)
//! and the fields of each action are rows of the shared rules form (`panes::filter_form`): a
//! label column and its controls. A login macro's steps are a list of their own (`steps`).

use proxy::session_rules::{SessionAction, SessionRule};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, el, row, wrap_row};

use super::{
    ALL_ACTION_KINDS, ALL_TOOLS, action_kind_label, action_label, add_step, delete_rule_at,
    duplicate_rule_at, edit_action, edit_macro, edit_selected, format_status_codes, move_action,
    new_action, remove_action, steps, toggle_tool, tool_label,
};
use crate::App;
use crate::panes::filter_form::{Form, check, chip, chip_w, chips, line};
use ui::{self, FadeScroll, Kind, Tokens, space};

/// A line of the form with one single-line field across it.
pub(super) fn text_line(
    cx: &Cx,
    form: Form,
    key: &str,
    label: &str,
    value: &str,
    placeholder: &str,
    on_change: impl Fn(&mut App, String) + 'static,
) -> El<App> {
    line(
        cx,
        form,
        &format!("{key}-line"),
        label,
        ui::field(cx, key, label, value)
            .placeholder(placeholder)
            .on_change(move |app: &mut App, _, v: String| on_change(app, v))
            .build(cx)
            .w_full(),
    )
}

/// A group of the editor: its title and what it is for, then its lines.
fn group(cx: &Cx, key: &str, title: &str, note: &str, lines: Vec<El<App>>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(key)
        .w_full()
        .gap(tk.block)
        .child(
            col()
                .w_full()
                .gap(space::XXS)
                .child(ui::text::title(t, title))
                .child(ui::text::body(t, note).color(t.colors.text_muted)),
        )
        .children(lines)
}

/// The editor part of the chosen rule, `width` wide.
pub(super) fn editor(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.sessions;

    let (Some(rule_idx), Some(rule)) = (s.selected_index(), s.selected_rule()) else {
        return ui::part("sessions-editor")
            .title("Rule")
            .body([ui::empty_state(
                cx,
                "sessions-editor-empty",
                "Choose a rule",
                Some("Its scope, tools and actions show here."),
                None,
            )])
            .build(t);
    };

    let title = if rule.name.trim().is_empty() {
        "Untitled rule".to_string()
    } else {
        rule.name.clone()
    };
    let form = Form::of(cx, width);
    let page = col()
        .key("sessions-editor-page")
        .w_full()
        .gap(space::LG)
        .child(conditions(cx, form, rule))
        .child(actions(app, cx, form, width, rule));

    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "sessions-editor-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.block)
        .child(page);
    ui::part("sessions-editor")
        .title(title)
        .actions([
            ui::icon_button(cx, "sessions-edit-dup", "Duplicate rule", Builtin::Copy)
                .on_press(move |app: &mut App, _| duplicate_rule_at(app, rule_idx))
                .build(cx),
            ui::icon_button(cx, "sessions-edit-del", "Delete rule", Builtin::Trash)
                .on_press(move |app: &mut App, _| delete_rule_at(app, rule_idx))
                .build(cx),
        ])
        .body([scroll])
        .build(t)
}

/// What the rule matches: its name, state, URL scope and the tools it applies to.
fn conditions(cx: &Cx, form: Form, rule: &SessionRule) -> El<App> {
    let t = cx.theme();
    let on = rule.enabled;
    let mut lines = Vec::new();
    if let Err(err) = rule.validate() {
        lines.push(
            row().key("sessions-rule-validation").w_full().child(
                ui::text::label(t, format!("Cannot be saved yet: {err}"))
                    .color(t.colors.warning)
                    .max_lines(2)
                    .min_w(0.0),
            ),
        );
    }
    lines.push(text_line(
        cx,
        form,
        "sessions-edit-name",
        "Name",
        &rule.name,
        "Authenticated API session",
        |app, v| edit_selected(app, |r| r.name = v),
    ));
    lines.push(line(
        cx,
        form,
        "sessions-edit-enabled-line",
        "State",
        check(cx, "sessions-edit-enabled", "Enabled", on, move |app| {
            edit_selected(app, |r| r.enabled = !on);
        }),
    ));
    lines.push(line(
        cx,
        form,
        "sessions-edit-scope-line",
        "URL scope",
        col()
            .w_full()
            .gap(space::XS)
            .child(
                ui::field(
                    cx,
                    "sessions-edit-scope",
                    "URL scope regex",
                    &rule.url_scope,
                )
                .placeholder("^https://app\\.example/")
                .on_change(|app: &mut App, _, v: String| {
                    edit_selected(app, |r| r.url_scope = v);
                })
                .build(cx)
                .w_full(),
            )
            .child(
                ui::text::caption(t, "A regular expression; empty matches every URL.")
                    .color(t.colors.text_muted),
            ),
    ));
    let tools = ALL_TOOLS
        .iter()
        .map(|&tool| {
            let label = tool_label(tool);
            (
                chip(
                    cx,
                    format!("sessions-tool-{label}"),
                    label,
                    None,
                    rule.tools.contains(&tool),
                    move |app| edit_selected(app, |r| toggle_tool(&mut r.tools, tool)),
                ),
                chip_w(cx, label, false),
            )
        })
        .collect();
    lines.push(line(
        cx,
        form,
        "sessions-edit-tools-line",
        "Tools",
        chips(cx, form, tools),
    ));
    group(
        cx,
        "sessions-conditions",
        "When",
        "The rule applies to requests that match. Rules apply in the list's order.",
        lines,
    )
}

/// What the rule does, in order: each action's head and its lines, then the buttons that add one.
fn actions(app: &App, cx: &Cx, form: Form, width: f32, rule: &SessionRule) -> El<App> {
    let t = cx.theme();
    let total = rule.actions.len();
    let mut items: Vec<El<App>> = Vec::with_capacity(total + 2);
    if rule.actions.is_empty() {
        items.push(
            ui::text::body(
                t,
                "No actions yet. Add one below; a rule needs at least one.",
            )
            .color(t.colors.text_muted),
        );
    }
    for (idx, action) in rule.actions.iter().enumerate() {
        items.push(action_block(app, cx, form, width, rule, idx, action, total));
    }
    let mut add = wrap_row().w_full().gap(space::SM);
    for kind in ALL_ACTION_KINDS {
        let label = action_kind_label(kind);
        add = add.child(
            ui::button(
                cx,
                &format!(
                    "sessions-add-action-{}",
                    label.to_ascii_lowercase().replace(' ', "-")
                ),
                label,
                Kind::Quiet,
            )
            .icon(Builtin::Plus)
            .on_press(move |app: &mut App, _| {
                edit_selected(app, |r| r.actions.push(new_action(kind)));
                app.sessions.close_step();
            })
            .build(cx),
        );
    }
    items.push(col().key("sessions-add-actions").w_full().child(add));
    let note = format!(
        "{}, run in order.",
        ui::count_label(total, "action", "actions")
    );
    group(cx, "sessions-actions", "Then", &note, items)
}

/// Action `idx`: its head (number, kind, order and remove) over its lines.
#[allow(clippy::too_many_arguments)]
fn action_block(
    app: &App,
    cx: &Cx,
    form: Form,
    width: f32,
    rule: &SessionRule,
    idx: usize,
    action: &SessionAction,
    total: usize,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let head = row()
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::text::data_muted(t, format!("#{}", idx + 1)))
        .child(ui::tag(cx, action_label(action), Tone::Neutral))
        .child(el().grow(1.0))
        .child(
            ui::icon_button(
                cx,
                &format!("sessions-act-{idx}-up"),
                "Move action up",
                Builtin::ArrowUp,
            )
            .disabled(idx == 0)
            .on_press(move |app: &mut App, _| move_action(app, idx, -1))
            .build(cx),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("sessions-act-{idx}-down"),
                "Move action down",
                Builtin::ArrowDown,
            )
            .disabled(idx + 1 >= total)
            .on_press(move |app: &mut App, _| move_action(app, idx, 1))
            .build(cx),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("sessions-act-{idx}-remove"),
                "Remove action",
                Builtin::Trash,
            )
            .on_press(move |app: &mut App, _| remove_action(app, idx))
            .build(cx),
        );
    let mut block = col()
        .key(format!("sessions-action-{idx}"))
        .w_full()
        .gap(tk.block)
        .child(head);

    match action {
        SessionAction::UseCookieJar => {
            block = block.child(
                ui::text::body(
                    t,
                    "Adds the latest cookies set by recorded responses from the request's host.",
                )
                .color(t.colors.text_muted),
            );
        }
        SessionAction::SetHeader { name, value } => {
            block = block
                .child(text_line(
                    cx,
                    form,
                    &format!("sessions-act-{idx}-hdr-name"),
                    "Header name",
                    name,
                    "Authorization",
                    move |app, v| {
                        edit_action(app, idx, |a| {
                            if let SessionAction::SetHeader { name, .. } = a {
                                *name = v;
                            }
                        });
                    },
                ))
                .child(text_line(
                    cx,
                    form,
                    &format!("sessions-act-{idx}-hdr-val"),
                    "Header value",
                    value,
                    "Bearer token",
                    move |app, v| {
                        edit_action(app, idx, |a| {
                            if let SessionAction::SetHeader { value, .. } = a {
                                *value = v;
                            }
                        });
                    },
                ));
        }
        SessionAction::SetCookie { name, value } => {
            block = block
                .child(text_line(
                    cx,
                    form,
                    &format!("sessions-act-{idx}-ck-name"),
                    "Cookie name",
                    name,
                    "session_id",
                    move |app, v| {
                        edit_action(app, idx, |a| {
                            if let SessionAction::SetCookie { name, .. } = a {
                                *name = v;
                            }
                        });
                    },
                ))
                .child(text_line(
                    cx,
                    form,
                    &format!("sessions-act-{idx}-ck-val"),
                    "Cookie value",
                    value,
                    "value",
                    move |app, v| {
                        edit_action(app, idx, |a| {
                            if let SessionAction::SetCookie { value, .. } = a {
                                *value = v;
                            }
                        });
                    },
                ));
        }
        SessionAction::LoginMacro { steps, check } => {
            let status_key = (rule.id.clone(), idx);
            let status_text = app
                .sessions
                .statuses_draft
                .get(&status_key)
                .cloned()
                .unwrap_or_else(|| format_status_codes(&check.invalid_statuses));
            let rule_id = rule.id.clone();
            block = block
                .child(text_line(
                    cx,
                    form,
                    &format!("sessions-act-{idx}-statuses"),
                    "Lost on status",
                    &status_text,
                    "401, 403",
                    move |app, v| {
                        let parsed = super::parse_status_codes(&v);
                        app.sessions
                            .statuses_draft
                            .insert((rule_id.clone(), idx), v);
                        edit_macro(app, idx, |_, check| check.invalid_statuses = parsed);
                    },
                ))
                .child(text_line(
                    cx,
                    form,
                    &format!("sessions-act-{idx}-body-regex"),
                    "Body matches",
                    &check.invalid_body_regex,
                    "Please log in|session expired",
                    move |app, v| edit_macro(app, idx, |_, check| check.invalid_body_regex = v),
                ))
                .child(
                    col()
                        .key(format!("sessions-act-{idx}-steps"))
                        .w_full()
                        .gap(tk.gap)
                        .child(
                            row()
                                .w_full()
                                .gap(tk.gap)
                                .align(Align::Center)
                                .child(
                                    col()
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .child(ui::text::body_strong(t, "Login steps"))
                                        .child(
                                            ui::text::caption(
                                                t,
                                                "Sent in order when the session is lost. Choose a step to edit its request.",
                                            )
                                            .color(t.colors.text_muted)
                                            .w_full()
                                            .max_lines(3)
                                            .wrap(true),
                                        ),
                                )
                                .child(
                                    ui::button(
                                        cx,
                                        &format!("sessions-act-{idx}-add-step"),
                                        "Add login step",
                                        Kind::Quiet,
                                    )
                                    .icon(Builtin::Plus)
                                    .disabled(steps.len() >= proxy::MAX_AUTH_MACRO_STEPS)
                                    .on_press(move |app: &mut App, _| add_step(app, idx))
                                    .build(cx),
                                ),
                        )
                        .child(steps::list(app, cx, idx, steps, width - 2.0 * tk.inset)),
                );
        }
    }
    block
}
