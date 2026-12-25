//! The rule editor: When (name, state, URL scope, tools) and Then (the actions) as two groups,
//! labels above their fields, and Delete and Duplicate at the foot. A login macro's steps are a
//! list of their own (`steps`).

use proxy::session_rules::{SessionAction, SessionRule};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, el, row, wrap_row};

use super::{
    ALL_ACTION_KINDS, ALL_TOOLS, action_kind_label, action_label, add_step, delete_rule_at,
    duplicate_rule_at, edit_action, edit_macro, edit_selected, format_status_codes, move_action,
    new_action, remove_action, steps, toggle_tool, tool_label,
};
use crate::App;
use ui::form::{self, Width};
use ui::{self, FadeScroll, Kind, Tokens, space};

/// A field: `label` (and `help` behind an icon when there is any) over `control`.
pub(super) fn labelled(cx: &Cx, key: &str, label: &str, help: &str, control: El<App>) -> El<App> {
    let t = cx.theme();
    col()
        .key(format!("{key}-field"))
        .min_w(0.0)
        .gap(space::XS)
        .child(
            row()
                .w_full()
                .h(20.0)
                .gap(space::XS)
                .align(Align::Center)
                .child(ui::text::label(t, label).max_lines(1).min_w(0.0))
                .children((!help.is_empty()).then(|| ui::info(cx, &format!("{key}-info"), help))),
        )
        .child(row().w_full().child(control))
}

/// A labelled single-line field.
pub(super) fn text_field(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    placeholder: &str,
    on_change: impl Fn(&mut App, String) + 'static,
) -> El<App> {
    let control = ui::field(cx, key, label, value)
        .placeholder(placeholder)
        .on_change(move |app: &mut App, _, v: String| on_change(app, v))
        .build(cx)
        .w_full();
    labelled(cx, key, label, "", control)
}

/// The editor of the chosen rule, `width` wide.
pub(super) fn editor(app: &App, cx: &Cx, width: f32) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let s = &app.sessions;

    let (Some(rule_idx), Some(rule)) = (s.selected_index(), s.selected_rule()) else {
        return ui::empty_state(
            cx,
            "sessions-editor-empty",
            "Choose a rule",
            Some("Its scope, tools and actions show here."),
            None,
        );
    };

    let form_w = (width - 2.0 * tk.inset).min(form::COLUMN_W) - 2.0 * tk.inset;
    let page = col()
        .key("sessions-editor-page")
        .w_full()
        .gap(tk.inset)
        .child(conditions(cx, form_w, rule))
        .child(actions(app, cx, form_w, rule));
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "sessions-editor-scroll", ui::Surface::Island)
        .pad(tk.inset)
        .child(form::column("sessions-editor-column", page));
    let bar = ui::action_bar(
        cx,
        "sessions-editor-bar",
        [
            ui::button(cx, "sessions-edit-del", "Delete rule", Kind::Quiet)
                .icon(Builtin::Trash)
                .on_press(move |app: &mut App, _| delete_rule_at(app, rule_idx))
                .build(cx),
        ],
        [
            ui::button(cx, "sessions-edit-dup", "Duplicate rule", Kind::Quiet)
                .icon(Builtin::Copy)
                .on_press(move |app: &mut App, _| duplicate_rule_at(app, rule_idx))
                .build(cx),
        ],
    );
    col()
        .key("sessions-editor")
        .w_full()
        .h_full()
        .child(scroll)
        .child(bar)
}

/// What the rule matches: its name, state, URL scope and the tools it applies to.
fn conditions(cx: &Cx, width: f32, rule: &SessionRule) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let name = text_field(
        cx,
        "sessions-edit-name",
        "Name",
        &rule.name,
        "Authenticated API session",
        |app, v| edit_selected(app, |r| r.name = v),
    );
    let state = labelled(
        cx,
        "sessions-edit-state",
        "State",
        "",
        row().h(tk.control_h).align(Align::Center).child(
            ui::switch("sessions-edit-enabled", "Enabled")
                .on(rule.enabled)
                .on_change(|app: &mut App, _, on| edit_selected(app, |r| r.enabled = on))
                .build(cx),
        ),
    );
    let scope = labelled(
        cx,
        "sessions-edit-scope",
        "URL scope",
        "A regular expression; empty matches every URL.",
        ui::field(
            cx,
            "sessions-edit-scope",
            "URL scope regex",
            &rule.url_scope,
        )
        .placeholder("^https://app\\.example/")
        .on_change(|app: &mut App, _, v: String| edit_selected(app, |r| r.url_scope = v))
        .build(cx)
        .w_full(),
    );
    let mut toggles = wrap_row().w_full().gap(tk.inset);
    for tool in ALL_TOOLS {
        let label = tool_label(tool);
        toggles = toggles.child(
            ui::checkbox(format!("sessions-tool-{label}"), label)
                .state(rule.tools.contains(&tool))
                .on_change(move |app: &mut App, _, _| {
                    edit_selected(app, |r| toggle_tool(&mut r.tools, tool));
                })
                .build(cx),
        );
    }
    let mut body = Vec::new();
    if let Err(err) = rule.validate() {
        body.push(form::warning(
            t,
            "sessions-rule-validation",
            &format!("Cannot be saved yet: {err}"),
        ));
    }
    body.push(form::grid(
        cx,
        width,
        vec![
            (Width::Medium, name),
            (Width::Short, state),
            (Width::Full, scope),
        ],
    ));
    body.push(labelled(cx, "sessions-edit-tools", "Tools", "", toggles));
    form::group(
        cx,
        "sessions-conditions",
        "When",
        Some(ui::info(
            cx,
            "sessions-conditions-info",
            "The rule applies to requests that match. Rules apply in the list's order.",
        )),
        body,
    )
}

/// What the rule does, in order: each action's head and its lines, then the buttons that add one.
fn actions(app: &App, cx: &Cx, width: f32, rule: &SessionRule) -> El<App> {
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
        items.push(action_block(app, cx, width, rule, idx, action, total));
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
    items.insert(0, ui::text::body(t, note).color(t.colors.text_muted));
    form::group(cx, "sessions-actions", "Then", None, items)
}

/// Action `idx`: its head (number, kind, order and remove) over its lines.
fn action_block(
    app: &App,
    cx: &Cx,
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
            block = block.child(form::grid(
                cx,
                width,
                vec![
                    (
                        Width::Medium,
                        text_field(
                            cx,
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
                        ),
                    ),
                    (
                        Width::Medium,
                        text_field(
                            cx,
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
                        ),
                    ),
                ],
            ));
        }
        SessionAction::SetCookie { name, value } => {
            block = block.child(form::grid(
                cx,
                width,
                vec![
                    (
                        Width::Medium,
                        text_field(
                            cx,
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
                        ),
                    ),
                    (
                        Width::Medium,
                        text_field(
                            cx,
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
                        ),
                    ),
                ],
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
                .child(form::grid(
                    cx,
                    width,
                    vec![
                    (Width::Medium, text_field(
                        cx,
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
                    )),
                    (Width::Medium, text_field(
                        cx,
                    &format!("sessions-act-{idx}-body-regex"),
                    "Body matches",
                    &check.invalid_body_regex,
                    "Please log in|session expired",
                    move |app, v| edit_macro(app, idx, |_, check| check.invalid_body_regex = v),
                    )),
                    ],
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
                        .child(steps::list(app, cx, idx, steps, width)),
                );
        }
    }
    block
}
