//! A login macro's steps as a list: the step's number, the method and URL it sends, where its
//! token comes from, and its order (move, remove). A press on a step opens its panel, the
//! request it sends and its token source as labelled fields, hung under its row.

use proxy::TokenExtractor;
use proxy::session_rules::{LoginStep, SessionAction};
use weft::{Builtin, Cx, El, Strings, row};

use super::editor::{labelled, text_field};
use super::{
    EXTRACTOR_KEYS, edit_step, extractor_index, format_status_codes, format_step_headers, login,
    move_step, parse_status_codes, parse_step_headers, remove_step, switch_extractor,
};
use crate::App;
use ui::form::{self, Width};
use ui::{self, Tokens, grid, space};

/// The panel's width.
const PANEL_W: f32 = 600.0;
/// Room for the three order buttons and the cell's padding.
const ORDER_W: f32 = 3.0 * 32.0 + 2.0 * space::XS + 2.0 * space::SM;

fn step_cols(words: &Strings) -> [grid::Col<'_>; 5] {
    [
        grid::Col::num("#", 40.0),
        grid::Col::text(words.get("ui.method"), 80.0).drops(2),
        grid::Col::fill("URL", 120.0),
        grid::Col::text(words.get("sessions.token_from"), 160.0).drops(1),
        grid::Col::text(words.get("sessions.order"), ORDER_W),
    ]
}

/// Where a step's token comes from, in words.
fn token_source(cx: &Cx, extractor: &TokenExtractor) -> String {
    match extractor {
        TokenExtractor::SetCookieOnly => cx.text(EXTRACTOR_KEYS[0]).to_string(),
        TokenExtractor::JsonPointer { pointer, .. } => format!("JSON {pointer}"),
        TokenExtractor::PrefixSuffix { .. } => cx.text(EXTRACTOR_KEYS[2]).to_string(),
    }
}

/// The key of step `step`'s row: the anchor of its panel.
fn row_key(action: usize, step: usize) -> String {
    format!("sessions-act-{action}-step-{step}")
}

/// The steps of login macro `action` as a table `width` wide.
pub(super) fn list(app: &App, cx: &Cx, action: usize, steps: &[LoginStep], width: f32) -> El<App> {
    let t = cx.theme();
    // The table sits inside its group's inset: its words line up with the labels.
    let ink = grid::Ink {
        inset: 0.0,
        ..grid::Ink::of(t)
    };
    let cols = step_cols(cx.strings());
    let table = grid::Table::new(&ink, &cols).fit(width);
    let open = app.sessions.step;
    let count = steps.len();
    let lines = steps
        .iter()
        .enumerate()
        .map(|(i, step)| {
            let url = if step.url.trim().is_empty() {
                cx.text("sessions.no_url").to_string()
            } else {
                step.url.clone()
            };
            let order = row()
                .gap(space::XS)
                .child(
                    ui::icon_button(
                        cx,
                        &format!("sessions-act-{action}-step-{i}-up"),
                        cx.text("sessions.step.up"),
                        Builtin::ArrowUp,
                    )
                    .disabled(i == 0)
                    .on_press(move |app: &mut App, _| move_step(app, action, i, -1))
                    .build(cx),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("sessions-act-{action}-step-{i}-down"),
                        cx.text("sessions.step.down"),
                        Builtin::ArrowDown,
                    )
                    .disabled(i + 1 >= count)
                    .on_press(move |app: &mut App, _| move_step(app, action, i, 1))
                    .build(cx),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("sessions-act-{action}-step-{i}-del"),
                        cx.text("sessions.step.remove"),
                        Builtin::Trash,
                    )
                    .disabled(count <= 1)
                    .on_press(move |app: &mut App, _| remove_step(app, action, i))
                    .build(cx),
                );
            grid::Line::new(
                row_key(action, i),
                vec![
                    grid::figure(&ink, (i + 1).to_string()),
                    grid::data(&ink, step.method.clone(), ink.body),
                    grid::mono(&ink, url, ink.body),
                    grid::words(&ink, token_source(cx, &step.extractor), ink.muted),
                    order,
                ],
            )
            .chosen(open == Some((action, i)), move |app: &mut App| {
                let s = &mut app.sessions;
                s.step = (s.step != Some((action, i))).then_some((action, i));
                s.extractor_open = false;
            })
        })
        .collect();
    table.block(&format!("sessions-act-{action}-steps-table"), lines)
}

/// The panel of the open step, hung under its row; none while no step is open.
pub(super) fn panel(app: &App, cx: &Cx) -> Option<El<App>> {
    let s = &app.sessions;
    let (action, i) = s.step?;
    let rule = s.selected_rule()?;
    let SessionAction::LoginMacro { steps, .. } = rule.actions.get(action)? else {
        return None;
    };
    let step = steps.get(i)?;
    let tk = Tokens::of(cx.theme());
    // Never wider than the window leaves. The form is less the panel's inset and its 1 px
    // border, each side.
    let panel_w = PANEL_W.min(cx.size().0 - 2.0 * tk.inset);
    let form_w = panel_w - 2.0 * tk.inset - 2.0;
    let key = |id: &str| format!("sessions-act-{action}-step-{i}-{id}");

    let headers_key = format!("{}/{}", rule.id, key("headers"));
    let headers_text = s
        .drafts
        .get(&headers_key)
        .cloned()
        .unwrap_or_else(|| format_step_headers(&step.headers));
    let headers = ui::text_area(
        key("headers"),
        cx.text("sessions.step.headers"),
        headers_text,
    )
    .placeholder("Content-Type: application/json")
    .min_height(72.0)
    .on_change(move |app: &mut App, _, v: String| {
        let parsed = parse_step_headers(&v);
        app.sessions.drafts.insert(headers_key.clone(), v);
        edit_step(app, action, i, |step| step.headers = parsed);
    })
    .build(cx);
    let body = ui::text_area(key("body"), cx.text("sessions.step.body"), &step.body)
        .placeholder("{\"username\":\"admin\",\"password\":\"secret\"}")
        .min_height(72.0)
        .on_change(move |app: &mut App, _, v: String| {
            edit_step(app, action, i, |step| step.body = v);
        })
        .build(cx);
    let accept_draft = format!("{}/{}", rule.id, key("accept"));
    let accept_text = s
        .drafts
        .get(&accept_draft)
        .cloned()
        .unwrap_or_else(|| format_status_codes(&step.accept_statuses));
    let accept = text_field(
        cx,
        &key("accept"),
        cx.text("sessions.accept_statuses"),
        &accept_text,
        cx.text("sessions.accept_statuses_hint"),
        move |app, v| {
            let parsed = parse_status_codes(&v);
            app.sessions.drafts.insert(accept_draft.clone(), v);
            edit_step(app, action, i, |step| step.accept_statuses = parsed);
        },
    );
    let source = row().w_full().child(
        ui::select(&key("ext"), cx.text("sessions.token_from_response"))
            .options(EXTRACTOR_KEYS.map(|k| cx.text(k)))
            .selected(Some(extractor_index(&step.extractor)))
            .open(s.extractor_open)
            .on_open(|app: &mut App, open| app.sessions.extractor_open = open)
            .on_choose(move |app: &mut App, chosen| {
                app.sessions.extractor_open = false;
                edit_step(app, action, i, |step| {
                    step.extractor = switch_extractor(&step.extractor, chosen);
                });
            })
            .max_w(260.0)
            .build(cx),
    );

    let ext = |id: &str,
               label: &str,
               value: &str,
               placeholder: &str,
               set: fn(&mut TokenExtractor, String)| {
        text_field(cx, &key(id), label, value, placeholder, move |app, v| {
            edit_step(app, action, i, |step| set(&mut step.extractor, v))
        })
    };
    let mut cells = vec![
        (
            Width::Short,
            text_field(
                cx,
                &key("method"),
                cx.text("ui.method"),
                &step.method,
                "POST",
                move |app, v| edit_step(app, action, i, |step| step.method = v),
            ),
        ),
        (
            Width::Full,
            text_field(
                cx,
                &key("url"),
                "URL",
                &step.url,
                "https://app.example/login",
                move |app, v| edit_step(app, action, i, |step| step.url = v),
            ),
        ),
        (
            Width::Full,
            labelled(
                cx,
                &key("headers"),
                cx.text("sessions.headers"),
                cx.text("sessions.headers_help"),
                headers,
            ),
        ),
        (Width::Full, labelled(cx, &key("body"), "Body", "", body)),
        (Width::Full, login::secrets(app, cx, rule, i, step)),
        (Width::Medium, accept),
        (
            Width::Full,
            labelled(cx, &key("ext"), cx.text("sessions.token_from"), "", source),
        ),
    ];
    match &step.extractor {
        TokenExtractor::SetCookieOnly => {}
        TokenExtractor::JsonPointer {
            pointer,
            header_name,
            value_prefix,
        } => {
            cells.push((
                Width::Medium,
                ext(
                    "ptr",
                    cx.text("sessions.extractor.json"),
                    pointer,
                    "/access_token",
                    |e, v| {
                        if let TokenExtractor::JsonPointer { pointer, .. } = e {
                            *pointer = v;
                        }
                    },
                ),
            ));
            cells.push((
                Width::Medium,
                ext(
                    "ext-hdr",
                    cx.text("sessions.send_header"),
                    header_name,
                    "Authorization",
                    |e, v| {
                        if let TokenExtractor::JsonPointer { header_name, .. } = e {
                            *header_name = v;
                        }
                    },
                ),
            ));
            cells.push((
                Width::Medium,
                ext(
                    "ext-pref",
                    cx.text("sessions.value_prefix"),
                    value_prefix,
                    "Bearer ",
                    |e, v| {
                        if let TokenExtractor::JsonPointer { value_prefix, .. } = e {
                            *value_prefix = v;
                        }
                    },
                ),
            ));
        }
        TokenExtractor::PrefixSuffix {
            prefix,
            suffix,
            header_name,
            value_prefix,
        } => {
            cells.push((
                Width::Medium,
                ext(
                    "ps-pre",
                    cx.text("sessions.starts_after"),
                    prefix,
                    "token\":\"",
                    |e, v| {
                        if let TokenExtractor::PrefixSuffix { prefix, .. } = e {
                            *prefix = v;
                        }
                    },
                ),
            ));
            cells.push((
                Width::Medium,
                ext(
                    "ps-suf",
                    cx.text("sessions.ends_before"),
                    suffix,
                    "\"",
                    |e, v| {
                        if let TokenExtractor::PrefixSuffix { suffix, .. } = e {
                            *suffix = v;
                        }
                    },
                ),
            ));
            cells.push((
                Width::Medium,
                ext(
                    "ext-hdr",
                    cx.text("sessions.send_header"),
                    header_name,
                    "Authorization",
                    |e, v| {
                        if let TokenExtractor::PrefixSuffix { header_name, .. } = e {
                            *header_name = v;
                        }
                    },
                ),
            ));
            cells.push((
                Width::Medium,
                ext(
                    "ext-pref",
                    cx.text("sessions.value_prefix"),
                    value_prefix,
                    "Bearer ",
                    |e, v| {
                        if let TokenExtractor::PrefixSuffix { value_prefix, .. } = e {
                            *value_prefix = v;
                        }
                    },
                ),
            ));
        }
    }

    let mut panel = ui::popover_panel(
        "sessions-step",
        &row_key(action, i),
        &cx.format("sessions.step_n", &[("number", &(i + 1))]),
    )
    .width(panel_w)
    .on_close(|app: &mut App, _| app.sessions.close_step());
    panel = panel.child(form::grid(cx, form_w, cells));
    Some(panel.build(cx))
}
