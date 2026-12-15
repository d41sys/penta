//! A login macro's steps as a list: the step's number, the method and URL it sends, where its
//! token comes from, and its order (move, remove). A press on a step opens its panel, the
//! request it sends and its token source on the shared rules form (`panes::filter_form`),
//! hung under its row.

use penta_proxy::TokenExtractor;
use penta_proxy::session_rules::{LoginStep, SessionAction};
use weft::{Builtin, Cx, El, row};

use super::editor::text_line;
use super::{
    EXTRACTOR_LABELS, edit_step, extractor_index, format_step_headers, move_step,
    parse_step_headers, remove_step, switch_extractor,
};
use crate::App;
use crate::panes::filter_form::{Form, line};
use crate::ui::{self, grid, space};

/// The panel's width: wide enough for the form's label column beside its controls.
const PANEL_W: f32 = 600.0;
/// Room for the three order buttons and the cell's padding.
const ORDER_W: f32 = 3.0 * 32.0 + 2.0 * space::XS + 2.0 * space::SM;

const COLS: [grid::Col<'static>; 5] = [
    grid::Col::num("#", 40.0),
    grid::Col::text("Method", 80.0),
    grid::Col::fill("URL", 160.0),
    grid::Col::text("Token from", 160.0).drops(1),
    grid::Col::text("Order", ORDER_W),
];

/// Where a step's token comes from, in words.
fn token_source(extractor: &TokenExtractor) -> String {
    match extractor {
        TokenExtractor::SetCookieOnly => "Set-Cookie headers".to_string(),
        TokenExtractor::JsonPointer { pointer, .. } => format!("JSON {pointer}"),
        TokenExtractor::PrefixSuffix { .. } => "Text between delimiters".to_string(),
    }
}

/// The key of step `step`'s row: the anchor of its panel.
fn row_key(action: usize, step: usize) -> String {
    format!("sessions-act-{action}-step-{step}")
}

/// The steps of login macro `action` as a table `width` wide.
pub(super) fn list(app: &App, cx: &Cx, action: usize, steps: &[LoginStep], width: f32) -> El<App> {
    let t = cx.theme();
    // The table sits inside the editor's inset: its words line up with the form's labels.
    let ink = grid::Ink {
        inset: 0.0,
        ..grid::Ink::of(t)
    };
    let table = grid::Table::new(&ink, &COLS).fit(width);
    let open = app.sessions.step;
    let count = steps.len();
    let lines = steps
        .iter()
        .enumerate()
        .map(|(i, step)| {
            let url = if step.url.trim().is_empty() {
                "No URL yet".to_string()
            } else {
                step.url.clone()
            };
            let order = row()
                .gap(space::XS)
                .child(
                    ui::icon_button(
                        cx,
                        &format!("sessions-act-{action}-step-{i}-up"),
                        "Move step up",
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
                        "Move step down",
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
                        "Remove step",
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
                    grid::words(&ink, token_source(&step.extractor), ink.muted),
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
    let form = Form::of(cx, PANEL_W);
    let t = cx.theme();
    let key = |id: &str| format!("sessions-act-{action}-step-{i}-{id}");

    let headers_key = (rule.id.clone(), action, i);
    let headers_text = s
        .headers_draft
        .get(&headers_key)
        .cloned()
        .unwrap_or_else(|| format_step_headers(&step.headers));
    let headers = col_of(
        ui::text_area(key("headers"), "Login step headers", headers_text)
            .placeholder("Content-Type: application/json")
            .min_height(72.0)
            .on_change(move |app: &mut App, _, v: String| {
                let parsed = parse_step_headers(&v);
                app.sessions.headers_draft.insert(headers_key.clone(), v);
                edit_step(app, action, i, |step| step.headers = parsed);
            })
            .build(cx),
        ui::text::caption(t, "One Name: value per line.").color(t.colors.text_muted),
    );
    let body = ui::text_area(key("body"), "Login step body", &step.body)
        .placeholder("{\"username\":\"admin\",\"password\":\"secret\"}")
        .min_height(72.0)
        .on_change(move |app: &mut App, _, v: String| {
            edit_step(app, action, i, |step| step.body = v);
        })
        .build(cx);
    let source = row().w_full().child(
        ui::select(&key("ext"), "Token from response")
            .options(EXTRACTOR_LABELS)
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
        text_line(
            cx,
            form,
            &key(id),
            label,
            value,
            placeholder,
            move |app, v| edit_step(app, action, i, |step| set(&mut step.extractor, v)),
        )
    };
    let mut lines = vec![
        text_line(
            cx,
            form,
            &key("method"),
            "Method",
            &step.method,
            "POST",
            move |app, v| edit_step(app, action, i, |step| step.method = v),
        ),
        text_line(
            cx,
            form,
            &key("url"),
            "URL",
            &step.url,
            "https://app.example/login",
            move |app, v| edit_step(app, action, i, |step| step.url = v),
        ),
        line(cx, form, &key("headers-line"), "Headers", headers),
        line(cx, form, &key("body-line"), "Body", body),
        line(cx, form, &key("ext-line"), "Token from", source),
    ];
    match &step.extractor {
        TokenExtractor::SetCookieOnly => {}
        TokenExtractor::JsonPointer {
            pointer,
            header_name,
            value_prefix,
        } => {
            lines.push(ext(
                "ptr",
                "JSON pointer",
                pointer,
                "/access_token",
                |e, v| {
                    if let TokenExtractor::JsonPointer { pointer, .. } = e {
                        *pointer = v;
                    }
                },
            ));
            lines.push(ext(
                "ext-hdr",
                "Send in header",
                header_name,
                "Authorization",
                |e, v| {
                    if let TokenExtractor::JsonPointer { header_name, .. } = e {
                        *header_name = v;
                    }
                },
            ));
            lines.push(ext(
                "ext-pref",
                "Value prefix",
                value_prefix,
                "Bearer ",
                |e, v| {
                    if let TokenExtractor::JsonPointer { value_prefix, .. } = e {
                        *value_prefix = v;
                    }
                },
            ));
        }
        TokenExtractor::PrefixSuffix {
            prefix,
            suffix,
            header_name,
            value_prefix,
        } => {
            lines.push(ext(
                "ps-pre",
                "Starts after",
                prefix,
                "token\":\"",
                |e, v| {
                    if let TokenExtractor::PrefixSuffix { prefix, .. } = e {
                        *prefix = v;
                    }
                },
            ));
            lines.push(ext("ps-suf", "Ends before", suffix, "\"", |e, v| {
                if let TokenExtractor::PrefixSuffix { suffix, .. } = e {
                    *suffix = v;
                }
            }));
            lines.push(ext(
                "ext-hdr",
                "Send in header",
                header_name,
                "Authorization",
                |e, v| {
                    if let TokenExtractor::PrefixSuffix { header_name, .. } = e {
                        *header_name = v;
                    }
                },
            ));
            lines.push(ext(
                "ext-pref",
                "Value prefix",
                value_prefix,
                "Bearer ",
                |e, v| {
                    if let TokenExtractor::PrefixSuffix { value_prefix, .. } = e {
                        *value_prefix = v;
                    }
                },
            ));
        }
    }

    let mut panel = ui::popover_panel(
        "sessions-step",
        &row_key(action, i),
        &format!("Login step {}", i + 1),
    )
    .width(PANEL_W)
    .on_close(|app: &mut App, _| app.sessions.close_step());
    for l in lines {
        panel = panel.child(l);
    }
    Some(panel.build(cx))
}

/// `a` over `b`, as one control of a form line.
fn col_of(a: El<App>, b: El<App>) -> El<App> {
    weft::col().w_full().gap(space::XS).child(a).child(b)
}
