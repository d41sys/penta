//! Identities: the other users the requests are replayed as, a list (name, colour, how each
//! authenticates) beside an editor part for the chosen one, on the shared rules form
//! (`panes::filter_form`). Changes apply when saved.

use weft::kit::{Banner, Tone};
use weft::{Align, Builtin, Cx, El, col, el, row};

use super::{
    State, add_identity, draft_color, edit_identity, remove_identity, revert_settings,
    save_settings,
};
use crate::App;
use crate::panes::filter_form::{Form, chip, chip_w, chips, line};
use crate::theme;
use crate::ui::{self, FadeScroll, Kind, Size, Tokens, grid, space};

const COLS: [grid::Col<'static>; 2] = [
    grid::Col::fill("Identity", 160.0),
    grid::Col::text("Authenticates with", 240.0).drops(1),
];

/// The dot that shows an identity's colour.
fn dot(cx: &Cx, name: &str) -> El<App> {
    let colour = theme::highlight_color(cx.theme(), name).unwrap_or(cx.theme().colors.text_faint);
    el().size(8.0, 8.0).radius(4.0).fill(colour).shrink(0.0)
}

/// What the form's problems are, in one callout.
pub(super) fn errors(cx: &Cx, s: &State) -> Option<El<App>> {
    let t = cx.theme();
    (!s.form_errors.is_empty()).then(|| {
        // One wrapping line per problem, so a long identity name cannot hide the rest.
        Banner::callout("authz-form-errors", Tone::Danger, "")
            .title("Fix these before saving")
            .children(s.form_errors.iter().map(|e| ui::text::body(t, e.as_str())))
            .build(cx)
    })
}

/// The bar under a settings tab: whether there is anything unsaved, Revert and Save.
pub(super) fn save_bar(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.authz;
    let dirty = s.is_dirty();
    let saving = s.saving;
    let status = if dirty {
        ui::tag(cx, "Unsaved changes", Tone::Warning).key("authz-dirty")
    } else {
        ui::text::label(t, "All changes saved")
            .color(t.colors.text_muted)
            .key("authz-clean")
    };
    row()
        .key("authz-save-footer")
        .w_full()
        .shrink(0.0)
        .h(tk.control_h + 2.0 * space::SM)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(status)
        .child(el().grow(1.0))
        .child(
            ui::button_row("authz-settings-actions")
                .button("authz-revert-settings", "Revert", Kind::Ghost, move |b| {
                    b.disabled(!dirty)
                        .on_press(|app: &mut App, _| revert_settings(app))
                })
                .button("authz-save-settings", "Save", Kind::Primary, move |b| {
                    b.disabled(!dirty || saving)
                        .loading(saving)
                        .on_press(|app: &mut App, _| save_settings(app))
                })
                .build(cx),
        )
}

/// The Identities tab.
pub(super) fn tab(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let s = &app.authz;
    if !s.loaded {
        return ui::loading_state(cx, "authz-settings-loading", "Loading settings…");
    }
    let split = ui::split(
        "authz-identities-split",
        "Resize the identities and the editor",
        &s.split_identities,
        (width, app.below_toolbar(cx, crate::panes::Pane::Authz)),
    )
    .stack(size != Size::Wide)
    .bounds(0.2, 0.8);
    let layout = split.layout();
    let body = split.build(
        cx,
        list(app, cx, layout.first.0),
        editor(app, cx, layout.second.0),
        |s| &mut s.authz.split_identities,
    );
    col()
        .key("authz-identities-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(body.w_full().grow(1.0).h(0.0))
        .child(save_bar(app, cx))
}

/// The identities part: a row each, its colour, name and how it authenticates.
fn list(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.authz;
    let selected = s.selected_identity.filter(|&i| i < s.form.identities.len());
    let add = ui::icon_button(cx, "authz-add-identity", "Add identity", Builtin::Plus)
        .on_press(|app: &mut App, _| add_identity(app))
        .build(cx);

    let body = if s.form.identities.is_empty() {
        ui::empty_state(
            cx,
            "authz-identities-empty",
            "No identities yet",
            Some(
                "An identity is another user's session: its token, cookie and headers replace the recorded ones when a request is replayed.",
            ),
            Some(
                ui::button(cx, "authz-add-identity-empty", "Add identity", Kind::Quiet)
                    .icon(Builtin::Plus)
                    .on_press(|app: &mut App, _| add_identity(app))
                    .build(cx),
            ),
        )
    } else {
        let table = grid::Table::new(&ink, &COLS).fit(width);
        let rows = s
            .form
            .identities
            .iter()
            .enumerate()
            .map(|(idx, draft)| {
                let name = if draft.name.trim().is_empty() {
                    format!("Identity {}", idx + 1)
                } else {
                    draft.name.clone()
                };
                let who = row()
                    .gap(space::SM)
                    .align(Align::Center)
                    .w(0.0)
                    .grow(1.0)
                    .child(dot(cx, draft_color(s, idx)))
                    .child(grid::words(&ink, name, ink.body));
                table
                    .row(
                        selected == Some(idx),
                        [
                            Some(who),
                            Some(grid::words(&ink, draft.authenticates_with(), ink.muted)),
                        ],
                    )
                    .key(format!("authz-id-row-{idx}"))
                    .cursor(weft::Cursor::Pointer)
                    .on_press(move |app: &mut App| app.authz.selected_identity = Some(idx))
            })
            .collect();
        table.list(
            cx,
            "authz-identities-table",
            "authz-identities-scroll",
            rows,
            None,
        )
    };
    ui::part("authz-identities")
        .title("Identities")
        .actions([add])
        .body([body])
        .build(t)
}

/// A line of the form with one single-line field across it.
fn field_line(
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

/// The editor part of the chosen identity.
fn editor(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.authz;
    let Some((idx, draft)) = s
        .selected_identity
        .and_then(|i| s.form.identities.get(i).map(|d| (i, d)))
    else {
        return ui::part("authz-identity")
            .title("Identity")
            .body([ui::empty_state(
                cx,
                "authz-identity-empty",
                "Choose an identity",
                Some("Its colour, token, cookie and headers show here."),
                None,
            )])
            .build(t);
    };
    let form = Form::of(cx, width);
    let title = if draft.name.trim().is_empty() {
        format!("Identity {}", idx + 1)
    } else {
        draft.name.clone()
    };

    let chosen = draft_color(s, idx);
    let swatches = theme::HIGHLIGHTS
        .iter()
        .map(|&name| {
            let label = ui::text::capitalize(name);
            let w = chip_w(cx, &label, true);
            (
                chip(
                    cx,
                    format!("authz-id-color-{name}"),
                    &label,
                    theme::highlight_color(t, name),
                    chosen == name,
                    move |app| edit_identity(app, idx, |d| d.color = Some(name.to_string())),
                ),
                w,
            )
        })
        .collect();

    let page = col()
        .key("authz-identity-form")
        .w_full()
        .gap(tk.block)
        .children(errors(cx, s))
        .child(field_line(
            cx,
            form,
            &format!("authz-id-{idx}-name"),
            "Name",
            &draft.name,
            "Low-privilege user",
            move |app, v| edit_identity(app, idx, |d| d.name = v),
        ))
        .child(line(
            cx,
            form,
            &format!("authz-id-{idx}-color-line"),
            "Colour",
            chips(cx, form, swatches),
        ))
        .child(field_line(
            cx,
            form,
            &format!("authz-id-{idx}-token"),
            "Token",
            &draft.token_text,
            "Bearer eyJ…",
            move |app, v| edit_identity(app, idx, |d| d.token_text = v),
        ))
        .child(field_line(
            cx,
            form,
            &format!("authz-id-{idx}-cookie"),
            "Cookie",
            &draft.cookies_text,
            "sid=user_b_session; role=viewer",
            move |app, v| edit_identity(app, idx, |d| d.cookies_text = v),
        ))
        .child(line(
            cx,
            form,
            &format!("authz-id-{idx}-headers-line"),
            "Other headers",
            col()
                .w_full()
                .gap(space::XS)
                .child(
                    ui::text_area(
                        format!("authz-id-{idx}-headers"),
                        format!("Headers for identity {}", idx + 1),
                        &draft.headers_text,
                    )
                    .placeholder("X-Tenant-Id: 42")
                    .mono()
                    .on_change(move |app: &mut App, _, v: String| {
                        edit_identity(app, idx, |d| d.headers_text = v);
                    })
                    .build(cx),
                )
                .child(
                    ui::text::caption(
                        t,
                        "One Name: value per line. The token replaces the recorded Authorization header and the cookie the recorded Cookie header.",
                    )
                    .color(t.colors.text_muted)
                    .max_lines(3)
                    .min_w(0.0),
                ),
        ));

    ui::part("authz-identity")
        .title(title)
        .actions([ui::icon_button(
            cx,
            &format!("authz-id-{idx}-remove"),
            "Remove identity",
            Builtin::Trash,
        )
        .on_press(move |app: &mut App, _| remove_identity(app, idx))
        .build(cx)])
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "authz-identity-scroll", ui::Surface::Island)
            .pad_xy(tk.inset, tk.block)
            .child(page)])
        .build(t)
}
