//! Identities: the other users the requests are replayed as, a rail (name, color, how each
//! authenticates) beside the chosen one's editor. Changes apply when saved.

use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, el, row, wrap_row};

use super::{
    FormError, FormField, SignsIn, add_identity, draft_color, edit_identity, login_of,
    remove_identity, revert_settings, save_settings,
};
use crate::App;
use crate::panes::filter_form::{Form, chip, chip_w, chips};
use crate::panes::message::highlight_key;
use crate::panes::sessions::{login_words, show_rule};
use ui::theme;
use ui::{self, FadeScroll, Kind, Size, Tokens, form, space};

/// The dot that shows an identity's colour.
fn dot(cx: &Cx, name: &str) -> El<App> {
    let colour = theme::highlight_color(cx.theme(), name).unwrap_or(cx.theme().colors.text_faint);
    el().size(8.0, 8.0).radius(4.0).fill(colour).shrink(0.0)
}

/// The words of the problem the form has with `field`, if it has one.
pub(super) fn problem(errors: &[FormError], field: FormField) -> Option<&str> {
    errors
        .iter()
        .find(|e| e.field == field)
        .map(|e| e.message.as_str())
}

/// `field` marked invalid when `problem` is set, and the problem in a line under it.
fn with_problem(cx: &Cx, field: El<App>, problem: Option<&str>) -> El<App> {
    let Some(words) = problem else { return field };
    let t = cx.theme();
    col().w_full().gap(space::XS).child(field).child(
        ui::text::caption(t, words)
            .color(t.colors.danger)
            .max_lines(3)
            .min_w(0.0),
    )
}

/// The bar under a settings tab: whether there is anything unsaved, Revert and Save.
pub(super) fn save_bar(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.authz;
    let dirty = s.is_dirty();
    let saving = s.saving;
    let status = if dirty {
        ui::tag(cx, cx.text("authz.settings.unsaved"), Tone::Warning).key("authz-dirty")
    } else {
        ui::text::label(t, cx.text("authz.settings.all_saved"))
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
                .button(
                    "authz-revert-settings",
                    cx.text("ui.revert"),
                    Kind::Ghost,
                    move |b| {
                        b.disabled(!dirty)
                            .on_press(|app: &mut App, _| revert_settings(app))
                    },
                )
                .button(
                    "authz-save-settings",
                    cx.text("ui.save"),
                    Kind::Primary,
                    move |b| {
                        b.disabled(!dirty || saving)
                            .loading(saving)
                            .on_press(|app: &mut App, _| save_settings(app))
                    },
                )
                .build(cx),
        )
}

/// The Identities tab: the identities as a rail beside the chosen one's editor.
pub(super) fn tab(app: &App, cx: &Cx, _size: Size, width: f32) -> El<App> {
    let s = &app.authz;
    if !s.loaded {
        return ui::loading_state(
            cx,
            "authz-settings-loading",
            cx.text("authz.settings.loading"),
        );
    }
    let root = col().key("authz-identities-root").w_full().grow(1.0).h(0.0);
    if s.form.identities.is_empty() {
        let add = ui::button(
            cx,
            "authz-add-identity",
            cx.text("authz.identity.add"),
            Kind::Primary,
        )
        .icon(Builtin::Plus)
        .on_press(|app: &mut App, _| add_identity(app))
        .build(cx);
        let root = root.child(ui::empty_state(
            cx,
            "authz-identities-empty",
            cx.text("authz.identity.none"),
            Some(cx.text("authz.identity.none_body")),
            Some(add),
        ));
        // A removal not yet saved is saved from here.
        return if s.is_dirty() {
            root.child(save_bar(app, cx))
        } else {
            root
        };
    }
    let height = app.body_box(cx, crate::panes::Pane::Authz).1
        - (Tokens::of(cx.theme()).control_h + 2.0 * space::SM);
    let split = ui::master_detail(
        "authz-identities-split",
        cx.text("authz.identity.resize"),
        &s.split_identities,
        (width, height),
    );
    let detail_w = split.layout().second.0;
    let body = split.build(
        cx,
        list(app, cx),
        editor(app, cx, detail_w).w_full().h_full(),
        |s| &mut s.authz.split_identities,
    );
    root.child(body.w_full().grow(1.0).h(0.0))
        .child(save_bar(app, cx))
}

/// The identities: a row each, its colour, name and how it authenticates.
fn list(app: &App, cx: &Cx) -> El<App> {
    let s = &app.authz;
    let selected = s.selected_identity.filter(|&i| i < s.form.identities.len());
    let add = ui::icon_button(
        cx,
        "authz-add-identity",
        cx.text("authz.identity.add"),
        Builtin::Plus,
    )
    .on_press(|app: &mut App, _| add_identity(app))
    .build(cx);
    let rows = s.form.identities.iter().enumerate().map(|(idx, draft)| {
        let name = if draft.name.trim().is_empty() {
            cx.format("authz.identity.numbered", &[("number", &(idx + 1))])
        } else {
            draft.name.clone()
        };
        let detail = if login_of(&s.signs_in, &draft.name).is_some() {
            cx.text("authz.identity.signs_in").to_string()
        } else {
            draft.authenticates_with()
        };
        ui::rail_row(format!("authz-id-row-{idx}"), name)
            .detail(detail)
            .lead(dot(cx, draft_color(s, idx)))
            .selected(selected == Some(idx))
            .on_press(move |app: &mut App, _| app.authz.selected_identity = Some(idx))
    });
    col()
        .key("authz-identities")
        .w_full()
        .h_full()
        .child(ui::rail_head(
            cx,
            "authz-identities-head",
            cx.text("authz.tab.identities"),
            [add],
        ))
        .child(ui::rail_list(
            cx,
            "authz-identities-table",
            cx.text("authz.tab.identities"),
            rows,
        ))
}

/// One single-line field of the editor. `invalid` marks the field; `caption` is the problem
/// written under it.
#[allow(clippy::too_many_arguments)]
fn field_cell(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    placeholder: &str,
    invalid: bool,
    caption: Option<&str>,
    on_change: impl Fn(&mut App, String) + 'static,
) -> El<App> {
    let field = ui::field(cx, key, label, value)
        .placeholder(placeholder)
        .invalid(invalid)
        .on_change(move |app: &mut App, _, v: String| on_change(app, v))
        .build(cx)
        .w_full();
    form::field(
        cx,
        &format!("{key}-line"),
        label,
        with_problem(cx, field, caption),
    )
}

/// What an identity with a login says: where the login stands, the way to it, and what stands
/// in its way.
fn own_login(cx: &Cx, idx: usize, login: &SignsIn) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (words, tone) = login_words(cx, login.state);
    let rule_id = login.rule.rule_id.clone();
    let open = ui::button(
        cx,
        &format!("authz-id-{idx}-open-login"),
        cx.text("authz.identity.open_login"),
        Kind::Ghost,
    )
    .on_press(move |app: &mut App, act| show_rule(app, act, rule_id.clone()))
    .build(cx);
    let line = wrap_row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(ui::tag(cx, words, tone).key(format!("authz-id-{idx}-login-state")))
        .child(open);
    let mut notes = Vec::new();
    if login.rule.needs_check_page {
        notes.push(cx.text("authz.identity.login_needs_page").to_string());
    }
    if !login.rule.same_user_as.is_empty() {
        let names = login.rule.same_user_as.join(", ");
        notes.push(cx.format("authz.identity.login_same_user", &[("names", &names)]));
    }
    let body = col()
        .w_full()
        .gap(space::XS)
        .child(line)
        .children(notes.into_iter().map(|words| {
            ui::text::caption(t, words)
                .color(t.colors.warning)
                .max_lines(4)
                .min_w(0.0)
        }));
    form::helped(
        cx,
        &format!("authz-id-{idx}-login-line"),
        cx.text("authz.identity.signs_in"),
        cx.text("authz.identity.signs_in_help"),
        body,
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
            .title(cx.text("authz.identity.title"))
            .body([ui::empty_state(
                cx,
                "authz-identity-empty",
                cx.text("authz.identity.choose"),
                Some(cx.text("authz.identity.choose_body")),
                None,
            )])
            .build(t);
    };
    // The chips wrap inside the grid's width.
    let cell_w = (width.min(form::COLUMN_W) - 2.0 * tk.inset).max(96.0);
    let chips_form = Form::of(cx, cell_w);
    let title = if draft.name.trim().is_empty() {
        cx.format("authz.identity.numbered", &[("number", &(idx + 1))])
    } else {
        draft.name.clone()
    };

    let chosen = draft_color(s, idx);
    let swatches = theme::HIGHLIGHTS
        .iter()
        .map(|&name| {
            let label = cx.text(highlight_key(name)).to_string();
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

    let errors = s.form_errors();
    let name_problem = problem(&errors, FormField::IdentityName(idx));
    let auth_problem = problem(&errors, FormField::IdentityAuth(idx));
    let headers_problem = problem(&errors, FormField::IdentityHeaders(idx));
    let login = login_of(&s.signs_in, &draft.name);
    let headers_help = if login.is_some() {
        "authz.identity.headers_help_login"
    } else {
        "authz.identity.headers_help"
    };

    let headers = col()
        .w_full()
        .gap(space::XS)
        .child(
            ui::text_area(
                format!("authz-id-{idx}-headers"),
                cx.format("authz.identity.headers_for", &[("number", &(idx + 1))]),
                &draft.headers_text,
            )
            .placeholder("X-Tenant-Id: 42")
            .invalid(headers_problem.is_some())
            .mono()
            .on_change(move |app: &mut App, _, v: String| {
                edit_identity(app, idx, |d| d.headers_text = v);
            })
            .build(cx),
        )
        .child(
            ui::text::caption(t, headers_problem.unwrap_or_else(|| cx.text(headers_help)))
                .color(if headers_problem.is_some() {
                    t.colors.danger
                } else {
                    t.colors.text_muted
                })
                .max_lines(3)
                .min_w(0.0),
        );
    let page_problem = problem(&errors, FormField::IdentityCheckPage(idx));
    let values = ui::text_area(
        format!("authz-id-{idx}-values"),
        cx.text("authz.account.values"),
        &draft.values_text,
    )
    .placeholder("jane@example.test")
    .mono()
    .on_change(move |app: &mut App, _, v: String| edit_identity(app, idx, |d| d.values_text = v))
    .build(cx);
    let token = field_cell(
        cx,
        &format!("authz-id-{idx}-token"),
        "Token",
        &draft.token_text,
        "Bearer eyJ…",
        auth_problem.is_some(),
        auth_problem,
        move |app, v| edit_identity(app, idx, |d| d.token_text = v),
    );
    let cookie = field_cell(
        cx,
        &format!("authz-id-{idx}-cookie"),
        "Cookie",
        &draft.cookies_text,
        "sid=user_b_session; role=viewer",
        auth_problem.is_some(),
        None,
        move |app, v| edit_identity(app, idx, |d| d.cookies_text = v),
    );
    let mut cells = vec![
        (
            form::Width::Medium,
            field_cell(
                cx,
                &format!("authz-id-{idx}-name"),
                cx.text("ui.name"),
                &draft.name,
                cx.text("authz.identity.name_placeholder"),
                name_problem.is_some(),
                name_problem,
                move |app, v| edit_identity(app, idx, |d| d.name = v),
            ),
        ),
        (
            form::Width::Full,
            form::field(
                cx,
                &format!("authz-id-{idx}-color-line"),
                cx.text("authz.identity.color"),
                chips(cx, chips_form, swatches),
            ),
        ),
        (
            form::Width::Full,
            form::field(
                cx,
                &format!("authz-id-{idx}-headers-line"),
                cx.text("authz.identity.other_headers"),
                headers,
            ),
        ),
        (
            form::Width::Full,
            form::helped(
                cx,
                &format!("authz-id-{idx}-values-line"),
                cx.text("authz.account.values"),
                cx.text("authz.account.values_help"),
                values,
            ),
        ),
        (
            form::Width::Full,
            form::helped(
                cx,
                &format!("authz-id-{idx}-page-line"),
                cx.text("authz.account.check_page"),
                cx.text("authz.account.check_page_help"),
                with_problem(
                    cx,
                    ui::field(
                        cx,
                        &format!("authz-id-{idx}-page"),
                        cx.text("authz.account.check_page"),
                        &draft.check_page,
                    )
                    .placeholder("https://app.example.test/account")
                    .invalid(page_problem.is_some())
                    .on_change(move |app: &mut App, _, v: String| {
                        edit_identity(app, idx, |d| d.check_page = v);
                    })
                    .build(cx)
                    .w_full(),
                    page_problem,
                ),
            ),
        ),
    ];
    // Name and colour come first. A stored token and cookie are what another identity is, so
    // they follow them; for one with a login they are not sent, so they go to the end.
    if let Some(login) = login {
        cells.insert(2, (form::Width::Full, own_login(cx, idx, login)));
        let note = ui::text::caption(t, cx.text("authz.identity.unused_fields"))
            .key(format!("authz-id-{idx}-unused"))
            .color(t.colors.text_muted)
            .max_lines(3)
            .min_w(0.0);
        let token = col().w_full().gap(space::XS).child(note).child(token);
        let page = cells.pop();
        cells.push((form::Width::Full, token));
        cells.push((form::Width::Full, cookie));
        cells.extend(page);
    } else {
        cells.insert(2, (form::Width::Full, token));
        cells.insert(3, (form::Width::Full, cookie));
    }
    let page = col()
        .key("authz-identity-form")
        .w_full()
        .child(form::grid(cx, cell_w, cells));

    // Only a saved name is an account a browser can be opened for.
    let account = Some(draft.saved_name.clone())
        .filter(|saved| !saved.is_empty() && *saved == draft.name.trim());
    let rgb = crate::shell::rgb(theme::highlight_color(t, chosen).unwrap_or(t.colors.text_faint));
    let browser = ui::icon_button(
        cx,
        &format!("authz-id-{idx}-browser"),
        cx.text("authz.identity.open_browser"),
        crate::shell::icons::global(),
    )
    .disabled(account.is_none() || app.shell.opening_browser)
    .on_press(move |app: &mut App, _| {
        if let Some(account) = account.clone() {
            app.open_account_browser(account, rgb);
        }
    })
    .build(cx);
    ui::part("authz-identity")
        .title(title)
        .actions([
            browser,
            ui::icon_button(
                cx,
                &format!("authz-id-{idx}-remove"),
                cx.text("authz.identity.remove"),
                Builtin::Trash,
            )
            .on_press(move |app: &mut App, _| remove_identity(app, idx))
            .build(cx),
        ])
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "authz-identity-scroll", ui::Surface::Island)
            .pad_xy(tk.inset, tk.block)
            .child(page)])
        .build(t)
}
