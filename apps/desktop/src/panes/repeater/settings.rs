//! The request settings popover, on the kit's settings rows in groups: how the request goes
//! out (redirects, connection, framing), the race size and Probe, then the workspace's session
//! cookie jar and auth macros.
//!
//! Session & Macros lives here, not beside the request: the pair's views of a request are the
//! shared Pretty, Headers, Raw and Hex, and the jar and the macros are not part of one request
//! but what every replay of the workspace shares, which is what a setting is.

use proxy::replay::RedirectMode;
use weft::kit::Tone;
use weft::{Builtin, Cx, El, col, row, wrap_row};

use super::{
    Busy, Open, RACE_MAX, RACE_MIN, Tab, add_cookie, probe, race, run_macro, save_macro,
    set_redirect, toggle_auto_length, toggle_http2, toggle_race_http1, toggle_redirect_cookies,
    toggle_reuse_connection, toggle_unpack,
};
use crate::App;
use ui::{self, Kind, Tokens, form};

pub(super) const KEY: &str = "repeater-settings";
/// Wide enough for a row's words beside its control.
const WIDTH: f32 = 460.0;

/// The redirect modes, with the key of their words.
pub(super) const REDIRECTS: [(RedirectMode, &str); 4] = [
    (RedirectMode::Never, "repeater.redirect.never"),
    (RedirectMode::SameHost, "repeater.redirect.same_host"),
    (RedirectMode::InScope, "repeater.redirect.in_scope"),
    (RedirectMode::Always, "repeater.redirect.always"),
];

/// A switch of a row, keyed `key`, that runs `toggle`.
fn switch(cx: &Cx, key: &str, on: bool, disabled: bool, toggle: fn(&mut App)) -> El<App> {
    ui::switch(key, key)
        .on(on)
        .disabled(disabled)
        .hide_label()
        .on_change(move |s: &mut App, _, _| toggle(s))
        .build(cx)
}

pub(super) fn panel(app: &App, tab: &Tab, cx: &Cx) -> El<App> {
    let r = &app.repeater;
    let busy = r.busy.is_some();
    let redirect = ui::select("repeater-redirect", cx.text("repeater.settings.follow"))
        .options(REDIRECTS.map(|(_, l)| cx.text(l)))
        .selected(REDIRECTS.iter().position(|(m, _)| *m == tab.redirect))
        .open(r.open == Some(Open::Redirect))
        .on_open(|s: &mut App, open| {
            s.repeater.open = Some(if open { Open::Redirect } else { Open::Settings });
        })
        .on_choose(|s: &mut App, i| {
            if let Some((mode, _)) = REDIRECTS.get(i) {
                set_redirect(s, *mode);
            }
            s.repeater.open = Some(Open::Settings);
        })
        .build(cx);
    let no_redirects = tab.redirect == RedirectMode::Never;
    let changed = !no_redirects
        || tab.http2
        || !tab.reuse_connection
        || !tab.auto_length
        || !tab.redirect_cookies
        || !tab.unpack
        || tab.race_http1;

    let redirects = form::section_notes(
        cx,
        "repeater-set-redirects",
        cx.text("repeater.settings.redirects"),
        None,
        [
            form::inline(
                cx,
                "repeater-set-redirect-row",
                cx.text("repeater.settings.follow"),
                cx.text("repeater.settings.follow_note"),
                redirect,
            ),
            form::inline(
                cx,
                "repeater-set-cookies-row",
                cx.text("repeater.settings.redirect_cookies"),
                cx.text("repeater.settings.redirect_cookies_note"),
                switch(
                    cx,
                    "repeater-redirect-cookies",
                    tab.redirect_cookies,
                    no_redirects,
                    toggle_redirect_cookies,
                ),
            ),
        ],
        [cx.text("repeater.settings.credentials_note")],
    );
    let connection = form::section(
        cx,
        "repeater-set-connection",
        cx.text("repeater.settings.connection"),
        None,
        [
            form::inline(
                cx,
                "repeater-set-http2-row",
                cx.text("repeater.settings.http2"),
                cx.text("repeater.settings.http2_note"),
                switch(cx, "repeater-http2", tab.http2, false, toggle_http2),
            ),
            form::inline(
                cx,
                "repeater-set-reuse-row",
                cx.text("repeater.settings.reuse"),
                cx.text("repeater.settings.reuse_note"),
                switch(
                    cx,
                    "repeater-reuse-connection",
                    tab.reuse_connection,
                    false,
                    toggle_reuse_connection,
                ),
            ),
        ],
    );
    let message = form::section(
        cx,
        "repeater-set-message",
        cx.text("repeater.settings.message"),
        None,
        [
            form::inline(
                cx,
                "repeater-set-length-row",
                cx.text("repeater.settings.length"),
                cx.text("repeater.settings.length_note"),
                switch(
                    cx,
                    "repeater-auto-length",
                    tab.auto_length,
                    false,
                    toggle_auto_length,
                ),
            ),
            form::inline(
                cx,
                "repeater-set-unpack-row",
                cx.text("repeater.settings.unpack"),
                cx.text("repeater.settings.unpack_note"),
                switch(cx, "repeater-unpack", tab.unpack, false, toggle_unpack),
            ),
        ],
    );
    let tk = Tokens::of(cx.theme());
    let race_field = ui::field(
        cx,
        "repeater-race-count",
        cx.text("repeater.settings.race_count"),
        r.race_count.clone(),
    )
    .on_change(|s: &mut App, _, v| s.repeater.race_count = v)
    .on_submit(|s: &mut App, _| race(s))
    .build(cx)
    .w(ui::text_w(tk.text.body.size, "00000") + 2.0 * tk.gap + 16.0);
    let testing = form::section(
        cx,
        "repeater-set-testing",
        cx.text("repeater.settings.testing"),
        None,
        [
            form::inline(
                cx,
                "repeater-set-race-row",
                cx.text("repeater.settings.per_race"),
                cx.format(
                    "repeater.settings.per_race_note",
                    &[("min", &RACE_MIN), ("max", &RACE_MAX)],
                ),
                race_field,
            ),
            form::inline(
                cx,
                "repeater-set-race-http1-row",
                cx.text("repeater.settings.race_http1"),
                cx.text("repeater.settings.race_http1_note"),
                switch(
                    cx,
                    "repeater-race-http1",
                    tab.race_http1,
                    false,
                    toggle_race_http1,
                ),
            ),
            form::inline(
                cx,
                "repeater-set-probe-row",
                cx.text("repeater.settings.probe_target"),
                cx.text("repeater.settings.probe_note"),
                ui::button(
                    cx,
                    "repeater-probe",
                    cx.text("repeater.settings.probe"),
                    Kind::Quiet,
                )
                .icon(Builtin::Compass)
                .loading(r.busy == Some(Busy::Probe))
                .disabled(busy)
                .on_press(|s: &mut App, _| probe(s))
                .build(cx),
            ),
        ],
    );

    ui::popover_panel(
        "repeater-settings-panel",
        KEY,
        cx.text("repeater.settings.title"),
    )
    .width(WIDTH)
    .child(form::sections(
        "repeater-settings-groups",
        [
            connection,
            redirects,
            message,
            testing,
            cookie_jar(app, cx),
            macros(app, cx),
        ],
    ))
    .on_reset(changed, |s: &mut App, _| {
        set_redirect(s, RedirectMode::Never);
        if s.repeater.tab().is_some_and(|t| t.http2) {
            toggle_http2(s);
        }
        if s.repeater.tab().is_some_and(|t| !t.reuse_connection) {
            toggle_reuse_connection(s);
        }
        if s.repeater.tab().is_some_and(|t| !t.auto_length) {
            toggle_auto_length(s);
        }
        if s.repeater.tab().is_some_and(|t| !t.redirect_cookies) {
            toggle_redirect_cookies(s);
        }
        if s.repeater.tab().is_some_and(|t| !t.unpack) {
            toggle_unpack(s);
        }
        if s.repeater.tab().is_some_and(|t| t.race_http1) {
            toggle_race_http1(s);
        }
    })
    .on_close(|s: &mut App, _| s.repeater.open = None)
    .build(cx)
}

/// A text input of a form that sets `set`.
fn input(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    placeholder: &str,
    set: fn(&mut App, String),
) -> El<App> {
    form::field(
        cx,
        &format!("{key}-field"),
        label,
        ui::field(cx, key, label, value.to_string())
            .placeholder(placeholder.to_string())
            .on_change(move |s: &mut App, _, v| set(s, v))
            .build(cx)
            .w_full(),
    )
}

/// The cookie jar the proxy and every replay share, and the form that adds to it.
fn cookie_jar(app: &App, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let s = &app.repeater.session;
    let add = col()
        .w_full()
        .gap(tk.gap)
        .child(input(
            cx,
            "repeater-cookie-domain",
            cx.text("repeater.cookie.domain"),
            &s.cookie_domain,
            "127.0.0.1",
            |s, v| s.repeater.session.cookie_domain = v,
        ))
        .child(input(
            cx,
            "repeater-cookie-name",
            cx.text("ui.name"),
            &s.cookie_name,
            "session",
            |s, v| s.repeater.session.cookie_name = v,
        ))
        .child(input(
            cx,
            "repeater-cookie-value",
            cx.text("ui.value"),
            &s.cookie_value,
            cx.text("repeater.cookie.value_hint"),
            |s, v| s.repeater.session.cookie_value = v,
        ))
        .child(
            row().child(
                ui::button(
                    cx,
                    "repeater-cookie-add",
                    cx.text("repeater.cookie.add"),
                    Kind::Quiet,
                )
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| add_cookie(s))
                .build(cx),
            ),
        );
    let mut rows = vec![form::stacked(
        cx,
        "repeater-set-cookie-add",
        cx.text("repeater.cookie.add_title"),
        cx.text("repeater.cookie.add_note"),
        add,
    )];
    if s.cookies.is_empty() {
        rows.push(form::inline(
            cx,
            "repeater-set-cookies-none",
            cx.text("repeater.cookie.none"),
            cx.text("repeater.cookie.none_note"),
            col(),
        ));
    } else {
        let mut jar = wrap_row().w_full().gap(ui::space::XS);
        for (i, c) in s.cookies.iter().enumerate() {
            let value: String = c.value.chars().take(14).collect();
            let label = format!("{} {}={value}", c.domain, c.name);
            jar = jar.child(
                ui::tag(cx, label.clone(), Tone::Neutral)
                    .key(format!("repeater-cookie-{i}"))
                    .label(label),
            );
        }
        rows.push(form::stacked(
            cx,
            "repeater-set-cookie-list",
            cx.text("repeater.cookie.in_jar"),
            "",
            jar,
        ));
    }
    form::section(
        cx,
        "repeater-set-session",
        &cx.format("repeater.cookie.jar", &[("count", &s.cookies.len())]),
        None,
        rows,
    )
}

/// The auth macros: the form that saves one and a row to run each.
fn macros(app: &App, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let s = &app.repeater.session;
    let add = col()
        .w_full()
        .gap(tk.gap)
        .child(input(
            cx,
            "repeater-macro-name",
            cx.text("repeater.macro.name"),
            &s.macro_name,
            cx.text("repeater.macro.name"),
            |s, v| s.repeater.session.macro_name = v,
        ))
        .child(input(
            cx,
            "repeater-macro-url",
            cx.text("repeater.macro.login_url"),
            &s.macro_url,
            "http://127.0.0.1:3000/api/login",
            |s, v| s.repeater.session.macro_url = v,
        ))
        .child(input(
            cx,
            "repeater-macro-key",
            cx.text("repeater.macro.token_key"),
            &s.macro_key,
            "token",
            |s, v| s.repeater.session.macro_key = v,
        ))
        .child(
            row().child(
                ui::button(
                    cx,
                    "repeater-macro-save",
                    cx.text("repeater.macro.save"),
                    Kind::Quiet,
                )
                .on_press(|s: &mut App, _| save_macro(s))
                .build(cx),
            ),
        );
    let mut rows = vec![form::stacked(
        cx,
        "repeater-set-macro-add",
        cx.text("repeater.macro.add_title"),
        cx.text("repeater.macro.add_note"),
        add,
    )];
    for m in &s.macros {
        let id = m.id.clone();
        rows.push(form::inline(
            cx,
            &format!("repeater-set-macro-{}", m.id),
            &m.name,
            &m.login_url,
            ui::button(
                cx,
                &format!("repeater-macro-run-{}", m.id),
                cx.text("repeater.macro.run"),
                Kind::Quiet,
            )
            .on_press(move |s: &mut App, _| run_macro(s, id.clone()))
            .build(cx),
        ));
    }
    form::section(
        cx,
        "repeater-set-macros",
        &cx.format("repeater.macro.list", &[("count", &s.macros.len())]),
        None,
        rows,
    )
}
