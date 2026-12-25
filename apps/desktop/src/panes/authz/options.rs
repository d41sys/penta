//! Options: the Vault roles requests can be replayed as, and how a replay is judged. A
//! form-like page of groups in the centred column, under the same Save bar as Identities.

use weft::{Cx, El, col};

use super::identities::{problem, save_bar};
use super::{AuthzForm, FormField, OpenMenu, VAULT_ROLE_NAMES, VAULT_ROLES, store_vault_secret};
use crate::App;
use ui::{self, FadeScroll, Kind, Size, Tokens, space};

/// The width of a field that takes a sentence.
const WIDE_W: f32 = 280.0;

/// The Options tab.
pub(super) fn tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let s = &app.authz;
    if !s.loaded {
        return ui::loading_state(cx, "authz-options-loading", "Loading settings…");
    }
    let page = ui::form::sections(
        "authz-settings-sections",
        [
            vault_section(app, cx, size),
            detection_section(app, cx, size),
        ],
    );
    col()
        .key("authz-options-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "authz-settings-scroll", ui::Surface::Island)
                .pad_xy(tk.inset, space::LG)
                .gap(space::LG)
                .child(ui::form::column("authz-column", page)),
        )
        .child(save_bar(app, cx))
}

fn vault_section(app: &App, cx: &Cx, size: Size) -> El<App> {
    let s = &app.authz;
    let mut roles =
        ui::option_list("authz-vault-roles", "Replay as").two_columns(size == Size::Wide);
    for (role_name, shown) in VAULT_ROLES.into_iter().zip(VAULT_ROLE_NAMES) {
        let stored = s.stored_roles.iter().any(|r| r == role_name);
        roles = roles.option(
            format!("authz-vault-role-{role_name}"),
            shown,
            if stored {
                "A secret is stored."
            } else {
                "No secret stored yet."
            },
            s.form.vault_roles.iter().any(|r| r == role_name),
        );
    }
    let roles = roles
        .on_toggle(|app: &mut App, _, i, on| {
            let Some(&name) = VAULT_ROLES.get(i) else {
                return;
            };
            let list = &mut app.authz.form.vault_roles;
            list.retain(|r| r != name);
            if on {
                list.push(name.to_string());
            }
        })
        .build(cx);

    let [role, header, secret, button] = [
        ui::select("authz-vault-store-role", "Vault role")
            .options(VAULT_ROLE_NAMES)
            .selected(Some(s.vault_role_idx))
            .open(s.open_menu == Some(OpenMenu::VaultRole))
            .on_open(|app: &mut App, open| {
                app.authz.open_menu = open.then_some(OpenMenu::VaultRole);
            })
            .on_choose(|app, idx| app.authz.vault_role_idx = idx)
            .build(cx),
        ui::field(
            cx,
            "authz-vault-header",
            "Header name",
            &s.vault_header_name,
        )
        .placeholder("Authorization")
        .on_change(|app: &mut App, _, v: String| app.authz.vault_header_name = v)
        .build(cx)
        .w(140.0),
        ui::field(cx, "authz-vault-secret", "Secret", &s.vault_secret_value)
            .placeholder("Bearer <token> or sid=<cookie>")
            .on_change(|app: &mut App, _, v: String| app.authz.vault_secret_value = v)
            .build(cx)
            .w(200.0),
        ui::button(cx, "authz-vault-store-btn", "Store", Kind::Quiet)
            .disabled(s.vault_busy)
            .on_press(|app: &mut App, _| store_vault_secret(app))
            .build(cx),
    ];
    let store = if size == Size::Compact {
        col()
            .gap(Tokens::of(cx.theme()).gap)
            .child(ui::controls(cx, [role, header]))
            .child(ui::controls(cx, [secret, button]))
    } else {
        ui::controls(cx, [role, header, secret, button])
    };

    ui::form::section(
        cx,
        "authz-vault-section",
        "Vault roles",
        Some("Secrets sealed in the credential vault stay in memory and are added at replay."),
        [
            ui::form::stacked(cx, "authz-vault-roles-row", "Roles", "", roles),
            ui::form::stacked(
                cx,
                "authz-vault-store-row",
                "Store a secret",
                "The header and value one role sends.",
                store,
            ),
        ],
    )
}

fn detection_section(app: &App, cx: &Cx, size: Size) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let s = &app.authz;
    let errors = s.form_errors();
    let similarity_problem = problem(&errors, FormField::Similarity);
    let switch = |key: &str, label: &str, on: bool, set: fn(&mut AuthzForm, bool)| {
        ui::switch(key, label)
            .on(on)
            .hide_label()
            .on_change(move |app: &mut App, _, v| set(&mut app.authz.form, v))
            .build(cx)
    };
    let mut rows = vec![
        ui::form::inline(
            cx,
            "authz-opt-unauth-row",
            "Unauthenticated check",
            "Also replay with the session headers removed.",
            switch(
                "authz-opt-unauth",
                "Unauthenticated check",
                s.form.test_unauthenticated,
                |f, v| f.test_unauthenticated = v,
            ),
        ),
        ui::form::inline(
            cx,
            "authz-opt-live-row",
            "Check new requests live",
            "Replay each new in-scope request as it is proxied.",
            switch(
                "authz-opt-live",
                "Check new requests live",
                s.form.live,
                |f, v| f.live = v,
            ),
        ),
        ui::form::inline(
            cx,
            "authz-opt-unsafe-row",
            "State-changing methods",
            "Replay POST, PUT, PATCH and DELETE too.",
            switch(
                "authz-opt-unsafe",
                "State-changing methods",
                s.form.include_unsafe_methods,
                |f, v| f.include_unsafe_methods = v,
            ),
        ),
    ];
    if s.form.include_unsafe_methods {
        rows.push(
            col().w_full().pad_xy(0.0, tk.block).child(
                ui::form::warning(cx.theme(), "authz-unsafe-warning", "As other users these requests can create, change or delete data on the target."),
            ),
        );
    }
    rows.extend([
        ui::form::row(
            cx,
            "authz-similarity-field",
            size,
            "Similarity",
            "From 0 to 1: a replay at least this like the original counts as bypassed.",
            ui::field(
                cx,
                "authz-similarity",
                "Similarity",
                &s.form.similarity_text,
            )
            .placeholder("0.90")
            .invalid(similarity_problem.is_some())
            .on_change(|app: &mut App, _, v: String| {
                app.authz.form.similarity_text = v.trim().to_string();
            })
            .build(cx)
            .w(96.0),
        ),
    ]);
    if let Some(problem) = similarity_problem {
        rows.push(ui::form::error(
            cx.theme(),
            "authz-similarity-error",
            problem,
        ));
    }
    rows.extend([
        ui::form::row(
            cx,
            "authz-host-filter-field",
            size,
            "Hosts",
            "Empty checks every in-scope host. Separate with commas or spaces.",
            ui::field(cx, "authz-host-filter", "Hosts", &s.form.host_filter)
                .placeholder("api.example.test")
                .on_change(|app: &mut App, _, v: String| app.authz.form.host_filter = v)
                .build(cx)
                .w(WIDE_W),
        ),
        ui::form::row(
            cx,
            "authz-batch-limit-field",
            size,
            "Requests per run",
            "How many of the newest recorded requests a run replays.",
            ui::field(cx, "authz-batch-limit", "Requests per run", &s.limit_text)
                .placeholder("50")
                .on_change(|app: &mut App, _, v: String| {
                    app.authz.limit_text = v.trim().to_string();
                })
                .build(cx)
                .w(96.0),
        ),
        ui::form::stacked(
            cx,
            "authz-session-headers-field",
            "Session headers",
            "Removed on replay with every cookie and known credential, one per line. Query parameters of these names go too.",
            ui::text_area(
                "authz-session-headers",
                "Session headers",
                &s.form.session_headers_text,
            )
            .placeholder("X-Session-Token")
            .mono()
            .on_change(|app: &mut App, _, v: String| app.authz.form.session_headers_text = v)
            .build(cx),
        ),
        ui::form::stacked(
            cx,
            "authz-markers-field",
            "Refusal markers",
            "Words in the body or Location that mean access was refused, one per line.",
            ui::text_area("authz-markers", "Refusal markers", &s.form.markers_text)
                .placeholder("Access denied\nUnauthorized\n/login")
                .mono()
                .on_change(|app: &mut App, _, v: String| app.authz.form.markers_text = v)
                .build(cx),
        ),
    ]);
    ui::form::section(cx, "authz-options-section", "Detection", None, rows)
}
