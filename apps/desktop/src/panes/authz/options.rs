//! Options: the Vault roles requests can be replayed as, and how a replay is judged. A
//! form-like page of groups in the centred column, under the same Save bar as Identities.

use weft::{Cx, El, col, row};

use super::identities::{problem, save_bar};
use super::{
    AccountDraft, AuthzForm, FormField, OpenMenu, VAULT_ROLE_KEYS, VAULT_ROLES, store_vault_secret,
};
use crate::App;
use ui::{self, FadeScroll, Kind, Size, Tokens, form, space};

/// The Options tab.
pub(super) fn tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let s = &app.authz;
    if !s.loaded {
        return ui::loading_state(
            cx,
            "authz-options-loading",
            cx.text("authz.settings.loading"),
        );
    }
    let page = ui::form::sections(
        "authz-settings-sections",
        [
            vault_section(app, cx, size),
            super::role_hosts::section(app, cx, problem(&s.form_errors(), FormField::RoleHosts)),
            accounts_section(app, cx),
            detection_section(app, cx),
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
    let mut roles = ui::option_list("authz-vault-roles", cx.text("authz.vault.replay_as"))
        .two_columns(size == Size::Wide);
    for (role_name, shown) in VAULT_ROLES.into_iter().zip(VAULT_ROLE_KEYS) {
        let stored = s.stored_roles.iter().any(|r| r == role_name);
        roles = roles.option(
            format!("authz-vault-role-{role_name}"),
            cx.text(shown),
            cx.text(if stored {
                "authz.vault.stored"
            } else {
                "authz.vault.not_stored_yet"
            }),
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
        ui::select("authz-vault-store-role", cx.text("authz.vault.role_name"))
            .options(VAULT_ROLE_KEYS.map(|key| cx.text(key)))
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
            cx.text("authz.vault.header_name"),
            &s.vault_header_name,
        )
        .placeholder("Authorization")
        .on_change(|app: &mut App, _, v: String| app.authz.vault_header_name = v)
        .build(cx),
        ui::field(
            cx,
            "authz-vault-secret",
            cx.text("authz.vault.secret"),
            &s.vault_secret_value,
        )
        .placeholder(cx.text("authz.vault.secret_placeholder"))
        .on_change(|app: &mut App, _, v: String| app.authz.vault_secret_value = v)
        .build(cx),
        ui::button(
            cx,
            "authz-vault-store-btn",
            cx.text("authz.vault.store"),
            Kind::Quiet,
        )
        .disabled(s.vault_busy)
        .on_press(|app: &mut App, _| store_vault_secret(app))
        .build(cx),
    ];
    let tk = Tokens::of(cx.theme());
    let cell = |key: &str, label: &str, control: El<App>| form::field(cx, key, label, control);
    let cells = vec![
        (
            form::Width::Short,
            cell(
                "authz-vault-role-field",
                cx.text("authz.vault.role"),
                role.w_full(),
            ),
        ),
        (
            form::Width::Short,
            cell(
                "authz-vault-header-field",
                cx.text("authz.vault.header_name"),
                header.w_full(),
            ),
        ),
        (
            form::Width::Medium,
            cell(
                "authz-vault-secret-field",
                cx.text("authz.vault.secret"),
                secret.w_full(),
            ),
        ),
    ];
    let help = ui::info(cx, "authz-vault-help", cx.text("authz.vault.help"));
    form::group(
        cx,
        "authz-vault-section",
        cx.text("authz.vault.roles"),
        Some(help),
        [
            roles,
            form::grid(cx, form_w(app, cx) - 2.0 * tk.inset, cells),
            row().w_full().child(button),
        ],
    )
}

/// What is known of the accounts the answers belong to: the one the traffic was captured as,
/// and each Vault role that can be replayed.
fn accounts_section(app: &App, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let s = &app.authz;
    let errors = s.form_errors();
    let original = ui::text_area(
        "authz-original-values",
        cx.text("authz.account.original"),
        &s.form.original_values_text,
    )
    .placeholder("jane@example.test\nINV-1042")
    .mono()
    .on_change(|app: &mut App, _, v: String| app.authz.form.original_values_text = v)
    .build(cx);
    let mut cells = vec![(
        form::Width::Full,
        form::helped(
            cx,
            "authz-original-values-field",
            cx.text("authz.account.original"),
            cx.text("authz.account.original_help"),
            original,
        ),
    )];
    for (place, (role, shown)) in VAULT_ROLES.into_iter().zip(VAULT_ROLE_KEYS).enumerate() {
        let draft = s.form.role_accounts.get(role);
        let used = s.form.vault_roles.iter().any(|r| r == role)
            || s.stored_roles.iter().any(|r| r == role);
        // `anon` is no account.
        if role == "anon" || (!used && draft.is_none()) {
            continue;
        }
        let empty = AccountDraft::default();
        let draft = draft.unwrap_or(&empty);
        let name = cx.text(shown);
        let values_label = cx.format("authz.account.values_of", &[("role", &name)]);
        let values = ui::text_area(
            format!("authz-role-{role}-values"),
            values_label.clone(),
            &draft.values_text,
        )
        .mono()
        .on_change(move |app: &mut App, _, v: String| {
            account_of(app, role).values_text = v;
        })
        .build(cx);
        cells.push((
            form::Width::Full,
            form::helped(
                cx,
                &format!("authz-role-{role}-values-field"),
                &values_label,
                cx.text("authz.account.values_help"),
                values,
            ),
        ));
        let page_label = cx.format("authz.account.check_page_of", &[("role", &name)]);
        let page_problem = problem(&errors, FormField::RoleCheckPage(place));
        let page = ui::field(
            cx,
            &format!("authz-role-{role}-page"),
            &page_label,
            &draft.check_page,
        )
        .placeholder("https://app.example.test/account")
        .invalid(page_problem.is_some())
        .on_change(move |app: &mut App, _, v: String| account_of(app, role).check_page = v)
        .build(cx)
        .w_full();
        let mut page = col().w_full().gap(space::XS).child(page);
        if let Some(problem) = page_problem {
            page = page.child(form::error(
                cx.theme(),
                &format!("authz-role-{role}-page-error"),
                problem,
            ));
        }
        cells.push((
            form::Width::Full,
            form::helped(
                cx,
                &format!("authz-role-{role}-page-field"),
                &page_label,
                cx.text("authz.account.check_page_help"),
                page,
            ),
        ));
    }
    form::group(
        cx,
        "authz-accounts-section",
        cx.text("authz.account.title"),
        None,
        [form::grid(cx, form_w(app, cx) - 2.0 * tk.inset, cells)],
    )
}

fn account_of<'a>(app: &'a mut App, role: &str) -> &'a mut AccountDraft {
    app.authz
        .form
        .role_accounts
        .entry(role.to_string())
        .or_default()
}

/// How wide the options' groups are.
fn form_w(app: &App, cx: &Cx) -> f32 {
    let tk = Tokens::of(cx.theme());
    (app.pane_width(cx, crate::panes::Pane::Authz) - 2.0 * tk.inset).min(form::COLUMN_W)
}

fn detection_section(app: &App, cx: &Cx) -> El<App> {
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
            cx.text("authz.opt.unauth"),
            cx.text("authz.opt.unauth_help"),
            switch(
                "authz-opt-unauth",
                cx.text("authz.opt.unauth"),
                s.form.test_unauthenticated,
                |f, v| f.test_unauthenticated = v,
            ),
        ),
        ui::form::inline(
            cx,
            "authz-opt-live-row",
            cx.text("authz.live.check_new"),
            cx.text("authz.opt.live_help"),
            switch(
                "authz-opt-live",
                cx.text("authz.live.check_new"),
                s.form.live,
                |f, v| f.live = v,
            ),
        ),
        ui::form::inline(
            cx,
            "authz-opt-unsafe-row",
            cx.text("authz.opt.unsafe"),
            cx.text("authz.opt.unsafe_help"),
            switch(
                "authz-opt-unsafe",
                cx.text("authz.opt.unsafe"),
                s.form.include_unsafe_methods,
                |f, v| f.include_unsafe_methods = v,
            ),
        ),
    ];
    if s.form.include_unsafe_methods {
        rows.push(
            col()
                .w_full()
                .pad_xy(0.0, tk.block)
                .child(ui::form::warning(
                    cx.theme(),
                    "authz-unsafe-warning",
                    cx.text("authz.opt.unsafe_warning"),
                )),
        );
    }
    let similarity = ui::field(
        cx,
        "authz-similarity",
        cx.text("authz.opt.similarity"),
        &s.form.similarity_text,
    )
    .placeholder("0.90")
    .invalid(similarity_problem.is_some())
    .on_change(|app: &mut App, _, v: String| {
        app.authz.form.similarity_text = v.trim().to_string();
    })
    .build(cx)
    .w_full();
    let mut similarity = col().w_full().gap(space::XS).child(similarity);
    if let Some(problem) = similarity_problem {
        similarity = similarity.child(form::error(cx.theme(), "authz-similarity-error", problem));
    }
    let cells = vec![
        (
            form::Width::Short,
            form::helped(
                cx,
                "authz-similarity-field",
                cx.text("authz.opt.similarity"),
                cx.text("authz.opt.similarity_help"),
                similarity,
            ),
        ),
        (
            form::Width::Medium,
            form::helped(
                cx,
                "authz-batch-limit-field",
                cx.text("authz.opt.limit"),
                cx.text("authz.opt.limit_help"),
                ui::field(
                    cx,
                    "authz-batch-limit",
                    cx.text("authz.opt.limit"),
                    &s.limit_text,
                )
                .placeholder("50")
                .on_change(|app: &mut App, _, v: String| {
                    app.authz.limit_text = v.trim().to_string();
                })
                .build(cx)
                .w_full(),
            ),
        ),
        (
            form::Width::Medium,
            form::helped(
                cx,
                "authz-host-filter-field",
                cx.text("authz.opt.hosts"),
                cx.text("authz.opt.hosts_help"),
                ui::field(
                    cx,
                    "authz-host-filter",
                    cx.text("authz.opt.hosts"),
                    &s.form.host_filter,
                )
                .placeholder("api.example.test")
                .on_change(|app: &mut App, _, v: String| app.authz.form.host_filter = v)
                .build(cx)
                .w_full(),
            ),
        ),
        (
            form::Width::Medium,
            form::helped(
                cx,
                "authz-session-headers-field",
                cx.text("authz.opt.session_headers"),
                cx.text("authz.opt.session_headers_help"),
                ui::text_area(
                    "authz-session-headers",
                    cx.text("authz.opt.session_headers"),
                    &s.form.session_headers_text,
                )
                .placeholder("X-Session-Token")
                .mono()
                .on_change(|app: &mut App, _, v: String| app.authz.form.session_headers_text = v)
                .build(cx),
            ),
        ),
        (
            form::Width::Medium,
            form::helped(
                cx,
                "authz-markers-field",
                cx.text("authz.opt.markers"),
                cx.text("authz.opt.markers_help"),
                ui::text_area(
                    "authz-markers",
                    cx.text("authz.opt.markers"),
                    &s.form.markers_text,
                )
                .placeholder("Access denied\nUnauthorized\n/login")
                .mono()
                .on_change(|app: &mut App, _, v: String| app.authz.form.markers_text = v)
                .build(cx),
            ),
        ),
    ];
    rows.push(form::grid(cx, form_w(app, cx) - 2.0 * tk.inset, cells));
    form::group(
        cx,
        "authz-options-section",
        cx.text("authz.opt.detection"),
        None,
        rows,
    )
}
