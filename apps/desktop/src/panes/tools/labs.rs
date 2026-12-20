//! The Practice labs sub-tab: start the local vulnerable lab, and the starter labs to try on it.

use agent::AuthRole;
use domain::{Actor, EventKind};
use lab::{STARTER_LABS, start_practice_lab};
use policy::ScopePolicy;
use serde_json::json;
use weft::kit::Tone;
use weft::{Align, Builtin, Cursor, Cx, El, col, el, row};

use crate::App;
use crate::host::VaultRoleSummary;
use crate::panes::{Pane, terminal};
use ui::{self, FadeScroll, Kind, Size, Tokens, form, grid, space, text as role};

// ---- Practice Lab helpers ----------------------------------------------------------------

fn scope_for_lab_start(
    current: &ScopePolicy,
    new_lab_host: String,
    previous_lab_host: Option<&str>,
) -> (Vec<String>, Vec<String>, bool) {
    let mut allow: Vec<String> = current
        .allow_hosts()
        .iter()
        .filter(|h| previous_lab_host.is_none_or(|prev| !h.eq_ignore_ascii_case(prev)))
        .cloned()
        .collect();
    if !allow.iter().any(|h| h.eq_ignore_ascii_case(&new_lab_host)) {
        allow.push(new_lab_host);
    }
    (allow, current.deny_hosts().to_vec(), true)
}

// ---- Practice Lab actions ----------------------------------------------------------------

pub(super) fn start_lab_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    if app.tools.lab_busy {
        return;
    }
    app.tools.lab_busy = true;
    app.spawn(
        async move {
            let lab = start_practice_lab(0).await.map_err(|e| e.to_string())?;
            let base_url = lab.base_url();
            let scope_host = lab.addr.to_string();

            let previous_lab_host = {
                let prev = host.active_lab.lock().await.replace(lab);
                let prev_host = prev.as_ref().map(|p| p.addr.to_string());
                if let Some(p) = prev {
                    p.shutdown();
                }
                prev_host
            };

            let current_scope = host.scope.lock().await.clone();
            let (allow, deny, allow_loopback) = scope_for_lab_start(
                &current_scope,
                scope_host.clone(),
                previous_lab_host.as_deref(),
            );
            host.update_scope(allow, deny, allow_loopback).await?;

            // Seed demo vault roles (user_a, user_b) in AES-256-GCM vault & vault_roles summary.
            {
                let mut vault = host.vault.lock().await;
                let _ = vault.store_role_secret(
                    "role-user_a",
                    AuthRole::UserA,
                    "Authorization",
                    "Bearer demo-token-alice",
                );
                let _ = vault.store_role_secret(
                    "role-user_b",
                    AuthRole::UserB,
                    "Authorization",
                    "Bearer demo-token-bob",
                );
            }
            {
                let mut roles = host.vault_roles.lock().await;
                roles.retain(|r| r.id != "role-user_a" && r.id != "role-user_b");
                roles.push(VaultRoleSummary {
                    id: "role-user_a".to_string(),
                    role: "user_a".to_string(),
                    header_name: "Authorization".to_string(),
                });
                roles.push(VaultRoleSummary {
                    id: "role-user_b".to_string(),
                    role: "user_b".to_string(),
                    header_name: "Authorization".to_string(),
                });
            }

            host.bus.publish_with_payload(
                Actor::System,
                EventKind::AssetDiscovered,
                format!("Practice Lab started at {base_url} (127.0.0.1 loopback only)"),
                json!({ "base_url": base_url, "scope_host": scope_host }),
            );
            Ok::<(String, String), String>((base_url, scope_host))
        },
        |app, _, res| {
            app.tools.lab_busy = false;
            match res {
                Ok((base_url, scope_host)) => {
                    app.tools.lab_running_url = Some(base_url.clone());
                    app.tools.lab_scope_host = Some(scope_host);
                    app.tools.lab_vault_seeded = true;
                    app.toast(
                        Tone::Success,
                        format!("Practice Lab running at {base_url}. Scope & vault roles updated."),
                    );
                }
                Err(err) => {
                    app.toast(Tone::Danger, format!("Failed to start Practice Lab: {err}"));
                }
            }
        },
    );
}

pub(super) fn stop_lab_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.tools.lab_busy {
        return;
    }
    app.tools.lab_busy = true;
    app.spawn(
        async move {
            let prev = host.active_lab.lock().await.take();
            if let Some(lab) = prev {
                let stopped_host = lab.addr.to_string();
                lab.shutdown();
                let current_scope = host.scope.lock().await.clone();
                let allow: Vec<String> = current_scope
                    .allow_hosts()
                    .iter()
                    .filter(|h| !h.eq_ignore_ascii_case(&stopped_host))
                    .cloned()
                    .collect();
                host.update_scope(
                    allow,
                    current_scope.deny_hosts().to_vec(),
                    current_scope.allow_loopback_lab(),
                )
                .await
                .map(|_| ())
                .map_err(|e| format!("{stopped_host} is still in Scope: {e}"))?;
            }
            Ok::<(), String>(())
        },
        |app, _, res| {
            app.tools.lab_busy = false;
            app.tools.lab_running_url = None;
            app.tools.lab_scope_host = None;
            match res {
                Ok(()) => app.toast(Tone::Neutral, "Practice Lab stopped."),
                Err(err) => app.toast(
                    Tone::Danger,
                    format!("Practice Lab stopped, but Scope was not updated: {err}"),
                ),
            }
        },
    );
}

// ---- Sub-tab 4: Practice labs ------------------------------------------------------------

pub(super) fn view(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.tools;
    let ink = grid::Ink::of(t);
    let running_url = st.lab_running_url.clone();

    let status = match &running_url {
        Some(url) => {
            let (url_copy, url_open) = (url.clone(), url.clone());
            let scope = st.lab_scope_host.as_deref().unwrap_or("127.0.0.1");
            let vault = if st.lab_vault_seeded {
                " Vault roles user_a (alice) and user_b (bob) are seeded."
            } else {
                ""
            };
            row()
                .key("tools-lab-status")
                .w_full()
                .pad_xy(tk.inset, tk.gap)
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    role::body(t, format!("Running at {url}, scope host {scope}.{vault}"))
                        .color(t.colors.success)
                        .min_w(0.0)
                        .grow(1.0)
                        .tooltip(url.clone()),
                )
                .child(
                    ui::icon_button(cx, "tools-lab-copy-url", "Copy URL", Builtin::Copy)
                        .on_press(move |app: &mut App, act| {
                            act.copy(url_copy.clone());
                            app.toast(Tone::Neutral, "Copied the practice lab URL.");
                        })
                        .build(cx)
                        .tooltip("Copy URL"),
                )
                .child(
                    ui::icon_button(cx, "tools-lab-open-url", "Open URL", Builtin::ExternalLink)
                        .on_press(move |_app, act| act.open_url(url_open.clone()))
                        .build(cx)
                        .tooltip("Open in browser"),
                )
        }
        None => row()
            .key("tools-lab-status")
            .w_full()
            .pad_xy(tk.inset, tk.gap)
            .min_h(tk.control_h + 2.0 * tk.gap)
            .align(Align::Center)
            .child(
                role::body(
                    t,
                    if st.lab_busy {
                        "Starting…"
                    } else {
                        "Not running. Start binds a vulnerable target to 127.0.0.1, adds it to scope and seeds two vault roles."
                    },
                )
                .color(t.colors.text_muted)
                .min_w(0.0)
                .grow(1.0),
            ),
    };

    let body_h = crate::shell::pane_body_size(app, cx, Pane::Tools).map_or(0.0, |(_, h)| h);
    let split = ui::split(
        "tools-labs-split",
        "Drag to resize",
        &st.splits.get("tools-labs-split"),
        (width, body_h),
    )
    .master(size);
    let layout = split.layout();
    let cols = [
        grid::Col::fill("Lab", 120.0),
        grid::Col::text("Level", 96.0),
    ];
    let table = grid::Table::new(&ink, &cols).fit(layout.first.0);
    let chosen = st.lab_selected.min(STARTER_LABS.len().saturating_sub(1));
    let rows = STARTER_LABS
        .iter()
        .enumerate()
        .map(|(idx, lab)| {
            table
                .row(
                    idx == chosen,
                    [
                        Some(grid::words(&ink, lab.title, ink.strong)),
                        Some(grid::words(
                            &ink,
                            ui::text::capitalize(lab.difficulty),
                            ink.body,
                        )),
                    ],
                )
                .key(format!("tools-lab-row-{}", lab.id))
                .label(lab.title)
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| app.tools.lab_selected = idx)
        })
        .collect();
    let master = ui::part("tools-labs-list")
        .title("Practice labs")
        .body([
            status,
            table.list(cx, "tools-labs-table", "tools-labs-list-scroll", rows, None),
        ])
        .build(t);

    // The detail's rows stack by the room of its own column, not the pane's.
    let size = Size::of(layout.second.0);
    let detail = match STARTER_LABS.get(chosen) {
        Some(lab) => {
            let full = running_url
                .as_ref()
                .map(|base| format!("{base}{}", lab.starter_endpoint));
            let shown = full
                .clone()
                .unwrap_or_else(|| lab.starter_endpoint.to_string());
            let curl = match &full {
                Some(url) if lab.id == "lab-01-idor" => {
                    format!("curl -s -H \"Authorization: Bearer demo-token-alice\" \"{url}\"")
                }
                Some(url) => format!("curl -s \"{url}\""),
                None => format!("curl -s \"http://127.0.0.1:PORT{}\"", lab.starter_endpoint),
            };
            let (copy_ep, curl_cmd) = (shown.clone(), curl.clone());
            let actions = form::actions(
                "tools-lab-actions",
                std::iter::once(el().grow(1.0))
                    .chain(std::iter::once(
                        ui::button(
                            cx,
                            &format!("tools-lab-copy-{}", lab.id),
                            "Copy URL",
                            Kind::Ghost,
                        )
                        .disabled(full.is_none())
                        .on_press(move |app: &mut App, act| {
                            act.copy(copy_ep.clone());
                            app.toast(Tone::Neutral, "Copied the lab endpoint URL.");
                        })
                        .build(cx),
                    ))
                    .chain(full.clone().map(|u| {
                        ui::button(
                            cx,
                            &format!("tools-lab-open-{}", lab.id),
                            "Open",
                            Kind::Ghost,
                        )
                        .on_press(move |_, act| act.open_url(u.clone()))
                        .build(cx)
                    }))
                    .chain(std::iter::once(
                        ui::button(
                            cx,
                            &format!("tools-lab-curl-{}", lab.id),
                            "Paste curl",
                            Kind::Quiet,
                        )
                        .disabled(full.is_none())
                        .on_press(move |app, act| terminal::paste_command(app, act, &curl_cmd))
                        .build(cx),
                    )),
            );
            let version = ui::text_version(&curl);
            let page = col()
                .key(format!("tools-lab-card-{}", lab.id))
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "tools-labs-tab", ui::Surface::Island)
                .pad_xy(tk.inset, tk.inset)
                .gap(space::XL)
                .child(role::body(t, lab.goal).color(t.colors.text_muted))
                .child(form::section(
                    cx,
                    "tools-lab-facts",
                    "Lab",
                    None,
                    [
                        form::row(
                            cx,
                            "tools-lab-class",
                            size,
                            "Class",
                            "",
                            role::body(t, lab.vuln_class)
                                .max_lines(2)
                                .min_w(0.0)
                                .tooltip(lab.vuln_class),
                        ),
                        form::row(
                            cx,
                            "tools-lab-level",
                            size,
                            "Level",
                            "",
                            role::body(t, ui::text::capitalize(lab.difficulty)),
                        ),
                        form::stacked(
                            cx,
                            "tools-lab-endpoint",
                            "Endpoint",
                            if full.is_some() {
                                ""
                            } else {
                                "Start the lab to get its port."
                            },
                            role::data(t, shown.clone()).tooltip(shown),
                        ),
                    ],
                ))
                .child(
                    col()
                        .w_full()
                        .child(form::section(
                            cx,
                            "tools-lab-try",
                            "Try it",
                            None,
                            [ui::code_view("tools-lab-curl-view", curl, version)
                                .max_height(120.0)
                                .build(cx)],
                        ))
                        .child(actions),
                );
            ui::part("tools-lab-detail")
                .title(lab.title)
                .body([page])
                .build(t)
        }
        None => ui::part("tools-lab-detail")
            .title("Lab")
            .body([ui::empty_state(
                cx,
                "tools-labs-empty",
                "No practice labs",
                None,
                None,
            )])
            .build(t),
    };

    split
        .build(cx, master, detail, |s| {
            s.tools.splits.at("tools-labs-split")
        })
        .w_full()
        .grow(1.0)
        .h(0.0)
}
