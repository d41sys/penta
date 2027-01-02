//! The Practice labs sub-tab: start the local vulnerable lab, and the starter labs to try on it.

use domain::{Actor, EventKind};
use lab::{STARTER_LABS, start_practice_lab};
use policy::ScopePolicy;
use protect::AuthRole;
use serde_json::json;
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, el, row};

use crate::App;
use crate::host::VaultRoleSummary;
use crate::panes::{Pane, terminal};
use ui::{self, FadeScroll, Kind, Tokens, form, space, text as role};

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
        app.toast(Tone::Danger, app.text("tools.no_workspace"));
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
            // A role that has a credential keeps it: it may be the one for a real target.
            let mut kept = false;
            for (role, name, token) in [
                (AuthRole::UserA, "user_a", "Bearer demo-token-alice"),
                (AuthRole::UserB, "user_b", "Bearer demo-token-bob"),
            ] {
                if host.vault.role_header(role).is_some() {
                    kept = true;
                    continue;
                }
                // Fixed, valid values: sealing them cannot fail.
                let _ = host.vault.set_role_credential(role, "Authorization", token);
                let id = format!("role-{name}");
                let mut roles = host.vault_roles.lock().await;
                roles.retain(|r| r.id != id);
                roles.push(VaultRoleSummary {
                    id,
                    role: name.to_string(),
                    header_name: "Authorization".to_string(),
                });
            }

            host.bus.publish_with_payload(
                Actor::System,
                EventKind::AssetDiscovered,
                format!("Practice Lab started at {base_url} (127.0.0.1 loopback only)"),
                json!({ "base_url": base_url, "scope_host": scope_host }),
            );
            Ok::<(String, String, bool), String>((base_url, scope_host, kept))
        },
        |app, _, res| {
            app.tools.lab_busy = false;
            match res {
                Ok((base_url, scope_host, kept)) => {
                    app.tools.lab_running_url = Some(base_url.clone());
                    app.tools.lab_scope_host = Some(scope_host);
                    app.tools.lab_vault_seeded = !kept;
                    let (tone, key) = if kept {
                        (Tone::Warning, "tools.lab.started_kept_roles")
                    } else {
                        (Tone::Success, "tools.lab.started")
                    };
                    let words = app.format(key, &[("url", &base_url)]);
                    app.toast(tone, words);
                }
                Err(err) => {
                    let words = app.format("tools.lab.start_failed", &[("error", &err)]);
                    app.toast(Tone::Danger, words);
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
    let words = crate::i18n::words();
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
                .map_err(|e| {
                    words.format(
                        "tools.lab.still_scoped",
                        &[("host", &stopped_host), ("error", &e)],
                    )
                })?;
            }
            Ok::<(), String>(())
        },
        |app, _, res| {
            app.tools.lab_busy = false;
            app.tools.lab_running_url = None;
            app.tools.lab_scope_host = None;
            match res {
                Ok(()) => app.toast(Tone::Neutral, app.text("tools.lab.stopped")),
                Err(err) => {
                    let words = app.format("tools.lab.stopped_scope", &[("error", &err)]);
                    app.toast(Tone::Danger, words);
                }
            }
        },
    );
}

// ---- Sub-tab 4: Practice labs ------------------------------------------------------------

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let st = &app.tools;
    let body_h = crate::shell::pane_body_size(app, cx, Pane::Tools).map_or(0.0, |(_, h)| h);
    let split = ui::master_detail(
        "tools-labs-split",
        cx.text("tools.resize"),
        &st.splits.get("tools-labs-split"),
        (width, body_h),
    );
    let layout = split.layout();
    let chosen = st.lab_selected.min(STARTER_LABS.len().saturating_sub(1));
    let rows = STARTER_LABS.iter().enumerate().map(|(idx, lab)| {
        ui::rail_row(format!("tools-lab-row-{}", lab.id), lab.title)
            .detail(format!(
                "{}, {}",
                ui::text::capitalize(lab.difficulty),
                lab.vuln_class
            ))
            .selected(idx == chosen)
            .on_press(move |app: &mut App, _| app.tools.lab_selected = idx)
    });
    let rail = col()
        .key("tools-labs-list")
        .w_full()
        .h_full()
        .child(ui::rail_list(
            cx,
            "tools-labs-table",
            cx.text("tools.tab.labs"),
            rows,
        ));
    let detail = detail(app, cx, chosen, layout.second.0).grow(1.0).h(0.0);
    split
        .build(cx, rail, detail, |s| s.tools.splits.at("tools-labs-split"))
        .w_full()
        .grow(1.0)
        .h(0.0)
}

/// Whether the lab runs, and where; what Start does is behind the info icon.
fn status_row(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.tools;
    let line = row()
        .key("tools-lab-status")
        .w_full()
        .max_w(form::COLUMN_W)
        .shrink(0.0)
        .min_h(tk.control_h)
        .gap(tk.gap)
        .align(Align::Center);
    let Some(url) = &st.lab_running_url else {
        return line
            .child(
                role::body(
                    t,
                    cx.text(if st.lab_busy {
                        "tools.lab.starting"
                    } else {
                        "tools.lab.not_running"
                    }),
                )
                .color(t.colors.text_muted),
            )
            .child(ui::info(
                cx,
                "tools-lab-status-help",
                cx.text("tools.lab.start_help"),
            ));
    };
    let (url_copy, url_open) = (url.clone(), url.clone());
    let scope = st.lab_scope_host.as_deref().unwrap_or("127.0.0.1");
    let running = cx.format(
        if st.lab_vault_seeded {
            "tools.lab.running_seeded"
        } else {
            "tools.lab.running"
        },
        &[("url", url), ("scope", &scope)],
    );
    line.child(
        role::body(t, running)
            .color(t.colors.success)
            .min_w(0.0)
            .grow(1.0)
            .tooltip(url.clone()),
    )
    .child(
        ui::icon_button(
            cx,
            "tools-lab-copy-url",
            cx.text("tools.lab.copy_url"),
            Builtin::Copy,
        )
        .on_press(move |app: &mut App, act| {
            act.copy(url_copy.clone());
            app.toast(Tone::Neutral, app.text("tools.lab.copied_url"));
        })
        .build(cx)
        .tooltip(cx.text("tools.lab.copy_url")),
    )
    .child(
        ui::icon_button(
            cx,
            "tools-lab-open-url",
            cx.text("tools.lab.open_url"),
            Builtin::ExternalLink,
        )
        .on_press(move |_app, act| act.open_url(url_open.clone()))
        .build(cx)
        .tooltip(cx.text("tools.lab.open_browser")),
    )
}

fn detail(app: &App, cx: &Cx, chosen: usize, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.tools;
    let Some(lab) = STARTER_LABS.get(chosen) else {
        return ui::empty_state(
            cx,
            "tools-labs-empty",
            cx.text("tools.lab.none"),
            None,
            None,
        );
    };
    let inner = form::group_w(cx.theme(), width);
    let full = st
        .lab_running_url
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
    let buttons = row()
        .key("tools-lab-actions")
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(el().grow(1.0))
        .child(
            ui::button(
                cx,
                &format!("tools-lab-copy-{}", lab.id),
                cx.text("tools.lab.copy_url"),
                Kind::Ghost,
            )
            .disabled(full.is_none())
            .on_press(move |app: &mut App, act| {
                act.copy(copy_ep.clone());
                app.toast(Tone::Neutral, app.text("tools.lab.copied_endpoint"));
            })
            .build(cx),
        )
        .children(full.clone().map(|u| {
            ui::button(
                cx,
                &format!("tools-lab-open-{}", lab.id),
                cx.text("ui.open"),
                Kind::Ghost,
            )
            .on_press(move |_, act| act.open_url(u.clone()))
            .build(cx)
        }))
        .child(
            ui::button(
                cx,
                &format!("tools-lab-curl-{}", lab.id),
                cx.text("tools.lab.paste_curl"),
                Kind::Quiet,
            )
            .disabled(full.is_none())
            .on_press(move |app, act| terminal::paste_command(app, act, &curl_cmd))
            .build(cx),
        );
    let facts = vec![
        (
            form::Width::Medium,
            form::field(
                cx,
                "tools-lab-class",
                cx.text("tools.lab.class"),
                role::body(t, lab.vuln_class)
                    .max_lines(2)
                    .min_w(0.0)
                    .tooltip(lab.vuln_class),
            ),
        ),
        (
            form::Width::Short,
            form::field(
                cx,
                "tools-lab-level",
                cx.text("tools.lab.level"),
                role::body(t, ui::text::capitalize(lab.difficulty)),
            ),
        ),
        (
            form::Width::Full,
            form::field(
                cx,
                "tools-lab-endpoint",
                cx.text(if full.is_some() {
                    "tools.lab.endpoint"
                } else {
                    "tools.lab.endpoint_no_port"
                }),
                role::data(t, shown.clone())
                    .max_lines(2)
                    .min_w(0.0)
                    .tooltip(shown),
            ),
        ),
    ];
    let version = ui::text_version(&curl);
    let page = col()
        .key(format!("tools-lab-card-{}", lab.id))
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "tools-labs-tab", ui::Surface::Island)
        .align(weft::Align::Center)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(status_row(app, cx))
        .child(form::group(
            cx,
            "tools-lab-facts",
            cx.text("tools.lab.group"),
            None,
            [
                role::body(t, lab.goal)
                    .color(t.colors.text_muted)
                    .min_w(0.0),
                form::grid(cx, inner, facts),
            ],
        ))
        .child(form::group(
            cx,
            "tools-lab-try",
            cx.text("tools.lab.try"),
            None,
            [
                ui::code_view("tools-lab-curl-view", curl, version)
                    .max_height(120.0)
                    .build(cx),
                buttons,
            ],
        ));
    ui::part("tools-lab-detail")
        .title(lab.title)
        .body([page])
        .build(t)
}
