//! Settings > Agents > Safety: asking before a deletion, and the permissions that came with a
//! workspace from elsewhere.

use domain::InactiveGrant;
use settings_ui::page::{self, Row};
use weft::kit::Tone;
use weft::{Align, Cx, col, row};

use crate::App;
use crate::backend::trust::{UNASKED_KV, asks_before_deleting};
use crate::host::now_ms;
use ui::{self, Kind, space};

#[derive(Debug, Default)]
pub struct State {
    inactive: Vec<InactiveGrant>,
    deletes_unasked: bool,
    /// The hosts the workspace's scope lets Penta send to.
    hosts: Vec<String>,
    /// Why the record of permissions cannot be used, when it cannot.
    problem: Option<String>,
}

pub(super) fn load(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        async move {
            let hosts = host.scope.lock().await.allow_hosts().to_vec();
            tokio::task::spawn_blocking(move || {
                let inactive = host.store.inactive_grants().map_err(|e| e.to_string())?;
                Ok::<_, String>((inactive, !asks_before_deleting(&host.store), hosts))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((inactive, deletes_unasked, hosts)) => {
                app.scope.workspace_page.trust = State {
                    inactive,
                    deletes_unasked,
                    hosts,
                    problem: domain::trust_problem(),
                };
            }
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

/// Say, on opening a workspace, that it holds permissions that are off.
pub(crate) fn announce(app: &mut App) {
    let Some(host) = app.host.as_ref() else {
        return;
    };
    if let Some(problem) = domain::trust_problem() {
        app.toast(Tone::Danger, problem);
    } else if host.store.inactive_grants().is_ok_and(|g| !g.is_empty()) {
        app.toast(Tone::Warning, app.text("settings.trust.found"));
    }
}

fn set_asks(app: &mut App, ask: bool) {
    let Some(host) = app.host.clone() else { return };
    let value = if ask { "" } else { "true" };
    match host.store.set_kv(UNASKED_KV, value, now_ms()) {
        Ok(()) => {
            app.scope.workspace_page.trust.deletes_unasked = !ask;
            let said = if ask {
                "settings.trust.will_ask"
            } else {
                "settings.trust.will_not_ask"
            };
            app.toast(Tone::Success, app.text(said));
        }
        Err(e) => app.toast(Tone::Danger, e.to_string()),
    }
}

fn accept(app: &mut App, digest: &str) {
    let Some(host) = app.host.clone() else { return };
    match host.store.accept_grant(digest) {
        Ok(found) => {
            if found {
                // What waited to be allowed before its secrets could leave the workspace.
                let moved = [
                    proxy::seal_stored_logins(&host.store).map(drop),
                    proxy::move_mcp_headers(&host.store),
                ];
                for e in moved.into_iter().filter_map(Result::err) {
                    app.toast(Tone::Danger, e);
                }
                app.toast(Tone::Success, app.text("settings.trust.allowed"));
                let traffic = host.traffic();
                app.spawn(async move { traffic.reapply().await }, |app, _, res| {
                    if let Err(e) = res {
                        app.toast(Tone::Danger, e);
                    }
                });
            } else {
                app.toast(Tone::Warning, app.text("settings.trust.changed"));
            }
            crate::panes::editor::extra::hooks_changed(app);
            // The lists of the page show the permission as on again.
            app.scope.workspace_page.loaded = false;
            super::workspace_page::load(app);
        }
        Err(e) => app.toast(Tone::Danger, e.to_string()),
    }
}

pub(super) fn rows(app: &App, cx: &Cx) -> Vec<Row<App>> {
    let state = &app.scope.workspace_page.trust;
    let mut rows = vec![page::switch(
        cx,
        "agent-ask-delete",
        cx.text("settings.trust.ask_before_delete"),
        cx.text("settings.trust.ask_before_delete_help"),
        !state.deletes_unasked,
        |app: &mut App, _, on| set_asks(app, on),
    )];
    if let Some(problem) = &state.problem {
        rows.push(Row::stacked(
            cx,
            "settings-row-trust-problem",
            cx.text("settings.trust.unusable"),
            cx.text("settings.trust.unusable_help"),
            ui::text::label(cx.theme(), ui::text::sanitize_display(problem)).max_lines(8),
        ));
    }
    // Scope is not switched off for a workspace from elsewhere, so whom it names is shown.
    if !state.hosts.is_empty() {
        rows.push(Row::stacked(
            cx,
            "settings-row-trust-hosts",
            cx.text("settings.trust.hosts"),
            cx.text("settings.trust.hosts_help"),
            ui::text::label(
                cx.theme(),
                ui::text::sanitize_display(state.hosts.join(", ")),
            )
            .max_lines(6),
        ));
    }
    if state.inactive.is_empty() {
        return rows;
    }
    let t = cx.theme();
    let mut body = col().w_full().gap(space::SM);
    for (i, grant) in state.inactive.iter().enumerate() {
        let digest = grant.digest.clone();
        // Everything that would be allowed is shown: a cut tail could hide what matters.
        let shown = ui::text::label(t, ui::text::sanitize_display(grant.content.join("\n")))
            .max_lines(u32::MAX);
        body = body.child(
            row()
                .key(format!("settings-trust-{i}"))
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::text::label(t, ui::text::sanitize_display(&grant.what))
                        .max_lines(3)
                        .grow(1.0),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("settings-trust-allow-{i}"),
                        cx.text("settings.trust.allow"),
                        Kind::Ghost,
                    )
                    .on_press(move |app: &mut App, _| accept(app, &digest))
                    .build(cx),
                ),
        );
        body = body.child(shown);
    }
    rows.push(Row::stacked(
        cx,
        "settings-row-trust-inactive",
        cx.text("settings.trust.from_elsewhere"),
        cx.text("settings.trust.from_elsewhere_help"),
        body,
    ));
    rows
}
