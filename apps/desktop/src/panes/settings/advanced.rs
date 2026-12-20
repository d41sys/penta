//! The Advanced section: the local REST API, storage upkeep, where Penta keeps its files, and
//! putting the preferences back.

use std::path::PathBuf;

use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, row};

use super::workspace_page;
use crate::App;
use crate::host::now_ms;
use crate::panes::agent::limits::RunLimits;
use crate::shell::footer::shown_path;
use settings_ui::page::{Group, Row};
use ui::{self, Kind, Size, Tokens, text};

pub(super) fn load(app: &mut App) {
    workspace_page::load(app);
}

/// A folder's row: where it is, and a button that shows it in the file manager.
fn folder_row(app: &App, cx: &Cx, key: &str, label: &str, help: &str, path: PathBuf) -> Row<App> {
    let t = cx.theme();
    let shown = shown_path(app, &path);
    Row::stacked(
        cx,
        &format!("settings-row-{key}"),
        label,
        help,
        row()
            .w_full()
            .gap(Tokens::of(t).gap)
            .align(Align::Center)
            .child(
                text::data_muted(t, shown.clone())
                    .key(format!("settings-{key}-path"))
                    .tooltip(path.display().to_string())
                    .selectable()
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                ui::button(
                    cx,
                    &format!("settings-{key}-show"),
                    os::current_os_capabilities().file_manager_label,
                    Kind::Quiet,
                )
                .icon(Builtin::Folder)
                .on_press(move |_: &mut App, a: &mut Act| a.reveal_in_file_manager(path.clone()))
                .build(cx),
            ),
    )
}

/// Puts the preferences back at their defaults: appearance, layout, rendering, keyboard,
/// start-up, the terminal's shell and scrollback, and the agent's run limits. The proxy, scope,
/// providers, credentials and rules are engagement settings and stay.
pub(super) fn reset_preferences(app: &mut App, act: &mut Act) {
    let groups: Vec<&str> = settings::SETTING_GROUPS
        .iter()
        .map(|g| g.id)
        .filter(|id| *id != settings::layout::PRESETS_GROUP)
        .collect();
    if let Err(e) = app.settings.reset(&groups) {
        app.toast(Tone::Danger, format!("Preferences not reset: {e}"));
        return;
    }
    app.take_settings(act, true);
    app.shell.pending_prefix = None;
    app.scope.agent_page.limits = Some(RunLimits::default());
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || RunLimits::default().save(&host.store, now_ms()))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(()) => app.toast(Tone::Success, "Preferences are back at their defaults."),
            Err(e) => app.toast(Tone::Danger, format!("Preferences not reset: {e}")),
        },
    );
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let mut folders = Vec::new();
    if let Some(host) = &app.host {
        folders.push(folder_row(
            app,
            cx,
            "workspace-folder",
            "Workspace folder",
            "The open workspace: its database, evidence and exports.",
            host.folder.clone(),
        ));
        folders.push(folder_row(
            app,
            cx,
            "data-folder",
            "Penta data folder",
            "Agent settings and the hooks Penta installs for your shell.",
            crate::panes::agent::settings::config_dir(host),
        ));
    }
    let mut groups = vec![
        Group::new(
            "Local REST API",
            vec![workspace_page::rest_api_row(app, cx)],
        ),
        Group::new("Storage", vec![workspace_page::storage_row(app, cx)]),
    ];
    if !folders.is_empty() {
        groups.push(Group::new("Folders", folders));
    }
    groups.push(
        Group::new(
            "Reset",
            vec![Row::auto(
                cx,
                size,
                "settings-row-reset-all",
                "Reset preferences",
                "Appearance, start-up, the terminal and the agent's run limits go back to their defaults.",
                ui::button(cx, "settings-reset-all", "Reset preferences", Kind::Quiet)
                    .on_press(reset_preferences)
                    .build(cx),
            )],
        )
        .notes(["The proxy, scope, providers, credentials and rules are kept."]),
    );
    groups
}
