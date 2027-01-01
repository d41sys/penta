//! The Advanced section: the local REST API, storage upkeep, where Penta keeps its files, and
//! putting the preferences back.

use std::path::PathBuf;

use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, row};

use super::{backups, workspace_page};
use crate::App;
use crate::host::now_ms;
use crate::panes::agent::limits::RunLimits;
use crate::shell::footer::shown_path;
use settings_ui::page::{Group, Row};
use ui::{self, Kind, Size, Tokens, text};

pub(super) fn load(app: &mut App) {
    workspace_page::load(app);
    workspace_page::load_usage(app);
    backups::load(app);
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
                    &crate::i18n::file_manager_label(),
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
        app.toast(
            Tone::Danger,
            app.format("settings.advanced.preferences_not_reset", &[("e", &e)]),
        );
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
            Ok(()) => app.toast(
                Tone::Success,
                app.text("settings.advanced.preferences_are_back_at_their"),
            ),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.advanced.preferences_not_reset", &[("e", &e)]),
            ),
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
            cx.text("settings.advanced.workspace_folder"),
            cx.text("settings.advanced.open_workspace_its_database_evidence"),
            host.folder.clone(),
        ));
        folders.extend(crate::panes::agent::settings::config_dir(host).map(|dir| {
            folder_row(
                app,
                cx,
                "data-folder",
                cx.text("settings.advanced.penta_data_folder"),
                cx.text("settings.advanced.agent_settings_and_hooks_penta"),
                dir,
            )
        }));
    }
    let mut groups = vec![
        Group::new(
            cx.text("settings.advanced.local_rest_api"),
            vec![workspace_page::rest_api_row(app, cx)],
        ),
        Group::new(
            cx.text("settings.advanced.storage"),
            vec![
                workspace_page::storage_row(app, cx),
                backups::row(app, cx, size),
            ],
        ),
    ];
    if !folders.is_empty() {
        groups.push(Group::new(cx.text("settings.advanced.folders"), folders));
    }
    groups.push(
        Group::new(
            cx.text("settings.advanced.reset"),
            vec![Row::auto(
                cx,
                size,
                "settings-row-reset-all",
                cx.text("settings.advanced.reset_preferences"),
                cx.text("settings.advanced.appearance_start_up_terminal_and"),
                ui::button(
                    cx,
                    "settings-reset-all",
                    cx.text("settings.advanced.reset_preferences"),
                    Kind::Quiet,
                )
                .on_press(reset_preferences)
                .build(cx),
            )],
        )
        .notes([cx.text("settings.advanced.proxy_scope_providers_credentials_an")]),
    );
    groups
}
