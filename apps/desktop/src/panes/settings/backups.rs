//! Settings › Advanced: whether, how often and how many backups of the database are made.

use domain::{BackupSettings, back_up, workspace_database};
use weft::kit::Tone;
use weft::{Builtin, Cx, col};

use crate::App;
use settings_ui::page::{Row, controls};
use ui::{self, Kind, Size, Tokens};

/// Minutes between backups, as offered.
const EVERY: [(u32, &str); 4] = [
    (15, "settings.backups.m15"),
    (60, "settings.backups.h1"),
    (360, "settings.backups.h6"),
    (1440, "settings.backups.h24"),
];
const KEEP: [(u32, &str); 3] = [(3, "3"), (5, "5"), (10, "10")];

pub(super) fn load(app: &mut App) {
    if app.scope.workspace_page.backup.is_some() {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    match host.store.backup_settings() {
        Ok(settings) => app.scope.workspace_page.backup = Some(settings),
        Err(e) => app.toast(Tone::Danger, e.to_string()),
    }
}

fn save(app: &mut App, change: impl FnOnce(&mut BackupSettings)) {
    let Some(host) = app.host.clone() else { return };
    let Some(mut next) = app.scope.workspace_page.backup else {
        return;
    };
    change(&mut next);
    app.scope.workspace_page.backup = Some(next);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || host.store.set_backup_settings(next))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        },
        |app, _, result| match result {
            Ok(()) => app.toast(Tone::Success, app.text("settings.backups.saved")),
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

fn now(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    // Settings not read: prune nothing, rather than below the person's own count.
    let keep = app.scope.workspace_page.backup.map_or(u32::MAX, |s| s.keep);
    let db = workspace_database(&host.workspace_dir);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let outcome = back_up(&db, keep);
                host.store.note_backup(outcome.as_ref().err());
                outcome
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
        },
        |app, _, result| match result {
            Ok(backup) => {
                let path = backup.path.display().to_string();
                let words = app.format("settings.backups.done", &[("path", &path)]);
                app.toast(Tone::Success, words);
            }
            Err(why) => {
                let words = app.format("settings.backups.failed", &[("why", &why)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

pub(super) fn row(app: &App, cx: &Cx, size: Size) -> Row<App> {
    let shown = app.scope.workspace_page.backup;
    let settings = shown.unwrap_or_default();
    let fold = |key: &'static str| app.shell.overflow.as_deref() == Some(key);
    let every = ui::segmented(
        "settings-backup-every",
        cx.text("settings.backups.every"),
        EVERY.iter().map(|(_, l)| cx.text(l)),
    )
    .selected(
        EVERY
            .iter()
            .position(|(m, _)| *m == settings.interval_minutes),
    )
    .fold(size, fold("settings-backup-every"), |app: &mut App, o| {
        app.shell.overflow = o.then(|| "settings-backup-every".to_string());
    })
    .on_select(|app: &mut App, _, i| {
        if let Some(&(minutes, _)) = EVERY.get(i) {
            save(app, |s| s.interval_minutes = minutes);
        }
    })
    .build(cx);
    let keep = ui::segmented(
        "settings-backup-keep",
        cx.text("settings.backups.keep"),
        KEEP.iter().map(|(_, l)| *l),
    )
    .selected(KEEP.iter().position(|(n, _)| *n == settings.keep))
    .fold(size, fold("settings-backup-keep"), |app: &mut App, o| {
        app.shell.overflow = o.then(|| "settings-backup-keep".to_string());
    })
    .on_select(|app: &mut App, _, i| {
        if let Some(&(count, _)) = KEEP.get(i) {
            save(app, |s| s.keep = count);
        }
    })
    .build(cx);
    let body = col()
        .w_full()
        .gap(Tokens::of(cx.theme()).gap)
        .child(
            controls(cx).child(
                ui::switch("settings-backup-on", cx.text("settings.backups.on"))
                    .on(settings.enabled)
                    .disabled(shown.is_none())
                    .on_change(|app: &mut App, _, on| save(app, |s| s.enabled = on))
                    .build(cx),
            ),
        )
        .child(
            controls(cx).child(every).child(keep).child(
                ui::button(
                    cx,
                    "settings-backup-now",
                    cx.text("settings.backups.now"),
                    Kind::Quiet,
                )
                .icon(Builtin::Download)
                .on_press(|app: &mut App, _| now(app))
                .build(cx),
            ),
        );
    Row::stacked(
        cx,
        "settings-row-backups",
        cx.text("settings.backups.title"),
        cx.text("settings.backups.help"),
        body,
    )
}
