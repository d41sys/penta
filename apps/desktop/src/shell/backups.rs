//! The periodic backup of the open workspace: a toast when one cannot be made.

use std::time::Duration;

use domain::{BackupOutcome, back_up_if_due, workspace_database};
use ui::text;
use weft::kit::Tone;
use weft::{Cx, El, Proxy, row};

use crate::App;
use crate::host::Host;

/// How often the store is asked whether a deletion removed backups.
const EVERY: Duration = Duration::from_secs(1);
/// Ticks of [`EVERY`] between asking whether a backup is due.
const DUE_TICKS: u32 = 60;

/// Watches the workspace of `epoch`; ends with the host's runtime.
pub(super) fn watch(host: &Host, ui: &Proxy<App>, epoch: u64) {
    let store = host.store.clone();
    let db = workspace_database(&host.workspace_dir);
    let ui = ui.clone();
    host.runtime().spawn(async move {
        let mut told = false;
        let mut ticks = 0;
        let mut tick = tokio::time::interval(EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Some(purged) = store.take_purge_notice() {
                ui.send(move |app: &mut App, _| {
                    if app.workspace_epoch != epoch {
                        return;
                    }
                    let (tone, words) = match &purged.trouble {
                        None => (
                            Tone::Neutral,
                            app.format("settings.backups.purged", &[("n", &purged.removed)]),
                        ),
                        Some(why) => (
                            Tone::Danger,
                            app.format(
                                "settings.backups.purged_kept",
                                &[("n", &purged.kept), ("why", why)],
                            ),
                        ),
                    };
                    app.toast(tone, words);
                });
            }
            ticks += 1;
            if (ticks - 1) % DUE_TICKS != 0 {
                continue;
            }
            let (store, db) = (store.clone(), db.clone());
            let outcome = tokio::task::spawn_blocking(move || {
                let outcome = back_up_if_due(&db, store.backup_settings()?);
                match &outcome {
                    Ok(BackupOutcome::Written(_)) => store.note_backup(None),
                    Err(why) => store.note_backup(Some(why)),
                    Ok(_) => {}
                }
                outcome
            })
            .await;
            let trouble = match outcome {
                Ok(Ok(BackupOutcome::NoSpace { free, need })) => Some(Ok((free, need))),
                Ok(Err(e)) => Some(Err(e.to_string())),
                _ => None,
            };
            let Some(trouble) = trouble else {
                told = false;
                continue;
            };
            // Once, until a backup works again.
            if std::mem::replace(&mut told, true) {
                continue;
            }
            ui.send(move |app: &mut App, _| {
                if app.workspace_epoch != epoch {
                    return;
                }
                let words = match trouble {
                    Ok((free, need)) => app.format(
                        "settings.backups.no_space",
                        &[("free", &(free >> 20)), ("need", &(need >> 20))],
                    ),
                    Err(why) => app.format("settings.backups.failed", &[("why", &why)]),
                };
                app.toast(Tone::Warning, words);
            });
        }
    });
}

/// Whether the database was found damaged: said in the status bar even when it is switched off.
pub(super) fn has_news(app: &App) -> bool {
    app.host
        .as_ref()
        .is_some_and(|h| h.store.database_damage().is_some())
}

/// The status bar's words while the database is damaged.
pub(super) fn item(app: &App, cx: &Cx) -> Option<El<App>> {
    let why = app.host.as_ref()?.store.database_damage()?;
    let ink = cx.theme().colors.danger;
    Some(
        row().key("shell-footer-damage").shrink(0.0).child(
            text::caption(cx.theme(), cx.text("shell.backups.damaged"))
                .color(ink)
                .tooltip(why),
        ),
    )
}
