//! Telling the person that traffic is not being written down: a toast when it starts and when
//! it ends, and words in the status bar for as long as anything is missing.

use std::time::Duration;

use domain::{RecordingNotice, RecordingWatch, WorkspaceStore};
use ui::{Tokens, text};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, Proxy, icon, row};

use crate::App;
use crate::host::Host;

/// How often the store is asked.
const EVERY: Duration = Duration::from_secs(1);

fn failing_or_lost(store: &WorkspaceStore) -> bool {
    let status = store.recording_status();
    status.fault.is_some() || status.lost + status.lost_bodies + status.refused > 0
}

/// Whether the status bar has something it must show even when it is switched off.
pub(super) fn has_news(app: &App) -> bool {
    app.host.as_ref().is_some_and(|h| failing_or_lost(&h.store))
}

/// Watches `host`'s store for the window of workspace `epoch`; ends with the host's runtime.
pub(super) fn watch(host: &Host, ui: &Proxy<App>, epoch: u64) {
    let store = host.store.clone();
    let ui = ui.clone();
    host.runtime().spawn(async move {
        let mut watch = RecordingWatch::default();
        let mut shown = domain::RecordingStatus::default();
        let mut tick = tokio::time::interval(EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let status = store.recording_status();
            let notices = watch.observe(&status, store.low_disk_space());
            if notices.is_empty() && status == shown {
                continue;
            }
            shown.clone_from(&status);
            ui.send(move |app: &mut App, _| {
                if app.workspace_epoch != epoch {
                    return;
                }
                for notice in notices {
                    tell(app, notice);
                }
            });
        }
    });
}

fn tell(app: &mut App, notice: RecordingNotice) {
    let (tone, words) = match notice {
        RecordingNotice::Failing(why) => (
            Tone::Danger,
            app.format("shell.recording.failing", &[("why", &why)]),
        ),
        RecordingNotice::Resumed => {
            let status = app
                .host
                .as_ref()
                .map(|h| h.store.recording_status())
                .unwrap_or_default();
            (
                Tone::Success,
                app.format(
                    "shell.recording.resumed",
                    &[
                        ("lost", &(status.lost + status.lost_bodies)),
                        ("refused", &status.refused),
                    ],
                ),
            )
        }
        RecordingNotice::LowSpace(free) => (
            Tone::Warning,
            app.format("shell.recording.low_space", &[("free", &(free >> 20))]),
        ),
    };
    app.toast(tone, words);
}

/// The status bar's words, while recording fails or has lost something.
pub(super) fn item(app: &App, cx: &Cx) -> Option<El<App>> {
    let status = app.host.as_ref()?.store.recording_status();
    let missing = status.lost + status.lost_bodies;
    if status.fault.is_none() && missing + status.refused == 0 {
        return None;
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (ink, words) = match &status.fault {
        Some(_) => (
            t.colors.danger,
            cx.format("shell.recording.not_recording", &[("n", &missing)]),
        ),
        None => (
            t.colors.warning,
            cx.format("shell.recording.missing", &[("n", &missing)]),
        ),
    };
    let detail = cx.format(
        "shell.recording.detail",
        &[
            ("lost", &status.lost),
            ("bodies", &status.lost_bodies),
            ("refused", &status.refused),
        ],
    );
    let detail = match status.fault {
        Some(why) => format!("{detail} {why}"),
        None => detail,
    };
    Some(
        row()
            .key("shell-footer-recording")
            .shrink(0.0)
            .gap(ui::space::XS)
            .align(Align::Center)
            .child(
                icon(Builtin::CircleX)
                    .size(tk.text.caption.line)
                    .color(ink)
                    .el(),
            )
            .child(text::caption(t, words).color(ink).tooltip(detail)),
    )
}
