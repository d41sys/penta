//! Import a HAR 1.2 file or a Burp Suite XML export into History: chosen in the system's file
//! panel, read off the UI thread, and whatever was not imported is listed.

use std::path::PathBuf;

use domain::{
    Actor, EventKind, ImportLimits, ImportReport, import_burp_items, import_traffic_har,
    is_xml_file, open_import_file,
};
use weft::kit::Tone;
use weft::{Act, Cx, El};

use super::{Log, reload};
use crate::App;
use crate::host::Host;
use ui;

/// Problems the dialog lists; the rest are counted.
const SHOWN: usize = 8;

/// An import with something to read: the file, and the report or why it ended.
pub(super) struct Imported {
    name: String,
    outcome: Result<ImportReport, String>,
}

fn tag(log: Log) -> &'static str {
    match log {
        Log::History => "history-import-history",
        Log::Logger => "history-import-logger",
    }
}

pub(super) fn choose(app: &App, act: &mut Act, log: Log) {
    act.open_panel(
        tag(log),
        weft::OpenOptions::new().title(app.text("history.import.title")),
    );
}

/// The file the open panel chose is imported; no file (cancelled) changes nothing.
pub fn on_file_choice(app: &mut App, _act: &mut Act, choice: &weft::FileChoice) {
    let Some(log) = Log::ALL.into_iter().find(|&l| choice.tag == tag(l)) else {
        return;
    };
    if let Some(path) = choice.paths.first() {
        start(app, log, path.clone());
    }
}

fn start(app: &mut App, log: Log, path: PathBuf) {
    let Some(host) = app.host.clone() else { return };
    if log.of(app).importing {
        return;
    }
    let name = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    log.of_mut(app).importing = true;
    app.toast(
        Tone::Neutral,
        app.format("history.import.running", &[("name", &name)]),
    );
    app.spawn(host.import_traffic(path), move |app, _, outcome| {
        log.of_mut(app).importing = false;
        match &outcome {
            Ok(report)
                if !report.is_partial()
                    && report.bodies_not_stored == 0
                    && report.notes.is_empty() =>
            {
                let mut words = app.plural(
                    "history.import.done",
                    report.imported as f64,
                    &[("count", &report.imported), ("name", &name)],
                );
                if report.duplicates > 0 {
                    words.push(' ');
                    words.push_str(
                        &app.format("history.import.already", &[("count", &report.duplicates)]),
                    );
                }
                app.toast(Tone::Success, words);
            }
            _ => log.of_mut(app).import_report = Some(Imported { name, outcome }),
        }
        // A failed import may still have stored entries before it ended.
        for log in Log::ALL {
            reload(app, log);
        }
    });
}

pub(super) fn report_dialog(app: &App, cx: &Cx, log: Log) -> Vec<El<App>> {
    let t = cx.theme();
    let Some(done) = &log.of(app).import_report else {
        return Vec::new();
    };
    let (title, lines) = match &done.outcome {
        Err(e) => (cx.text("history.import.failed"), vec![e.clone()]),
        Ok(report) => {
            let mut lines = vec![format!("{report}.")];
            lines.extend(
                report
                    .notes
                    .iter()
                    .map(|note| cx.format("history.import.note", &[("note", note)])),
            );
            lines.extend(report.problems.iter().take(SHOWN).map(|p| {
                cx.format(
                    "history.import.entry",
                    &[("entry", &p.entry), ("reason", &p.reason)],
                )
            }));
            let listed = report.problems.len().min(SHOWN);
            let more = (report.failed + report.bodies_not_stored).saturating_sub(listed);
            if more > 0 {
                lines.push(cx.format("history.import.more", &[("count", &more)]));
            }
            let title = cx.text(if report.is_partial() || report.bodies_not_stored > 0 {
                "history.import.problems"
            } else {
                "history.import.finished"
            });
            (title, lines)
        }
    };
    let mut dialog = ui::dialog(log.key("import-report"), title)
        .width(520.0)
        .field(ui::text::body(t, done.name.clone()).w_full());
    for (i, line) in lines.into_iter().enumerate() {
        dialog = dialog.field(
            ui::text::body(t, line)
                .key(log.key(&format!("import-line-{i}")))
                .w_full(),
        );
    }
    dialog
        .close_only(cx.text("ui.close"))
        .on_dismiss(move |s: &mut App, _| log.of_mut(s).import_report = None)
        .build(cx)
}

impl Host {
    /// Import the HAR or Burp XML file at `path`, told apart by its first character.
    pub fn import_traffic(
        &self,
        path: PathBuf,
    ) -> impl Future<Output = Result<ImportReport, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        async move {
            let result = tokio::task::spawn_blocking(move || {
                let limits = ImportLimits::default();
                let xml = is_xml_file(&path, &limits).map_err(|e| e.to_string())?;
                let file = open_import_file(&path, &limits).map_err(|e| e.to_string())?;
                if xml {
                    import_burp_items(file, &store, &blobs, &limits)
                } else {
                    import_traffic_har(file, &store, &blobs, &limits)
                }
                .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?;
            bus.publish(Actor::Operator, EventKind::AssetUpdated, "Imported traffic");
            result
        }
    }
}

#[cfg(test)]
mod tests;
