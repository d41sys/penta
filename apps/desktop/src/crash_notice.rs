//! Says once, at the start after a crash, that a report was saved, and offers to show it.

use weft::{Act, Cx, El};

use crate::App;

/// Takes the report of an earlier crash, if no start has told of it yet.
pub fn check(app: &mut App) {
    app.crash_report =
        ::host::diag::dir().and_then(|dir| ::host::diag::take_unseen_report(dir, "desktop"));
}

pub fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some(path) = app.crash_report.clone() else {
        return Vec::new();
    };
    ui::dialog("crash-notice", cx.text("crash.title"))
        .field(ui::text::body(cx.theme(), cx.text("crash.body")))
        .primary(cx.text("crash.show"), move |app: &mut App, a: &mut Act| {
            a.reveal_in_file_manager(path.clone());
            app.crash_report = None;
        })
        .on_dismiss(|app: &mut App, _| app.crash_report = None)
        .build(cx)
}
