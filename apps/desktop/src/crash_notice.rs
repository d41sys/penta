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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use weft::{Cx, El, col};

    use crate::App;
    use crate::testing::{node, window};

    fn view(app: &App, cx: &Cx) -> El<App> {
        super::dialog(app, cx)
            .into_iter()
            .fold(col().size(800.0, 600.0), |root, e| root.child(e))
    }

    #[test]
    fn a_crash_is_told_with_a_way_to_the_report_until_it_is_closed() {
        let (_dir, mut rt) = window(view, (800.0, 600.0), true, ui::Parts::Lines);
        assert!(node(&mut rt, "crash-notice-primary").is_none());
        rt.update(|app, _| app.crash_report = Some("/tmp/crash-1.txt".into()));
        rt.advance(0.5);
        assert!(node(&mut rt, "crash-notice-primary").is_some());
        assert!(rt.press_key("crash-notice-dismiss"));
        rt.advance(0.5);
        assert!(node(&mut rt, "crash-notice-primary").is_none());
    }
}
