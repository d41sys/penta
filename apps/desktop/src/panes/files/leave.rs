//! Leaving a file with edits that are not saved: closing it, quitting, closing the window or
//! going to another workspace first asks whether to save them. The leaving waits in
//! [`Leaving`] until the person answers and every save has worked; a save that fails ends it,
//! with the edits still in the editor.

use std::path::PathBuf;

use weft::{Act, Cx, El};

use super::{Doc, drop_doc};
use crate::App;
use crate::panes::Pane;

/// What throws the open files' edits away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Leave {
    /// Close this open file.
    File(String),
    Window,
    Quit,
    Workspace(PathBuf),
    /// Create the workspace typed in the workspace dialog and go to it.
    NewWorkspace,
}

/// A leaving that waits for its answer, or for its saves.
pub(super) struct Leaving {
    to: Leave,
    /// The person already agreed to stop the running plugin jobs.
    stop_jobs: bool,
    saving: bool,
}

/// The open files that lose edits by `to`, but for edits given up with "Don't save". A file
/// being saved counts until its save worked.
fn at_risk<'a>(app: &'a App, to: &'a Leave) -> impl Iterator<Item = (usize, &'a Doc)> {
    app.files
        .docs
        .iter()
        .enumerate()
        .filter(move |(_, d)| match to {
            Leave::File(path) => d.path == *path,
            _ => true,
        })
        .filter(|(_, d)| (d.dirty || d.saving) && !d.given_up)
}

/// A new leaving starts: what was given up for an earlier one, that did not happen, is asked
/// about again.
pub(crate) fn forget_answers(app: &mut App) {
    for doc in &mut app.files.docs {
        doc.given_up = false;
    }
}

/// Whether `to` loses no edits. When it does, the person is asked, and [`App::leave`] goes on
/// with `to` and `stop_jobs` once they answered.
pub(crate) fn may_leave(app: &mut App, act: &mut Act, to: &Leave, stop_jobs: bool) -> bool {
    if at_risk(app, to).next().is_none() {
        return true;
    }
    if *to == Leave::Quit {
        // Quit can come from the Dock, with the window minimised or behind others.
        act.show_main_window();
    }
    if app.files.leaving.as_ref().is_none_or(|l| !l.saving) {
        app.files.leaving = Some(Leaving {
            to: to.clone(),
            stop_jobs,
            saving: false,
        });
    }
    false
}

/// The save of the open file at `at` ended.
pub(super) fn save_ended(app: &mut App, act: &mut Act, at: usize, worked: bool) {
    let Some(leaving) = &app.files.leaving else {
        return;
    };
    let saving = leaving.saving;
    let left: Vec<usize> = at_risk(app, &leaving.to).map(|(i, _)| i).collect();
    if left.is_empty() {
        go(app, act);
    } else if saving {
        if !worked && left.contains(&at) {
            app.files.leaving = None;
            app.files.active = at;
            app.open_pane(act, Pane::File);
        } else {
            save_all(app);
        }
    }
}

fn save_all(app: &mut App) {
    let Some(leaving) = &mut app.files.leaving else {
        return;
    };
    leaving.saving = true;
    let to = leaving.to.clone();
    let waiting: Vec<usize> = at_risk(app, &to)
        .filter(|(_, d)| !d.saving)
        .map(|(i, _)| i)
        .collect();
    for at in waiting {
        super::write(app, at, true);
    }
}

fn go(app: &mut App, act: &mut Act) {
    if let Some(leaving) = app.files.leaving.take() {
        app.leave(act, leaving.to, leaving.stop_jobs);
    }
}

fn dont_save(app: &mut App, act: &mut Act) {
    let Some(leaving) = &app.files.leaving else {
        return;
    };
    let given_up: Vec<usize> = at_risk(app, &leaving.to).map(|(i, _)| i).collect();
    for at in given_up {
        app.files.docs[at].given_up = true;
    }
    go(app, act);
}

/// Whether the question is open, over everything else in the window.
pub(crate) fn is_asking(app: &App) -> bool {
    app.files.leaving.is_some()
}

/// Close the open file `path`, whatever its edits.
pub(crate) fn close(app: &mut App, path: &str) {
    if let Some(at) = app.files.doc_at(path) {
        drop_doc(app, at);
    }
}

/// The question, while a leaving waits.
pub(crate) fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some(leaving) = &app.files.leaving else {
        return Vec::new();
    };
    let docs: Vec<&Doc> = at_risk(app, &leaving.to).map(|(_, d)| d).collect();
    let (title, detail) = match docs[..] {
        [doc] => (
            cx.format("files.unsaved_one", &[("name", &doc.name())]),
            cx.text("files.unsaved_one_detail").to_string(),
        ),
        _ => {
            let names: Vec<&str> = docs.iter().map(|d| d.path.as_str()).collect();
            (
                cx.format("files.unsaved_many", &[("count", &docs.len())]),
                cx.format("files.unsaved_many_detail", &[("names", &names.join(", "))]),
            )
        }
    };
    ui::dialog("files-unsaved", title)
        .field(ui::text::body(cx.theme(), detail))
        .secondary(cx.text("files.dont_save"), dont_save)
        .primary(cx.text("ui.save"), |s: &mut App, _| save_all(s))
        .primary_enabled(!leaving.saving)
        .focus_primary()
        .on_dismiss(|s: &mut App, _| s.files.leaving = None)
        .build(cx)
}
