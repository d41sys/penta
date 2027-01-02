#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use weft::Act;

use super::*;
use crate::panes::notes::{read_confined_workspace_file, write_confined_workspace_file};

fn workspace(dir: &Path, name: &str) -> PathBuf {
    let folder = dir.join(name);
    domain::init_workspace(&folder.join(".penta/workspace"), name, &[]).unwrap();
    folder
}

/// The app over `folder` with its notes read (what the pane does when it opens).
fn open(folder: &Path) -> App {
    let mut app = App::new(folder, true);
    let ws = app.host.as_ref().unwrap().workspace_dir.clone();
    app.note.apply(store::load_all(&ws));
    app
}

/// How many notes are attached to `attach`.
fn attached(app: &App, attach: &Attach) -> usize {
    app.note
        .index()
        .iter()
        .filter(|m| m.attach.as_ref() == Some(attach))
        .count()
}

fn dir_of(app: &App) -> PathBuf {
    app.host.as_ref().unwrap().workspace_dir.clone()
}

/// A note typed into is written when its tab closes, and read back after the workspace was
/// left and opened again; another workspace has none of it.
#[test]
fn a_note_is_saved_on_leaving_and_read_back_when_the_workspace_is_opened_again() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (workspace(tmp.path(), "a"), workspace(tmp.path(), "b"));
    let mut app = open(&a);
    // Inside its pause: nothing has been written yet.
    app.note.writer.pause = Some(std::time::Duration::from_secs(3600));
    new_note(&mut app, &mut Act::default());
    writer::edit(&mut app, "# Findings\n\nIDOR on /invoices".to_string());
    let note_path = app.note.path();
    let ws = dir_of(&app);
    assert_eq!(read_confined_workspace_file(&ws, &note_path).unwrap(), None);

    flush_pending(&mut app);
    assert_eq!(
        read_confined_workspace_file(&ws, &note_path)
            .unwrap()
            .as_deref(),
        Some("# Findings\n\nIDOR on /invoices")
    );
    // Workspace switch: the pane's state is reset, the other workspace is opened, then this.
    app.note = State::default();
    let other = open(&b);
    assert_eq!(other.note.index().len(), 0, "b has no notes of a");
    let again = open(&a);
    assert_eq!(again.note.index().len(), 1);
    assert_eq!(
        again.note.text_of(&note_path),
        Some("# Findings\n\nIDOR on /invoices")
    );
    assert_eq!(again.note.index()[0].title, "Untitled note");
}

/// The engagement notes that lived in `notes.md` are the workspace note, whole.
#[test]
fn the_engagement_notes_are_the_workspace_note() {
    let tmp = tempfile::tempdir().unwrap();
    let a = workspace(tmp.path(), "a");
    let ws = a.join(".penta/workspace");
    let old = "# Engagement Notes\n\n- scope: api.example.test\n";
    write_confined_workspace_file(&ws, "notes.md", old).unwrap();
    let app = open(&a);
    assert_eq!(app.note.shown_text(), old);
    assert_eq!(app.note.titles(), ["Workspace note"]);
}

/// A note attached to a request is the one that opens from that request; asking again finds
/// it instead of making another, and the attachment survives a reopen.
#[test]
fn a_note_attached_to_a_request_opens_from_that_request() {
    let tmp = tempfile::tempdir().unwrap();
    let a = workspace(tmp.path(), "a");
    let mut app = open(&a);
    let act = &mut Act::default();
    open_for(&mut app, act, Attach::Request(7));
    writer::edit(&mut app, "token reused".to_string());
    open_workspace_note(&mut app, act);
    assert_eq!(app.note.active, 0, "the workspace note is shown");
    assert_eq!(attached(&app, &Attach::Request(7)), 1);

    open_for(&mut app, act, Attach::Request(7));
    assert_eq!(app.note.active, 1);
    assert_eq!(app.note.shown_text(), "token reused");
    assert_eq!(app.note.index().len(), 1, "no second note was made");

    flush_pending(&mut app);
    let again = open(&a);
    assert_eq!(again.note.index()[0].attach, Some(Attach::Request(7)));
    assert_eq!(attached(&again, &Attach::Request(7)), 1);
    assert_eq!(attached(&again, &Attach::Request(8)), 0);
}

/// A note asked for before the pane was ever opened joins the notes on disk.
#[test]
fn a_note_made_before_the_notes_were_read_leaves_the_others_listed() {
    let tmp = tempfile::tempdir().unwrap();
    let a = workspace(tmp.path(), "a");
    let ws = a.join(".penta/workspace");
    let listed = Meta {
        id: "n1".to_string(),
        title: "Note on request #7".to_string(),
        attach: Some(Attach::Request(7)),
    };
    store::save_index(&ws, &[listed]).unwrap();

    let mut rt = weft::Runtime::new(App::new(&a, true), crate::view, (1280.0, 800.0), 1.0, false);
    crate::setup(&mut rt, true);
    rt.update(|app, act| {
        assert!(!app.note.loaded(), "nothing has read the notes yet");
        new_note(app, act);
        open_for(app, act, Attach::Request(7));
    });
    for _ in 0..20 {
        rt.run_proxied();
        rt.frame();
    }
    let titles = |index: &[Meta]| index.iter().map(|m| m.title.clone()).collect::<Vec<_>>();
    let expected = ["Note on request #7", "Untitled note"];
    assert_eq!(titles(rt.state().note.index()), expected);
    assert_eq!(titles(&store::load_all(&ws).unwrap().index), expected);
}

/// With a list that cannot be read no note is made, and the list stays as it is.
#[test]
fn no_note_is_made_while_the_list_cannot_be_read() {
    let tmp = tempfile::tempdir().unwrap();
    let a = workspace(tmp.path(), "a");
    let ws = a.join(".penta/workspace");
    write_confined_workspace_file(&ws, "notes/index.json", "[{ half").unwrap();
    let mut app = open(&a);
    new_note(&mut app, &mut Act::default());
    open_for(&mut app, &mut Act::default(), Attach::Request(7));
    assert!(app.note.index().is_empty());
    assert_eq!(
        read_confined_workspace_file(&ws, "notes/index.json")
            .unwrap()
            .as_deref(),
        Some("[{ half")
    );
}

/// A write that lands after a newer one never replaces it.
#[test]
fn a_late_write_cannot_replace_a_newer_one() {
    let tmp = tempfile::tempdir().unwrap();
    let gate = Arc::new(Mutex::new(std::collections::HashMap::new()));
    assert!(writer::write_ordered(&gate, tmp.path(), "n.md", "newer", 2).unwrap());
    assert!(!writer::write_ordered(&gate, tmp.path(), "n.md", "older", 1).unwrap());
    assert_eq!(
        read_confined_workspace_file(tmp.path(), "n.md")
            .unwrap()
            .as_deref(),
        Some("newer")
    );
}
