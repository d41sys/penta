//! The notes of the shown item: a Markdown area that saves itself. An edit books a write after a
//! pause; leaving the item, the collection or the pane's data for another item books it at once.
//! Writes go through the store one at a time, the latest text of each item, so a slow write
//! cannot land after a newer one. The drafts live in the app, not in the view: closing the tab
//! mid-edit loses nothing.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use domain::store::OrganizerItem;
use weft::kit::Tone;
use weft::{Align, Cx, El, col, el, row};

use super::State;
use crate::App;
use ui::{self, Tokens, space};

/// The pause after the last keystroke before the note is written.
const SETTLE: Duration = Duration::from_millis(600);
/// The note area's height: about four lines.
const AREA_H: f32 = 104.0;

#[derive(Default)]
pub(super) struct Notes {
    /// The note area is shown under the item.
    pub(super) open: bool,
    /// What the area holds: the shown item's note.
    pub(super) draft: String,
    /// Texts waiting for their write, by item: the latest of each.
    pending: BTreeMap<i64, String>,
    /// The write on its way.
    inflight: Option<(i64, String)>,
    /// Bumped by each edit; a pause that ends under a newer edit does nothing.
    rev: u64,
    /// The last write of the shown item failed.
    failed: bool,
    /// The pause before a write, when it is not [`SETTLE`] (tests make it long, a headless run
    /// has none to give).
    pub(super) pause: Option<Duration>,
    /// The number of the last write started: a write of an older number than one already
    /// stored for its item is dropped, so no write can land after a newer one.
    seq: u64,
    /// The newest number stored, by item, behind the lock the writes run under.
    gate: Arc<Mutex<HashMap<i64, u64>>>,
}

impl Notes {
    /// The text of `id` that is waiting for or in its write, when there is one.
    fn held(&self, id: i64) -> Option<&str> {
        self.pending.get(&id).map(String::as_str).or_else(|| {
            self.inflight
                .as_ref()
                .filter(|(i, _)| *i == id)
                .map(|(_, text)| text.as_str())
        })
    }
}

/// The shown item and its note, when the area holds edits the store does not have yet.
fn unsaved(o: &State) -> Option<(i64, String)> {
    let d = o.detail.as_ref()?;
    (d.item.notes != o.notes.draft).then(|| (d.item.id, o.notes.draft.clone()))
}

/// `item` is about to be shown. Unsaved edits of the item shown now are kept for their write
/// (never dropped, never given to `item`); the area takes `item`'s note, unless `item` is the one
/// shown and the area holds edits to it.
pub(super) fn show(o: &mut State, item: &OrganizerItem) {
    let unsaved = unsaved(o);
    let same = o.detail.as_ref().is_some_and(|d| d.item.id == item.id);
    match unsaved {
        Some(_) if same => return,
        Some((id, text)) => {
            o.notes.pending.insert(id, text);
        }
        None => {}
    }
    o.notes.failed = false;
    o.notes.draft = o
        .notes
        .held(item.id)
        .map_or_else(|| item.notes.clone(), str::to_string);
}

/// The area was typed in.
fn edit(app: &mut App, text: String) {
    let shown = app.organizer.detail.as_ref().map(|d| d.item.id);
    let n = &mut app.organizer.notes;
    // The store ends on what the area holds: a write waiting for the item takes the new text
    // (even when it is the stored one again), and one on its way is followed by it.
    if let Some(id) = shown
        && (n.pending.contains_key(&id)
            || n.inflight
                .as_ref()
                .is_some_and(|(i, t)| *i == id && *t != text))
    {
        n.pending.insert(id, text.clone());
    }
    n.draft = text;
    n.failed = false;
    n.rev += 1;
    let rev = n.rev;
    // A headless run waits inline for the pause, once for each key typed: it has no time to give.
    let pause = app.organizer.notes.pause.unwrap_or(if app.headless() {
        Duration::ZERO
    } else {
        SETTLE
    });
    app.spawn(
        // Made inside the runtime: a sleep needs its timer.
        async move { tokio::time::sleep(pause).await },
        move |app, act, ()| {
            if app.organizer.notes.rev == rev {
                flush(app);
            } else {
                act.view_unchanged();
            }
        },
    );
}

/// Books the write of the shown item's unsaved note and starts it when none is on its way.
pub(super) fn flush(app: &mut App) {
    if let Some((id, text)) = unsaved(&app.organizer) {
        app.organizer.notes.pending.insert(id, text);
    }
    pump(app);
}

/// Writes every note edit not yet in the store, now and to the workspace the app holds: the one
/// the edits were typed in. For the moments nothing runs after the handler: a tab closing, the
/// app quitting, a workspace being left (whose pane states are reset right after).
pub(super) fn flush_pending(app: &mut App) {
    if let Some((id, text)) = unsaved(&app.organizer) {
        app.organizer.notes.pending.insert(id, text);
    }
    let Some(host) = app.host.clone() else { return };
    while let Some((id, text)) = app.organizer.notes.pending.pop_first() {
        let n = &mut app.organizer.notes;
        n.seq += 1;
        let write = host.organizer_write_notes(id, text.clone(), n.seq, Arc::clone(&n.gate));
        // A write already on its way has an older number: it is dropped if it lands after this.
        match host.runtime().block_on(write) {
            Ok(_) => stored(&mut app.organizer, id, text),
            Err(e) => {
                let words = app.format("organizer.toast.note_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        }
    }
}

/// Starts the next waiting write, when none is on its way.
pub(super) fn pump(app: &mut App) {
    let n = &mut app.organizer.notes;
    if n.inflight.is_some() {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    let Some((id, text)) = n.pending.pop_first() else {
        return;
    };
    n.inflight = Some((id, text.clone()));
    n.seq += 1;
    let write = host.organizer_write_notes(id, text.clone(), n.seq, Arc::clone(&n.gate));
    app.spawn(write, move |app, _, result| {
        let o = &mut app.organizer;
        o.notes.inflight = None;
        match result {
            Ok(true) => stored(o, id, text),
            Ok(false) => {}
            Err(e) => {
                if o.detail.as_ref().is_some_and(|d| d.item.id == id) {
                    o.notes.failed = true;
                }
                let words = app.format("organizer.toast.note_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        }
        pump(app);
    });
}

/// The store has `text` as the note of `id`: the table's row and the shown item say so too.
fn stored(o: &mut State, id: i64, text: String) {
    if let Some(row) = o.items.iter_mut().find(|i| i.id == id) {
        row.notes.clone_from(&text);
    }
    if let Some(d) = o.detail.as_mut().filter(|d| d.item.id == id) {
        d.item.notes = text;
        o.notes.failed = false;
    }
}

/// The button that shows and hides the note area. A dot after the name says the item has a note.
pub(super) fn toggle(app: &App, cx: &Cx, item: &OrganizerItem) -> El<App> {
    let label = cx.text(if item.notes.is_empty() {
        "organizer.notes.title"
    } else {
        "organizer.notes.dotted"
    });
    ui::chip_toggle(
        cx,
        "organizer-notes-toggle",
        label,
        app.organizer.notes.open,
    )
    .on_change(|app: &mut App, act, on| {
        app.organizer.notes.open = on;
        if on {
            // In a low window the area is under the messages, past the edge of the detail.
            act.scroll_into_view("organizer-notes");
        }
    })
    .build(cx)
}

/// The note area of `item` with its header: the name, what it says about saving and the area.
pub(super) fn area(app: &App, cx: &Cx, item: &OrganizerItem) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let n = &app.organizer.notes;
    let (words, tone) = if n.draft == item.notes {
        (
            if n.draft.is_empty() {
                ""
            } else {
                cx.text("ui.saved")
            },
            Tone::Neutral,
        )
    } else if n.failed {
        (cx.text("organizer.notes.not_saved"), Tone::Danger)
    } else {
        (cx.text("organizer.notes.saving"), Tone::Neutral)
    };
    let head = row()
        .key("organizer-notes-head")
        .w_full()
        .align(Align::Center)
        .gap(tk.gap)
        .child(ui::text::label(t, cx.text("organizer.notes.title")))
        .child(el().grow(1.0))
        .child(
            ui::text::label(t, words)
                .key("organizer-notes-status")
                .color(ui::tool::tone_ink(t, tone))
                .tabular_nums(),
        );
    col()
        .key("organizer-notes")
        .w_full()
        .shrink(0.0)
        .gap(space::XS)
        .pad_xy(tk.inset, tk.block)
        .child(head)
        .child(
            ui::text_area(
                "organizer-notes-input",
                cx.text("organizer.notes.area"),
                n.draft.clone(),
            )
            .placeholder(cx.text("organizer.notes.placeholder"))
            .height(AREA_H)
            .on_change(|app: &mut App, _, v| edit(app, v))
            .build(cx),
        )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use domain::store::ORGANIZER_DEFAULT_COLLECTION_ID;
    use domain::{BlobStore, WorkspaceStore};

    use super::super::{StashInput, apply_detail, load_item_detail, stash_into_store};
    use super::*;

    fn stash(store: &WorkspaceStore, blobs: &BlobStore, url: &str) -> OrganizerItem {
        stash_into_store(
            store,
            blobs,
            StashInput {
                collection_id: ORGANIZER_DEFAULT_COLLECTION_ID,
                tool: "manual".to_string(),
                method: "GET".to_string(),
                url: url.to_string(),
                request_raw: "GET / HTTP/1.1\nHost: a\n\n".to_string(),
                response_raw: None,
                source_traffic_id: None,
            },
        )
        .unwrap()
    }

    fn open(tag: &str) -> (WorkspaceStore, BlobStore, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "penta-weft-organizer-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        (
            WorkspaceStore::open_in_memory().unwrap(),
            BlobStore::open(&dir).unwrap(),
            dir,
        )
    }

    /// What the pump does for the first waiting write, against the store.
    fn write_next(o: &mut State, store: &WorkspaceStore) {
        let (id, text) = o.notes.pending.pop_first().expect("a write is waiting");
        store
            .update_organizer_item(id, None, Some(&text))
            .unwrap()
            .unwrap();
        stored(o, id, text);
    }

    #[test]
    fn switching_item_with_an_edit_pending_writes_it_to_the_item_it_was_typed_in() {
        let (store, blobs, dir) = open("switch");
        let a = stash(&store, &blobs, "https://a.test/");
        let b = stash(&store, &blobs, "https://b.test/");
        store
            .update_organizer_item(b.id, None, Some("b's note"))
            .unwrap();

        let mut o = State::default();
        apply_detail(&mut o, load_item_detail(&store, &blobs, a.id).unwrap());
        o.notes.draft = "line one\nline two\nline three".to_string();

        // The other item is chosen before the pause ended.
        apply_detail(&mut o, load_item_detail(&store, &blobs, b.id).unwrap());
        assert_eq!(o.notes.draft, "b's note", "b shows its own note");
        assert_eq!(o.notes.pending.keys().copied().collect::<Vec<_>>(), [a.id]);

        // Back to a before the write landed: the area shows what was typed, not the old note.
        apply_detail(&mut o, load_item_detail(&store, &blobs, a.id).unwrap());
        assert_eq!(o.notes.draft, "line one\nline two\nline three");
        assert!(!o.notes.pending.contains_key(&b.id), "b was not edited");

        write_next(&mut o, &store);
        let notes = |id| store.organizer_item(id).unwrap().unwrap().notes;
        assert_eq!(notes(a.id), "line one\nline two\nline three");
        assert_eq!(notes(b.id), "b's note");
        let _ = std::fs::remove_dir_all(dir);
    }

    fn workspace(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
        let folder = dir.join(name);
        domain::init_workspace(&folder.join(".penta/workspace"), name, &[]).unwrap();
        folder
    }

    /// The app over `folder` with a note being typed into a fresh item: inside its pause (the
    /// pause is an hour, and nothing runs timers without a window anyway).
    fn typing(folder: &std::path::Path, note: &str) -> (App, i64) {
        let mut app = App::new(folder, true);
        app.organizer.notes.pause = Some(Duration::from_secs(3600));
        let host = app.host.clone().unwrap();
        let item = host
            .runtime()
            .block_on(host.organizer_stash(StashInput {
                collection_id: ORGANIZER_DEFAULT_COLLECTION_ID,
                tool: "manual".to_string(),
                method: "GET".to_string(),
                url: "https://a.test/".to_string(),
                request_raw: "GET / HTTP/1.1\nHost: a\n\n".to_string(),
                response_raw: None,
                source_traffic_id: None,
            }))
            .unwrap();
        let detail = host
            .runtime()
            .block_on(host.organizer_get_item(item.id))
            .unwrap();
        apply_detail(&mut app.organizer, detail);
        edit(&mut app, note.to_string());
        (app, item.id)
    }

    fn stored_note(app: &App, id: i64) -> String {
        let host = app.host.clone().unwrap();
        host.runtime()
            .block_on(host.organizer_get_item(id))
            .unwrap()
            .item
            .notes
    }

    #[test]
    fn a_note_inside_its_pause_is_written_when_the_tab_closes_or_the_app_quits() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = workspace(tmp.path(), "a");
        let (mut app, id) = typing(&folder, "one\ntwo\nthree");
        assert_eq!(
            stored_note(&app, id),
            "",
            "nothing was written by the typing"
        );
        flush_pending(&mut app);
        assert_eq!(stored_note(&app, id), "one\ntwo\nthree");
        // Nothing is left to write twice, and the area says it is saved.
        assert!(app.organizer.notes.pending.is_empty());
        assert_eq!(
            app.organizer.detail.as_ref().unwrap().item.notes,
            "one\ntwo\nthree"
        );

        // Quitting with another edit inside its pause.
        edit(&mut app, "four".to_string());
        app.shutdown_for_exit();
        let again = App::new(&folder, true);
        assert_eq!(stored_note(&again, id), "four");
    }

    #[test]
    fn a_note_inside_its_pause_is_written_to_the_workspace_it_was_typed_in() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (workspace(tmp.path(), "a"), workspace(tmp.path(), "b"));
        let (mut app, id) = typing(&a, "typed in a");
        let other = {
            let app_b = App::new(&b, true);
            let host = app_b.host.clone().unwrap();
            let item = host
                .runtime()
                .block_on(host.organizer_stash(StashInput {
                    collection_id: ORGANIZER_DEFAULT_COLLECTION_ID,
                    tool: "manual".to_string(),
                    method: "GET".to_string(),
                    url: "https://b.test/".to_string(),
                    request_raw: "GET / HTTP/1.1\nHost: b\n\n".to_string(),
                    response_raw: None,
                    source_traffic_id: None,
                }))
                .unwrap();
            assert_eq!(stored_note(&app_b, item.id), "");
            item.id
        };

        app.switch_workspace(&mut weft::Act::default(), b.clone());
        assert_eq!(app.organizer.notes.draft, "", "the pane was reset");
        assert_eq!(stored_note(&app, other), "", "b's items are untouched");

        app.switch_workspace(&mut weft::Act::default(), a);
        assert_eq!(stored_note(&app, id), "typed in a");
    }

    #[test]
    fn a_write_on_its_way_cannot_land_after_the_flush() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = workspace(tmp.path(), "a");
        let (mut app, id) = typing(&folder, "old");
        let host = app.host.clone().unwrap();
        // Autosave starts write 1, which is held up before it reaches the store.
        let n = &mut app.organizer.notes;
        n.seq += 1;
        let held = host.organizer_write_notes(id, "old".to_string(), n.seq, Arc::clone(&n.gate));
        // More typing, then the flush (a tab closes): it writes the latest text.
        edit(&mut app, "new".to_string());
        flush_pending(&mut app);
        assert_eq!(stored_note(&app, id), "new");
        // The held write is let go: it is dropped.
        assert!(!host.runtime().block_on(held).unwrap());
        assert_eq!(stored_note(&app, id), "new");
    }

    #[test]
    fn a_note_typed_back_to_the_stored_text_is_not_written_back_by_a_queued_write() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = workspace(tmp.path(), "a");
        let (mut app, a) = typing(&folder, "x");
        let host = app.host.clone().unwrap();
        // Another item is chosen: the "x" write is queued. Back in a, the x is deleted.
        let b = host
            .runtime()
            .block_on(host.organizer_stash(StashInput {
                collection_id: ORGANIZER_DEFAULT_COLLECTION_ID,
                tool: "manual".to_string(),
                method: "GET".to_string(),
                url: "https://b.test/".to_string(),
                request_raw: "GET / HTTP/1.1\nHost: b\n\n".to_string(),
                response_raw: None,
                source_traffic_id: None,
            }))
            .unwrap();
        let shown = |app: &mut App, id| {
            let d = host
                .runtime()
                .block_on(host.organizer_get_item(id))
                .unwrap();
            apply_detail(&mut app.organizer, d);
        };
        shown(&mut app, b.id);
        assert_eq!(
            app.organizer.notes.pending.get(&a).map(String::as_str),
            Some("x")
        );
        shown(&mut app, a);
        edit(&mut app, String::new());
        flush_pending(&mut app);
        assert_eq!(stored_note(&app, a), "");

        // The same with the "x" write held on its way: the empty text follows it.
        edit(&mut app, "x".to_string());
        let n = &mut app.organizer.notes;
        n.seq += 1;
        let held = host.organizer_write_notes(a, "x".to_string(), n.seq, Arc::clone(&n.gate));
        n.pending.clear();
        n.inflight = Some((a, "x".to_string()));
        edit(&mut app, String::new());
        assert_eq!(
            app.organizer.notes.pending.get(&a).map(String::as_str),
            Some("")
        );
        flush_pending(&mut app);
        assert!(!host.runtime().block_on(held).unwrap());
        assert_eq!(stored_note(&app, a), "");
    }

    #[test]
    fn a_queued_note_of_a_deleted_item_is_dropped_without_a_word() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = workspace(tmp.path(), "a");
        let (mut app, id) = typing(&folder, "lost");
        let host = app.host.clone().unwrap();
        host.runtime()
            .block_on(host.organizer_delete_items(vec![id]))
            .unwrap();
        flush_pending(&mut app);
        assert!(app.toasts.shown().is_empty());
        assert!(app.organizer.notes.pending.is_empty());
    }
}
