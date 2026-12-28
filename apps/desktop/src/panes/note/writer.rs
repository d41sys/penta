//! Saving notes as they are typed, one write at a time. An edit books a write after a pause;
//! the writes go in order, the latest text of each note, and a write carries a number so one
//! that lands late can never replace a newer one. The drafts live in the app, not in the view:
//! closing the tab mid-edit loses nothing, and [`flush_pending`] writes what is left when a tab
//! closes, the app quits or a workspace is left.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use weft::kit::Tone;

use super::store;
use crate::App;
use crate::panes::notes::{delete_confined_workspace_file, write_confined_workspace_file};

/// The pause after the last keystroke before a note is written.
const SETTLE: Duration = Duration::from_millis(600);

type Gate = Arc<Mutex<HashMap<String, u64>>>;

#[derive(Default)]
pub(super) struct Writer {
    /// Texts waiting for their write, by path: the latest of each.
    pending: BTreeMap<String, String>,
    /// The write on its way.
    inflight: Option<(String, String)>,
    /// Bumped by each edit; a pause that ends under a newer edit does nothing.
    rev: u64,
    failed: bool,
    /// The pause before a write, when it is not [`SETTLE`] (tests make it long; a headless run
    /// has none to give).
    pub(super) pause: Option<Duration>,
    /// The number of the last write started.
    seq: u64,
    /// The newest number written, by path, behind the lock the writes run under.
    gate: Gate,
}

impl Writer {
    /// A deleted note's file is not written again.
    pub(super) fn forget(&mut self, path: &str) {
        self.pending.remove(path);
    }

    pub(super) fn failed(&self) -> bool {
        self.failed
    }

    pub(super) fn busy(&self) -> bool {
        self.inflight.is_some() || !self.pending.is_empty()
    }
}

/// Writes `text` to `path` unless a newer write already did.
pub(super) fn write_ordered(
    gate: &Gate,
    workspace: &Path,
    path: &str,
    text: &str,
    seq: u64,
) -> Result<bool, String> {
    let mut newest = gate.lock().map_err(|e| e.to_string())?;
    if newest.get(path).is_some_and(|n| *n > seq) {
        return Ok(false);
    }
    write_confined_workspace_file(workspace, path, text)?;
    newest.insert(path.to_string(), seq);
    Ok(true)
}

/// The shown note's text was typed in.
pub(super) fn edit(app: &mut App, text: String) {
    let path = app.note.path();
    let Some(draft) = app.note.drafts.get_mut(&path) else {
        return;
    };
    draft.text = ui::text::strip_bom(text);
    // A write waiting for this note ends on what was typed last.
    if let Some(pending) = app.note.writer.pending.get_mut(&path) {
        *pending = draft.text.clone();
    }
    app.note.md.set(&draft.text);
    let w = &mut app.note.writer;
    w.failed = false;
    w.rev += 1;
    let rev = w.rev;
    let pause = w.pause.unwrap_or(if app.headless() {
        Duration::ZERO
    } else {
        SETTLE
    });
    app.spawn(
        // Made inside the runtime: a sleep needs its timer.
        async move { tokio::time::sleep(pause).await },
        move |app, act, ()| {
            if app.note.writer.rev == rev {
                flush(app);
            } else {
                act.view_unchanged();
            }
        },
    );
}

/// Every note whose text the file does not have.
fn unsaved(app: &App) -> Vec<(String, String)> {
    app.note
        .drafts
        .iter()
        .filter(|(_, d)| d.text != d.stored)
        .map(|(p, d)| (p.clone(), d.text.clone()))
        .collect()
}

/// Books the write of every unsaved note and starts it when none is on its way.
pub(super) fn flush(app: &mut App) {
    for (path, text) in unsaved(app) {
        app.note.writer.pending.insert(path, text);
    }
    pump(app);
}

/// Writes every note edit not yet in its file, now, to the workspace the app holds: the one
/// the edits were typed in. For the moments nothing runs after the handler: a tab closing, the
/// app quitting, a workspace being left (whose pane states are reset right after).
pub fn flush_pending(app: &mut App) {
    for (path, text) in unsaved(app) {
        app.note.writer.pending.insert(path, text);
    }
    if let Some((path, text)) = app.note.writer.inflight.clone() {
        // The write on its way has an older number: it is dropped if it lands after this.
        app.note.writer.pending.entry(path).or_insert(text);
    }
    let Some(host) = app.host.clone() else { return };
    while let Some((path, text)) = app.note.writer.pending.pop_first() {
        let w = &mut app.note.writer;
        w.seq += 1;
        match write_ordered(&w.gate, &host.workspace_dir, &path, &text, w.seq) {
            Ok(_) => stored(app, &path, text),
            Err(e) => app.toast(Tone::Danger, app.format("note.not_saved_e", &[("e", &e)])),
        }
    }
}

/// Starts the next waiting write, when none is on its way.
pub(super) fn pump(app: &mut App) {
    let w = &mut app.note.writer;
    if w.inflight.is_some() {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    let Some((path, text)) = w.pending.pop_first() else {
        return;
    };
    w.inflight = Some((path.clone(), text.clone()));
    w.seq += 1;
    let (seq, gate) = (w.seq, Arc::clone(&w.gate));
    let ws = host.workspace_dir.clone();
    let (p, t) = (path.clone(), text.clone());
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || write_ordered(&gate, &ws, &p, &t, seq))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, result| {
            app.note.writer.inflight = None;
            match result {
                Ok(true) => stored(app, &path, text),
                Ok(false) => {}
                Err(e) => {
                    app.note.writer.failed = true;
                    app.toast(Tone::Danger, app.format("note.not_saved_e", &[("e", &e)]));
                }
            }
            pump(app);
        },
    );
}

/// The file has `text` for `path`.
fn stored(app: &mut App, path: &str, text: String) {
    if let Some(d) = app.note.drafts.get_mut(path) {
        d.stored = text;
        app.note
            .dates
            .insert(path.to_string(), crate::host::now_ms());
    }
}

/// The index is written (small, so now rather than under the pause).
pub(super) fn save_index(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if let Err(e) = store::save_index(&host.workspace_dir, &app.note.index) {
        app.toast(
            Tone::Danger,
            app.format("note.list_not_saved", &[("e", &e)]),
        );
    }
}

/// Removes a deleted note's file.
pub(super) fn delete_file(app: &mut App, path: String) {
    let Some(host) = app.host.clone() else { return };
    if let Err(e) = delete_confined_workspace_file(&host.workspace_dir, &path) {
        app.toast(
            Tone::Danger,
            app.format("note.not_removed", &[("path", &path), ("e", &e)]),
        );
    }
}
