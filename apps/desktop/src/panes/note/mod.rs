//! Notes: Markdown owned by the workspace. The workspace note is one shared note; any other note
//! is made with New note and can be attached to a pane, a request or a finding. The Note pane
//! shows them as sub-tabs and saves what is typed on its own (see [`writer`]).

mod store;
mod view;
mod writer;

use std::collections::HashMap;

use weft::md::Markdown;
use weft::{Act, Cx, El};

use crate::App;
use crate::panes::Pane;
use crate::shell::Axis;
use ui::SubTab;

pub use store::{Attach, Meta};
use store::{WORKSPACE_PATH, fresh_id};
pub use writer::flush_pending;

/// How a note is edited: the text beside its rendering, or the text alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Mode {
    #[default]
    Formatted,
    Source,
}

/// A note's text as the pane holds it.
struct Draft {
    text: String,
    /// What the file holds, as far as this app knows.
    stored: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Panel {
    Rename,
    Delete,
}

pub struct State {
    loaded: bool,
    load_error: Option<String>,
    index: Vec<Meta>,
    /// Texts by file path.
    drafts: HashMap<String, Draft>,
    /// The shown note: 0 is the workspace note, then the index in order.
    active: usize,
    mode: Mode,
    mode_open: bool,
    md: Markdown<App>,
    writer: writer::Writer,
    panel: Option<Panel>,
    rename: String,
    splits: ui::Splits,
}

impl Default for State {
    fn default() -> Self {
        State {
            loaded: false,
            load_error: None,
            index: Vec::new(),
            drafts: HashMap::new(),
            active: 0,
            mode: Mode::Formatted,
            mode_open: false,
            md: crate::panes::notes::new_markdown_doc("note-md-preview", ""),
            writer: writer::Writer::default(),
            panel: None,
            rename: String::new(),
            splits: ui::Splits::default(),
        }
    }
}

impl State {
    /// The path of the shown note's file.
    fn path(&self) -> String {
        match self.active.checked_sub(1).and_then(|i| self.index.get(i)) {
            Some(meta) => meta.path(),
            None => WORKSPACE_PATH.to_string(),
        }
    }

    fn meta(&self) -> Option<&Meta> {
        self.active.checked_sub(1).and_then(|i| self.index.get(i))
    }

    /// The text of `path`, once read.
    pub fn text_of(&self, path: &str) -> Option<&str> {
        self.drafts.get(path).map(|d| d.text.as_str())
    }

    /// The shown note's text.
    pub fn shown_text(&self) -> &str {
        self.text_of(&self.path()).unwrap_or_default()
    }

    /// The notes: the workspace note, then the listed ones.
    pub fn titles(&self) -> Vec<String> {
        std::iter::once("Workspace note".to_string())
            .chain(self.index.iter().map(|m| m.title.clone()))
            .collect()
    }

    pub fn index(&self) -> &[Meta] {
        &self.index
    }

    pub fn loaded(&self) -> bool {
        self.loaded
    }

    /// The preview shows the shown note's text.
    fn show_md(&mut self) {
        let text = self.shown_text().to_string();
        self.md.set(&text);
    }

    fn select(&mut self, at: usize) {
        if at <= self.index.len() {
            self.active = at;
            self.show_md();
        }
    }

    /// Takes what [`store::load_all`] read.
    fn apply(&mut self, res: Result<store::Loaded, String>) {
        self.loaded = true;
        match res {
            Ok(loaded) => {
                self.load_error = None;
                self.index = loaded.index;
                for (path, text) in loaded.texts {
                    // What was typed before the read landed is not given up.
                    self.drafts.entry(path).or_insert_with(|| {
                        let text = ui::text::sanitize_display(text.unwrap_or_default());
                        Draft {
                            stored: text.clone(),
                            text,
                        }
                    });
                }
                self.active = self.active.min(self.index.len());
                self.show_md();
            }
            Err(err) => self.load_error = Some(err),
        }
    }
}

/// The pane comes into view: read the notes once.
pub fn opened(app: &mut App, _act: &mut Act) {
    if app.note.loaded || app.host.is_none() {
        return;
    }
    load(app);
}

fn load(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let ws = host.workspace_dir.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || store::load_all(&ws))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| app.note.apply(res),
    );
}

/// Where the pane goes: beside the focused pane of the tab, or wherever it already is.
fn show(app: &mut App, act: &mut Act) {
    if !app.shell.visible(Pane::Note) && app.shell.split(Axis::Right, Pane::Note) {
        app.opened_active(act);
    } else {
        app.open_pane(act, Pane::Note);
    }
}

/// New note: an empty note beside the focused pane.
pub fn new_note(app: &mut App, act: &mut Act) {
    add(app, act, "Untitled note".to_string(), None);
}

fn add(app: &mut App, act: &mut Act, title: String, attach: Option<Attach>) {
    if app.host.is_none() {
        return;
    }
    let id = fresh_id(&app.note.index, crate::host::now_ms().unsigned_abs());
    let meta = Meta { id, title, attach };
    let path = meta.path();
    app.note.drafts.insert(
        path,
        Draft {
            text: String::new(),
            stored: String::new(),
        },
    );
    app.note.index.push(meta);
    app.note.active = app.note.index.len();
    app.note.md.set("");
    app.note.loaded = true;
    writer::save_index(app);
    show(app, act);
}

/// Workspace note: the one note every tab reaches, brought beside the focused pane.
pub fn open_workspace_note(app: &mut App, act: &mut Act) {
    app.note.select(0);
    show(app, act);
}

/// The note attached to `attach` is shown, made first when there is none.
pub fn open_for(app: &mut App, act: &mut Act, attach: Attach) {
    match app
        .note
        .index
        .iter()
        .position(|m| m.attach.as_ref() == Some(&attach))
    {
        Some(at) => {
            app.note.select(at + 1);
            show(app, act);
        }
        None => {
            let title = format!("Note on {}", attach.words());
            add(app, act, title, Some(attach));
        }
    }
}

/// The shown note is attached to `attach` (or detached with `None`).
fn attach_shown(app: &mut App, attach: Option<Attach>) {
    if let Some(i) = app.note.active.checked_sub(1)
        && let Some(meta) = app.note.index.get_mut(i)
    {
        meta.attach = attach;
        writer::save_index(app);
    }
}

fn rename_shown(app: &mut App) {
    let title = app.note.rename.trim().to_string();
    if let Some(i) = app.note.active.checked_sub(1)
        && let Some(meta) = app.note.index.get_mut(i)
        && !title.is_empty()
    {
        meta.title = title;
        writer::save_index(app);
    }
    app.note.panel = None;
}

/// Deletes the shown note: its file and its place in the index.
fn delete_shown(app: &mut App) {
    app.note.panel = None;
    let Some(i) = app.note.active.checked_sub(1) else {
        return;
    };
    if i >= app.note.index.len() {
        return;
    }
    let meta = app.note.index.remove(i);
    let path = meta.path();
    app.note.drafts.remove(&path);
    app.note.writer.forget(&path);
    app.note.active = i.min(app.note.index.len());
    app.note.show_md();
    writer::delete_file(app, path);
    writer::save_index(app);
}

// ---- The pane's dispatch --------------------------------------------------------------------

pub fn subtabs(app: &App) -> Vec<SubTab> {
    app.note
        .titles()
        .into_iter()
        .enumerate()
        .map(|(i, label)| SubTab {
            key: format!("note-tabs:{i}"),
            label,
            count: None,
            active: i == app.note.active,
        })
        .collect()
}

pub fn select_section(app: &mut App, index: usize) {
    app.note.select(index);
}

pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    view::header_actions(app, cx)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    view::view(app, cx)
}

/// The shell's tab title for the Note pane.
pub fn tab_title(app: &App) -> String {
    app.note
        .titles()
        .get(app.note.active)
        .cloned()
        .unwrap_or_else(|| Pane::Note.title().to_string())
}

#[cfg(test)]
mod tests;
