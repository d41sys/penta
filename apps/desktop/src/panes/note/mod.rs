//! Notes: Markdown owned by the workspace. The workspace note is one shared note; any other note
//! is made with New note and can be attached to a pane, a request or a finding. The Note pane
//! lists them in its rail and saves what is typed on its own (see [`writer`]). It opens in a tab
//! of its own, or beside the focused pane when the person chose "Open at the right".

mod store;
mod view;
mod writer;

use std::collections::HashMap;
use std::path::PathBuf;

use weft::kit::Tone;
use weft::md::Markdown;
use weft::{Act, Cx, El};

use crate::App;
use crate::panes::Pane;
use crate::panes::notes::write_confined_workspace_file;
use crate::shell::{Axis, layout_state};

pub use store::{Attach, Meta};
use store::{WORKSPACE_PATH, fresh_id};
pub use writer::flush_pending;

/// How a note is edited: the text beside its rendering, or the text alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Mode {
    #[default]
    Split,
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

/// A note asked for before the notes were read.
enum Wanted {
    New,
    For(Attach),
}

pub struct State {
    loaded: bool,
    /// A read is on its way.
    loading: bool,
    /// What [`ready`] held back until the read lands, in order.
    wanted: Vec<Wanted>,
    load_error: Option<String>,
    index: Vec<Meta>,
    /// Texts by file path.
    drafts: HashMap<String, Draft>,
    /// When each note's file was last written, Unix milliseconds, by path.
    dates: HashMap<String, i64>,
    /// The pane the note was last opened from: what "Attach to" offers, and where "Open at
    /// the right" puts it.
    from: Option<Pane>,
    /// The shown note: 0 is the workspace note, then the index in order.
    active: usize,
    mode: Mode,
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
            loading: false,
            wanted: Vec::new(),
            load_error: None,
            index: Vec::new(),
            drafts: HashMap::new(),
            dates: HashMap::new(),
            from: None,
            active: 0,
            mode: Mode::Split,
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
        std::iter::once(crate::i18n::text("note.workspace_note"))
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
                for (path, at) in loaded.dates {
                    self.dates.entry(path).or_insert(at);
                }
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
    if app.note.loading {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    app.note.loading = true;
    let ws = host.workspace_dir.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || store::load_all(&ws))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, act, res| {
            app.note.loading = false;
            app.note.apply(res);
            for wanted in std::mem::take(&mut app.note.wanted) {
                match wanted {
                    Wanted::New => new_note(app, act),
                    Wanted::For(attach) => open_for(app, act, attach),
                }
            }
        },
    );
}

/// Whether the list of notes is known, so that one can be added to it: the list is saved
/// whole, and adding to one not read yet would drop the others. Until the read lands `wanted`
/// waits for it; after a read that failed it is refused.
fn ready(app: &mut App, act: &mut Act, wanted: Wanted) -> bool {
    if app.host.is_none() {
        return false;
    }
    if app.note.load_error.is_some() {
        app.toast(Tone::Danger, app.text("note.not_made"));
        show(app, act);
        return false;
    }
    if !app.note.loaded {
        app.note.wanted.push(wanted);
        load(app);
        show(app, act);
        return false;
    }
    true
}

/// Where the pane goes: wherever it already is; else a tab of its own, or beside the focused
/// pane when the person chose "Open at the right".
fn show(app: &mut App, act: &mut Act) {
    if let Some(focus) = app.shell.active_tab().map(|t| t.focus)
        && focus.kind != Pane::Note
    {
        app.note.from = Some(focus.kind);
    }
    let beside = app.shell.layout_prefs.note_at_right && !app.shell.visible(Pane::Note);
    if beside && app.shell.split(Axis::Right, Pane::Note) {
        app.opened_active(act);
    } else {
        app.open_pane(act, Pane::Note);
    }
}

/// "Open at the right" turned over, remembered, and the note moved to match.
fn toggle_right(app: &mut App, act: &mut Act) {
    let on = !app.shell.layout_prefs.note_at_right;
    app.shell.layout_prefs.note_at_right = on;
    let prefs = app.shell.layout_prefs.clone();
    app.save_setting(layout_state::GROUP, &prefs);
    if !on {
        app.open_in_new_tab(act, Pane::Note);
        return;
    }
    if let Some(from) = app.note.from {
        app.close_pane(act, Pane::Note);
        app.open_pane(act, from);
        show(app, act);
    }
}

/// The shown note's file.
fn file(app: &App) -> Option<PathBuf> {
    let host = app.host.as_ref()?;
    Some(host.workspace_dir.join(app.note.path()))
}

/// Shows the shown note's file in the system's file manager, written first: a note nothing was
/// typed into has no file yet.
fn reveal(app: &mut App, act: &mut Act) {
    flush_pending(app);
    let (Some(path), Some(host)) = (file(app), app.host.clone()) else {
        return;
    };
    if !path.exists()
        && let Err(e) = write_confined_workspace_file(
            &host.workspace_dir,
            &app.note.path(),
            app.note.shown_text(),
        )
    {
        app.toast(Tone::Danger, app.format("note.not_saved_e", &[("e", &e)]));
        return;
    }
    act.reveal_in_file_manager(path);
}

fn copy_path(app: &mut App, act: &mut Act) {
    if let Some(path) = file(app) {
        act.copy(path.display().to_string());
        app.toast(Tone::Neutral, app.text("note.path_copied"));
    }
}

/// New note: an empty note beside the focused pane.
pub fn new_note(app: &mut App, act: &mut Act) {
    if !ready(app, act, Wanted::New) {
        return;
    }
    // Two notes of one name cannot be told apart, so a second one is numbered.
    let taken = |title: &str| app.note.index.iter().any(|m| m.title == title);
    let mut title = "Untitled note".to_string();
    let mut n = 2;
    while taken(&title) {
        title = format!("Untitled note {n}");
        n += 1;
    }
    add(app, act, title, None);
}

fn add(app: &mut App, act: &mut Act, title: String, attach: Option<Attach>) {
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
    if !ready(app, act, Wanted::For(attach.clone())) {
        return;
    }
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
    app.note.dates.remove(&path);
    app.note.writer.forget(&path);
    app.note.active = i.min(app.note.index.len());
    app.note.show_md();
    writer::delete_file(app, path);
    writer::save_index(app);
}

// ---- The pane's dispatch --------------------------------------------------------------------

pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    view::header_tools(app, cx)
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
