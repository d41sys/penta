//! Workspace files: the panel on the window's left (a tree with a filter, git marks and a
//! preview card) and the File pane, whose sub-tabs are the files opened from it, each a
//! viewer and editor with syntax highlighting. Every read, listing and write goes through
//! `policy::WorkspaceRoot`, so a path outside the workspace is refused.

mod doc;
mod leave;
mod pane;
mod panel;
mod tree;

use std::collections::BTreeSet;
use std::path::Path;

use weft::kit::Tone;
use weft::{Act, Cx, El};

use crate::App;
use crate::panes::Pane;
use crate::panes::editor::field::InField;
use crate::panes::notes::{
    create_confined_workspace_file, delete_confined_workspace_file, read_confined_workspace_file,
    write_confined_workspace_file,
};
use ui::SubTab;

pub(crate) use doc::{Content, HEAD_LIMIT, VIEW_LIMIT, read_view, size_words};
pub(crate) use leave::{Leave, close, dialog, forget_answers, is_asking, may_leave};
use tree::{Entry, Git};

/// The panel's width when none was saved, and the range it can be dragged to.
pub const PANEL_W: f32 = 260.0;
pub const PANEL_W_RANGE: (f32, f32) = (200.0, 480.0);
/// The lines of a file the preview card shows.
const PREVIEW_LINES: usize = 14;
const PREVIEW_BYTES: usize = 2_000;

/// What the preview card holds.
#[derive(Debug, Clone, PartialEq)]
enum Preview {
    None,
    Loading(String),
    Ready { path: String, content: Content },
    Failed { path: String, error: String },
}

/// What an open file holds.
#[derive(Debug, Clone, PartialEq)]
enum Body {
    Loading,
    /// Text, in the viewer or the editor.
    Text,
    Binary(u64),
    Large(Option<u64>),
    Failed(String),
}

/// A file opened in the File pane.
pub struct Doc {
    path: String,
    body: Body,
    text: String,
    /// What the file held when it was read or last saved.
    saved: String,
    editing: bool,
    dirty: bool,
    /// The person chose "Don't save" for the edits as they are now.
    given_up: bool,
    saving: bool,
    /// A line to show once the file is read (1-based).
    line: Option<u32>,
    /// The file starts with a byte order mark: not shown, written back.
    bom: bool,
    /// The file has U+FEFF inside its text, which the editor cannot show without changing
    /// the file, so it is not edited.
    locked: bool,
}

impl Doc {
    fn new(path: &str) -> Doc {
        Doc {
            path: path.to_string(),
            body: Body::Loading,
            text: String::new(),
            saved: String::new(),
            editing: false,
            dirty: false,
            given_up: false,
            saving: false,
            line: None,
            bom: false,
            locked: false,
        }
    }

    fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Menu {
    Folder,
    Options,
}

pub struct State {
    /// The panel is shown, and how wide (saved by the shell).
    pub panel_open: bool,
    pub panel_w: f32,
    loaded: bool,
    entries: Vec<Entry>,
    listed: bool,
    list_error: Option<String>,
    git: Git,
    /// The workspace is inside a git work tree.
    git_on: bool,
    /// Why git marks are off, when the repository's configuration names programs.
    git_off: Option<String>,
    /// The folder the panel shows ("" is the workspace root) and whether it stays there when a
    /// file in another folder is opened.
    root: String,
    pinned: bool,
    filter: String,
    hidden: bool,
    folded: BTreeSet<String>,
    menu: Option<Menu>,
    selected: Option<String>,
    preview: Preview,
    docs: Vec<Doc>,
    active: usize,
    /// What was asked for while files have unsaved edits.
    leaving: Option<leave::Leaving>,
    /// The New file dialog: the name typed.
    creating: Option<String>,
    delete_armed: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        State {
            panel_open: false,
            panel_w: PANEL_W,
            loaded: false,
            entries: Vec::new(),
            listed: false,
            list_error: None,
            git: Git::default(),
            git_on: false,
            git_off: None,
            root: String::new(),
            pinned: false,
            filter: String::new(),
            hidden: false,
            folded: BTreeSet::new(),
            menu: None,
            selected: None,
            preview: Preview::None,
            docs: Vec::new(),
            active: 0,
            leaving: None,
            creating: None,
            delete_armed: None,
        }
    }
}

impl State {
    fn doc_at(&self, path: &str) -> Option<usize> {
        self.docs.iter().position(|d| d.path == path)
    }

    fn current(&self) -> Option<&Doc> {
        self.docs.get(self.active)
    }
}

// ---- The panel's own state ----------------------------------------------------------------

/// The panel's width was dragged to `w`.
pub fn set_panel_w(app: &mut App, w: f32) {
    app.files.panel_w = w.clamp(PANEL_W_RANGE.0, PANEL_W_RANGE.1);
}

/// The panel's saved state read back.
pub fn restore_panel(app: &mut App, open: bool, w: f32) {
    app.files.panel_open = open;
    set_panel_w(app, w);
}

/// Show or hide the panel; showing it lists the files when they have not been.
pub fn toggle_panel(app: &mut App, act: &mut Act) {
    app.files.panel_open = !app.files.panel_open;
    app.files.menu = None;
    if app.files.panel_open {
        opened(app, act);
    }
}

/// Show the panel with the cursor in its filter.
pub fn focus_filter(app: &mut App, act: &mut Act) {
    if !app.files.panel_open {
        app.files.panel_open = true;
        opened(app, act);
    }
    act.focus("files-filter:input");
}

/// The panel is shown, or a file opened: read the workspace's files once.
pub fn opened(app: &mut App, _act: &mut Act) {
    if app.files.loaded {
        return;
    }
    app.files.loaded = true;
    refresh(app);
}

/// The panel (see [`panel::view`]).
pub fn panel(app: &App, cx: &Cx) -> El<App> {
    panel::view(app, cx)
}

// ---- Listing ------------------------------------------------------------------------------

/// Reads the workspace's files and git's marks over them again.
pub(super) fn refresh(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let ws = host.workspace_dir.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let entries = tree::list(&ws)?;
                let (git, off) = match domain::code_review::ConfinedRepo::open(&ws)
                    .and_then(|r| r.git_status())
                {
                    Ok(marks) => (Some(marks), None),
                    Err(domain::code_review::CodeReviewError::GitMarksOff { reason }) => {
                        (None, Some(reason))
                    }
                    Err(_) => (None, None),
                };
                Ok::<_, String>((entries, git, off))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            if res.is_err() {
                app.read_failed();
            }
            apply_listing(&mut app.files, res);
        },
    );
}

/// The files, git's marks over them, and why the marks are off when they are.
type Listing = (
    Vec<Entry>,
    Option<domain::code_review::GitMarks>,
    Option<String>,
);

fn apply_listing(st: &mut State, res: Result<Listing, String>) {
    st.listed = true;
    match res {
        Ok((entries, git, off)) => {
            st.git_off = off;
            st.entries = entries;
            st.list_error = None;
            st.git_on = git.is_some();
            st.git = git.map(Git::from_marks).unwrap_or_default();
            // A folder that is gone cannot stay the root.
            if !st.root.is_empty() && !st.entries.iter().any(|e| e.dir && e.path == st.root) {
                st.root.clear();
            }
        }
        Err(err) => st.list_error = Some(err),
    }
}

// ---- Choosing -----------------------------------------------------------------------------

/// A row was pressed: a folder folds or unfolds, a file is previewed.
pub(super) fn choose(app: &mut App, path: &str, dir: bool) {
    app.files.delete_armed = None;
    if dir {
        if !app.files.folded.remove(path) {
            app.files.folded.insert(path.to_string());
        }
        return;
    }
    app.files.selected = Some(path.to_string());
    app.files.preview = Preview::Loading(path.to_string());
    let Some(host) = app.host.clone() else { return };
    let ws = host.workspace_dir.clone();
    let rel = path.to_string();
    let asked = path.to_string();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || read_view(&ws, &rel))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| {
            // Another file was chosen while this one was being read.
            if app.files.selected.as_deref() != Some(asked.as_str()) {
                return;
            }
            app.files.preview = match res {
                Ok(content) => Preview::Ready {
                    path: asked,
                    content,
                },
                Err(error) => Preview::Failed { path: asked, error },
            };
        },
    );
}

/// The folder the panel shows was changed.
pub(super) fn set_root(app: &mut App, root: &str) {
    app.files.root = root.to_string();
    app.files.menu = None;
}

// ---- Open files ---------------------------------------------------------------------------

/// Opens `path` in the File pane (its own tab when the pane is not open), reading it again
/// only when it is not open yet.
pub fn open_in_tab(app: &mut App, act: &mut Act, path: &str) {
    open_at(app, act, path, None);
}

/// [`open_in_tab`], with the file's `line` (1-based) selected and in view once it is read.
fn open_at(app: &mut App, act: &mut Act, path: &str, line: Option<u32>) {
    opened(app, act);
    let st = &mut app.files;
    let inside = st.root.is_empty()
        || path
            .strip_prefix(st.root.as_str())
            .is_some_and(|r| r.starts_with('/'));
    if !st.pinned && !inside {
        st.root = tree::parent(path).to_string();
    }
    match app.files.doc_at(path) {
        Some(at) => {
            app.files.active = at;
            app.files.docs[at].line = line;
            show_line(&mut app.files.docs[at], act);
        }
        None => {
            let mut doc = Doc::new(path);
            doc.line = line;
            app.files.docs.push(doc);
            app.files.active = app.files.docs.len() - 1;
            read_doc(app, path);
        }
    }
    app.open_pane(act, Pane::File);
}

/// Shows `rel_path` (relative to the workspace) in a File tab: the entry point for plugin
/// output and other panes.
pub(crate) fn open_file(app: &mut App, act: &mut Act, rel_path: &str) {
    open_in_tab(app, act, rel_path);
}

/// Opens a path a tool printed (absolute, or relative to the workspace) in a File tab. Only a
/// regular file inside the workspace opens; anything else is an error to show. The line is
/// given for callers that have one is selected and scrolled into view.
pub fn open_path(
    app: &mut App,
    act: &mut Act,
    path: &Path,
    line: Option<u32>,
) -> Result<(), String> {
    let host = app
        .host
        .clone()
        .ok_or_else(|| app.text("files.no_workspace"))?;
    let ws = host.workspace_dir.clone();
    let rel = if path.is_absolute() {
        let inside = ws.canonicalize().ok().zip(path.canonicalize().ok());
        let (root, file) =
            inside.ok_or_else(|| app.format("files.not_readable", &[("path", &path.display())]))?;
        file.strip_prefix(&root)
            .map_err(|_| app.format("files.outside", &[("path", &path.display())]))?
            .to_str()
            .ok_or_else(|| app.text("files.not_utf8"))?
            .to_string()
    } else {
        path.to_str()
            .ok_or_else(|| app.text("files.not_utf8"))?
            .trim_start_matches("./")
            .to_string()
    };
    // The same confined read the viewer uses decides: `..`, a link out and a folder fail here.
    read_view(&ws, &rel)?;
    open_at(app, act, &rel, line);
    Ok(())
}

/// The byte range of the 1-based `line` of `text` (the last line when it is past the end),
/// without its line break.
fn line_range(text: &str, line: u32) -> (usize, usize) {
    let mut start = 0;
    for _ in 1..line.max(1) {
        match text[start..].find('\n') {
            Some(i) => start += i + 1,
            None => break,
        }
    }
    let end = text[start..].find('\n').map_or(text.len(), |i| start + i);
    (start, end)
}

/// Selects the line the doc was opened at and brings it into view. The selection needs the
/// editor's field, so the file is made editable (the Edit button shows it).
fn show_line(doc: &mut Doc, act: &mut Act) {
    if doc.body != Body::Text || doc.locked {
        return;
    }
    let Some(line) = doc.line.take() else { return };
    doc.editing = true;
    let (from, to) = line_range(&doc.text, line);
    InField::of(&doc.text, from..to).select(act, "files-code:input");
}

fn read_doc(app: &mut App, path: &str) {
    let Some(host) = app.host.clone() else { return };
    let ws = host.workspace_dir.clone();
    let rel = path.to_string();
    let asked = path.to_string();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || read_view(&ws, &rel))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, act, res| {
            let Some(at) = app.files.doc_at(&asked) else {
                return;
            };
            apply_read(&mut app.files.docs[at], res);
            show_line(&mut app.files.docs[at], act);
        },
    );
}

const FEFF: char = '\u{feff}';

/// What `doc`'s file holds on disk for `text`: the text, behind its byte order mark when it had
/// one.
fn on_disk(doc: &Doc, text: &str) -> String {
    if doc.bom {
        format!("{FEFF}{text}")
    } else {
        text.to_string()
    }
}

enum WriteError {
    /// The file no longer holds what it did when it was read or last saved.
    Changed,
    Failed(String),
}

/// Writes `content` to the file; with `was`, only over a file that still holds that, or is gone.
fn write_doc(ws: &Path, rel: &str, content: &str, was: Option<&str>) -> Result<(), WriteError> {
    let now = read_confined_workspace_file(ws, rel);
    if let Some(was) = was
        && let Some(now) = now.as_ref().map_err(|e| WriteError::Failed(e.clone()))?
        && now != was
    {
        return Err(WriteError::Changed);
    }
    write_confined_workspace_file(ws, rel, content).map_err(|e| {
        // A full disk cuts the file short: what it held goes back.
        if let Ok(Some(now)) = now {
            let _ = write_confined_workspace_file(ws, rel, &now);
        }
        WriteError::Failed(e)
    })
}

fn apply_read(doc: &mut Doc, res: Result<Content, String>) {
    match res {
        Ok(Content::Text(raw)) => {
            // What is shown never carries U+FEFF (the platform text engine cannot take it);
            // what is written is rebuilt from the file's own bytes.
            doc.bom = raw.starts_with(FEFF);
            let body = raw.strip_prefix(FEFF).unwrap_or(&raw);
            doc.locked = body.contains(FEFF);
            let shown = body.replace(FEFF, "");
            doc.text = shown.clone();
            doc.saved = shown;
            doc.body = Body::Text;
        }
        Ok(Content::Binary { bytes }) => doc.body = Body::Binary(bytes),
        Ok(Content::Large { bytes, head }) => {
            doc.text = head;
            doc.body = Body::Large(bytes);
        }
        Err(err) => doc.body = Body::Failed(err),
    }
    doc.dirty = false;
}

/// The open file's text was edited.
fn edit(app: &mut App, text: String) {
    if let Some(doc) = app.files.docs.get_mut(app.files.active)
        && doc.body == Body::Text
        && !doc.locked
    {
        // The editor holds no U+FEFF, so none is lost here.
        doc.given_up &= doc.text == text;
        doc.text = text;
        doc.dirty = doc.text != doc.saved;
    }
}

/// Save on the shown file: it replaces what is on disk.
pub(super) fn save(app: &mut App) {
    write(app, app.files.active, false);
}

/// Writes the open file at `at` through the confined writer; `keep_newer` refuses to replace a
/// file that changed on disk.
fn write(app: &mut App, at: usize, keep_newer: bool) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("files.no_workspace_dir"));
        return;
    };
    let Some(doc) = app.files.docs.get_mut(at) else {
        return;
    };
    if doc.saving || doc.body != Body::Text || doc.locked {
        return;
    }
    doc.saving = true;
    let (path, text) = (doc.path.clone(), doc.text.clone());
    let content = on_disk(doc, &doc.text);
    let was = keep_newer.then(|| on_disk(doc, &doc.saved));
    let ws = host.workspace_dir.clone();
    let rel = path.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || write_doc(&ws, &rel, &content, was.as_deref()))
                .await
                .map_err(|e| WriteError::Failed(e.to_string()))?
        },
        move |app, act, res| {
            let Some(at) = app.files.doc_at(&path) else {
                return;
            };
            let doc = &mut app.files.docs[at];
            doc.saving = false;
            let worked = res.is_ok();
            match res {
                Ok(()) => {
                    doc.saved = text;
                    doc.dirty = doc.text != doc.saved;
                    let name = doc.name().to_string();
                    app.toast(Tone::Success, app.format("files.saved", &[("name", &name)]));
                    refresh(app);
                }
                Err(err) => {
                    let err = match err {
                        WriteError::Changed => app.text("files.changed_on_disk"),
                        WriteError::Failed(err) => err,
                    };
                    app.toast(
                        Tone::Danger,
                        app.format("files.not_saved", &[("path", &path), ("err", &err)]),
                    );
                }
            }
            leave::save_ended(app, act, at, worked);
        },
    );
}

/// Close the open file at `at`; with unsaved edits it first asks.
pub(super) fn close_doc(app: &mut App, act: &mut Act, at: usize) {
    let Some(path) = app.files.docs.get(at).map(|d| d.path.clone()) else {
        return;
    };
    app.ask_to_leave(act, Leave::File(path));
}

fn drop_doc(app: &mut App, at: usize) {
    app.files.docs.remove(at);
    app.files.active = app.files.active.min(app.files.docs.len().saturating_sub(1));
    if app.files.docs.is_empty() {
        app.shell.close_pane(Pane::File);
    }
}

// ---- Create, delete, send -----------------------------------------------------------------

pub(super) fn create_file(app: &mut App) {
    let Some(name) = app.files.creating.clone() else {
        return;
    };
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("files.no_workspace_dir"));
        return;
    };
    let name = name.trim().to_string();
    let rel = if app.files.root.is_empty() {
        name
    } else {
        format!("{}/{name}", app.files.root)
    };
    let ws = host.workspace_dir.clone();
    let path = rel.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || create_confined_workspace_file(&ws, &rel))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, act, res| match res {
            Ok(()) => {
                app.files.creating = None;
                refresh(app);
                open_in_tab(app, act, &path);
            }
            Err(err) => app.toast(
                Tone::Danger,
                app.format("files.not_created", &[("path", &path), ("err", &err)]),
            ),
        },
    );
}

/// Delete on a file: the first press arms it, the second on the same file deletes it.
pub(super) fn press_delete(app: &mut App, path: &str) {
    if app.files.delete_armed.as_deref() != Some(path) {
        app.files.delete_armed = Some(path.to_string());
        return;
    }
    app.files.delete_armed = None;
    let Some(host) = app.host.clone() else { return };
    let ws = host.workspace_dir.clone();
    let rel = path.to_string();
    let gone = path.to_string();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || delete_confined_workspace_file(&ws, &rel))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(_) => {
                if app.files.selected.as_deref() == Some(gone.as_str()) {
                    app.files.selected = None;
                    app.files.preview = Preview::None;
                }
                if let Some(at) = app.files.doc_at(&gone) {
                    drop_doc(app, at);
                }
                refresh(app);
                app.toast(
                    Tone::Success,
                    app.format("files.deleted", &[("path", &gone)]),
                );
            }
            Err(err) => app.toast(
                Tone::Danger,
                app.format("files.not_deleted", &[("path", &gone), ("err", &err)]),
            ),
        },
    );
}

/// "Send to Code review": the file opens there over the workspace folder.
pub(super) fn send_to_review(app: &mut App, act: &mut Act, path: &str) {
    let Some(host) = app.host.clone() else { return };
    crate::panes::code_review::review_file(app, act, host.workspace_dir.clone(), path.to_string());
}

// ---- The File pane's dispatch --------------------------------------------------------------

/// The open files as the pane's sub-tabs.
pub fn subtabs(app: &App) -> Vec<SubTab> {
    app.files
        .docs
        .iter()
        .enumerate()
        .map(|(i, d)| SubTab {
            key: format!("files-tabs:{i}"),
            label: if d.dirty {
                app.format("files.unsaved_tab", &[("name", &d.name())])
            } else {
                d.name().to_string()
            },
            count: None,
            active: i == app.files.active,
        })
        .collect()
}

pub fn select_section(app: &mut App, index: usize) {
    if index < app.files.docs.len() {
        app.files.active = index;
    }
}

pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    pane::header_tools(app, cx)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    pane::view(app, cx)
}

/// The shell's tab title for the File pane: the open file's name.
pub fn tab_title(app: &App) -> String {
    app.files
        .current()
        .map_or_else(|| Pane::File.title().to_string(), |d| d.name().to_string())
}

#[cfg(test)]
mod tests;
