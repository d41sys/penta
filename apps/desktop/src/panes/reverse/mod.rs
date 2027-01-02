//! Reverse Engineering: reads one executable in three parts: the file summary (what it is,
//! how it is protected), the navigator (functions, sections, symbols, strings) and the main
//! view (listing, pseudo-C, hex, headers). The engine is `domain::re`.
//!
//! The file is the one the person chose with the native file panel, dropped on the pane, or
//! picked from the lists in the Open popover. It is read through
//! `policy::read_picked_file`: read-only, never a link, a regular file, at most
//! [`MAX_RE_BINARY_BYTES`] long, never executed. The read, the analysis and every filter run
//! off the UI thread; a result for an older file or an older search is dropped. The names and
//! comments live in `re/<blake3>.json` in the workspace's data folder, saved through
//! `plugins::save_re_edit` like the MCP `re_*` tools.

mod data;
mod hex;
mod nav;
mod summary;
mod view;
mod vlist;

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use domain::re::{
    Binary, BinaryPlace, Control, ListingLine, Project, Section, Segment, Stage, Summary, XrefInfo,
};
use domain::static_re::PagedReQuery;
use plugins::{ReEdit, save_re_edit};
use policy::WorkspaceRoot;
use weft::kit::Tone;
use weft::{Act, Cx, FileChoice};

use crate::App;
use crate::host::now_ms;
use crate::panes::notes::list_confined_workspace_files;
use data::{
    FnRow, Loaded, StringEnc, SymFilter, SymRef, all_pages, analyse, filter_strings,
    filter_symbols, list_functions,
};
use ui::{self, Held};

pub use view::view;

/// The main view's tabs, in the header.
const TABS: [&str; 4] = [
    "reverse.tab.listing",
    "reverse.tab.pseudo_c",
    "reverse.tab.hex",
    "reverse.tab.headers",
];
/// Listing lines drawn at a time; the rest are a page away.
const LISTING_PAGE: usize = 200;
/// References listed for one address.
const XREF_ROWS: usize = 200;
/// Addresses kept for Back.
const MAX_HISTORY: usize = 256;
/// The native file panel's tag (`panes::on_file_choice`).
const FILE_TAG: &str = "reverse-open-file";
/// The workspace's list of files opened, newest first: paths only.
const RECENT_KEY: &str = "reverse_recent_files";
/// Files kept in that list.
const MAX_RECENT: usize = 8;
/// The bytes one hex window covers.
const HEX_WINDOW: u64 = 64 * 1024;
/// Bytes per hex row.
const HEX_ROW: u64 = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Listing,
    PseudoC,
    Hex,
    Headers,
}

impl Tab {
    const ALL: [Tab; 4] = [Tab::Listing, Tab::PseudoC, Tab::Hex, Tab::Headers];

    fn code(self) -> bool {
        matches!(self, Tab::Listing | Tab::PseudoC)
    }
}

/// The navigator's lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Nav {
    #[default]
    Functions,
    Sections,
    Symbols,
    Strings,
}

impl Nav {
    pub(super) const ALL: [Nav; 4] = [Nav::Functions, Nav::Sections, Nav::Symbols, Nav::Strings];

    /// The catalog key of the list's name.
    pub(super) fn key(self) -> &'static str {
        match self {
            Nav::Functions => "reverse.nav.functions",
            Nav::Sections => "reverse.nav.sections",
            Nav::Symbols => "reverse.nav.symbols",
            Nav::Strings => "reverse.nav.strings",
        }
    }

    /// The place of the list's search in [`State::seq`], when it has one.
    fn searched(self) -> Option<usize> {
        match self {
            Nav::Functions => Some(0),
            Nav::Symbols => Some(1),
            Nav::Strings => Some(2),
            Nav::Sections => None,
        }
    }
}

/// The open popover.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Panel {
    #[default]
    None,
    Open,
    Rename,
    Comment,
}

/// The analysis of the file being opened.
#[derive(Default)]
enum Load {
    #[default]
    Idle,
    Running {
        path: PathBuf,
        control: Arc<Control>,
        progress: (Stage, u64, u64),
    },
    Failed {
        path: PathBuf,
        slice: Option<usize>,
        /// The place a finding asked to see in the file.
        cited: Option<BinaryPlace>,
        message: String,
    },
}

/// The open binary and everything read from it once. The lists the navigator draws are held
/// rows: made when the search changes, never per frame.
struct Doc {
    path: PathBuf,
    asked_slice: Option<usize>,
    bin: Arc<Binary>,
    project: Project,
    summary: Summary,
    sections: Vec<Section>,
    segments: Vec<Segment>,
    symbols: Arc<Vec<SymRef>>,
    functions: Rc<Held<Vec<FnRow>>>,
    /// Places in `symbols`.
    sym_rows: Rc<Held<Vec<u32>>>,
    /// Places in the engine's string table.
    string_rows: Rc<Held<Vec<u32>>>,
}

/// The function in view: its listing and pseudo-C.
#[derive(Default)]
struct Function {
    start: u64,
    lines: Vec<ListingLine>,
    listing_error: Option<String>,
    decompiled: Arc<str>,
    decompiled_version: u64,
    decompile_error: Option<String>,
}

/// The hex view's window and what it highlights.
#[derive(Default)]
struct Hex {
    /// The file offset of the window's first row.
    base: u64,
    /// The bytes highlighted: offset and length.
    select: Option<(u64, u64)>,
    goto: String,
    goto_error: Option<String>,
}

/// One file the Open popover lists: how it is shown and where it is.
#[derive(Clone, Debug)]
struct FileEntry {
    shown: String,
    path: PathBuf,
    bytes: u64,
}

#[derive(Default)]
pub struct State {
    tab: Tab,
    nav: Nav,
    load: Load,
    doc: Option<Doc>,
    /// The address under the cursor and the function holding it.
    cursor: Option<u64>,
    function: Option<Function>,
    /// The function being read off the UI thread, and the number of the latest request:
    /// a result for an older one is dropped.
    pending_function: Option<u64>,
    function_seq: u64,
    back: Vec<u64>,
    forward: Vec<u64>,
    listing_page: usize,
    /// References to the cursor's address: the first [`XREF_ROWS`] and how many there are.
    xrefs: Vec<XrefInfo>,
    xrefs_total: usize,
    function_query: String,
    symbol_query: String,
    string_query: String,
    sym_filter: SymFilter,
    string_enc: StringEnc,
    /// The number of the latest search of each list (functions, symbols, strings).
    seq: [u64; 3],
    chosen_section: Option<usize>,
    /// Places in the held symbol and string rows.
    chosen_symbol: Option<usize>,
    chosen_string: Option<usize>,
    string_xrefs: Vec<XrefInfo>,
    hex: Hex,
    panel: Panel,
    edit_text: String,
    edit_error: Option<String>,
    /// A name or comment is being written off the UI thread.
    saving: bool,
    files: Option<Result<Vec<FileEntry>, String>>,
    files_seq: u64,
    file_query: String,
    /// The files opened, newest first; `None` until read from the workspace. Kept here, not
    /// read again, so a file just opened is listed before its write reaches the store.
    recent: Option<Vec<String>>,
    splits: ui::Splits,
}

pub fn opened(_app: &mut App, _act: &mut Act) {}

/// The header's sub-tabs (`panes::subtabs`): the main view's tabs.
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let at = Tab::ALL
        .iter()
        .position(|t| *t == app.reverse.tab)
        .unwrap_or(0);
    let labels = TABS.map(|key| app.text(key));
    super::sections("reverse-tabs", labels.iter().map(String::as_str), at)
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    if let Some(&tab) = Tab::ALL.get(index) {
        app.reverse.tab = tab;
        app.reverse.panel = Panel::None;
    }
}

// ---- Opening a binary ----------------------------------------------------------------------

fn workspace_dir(app: &App) -> Option<PathBuf> {
    app.host.as_ref().map(|h| h.workspace_dir.clone())
}

/// Show or hide the Open binary popover. Opening it reads the recent files and lists the
/// workspace folder's files off the UI thread.
fn toggle_open_panel(app: &mut App, on: bool) {
    if !on {
        if app.reverse.panel == Panel::Open {
            app.reverse.panel = Panel::None;
        }
        return;
    }
    load_recent(app);
    let Some(host) = &app.host else { return };
    let (folder, data_dir) = (host.folder.clone(), host.workspace_dir.clone());
    let s = &mut app.reverse;
    s.panel = Panel::Open;
    s.file_query.clear();
    s.files = None;
    s.files_seq += 1;
    let seq = s.files_seq;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || list_files(&folder, &data_dir))
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
        },
        move |app, _, files| {
            if app.reverse.files_seq == seq {
                app.reverse.files = Some(files);
            }
        },
    );
}

/// The files of the workspace folder, and of its data folder (`.penta/workspace`, where an
/// agent saves what it fetched), through the confined listing: no link is listed or entered.
fn list_files(folder: &Path, data_dir: &Path) -> Result<Vec<FileEntry>, String> {
    let mut out: Vec<FileEntry> = list_confined_workspace_files(folder)?
        .into_iter()
        .map(|f| FileEntry {
            path: folder.join(&f.path),
            shown: f.path,
            bytes: f.bytes,
        })
        .collect();
    if data_dir != folder
        && let Ok(files) = list_confined_workspace_files(data_dir)
    {
        let prefix = data_dir
            .strip_prefix(folder)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| data_dir.display().to_string());
        out.extend(
            files
                .into_iter()
                .filter(|f| !f.path.starts_with("re/"))
                .map(|f| FileEntry {
                    path: data_dir.join(&f.path),
                    shown: format!("{prefix}/{}", f.path),
                    bytes: f.bytes,
                }),
        );
    }
    Ok(out)
}

/// The native file panel answered with a file to read.
pub fn on_file_choice(app: &mut App, _act: &mut Act, choice: &FileChoice) {
    if choice.tag != FILE_TAG {
        return;
    }
    if let Some(path) = choice.paths.first() {
        open(app, path.clone(), None);
    }
}

/// Files were dropped on the pane: the first one is read.
fn on_drop(app: &mut App, paths: &[PathBuf]) {
    if let Some(path) = paths.first() {
        open(app, path.clone(), None);
    }
}

/// Shows the address a finding cites, in this pane. The file's path is relative to the
/// workspace's data folder, which the agent reads binaries from. Of a universal file it is an
/// address of the default slice, the one the finding was checked against.
pub fn open_cited(app: &mut App, act: &mut Act, place: BinaryPlace) {
    let Some(path) = workspace_dir(app).map(|dir| dir.join(&place.file)) else {
        return;
    };
    app.open_pane(act, super::Pane::Reverse);
    let shown = app.reverse.doc.as_ref().is_some_and(|doc| {
        doc.path == path && doc.asked_slice.is_none() && doc.bin.blake3() == place.blake3
    });
    if shown {
        show_cited(app, &place);
    } else {
        open_at(app, path, None, Some(place));
    }
}

/// Puts the open binary's view on the address `place` cites: the listing for code, the bytes for
/// data.
fn show_cited(app: &mut App, place: &BinaryPlace) {
    let Some(doc) = &app.reverse.doc else { return };
    if doc.bin.blake3() != place.blake3 {
        let words = app.format("reverse.cited.changed", &[("file", &place.file)]);
        app.toast(Tone::Warning, words);
        return;
    }
    let addr = place.address;
    if doc.bin.function_of(addr).is_some() {
        go_to_listing(app, addr);
        return;
    }
    let strings = doc.bin.string_table();
    let len = strings
        .binary_search_by_key(&addr, |s| s.addr)
        .ok()
        .and_then(|i| strings.get(i))
        .map_or(1, |s| s.len);
    match doc.bin.file_offset_of(addr) {
        Some(offset) => show_bytes(app, offset, len),
        None => {
            let address = format!("{addr:#x}");
            let words = app.format("reverse.cited.not_in_file", &[("address", &address)]);
            app.toast(Tone::Warning, words);
        }
    }
}

/// Read `path` and analyse it off the UI thread (slice `slice` of a universal file, or the
/// default one). What was open stays open until the new one is ready.
fn open(app: &mut App, path: PathBuf, slice: Option<usize>) {
    open_at(app, path, slice, None);
}

/// [`open`], then show the place a finding cites in it.
fn open_at(app: &mut App, path: PathBuf, slice: Option<usize>, cited: Option<BinaryPlace>) {
    let Some(dir) = workspace_dir(app) else {
        return;
    };
    if let Load::Running { control, .. } = &app.reverse.load {
        control.cancel();
    }
    let control = Arc::new(Control::default());
    app.reverse.panel = Panel::None;
    app.reverse.load = Load::Running {
        path: path.clone(),
        control: control.clone(),
        progress: control.progress(),
    };
    let (ctl, read) = (control.clone(), path.clone());
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || analyse(&dir, &read, slice, &ctl))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, result| {
            let current = matches!(
                &app.reverse.load,
                Load::Running { control: c, .. } if Arc::ptr_eq(c, &control)
            );
            if !current {
                return;
            }
            match result {
                Ok(loaded) => {
                    app.reverse.load = Load::Idle;
                    install(app, loaded);
                    if let Some(place) = &cited {
                        show_cited(app, place);
                    }
                }
                Err(message) => {
                    app.reverse.load = Load::Failed {
                        path,
                        slice,
                        cited,
                        message,
                    }
                }
            }
        },
    );
}

/// Stop the analysis in flight; what was open before stays open.
fn cancel(app: &mut App) {
    if let Load::Running { control, .. } = &app.reverse.load {
        control.cancel();
    }
    app.reverse.load = Load::Idle;
}

/// Copy the running analysis's progress into the state the view draws.
fn poll_progress(app: &mut App, act: &mut Act) {
    if let Load::Running {
        control, progress, ..
    } = &mut app.reverse.load
    {
        let now = control.progress();
        if *progress != now {
            *progress = now;
            return;
        }
    }
    act.view_unchanged();
}

fn retry(app: &mut App) {
    if let Load::Failed {
        path, slice, cited, ..
    } = &app.reverse.load
    {
        let (path, slice, cited) = (path.clone(), *slice, cited.clone());
        open_at(app, path, slice, cited);
    }
}

/// Read the other slice of the universal file in view.
fn choose_slice(app: &mut App, slice: usize) {
    let Some(doc) = &app.reverse.doc else { return };
    if doc.summary.selected_slice == Some(slice) {
        return;
    }
    let path = doc.path.clone();
    open(app, path, Some(slice));
}

/// The document the pane keeps of `l`, and the address its listing opens on.
fn into_doc(l: Loaded) -> (Doc, Option<u64>) {
    let first = l
        .summary
        .entry
        .filter(|&e| l.bin.function_of(e).is_some())
        .or_else(|| l.functions.first().map(|f| f.addr));
    let doc = Doc {
        path: l.path,
        asked_slice: l.asked_slice,
        summary: l.summary,
        bin: l.bin,
        project: l.project,
        sections: l.sections,
        segments: l.segments,
        symbols: Arc::new(l.symbols),
        functions: Held::new(l.functions),
        sym_rows: Held::new(l.sym_rows),
        string_rows: Held::new(l.string_rows),
    };
    (doc, first)
}

fn install(app: &mut App, l: Loaded) {
    let path = l.path.display().to_string();
    let (doc, first) = into_doc(l);
    let s = &mut app.reverse;
    *s = State {
        tab: s.tab,
        nav: s.nav,
        splits: std::mem::take(&mut s.splits),
        recent: s.recent.take(),
        doc: Some(doc),
        // Kept so that a function read for the previous binary is not taken for this one's.
        function_seq: s.function_seq,
        seq: s.seq,
        ..State::default()
    };
    remember(app, path);
    if let Some(addr) = first {
        go(app, addr, false);
    }
}

/// Read the workspace's list of files opened, once.
fn load_recent(app: &mut App) {
    if app.reverse.recent.is_some() {
        return;
    }
    let list = app
        .host
        .as_ref()
        .and_then(|h| h.store.get_kv(RECENT_KEY).ok().flatten())
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    app.reverse.recent = Some(list);
}

/// Put `path` first in the workspace's list of files opened (paths only, never their bytes),
/// in the pane and in the store. The write is one small row, made here so that two files
/// opened quickly are stored in the order they were opened.
fn remember(app: &mut App, path: String) {
    load_recent(app);
    let list = app.reverse.recent.get_or_insert_default();
    list.retain(|p| *p != path);
    list.insert(0, path);
    list.truncate(MAX_RECENT);
    if let (Some(host), Ok(json)) = (&app.host, serde_json::to_string(list)) {
        let _ = host.store.set_kv(RECENT_KEY, &json, now_ms());
    }
}

// ---- Searching the navigator's lists -------------------------------------------------------

/// Search the list `nav` again off the UI thread; what is shown stays until the new rows
/// arrive, and an older search that finishes later is dropped.
fn refilter(app: &mut App, nav: Nav) {
    let s = &mut app.reverse;
    let (Some(doc), Some(at)) = (&s.doc, nav.searched()) else {
        return;
    };
    s.seq[at] += 1;
    let seq = s.seq[at];
    let bin = doc.bin.clone();
    match nav {
        Nav::Functions => {
            let project = doc.project.clone();
            let query = s.function_query.clone();
            app.spawn(
                async move {
                    tokio::task::spawn_blocking(move || {
                        list_functions(&bin, &project, &query)
                            .map(|rows| (bin, rows))
                            .map_err(|e| e.to_string())
                    })
                    .await
                    .map_err(|e| e.to_string())?
                },
                move |app, _, found| {
                    let s = &mut app.reverse;
                    let (Ok((bin, rows)), true) = (found, s.seq[at] == seq) else {
                        return;
                    };
                    if let Some(doc) = s.doc.as_mut().filter(|d| Arc::ptr_eq(&d.bin, &bin)) {
                        doc.functions = Held::new(rows);
                    }
                },
            );
        }
        Nav::Symbols => {
            let (all, kind, query) = (doc.symbols.clone(), s.sym_filter, s.symbol_query.clone());
            app.spawn(
                async move {
                    tokio::task::spawn_blocking(move || {
                        let rows = filter_symbols(&bin, &all, kind, &query);
                        (bin, rows)
                    })
                    .await
                },
                move |app, _, found| {
                    let s = &mut app.reverse;
                    let (Ok((bin, rows)), true) = (found, s.seq[at] == seq) else {
                        return;
                    };
                    if let Some(doc) = s.doc.as_mut().filter(|d| Arc::ptr_eq(&d.bin, &bin)) {
                        doc.sym_rows = Held::new(rows);
                        s.chosen_symbol = None;
                    }
                },
            );
        }
        Nav::Strings => {
            let (enc, query) = (s.string_enc, s.string_query.clone());
            app.spawn(
                async move {
                    tokio::task::spawn_blocking(move || {
                        let rows = filter_strings(&bin, enc, &query);
                        (bin, rows)
                    })
                    .await
                },
                move |app, _, found| {
                    let s = &mut app.reverse;
                    let (Ok((bin, rows)), true) = (found, s.seq[at] == seq) else {
                        return;
                    };
                    if let Some(doc) = s.doc.as_mut().filter(|d| Arc::ptr_eq(&d.bin, &bin)) {
                        doc.string_rows = Held::new(rows);
                        s.chosen_string = None;
                    }
                },
            );
        }
        Nav::Sections => {}
    }
}

fn set_function_query(app: &mut App, query: String) {
    app.reverse.function_query = query;
    refilter(app, Nav::Functions);
}

fn set_symbol_query(app: &mut App, query: String) {
    app.reverse.symbol_query = query;
    refilter(app, Nav::Symbols);
}

fn set_string_query(app: &mut App, query: String) {
    app.reverse.string_query = query;
    refilter(app, Nav::Strings);
}

fn set_sym_filter(app: &mut App, kind: SymFilter) {
    app.reverse.sym_filter = kind;
    refilter(app, Nav::Symbols);
}

fn set_string_enc(app: &mut App, enc: StringEnc) {
    app.reverse.string_enc = enc;
    refilter(app, Nav::Strings);
}

fn set_nav(app: &mut App, nav: Nav) {
    app.reverse.nav = nav;
}

// ---- Navigation ----------------------------------------------------------------------------

/// Put the cursor on `addr` and show the function holding it; `push` keeps the address left
/// for Back.
fn go(app: &mut App, addr: u64, push: bool) {
    let Some(doc) = &app.reverse.doc else {
        return;
    };
    if !doc.summary.arch.disassembles() {
        return;
    }
    let Some(start) = doc.bin.function_of(addr) else {
        app.toast(
            Tone::Warning,
            app.format(
                "reverse.not_in_function",
                &[("address", &format!("0x{addr:x}"))],
            ),
        );
        return;
    };
    let s = &mut app.reverse;
    if push && let Some(cur) = s.cursor.filter(|&c| c != addr) {
        s.back.push(cur);
        if s.back.len() > MAX_HISTORY {
            s.back.remove(0);
        }
        s.forward.clear();
    }
    s.cursor = Some(addr);
    match &s.function {
        Some(f) if f.start == start => {
            s.listing_page = page_of(f, addr);
            // Back on the function shown: a read still on its way for another is dropped.
            if s.pending_function.take().is_some() {
                s.function_seq += 1;
            }
        }
        _ if s.pending_function == Some(start) => {}
        _ => load_function(app, start),
    }
    refresh_xrefs(app);
}

/// The Listing page that holds `addr`.
fn page_of(f: &Function, addr: u64) -> usize {
    f.lines.partition_point(|l| l.addr < addr) / LISTING_PAGE
}

/// Go to `addr` and show it in the Listing.
fn go_to_listing(app: &mut App, addr: u64) {
    go(app, addr, true);
    if app.reverse.cursor == Some(addr) {
        app.reverse.tab = Tab::Listing;
    }
}

/// A function of the navigator was chosen: show it in the code view in use.
fn show_function(app: &mut App, addr: u64) {
    go(app, addr, true);
    if app.reverse.cursor == Some(addr) && !app.reverse.tab.code() {
        app.reverse.tab = Tab::Listing;
    }
}

fn set_cursor(app: &mut App, addr: u64) {
    app.reverse.cursor = Some(addr);
    refresh_xrefs(app);
}

fn go_back(app: &mut App) {
    let s = &mut app.reverse;
    let Some(addr) = s.back.pop() else { return };
    if let Some(cur) = s.cursor {
        s.forward.push(cur);
    }
    go(app, addr, false);
}

fn go_forward(app: &mut App) {
    let s = &mut app.reverse;
    let Some(addr) = s.forward.pop() else { return };
    if let Some(cur) = s.cursor {
        s.back.push(cur);
    }
    go(app, addr, false);
}

/// Read the listing and pseudo-C of the function at `start` off the UI thread; what is shown
/// stays until they arrive.
fn load_function(app: &mut App, start: u64) {
    let Some(doc) = &app.reverse.doc else {
        return;
    };
    let bin = doc.bin.clone();
    let project = doc.project.clone();
    let seq = request_function(&mut app.reverse, start);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || read_function(&bin, &project, start))
                .await
                .unwrap_or_else(|e| Function {
                    start,
                    listing_error: Some(e.to_string()),
                    decompile_error: Some(e.to_string()),
                    ..Function::default()
                })
        },
        move |app, _, f| function_read(&mut app.reverse, seq, f),
    );
}

/// Note a request for the function at `start`; returns its number.
fn request_function(s: &mut State, start: u64) -> u64 {
    s.function_seq += 1;
    s.pending_function = Some(start);
    s.function_seq
}

/// Show the function read for request `seq`, unless a later request or another binary
/// replaced it.
fn function_read(s: &mut State, seq: u64, f: Function) {
    if seq != s.function_seq {
        return;
    }
    s.pending_function = None;
    if let Some(addr) = s.cursor {
        s.listing_page = page_of(&f, addr);
    }
    s.function = Some(f);
}

fn read_function(bin: &Binary, project: &Project, start: u64) -> Function {
    let mut f = Function {
        start,
        ..Function::default()
    };
    match all_pages(|q| bin.disassemble_function(project, start, q)) {
        Ok(lines) => f.lines = lines,
        Err(e) => f.listing_error = Some(e.to_string()),
    }
    match bin.decompile_lines(project, start) {
        Ok(lines) => {
            let text = lines.join("\n");
            f.decompiled_version = ui::text_version(&text);
            f.decompiled = text.into();
        }
        Err(e) => f.decompile_error = Some(e.to_string()),
    }
    f
}

fn refresh_xrefs(app: &mut App) {
    let s = &mut app.reverse;
    let (Some(doc), Some(addr)) = (&s.doc, s.cursor) else {
        s.xrefs.clear();
        s.xrefs_total = 0;
        return;
    };
    match doc
        .bin
        .xrefs_to(&doc.project, addr, PagedReQuery::clamped(0, XREF_ROWS))
    {
        Ok(r) => {
            s.xrefs_total = r.total;
            s.xrefs = r.items;
        }
        Err(_) => {
            s.xrefs.clear();
            s.xrefs_total = 0;
        }
    }
}

// ---- Choosing a section, a string, a symbol ------------------------------------------------

/// Show the file bytes `start..start + len` in the Hex tab, the window opening on them.
fn show_bytes(app: &mut App, start: u64, len: u64) {
    let Some(doc) = &app.reverse.doc else { return };
    let end = doc.bin.file_len();
    let len = len.max(1).min(end.saturating_sub(start));
    let s = &mut app.reverse;
    s.hex.select = (len > 0).then_some((start, len));
    // Two rows of context above the selection.
    s.hex.base = (start & !(HEX_ROW - 1)).saturating_sub(2 * HEX_ROW);
    s.hex.goto_error = None;
    // The offset field shows where the window went.
    s.hex.goto = format!("{start:#x}");
    s.tab = Tab::Hex;
}

fn choose_section(app: &mut App, row: usize) {
    let Some(doc) = &app.reverse.doc else { return };
    let Some(entry) = nav::section_rows(doc).get(row) else {
        return;
    };
    let at = doc.bin.slice_start();
    let span = match entry {
        nav::SectionRow::Segment(i) => doc.segments.get(i).map(|s| (s.file_offset, s.file_size)),
        nav::SectionRow::Section(i) => doc.sections.get(i).map(|s| (s.file_offset, s.file_size)),
    };
    app.reverse.chosen_section = Some(row);
    if let Some((off, size)) = span.filter(|&(_, size)| size > 0) {
        show_bytes(app, at + off, size);
    }
}

fn choose_string(app: &mut App, row: usize) {
    let s = &mut app.reverse;
    let Some(doc) = &s.doc else { return };
    let Some(st) = doc
        .string_rows
        .get(row)
        .and_then(|&i| doc.bin.string_table().get(i as usize))
    else {
        return;
    };
    let (addr, len) = (st.addr, st.len);
    s.chosen_string = Some(row);
    s.string_xrefs = doc
        .bin
        .xrefs_to(&doc.project, addr, PagedReQuery::clamped(0, XREF_ROWS))
        .map(|r| r.items)
        .unwrap_or_default();
    if let Some(off) = doc.bin.file_offset_of(addr) {
        show_bytes(app, off, len);
    }
}

fn choose_symbol(app: &mut App, row: usize) {
    let s = &mut app.reverse;
    let Some(doc) = &s.doc else { return };
    let Some(sym) = doc
        .sym_rows
        .get(row)
        .and_then(|&i| doc.symbols.get(i as usize))
        .and_then(|&r| data::sym_view(&doc.bin, r))
    else {
        return;
    };
    let (addr, size) = (sym.addr, sym.size);
    let in_function = addr.filter(|&a| doc.bin.function_of(a).is_some());
    let offset = addr.and_then(|a| doc.bin.file_offset_of(a));
    s.chosen_symbol = Some(row);
    match (in_function, offset) {
        (Some(a), _) => go_to_listing(app, a),
        (None, Some(off)) => show_bytes(app, off, size.max(1)),
        (None, None) => {}
    }
}

/// Move the hex window to the offset typed in its field (hex, with or without `0x`).
fn goto_offset(app: &mut App) {
    let s = &mut app.reverse;
    let Some(doc) = &s.doc else { return };
    let typed = s.hex.goto.trim();
    let digits = typed
        .strip_prefix("0x")
        .or_else(|| typed.strip_prefix("0X"))
        .unwrap_or(typed);
    match u64::from_str_radix(digits, 16) {
        Ok(off) if off < doc.bin.file_len() => {
            s.hex.base = off & !(HEX_ROW - 1);
            s.hex.select = Some((off, 1));
            s.hex.goto_error = None;
        }
        Ok(_) => {
            let end = format!("0x{:x}", doc.bin.file_len().saturating_sub(1));
            let words = app.format("reverse.hex.ends_at", &[("offset", &end)]);
            app.reverse.hex.goto_error = Some(words);
        }
        Err(_) => app.reverse.hex.goto_error = Some(app.text("reverse.hex.type_offset")),
    }
}

/// Move the hex window a window earlier (`-1`) or later (`1`).
fn hex_window(app: &mut App, direction: i64) {
    let s = &mut app.reverse;
    let Some(doc) = &s.doc else { return };
    let last = doc.bin.file_len().saturating_sub(1) & !(HEX_ROW - 1);
    s.hex.base = if direction < 0 {
        s.hex.base.saturating_sub(HEX_WINDOW)
    } else {
        s.hex.base.saturating_add(HEX_WINDOW).min(last)
    };
}

// ---- Names and comments --------------------------------------------------------------------

/// Open the Rename or Comment popover on the cursor's address, filled with what it has now.
fn open_edit(app: &mut App, panel: Panel, on: bool) {
    let s = &mut app.reverse;
    if !on {
        if s.panel == panel {
            s.panel = Panel::None;
        }
        return;
    }
    let (Some(doc), Some(addr)) = (&s.doc, s.cursor) else {
        return;
    };
    s.edit_text = match panel {
        Panel::Rename => doc.bin.name_of(&doc.project, addr).unwrap_or_default(),
        _ => doc.project.comments.get(&addr).cloned().unwrap_or_default(),
    };
    s.edit_error = None;
    s.panel = panel;
}

/// Save the popover's name or comment to the project file off the UI thread (the save may
/// wait for another writer's lock and parses the project twice); the listing, pseudo-C and
/// lists show it once it is written.
fn save_edit(app: &mut App) {
    let Some(dir) = workspace_dir(app) else {
        return;
    };
    let unsaved = app.text("reverse.edit.not_saved");
    let s = &mut app.reverse;
    let rename = match s.panel {
        Panel::Rename => true,
        Panel::Comment => false,
        _ => return,
    };
    let (Some(doc), Some(addr), false) = (&s.doc, s.cursor, s.saving) else {
        return;
    };
    let bin = doc.bin.clone();
    let text = s.edit_text.trim().to_string();
    s.saving = true;
    s.edit_error = None;
    let for_save = bin.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                save_on_disk(&dir, for_save.blake3(), rename, addr, &text, &unsaved)
            })
            .await
            .map_err(|e| e.to_string())
        },
        move |app, _, joined| {
            let saved = joined
                .unwrap_or_else(|e| Err(app.format("reverse.edit.not_saved", &[("error", &e)])));
            edit_saved(app, &bin, saved);
        },
    );
}

/// Write one name (`rename`) or comment at `addr` onto the project file as it is now: names
/// an agent added over MCP since this binary was opened are kept.
fn save_on_disk(
    dir: &Path,
    blake3: &str,
    rename: bool,
    addr: u64,
    text: &str,
    unsaved: &str,
) -> Result<Project, String> {
    let edit = if rename {
        ReEdit::Rename(addr, text)
    } else {
        ReEdit::Comment(addr, text)
    };
    let root = WorkspaceRoot::open(dir).map_err(|e| unsaved.replace("{error}", &e.to_string()))?;
    save_re_edit(&root, blake3, edit).map_err(|e| e.to_string())
}

/// Show a save's result, unless another binary was opened since it started.
fn edit_saved(app: &mut App, bin: &Arc<Binary>, saved: Result<Project, String>) {
    let s = &mut app.reverse;
    s.saving = false;
    let Some(doc) = s.doc.as_mut().filter(|d| Arc::ptr_eq(&d.bin, bin)) else {
        return;
    };
    match saved {
        Ok(project) => doc.project = project,
        Err(e) => {
            s.edit_error = Some(e);
            return;
        }
    }
    s.panel = Panel::None;
    s.edit_error = None;
    if let Some(start) = s.function.as_ref().map(|f| f.start) {
        load_function(app, start);
    }
    refilter(app, Nav::Functions);
    refresh_xrefs(app);
}

/// The island header's tools: back and forward through the listing, and Open binary.
pub fn header_tools(app: &App, _cx: &Cx) -> ui::HeaderTools<App> {
    let s = &app.reverse;
    let tools = ui::header_tools("reverse-tools").primary(
        "reverse-open",
        &app.text("reverse.open_binary"),
        Some(weft::Builtin::Folder),
        app.host.is_none(),
        |app: &mut App, _| {
            let on = app.reverse.panel != Panel::Open;
            toggle_open_panel(app, on);
        },
    );
    // Back and forward walk a listing: with no binary open there is none.
    if s.doc.is_none() {
        return tools;
    }
    tools
        .tool(
            "reverse-back",
            &app.text("reverse.back"),
            weft::Builtin::ArrowLeft,
            s.back.is_empty(),
            |app, _| go_back(app),
        )
        .tool(
            "reverse-forward",
            &app.text("reverse.forward"),
            weft::Builtin::ArrowRight,
            s.forward.is_empty(),
            |app, _| go_forward(app),
        )
}

#[cfg(test)]
mod tests;
