//! Reverse Engineering: a CodeBrowser for one binary from the workspace folder. The engine is
//! `penta_core::re` (loading, disassembly, functions, references, strings, pseudo-C); this
//! pane reads the file through `penta_policy::WorkspaceRoot`, analyses it off the UI thread
//! with progress and cancel, and keeps the names and comments in `re/<blake3>.json` in the
//! workspace, saved through `penta_plugins::save_re_edit` like the MCP `re_*` tools, so an
//! edit here keeps the names an agent added there. A function's listing and pseudo-C are
//! read off the UI thread too.

mod view;

use std::path::Path;
use std::sync::Arc;

use penta_core::re::{
    Binary, Control, Export, Import, ListingLine, MAX_RE_BINARY_BYTES, Project, ReError, Section,
    Stage, StringInfo, Summary, XrefInfo,
};
use penta_core::static_re::{MAX_RE_PAGE_LIMIT, PagedReQuery, PagedReResult};
use penta_plugins::{ReEdit, load_re_project, save_re_edit};
use penta_policy::{FsConfinementError, WorkspaceRoot};
use weft::kit::Tone;
use weft::{Act, Cx, El, FileChoice};

use crate::App;
use crate::panes::notes::{WorkspaceFileEntry, list_confined_workspace_files};
use crate::ui;

pub use view::view;

/// The header's sections.
const SECTIONS: [&str; 5] = [
    "Listing",
    "Decompiler",
    "Strings",
    "Imports and exports",
    "Sections",
];
/// Listing lines drawn at a time; the rest are a page away.
const LISTING_PAGE: usize = 200;
/// Functions, strings and symbols listed at a time; a search narrows the rest.
const LIST_ROWS: usize = 200;
/// References listed for one address.
const XREF_ROWS: usize = 200;
/// Addresses kept for Back.
const MAX_HISTORY: usize = 256;
/// The native file panel's tag (`panes::on_file_choice`).
const FILE_TAG: &str = "reverse-open-file";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Listing,
    Decompiler,
    Strings,
    Symbols,
    Sections,
}

impl Tab {
    const ALL: [Tab; 5] = [
        Tab::Listing,
        Tab::Decompiler,
        Tab::Strings,
        Tab::Symbols,
        Tab::Sections,
    ];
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
        path: String,
        control: Arc<Control>,
        progress: (Stage, u64, u64),
    },
    Failed {
        path: String,
        message: String,
    },
}

/// An import or an export, as the Imports and exports table lists them.
#[derive(Clone, Debug)]
struct Symbol {
    export: bool,
    name: String,
    library: Option<String>,
    /// Where a press goes: an export's address, an import's stub.
    addr: Option<u64>,
    /// An import's slot.
    slot: Option<u64>,
}

/// The open binary and everything read from it once.
struct Doc {
    path: String,
    bin: Arc<Binary>,
    project: Project,
    summary: Summary,
    strings: Vec<StringInfo>,
    symbols: Vec<Symbol>,
    sections: Vec<Section>,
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

#[derive(Default)]
pub struct State {
    tab: Tab,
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
    /// The functions the search finds (the first [`LIST_ROWS`]) and how many it finds.
    function_rows: Vec<(u64, String, u64)>,
    function_total: usize,
    string_query: String,
    chosen_string: Option<u64>,
    string_xrefs: Vec<XrefInfo>,
    symbol_query: String,
    panel: Panel,
    edit_text: String,
    edit_error: Option<String>,
    /// A name or comment is being written off the UI thread.
    saving: bool,
    files: Option<Result<Vec<WorkspaceFileEntry>, String>>,
    file_query: String,
    splits: ui::Splits,
}

pub fn opened(_app: &mut App, _act: &mut Act) {}

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    let at = Tab::ALL
        .iter()
        .position(|t| *t == app.reverse.tab)
        .unwrap_or(0);
    super::sections("reverse-tabs", SECTIONS, at)
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    if let Some(&tab) = Tab::ALL.get(index) {
        app.reverse.tab = tab;
        app.reverse.panel = Panel::None;
    }
}

// ---- Opening a binary ----------------------------------------------------------------------

fn workspace_dir(app: &App) -> Option<std::path::PathBuf> {
    app.host.as_ref().map(|h| h.workspace_dir.clone())
}

/// Show or hide the Open binary popover; opening it lists the workspace folder's files.
fn toggle_open_panel(app: &mut App, on: bool) {
    let s = &mut app.reverse;
    if !on {
        if s.panel == Panel::Open {
            s.panel = Panel::None;
        }
        return;
    }
    s.panel = Panel::Open;
    s.file_query.clear();
    let files = match workspace_dir(app) {
        Some(dir) => list_confined_workspace_files(&dir).map(|files| {
            files
                .into_iter()
                .filter(|f| !f.path.starts_with("re/"))
                .collect()
        }),
        None => Err("No workspace is open.".to_string()),
    };
    app.reverse.files = Some(files);
}

/// The native file panel answered: a file inside the workspace folder opens; one outside it
/// is refused, as every read goes through the workspace root.
pub fn on_file_choice(app: &mut App, _act: &mut Act, choice: &FileChoice) {
    if choice.tag != FILE_TAG {
        return;
    }
    let Some(path) = choice.paths.first() else {
        return;
    };
    let Some(dir) = workspace_dir(app) else {
        return;
    };
    app.reverse.panel = Panel::None;
    match relative_to(&dir, path) {
        Some(rel) => open_path(app, rel),
        None => {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            app.reverse.load = Load::Failed {
                path: name.clone(),
                message: format!(
                    "{name} is outside this workspace folder. Copy it into {} and open it from there.",
                    dir.display()
                ),
            };
        }
    }
}

/// `path` relative to `dir` with `/` separators, when it lies inside it.
fn relative_to(dir: &Path, path: &Path) -> Option<String> {
    let dir = dir.canonicalize().ok()?;
    let path = path.canonicalize().ok()?;
    let rel = path.strip_prefix(&dir).ok()?;
    let parts: Option<Vec<&str>> = rel.components().map(|c| c.as_os_str().to_str()).collect();
    let rel = parts?.join("/");
    (!rel.is_empty()).then_some(rel)
}

/// Read `rel` from the workspace folder and analyse it off the UI thread.
fn open_path(app: &mut App, rel: String) {
    let Some(dir) = workspace_dir(app) else {
        return;
    };
    let control = Arc::new(Control::default());
    app.reverse.panel = Panel::None;
    app.reverse.load = Load::Running {
        path: rel.clone(),
        control: control.clone(),
        progress: control.progress(),
    };
    let ctl = control.clone();
    let path = rel.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || analyse(&dir, &path, &ctl))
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
                Ok(doc) => {
                    app.reverse.load = Load::Idle;
                    install(app, doc);
                }
                Err(message) => app.reverse.load = Load::Failed { path: rel, message },
            }
        },
    );
}

/// Every page of a paged engine query, in order.
fn all_pages<T>(
    mut page: impl FnMut(PagedReQuery) -> Result<PagedReResult<T>, ReError>,
) -> Result<Vec<T>, ReError> {
    let mut out = Vec::new();
    loop {
        let r = page(PagedReQuery::clamped(out.len(), MAX_RE_PAGE_LIMIT))?;
        let more = r.has_more && !r.items.is_empty();
        out.extend(r.items);
        if !more {
            return Ok(out);
        }
    }
}

fn analyse(dir: &Path, rel: &str, ctl: &Control) -> Result<Doc, String> {
    let root = WorkspaceRoot::open(dir).map_err(|e| e.to_string())?;
    let bytes = root
        .read_bytes(rel, MAX_RE_BINARY_BYTES as u64)
        .map_err(|e| match e {
            FsConfinementError::Io(io) if io.kind() == std::io::ErrorKind::NotFound => {
                format!("{rel} no longer exists in the workspace folder.")
            }
            other => other.to_string(),
        })?;
    let bin = Binary::analyze(bytes, ctl).map_err(|e| e.to_string())?;
    let project = load_re_project(&root, bin.blake3()).map_err(|e| e.to_string())?;
    let strings = all_pages(|q| bin.strings(None, q)).map_err(|e| e.to_string())?;
    let imports: Vec<Import> = all_pages(|q| bin.imports(q)).map_err(|e| e.to_string())?;
    let exports: Vec<Export> = all_pages(|q| bin.exports(q)).map_err(|e| e.to_string())?;
    let sections = all_pages(|q| bin.sections(q)).map_err(|e| e.to_string())?;
    let symbols = imports
        .into_iter()
        .map(|i| Symbol {
            export: false,
            name: i.name,
            library: i.library,
            addr: i.stub,
            slot: i.slot,
        })
        .chain(exports.into_iter().map(|e| Symbol {
            export: true,
            name: e.name,
            library: None,
            addr: Some(e.addr),
            slot: None,
        }))
        .collect();
    Ok(Doc {
        path: rel.to_string(),
        summary: bin.summary(),
        bin: Arc::new(bin),
        project,
        strings,
        symbols,
        sections,
    })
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
    if let Load::Failed { path, .. } = &app.reverse.load {
        let path = path.clone();
        open_path(app, path);
    }
}

fn install(app: &mut App, doc: Doc) {
    let first = doc
        .summary
        .entry
        .filter(|&e| doc.bin.function_of(e).is_some())
        .or_else(|| {
            doc.bin
                .functions(&doc.project, None, PagedReQuery::clamped(0, 1))
                .ok()
                .and_then(|r| r.items.first().map(|f| f.addr))
        });
    let s = &mut app.reverse;
    *s = State {
        tab: s.tab,
        splits: std::mem::take(&mut s.splits),
        doc: Some(doc),
        // Kept so that a function read for the previous binary is not taken for this one's.
        function_seq: s.function_seq,
        ..State::default()
    };
    refilter_functions(app);
    if let Some(addr) = first {
        go(app, addr, false);
    }
}

// ---- Navigation ----------------------------------------------------------------------------

/// Put the cursor on `addr` and show the function holding it; `push` keeps the address left
/// for Back.
fn go(app: &mut App, addr: u64, push: bool) {
    let Some(doc) = &app.reverse.doc else {
        return;
    };
    let Some(start) = doc.bin.function_of(addr) else {
        app.toast(
            Tone::Warning,
            format!("0x{addr:x} is not inside a function the analysis found."),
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

fn refilter_functions(app: &mut App) {
    let s = &mut app.reverse;
    let Some(doc) = &s.doc else { return };
    let filter = s.function_query.trim();
    match doc.bin.functions(
        &doc.project,
        (!filter.is_empty()).then_some(filter),
        PagedReQuery::clamped(0, LIST_ROWS),
    ) {
        Ok(r) => {
            s.function_total = r.total;
            s.function_rows = r
                .items
                .into_iter()
                .map(|f| (f.addr, f.name, f.size))
                .collect();
        }
        Err(_) => {
            s.function_total = 0;
            s.function_rows.clear();
        }
    }
}

fn set_function_query(app: &mut App, query: String) {
    app.reverse.function_query = query;
    refilter_functions(app);
}

fn choose_string(app: &mut App, addr: u64) {
    let s = &mut app.reverse;
    let Some(doc) = &s.doc else { return };
    s.chosen_string = Some(addr);
    s.string_xrefs = doc
        .bin
        .xrefs_to(&doc.project, addr, PagedReQuery::clamped(0, XREF_ROWS))
        .map(|r| r.items)
        .unwrap_or_default();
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
                save_on_disk(&dir, for_save.blake3(), rename, addr, &text)
            })
            .await
            .unwrap_or_else(|e| Err(format!("The project file could not be saved: {e}")))
        },
        move |app, _, saved| edit_saved(app, &bin, saved),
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
) -> Result<Project, String> {
    let edit = if rename {
        ReEdit::Rename(addr, text)
    } else {
        ReEdit::Comment(addr, text)
    };
    let root = WorkspaceRoot::open(dir)
        .map_err(|e| format!("The project file could not be saved: {e}"))?;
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
    refilter_functions(app);
    refresh_xrefs(app);
    if let Some(addr) = app.reverse.chosen_string {
        choose_string(app, addr);
    }
}

/// The island header's actions (`panes::header_actions`): open a binary, Back and Forward.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let s = &app.reverse;
    let busy = matches!(s.load, Load::Running { .. });
    vec![
        ui::chrome_button("reverse-open", "Open binary", weft::Builtin::Folder)
            .disabled(busy || app.host.is_none())
            .on_press(|app: &mut App, _| {
                let on = app.reverse.panel != Panel::Open;
                toggle_open_panel(app, on);
            })
            .build(cx)
            .tooltip("Open binary"),
        ui::chrome_button("reverse-back", "Back", weft::Builtin::ArrowLeft)
            .disabled(s.back.is_empty())
            .on_press(|app: &mut App, _| go_back(app))
            .build(cx)
            .tooltip("Back"),
        ui::chrome_button("reverse-forward", "Forward", weft::Builtin::ArrowRight)
            .disabled(s.forward.is_empty())
            .on_press(|app: &mut App, _| go_forward(app))
            .build(cx)
            .tooltip("Forward"),
    ]
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_chosen_file_counts_only_inside_the_workspace_folder() {
        let base = std::env::temp_dir().join(format!("penta-reverse-rel-{}", std::process::id()));
        let ws = base.join("ws");
        std::fs::create_dir_all(ws.join("bin")).unwrap();
        std::fs::write(ws.join("bin/tool"), b"x").unwrap();
        std::fs::write(base.join("outside"), b"x").unwrap();
        assert_eq!(
            relative_to(&ws, &ws.join("bin/tool")).as_deref(),
            Some("bin/tool")
        );
        assert_eq!(
            relative_to(&ws, &ws.join("bin/../bin/tool")).as_deref(),
            Some("bin/tool")
        );
        assert_eq!(relative_to(&ws, &base.join("outside")), None);
        assert_eq!(relative_to(&ws, &ws.join("bin/../../outside")), None);
        assert_eq!(relative_to(&ws, &ws), None);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("outside"), ws.join("link")).unwrap();
            assert_eq!(relative_to(&ws, &ws.join("link")), None);
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn every_page_is_read_in_order() {
        let data: Vec<usize> = (0..450).collect();
        let pages = all_pages(|q| {
            let end = (q.offset + q.limit).min(data.len());
            Ok(PagedReResult {
                total: data.len(),
                offset: q.offset,
                limit: q.limit,
                has_more: end < data.len(),
                items: data[q.offset..end].to_vec(),
                binary_blake3: String::new(),
            })
        })
        .unwrap();
        assert_eq!(pages, data);
    }

    #[test]
    fn a_function_read_for_an_older_request_is_dropped() {
        let mut s = State::default();
        let shown = |start| Function {
            start,
            ..Function::default()
        };
        let a = request_function(&mut s, 0x1000);
        let b = request_function(&mut s, 0x2000);
        // A arrives after B was asked for: the pane waits for B.
        function_read(&mut s, a, shown(0x1000));
        assert!(s.function.is_none());
        assert_eq!(s.pending_function, Some(0x2000));
        function_read(&mut s, b, shown(0x2000));
        assert_eq!(s.function.as_ref().map(|f| f.start), Some(0x2000));
        assert_eq!(s.pending_function, None);
    }

    #[test]
    fn a_rename_here_keeps_the_names_an_agent_saved_since_the_binary_was_opened() {
        use crate::backend::workspace_catalog::create_workspace_dir;
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reverse/hello");
        std::fs::copy(&fixture, dir.join("hello")).unwrap();
        let mut app = App::new(&dir, true);
        let doc = analyse(&dir, "hello", &Control::default()).unwrap();
        let blake3 = doc.bin.blake3().to_string();
        let funcs = doc
            .bin
            .functions(&doc.project, None, PagedReQuery::clamped(0, 2))
            .unwrap()
            .items;
        let (agent_addr, here_addr) = (funcs[0].addr, funcs[1].addr);
        app.reverse.doc = Some(doc);

        // An MCP client names one function after the pane read the project.
        let root = WorkspaceRoot::open(&dir).unwrap();
        save_re_edit(&root, &blake3, ReEdit::Rename(agent_addr, "agent_named")).unwrap();

        app.reverse.cursor = Some(here_addr);
        app.reverse.panel = Panel::Rename;
        let bin = app.reverse.doc.as_ref().unwrap().bin.clone();
        let saved = save_on_disk(&dir, &blake3, true, here_addr, "pane_named");
        edit_saved(&mut app, &bin, saved);
        assert_eq!(app.reverse.edit_error, None);
        assert_eq!(app.reverse.panel, Panel::None);

        let on_disk = load_re_project(&root, &blake3).unwrap();
        assert_eq!(
            on_disk.names.get(&agent_addr).map(String::as_str),
            Some("agent_named")
        );
        assert_eq!(
            on_disk.names.get(&here_addr).map(String::as_str),
            Some("pane_named")
        );
        assert_eq!(app.reverse.doc.as_ref().map(|d| &d.project), Some(&on_disk));
    }

    #[test]
    fn a_save_that_finishes_after_another_binary_opened_changes_nothing_shown() {
        use crate::backend::workspace_catalog::create_workspace_dir;
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reverse/hello");
        std::fs::copy(&fixture, dir.join("hello")).unwrap();
        let mut app = App::new(&dir, true);
        let started_on = analyse(&dir, "hello", &Control::default()).unwrap();
        let blake3 = started_on.bin.blake3().to_string();
        let addr = started_on
            .bin
            .functions(&started_on.project, None, PagedReQuery::clamped(0, 1))
            .unwrap()
            .items[0]
            .addr;
        let old_bin = started_on.bin.clone();
        // The save started on one load; the binary was opened again before it finished.
        app.reverse.doc = Some(analyse(&dir, "hello", &Control::default()).unwrap());
        app.reverse.panel = Panel::Rename;
        app.reverse.saving = true;
        let saved = save_on_disk(&dir, &blake3, true, addr, "late_name");
        edit_saved(&mut app, &old_bin, saved);
        assert!(!app.reverse.saving);
        assert_eq!(app.reverse.panel, Panel::Rename);
        assert!(
            app.reverse
                .doc
                .as_ref()
                .is_some_and(|d| d.project.names.is_empty())
        );
    }
}
