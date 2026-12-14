//! Notes & Files pane:
//! - Engagement Notes (`notes.md`) loaded/saved strictly via `penta_policy::WorkspaceRoot` (4 MiB cap)
//!   with Edit / Split / Preview (`weft::md::Markdown` + `weft::kit::Mdx`)
//! - Confined Workspace Files explorer (create, read, edit, save, delete; blocks traversal, symlinks,
//!   and reserved internal workspace files)
//! - Offline Security Knowledge Base (`penta_agent::search_knowledge`) with a framework select
//!   and detail viewer
//! - Methodology Playbook Skills (`penta_agent::list_playbook_skills` / `save_playbook_skill`)
//!   with `SKILL.md` authoring and live Markdown preview

use std::path::{Component, Path, PathBuf};

use penta_agent::{
    KnowledgeEntry, PlaybookSkill, list_playbook_skills, save_playbook_skill, search_knowledge,
};
use penta_policy::{EntryKind, FsConfinementError, WorkspaceRoot};
use weft::kit::{Banner, Mdx, Tone};
use weft::md::{CodeHeader, Markdown, MdStyle, Quote, TableRules};
use weft::{Act, Align, Builtin, Cx, El, Role, col, el, row, wrap_row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, space};

/// Hard size cap for workspace notes and text files (4 MiB).
pub const MAX_WORKSPACE_FILE_BYTES: usize = 4 * 1024 * 1024;
const NOTES_FILE_PATH: &str = "notes.md";
const DEFAULT_NOTES_TEMPLATE: &str = "# Engagement Notes\n\n\
## Scope & Objectives\n\
- Document authorized targets, test accounts, and key hypotheses here.\n\n\
## Observations\n\
- Capture verified findings, anomalies, and follow-up tasks.\n";

const TAB_LABELS: [&str; 4] = [
    "Engagement Notes",
    "Workspace Files",
    "Knowledge Base",
    "Playbook Skills",
];

const EDITOR_MODE_LABELS: [&str; 3] = ["Edit", "Split", "Preview"];

const KB_FRAMEWORKS: [(&str, &str); 8] = [
    ("all", "All"),
    ("OWASP ASVS", "OWASP ASVS"),
    ("OWASP Top 10", "OWASP Top 10"),
    ("OWASP API", "OWASP API"),
    ("OWASP LLM", "OWASP LLM"),
    ("CWE", "CWE"),
    ("WSTG", "WSTG"),
    ("ATT&CK", "ATT&CK"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NotesTab {
    #[default]
    EngagementNotes,
    WorkspaceFiles,
    KnowledgeBase,
    PlaybookSkills,
}

impl NotesTab {
    fn index(self) -> usize {
        match self {
            Self::EngagementNotes => 0,
            Self::WorkspaceFiles => 1,
            Self::KnowledgeBase => 2,
            Self::PlaybookSkills => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::WorkspaceFiles,
            2 => Self::KnowledgeBase,
            3 => Self::PlaybookSkills,
            _ => Self::EngagementNotes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EditorMode {
    Edit,
    #[default]
    Split,
    Preview,
}

impl EditorMode {
    fn index(self) -> usize {
        match self {
            Self::Edit => 0,
            Self::Split => 1,
            Self::Preview => 2,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            0 => Self::Edit,
            2 => Self::Preview,
            _ => Self::Split,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenMenu {
    NotesMode,
    SkillMode,
    KbFramework,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceFileEntry {
    pub path: String,
    pub bytes: u64,
}

// ---- Confined Workspace Filesystem Helpers ------------------------------------------------

fn is_reserved_workspace_segment(segment: &str, is_first: bool) -> bool {
    let lower = segment.to_ascii_lowercase();
    if is_first && lower == "blobs" {
        return true;
    }
    lower == "penta.yaml"
        || lower.starts_with(".penta-vault")
        || lower.ends_with(".db")
        || lower.ends_with("-wal")
        || lower.ends_with("-shm")
        || lower.ends_with("-journal")
        || lower.contains(".db-")
        || lower.ends_with(".sqlite")
        || lower.contains(".sqlite-")
}

/// Strictly validate a user-supplied relative path inside the workspace.
/// Blocks traversal, absolute paths, backslashes, drive prefixes, control characters,
/// and reserved internal files (`blobs/`, `penta.yaml`, `.penta-vault*`, `*.db*`, `*.sqlite*`).
pub fn validate_workspace_user_rel_path(rel_path: &str) -> Result<PathBuf, String> {
    if rel_path.is_empty() {
        return Err("Refused empty workspace path.".to_string());
    }
    if rel_path.trim() != rel_path {
        return Err("Refused workspace path with leading or trailing whitespace.".to_string());
    }
    if rel_path.chars().any(|c| c.is_control() || c == '\0') {
        return Err("Refused workspace path containing control or NUL characters.".to_string());
    }
    if rel_path.contains('\\') {
        return Err("Refused workspace path containing backslashes.".to_string());
    }
    if rel_path.starts_with('/') || rel_path.ends_with('/') || rel_path.contains("//") {
        return Err("Refused absolute or non-canonical workspace path.".to_string());
    }

    let raw_segments: Vec<&str> = rel_path.split('/').collect();
    if let Some(first) = raw_segments.first() {
        let bytes = first.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err("Refused drive-prefixed workspace path.".to_string());
        }
    }
    for (idx, seg) in raw_segments.iter().enumerate() {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(format!(
                "Refused non-normal workspace path component '{seg}'."
            ));
        }
        if is_reserved_workspace_segment(seg, idx == 0) {
            return Err(format!(
                "Refused reserved internal workspace path '{rel_path}'."
            ));
        }
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| "Refused non-UTF-8 workspace path.".to_string())?;
                clean.push(s);
            }
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => {
                return Err(format!("Refused non-normal workspace path '{rel_path}'."));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err("Refused empty workspace path.".to_string());
    }
    Ok(clean)
}

/// Validate that a file payload fits within the 4 MiB bound.
pub fn validate_workspace_file_size(byte_len: usize) -> Result<(), String> {
    if byte_len > MAX_WORKSPACE_FILE_BYTES {
        return Err(format!(
            "Workspace file payload ({byte_len} bytes) exceeds 4 MiB limit ({MAX_WORKSPACE_FILE_BYTES} bytes)."
        ));
    }
    Ok(())
}

/// Read a confined text file strictly through `penta_policy::WorkspaceRoot` with 4 MiB cap.
/// `None` when the file does not exist; every other failure is an error.
pub fn read_confined_workspace_file(
    workspace_dir: &Path,
    rel_path: &str,
) -> Result<Option<String>, String> {
    let clean = validate_workspace_user_rel_path(rel_path)?;
    let root = WorkspaceRoot::open(workspace_dir).map_err(|e| e.to_string())?;
    let text = match root.read_to_string(&clean) {
        Ok(text) => text,
        Err(FsConfinementError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(e.to_string()),
    };
    validate_workspace_file_size(text.len())?;
    Ok(Some(text))
}

/// Create an empty confined file; refuses a path that already holds a file.
pub fn create_confined_workspace_file(workspace_dir: &Path, rel_path: &str) -> Result<(), String> {
    if read_confined_workspace_file(workspace_dir, rel_path)?.is_some() {
        return Err(format!("'{rel_path}' already exists."));
    }
    write_confined_workspace_file(workspace_dir, rel_path, "")
}

/// Write a confined text file strictly through `penta_policy::WorkspaceRoot` with 4 MiB cap.
pub fn write_confined_workspace_file(
    workspace_dir: &Path,
    rel_path: &str,
    content: &str,
) -> Result<(), String> {
    let clean = validate_workspace_user_rel_path(rel_path)?;
    validate_workspace_file_size(content.len())?;
    let root = WorkspaceRoot::open(workspace_dir).map_err(|e| e.to_string())?;
    root.write_bytes(&clean, content.as_bytes())
        .map_err(|e| e.to_string())
}

/// The deepest folder the file list walks into, and the most files it lists.
const MAX_LIST_DEPTH: usize = 4;
const MAX_LISTED_FILES: usize = 500;
/// How many entries of one folder are read: room for the folders and skipped names among them.
const MAX_DIR_ENTRIES: usize = 4 * MAX_LISTED_FILES;

/// List non-reserved, non-symlink files inside `workspace_dir`, through
/// `penta_policy::WorkspaceRoot` (symlinks are never listed or entered).
pub fn list_confined_workspace_files(
    workspace_dir: &Path,
) -> Result<Vec<WorkspaceFileEntry>, String> {
    let root = WorkspaceRoot::open(workspace_dir)
        .map_err(|e| format!("Failed to open workspace root: {e}"))?;
    let mut out = Vec::new();
    collect_confined_dir(&root, None, 0, &mut out)?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn collect_confined_dir(
    root: &WorkspaceRoot,
    prefix: Option<&str>,
    depth: usize,
    out: &mut Vec<WorkspaceFileEntry>,
) -> Result<(), String> {
    let entries = root
        .read_dir(prefix.map(Path::new), MAX_DIR_ENTRIES)
        .map_err(|e| e.to_string())?;
    for entry in entries {
        if out.len() >= MAX_LISTED_FILES {
            break;
        }
        let rel_path = match prefix {
            Some(p) => format!("{p}/{}", entry.name),
            None => entry.name,
        };
        if validate_workspace_user_rel_path(&rel_path).is_err() {
            continue;
        }
        match entry.kind {
            EntryKind::Dir if depth < MAX_LIST_DEPTH => {
                // A folder that cannot be read is left out, not the whole list.
                let _ = collect_confined_dir(root, Some(&rel_path), depth + 1, out);
            }
            EntryKind::Dir => {}
            EntryKind::File => out.push(WorkspaceFileEntry {
                path: rel_path,
                bytes: entry.len,
            }),
        }
    }
    Ok(())
}

/// Delete a single regular, non-symlink user file inside `workspace_dir` through
/// `penta_policy::WorkspaceRoot`. `false` when there is no such file.
pub fn delete_confined_workspace_file(
    workspace_dir: &Path,
    rel_path: &str,
) -> Result<bool, String> {
    let clean_rel = validate_workspace_user_rel_path(rel_path)?;
    let root = WorkspaceRoot::open(workspace_dir).map_err(|e| e.to_string())?;
    match root.remove_file(&clean_rel) {
        Ok(()) => Ok(true),
        Err(FsConfinementError::Io(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::IsADirectory
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Search `penta_agent::search_knowledge` with support for both native frameworks
/// (`CWE`, `WSTG`, `ATT&CK`) and OWASP topical views (`OWASP ASVS`, `OWASP Top 10`,
/// `OWASP API`, `OWASP LLM`).
pub fn query_knowledge_base(query: &str, framework_chip: &str) -> Vec<KnowledgeEntry> {
    let trimmed = query.trim();
    match framework_chip {
        "all" | "" => search_knowledge(trimmed, None, 50),
        "CWE" | "WSTG" | "ATT&CK" => search_knowledge(trimmed, Some(framework_chip), 50),
        "OWASP ASVS" => {
            let direct = search_knowledge(trimmed, Some("OWASP ASVS"), 50);
            if !direct.is_empty() {
                return direct;
            }
            let combined = if trimmed.is_empty() {
                "auth session headers input validation".to_string()
            } else {
                trimmed.to_string()
            };
            search_knowledge(&combined, Some("WSTG"), 50)
        }
        "OWASP Top 10" => {
            let direct = search_knowledge(trimmed, Some("OWASP Top 10"), 50);
            if !direct.is_empty() {
                return direct;
            }
            search_knowledge(trimmed, Some("CWE"), 50)
        }
        "OWASP API" => {
            let direct = search_knowledge(trimmed, Some("OWASP API"), 50);
            if !direct.is_empty() {
                return direct;
            }
            let combined = if trimmed.is_empty() {
                "api bola idor ssrf jwt".to_string()
            } else {
                format!("{trimmed} api")
            };
            search_knowledge(&combined, None, 50)
        }
        "OWASP LLM" => {
            let direct = search_knowledge(trimmed, Some("OWASP LLM"), 50);
            if !direct.is_empty() {
                return direct;
            }
            let combined = if trimmed.is_empty() {
                "injection credentials authorization".to_string()
            } else {
                trimmed.to_string()
            };
            search_knowledge(&combined, None, 50)
        }
        other => search_knowledge(trimmed, Some(other), 50),
    }
}

fn notes_prose() -> weft::Prose {
    let mut p = weft::Theme::penta_dark().prose;
    p.gap = space::MD;
    p.gap_tight = space::XS;
    p.indent = 0.0;
    p.h1 = weft::TextSize {
        size: 22.0,
        line: 28.0,
    };
    p.h2 = weft::TextSize {
        size: 17.0,
        line: 24.0,
    };
    p.h3 = weft::TextSize {
        size: 15.0,
        line: 20.0,
    };
    p.h4 = weft::TextSize {
        size: 13.0,
        line: 18.0,
    };
    p.h5 = weft::TextSize {
        size: 13.0,
        line: 18.0,
    };
    p.h6 = weft::TextSize {
        size: 12.0,
        line: 16.0,
    };
    p.heading_weight = ui::tokens::SEMIBOLD;
    p.quote_pad_x = space::MD;
    p.quote_pad_y = space::MD;
    p.code_pad_x = space::MD;
    p.code_pad_y = space::MD;
    // A table is a grid: its first column's words sit on the inset, `inset` between columns.
    p.cell_pad = weft::Edges {
        top: space::XS,
        right: space::LG,
        bottom: space::XS,
        left: 0.0,
    };
    p
}

/// How rendered Markdown draws inside an island: a table is ruled under its head only (no
/// outer border round a grid) and a block of code is a tinted well with no frame of its own.
const MD_STYLE: MdStyle = MdStyle {
    quote: Quote::Bar,
    code_border: false,
    code_header: CodeHeader::Always,
    table_rules: TableRules::HeadLine,
};

/// A Markdown document drawn on the app's type scale; Tools' guides use it too.
pub(crate) fn new_markdown_doc(key: &str, source: &str) -> Markdown<App> {
    let clean = ui::text::sanitize_display(source);
    let mut md = Mdx::<App>::kit().apply(
        Markdown::new()
            .key(key)
            .wrap_code(true)
            .prose(notes_prose())
            .style(MD_STYLE)
            .ease(false),
    );
    md.set(&clean);
    md
}

// ---- State --------------------------------------------------------------------------------

pub struct State {
    loaded: bool,
    tab: NotesTab,
    open: Option<OpenMenu>,
    // Engagement Notes
    notes_text: String,
    notes_dirty: bool,
    /// Why Save is refused: notes.md has not been read yet, or could not be read, so the
    /// editor holds the template rather than the file.
    notes_save_block: Option<String>,
    notes_saving: bool,
    notes_status: String,
    notes_mode: EditorMode,
    notes_md: Markdown<App>,
    // Workspace Files
    files: Vec<WorkspaceFileEntry>,
    selected_file: Option<String>,
    file_content: String,
    file_dirty: bool,
    /// The open file's last read or write failure. Listing the files never clears it.
    file_error: Option<String>,
    /// Why Save File is refused: the open file's read is still in flight or failed, so the
    /// editor does not hold its text.
    file_save_block: Option<String>,
    /// Listing the workspace files failed.
    list_error: Option<String>,
    /// The file list has been read once (or failed to be), so an empty list means no files.
    files_loaded: bool,
    /// Shares the first side of each resizable split takes.
    splits: ui::Splits,
    /// The file the operator was warned about leaving unsaved edits for; choosing it again
    /// discards them. Any edit or save disarms it.
    discard_armed_for: Option<String>,
    /// The file whose Delete was pressed once; a second press on it deletes the file.
    delete_armed_for: Option<String>,
    new_file_name: String,
    // Knowledge Base
    kb_query: String,
    kb_framework: String,
    kb_entries: Vec<KnowledgeEntry>,
    selected_kb_id: Option<String>,
    // Playbook Skills
    skills: Vec<PlaybookSkill>,
    selected_skill_id: Option<String>,
    skill_draft: String,
    skill_mode: EditorMode,
    skill_md: Markdown<App>,
    skill_saving: bool,
    new_skill_id: String,
}

impl Default for State {
    fn default() -> Self {
        let notes_text = DEFAULT_NOTES_TEMPLATE.to_string();
        let notes_md = new_markdown_doc("notes-md-preview", &notes_text);
        let kb_entries = query_knowledge_base("", "all");
        let selected_kb_id = kb_entries.first().map(|e| e.id.clone());
        let skills = list_playbook_skills(None);
        let selected_skill_id = skills.first().map(|s| s.id.clone());
        let skill_draft = skills
            .first()
            .map(|s| ui::text::sanitize_display(s.markdown.as_str()))
            .unwrap_or_default();
        let skill_md = new_markdown_doc("notes-skill-md-preview", &skill_draft);
        Self {
            loaded: false,
            tab: NotesTab::EngagementNotes,
            open: None,
            notes_text,
            notes_dirty: false,
            notes_save_block: Some("notes.md has not been read yet.".to_string()),
            notes_saving: false,
            notes_status: "Not saved yet".to_string(),
            notes_mode: EditorMode::Split,
            notes_md,
            files: Vec::new(),
            selected_file: None,
            file_content: String::new(),
            file_dirty: false,
            file_error: None,
            file_save_block: None,
            list_error: None,
            files_loaded: false,
            splits: ui::Splits::default(),
            discard_armed_for: None,
            delete_armed_for: None,
            new_file_name: String::new(),
            kb_query: String::new(),
            kb_framework: "all".to_string(),
            kb_entries,
            selected_kb_id,
            skills,
            selected_skill_id,
            skill_draft,
            skill_mode: EditorMode::Split,
            skill_md,
            skill_saving: false,
            new_skill_id: String::new(),
        }
    }
}

// ---- Lifecycle & Host Wiring --------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.notes.loaded {
        return;
    }
    app.notes.loaded = true;
    load_engagement_notes(app);
    refresh_workspace_files(app);
    refresh_playbook_skills(app);
}

fn load_engagement_notes(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let ws = host.workspace_dir.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || read_confined_workspace_file(&ws, NOTES_FILE_PATH))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(Some(content)) => {
                app.notes.notes_text = ui::text::sanitize_display(content);
                app.notes.notes_md.set(&app.notes.notes_text);
                app.notes.notes_dirty = false;
                app.notes.notes_save_block = None;
                app.notes.notes_status = "Loaded notes.md".to_string();
            }
            Ok(None) => {
                // Keep default template when notes.md does not exist yet.
                app.notes.notes_save_block = None;
                app.notes.notes_status = "New notes.md (unsaved)".to_string();
            }
            Err(err) => {
                // The file exists but cannot be read: saving would replace it with the template.
                let msg = format!("Could not read notes.md: {err}");
                app.notes.notes_save_block = Some(msg.clone());
                app.notes.notes_status = msg.clone();
                app.toast(Tone::Danger, msg);
            }
        },
    );
}

fn save_engagement_notes(app: &mut App) {
    if app.notes.notes_saving {
        return;
    }
    if let Some(block) = app.notes.notes_save_block.clone() {
        app.toast(Tone::Danger, format!("Not saved. {block}"));
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace directory unavailable.");
        return;
    };
    let content = app.notes.notes_text.clone();
    if let Err(err) = validate_workspace_file_size(content.len()) {
        app.toast(Tone::Danger, err);
        return;
    }
    app.notes.notes_saving = true;
    let ws = host.workspace_dir.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                write_confined_workspace_file(&ws, NOTES_FILE_PATH, &content)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.notes.notes_saving = false;
            match res {
                Ok(()) => {
                    app.notes.notes_dirty = false;
                    app.notes.notes_status = "Saved notes.md".to_string();
                    app.toast(Tone::Success, "Saved notes.md.");
                    refresh_workspace_files(app);
                }
                Err(err) => {
                    app.toast(Tone::Danger, format!("Failed to save notes.md: {err}"));
                }
            }
        },
    );
}

fn refresh_workspace_files(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let ws = host.workspace_dir.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || list_confined_workspace_files(&ws))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| apply_file_list(&mut app.notes, res),
    );
}

fn apply_file_list(st: &mut State, res: Result<Vec<WorkspaceFileEntry>, String>) {
    match res {
        Ok(list) => {
            st.files = list;
            st.list_error = None;
        }
        Err(err) => st.list_error = Some(err),
    }
    st.files_loaded = true;
}

/// What choosing `target` in the file list (or creating it) does.
#[derive(Debug, PartialEq)]
enum Leave {
    /// Open the target.
    Go,
    /// The target is the open file and it has unsaved edits: keep them, do nothing.
    Stay,
    /// Warn about the unsaved edits; choosing the same target again discards them.
    Warn(String),
}

/// Whether the open file may be left for `target`. With unsaved edits the first attempt warns
/// and arms a discard for that target; the same choice again discards them.
fn leave_file(st: &mut State, target: &str) -> Leave {
    let open = st.selected_file.as_deref().unwrap_or_default();
    if open == target && st.file_dirty {
        return Leave::Stay;
    }
    if !st.file_dirty || open == target || st.discard_armed_for.as_deref() == Some(target) {
        st.discard_armed_for = None;
        return Leave::Go;
    }
    let warning = format!(
        "'{open}' has unsaved changes. Save File first, or choose '{target}' again to discard them."
    );
    st.discard_armed_for = Some(target.to_string());
    Leave::Warn(warning)
}

/// Delete pressed on `path`: the first press arms it, a second press on the same file says
/// to delete (and disarms). Pressing Delete on another file arms that one instead.
fn arm_delete(st: &mut State, path: &str) -> bool {
    if st.delete_armed_for.as_deref() == Some(path) {
        st.delete_armed_for = None;
        true
    } else {
        st.delete_armed_for = Some(path.to_string());
        false
    }
}

/// The Delete button on a file row: asks for a second press naming the file before deleting.
fn press_delete(app: &mut App, path: String) {
    if arm_delete(&mut app.notes, &path) {
        delete_workspace_file(app, path);
    } else {
        app.toast(
            Tone::Warning,
            format!("Press Delete on '{path}' again to delete it for good."),
        );
    }
}

/// The operator changed the open file's text: a warning given before no longer covers it.
fn edit_file(st: &mut State, text: String) {
    st.file_content = ui::text::sanitize_display(text);
    st.file_dirty = true;
    st.discard_armed_for = None;
}

/// The open file was written.
fn file_saved(st: &mut State) {
    st.file_dirty = false;
    st.file_error = None;
    st.discard_armed_for = None;
}

/// The editor now shows `rel_path`, whose text is still being read.
fn begin_file_read(st: &mut State, rel_path: &str) {
    if st.selected_file.as_deref() != Some(rel_path) {
        // Until the read lands, the editor must not hold the previous file's text under this
        // path: a save would write it here.
        st.file_content.clear();
        st.file_dirty = false;
        st.selected_file = Some(rel_path.to_string());
    }
    st.file_error = None;
    st.file_save_block = Some(format!("'{rel_path}' is still being read."));
}

/// Applies the read of `rel_path`. Returns whether the file list is stale.
fn apply_file_read(st: &mut State, rel_path: &str, res: Result<Option<String>, String>) -> bool {
    if st.selected_file.as_deref() != Some(rel_path) {
        return false;
    }
    match res {
        Ok(Some(content)) => {
            st.file_content = ui::text::sanitize_display(content);
            st.file_dirty = false;
            st.file_error = None;
            st.file_save_block = None;
            false
        }
        Ok(None) => {
            // Gone: an empty editor saved here only recreates it.
            st.file_error = Some(format!("'{rel_path}' no longer exists."));
            st.file_save_block = None;
            true
        }
        Err(err) => {
            st.file_save_block = Some(format!("'{rel_path}' could not be read: {err}"));
            st.file_error = Some(err);
            false
        }
    }
}

fn open_workspace_file(app: &mut App, rel_path: String) {
    let Some(host) = app.host.clone() else { return };
    match leave_file(&mut app.notes, &rel_path) {
        Leave::Go => {}
        Leave::Stay => return,
        Leave::Warn(warning) => {
            app.toast(Tone::Warning, warning);
            return;
        }
    }
    begin_file_read(&mut app.notes, &rel_path);
    let ws = host.workspace_dir.clone();
    let path_for_read = rel_path.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || read_confined_workspace_file(&ws, &path_for_read))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| {
            if apply_file_read(&mut app.notes, &rel_path, res) {
                refresh_workspace_files(app);
            }
        },
    );
}

/// Show `rel_path` (relative to the workspace) in Notes' Files tab.
pub(crate) fn open_file(app: &mut App, act: &mut Act, rel_path: &str) {
    app.open_pane(act, super::Pane::Notes);
    select_section(app, NotesTab::WorkspaceFiles.index());
    open_workspace_file(app, rel_path.to_string());
}

fn create_workspace_file(app: &mut App) {
    let name = app.notes.new_file_name.trim().to_string();
    if let Err(err) = validate_workspace_user_rel_path(&name) {
        app.notes.file_error = Some(err.clone());
        app.toast(Tone::Danger, err);
        return;
    }
    let Some(host) = app.host.clone() else { return };
    match leave_file(&mut app.notes, &name) {
        Leave::Go => {}
        Leave::Stay => return,
        Leave::Warn(warning) => {
            app.toast(Tone::Warning, warning);
            return;
        }
    }
    let ws = host.workspace_dir.clone();
    let name_clone = name.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || create_confined_workspace_file(&ws, &name_clone))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(()) => {
                app.notes.new_file_name.clear();
                app.notes.selected_file = Some(name.clone());
                app.notes.file_content.clear();
                app.notes.file_dirty = false;
                app.notes.file_error = None;
                app.notes.file_save_block = None;
                app.notes.discard_armed_for = None;
                app.toast(Tone::Success, format!("Created workspace file '{name}'."));
                refresh_workspace_files(app);
            }
            Err(err) => {
                app.notes.file_error = Some(err.clone());
                app.toast(Tone::Danger, format!("Failed to create '{name}': {err}"));
            }
        },
    );
}

fn save_selected_workspace_file(app: &mut App) {
    let Some(rel_path) = app.notes.selected_file.clone() else {
        return;
    };
    let Some(host) = app.host.clone() else { return };
    if let Some(block) = app.notes.file_save_block.clone() {
        app.toast(Tone::Danger, format!("Not saved. {block}"));
        return;
    }
    let content = app.notes.file_content.clone();
    if let Err(err) = validate_workspace_file_size(content.len()) {
        app.notes.file_error = Some(err.clone());
        app.toast(Tone::Danger, err);
        return;
    }
    let ws = host.workspace_dir.clone();
    let path_write = rel_path.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                write_confined_workspace_file(&ws, &path_write, &content)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(()) => {
                if app.notes.selected_file.as_deref() == Some(rel_path.as_str()) {
                    file_saved(&mut app.notes);
                }
                app.toast(Tone::Success, format!("Saved '{rel_path}'."));
                if rel_path == NOTES_FILE_PATH {
                    load_engagement_notes(app);
                }
                refresh_workspace_files(app);
            }
            Err(err) => {
                app.notes.file_error = Some(err.clone());
                app.toast(Tone::Danger, format!("Failed to save '{rel_path}': {err}"));
            }
        },
    );
}

fn delete_workspace_file(app: &mut App, rel_path: String) {
    let Some(host) = app.host.clone() else { return };
    let ws = host.workspace_dir.clone();
    let path_del = rel_path.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || delete_confined_workspace_file(&ws, &path_del))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(deleted) => {
                if app.notes.selected_file.as_deref() == Some(rel_path.as_str()) {
                    app.notes.selected_file = None;
                    app.notes.file_content.clear();
                    app.notes.file_dirty = false;
                    app.notes.file_save_block = None;
                    app.notes.discard_armed_for = None;
                }
                if deleted {
                    app.toast(Tone::Neutral, format!("Deleted '{rel_path}'."));
                } else {
                    app.toast(Tone::Warning, format!("'{rel_path}' was already gone."));
                }
                refresh_workspace_files(app);
            }
            Err(err) => {
                app.notes.file_error = Some(err.clone());
                app.toast(
                    Tone::Danger,
                    format!("Failed to delete '{rel_path}': {err}"),
                );
            }
        },
    );
}

fn refresh_playbook_skills(app: &mut App) {
    let ws = app.host.as_ref().map(|h| h.workspace_dir.clone());
    if app.host.is_some() && app.ui.is_some() {
        app.spawn(
            async move {
                tokio::task::spawn_blocking(move || list_playbook_skills(ws.as_deref())).await
            },
            |app, _, res| {
                if let Ok(skills) = res {
                    apply_loaded_skills(app, skills);
                }
            },
        );
    } else {
        let skills = list_playbook_skills(ws.as_deref());
        apply_loaded_skills(app, skills);
    }
}

fn apply_loaded_skills(app: &mut App, skills: Vec<PlaybookSkill>) {
    let keep = app
        .notes
        .selected_skill_id
        .as_ref()
        .is_some_and(|id| skills.iter().any(|s| &s.id == id));
    if !keep {
        app.notes.selected_skill_id = skills.first().map(|s| s.id.clone());
        if let Some(first) = skills.first() {
            app.notes.skill_draft = ui::text::sanitize_display(first.markdown.as_str());
            app.notes.skill_md.set(&app.notes.skill_draft);
        }
    }
    app.notes.skills = skills;
}

fn create_new_playbook_skill(app: &mut App) {
    let clean_id = app.notes.new_skill_id.trim().to_ascii_lowercase();
    if clean_id.is_empty() {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace directory unavailable.");
        return;
    };
    let template = format!(
        "# {}\n\n## Objective\nDescribe the security verification objective.\n\n## Checklist\n1. Confirm target scope and baseline evidence.\n2. Execute verification steps.\n3. Document findings and remediation.\n",
        clean_id
    );
    let ws = host.workspace_dir.clone();
    let id_clone = clean_id.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || save_playbook_skill(&ws, &id_clone, &template))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(saved) => {
                app.notes.new_skill_id.clear();
                app.notes.selected_skill_id = Some(saved.id.clone());
                app.notes.skill_draft = ui::text::sanitize_display(saved.markdown.as_str());
                app.notes.skill_md.set(&app.notes.skill_draft);
                app.toast(
                    Tone::Success,
                    format!("Created playbook 'skills/{}/SKILL.md'.", saved.id),
                );
                refresh_playbook_skills(app);
            }
            Err(err) => app.toast(Tone::Danger, format!("Could not create playbook: {err}")),
        },
    );
}

fn save_current_playbook_skill(app: &mut App) {
    if app.notes.skill_saving {
        return;
    }
    let Some(skill_id) = app.notes.selected_skill_id.clone() else {
        return;
    };
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace directory unavailable.");
        return;
    };
    let draft = app.notes.skill_draft.clone();
    let ws = host.workspace_dir.clone();
    app.notes.skill_saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || save_playbook_skill(&ws, &skill_id, &draft))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.notes.skill_saving = false;
            match res {
                Ok(saved) => {
                    app.toast(
                        Tone::Success,
                        format!("Saved '{}' to skills/{}/SKILL.md.", saved.name, saved.id),
                    );
                    refresh_playbook_skills(app);
                }
                Err(err) => app.toast(Tone::Danger, format!("Failed to save playbook: {err}")),
            }
        },
    );
}

fn recompute_kb(app: &mut App) {
    let entries = query_knowledge_base(&app.notes.kb_query, &app.notes.kb_framework);
    let keep = app
        .notes
        .selected_kb_id
        .as_ref()
        .is_some_and(|id| entries.iter().any(|e| &e.id == id));
    if !keep {
        app.notes.selected_kb_id = entries.first().map(|e| e.id.clone());
    }
    app.notes.kb_entries = entries;
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

// ---- View ---------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections("notes-tabs", TAB_LABELS, app.notes.tab.index())
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.notes.tab = NotesTab::from_index(index);
    app.notes.open = None;
    if app.notes.tab == NotesTab::WorkspaceFiles {
        refresh_workspace_files(app);
    } else if app.notes.tab == NotesTab::PlaybookSkills {
        refresh_playbook_skills(app);
    }
}

/// The island header's actions (`panes::header_actions`): the shown tab's save, and its
/// refresh or copy where it has one.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.notes;
    match st.tab {
        NotesTab::EngagementNotes => vec![
            ui::chrome_button("notes-save", "Save notes.md", Builtin::Save)
                .disabled(st.notes_saving || st.notes_save_block.is_some())
                .on_press(|s: &mut App, _| save_engagement_notes(s))
                .build(cx)
                .tooltip("Save notes.md"),
        ],
        NotesTab::WorkspaceFiles => vec![
            ui::chrome_button("notes-files-refresh", "Refresh files", Builtin::Refresh)
                .on_press(|s: &mut App, _| refresh_workspace_files(s))
                .build(cx)
                .tooltip("Refresh files"),
            ui::chrome_button("notes-file-save", "Save file", Builtin::Save)
                .disabled(st.selected_file.is_none() || st.file_save_block.is_some())
                .on_press(|s: &mut App, _| save_selected_workspace_file(s))
                .build(cx)
                .tooltip("Save file"),
        ],
        NotesTab::KnowledgeBase => {
            let entry = selected_kb_entry(st);
            let copy_text = entry.map(kb_entry_text);
            vec![
                ui::chrome_button("notes-kb-copy", "Copy entry", Builtin::Copy)
                    .disabled(copy_text.is_none())
                    .on_press(move |s: &mut App, act: &mut Act| {
                        if let Some(text) = &copy_text {
                            act.copy(text.clone());
                            s.toast(Tone::Success, "Copied knowledge entry.");
                        }
                    })
                    .build(cx)
                    .tooltip("Copy entry"),
            ]
        }
        NotesTab::PlaybookSkills => vec![
            ui::chrome_button("notes-skill-save", "Save SKILL.md", Builtin::Save)
                .disabled(st.selected_skill_id.is_none() || st.skill_saving)
                .on_press(|s: &mut App, _| save_current_playbook_skill(s))
                .build(cx)
                .tooltip("Save SKILL.md"),
        ],
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let pane_w = app.pane_width(cx, Pane::Notes);
    let size = app.pane_size(cx, Pane::Notes);
    let (bar, body) = match app.notes.tab {
        NotesTab::EngagementNotes => (
            notes_toolbar(app, cx, pane_w),
            view_engagement_notes(app, cx, size),
        ),
        NotesTab::WorkspaceFiles => (
            files_toolbar(app, cx, pane_w),
            view_workspace_files(app, cx, size),
        ),
        NotesTab::KnowledgeBase => (
            kb_toolbar(app, cx, pane_w),
            view_knowledge_base(app, cx, size),
        ),
        NotesTab::PlaybookSkills => (
            skills_toolbar(app, cx, pane_w),
            view_playbook_skills(app, cx, size),
        ),
    };
    col()
        .key("notes-root")
        .w_full()
        .h_full()
        .child(bar)
        .child(ui::divider(t))
        .child(body)
}

/// A caption at a toolbar's end, cut under a tooltip when the row is short.
fn bar_caption(t: &weft::Theme, words: String) -> Item {
    let w = ui::text_w(Tokens::of(t).text.caption.size, &words);
    Item::new(
        ui::text::caption(t, words.clone())
            .tooltip(words)
            .min_w(0.0),
        w,
    )
}

/// Edit, Split or Preview for the text `field` picks out of the state, folding to a menu
/// (`menu`) in a compact pane.
fn mode_segment(
    app: &App,
    cx: &Cx,
    key: &str,
    label: &str,
    mode: EditorMode,
    menu: OpenMenu,
    field: fn(&mut State) -> &mut EditorMode,
) -> El<App> {
    let size = app.pane_size(cx, Pane::Notes);
    ui::segmented(key, label, EDITOR_MODE_LABELS)
        .selected(Some(mode.index()))
        .on_select(move |s, _, idx| *field(&mut s.notes) = EditorMode::from_index(idx))
        .fold(size, app.notes.open == Some(menu), move |s, o| {
            s.notes.open = o.then_some(menu)
        })
        .build(cx)
}

fn mode_segment_w(t: &weft::Theme) -> f32 {
    let tk = Tokens::of(t);
    EDITOR_MODE_LABELS
        .iter()
        .map(|l| ui::text_w(tk.text.label.size, l) + 2.0 * space::MD)
        .sum::<f32>()
        + 2.0 * space::XS
}

fn notes_toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.notes;
    let mode = mode_segment(
        app,
        cx,
        "notes-mode",
        "Notes view",
        st.notes_mode,
        OpenMenu::NotesMode,
        |s| &mut s.notes_mode,
    );
    let status = if st.notes_saving {
        "Saving…".to_string()
    } else {
        st.notes_status.clone()
    };
    ui::toolbar("notes-toolbar", width)
        .start(Item::new(mode, mode_segment_w(t)))
        .end(bar_caption(t, status))
        .end(bar_caption(
            t,
            format!("{} of 4 MiB", format_bytes(st.notes_text.len() as u64)),
        ))
        .build(app, cx)
}

/// An editor region: the well edge to edge, filling what is left.
fn editor_region(key: &str, area: El<App>) -> El<App> {
    col().key(key).w_full().grow(1.0).h(0.0).child(area)
}

/// Rendered Markdown on the island, scrolling with fades.
fn preview_region(cx: &Cx, key: &str, md: &Markdown<App>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    col()
        .key(key)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, &format!("{key}-scroll"), ui::Surface::Island)
        .pad_xy(tk.inset, tk.block)
        .child(md.view(cx))
}

/// The box under a sub-tab's toolbar that its split fills.
fn body_span(app: &App, cx: &Cx) -> (f32, f32) {
    (
        app.pane_width(cx, Pane::Notes),
        app.below_toolbar(cx, Pane::Notes),
    )
}

/// A list beside its detail (over it in a compact pane) filling `span`, the first side
/// `initial` of it until the divider is dragged.
fn body_split(
    app: &App,
    key: &'static str,
    initial: f32,
    compact: bool,
    span: (f32, f32),
) -> ui::Split {
    ui::split(key, "Resize", &app.notes.splits.get(key), span)
        .initial(initial)
        .stack(compact)
}

/// Edit, Split or Preview of one Markdown text: the editor beside its preview when there is
/// room, over it when not, the divider between them resizing.
fn markdown_body(
    app: &App,
    cx: &Cx,
    key: &'static str,
    mode: EditorMode,
    size: Size,
    span: (f32, f32),
    (editor, preview): (El<App>, El<App>),
) -> El<App> {
    match mode {
        EditorMode::Edit => editor,
        EditorMode::Preview => preview,
        EditorMode::Split => col().w_full().grow(1.0).h(0.0).child(
            body_split(app, key, 0.5, size == Size::Compact, span).build(
                cx,
                editor,
                preview,
                move |s| s.notes.splits.at(key),
            ),
        ),
    }
}

fn view_engagement_notes(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.notes;
    let editor = editor_region(
        "notes-editor-col",
        ui::text_area(
            "notes-markdown-input",
            "Engagement notes markdown",
            st.notes_text.clone(),
        )
        .placeholder("Scope, test accounts, observations…")
        .fill()
        .on_change(|s: &mut App, _, v| {
            s.notes.notes_text = ui::text::sanitize_display(v);
            s.notes.notes_dirty = true;
            s.notes.notes_status = "Unsaved changes".to_string();
            s.notes.notes_md.set(&s.notes.notes_text);
        })
        .build(cx),
    );
    let preview = preview_region(cx, "notes-preview-col", &st.notes_md);
    col()
        .key("notes-engagement-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(markdown_body(
            app,
            cx,
            "notes-split",
            st.notes_mode,
            size,
            body_span(app, cx),
            (editor, preview),
        ))
}

fn files_toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;
    const FIELD_W: f32 = 240.0;
    let field = ui::field(
        cx,
        "notes-new-file-input",
        "New file path",
        st.new_file_name.clone(),
    )
    .placeholder("reports/summary.md")
    .on_change(|s: &mut App, _, v| s.notes.new_file_name = v)
    .on_submit(|s: &mut App, _| create_workspace_file(s))
    .build(cx)
    .w(FIELD_W);
    let create_label = "Create file";
    let create = ui::button(cx, "notes-new-file-btn", create_label, Kind::Quiet)
        .icon(Builtin::Plus)
        .disabled(st.new_file_name.trim().is_empty())
        .on_press(|s: &mut App, _| create_workspace_file(s))
        .build(cx);
    let create_w = ui::text_w(tk.text.body.size, create_label) + tk.icon + 3.0 * space::MD;
    let open = match &st.selected_file {
        Some(path) if st.file_dirty => format!("{path}, unsaved"),
        Some(path) => path.clone(),
        None => match st.files.len() {
            1 => "1 file".to_string(),
            n => format!("{n} files"),
        },
    };
    ui::toolbar("notes-files-toolbar", width)
        .start(Item::new(field, FIELD_W))
        .start(Item::new(create, create_w))
        .end(bar_caption(t, open))
        .build(app, cx)
}

/// A row of a list beside an editor: the whole row chooses, the chosen one is tinted.
fn list_row(t: &weft::Theme, key: String, label: String, chosen: bool) -> El<App> {
    let tk = Tokens::of(t);
    let tint = |on| {
        if on {
            ui::color::selection(t)
        } else {
            weft::Color::TRANSPARENT
        }
    };
    row()
        .key(key)
        .role(Role::Option)
        .label(label)
        .selected(chosen)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .w_full()
        .min_h(tk.row_h)
        .pad_xy(tk.inset, space::XS)
        .gap(space::SM)
        .align(Align::Center)
        .fill(tint(chosen))
        .hover_fill(if chosen {
            ui::color::selection(t)
        } else {
            ui::color::hover(t)
        })
}

/// The workspace files as a tree: a folder row before the first file under it, every row
/// indented by its depth.
fn file_tree(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;
    let mut list = col().key("notes-files-tree").w_full();
    let mut shown_dirs: Vec<&str> = Vec::new();
    for f in &st.files {
        let parts: Vec<&str> = f.path.split('/').collect();
        let depth = parts.len() - 1;
        // Folders not shown yet, from the outermost in.
        for d in 0..depth {
            let end = parts[..=d].iter().map(|p| p.len()).sum::<usize>() + d;
            let dir = &f.path[..end];
            if shown_dirs.contains(&dir) {
                continue;
            }
            shown_dirs.push(dir);
            list = list.child(
                row()
                    .key(format!("notes-dir-row-{dir}"))
                    .w_full()
                    .h(tk.row_h)
                    .pad_xy(tk.inset, 0.0)
                    .gap(space::SM)
                    .align(Align::Center)
                    .children((d > 0).then(|| el().w(d as f32 * space::LG).shrink(0.0)))
                    .child(
                        weft::icon(Builtin::Folder)
                            .size(tk.icon)
                            .color(t.colors.text_muted)
                            .el()
                            .shrink(0.0),
                    )
                    .child(
                        ui::text::body(t, parts[d])
                            .max_lines(1)
                            .tooltip(dir.to_string())
                            .min_w(0.0),
                    ),
            );
        }
        let chosen = st.selected_file.as_deref() == Some(f.path.as_str());
        let open_path = f.path.clone();
        let del_path = f.path.clone();
        let name = parts.last().copied().unwrap_or_default();
        list = list.child(
            list_row(
                t,
                format!("notes-file-row-{}", f.path),
                f.path.clone(),
                chosen,
            )
            .on_press(move |s: &mut App| open_workspace_file(s, open_path.clone()))
            .children((depth > 0).then(|| el().w(depth as f32 * space::LG).shrink(0.0)))
            .child(
                weft::icon(Builtin::File)
                    .size(tk.icon)
                    .color(t.colors.text_muted)
                    .el()
                    .shrink(0.0),
            )
            .child(
                ui::text::body(t, name)
                    .max_lines(1)
                    .tooltip(f.path.clone())
                    .min_w(0.0)
                    .grow(1.0),
            )
            .child(ui::text::figure(t, format_bytes(f.bytes)).shrink(0.0))
            .child(
                ui::icon_button(
                    cx,
                    &format!("notes-file-del-{}", f.path),
                    &format!("Delete {}", f.path),
                    if st.delete_armed_for.as_deref() == Some(f.path.as_str()) {
                        Builtin::Warning
                    } else {
                        Builtin::Trash
                    },
                )
                .on_press(move |s: &mut App, _| press_delete(s, del_path.clone()))
                .build(cx)
                .tooltip(
                    if st.delete_armed_for.as_deref() == Some(f.path.as_str()) {
                        format!("Press again to delete {}", f.path)
                    } else {
                        format!("Delete {}", f.path)
                    },
                ),
            ),
        );
    }
    list
}

fn view_workspace_files(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;

    let list_body = if let Some(err) = &st.list_error {
        ui::empty_state(
            cx,
            "notes-files-list-err",
            "Could not list files",
            Some(err.as_str()),
            Some(
                ui::button(cx, "notes-files-retry", "Retry", Kind::Quiet)
                    .icon(Builtin::Refresh)
                    .on_press(|s: &mut App, _| refresh_workspace_files(s))
                    .build(cx),
            ),
        )
    } else if !st.files_loaded {
        ui::empty_state(cx, "notes-files-loading", "Loading files…", None, None)
    } else if st.files.is_empty() {
        ui::empty_state(
            cx,
            "notes-files-empty",
            "No files yet",
            Some("Name a file in the field above and create it."),
            None,
        )
    } else {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "notes-files-list", ui::Surface::Island)
            .pad_xy(0.0, space::XS)
            .child(file_tree(app, cx))
    };
    let left = col().key("notes-files-left").child(list_body);

    let mut right = col().key("notes-file-editor-pane");
    if let Some(err) = &st.file_error {
        right = right.child(
            row()
                .key("notes-file-err-row")
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .child(Banner::callout("notes-file-err", Tone::Danger, err.clone()).build(cx)),
        );
    }
    right = match &st.selected_file {
        Some(_) => right.child(editor_region(
            "notes-file-editor",
            ui::text_area(
                "notes-file-content",
                "Workspace file content editor",
                st.file_content.clone(),
            )
            .mono()
            .fill()
            .on_change(|s: &mut App, _, v| edit_file(&mut s.notes, v))
            .build(cx),
        )),
        None => right.child(ui::empty_state(
            cx,
            "notes-file-editor-empty",
            "No file open",
            Some("Choose a file in the list to read and edit it here."),
            None,
        )),
    };

    let split = body_split(
        app,
        "notes-files-split",
        0.26,
        size == Size::Compact,
        body_span(app, cx),
    )
    .build(cx, left, right, |s| s.notes.splits.at("notes-files-split"));
    col()
        .key("notes-files-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(split)
}

fn selected_kb_entry(st: &State) -> Option<&KnowledgeEntry> {
    st.selected_kb_id
        .as_deref()
        .and_then(|id| st.kb_entries.iter().find(|e| e.id == id))
        .or_else(|| st.kb_entries.first())
}

fn kb_entry_text(entry: &KnowledgeEntry) -> String {
    format!(
        "{} ({}): {}\n\nSummary:\n{}\n\nVerification focus:\n{}\n\nRemediation:\n{}",
        entry.id,
        entry.framework,
        entry.title,
        entry.summary,
        entry.verification_focus,
        entry.remediation
    )
}

fn kb_toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;
    const SEARCH_W: f32 = 240.0;
    let search = ui::field(
        cx,
        "notes-kb-search",
        "Search the knowledge base",
        st.kb_query.clone(),
    )
    .placeholder("Search CWE, OWASP, ATT&CK…")
    .on_change(|s: &mut App, _, v| {
        s.notes.kb_query = v;
        recompute_kb(s);
    })
    .build(cx)
    .w(SEARCH_W);
    let at = KB_FRAMEWORKS
        .iter()
        .position(|(id, _)| *id == st.kb_framework);
    let framework = ui::select("notes-kb-framework", "Framework")
        .options(KB_FRAMEWORKS.map(|(_, label)| label))
        .selected(at)
        .open(st.open == Some(OpenMenu::KbFramework))
        .on_open(|s, o| s.notes.open = o.then_some(OpenMenu::KbFramework))
        .on_choose(|s, i| {
            if let Some((id, _)) = KB_FRAMEWORKS.get(i) {
                s.notes.kb_framework = (*id).to_string();
                recompute_kb(s);
            }
        })
        .build(cx);
    let widest = KB_FRAMEWORKS
        .iter()
        .map(|(_, l)| ui::text_w(tk.text.body.size, l))
        .fold(0.0, f32::max);
    ui::toolbar("notes-kb-toolbar", width)
        .start(Item::new(search, SEARCH_W))
        .start(Item::new(framework, widest + tk.icon + 3.0 * space::MD))
        .end(bar_caption(t, format!("{} entries", st.kb_entries.len())))
        .build(app, cx)
}

fn view_knowledge_base(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;
    let selected = selected_kb_entry(st);

    let list_body = if st.kb_entries.is_empty() {
        ui::empty_state(
            cx,
            "notes-kb-empty",
            "No entries match",
            Some("Try another word, or set the framework to All."),
            None,
        )
    } else {
        let mut list = col().key("notes-kb-list-rows").w_full();
        for entry in &st.kb_entries {
            let chosen = selected.is_some_and(|s| s.id == entry.id);
            let eid = entry.id.clone();
            list = list.child(
                list_row(
                    t,
                    format!("notes-kb-item-{}", entry.id),
                    entry.title.clone(),
                    chosen,
                )
                .pad_xy(tk.inset, space::SM)
                .on_press(move |s: &mut App| s.notes.selected_kb_id = Some(eid.clone()))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(space::XXS)
                        .child(
                            ui::text::body_strong(t, entry.title.as_str())
                                .max_lines(1)
                                .tooltip(entry.title.clone())
                                .min_w(0.0),
                        )
                        .child(
                            ui::text::caption(t, format!("{}, {}", entry.id, entry.framework))
                                .tooltip(entry.summary.clone())
                                .min_w(0.0),
                        ),
                ),
            );
        }
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "notes-kb-list", ui::Surface::Island)
            .pad_xy(0.0, space::XS)
            .child(list)
    };
    let left = col().key("notes-kb-left").child(list_body);

    let right = match selected {
        Some(entry) => {
            let block = |key: &str, title: &str, body: &str| {
                col()
                    .key(key.to_string())
                    .w_full()
                    .gap(space::XS)
                    .child(ui::text::body_strong(t, title))
                    .child(ui::text::body(t, body.to_string()).align_self(Align::Start))
            };
            let mut tags = wrap_row().gap(space::XS).align(Align::Center);
            for tag_val in &entry.tags {
                tags = tags.child(ui::tag(cx, tag_val.clone(), Tone::Neutral));
            }
            col()
                .key("notes-kb-detail")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "notes-kb-detail-scroll", ui::Surface::Island)
                .pad_xy(tk.inset, tk.block)
                .gap(tk.block)
                .child(
                    col()
                        .w_full()
                        .gap(space::XXS)
                        .child(ui::text::title(t, entry.title.as_str()).align_self(Align::Start))
                        .child(ui::text::caption(
                            t,
                            format!("{}, {}", entry.id, entry.framework),
                        )),
                )
                .children((!entry.tags.is_empty()).then_some(tags))
                .child(block("notes-kb-summary", "Summary", &entry.summary))
                .child(block(
                    "notes-kb-verify",
                    "Verification focus",
                    &entry.verification_focus,
                ))
                .child(block(
                    "notes-kb-remediation",
                    "Remediation",
                    &entry.remediation,
                ))
        }
        None => ui::empty_state(
            cx,
            "notes-kb-detail-empty",
            "No entry chosen",
            Some("Choose an entry to read its checks and remediation."),
            None,
        ),
    };

    let split = body_split(
        app,
        "notes-kb-split",
        0.3,
        size == Size::Compact,
        body_span(app, cx),
    )
    .build(cx, left, col().child(right), |s| {
        s.notes.splits.at("notes-kb-split")
    });
    col()
        .key("notes-kb-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(split)
}

fn skills_toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;
    const FIELD_W: f32 = 220.0;
    let field = ui::field(
        cx,
        "notes-skill-new-id",
        "New playbook id",
        st.new_skill_id.clone(),
    )
    .placeholder("custom-api-check")
    .on_change(|s: &mut App, _, v| s.notes.new_skill_id = v)
    .on_submit(|s: &mut App, _| create_new_playbook_skill(s))
    .build(cx)
    .w(FIELD_W);
    let create_label = "New playbook";
    let create = ui::button(cx, "notes-skill-create", create_label, Kind::Quiet)
        .icon(Builtin::Plus)
        .disabled(st.new_skill_id.trim().is_empty())
        .on_press(|s: &mut App, _| create_new_playbook_skill(s))
        .build(cx);
    let create_w = ui::text_w(tk.text.body.size, create_label) + tk.icon + 3.0 * space::MD;
    let mode = mode_segment(
        app,
        cx,
        "notes-skill-mode",
        "Playbook view",
        st.skill_mode,
        OpenMenu::SkillMode,
        |s| &mut s.skill_mode,
    );
    ui::toolbar("notes-skills-toolbar", width)
        .start(Item::new(field, FIELD_W))
        .start(Item::new(create, create_w))
        .end(Item::new(mode, mode_segment_w(t)))
        .build(app, cx)
}

fn view_playbook_skills(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;
    let active_skill = st
        .selected_skill_id
        .as_deref()
        .and_then(|id| st.skills.iter().find(|s| s.id == id))
        .or_else(|| st.skills.first());

    let list_body = if st.skills.is_empty() {
        ui::empty_state(
            cx,
            "notes-skills-empty",
            "No playbooks yet",
            Some("Name one in the field above and create it."),
            None,
        )
    } else {
        let mut list = col().key("notes-skills-rows").w_full();
        for skill in &st.skills {
            let chosen = active_skill.is_some_and(|a| a.id == skill.id);
            let sid = skill.id.clone();
            let md_src = skill.markdown.clone();
            let kind = if skill.builtin { "Built in" } else { "Custom" };
            list = list.child(
                list_row(
                    t,
                    format!("notes-skill-item-{}", skill.id),
                    skill.name.clone(),
                    chosen,
                )
                .pad_xy(tk.inset, space::SM)
                .on_press(move |s: &mut App| {
                    s.notes.selected_skill_id = Some(sid.clone());
                    s.notes.skill_draft = ui::text::sanitize_display(md_src.as_str());
                    s.notes.skill_md.set(&s.notes.skill_draft);
                })
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(space::XXS)
                        .child(
                            ui::text::body_strong(t, skill.name.as_str())
                                .max_lines(1)
                                .tooltip(skill.name.clone())
                                .min_w(0.0),
                        )
                        .child(
                            ui::text::caption(t, format!("{}, {kind}", skill.category))
                                .tooltip(skill.summary.clone())
                                .min_w(0.0),
                        ),
                ),
            );
        }
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "notes-skills-list", ui::Surface::Island)
            .pad_xy(0.0, space::XS)
            .child(list)
    };
    let left = col().key("notes-skills-left").child(list_body);

    let editor = editor_region(
        "notes-skill-editor-col",
        ui::text_area(
            "notes-skill-textarea",
            "Playbook SKILL.md markdown",
            st.skill_draft.clone(),
        )
        .fill()
        .on_change(|s: &mut App, _, v| {
            s.notes.skill_draft = ui::text::sanitize_display(v);
            s.notes.skill_md.set(&s.notes.skill_draft);
        })
        .build(cx),
    );
    let preview = preview_region(cx, "notes-skill-preview-col", &st.skill_md);
    let split = body_split(
        app,
        "notes-skills-split",
        0.26,
        size == Size::Compact,
        body_span(app, cx),
    );
    let right = col().key("notes-skill-detail").child(markdown_body(
        app,
        cx,
        "notes-skill-split",
        st.skill_mode,
        size,
        split.layout().second,
        (editor, preview),
    ));
    let split = split.build(cx, left, right, |s| s.notes.splits.at("notes-skills-split"));
    col()
        .key("notes-skills-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(split)
}

/// What the shown tab edits, for find and replace: its text, the key of its field and what
/// typing in that field does. `None` on the Knowledge Base and while no file is open.
pub(crate) fn find_target(app: &App) -> Option<(&str, &'static str, crate::shell::find::Apply)> {
    let st = &app.notes;
    match st.tab {
        NotesTab::EngagementNotes => Some((
            st.notes_text.as_str(),
            "notes-markdown-input:area",
            |s, v| {
                s.notes.notes_text = ui::text::sanitize_display(v);
                s.notes.notes_dirty = true;
                s.notes.notes_status = "Unsaved changes".to_string();
                s.notes.notes_md.set(&s.notes.notes_text);
            },
        )),
        NotesTab::WorkspaceFiles => st.selected_file.as_ref().map(|_| {
            let set: crate::shell::find::Apply = |s, v| edit_file(&mut s.notes, v.to_string());
            (st.file_content.as_str(), "notes-file-content:area", set)
        }),
        NotesTab::PlaybookSkills => Some((
            st.skill_draft.as_str(),
            "notes-skill-textarea:area",
            |s, v| {
                s.notes.skill_draft = ui::text::sanitize_display(v);
                s.notes.skill_md.set(&s.notes.skill_draft);
            },
        )),
        NotesTab::KnowledgeBase => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confined_path_validation_rejects_traversal_and_sensitive_workspace_files() {
        for bad in [
            "",
            " ",
            " notes.md",
            "notes.md ",
            ".",
            "./notes.md",
            "../outside.txt",
            "sub/../notes.md",
            "/etc/passwd",
            "a\\b.txt",
            "C:secret.txt",
            "sub//notes.md",
            "sub/",
            "bad\0name.txt",
            "blobs",
            "blobs/abcdef",
            "penta.yaml",
            "sub/penta.yaml",
            ".penta-vault",
            ".penta-vault.enc",
            "workspace.db",
            "workspace.db-wal",
            "workspace.db-shm",
            "workspace.db-journal",
            "archive.sqlite",
            "archive.sqlite-wal",
        ] {
            assert!(
                validate_workspace_user_rel_path(bad).is_err(),
                "expected path '{bad}' to be rejected"
            );
        }

        for good in ["notes.md", "scope-notes.txt", "reports/exec-summary.md"] {
            assert!(
                validate_workspace_user_rel_path(good).is_ok(),
                "expected path '{good}' to be accepted"
            );
        }
    }

    #[test]
    fn engagement_notes_and_workspace_files_round_trip_through_workspace_root()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let payload = "# Engagement\n\n- Tested `/api/invoices/101`\n";
        assert_eq!(
            read_confined_workspace_file(dir.path(), NOTES_FILE_PATH)?,
            None
        );
        write_confined_workspace_file(dir.path(), NOTES_FILE_PATH, payload)?;
        let read_back = read_confined_workspace_file(dir.path(), NOTES_FILE_PATH)?;
        assert_eq!(read_back.as_deref(), Some(payload));

        // Creating a file over an existing one is refused and leaves its content alone.
        assert!(create_confined_workspace_file(dir.path(), NOTES_FILE_PATH).is_err());
        let kept = read_confined_workspace_file(dir.path(), NOTES_FILE_PATH)?;
        assert_eq!(kept.as_deref(), Some(payload));
        create_confined_workspace_file(dir.path(), "fresh.md")?;
        assert_eq!(
            read_confined_workspace_file(dir.path(), "fresh.md")?.as_deref(),
            Some("")
        );
        std::fs::remove_file(dir.path().join("fresh.md"))?;

        // A file that exists but cannot be read is an error, never "absent".
        std::fs::write(dir.path().join("bin.dat"), [0xff_u8, 0xfe, 0x00])?;
        assert!(read_confined_workspace_file(dir.path(), "bin.dat").is_err());
        std::fs::remove_file(dir.path().join("bin.dat"))?;

        // Reserved files created on disk must never appear in confined listings
        std::fs::write(dir.path().join("penta.yaml"), "apiVersion: penta/v1\n")?;
        std::fs::write(dir.path().join("workspace.db"), "sqlite")?;
        std::fs::write(dir.path().join(".penta-vault.key"), "secret")?;
        std::fs::create_dir_all(dir.path().join("blobs"))?;
        std::fs::write(dir.path().join("blobs/abc"), "blob")?;

        let files = list_confined_workspace_files(dir.path())?;
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "notes.md");

        // Reject > 4 MiB payload
        assert!(validate_workspace_file_size(MAX_WORKSPACE_FILE_BYTES + 1).is_err());

        // Confined delete removes user file and blocks reserved files
        assert!(delete_confined_workspace_file(dir.path(), "penta.yaml").is_err());
        assert!(delete_confined_workspace_file(dir.path(), "notes.md")?);
        assert!(list_confined_workspace_files(dir.path())?.is_empty());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn listing_walks_folders_and_skips_symlinks() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        std::fs::write(outside.path().join("secret.md"), "s")?;
        std::os::unix::fs::symlink(outside.path(), dir.path().join("out"))?;
        write_confined_workspace_file(dir.path(), "reports/q1/summary.md", "abc")?;
        let files = list_confined_workspace_files(dir.path())?;
        assert_eq!(
            files,
            vec![WorkspaceFileEntry {
                path: "reports/q1/summary.md".into(),
                bytes: 3
            }]
        );
        assert!(delete_confined_workspace_file(dir.path(), "out/secret.md").is_err());
        assert!(!delete_confined_workspace_file(dir.path(), "reports")?);
        assert!(outside.path().join("secret.md").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn links_inside_the_root_are_not_listed_or_deleted_through()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        write_confined_workspace_file(dir.path(), "reports/x", "keep")?;
        std::fs::create_dir_all(dir.path().join("blobs"))?;
        std::fs::write(dir.path().join("blobs/x"), "blob")?;
        std::os::unix::fs::symlink("reports", dir.path().join("alias"))?;
        std::os::unix::fs::symlink("blobs", dir.path().join("blobalias"))?;
        std::os::unix::fs::symlink(".", dir.path().join("here"))?;
        let files = list_confined_workspace_files(dir.path())?;
        assert_eq!(
            files,
            vec![WorkspaceFileEntry {
                path: "reports/x".into(),
                bytes: 4
            }]
        );
        assert!(delete_confined_workspace_file(dir.path(), "alias/x").is_err());
        assert!(delete_confined_workspace_file(dir.path(), "blobalias/x").is_err());
        assert!(delete_confined_workspace_file(dir.path(), "here/reports/x").is_err());
        assert!(dir.path().join("reports/x").exists());
        assert!(dir.path().join("blobs/x").exists());
        Ok(())
    }

    #[test]
    fn delete_needs_a_second_press_on_the_same_file() {
        let mut st = State::default();
        assert!(!arm_delete(&mut st, "a.md"), "the first press only arms");
        assert!(!arm_delete(&mut st, "b.md"), "another file re-arms");
        assert!(arm_delete(&mut st, "b.md"), "the second press deletes");
        assert!(!arm_delete(&mut st, "b.md"), "and disarms");
    }

    fn is_warn(leave: Leave) -> bool {
        matches!(leave, Leave::Warn(_))
    }

    #[test]
    fn leaving_a_file_with_unsaved_edits_warns_once_then_discards() {
        let mut st = State {
            selected_file: Some("a.md".to_string()),
            file_dirty: true,
            ..State::default()
        };
        // First choice of another file warns; the same choice again goes through.
        assert!(is_warn(leave_file(&mut st, "b.md")));
        assert_eq!(leave_file(&mut st, "b.md"), Leave::Go);
        // A different target after the warning warns again.
        assert!(is_warn(leave_file(&mut st, "c.md")));
        assert!(is_warn(leave_file(&mut st, "b.md")));
        // Leaving a clean file never warns.
        st.file_dirty = false;
        assert_eq!(leave_file(&mut st, "c.md"), Leave::Go);
    }

    #[test]
    fn choosing_the_open_file_keeps_its_unsaved_edits() {
        let mut st = State {
            selected_file: Some("a.md".to_string()),
            file_content: "edited".to_string(),
            file_dirty: true,
            ..State::default()
        };
        assert_eq!(leave_file(&mut st, "a.md"), Leave::Stay);
        assert_eq!(st.file_content, "edited");
        assert!(st.file_dirty);
    }

    #[test]
    fn a_save_or_an_edit_disarms_a_discard_warning() {
        let mut st = State {
            selected_file: Some("a.md".to_string()),
            ..State::default()
        };
        edit_file(&mut st, "one".to_string());
        assert!(is_warn(leave_file(&mut st, "b.md")));
        file_saved(&mut st);
        edit_file(&mut st, "two".to_string());
        assert!(is_warn(leave_file(&mut st, "b.md")));
        // An edit after the warning also needs a fresh warning.
        edit_file(&mut st, "three".to_string());
        assert!(is_warn(leave_file(&mut st, "b.md")));
    }

    #[test]
    fn a_file_that_could_not_be_read_cannot_be_saved_over() {
        let mut st = State::default();
        begin_file_read(&mut st, "big.log");
        assert!(st.file_save_block.is_some(), "save refused while reading");
        apply_file_read(&mut st, "big.log", Err("too large".to_string()));
        assert!(
            st.file_save_block.is_some(),
            "save refused after a failed read"
        );
        begin_file_read(&mut st, "ok.md");
        apply_file_read(&mut st, "ok.md", Ok(Some("text".to_string())));
        assert_eq!(st.file_save_block, None);
        // notes.md is refused until its read lands.
        assert!(State::default().notes_save_block.is_some());
    }

    #[test]
    fn a_missing_file_message_survives_the_list_refresh() {
        let mut st = State::default();
        begin_file_read(&mut st, "gone.md");
        assert!(apply_file_read(&mut st, "gone.md", Ok(None)));
        apply_file_list(&mut st, Ok(Vec::new()));
        assert_eq!(
            st.file_error.as_deref(),
            Some("'gone.md' no longer exists.")
        );
    }

    #[test]
    fn knowledge_base_search_and_playbook_skills_work_end_to_end()
    -> Result<(), Box<dyn std::error::Error>> {
        let all = query_knowledge_base("", "all");
        assert!(all.len() >= 12);

        let idor = query_knowledge_base("CWE-639", "all");
        assert_eq!(idor.first().map(|e| e.id.as_str()), Some("CWE-639"));

        for (fw, _) in KB_FRAMEWORKS {
            let hits = query_knowledge_base("", fw);
            assert!(!hits.is_empty(), "expected non-empty KB hits for '{fw}'");
        }

        let dir = tempfile::tempdir()?;
        let saved = save_playbook_skill(
            dir.path(),
            "custom-api-check",
            "# Custom API Check\n\nVerify BOLA.",
        )?;
        assert_eq!(saved.id, "custom-api-check");
        let skills = list_playbook_skills(Some(dir.path()));
        assert!(skills.iter().any(|s| s.id == "custom-api-check"));
        Ok(())
    }
}
