//! Notes & Files pane:
//! - Engagement Notes (`notes.md`) loaded/saved strictly via `penta_policy::WorkspaceRoot` (4 MiB cap)
//!   with Edit / Split / Preview (`weft::md::Markdown` + `weft::kit::Mdx`)
//! - Confined Workspace Files explorer (create, read, edit, save, delete; blocks traversal, symlinks,
//!   and reserved internal workspace files)
//! - Offline Security Knowledge Base (`penta_agent::search_knowledge`) with framework filter chips
//!   and detail viewer
//! - Methodology Playbook Skills (`penta_agent::list_playbook_skills` / `save_playbook_skill`)
//!   with `SKILL.md` authoring and live Markdown preview

use std::path::{Component, Path, PathBuf};

use penta_agent::{
    KnowledgeEntry, PlaybookSkill, list_playbook_skills, save_playbook_skill, search_knowledge,
};
use penta_policy::{FsConfinementError, WorkspaceRoot};
use weft::kit::{Banner, Mdx, MenuOption, Textarea, Tone};
use weft::md::{CodeHeader, Markdown, MdStyle, Quote, TableRules};
use weft::{Act, Align, Builtin, Cx, El, Role, col, el, row, wrap_row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, space};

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceFileEntry {
    pub path: String,
    pub is_dir: bool,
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

/// List non-reserved, non-symlink files inside `workspace_dir`.
pub fn list_confined_workspace_files(
    workspace_dir: &Path,
) -> Result<Vec<WorkspaceFileEntry>, String> {
    let canonical_root = std::fs::canonicalize(workspace_dir)
        .map_err(|e| format!("Failed to resolve workspace root: {e}"))?;
    let mut out = Vec::new();
    collect_confined_dir(&canonical_root, &canonical_root, None, 0, &mut out);
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn collect_confined_dir(
    canonical_root: &Path,
    dir: &Path,
    prefix: Option<&str>,
    depth: usize,
    out: &mut Vec<WorkspaceFileEntry>,
) {
    if depth > 4 || out.len() >= 500 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= 500 {
            break;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let rel_path = match prefix {
            Some(p) => format!("{p}/{name}"),
            None => name,
        };
        if validate_workspace_user_rel_path(&rel_path).is_err() {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if let Ok(canon) = std::fs::canonicalize(&path)
                && canon.starts_with(canonical_root)
            {
                collect_confined_dir(canonical_root, &canon, Some(&rel_path), depth + 1, out);
            }
        } else if meta.is_file() {
            out.push(WorkspaceFileEntry {
                path: rel_path,
                is_dir: false,
                bytes: meta.len(),
            });
        }
    }
}

/// Delete a single regular, non-symlink user file inside `workspace_dir`.
pub fn delete_confined_workspace_file(
    workspace_dir: &Path,
    rel_path: &str,
) -> Result<bool, String> {
    let clean_rel = validate_workspace_user_rel_path(rel_path)?;
    let canonical_root = std::fs::canonicalize(workspace_dir)
        .map_err(|e| format!("Failed to resolve workspace root: {e}"))?;

    let components: Vec<_> = clean_rel.components().collect();
    let mut current = canonical_root.clone();
    for (idx, comp) in components.iter().enumerate() {
        current.push(comp.as_os_str());
        let meta = match std::fs::symlink_metadata(&current) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.to_string()),
        };
        if meta.file_type().is_symlink() {
            return Err(format!("Refused symlink in workspace path '{rel_path}'."));
        }
        let is_last = idx + 1 == components.len();
        if !is_last {
            if !meta.is_dir() {
                return Err(format!(
                    "Workspace path parent is not a directory for '{rel_path}'."
                ));
            }
        } else if !meta.is_file() {
            return Ok(false);
        }
    }

    let parent = current
        .parent()
        .ok_or_else(|| "Refused workspace path without parent.".to_string())?;
    let canonical_parent = std::fs::canonicalize(parent).map_err(|e| e.to_string())?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(format!(
            "Refused workspace path outside workspace root '{rel_path}'."
        ));
    }
    std::fs::remove_file(&current).map_err(|e| e.to_string())?;
    Ok(true)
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
    /// The file the operator was warned about leaving unsaved edits for; choosing it again
    /// discards them. Any edit or save disarms it.
    discard_armed_for: Option<String>,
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
            discard_armed_for: None,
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

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let pane_w = app.pane_width(cx, Pane::Notes);
    let size = app.pane_size(cx, Pane::Notes);
    let mut tb = ui::toolbar("notes-toolbar", pane_w);

    match app.notes.tab {
        NotesTab::EngagementNotes => {
            let mode_seg = ui::segmented("notes-mode", "Notes view mode", EDITOR_MODE_LABELS)
                .selected(Some(app.notes.notes_mode.index()))
                .on_select(|s, _, idx| {
                    s.notes.notes_mode = EditorMode::from_index(idx);
                })
                .fold(size, app.notes.open == Some(OpenMenu::NotesMode), |s, o| {
                    s.notes.open = o.then_some(OpenMenu::NotesMode)
                })
                .build(cx);
            let save_label = if app.notes.notes_saving {
                "Saving…"
            } else if app.notes.notes_dirty {
                "Save*"
            } else {
                "Save"
            };
            let save_btn = ui::button(cx, "notes-save", save_label, Kind::Primary)
                .icon(Builtin::Check)
                .disabled(app.notes.notes_saving || app.notes.notes_save_block.is_some())
                .on_press(|s: &mut App, _| save_engagement_notes(s))
                .build(cx);
            tb = tb
                .end(Item::new(mode_seg, 180.0))
                .end(Item::new(save_btn, 92.0));
        }
        NotesTab::WorkspaceFiles => {
            let refresh_btn = ui::button(cx, "notes-files-refresh", "Refresh", Kind::Quiet)
                .icon(Builtin::Refresh)
                .on_press(|s: &mut App, _| refresh_workspace_files(s))
                .build(cx);
            tb = tb.end(
                Item::new(refresh_btn, 96.0).fold(
                    1,
                    MenuOption::new("Refresh files")
                        .on_press(|s: &mut App, _| refresh_workspace_files(s)),
                ),
            );
        }
        NotesTab::KnowledgeBase => {
            let count_tag = ui::tag(
                cx,
                format!("{} entries", app.notes.kb_entries.len()),
                Tone::Neutral,
            );
            tb = tb.end(Item::new(count_tag, 96.0));
        }
        NotesTab::PlaybookSkills => {
            let save_btn = ui::button(
                cx,
                "notes-skill-save",
                if app.notes.skill_saving {
                    "Saving…"
                } else {
                    "Save SKILL.md"
                },
                Kind::Primary,
            )
            .icon(Builtin::Check)
            .disabled(app.notes.selected_skill_id.is_none() || app.notes.skill_saving)
            .on_press(|s: &mut App, _| save_current_playbook_skill(s))
            .build(cx);
            tb = tb.end(Item::new(save_btn, 136.0));
        }
    }

    let body = match app.notes.tab {
        NotesTab::EngagementNotes => view_engagement_notes(app, cx, size),
        NotesTab::WorkspaceFiles => view_workspace_files(app, cx, size),
        NotesTab::KnowledgeBase => view_knowledge_base(app, cx, size),
        NotesTab::PlaybookSkills => view_playbook_skills(app, cx, size),
    };

    col()
        .key("notes-root")
        .w_full()
        .h_full()
        .child(tb.build(app, cx))
        .child(ui::divider(t))
        .child(body)
}

fn view_engagement_notes(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;

    let status_bar = row()
        .w_full()
        .pad_xy(tk.inset, space::XS)
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::text::data_muted(t, NOTES_FILE_PATH))
        .child(ui::text::caption(t, st.notes_status.as_str()).tooltip(st.notes_status.clone()))
        .child(el().grow(1.0))
        .child(ui::text::caption(
            t,
            format!("{} / 4 MiB", format_bytes(st.notes_text.len() as u64)),
        ));

    let editor_pane = col()
        .key("notes-editor-col")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(cx, "notes-editor-head", "Markdown", []))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .pad_xy(tk.inset, tk.block)
                .child(
                    Textarea::new(
                        "notes-markdown-input",
                        "Engagement notes markdown",
                        st.notes_text.clone(),
                    )
                    .min_height(260.0)
                    .on_change(|s: &mut App, _, v| {
                        s.notes.notes_text = ui::text::sanitize_display(v);
                        s.notes.notes_dirty = true;
                        s.notes.notes_status = "Unsaved changes".to_string();
                        s.notes.notes_md.set(&s.notes.notes_text);
                    })
                    .build(cx)
                    .grow(1.0),
                ),
        );

    let preview_pane = col()
        .key("notes-preview-col")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(cx, "notes-preview-head", "Preview", []))
        .child(
            col()
                .key("notes-preview-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .fill(ui::color::well(t))
                .pad_xy(tk.inset, tk.block)
                .child(st.notes_md.view(cx)),
        );

    let content = match st.notes_mode {
        EditorMode::Edit => editor_pane,
        EditorMode::Preview => preview_pane,
        EditorMode::Split => {
            if size == Size::Compact {
                col()
                    .key("notes-split")
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .child(editor_pane)
                    .child(ui::divider(t))
                    .child(preview_pane)
            } else {
                row()
                    .key("notes-split")
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .child(editor_pane.w(0.0).grow(1.0).h_full())
                    .child(ui::vdivider(t))
                    .child(preview_pane.w(0.0).grow(1.0).h_full())
            }
        }
    };

    col()
        .key("notes-engagement-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(status_bar)
        .child(ui::divider(t))
        .child(content)
}

fn view_workspace_files(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;

    let create_row = wrap_row()
        .pad_xy(tk.inset, space::SM)
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::labeled_field(
            cx,
            "New file",
            ui::field(
                cx,
                "notes-new-file-input",
                "New file path",
                st.new_file_name.clone(),
            )
            .placeholder("reports/summary.md")
            .on_change(|s: &mut App, _, v| s.notes.new_file_name = v)
            .build(cx)
            .w(240.0),
        ))
        .child(
            ui::button(cx, "notes-new-file-btn", "Create File", Kind::Quiet)
                .icon(Builtin::Plus)
                .disabled(st.new_file_name.trim().is_empty())
                .on_press(|s: &mut App, _| create_workspace_file(s))
                .build(cx),
        )
        .child(ui::tag(cx, "WorkspaceRoot Confined", Tone::Accent));

    let mut left_scroll = col()
        .key("notes-files-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if st.files.is_empty() {
        left_scroll = left_scroll.child(ui::empty_state(
            cx,
            "notes-files-empty",
            "No user files yet",
            Some("Create a confined workspace file above. Internal database, vault, and blob files are excluded."),
            None,
        ));
    } else {
        for f in &st.files {
            let is_sel = st.selected_file.as_deref() == Some(f.path.as_str());
            let open_path = f.path.clone();
            let del_path = f.path.clone();
            left_scroll = left_scroll
                .child(
                    row()
                        .key(format!("notes-file-row-{}", f.path))
                        .role(Role::Option)
                        .label(f.path.clone())
                        .selected(is_sel)
                        .focusable()
                        .focus_ring(t.colors.focus_ring)
                        .w_full()
                        .pad_xy(tk.inset, space::XS)
                        .gap(space::SM)
                        .align(Align::Center)
                        .fill(if is_sel {
                            ui::color::selection(t)
                        } else {
                            weft::Color::TRANSPARENT
                        })
                        .hover_fill(if is_sel {
                            ui::color::selection(t)
                        } else {
                            ui::color::hover(t)
                        })
                        .on_press(move |s: &mut App| open_workspace_file(s, open_path.clone()))
                        .child(
                            ui::text::data(t, f.path.as_str())
                                .min_w(0.0)
                                .grow(1.0)
                                .tooltip(f.path.clone()),
                        )
                        .child(ui::text::caption(t, format_bytes(f.bytes)))
                        .child(
                            ui::icon_button(
                                cx,
                                &format!("notes-file-del-{}", f.path),
                                &format!("Delete {}", f.path),
                                Builtin::Trash,
                            )
                            .on_press(move |s: &mut App, _| {
                                delete_workspace_file(s, del_path.clone())
                            })
                            .build(cx),
                        ),
                )
                .child(ui::divider(t));
        }
    }

    let left_pane = col()
        .key("notes-files-left")
        .child(ui::section_header(
            cx,
            "notes-files-head",
            "Workspace Files",
            [ui::text::caption(t, format!("{} files", st.files.len()))],
        ))
        .children(st.list_error.as_ref().map(|err| {
            col().pad_xy(tk.inset, space::SM).child(
                Banner::callout(
                    "notes-files-list-err",
                    Tone::Danger,
                    format!("Could not list workspace files: {err}"),
                )
                .build(cx),
            )
        }))
        .child(left_scroll);

    let right_pane = match &st.selected_file {
        Some(path) => {
            let mut pane = col()
                .key("notes-file-editor-pane")
                .child(ui::section_header(
                    cx,
                    "notes-file-editor-head",
                    path,
                    [ui::button(
                        cx,
                        "notes-file-save",
                        if st.file_dirty {
                            "Save File*"
                        } else {
                            "Save File"
                        },
                        Kind::Primary,
                    )
                    .icon(Builtin::Check)
                    .disabled(st.file_save_block.is_some())
                    .on_press(|s: &mut App, _| save_selected_workspace_file(s))
                    .build(cx)],
                ));
            if let Some(err) = &st.file_error {
                pane =
                    pane.child(col().pad_xy(tk.inset, space::SM).child(
                        Banner::callout("notes-file-err", Tone::Danger, err.clone()).build(cx),
                    ));
            }
            pane.child(
                col()
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .pad_xy(tk.inset, tk.block)
                    .child(
                        Textarea::new(
                            "notes-file-content",
                            "Workspace file content editor",
                            st.file_content.clone(),
                        )
                        .min_height(260.0)
                        .on_change(|s: &mut App, _, v| edit_file(&mut s.notes, v))
                        .build(cx)
                        .grow(1.0),
                    ),
            )
        }
        None => {
            let mut empty = col().w_full().grow(1.0).h(0.0);
            if let Some(err) = &st.file_error {
                empty = empty.child(col().pad_xy(tk.inset, space::SM).child(
                    Banner::callout("notes-file-err-empty", Tone::Danger, err.clone()).build(cx),
                ));
            }
            empty.child(ui::empty_state(
                cx,
                "notes-file-editor-empty",
                "Workspace File Explorer",
                Some("Select a file on the left or create a new WorkspaceRoot-confined text file."),
                None,
            ))
        }
    };

    let split = if size == Size::Compact {
        col()
            .key("notes-files-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.w_full().h(200.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_pane.w_full().grow(1.0).h(0.0))
    } else {
        let lw = if size == Size::Wide { 320.0 } else { 260.0 };
        row()
            .key("notes-files-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.w(lw).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_pane.grow(1.0).w(0.0).h_full())
    };

    col()
        .key("notes-files-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(create_row)
        .child(ui::divider(t))
        .child(split)
}

fn view_knowledge_base(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;

    let mut chips = wrap_row()
        .pad_xy(tk.inset, space::SM)
        .gap(space::SM)
        .align(Align::Center)
        .child(
            ui::field(
                cx,
                "notes-kb-search",
                "Search CWE, OWASP, ATT&CK…",
                st.kb_query.clone(),
            )
            .on_change(|s: &mut App, _, v| {
                s.notes.kb_query = v;
                recompute_kb(s);
            })
            .build(cx)
            .w(240.0),
        );

    for (fw_id, label) in KB_FRAMEWORKS {
        let active = st.kb_framework == fw_id;
        chips = chips.child(
            ui::chip_toggle(cx, &format!("notes-kb-fw-{fw_id}"), label, active)
                .on_change(move |s: &mut App, _, _| {
                    s.notes.kb_framework = fw_id.to_string();
                    recompute_kb(s);
                })
                .build(cx),
        );
    }

    let selected = st
        .selected_kb_id
        .as_deref()
        .and_then(|id| st.kb_entries.iter().find(|e| e.id == id))
        .or_else(|| st.kb_entries.first());

    let mut list_scroll = col()
        .key("notes-kb-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if st.kb_entries.is_empty() {
        list_scroll = list_scroll.child(ui::empty_state(
            cx,
            "notes-kb-empty",
            "No knowledge entries match",
            Some("Try another keyword or reset the framework filter to All."),
            None,
        ));
    } else {
        for entry in &st.kb_entries {
            let is_sel = selected.is_some_and(|s| s.id == entry.id);
            let eid = entry.id.clone();
            list_scroll = list_scroll
                .child(
                    col()
                        .key(format!("notes-kb-item-{}", entry.id))
                        .role(Role::Option)
                        .label(entry.title.clone())
                        .selected(is_sel)
                        .focusable()
                        .focus_ring(t.colors.focus_ring)
                        .w_full()
                        .align(Align::Start)
                        .pad_xy(tk.inset, space::SM)
                        .gap(space::XS)
                        .fill(if is_sel {
                            ui::color::selection(t)
                        } else {
                            weft::Color::TRANSPARENT
                        })
                        .hover_fill(if is_sel {
                            ui::color::selection(t)
                        } else {
                            ui::color::hover(t)
                        })
                        .on_press(move |s: &mut App| {
                            s.notes.selected_kb_id = Some(eid.clone());
                        })
                        .child(
                            row()
                                .w_full()
                                .gap(space::SM)
                                .align(Align::Center)
                                .child(ui::tag(cx, entry.id.clone(), Tone::Accent))
                                .child(ui::tag(cx, entry.framework.clone(), Tone::Neutral)),
                        )
                        .child(
                            ui::text::body_strong(t, entry.title.as_str())
                                .min_w(0.0)
                                .tooltip(entry.title.clone()),
                        )
                        .child(
                            ui::text::caption(t, entry.summary.as_str())
                                .min_w(0.0)
                                .tooltip(entry.summary.clone()),
                        ),
                )
                .child(ui::divider(t));
        }
    }

    let left_pane = col()
        .key("notes-kb-left")
        .child(ui::section_header(
            cx,
            "notes-kb-list-head",
            "Offline Taxonomy",
            [ui::text::caption(
                t,
                format!("{} matches", st.kb_entries.len()),
            )],
        ))
        .child(list_scroll);

    let right_pane = match selected {
        Some(entry) => {
            let copy_text = format!(
                "{} ({}) — {}\n\nSummary:\n{}\n\nVerification Focus:\n{}\n\nRemediation:\n{}",
                entry.id,
                entry.framework,
                entry.title,
                entry.summary,
                entry.verification_focus,
                entry.remediation
            );
            let mut tags = wrap_row().gap(space::XS).align(Align::Center);
            for tag_val in &entry.tags {
                tags = tags.child(ui::tag(cx, tag_val.clone(), Tone::Neutral));
            }
            col()
                .key("notes-kb-detail")
                .child(ui::section_header(
                    cx,
                    "notes-kb-detail-head",
                    &entry.id,
                    [
                        ui::tag(cx, entry.framework.clone(), Tone::Accent),
                        ui::button(cx, "notes-kb-copy", "Copy Entry", Kind::Quiet)
                            .icon(Builtin::Copy)
                            .on_press(move |s: &mut App, act: &mut Act| {
                                act.copy(copy_text.clone());
                                s.toast(Tone::Success, "Copied knowledge entry.");
                            })
                            .build(cx),
                    ],
                ))
                .child(
                    col()
                        .key("notes-kb-detail-scroll")
                        .w_full()
                        .grow(1.0)
                        .h(0.0)
                        .scroll_y()
                        .pad_xy(tk.inset, tk.block)
                        .gap(tk.block)
                        .child(
                            ui::text::title(t, entry.title.as_str())
                                .align_self(Align::Start)
                                .tooltip(entry.title.clone()),
                        )
                        .child(tags)
                        .child(
                            col()
                                .w_full()
                                .gap(space::XS)
                                .child(ui::text::body_strong(t, "Summary"))
                                .child(
                                    ui::text::body(t, entry.summary.as_str())
                                        .align_self(Align::Start),
                                ),
                        )
                        .child(
                            col()
                                .key("notes-kb-verify")
                                .w_full()
                                .gap(space::XS)
                                .child(ui::text::body_strong(t, "Verification Focus"))
                                .child(
                                    ui::text::body(t, entry.verification_focus.as_str())
                                        .color(t.colors.text_muted)
                                        .align_self(Align::Start),
                                ),
                        )
                        .child(
                            col()
                                .w_full()
                                .gap(space::XS)
                                .child(ui::text::body_strong(t, "Remediation"))
                                .child(
                                    col()
                                        .w_full()
                                        .pad_xy(space::MD, space::SM)
                                        .fill(ui::color::well(t))
                                        .radius(tk.radius.control)
                                        .child(
                                            ui::text::body(t, entry.remediation.as_str())
                                                .align_self(Align::Start),
                                        ),
                                ),
                        ),
                )
        }
        None => ui::empty_state(
            cx,
            "notes-kb-detail-empty",
            "Select an entry",
            Some(
                "Inspect verification checklists and remediation guidance for CWE, OWASP, and MITRE ATT&CK.",
            ),
            None,
        ),
    };

    let split = if size == Size::Compact {
        col()
            .key("notes-kb-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.w_full().h(220.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_pane.w_full().grow(1.0).h(0.0))
    } else {
        let lw = if size == Size::Wide { 360.0 } else { 290.0 };
        row()
            .key("notes-kb-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.w(lw).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_pane.grow(1.0).w(0.0).h_full())
    };

    col()
        .key("notes-kb-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(chips)
        .child(ui::divider(t))
        .child(split)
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

    let create_bar = wrap_row()
        .pad_xy(tk.inset, space::SM)
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::labeled_field(
            cx,
            "New SKILL",
            ui::field(
                cx,
                "notes-skill-new-id",
                "New playbook ID",
                st.new_skill_id.clone(),
            )
            .placeholder("custom-api-check")
            .on_change(|s: &mut App, _, v| s.notes.new_skill_id = v)
            .build(cx)
            .w(220.0),
        ))
        .child(
            ui::button(cx, "notes-skill-create", "New Playbook", Kind::Quiet)
                .icon(Builtin::Plus)
                .disabled(st.new_skill_id.trim().is_empty())
                .on_press(|s: &mut App, _| create_new_playbook_skill(s))
                .build(cx),
        )
        .child(ui::tag(
            cx,
            format!("{} playbooks", st.skills.len()),
            Tone::Neutral,
        ));

    let mut list_scroll = col()
        .key("notes-skills-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    for skill in &st.skills {
        let is_sel = active_skill.is_some_and(|a| a.id == skill.id);
        let sid = skill.id.clone();
        let md_src = skill.markdown.clone();
        list_scroll = list_scroll
            .child(
                col()
                    .key(format!("notes-skill-item-{}", skill.id))
                    .role(Role::Option)
                    .label(skill.name.clone())
                    .selected(is_sel)
                    .focusable()
                    .focus_ring(t.colors.focus_ring)
                    .w_full()
                    .pad_xy(tk.inset, space::SM)
                    .gap(space::XS)
                    .fill(if is_sel {
                        ui::color::selection(t)
                    } else {
                        weft::Color::TRANSPARENT
                    })
                    .hover_fill(if is_sel {
                        ui::color::selection(t)
                    } else {
                        ui::color::hover(t)
                    })
                    .on_press(move |s: &mut App| {
                        s.notes.selected_skill_id = Some(sid.clone());
                        s.notes.skill_draft = ui::text::sanitize_display(md_src.as_str());
                        s.notes.skill_md.set(&s.notes.skill_draft);
                    })
                    .child(
                        row()
                            .w_full()
                            .gap(space::SM)
                            .align(Align::Center)
                            .child(
                                ui::text::body_strong(t, skill.name.as_str())
                                    .min_w(0.0)
                                    .grow(1.0)
                                    .tooltip(skill.name.clone()),
                            )
                            .child(ui::tag(
                                cx,
                                skill.category.clone(),
                                if skill.builtin {
                                    Tone::Neutral
                                } else {
                                    Tone::Accent
                                },
                            )),
                    )
                    .child(
                        ui::text::caption(t, skill.summary.as_str())
                            .min_w(0.0)
                            .tooltip(skill.summary.clone()),
                    ),
            )
            .child(ui::divider(t));
    }

    let left_pane = col()
        .key("notes-skills-left")
        .child(ui::section_header(
            cx,
            "notes-skills-list-head",
            "Playbook Skills",
            [ui::tag(cx, "SKILL.md", Tone::Neutral)],
        ))
        .child(list_scroll);

    let mode_seg = ui::segmented("notes-skill-mode", "Playbook view mode", EDITOR_MODE_LABELS)
        .selected(Some(st.skill_mode.index()))
        .on_select(|s, _, idx| {
            s.notes.skill_mode = EditorMode::from_index(idx);
        })
        .fold(size, st.open == Some(OpenMenu::SkillMode), |s, o| {
            s.notes.open = o.then_some(OpenMenu::SkillMode)
        })
        .build(cx);

    let skill_editor = col()
        .key("notes-skill-editor-col")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(
            cx,
            "notes-skill-editor-head",
            "Markdown",
            [],
        ))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .pad_xy(tk.inset, tk.block)
                .child(
                    Textarea::new(
                        "notes-skill-textarea",
                        "Playbook SKILL.md markdown",
                        st.skill_draft.clone(),
                    )
                    .min_height(240.0)
                    .on_change(|s: &mut App, _, v| {
                        s.notes.skill_draft = ui::text::sanitize_display(v);
                        s.notes.skill_md.set(&s.notes.skill_draft);
                    })
                    .build(cx)
                    .grow(1.0),
                ),
        );

    let skill_preview = col()
        .key("notes-skill-preview-col")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(
            cx,
            "notes-skill-preview-head",
            "Preview",
            [],
        ))
        .child(
            col()
                .key("notes-skill-preview-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .fill(ui::color::well(t))
                .pad_xy(tk.inset, tk.block)
                .child(st.skill_md.view(cx)),
        );

    let right_body = match st.skill_mode {
        EditorMode::Edit => skill_editor,
        EditorMode::Preview => skill_preview,
        EditorMode::Split => {
            if size == Size::Compact {
                col()
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .child(skill_editor)
                    .child(ui::divider(t))
                    .child(skill_preview)
            } else {
                row()
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .child(skill_editor.w(0.0).grow(1.0).h_full())
                    .child(ui::vdivider(t))
                    .child(skill_preview.w(0.0).grow(1.0).h_full())
            }
        }
    };

    let right_title = active_skill.map_or("Playbook", |s| s.name.as_str());
    let right_pane = col()
        .key("notes-skill-detail")
        .child(ui::section_header(
            cx,
            "notes-skill-detail-head",
            right_title,
            [mode_seg],
        ))
        .child(right_body);

    let split = if size == Size::Compact {
        col()
            .key("notes-skills-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.w_full().h(200.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_pane.w_full().grow(1.0).h(0.0))
    } else {
        let lw = if size == Size::Wide { 320.0 } else { 260.0 };
        row()
            .key("notes-skills-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.w(lw).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_pane.grow(1.0).w(0.0).h_full())
    };

    col()
        .key("notes-skills-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(create_bar)
        .child(ui::divider(t))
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
