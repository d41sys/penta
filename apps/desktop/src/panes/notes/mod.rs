//! Knowledge & playbooks pane:
//! - Offline Security Knowledge Base (`agent::search_knowledge`): the entries in a rail, the
//!   framework behind the header's filter, and a reader
//! - Methodology Playbook Skills (`agent::list_playbook_skills` / `save_playbook_skill`)
//!   with `SKILL.md` authoring and live Markdown preview
//!
//! The workspace's files and notes live in `panes::files` and `panes::note`; the confined file
//! functions they and other panes use stay here (`files.rs`).

use std::path::{Path, PathBuf};

use agent::{
    KnowledgeEntry, PlaybookSkill, list_playbook_skills, save_playbook_skill, search_knowledge,
};
use weft::kit::{Mdx, Tone};
use weft::md::{CodeHeader, Markdown, MdStyle, Quote, TableRules};
use weft::{Act, Align, Builtin, Cx, El, col, row, wrap_row};

use crate::App;
use crate::panes::Pane;
use ui::{self, FadeScroll, Kind, Size, Tokens, space};

/// Hard size cap for workspace notes and text files (4 MiB).
pub const MAX_WORKSPACE_FILE_BYTES: usize = 4 * 1024 * 1024;

const TAB_LABELS: [&str; 2] = ["notes.tab_knowledge", "notes.tab_playbooks"];

const EDITOR_MODE_LABELS: [&str; 3] = ["notes.mode_edit", "notes.mode_split", "notes.mode_preview"];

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
    KnowledgeBase,
    PlaybookSkills,
}

impl NotesTab {
    fn index(self) -> usize {
        match self {
            Self::KnowledgeBase => 0,
            Self::PlaybookSkills => 1,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::PlaybookSkills,
            _ => Self::KnowledgeBase,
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
    SkillMode,
    KbFramework,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceFileEntry {
    pub path: String,
    pub bytes: u64,
}

mod files;
mod kb;
mod skills;

pub use files::{
    create_confined_workspace_file, delete_confined_workspace_file, list_confined_workspace_files,
    read_confined_workspace_file, validate_workspace_user_rel_path, write_confined_workspace_file,
};
pub use kb::query_knowledge_base;
use kb::*;
use skills::*;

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
    /// Shares the first side of each resizable split takes.
    splits: ui::Splits,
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
    /// The New playbook dialog is open.
    new_open: bool,
    new_skill_id: String,
    packages: skills::Packages,
    blocked: skills::Blocked,
}

impl Default for State {
    fn default() -> Self {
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
            tab: NotesTab::KnowledgeBase,
            open: None,
            splits: ui::Splits::default(),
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
            new_open: false,
            new_skill_id: String::new(),
            packages: skills::Packages::default(),
            blocked: skills::Blocked::default(),
        }
    }
}

// ---- Lifecycle & Host Wiring --------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.notes.loaded {
        return;
    }
    app.notes.loaded = true;
    refresh_playbook_skills(app);
}

// ---- View ---------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let labels = TAB_LABELS.map(|key| app.text(key));
    super::sections(
        "notes-tabs",
        labels.iter().map(String::as_str),
        app.notes.tab.index(),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.notes.tab = NotesTab::from_index(index);
    app.notes.open = None;
    if app.notes.tab == NotesTab::PlaybookSkills {
        refresh_playbook_skills(app);
    }
}

/// The island header's tools: search, count and framework over the knowledge base; New,
/// Import and Save over the playbooks.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    match app.notes.tab {
        NotesTab::KnowledgeBase => kb_header(app, cx),
        NotesTab::PlaybookSkills => skills_header(app, cx),
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let body = match app.notes.tab {
        NotesTab::KnowledgeBase => view_knowledge_base(app, cx),
        NotesTab::PlaybookSkills => view_playbook_skills(app, cx),
    };
    col()
        .key("notes-root")
        .w_full()
        .h_full()
        .child(body)
        .children(skills::overlays(app, cx))
}

/// Edit, Split or Preview, in the strip of the part it changes.
fn mode_segment(app: &App, cx: &Cx) -> El<App> {
    let size = app.pane_size(cx, Pane::Notes);
    ui::segmented(
        "notes-skill-mode",
        cx.text("notes.playbook_view"),
        EDITOR_MODE_LABELS.map(|key| cx.text(key)),
    )
    .selected(Some(app.notes.skill_mode.index()))
    .on_select(|s: &mut App, _, idx| s.notes.skill_mode = EditorMode::from_index(idx))
    .fold(size, app.notes.open == Some(OpenMenu::SkillMode), |s, o| {
        s.notes.open = o.then_some(OpenMenu::SkillMode)
    })
    .build(cx)
}

/// Rendered Markdown on the island, scrolling with fades.
pub(crate) fn preview_region(cx: &Cx, key: &str, md: &Markdown<App>) -> El<App> {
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

/// The pane's two columns: the list of the shown tab in the rail, `detail` laid out for the
/// box it gets.
fn columns(
    app: &App,
    cx: &Cx,
    key: &'static str,
    rail: El<App>,
    detail: impl FnOnce((f32, f32)) -> El<App>,
    get: fn(&mut App) -> &mut ui::SplitState,
) -> El<App> {
    let split = ui::master_detail(
        key,
        cx.text("notes.resize_columns"),
        &app.notes.splits.get(key),
        app.body_box(cx, Pane::Notes),
    );
    let size = split.layout().second;
    split.build(cx, rail, detail(size), get)
}

/// A rail: its title over its rows.
fn rail(cx: &Cx, key: &str, title: &str, rows: Vec<ui::RailRow<App>>) -> El<App> {
    col()
        .w_full()
        .h_full()
        .child(ui::rail_head(cx, &format!("{key}-head"), title, []))
        .child(ui::rail_list(cx, key, title, rows))
}

/// What the shown tab edits, for find and replace: its text, the key of its field and what
/// typing in that field does. `None` on the Knowledge Base and while no file is open.
pub(crate) fn find_target(app: &App) -> Option<(&str, &'static str, crate::shell::find::Apply)> {
    let st = &app.notes;
    match st.tab {
        NotesTab::PlaybookSkills if skills::selected_read_only(st) => None,
        NotesTab::PlaybookSkills => Some((
            st.skill_draft.as_str(),
            "notes-skill-textarea:area",
            |s, v| {
                s.notes.skill_draft = ui::text::strip_bom(v);
                s.notes.skill_md.set(&s.notes.skill_draft);
            },
        )),
        NotesTab::KnowledgeBase => None,
    }
}

#[cfg(test)]
mod tests {
    use super::files::validate_workspace_file_size;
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
            ".penta-writer.lock",
            ".penta-writer.holder",
            ".penta-guests.lock",
            ".penta-pace/h-api.lab.state",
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
        assert_eq!(read_confined_workspace_file(dir.path(), "notes.md")?, None);
        write_confined_workspace_file(dir.path(), "notes.md", payload)?;
        let read_back = read_confined_workspace_file(dir.path(), "notes.md")?;
        assert_eq!(read_back.as_deref(), Some(payload));

        // Creating a file over an existing one is refused and leaves its content alone.
        assert!(create_confined_workspace_file(dir.path(), "notes.md").is_err());
        let kept = read_confined_workspace_file(dir.path(), "notes.md")?;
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
