//! Knowledge & playbooks pane:
//! - Offline Security Knowledge Base (`agent::search_knowledge`) with a framework select
//!   and detail viewer
//! - Methodology Playbook Skills (`agent::list_playbook_skills` / `save_playbook_skill`)
//!   with `SKILL.md` authoring and live Markdown preview
//!
//! The workspace's files and notes live in `panes::files` and `panes::note`; the confined file
//! functions they and other panes use stay here (`files.rs`).

use std::path::{Path, PathBuf};

use agent::{
    KbSet, KnowledgeEntry, PlaybookSkill, list_playbook_skills, save_playbook_skill,
    search_knowledge,
};
use weft::kit::{Mdx, Tone};
use weft::md::{CodeHeader, Markdown, MdStyle, Quote, TableRules};
use weft::{Act, Align, Builtin, Cx, El, Role, col, row};

use crate::App;
use crate::panes::Pane;
use ui::{self, FadeScroll, Item, Kind, Size, Tokens, space};

/// Hard size cap for workspace notes and text files (4 MiB).
pub const MAX_WORKSPACE_FILE_BYTES: usize = 4 * 1024 * 1024;

const TAB_LABELS: [&str; 2] = ["Knowledge base", "Playbook skills"];

const EDITOR_MODE_LABELS: [&str; 3] = ["Edit", "Split", "Preview"];

/// Entries of the knowledge base filter: "All", then one per dataset.
const KB_FILTERS: usize = KbSet::ALL.len() + 1;

fn kb_filter_labels() -> [&'static str; KB_FILTERS] {
    std::array::from_fn(|i| match i.checked_sub(1) {
        None => "All",
        Some(at) => KbSet::ALL[at].label(),
    })
}

/// Stable key of an entry; ids repeat across datasets (an ATT&CK technique is in Enterprise and Cloud).
fn kb_key(e: &KnowledgeEntry) -> String {
    format!("{}:{}", e.set.as_str(), e.id)
}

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
    kb_set: Option<KbSet>,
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
    packages: skills::Packages,
}

impl Default for State {
    fn default() -> Self {
        let kb_entries = query_knowledge_base("", None);
        let selected_kb_id = kb_entries.first().map(kb_key);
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
            kb_set: None,
            kb_entries,
            selected_kb_id,
            skills,
            selected_skill_id,
            skill_draft,
            skill_mode: EditorMode::Split,
            skill_md,
            skill_saving: false,
            new_skill_id: String::new(),
            packages: skills::Packages::default(),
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

/// A row of a list beside an editor: the whole row chooses, the chosen one is tinted.
pub(super) fn list_row(t: &weft::Theme, key: String, label: String, chosen: bool) -> El<App> {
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

// ---- View ---------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    super::sections("notes-tabs", TAB_LABELS, app.notes.tab.index())
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.notes.tab = NotesTab::from_index(index);
    app.notes.open = None;
    if app.notes.tab == NotesTab::PlaybookSkills {
        refresh_playbook_skills(app);
    }
}

/// The island header's actions (`panes::header_actions`): the shown tab's save, and its
/// refresh or copy where it has one.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.notes;
    match st.tab {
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
                .disabled(
                    st.selected_skill_id.is_none()
                        || st.skill_saving
                        || skills::selected_read_only(st),
                )
                .on_press(|s: &mut App, _| save_current_playbook_skill(s))
                .build(cx)
                .tooltip(if skills::selected_read_only(st) {
                    "This skill comes from a package and is read only"
                } else {
                    "Save SKILL.md"
                }),
        ],
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let pane_w = app.pane_width(cx, Pane::Notes);
    let size = app.pane_size(cx, Pane::Notes);
    let (bar, body) = match app.notes.tab {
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
        .child(body)
        .children(skills::overlays(app, cx))
}

/// A caption at a toolbar's end, cut under a tooltip when the row is short.
fn bar_caption(t: &weft::Theme, words: String) -> Item<App> {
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
        .on_select(move |s: &mut App, _, idx| *field(&mut s.notes) = EditorMode::from_index(idx))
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
        let all = query_knowledge_base("", None);
        assert!(all.len() >= 12);

        let idor = query_knowledge_base("CWE-639", None);
        assert_eq!(idor.first().map(|e| e.id.as_str()), Some("CWE-639"));
        assert!(!idor[0].version.is_empty() && !idor[0].source.is_empty());

        for set in KbSet::ALL {
            let hits = query_knowledge_base("", Some(set));
            assert!(
                !hits.is_empty(),
                "expected non-empty KB hits for '{}'",
                set.label()
            );
            assert!(hits.iter().all(|e| e.set == set));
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
