//! Native Code review: review a folder or a git range, read the findings in the code, decide
//! about each one; plus the diff, the hotspot prompts, the rules, bug-bounty intake and the
//! threat model.
//!
//! Review reads a folder (through `ConfinedRepo`) or the files a range changed (through the
//! hardened git runner), scans them with the engine in `domain::review` (regex rules and
//! tree-sitter taint for JavaScript, TypeScript and Python), and keeps findings and the
//! reviewer's decisions in the workspace store. SARIF 2.1.0 comes in and goes out; Opengrep
//! or Semgrep run only when asked, in the sandbox, with no network.

mod agent;
mod bridges;
mod detail;
mod diff;
mod hotspots;
mod intake;
mod labels;
mod opengrep;
mod page;
mod rules;
mod scan;
mod state;
mod syntax;
mod threat;
mod tree;
mod viewer;

#[cfg(test)]
mod live;

use std::path::PathBuf;

use domain::{
    CodeReviewAnnotationInput, CodeReviewAnnotationRecord, CodeReviewCoverageSummary,
    CodeReviewDiff, CodeReviewError, CodeReviewFileRecord, CodeReviewStatus, ConfinedRepo,
    DiffLineKind, FileChangeKind, HotspotCategory, HotspotScore, IntakeSource, PriorityTier,
    SlaPolicy, SlaStatus, StoreError, TriageQueueEntry, TriageSeverity, WorkspaceStore,
    build_triage_queue, export_triage_queue_csv, export_triage_queue_markdown, parse_intake_json,
    parse_unified_diff, rank_diff_hotspots, scan_text_hotspots,
};
use weft::kit::{Banner, CodeEditor, Dialog, MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col};
use workflow::{
    OpengrepVariantRule, RouteJumpIndex, SourceRoute, StrideError, SystemArchitectureInput,
    ThreatModelReport, ThreatSeverity, VariantError, VariantFindingInput, VariantSinkKind,
    correlate_routes_with_blackbox, extract_routes_from_repo, generate_opengrep_variant_rule,
    generate_stride_atlas_threat_model,
};

use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use ui::{self, FadeScroll, Item, Kind, Size, Tokens, grid, space};

use self::bridges::*;
use self::diff::*;
use self::hotspots::*;
use self::intake::*;
use self::labels::*;
use self::rules::*;
use self::state::{Doc, Modal};
use self::threat::*;

const MAX_REPO_FILES_UI: usize = 500;
const MAX_TRAFFIC_CORRELATE: usize = 500;
const MAX_LEDGER_LIMIT: usize = 500;
/// Rows drawn in the hotspot and route lists; the counts above them say when more exist.
const MAX_HOTSPOT_ROWS: usize = 150;
const MAX_ROUTE_ROWS: usize = 150;

const TAB_LABELS: [&str; 6] = [
    "Review",
    "Diff",
    "Hotspots",
    "Rules",
    "Intake",
    "Threat model",
];

/// The dialogs' width.
const DIALOG_W: f32 = 560.0;

const SEVERITY_OPTIONS: [&str; 5] = ["critical", "high", "medium", "low", "info"];

const SINK_KIND_OPTIONS: [&str; 6] = [
    "SQL Injection (CWE-89)",
    "Shell Command Injection (CWE-78)",
    "SSRF Fetch (CWE-918)",
    "Unsafe Deserialization (CWE-502)",
    "Missing Auth Middleware (CWE-862)",
    "Custom Snippet",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CodeReviewTab {
    #[default]
    Review,
    Diff,
    Hotspots,
    Rules,
    Intake,
    ThreatModel,
}

impl CodeReviewTab {
    fn index(self) -> usize {
        match self {
            Self::Review => 0,
            Self::Diff => 1,
            Self::Hotspots => 2,
            Self::Rules => 3,
            Self::Intake => 4,
            Self::ThreatModel => 5,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Diff,
            2 => Self::Hotspots,
            3 => Self::Rules,
            4 => Self::Intake,
            5 => Self::ThreatModel,
            _ => Self::Review,
        }
    }
}

/// What the Hotspots section lists on its left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FindingList {
    #[default]
    Hotspots,
    Annotations,
}

/// What the Intake section shows beside the input: the queue, or its export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TriageView {
    #[default]
    Queue,
    Markdown,
    Csv,
}

/// What the Rules section shows: the built-in rules, the variant rule, or the source routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RulesView {
    #[default]
    BuiltIn,
    Variant,
    Routes,
}

/// A row of the threat checklist: MITRE ATLAS items come first, then STRIDE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatRow {
    Atlas(usize),
    Stride(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThreatPreviewMode {
    #[default]
    Checklist,
    Mermaid,
    Markdown,
}

pub struct State {
    loaded: bool,
    tab: CodeReviewTab,

    // Review
    review: state::Review,
    /// The folder typed, and the one read (what the other sections work on).
    repo_path: String,
    opened_repo_root: Option<PathBuf>,
    file_records: Vec<CodeReviewFileRecord>,
    coverage_summary: CodeReviewCoverageSummary,

    // Diff (the range's ends are the Review section's too)
    diff_base_ref: String,
    diff_head_ref: String,
    diff_input: String,
    diff_paste_open: bool,
    diff_busy: bool,
    parsed_diff: Option<CodeReviewDiff>,
    selected_diff_file: Option<usize>,
    diff_hotspots: Vec<HotspotScore>,
    diff_error: Option<String>,

    // Hotspots & annotations
    finding_list: FindingList,
    finding_list_open: bool,
    hotspot_scores: Vec<HotspotScore>,
    hotspot_scanning: bool,
    hotspot_error: Option<String>,
    hotspot_category_filter: Option<HotspotCategory>,
    category_open: bool,
    selected_hotspot: Option<(String, u32)>,
    selected_annotation: Option<String>,
    ann_dialog_open: bool,
    annotations: Vec<CodeReviewAnnotationRecord>,
    ann_file_path: String,
    ann_line_start: String,
    ann_line_end: String,
    ann_severity_idx: usize,
    ann_severity_open: bool,
    ann_category: String,
    ann_body: String,
    ann_error: Option<String>,

    // Rules
    rules_view: RulesView,
    rules_view_open: bool,
    selected_rule: usize,
    routes: Vec<SourceRoute>,
    route_index: Option<RouteJumpIndex>,
    routes_busy: bool,
    routes_error: Option<String>,
    selected_route: Option<usize>,
    rule_dialog_open: bool,
    variant_finding_id: String,
    variant_title: String,
    variant_file_path: String,
    variant_line: String,
    variant_severity_idx: usize,
    variant_severity_open: bool,
    variant_sink_idx: usize,
    variant_sink_open: bool,
    variant_snippet: String,
    generated_rule: Option<OpengrepVariantRule>,
    variant_error: Option<String>,

    // Intake & threat model
    triage_source_idx: usize,
    triage_source_open: bool,
    triage_input: String,
    triage_queue: Vec<TriageQueueEntry>,
    triage_error: Option<String>,
    selected_triage: Option<usize>,
    triage_view: TriageView,
    triage_view_open: bool,
    arch_input: String,
    threat_report: Option<ThreatModelReport>,
    threat_error: Option<String>,
    selected_threat: Option<ThreatRow>,
    /// Where each split's divider was left.
    splits: ui::Splits,
    threat_preview_mode: ThreatPreviewMode,
    threat_preview_open: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            loaded: false,
            tab: CodeReviewTab::Review,

            review: state::Review::default(),
            repo_path: String::new(),
            opened_repo_root: None,
            file_records: Vec::new(),
            coverage_summary: CodeReviewCoverageSummary {
                total_files: 0,
                unreviewed: 0,
                in_review: 0,
                clean: 0,
                flagged: 0,
                total_annotations: 0,
                highest_hotspot_score: 0,
            },

            diff_base_ref: "HEAD~1".to_string(),
            diff_head_ref: "HEAD".to_string(),
            diff_input: String::new(),
            diff_paste_open: false,
            diff_busy: false,
            parsed_diff: None,
            selected_diff_file: None,
            diff_hotspots: Vec::new(),
            diff_error: None,

            finding_list: FindingList::Hotspots,
            finding_list_open: false,
            hotspot_scores: Vec::new(),
            hotspot_scanning: false,
            hotspot_error: None,
            hotspot_category_filter: None,
            category_open: false,
            selected_hotspot: None,
            selected_annotation: None,
            ann_dialog_open: false,
            annotations: Vec::new(),
            ann_file_path: String::new(),
            ann_line_start: String::new(),
            ann_line_end: String::new(),
            ann_severity_idx: 1,
            ann_severity_open: false,
            ann_category: String::new(),
            ann_body: String::new(),
            ann_error: None,

            rules_view: RulesView::BuiltIn,
            rules_view_open: false,
            selected_rule: 0,
            routes: Vec::new(),
            route_index: None,
            routes_busy: false,
            routes_error: None,
            selected_route: None,
            rule_dialog_open: false,
            variant_finding_id: String::new(),
            variant_title: String::new(),
            variant_file_path: String::new(),
            variant_line: String::new(),
            variant_severity_idx: 1,
            variant_severity_open: false,
            variant_sink_idx: 0,
            variant_sink_open: false,
            variant_snippet: String::new(),
            generated_rule: None,
            variant_error: None,

            triage_source_idx: 0,
            triage_source_open: false,
            triage_input: String::new(),
            triage_queue: Vec::new(),
            triage_error: None,
            selected_triage: None,
            triage_view: TriageView::Queue,
            triage_view_open: false,
            arch_input: String::new(),
            threat_report: None,
            threat_error: None,
            selected_threat: None,
            splits: ui::Splits::default(),
            threat_preview_mode: ThreatPreviewMode::Checklist,
            threat_preview_open: false,
        }
    }
}

// ---- Lifecycle ----------------------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.code_review.loaded {
        return;
    }
    app.code_review.loaded = true;
    if app.code_review.repo_path.trim().is_empty()
        && let Some(host) = app.host.as_ref()
    {
        app.code_review.repo_path = host.folder.display().to_string();
    }
    refresh_ledger(app);
    if !app.code_review.repo_path.trim().is_empty() {
        scan::load_action(app);
    }
}

/// Files' "Send to Code review": shows `rel`, a file under `root`, in the viewer, reading `root`
/// as the folder under review first when another one is open.
pub(crate) fn review_file(app: &mut App, act: &mut Act, root: PathBuf, rel: String) {
    app.open_pane(act, Pane::CodeReview);
    app.code_review.tab = CodeReviewTab::Review;
    let open = app
        .code_review
        .opened_repo_root
        .as_deref()
        .is_some_and(|r| r == root.as_path() || root.canonicalize().is_ok_and(|c| c == r));
    if open && app.code_review.review.source == state::Source::Folder {
        scan::open_file(app, act, rel, None);
    } else {
        app.code_review.repo_path = root.display().to_string();
        app.code_review.opened_repo_root = None;
        app.code_review.review.source = state::Source::Folder;
        scan::reset_view(app);
        app.code_review.review.pending_file = Some((rel, None));
        scan::load_action(app);
    }
}

/// Open `path` in the viewer with `line` in view: from the Hotspots and annotation lists.
fn open_at_line(app: &mut App, act: &mut Act, path: String, line: u32) {
    scan::open_file(app, act, path, Some(line));
}

pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    super::sections("code-review-tabs", TAB_LABELS, app.code_review.tab.index())
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.code_review.tab = CodeReviewTab::from_index(index);
}

/// One header action: `label` as its name and tooltip, or `busy` (disabled) while it runs.
fn run_action(
    cx: &Cx,
    key: &str,
    label: &str,
    busy: Option<&str>,
    glyph: Builtin,
    run: fn(&mut App),
) -> El<App> {
    let words = busy.unwrap_or(label);
    ui::chrome_button(key, words, glyph)
        .disabled(busy.is_some())
        .on_press(move |s: &mut App, _| run(s))
        .build(cx)
        .tooltip(words)
}

/// The island header's actions (`panes::header_actions`): each section's run, disabled with
/// its progress as its name while it runs.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.code_review;
    match st.tab {
        CodeReviewTab::Review => page::header_actions(app, cx),
        CodeReviewTab::Diff => vec![run_action(
            cx,
            "code-review-git-diff",
            "Run git diff",
            st.diff_busy.then_some("Running git diff…"),
            Builtin::GitFork,
            run_git_diff_action,
        )],
        CodeReviewTab::Hotspots => vec![run_action(
            cx,
            "code-review-scan-hotspots",
            "Scan repository for hotspots",
            st.hotspot_scanning.then_some("Scanning…"),
            Builtin::Search,
            scan_repo_hotspots_action,
        )],
        CodeReviewTab::Rules => rules::header_actions(app, cx),
        CodeReviewTab::Intake => vec![run_action(
            cx,
            "code-review-build-triage",
            "Build triage queue",
            None,
            Builtin::Play,
            run_triage_queue_action,
        )],
        CodeReviewTab::ThreatModel => vec![run_action(
            cx,
            "code-review-generate-threat-model",
            "Generate threat model",
            None,
            Builtin::Shield,
            run_threat_model_action,
        )],
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let pane_w = app.pane_width(cx, Pane::CodeReview);
    let size = app.pane_size(cx, Pane::CodeReview);
    let (bar, body) = match app.code_review.tab {
        CodeReviewTab::Review => (
            Some(page::toolbar(app, cx, pane_w, size)),
            page::body(app, cx),
        ),
        CodeReviewTab::Diff => (Some(diff_toolbar(app, cx, pane_w)), view_diff(app, cx)),
        CodeReviewTab::Hotspots => (
            Some(hotspots_toolbar(app, cx, pane_w)),
            view_hotspots(app, cx, size),
        ),
        CodeReviewTab::Rules => (
            Some(rules::toolbar(app, cx, pane_w)),
            rules::view(app, cx, size),
        ),
        CodeReviewTab::Intake => (
            Some(triage_toolbar(app, cx, pane_w)),
            view_triage(app, cx, size),
        ),
        CodeReviewTab::ThreatModel => (
            Some(threat_toolbar(app, cx, pane_w)),
            view_threat(app, cx, size),
        ),
    };
    let mut root = col().key("code-review-root").w_full().h_full();
    if let Some(bar) = bar {
        root = root.child(bar);
    }
    root.child(body)
        .children(annotation_dialog(app, cx))
        .children(rule_dialog(app, cx))
        .children(diff_paste_dialog(app, cx))
        .children(page::dialogs(app, cx))
}

/// A list beside its detail in this pane (one over the other when compact or when they do
/// not fit), the list keeping `min_left` and the detail `min_right`; the divider is kept in
/// the pane's state.
fn split(
    app: &App,
    cx: &Cx,
    key: &'static str,
    mins: (f32, f32),
    (left, right): (El<App>, El<App>),
) -> El<App> {
    split_with(app, cx, key, mins, left, |_| right)
}

/// [`split`] whose right side is made once the room it gets is known (`(width, height)`).
fn split_with(
    app: &App,
    cx: &Cx,
    key: &'static str,
    (min_left, min_right): (f32, f32),
    left: El<App>,
    right: impl FnOnce((f32, f32)) -> El<App>,
) -> El<App> {
    let span = (
        app.pane_width(cx, Pane::CodeReview),
        app.below_toolbar(cx, Pane::CodeReview),
    );
    let outer = ui::split(
        key,
        "Resize the two sides",
        &app.code_review.splits.get(key),
        span,
    )
    .list_detail(min_left, min_right)
    .stack(app.pane_size(cx, Pane::CodeReview) == Size::Compact);
    let room = outer.layout().second;
    outer
        .build(cx, left, right(room), move |s| s.code_review.splits.at(key))
        .grow(1.0)
        .h(0.0)
}

/// The queue region, and under it the chosen row's detail region when there is one.
fn over_detail(
    app: &App,
    cx: &Cx,
    key: &'static str,
    span: (f32, f32),
    queue: El<App>,
    detail: Option<(&str, El<App>)>,
) -> El<App> {
    let Some((title, strip)) = detail else {
        return queue;
    };
    let detail = ui::region(
        cx,
        &format!("{key}-detail-pane"),
        title,
        Vec::new(),
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, &format!("{key}-scroll"), ui::Surface::Island)
            .child(strip),
    );
    ui::split(
        key,
        "Resize the table and the detail",
        &app.code_review.splits.get(key),
        span,
    )
    .over(0.62)
    .build(cx, queue, detail, move |s| s.code_review.splits.at(key))
    .grow(1.0)
    .h(0.0)
}

// ---- Find ---------------------------------------------------------------------------------

/// The file viewer is on screen: Review, with a file read.
/// The repository the code review pane has open, else the path typed there: what an agent
/// reads source from.
pub(crate) fn repo_root(app: &App) -> Option<PathBuf> {
    scan::root_of(&app.code_review)
}

pub(crate) fn find_viewer(app: &App) -> bool {
    let st = &app.code_review;
    st.tab == CodeReviewTab::Review && st.review.viewer.doc.is_some()
}

/// The open file's source as the viewer shows it, built when called; `None` while the viewer
/// shows no file.
pub(crate) fn find_file(app: &App) -> Option<impl Fn() -> String + '_> {
    let doc = app
        .code_review
        .review
        .viewer
        .doc
        .as_ref()
        .filter(|_| find_viewer(app))?;
    Some(move || doc.text.clone())
}
