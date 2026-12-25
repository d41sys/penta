//! Extensions pane: workspace Luau scripts run over captured HTTP messages, custom YAML
//! passive/active audit templates with live validation, offline passive check runs over
//! saved history, and the interactive Active Check Bench.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use ::plugins::run_luau_http_hook;
use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use domain::{AuditTemplateRecord, BlobStore, HeaderList, TrafficRecord, WorkspaceStore};
use proxy::active::{AuditRequest, CustomCheckTestReport, test_custom_check};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::templates::{AuditTemplate, sample_active_template_yaml};
use proxy::{
    decode_body_for_text, evaluate_yaml_template, parse_yaml_template, sample_audit_template_yaml,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use weft::kit::{CodeEditor, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cursor, Cx, El, col, row};

use crate::App;
use crate::host::{Host, now_ms, record_url};
use crate::http_text::parse_request;
use crate::panes::Pane;
use ui::{self, FadeScroll, Item, Kind, Size, Tokens, form, grid, space, text as role};

mod actions;
mod bench;
mod catalog;
mod check_runs;
mod checks;
mod data;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod live;
mod permissions;
mod plugins;
mod scripts;

pub use actions::opened;
use actions::*;
use bench::view_active_bench;
use check_runs::view_check_runs;
use checks::view_yaml_templates;
use data::*;
use scripts::view_luau_scripts;

pub(crate) use plugins::{confirm_exit, confirm_switch, license_tone, license_warning};

/// Stop every running plugin job and wait (bounded) until each process group is killed and
/// each container stopped. Called before the workspace's host and runtime are dropped:
/// closing the window, quitting, switching workspace. Returns (and logs) the jobs that had
/// not stopped in time; their leftover containers are removed when Penta next starts.
pub(crate) fn stop_running_jobs(st: &State) -> Vec<String> {
    let left = plugins::stop_running_jobs(&st.plugins, plugins::JOB_TEARDOWN_WAIT);
    if !left.is_empty() {
        eprintln!(
            "penta-weft: still stopping after {} s, abandoned: {}",
            plugins::JOB_TEARDOWN_WAIT.as_secs(),
            left.join(", ")
        );
    }
    left
}

const SCRIPTS_KV: &str = "extensibility_scripts";
// ---- Sub-tabs & state --------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExtensionsTab {
    #[default]
    Installed,
    Available,
    LuauScripts,
    YamlTemplates,
    CheckRuns,
    ActiveCheckBench,
    Runs,
}

impl ExtensionsTab {
    const LABELS: [&'static str; 7] = [
        "Installed",
        "Available",
        "Scripts",
        "Checks",
        "Check runs",
        "Check bench",
        "Runs",
    ];

    fn index(self) -> usize {
        match self {
            Self::Installed => 0,
            Self::Available => 1,
            Self::LuauScripts => 2,
            Self::YamlTemplates => 3,
            Self::CheckRuns => 4,
            Self::ActiveCheckBench => 5,
            Self::Runs => 6,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Available,
            2 => Self::LuauScripts,
            3 => Self::YamlTemplates,
            4 => Self::CheckRuns,
            5 => Self::ActiveCheckBench,
            6 => Self::Runs,
            _ => Self::Installed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenMenu {
    ScriptHistory,
    BenchTemplate,
    BenchHistory,
}

pub struct State {
    tab: ExtensionsTab,
    open_menu: Option<OpenMenu>,

    // Shared recent History choices
    history_choices: Vec<HistoryChoice>,

    // Installed and Available
    catalog: catalog::Catalog,

    // Luau Scripts
    scripts: Vec<ScriptRecord>,
    selected_script_id: Option<String>,
    script_name: String,
    script_entry: String,
    script_source: String,
    script_history_idx: usize, // 0 = Sample message, 1.. = history_choices[i-1]
    script_running: bool,
    script_output: Option<ScriptRunOutput>,

    // YAML Templates
    templates: Vec<AuditTemplateRecord>,
    selected_template_id: Option<String>,
    yaml_draft: String,
    yaml_enabled: bool,
    yaml_validation: Result<AuditTemplate, String>,

    // Check Runs
    hosts: Vec<String>,
    chosen_hosts: BTreeSet<String>,
    chosen_templates: BTreeSet<String>,
    check_limit_text: String,
    check_running: bool,
    check_cancel: Option<Arc<AtomicBool>>,
    last_run_outcome: Option<CheckRunOutcome>,
    check_matches: Vec<CheckMatch>,
    /// The match (index into `check_matches`) whose evidence shows under the table.
    match_sel: Option<usize>,

    // Active Check Bench
    bench_yaml: String,
    bench_origin: String,
    bench_raw_request: String,
    bench_extra_headers: String,
    bench_busy: bool,
    bench_error: Option<String>,
    bench_report: Option<CustomCheckTestReport>,
    splits: ui::Splits,

    // Workspace plugins, their jobs and dialogs
    plugins: plugins::Plugins,
}

impl Default for State {
    fn default() -> Self {
        let initial_yaml = sample_audit_template_yaml().to_string();
        let yaml_validation = parse_yaml_template(&initial_yaml);
        let bench_yaml = sample_active_template_yaml().to_string();
        Self {
            tab: ExtensionsTab::Installed,
            open_menu: None,
            history_choices: Vec::new(),

            catalog: catalog::Catalog::default(),

            scripts: Vec::new(),
            selected_script_id: None,
            script_name: "Inspect Message".to_string(),
            script_entry: "run".to_string(),
            script_source: SAMPLE_LUAU_SCRIPT.to_string(),
            script_history_idx: 0,
            script_running: false,
            script_output: None,

            templates: Vec::new(),
            selected_template_id: None,
            yaml_draft: initial_yaml,
            yaml_enabled: true,
            yaml_validation,

            hosts: Vec::new(),
            chosen_hosts: BTreeSet::new(),
            chosen_templates: BTreeSet::new(),
            check_limit_text: "1000".to_string(),
            check_running: false,
            check_cancel: None,
            last_run_outcome: None,
            check_matches: Vec::new(),
            match_sel: None,

            bench_yaml,
            bench_origin: "http://127.0.0.1:3000".to_string(),
            bench_raw_request: DEFAULT_BENCH_RAW.to_string(),
            bench_extra_headers: String::new(),
            bench_busy: false,
            bench_error: None,
            bench_report: None,
            splits: ui::Splits::default(),
            plugins: plugins::Plugins::default(),
        }
    }
}

impl State {
    fn select_script(&mut self, rec: Option<&ScriptRecord>) {
        match rec {
            Some(s) => {
                self.selected_script_id = Some(s.id.clone());
                self.script_name = s.name.clone();
                self.script_source = s.source.clone();
            }
            None => {
                self.selected_script_id = None;
                self.script_name = "New Script".to_string();
                self.script_source = SAMPLE_LUAU_SCRIPT.to_string();
            }
        }
        self.script_output = None;
    }

    fn set_yaml_draft(&mut self, next: String) {
        self.yaml_validation = parse_yaml_template(&next);
        self.yaml_draft = next;
    }

    fn select_template(&mut self, rec: &AuditTemplateRecord) {
        self.selected_template_id = Some(rec.id.clone());
        self.yaml_enabled = rec.enabled;
        self.set_yaml_draft(rec.yaml_text.clone());
    }

    fn active_templates(&self) -> Vec<&AuditTemplateRecord> {
        self.templates
            .iter()
            .filter(|t| {
                parse_yaml_template(&t.yaml_text)
                    .ok()
                    .is_some_and(|parsed| parsed.active.is_some())
            })
            .collect()
    }

    fn passive_templates(&self) -> Vec<&AuditTemplateRecord> {
        self.templates
            .iter()
            .filter(|t| {
                parse_yaml_template(&t.yaml_text)
                    .ok()
                    .is_some_and(|parsed| parsed.active.is_none())
            })
            .collect()
    }

    fn selected_script_message(&self) -> Value {
        if let Some(idx) = self.script_history_idx.checked_sub(1)
            && let Some(choice) = self.history_choices.get(idx)
        {
            return choice.message_json.clone();
        }
        sample_script_message()
    }
}

// ---- View --------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    super::sections(
        "extensions-subtab",
        ExtensionsTab::LABELS,
        app.extensions.tab.index(),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.extensions.tab = ExtensionsTab::from_index(index);
    app.extensions.open_menu = None;
}

/// Show plugin `id` in Extensions: its Installed row when it is installed, else its Available entry.
pub fn show_plugin(app: &mut App, act: &mut Act, id: &str) {
    app.open_pane(act, Pane::Extensions);
    if app
        .extensions
        .plugins
        .installed()
        .iter()
        .any(|p| p.manifest.id == id)
    {
        app.extensions.catalog.show_installed_plugin(id);
        app.extensions.tab = ExtensionsTab::Installed;
    } else {
        app.extensions.catalog.show_available(id);
        app.extensions.tab = ExtensionsTab::Available;
    }
}

/// Opens the Scripts section on a new, unsaved script.
fn new_script(app: &mut App) {
    app.extensions.select_script(None);
    app.extensions.tab = ExtensionsTab::LuauScripts;
}

/// Opens the Checks section on the passive sample, unsaved.
fn new_check(app: &mut App) {
    app.extensions.selected_template_id = None;
    app.extensions.yaml_enabled = true;
    app.extensions
        .set_yaml_draft(sample_audit_template_yaml().to_string());
    app.extensions.tab = ExtensionsTab::YamlTemplates;
}

/// The island header's actions (`panes::header_actions`): the section's primary actions.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.extensions;
    let refresh = || {
        ui::chrome_button("extensions-refresh", "Refresh", Builtin::Refresh)
            .on_press(|app: &mut App, _| {
                app.ask_refresh(Pane::Extensions);
                refresh_workspace_data(app);
            })
            .build(cx)
            .tooltip("Reload extensions from the workspace")
    };
    let new_script_btn = || {
        ui::chrome_button("extensions-script-new", "New script", Builtin::Plus)
            .on_press(|app: &mut App, _| new_script(app))
            .build(cx)
            .tooltip("New Luau script")
    };
    match st.tab {
        ExtensionsTab::Installed => vec![
            refresh(),
            new_script_btn(),
            ui::chrome_button("extensions-tpl-new", "New check", Builtin::ListChecks)
                .on_press(|app: &mut App, _| new_check(app))
                .build(cx)
                .tooltip("New YAML check"),
        ],
        ExtensionsTab::Available => vec![
            refresh(),
            ui::chrome_button(
                "extensions-available-git",
                "Add from Git URL",
                Builtin::Plus,
            )
            .disabled(app.host.is_none())
            .on_press(|app: &mut App, _| plugins::open_add_git(app))
            .build(cx)
            .tooltip("Install a plugin or skill from a Git repository"),
        ],
        ExtensionsTab::Runs => vec![refresh()],
        ExtensionsTab::LuauScripts => vec![
            new_script_btn(),
            ui::chrome_button("extensions-script-run", "Run script", Builtin::Play)
                .disabled(st.script_running)
                .on_press(|app: &mut App, _| run_script_action(app))
                .build(cx)
                .tooltip(if st.script_running {
                    "Running…"
                } else {
                    "Run on the chosen message"
                }),
            ui::chrome_button("extensions-script-save", "Save script", Builtin::Check)
                .disabled(st.script_name.trim().is_empty())
                .on_press(|app: &mut App, _| save_script_action(app, false))
                .build(cx)
                .tooltip("Save script"),
        ],
        ExtensionsTab::YamlTemplates => vec![
            ui::chrome_button("extensions-tpl-new", "New check", Builtin::Plus)
                .on_press(|app: &mut App, _| new_check(app))
                .build(cx)
                .tooltip("New check from the passive sample"),
            ui::chrome_button("extensions-tpl-save", "Save check", Builtin::Check)
                .disabled(st.yaml_validation.is_err())
                .on_press(|app: &mut App, _| save_yaml_template_action(app))
                .build(cx)
                .tooltip("Save check"),
        ],
        ExtensionsTab::CheckRuns => {
            let run = if st.check_running {
                ui::chrome_button("extensions-run-stop", "Stop run", Builtin::Stop)
                    .on_press(|app: &mut App, _| stop_check_run_action(app))
                    .build(cx)
                    .tooltip("Stop run")
            } else {
                ui::chrome_button("extensions-run-start", "Run over History", Builtin::Play)
                    .disabled(st.chosen_templates.is_empty())
                    .on_press(|app: &mut App, _| start_check_run_action(app))
                    .build(cx)
                    .tooltip("Run the chosen checks over History")
            };
            vec![
                run,
                ui::chrome_button("extensions-runs-clear", "Clear results", Builtin::Trash)
                    .disabled(st.check_matches.is_empty())
                    .on_press(|app: &mut App, _| clear_check_results_action(app))
                    .build(cx)
                    .tooltip("Clear results"),
            ]
        }
        ExtensionsTab::ActiveCheckBench => vec![
            ui::chrome_button("extensions-bench-run", "Run bench", Builtin::Play)
                .disabled(st.bench_busy || app.host.is_none())
                .on_press(|app: &mut App, _| run_active_bench_action(app))
                .build(cx)
                .tooltip(if st.bench_busy {
                    "Running…"
                } else {
                    "Send the check's probes to the target"
                }),
        ],
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Extensions).max(320.0);
    let size = Size::of(width);
    let body = match app.extensions.tab {
        ExtensionsTab::Installed => catalog::view_installed(app, cx, width, size),
        ExtensionsTab::Available => catalog::view_available(app, cx, width, size),
        ExtensionsTab::LuauScripts => view_luau_scripts(app, cx, width, size),
        ExtensionsTab::YamlTemplates => view_yaml_templates(app, cx, width, size),
        ExtensionsTab::CheckRuns => view_check_runs(app, cx, width, size),
        ExtensionsTab::ActiveCheckBench => view_active_bench(app, cx, width, size),
        ExtensionsTab::Runs => plugins::view_runs(app, cx, width, size),
    };
    col()
        .key("extensions-root")
        .w_full()
        .h_full()
        .child(body)
        .children(plugins::view_dialog(app, cx))
}

/// A region's one-line note on the inset.
fn note_line(cx: &Cx, key: &str, words: impl Into<String>, color: weft::Color) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(key)
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .child(role::body(t, words).color(color).min_w(0.0).grow(1.0))
}

/// A split of this pane filling `span`, the divider kept in the pane's state.
fn split(app: &App, key: &'static str, span: (f32, f32)) -> ui::Split {
    ui::split(key, "Drag to resize", &app.extensions.splits.get(key), span)
}

/// A part over its chosen row's detail part, the divider between them resizes. Both are parts.
fn table_over_detail(
    app: &App,
    cx: &Cx,
    key: &'static str,
    size: Size,
    table: El<App>,
    detail: Option<El<App>>,
) -> El<App> {
    match detail {
        Some(detail) => split(app, key, app.body_span(cx, Pane::Extensions))
            .axis(ui::Axis::Vertical)
            .initial(if size == Size::Compact { 0.45 } else { 0.55 })
            .build(cx, table, detail, move |s| s.extensions.splits.at(key))
            .grow(1.0)
            .h(0.0),
        None => table.w_full().grow(1.0).h(0.0),
    }
}
