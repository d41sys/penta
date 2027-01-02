//! Extensions pane: workspace Luau scripts run over captured HTTP messages, custom YAML
//! passive/active audit templates with live validation, offline passive check runs over
//! saved history, and the interactive Active Check Bench.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use ::plugins::{
    ScriptCancel, ScriptEnd, ScriptHost, ScriptLimit, ScriptLimits, ScriptReport, run_script,
    script_message, workspace_view,
};
use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use domain::{AuditTemplateRecord, BlobStore, HeaderList, TrafficRecord, WorkspaceStore};
use proxy::active::{AuditRequest, CustomCheckTestReport, test_custom_check};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::templates::{AuditTemplate, sample_active_template_yaml};
use proxy::{
    decode_body_for_text, evaluate_yaml_template, parse_yaml_template, sample_audit_template_yaml,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use weft::kit::{CodeEditor, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cursor, Cx, El, col, row};

use crate::App;
use crate::host::{Host, now_ms, record_url};
use crate::http_text::parse_request;
use crate::panes::Pane;
use ui::{self, FadeScroll, Kind, Size, Tokens, form, grid, space, text as role};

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
mod suggest;

pub use actions::opened;
use actions::*;
use bench::view_active_bench;
use check_runs::view_check_runs;
use checks::view_yaml_templates;
use data::*;
use scripts::view_luau_scripts;

#[cfg(test)]
pub(crate) use plugins::start_endless_job;
pub(crate) use plugins::{confirm_exit, confirm_switch, license_tone, license_warning};

/// Stop every running plugin job and wait (bounded) until each process group is killed and
/// each container stopped. Called before the workspace's host and runtime are dropped:
/// closing the window, quitting, switching workspace. Returns (and logs) the jobs that had
/// not stopped in time; their leftover containers are removed when Penta next starts.
pub(crate) fn stop_running_jobs(st: &State) -> Vec<String> {
    if let Some((_, cancel)) = &st.script_running {
        cancel.cancel();
    }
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
        "extensions.tab.installed",
        "extensions.tab.available",
        "extensions.tab.scripts",
        "extensions.tab.checks",
        "extensions.tab.check_runs",
        "extensions.tab.check_bench",
        "extensions.tab.runs",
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
    /// Whether the saved scripts may run on this computer.
    scripts_allowed: bool,
    script_history_idx: usize, // 0 = no exchange, 1.. = history_choices[i-1]
    /// The run under way: its number, and what ends it.
    script_running: Option<(u64, ScriptCancel)>,
    script_runs: u64,
    /// What the last run logged and returned.
    script_log: String,
    /// What came of the last run, or why it did not start.
    script_result: Option<Result<ScriptReport, String>>,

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
            scripts_allowed: true,
            script_history_idx: 0,
            script_running: None,
            script_runs: 0,
            script_log: String::new(),
            script_result: None,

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
                self.script_name = "New script".to_string();
                self.script_source = SAMPLE_LUAU_SCRIPT.to_string();
            }
        }
        // A run under way goes on, and its result still shows.
        if self.script_running.is_none() {
            self.script_result = None;
            self.script_log.clear();
        }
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

    fn selected_exchange(&self) -> Option<i64> {
        let idx = self.script_history_idx.checked_sub(1)?;
        Some(self.history_choices.get(idx)?.id)
    }
}

// ---- View --------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let labels = ExtensionsTab::LABELS.map(|key| app.text(key));
    super::sections(
        "extensions-subtab",
        labels.iter().map(String::as_str),
        app.extensions.tab.index(),
    )
}

/// A check's severity as the screen says it; an unknown one as written.
fn severity_words(severity: &str) -> String {
    let key = match severity.to_ascii_lowercase().as_str() {
        "critical" => "extensions.sev.critical",
        "high" => "extensions.sev.high",
        "medium" => "extensions.sev.medium",
        "low" => "extensions.sev.low",
        "info" => "extensions.sev.info",
        _ => return ui::text::capitalize(severity),
    };
    crate::i18n::text(key)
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

/// The island header's tools (`panes::header_actions`): the section's search, tools and main
/// action.
pub fn header_tools(app: &App) -> ui::HeaderTools<App> {
    let st = &app.extensions;
    let mut tools = ui::header_tools("extensions-toolbar");
    let refresh = |tools: ui::HeaderTools<App>| {
        tools.tool(
            "extensions-refresh",
            &app.text("extensions.reload"),
            Builtin::Refresh,
            false,
            |app: &mut App, _| app.refreshing(refresh_workspace_data),
        )
    };
    let count = |shown: usize, total: usize| {
        if shown == total {
            app.plural("extensions.count", total as f64, &[("count", &total)])
        } else {
            app.format(
                "extensions.count.of",
                &[("shown", &shown), ("total", &total)],
            )
        }
    };
    match st.tab {
        ExtensionsTab::Installed => {
            let total = catalog::installed_total(st);
            if total > 0 {
                tools = tools
                    .search(
                        "extensions-installed-search",
                        &app.text("extensions.search_installed"),
                        &st.catalog.installed_query,
                        |app: &mut App, v| app.extensions.catalog.installed_query = v,
                    )
                    .count(count(catalog::installed_rows(st).len(), total));
            }
            tools = refresh(tools)
                .tool(
                    "extensions-script-new",
                    &app.text("extensions.script.new"),
                    Builtin::Plus,
                    false,
                    |app: &mut App, _| new_script(app),
                )
                .tool(
                    "extensions-tpl-new",
                    &app.text("extensions.check.new"),
                    Builtin::ListChecks,
                    false,
                    |app: &mut App, _| new_check(app),
                );
        }
        ExtensionsTab::Available => {
            let total = catalog::available_total(st);
            if total > 0 {
                tools = tools
                    .search(
                        "extensions-available-search",
                        &app.text("extensions.search_available"),
                        &st.catalog.available_query,
                        |app: &mut App, v| app.extensions.catalog.available_query = v,
                    )
                    .count(count(catalog::available_rows(st).len(), total));
            }
            tools = refresh(tools).tool(
                "extensions-available-git",
                &app.text("extensions.add_git"),
                Builtin::Plus,
                app.host.is_none(),
                |app: &mut App, _| plugins::open_add_git(app),
            );
        }
        ExtensionsTab::Runs => {
            let jobs = st.plugins.jobs.len();
            if jobs > 0 {
                tools = tools.count(app.plural(
                    "extensions.count.runs",
                    jobs as f64,
                    &[("count", &jobs)],
                ));
            }
            tools = refresh(tools);
        }
        ExtensionsTab::LuauScripts => {
            let selected = st.selected_script_id.is_some();
            tools = tools
                .tool(
                    "extensions-script-new",
                    &app.text("extensions.script.new"),
                    Builtin::Plus,
                    false,
                    |app: &mut App, _| new_script(app),
                )
                .tool(
                    "extensions-script-save",
                    &app.text("extensions.script.save"),
                    Builtin::Check,
                    st.script_name.trim().is_empty(),
                    |app: &mut App, _| save_script_action(app, false),
                )
                .more(
                    MenuOption::new(app.text("extensions.script.duplicate"))
                        .disabled(!selected)
                        .on_press(|app: &mut App, _| save_script_action(app, true)),
                )
                .more(
                    MenuOption::new(app.text("extensions.script.delete"))
                        .disabled(!selected)
                        .on_press(|app: &mut App, _| delete_script_action(app)),
                );
            tools = if st.script_running.is_some() {
                tools.primary(
                    "extensions-script-run",
                    &app.text("ui.stop"),
                    Some(Builtin::Stop),
                    false,
                    |app: &mut App, _| stop_script_action(app),
                )
            } else {
                tools.primary(
                    "extensions-script-run",
                    &app.text("extensions.script.run"),
                    Some(Builtin::Play),
                    app.host.is_none(),
                    |app: &mut App, _| run_script_action(app),
                )
            };
        }
        ExtensionsTab::YamlTemplates => {
            if !st.templates.is_empty() {
                let count = st.templates.len();
                tools = tools.count(app.plural(
                    "extensions.count.checks",
                    count as f64,
                    &[("count", &count)],
                ));
            }
            tools = tools
                .tool(
                    "extensions-tpl-new",
                    &app.text("extensions.check.new"),
                    Builtin::Plus,
                    false,
                    |app: &mut App, _| new_check(app),
                )
                .more(
                    MenuOption::new(app.text("extensions.check.passive_sample"))
                        .on_press(|app: &mut App, _| new_check(app)),
                )
                .more(
                    MenuOption::new(app.text("extensions.check.active_sample")).on_press(
                        |app: &mut App, _| {
                            app.extensions.selected_template_id = None;
                            app.extensions.yaml_enabled = true;
                            app.extensions
                                .set_yaml_draft(sample_active_template_yaml().to_string());
                        },
                    ),
                )
                .primary(
                    "extensions-tpl-save",
                    &app.text("extensions.check.save"),
                    None,
                    st.yaml_validation.is_err(),
                    |app: &mut App, _| save_yaml_template_action(app),
                );
        }
        ExtensionsTab::CheckRuns => {
            tools = tools.tool(
                "extensions-runs-clear",
                &app.text("extensions.runs.clear"),
                Builtin::Trash,
                st.check_matches.is_empty(),
                |app: &mut App, _| clear_check_results_action(app),
            );
            tools = if st.check_running {
                tools.primary(
                    "extensions-run-stop",
                    &app.text("extensions.runs.stop"),
                    Some(Builtin::Stop),
                    false,
                    |app: &mut App, _| stop_check_run_action(app),
                )
            } else {
                tools.primary(
                    "extensions-run-start",
                    &app.text("extensions.runs.start"),
                    Some(Builtin::Play),
                    st.chosen_templates.is_empty(),
                    |app: &mut App, _| start_check_run_action(app),
                )
            };
        }
        ExtensionsTab::ActiveCheckBench => {
            tools = tools
                .more(
                    MenuOption::new(app.text("extensions.check.active_sample")).on_press(
                        |app: &mut App, _| {
                            app.extensions.bench_yaml = sample_active_template_yaml().to_string();
                            app.extensions.bench_error = None;
                        },
                    ),
                )
                .primary(
                    "extensions-bench-run",
                    &app.text("extensions.bench.run"),
                    Some(Builtin::Play),
                    st.bench_busy || app.host.is_none(),
                    |app: &mut App, _| run_active_bench_action(app),
                );
        }
    }
    tools
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Extensions).max(320.0);
    let size = Size::of(width);
    let body = match app.extensions.tab {
        ExtensionsTab::Installed => catalog::view_installed(app, cx),
        ExtensionsTab::Available => catalog::view_available(app, cx),
        ExtensionsTab::LuauScripts => view_luau_scripts(app, cx),
        ExtensionsTab::YamlTemplates => view_yaml_templates(app, cx),
        ExtensionsTab::CheckRuns => view_check_runs(app, cx, width, size),
        ExtensionsTab::ActiveCheckBench => view_active_bench(app, cx, width, size),
        ExtensionsTab::Runs => plugins::view_runs(app, cx),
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
    ui::split(
        key,
        &app.text("extensions.resize"),
        &app.extensions.splits.get(key),
        span,
    )
}
