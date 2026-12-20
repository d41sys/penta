//! Inspect AI: export a run's graded report as an Inspect eval log, import and verify one (it
//! becomes a run), preview the Inspect task of a built-in suite, and the Tier-2 GenAI plugins
//! and the eval workflow beside it.

use std::collections::BTreeMap;

use policy::ActionRisk;
use weft::kit::{Banner, MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col};
use workflow::{
    BenchRun, RunMode, WorkflowSpec, export_inspect_eval_log_json, export_inspect_task_json,
    find_builtin_workflow, import_inspect_eval_log_json,
};

use super::store;
use super::templates::{SUITE_LABELS, SuiteTemplate, builtin_suite_template};
use crate::App;
use crate::host::now_ms;
use crate::panes::{Pane, tools};
use ui::{self, Item, Size, Tokens, grid};

const GENAI_PLUGIN_IDS: [&str; 4] = ["promptfoo", "garak", "pyrit", "inspect-ai"];
const BODY: &str = "bench-inspect-body";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GenAiPluginSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub tier: u8,
    pub risk: ActionRisk,
    pub summary: String,
    pub capabilities: Vec<String>,
    pub installed_on_path: bool,
    /// Whether the plugin registry lists it.
    pub registered: bool,
}

/// What the Inspect AI section shows beside the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum InspectView {
    #[default]
    Task,
    Plugins,
    Workflow,
}

#[derive(Default)]
pub(super) struct State {
    view: InspectView,
    view_open: bool,
    suite: SuiteTemplate,
    suite_open: bool,
    json: String,
    /// What the last import or export did.
    status: Option<String>,
    /// Why the last import was rejected.
    alert: Option<String>,
    task_preview: String,
    plugins: Vec<GenAiPluginSummary>,
    w20: Option<WorkflowSpec>,
}

pub(super) fn opened(app: &mut App) {
    let st = &mut app.bench.inspect;
    st.w20 = find_builtin_workflow("sota-cyber-genai-eval");
    st.plugins = load_genai_plugins_summary();
    st.task_preview =
        export_inspect_task_json(&builtin_suite_template(st.suite)).unwrap_or_default();
}

/// The four Tier-2 GenAI plugins as the registry lists them; one it does not list is shown as
/// not registered, with nothing made up for it.
fn load_genai_plugins_summary() -> Vec<GenAiPluginSummary> {
    let (_, loaded) = tools::load_registry_plugins(tools::resolve_registry_path().as_deref());
    let mut by_id: BTreeMap<String, tools::LoadedPlugin> = loaded
        .into_iter()
        .map(|p| (p.id.to_ascii_lowercase(), p))
        .collect();
    GENAI_PLUGIN_IDS
        .iter()
        .map(|&id| match by_id.remove(id) {
            Some(p) => GenAiPluginSummary {
                id: p.id,
                name: p.name,
                version: p.version,
                tier: p.tier,
                risk: p.risk,
                summary: p.summary,
                capabilities: p.capabilities,
                installed_on_path: p.installed_on_path,
                registered: true,
            },
            None => GenAiPluginSummary {
                id: id.to_string(),
                name: id.to_string(),
                version: String::new(),
                tier: 2,
                risk: ActionRisk::Active,
                summary: String::new(),
                capabilities: Vec::new(),
                installed_on_path: tools::is_binary_on_path(id),
                registered: false,
            },
        })
        .collect()
}

fn risk_tone(risk: ActionRisk) -> Tone {
    match risk {
        ActionRisk::Passive => Tone::Neutral,
        ActionRisk::Active => Tone::Warning,
        ActionRisk::Intrusive => Tone::Danger,
    }
}

fn risk_label(risk: ActionRisk) -> &'static str {
    match risk {
        ActionRisk::Passive => "passive",
        ActionRisk::Active => "active",
        ActionRisk::Intrusive => "intrusive",
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

fn choose_suite(app: &mut App, suite: SuiteTemplate) {
    let st = &mut app.bench.inspect;
    st.suite = suite;
    st.suite_open = false;
    st.task_preview = export_inspect_task_json(&builtin_suite_template(suite)).unwrap_or_default();
}

/// The graded report of the chosen run as an Inspect eval log.
fn export(app: &mut App) {
    let Some(run) = app.bench.chosen() else {
        app.toast(Tone::Warning, "Choose a run in Runs first.");
        return;
    };
    let Some(report) = run.report.as_deref() else {
        app.toast(
            Tone::Warning,
            "This run has no graded report to export. Only a replayed recording or an imported log has one.",
        );
        return;
    };
    match export_inspect_eval_log_json(report) {
        Ok(raw) => {
            let note = format!(
                "Exported the log of '{}': {}.",
                report.suite_id,
                ui::count_label(report.samples.len(), "sample", "samples")
            );
            let st = &mut app.bench.inspect;
            st.json = raw;
            st.alert = None;
            st.status = Some(note);
        }
        Err(e) => {
            app.bench.inspect.alert = Some(e.to_string());
            app.bench.inspect.status = None;
        }
    }
}

/// Checks the pasted log's receipt and schema; a log that passes becomes a run.
fn import(app: &mut App) {
    let raw = app.bench.inspect.json.trim().to_string();
    if raw.is_empty() {
        app.bench.inspect.alert = Some("Paste an Inspect AI eval log first.".to_string());
        return;
    }
    match import_inspect_eval_log_json(&raw) {
        Ok(report) => {
            let short = truncate_chars(report.receipt_blake3(), 16);
            let note = format!(
                "Verified the log of '{}' ({}): receipt {short} matches.",
                report.suite_id, report.model
            );
            let run = BenchRun::from_eval_report(report, RunMode::Imported, 0, now_ms(), 0.0, 0.0);
            app.bench.push_run(run);
            store::save(app);
            let st = &mut app.bench.inspect;
            st.alert = None;
            st.status = Some(note);
            app.toast(Tone::Success, "Imported the log as a run.");
        }
        Err(e) => {
            let st = &mut app.bench.inspect;
            st.alert = Some(e.to_string());
            st.status = None;
        }
    }
}

pub(super) fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.bench;
    let can_export = st.chosen().is_some_and(|r| r.report.is_some());
    let button = |key: &str, label: &str, glyph: Builtin, disabled: bool, press: fn(&mut App)| {
        ui::chrome_button(key, label, glyph)
            .disabled(disabled)
            .on_press(move |s: &mut App, _| press(s))
            .build(cx)
            .tooltip(label)
    };
    vec![
        button(
            "bench-inspect-export",
            "Export the chosen run",
            Builtin::Download,
            !can_export,
            export,
        ),
        button(
            "bench-inspect-import",
            "Import and verify the log",
            Builtin::Check,
            false,
            import,
        ),
    ]
}

pub(super) fn toolbar(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    let st = &app.bench.inspect;
    let t = cx.theme();
    let words = match (&st.alert, &st.status) {
        (Some(_), _) => "Rejected".to_string(),
        (None, Some(s)) => s.clone(),
        (None, None) => "Nothing imported or exported yet".to_string(),
    };
    let w = ui::text_w(Tokens::of(t).text.caption.size, &words).min(pane_w * 0.7);
    let copy = st.json.clone();
    ui::toolbar("bench-toolbar", pane_w)
        .start(Item::new(
            ui::text::caption(t, words.clone())
                .key("bench-inspect-summary")
                .w(w)
                .tooltip(words),
            w,
        ))
        .more(
            MenuOption::new("Copy the log")
                .icon(Builtin::Copy)
                .disabled(st.json.is_empty())
                .on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(copy.clone());
                    s.toast(Tone::Success, "Copied the Inspect AI eval log.");
                }),
        )
        .build(app, cx)
}

const PLUGIN_COLS: [grid::Col<'static>; 5] = [
    grid::Col::fill("Plugin", 140.0),
    grid::Col::text("Version", 80.0).drops(2),
    grid::Col::num("Tier", 48.0).drops(1),
    grid::Col::text("Risk", 88.0),
    grid::Col::text("Status", 120.0),
];

const NODE_COLS: [grid::Col<'static>; 4] = [
    grid::Col::fill("Step", 140.0),
    grid::Col::text("Id", 140.0).drops(1),
    grid::Col::text("Risk", 88.0),
    grid::Col::text("Next", 140.0).drops(2),
];

pub(super) fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.bench.inspect;
    let banner = if let Some(alert) = &st.alert {
        Some(ui::error_line(
            cx,
            "bench-inspect-alert",
            format!("The log was rejected: {alert}"),
            |s: &mut App, _| import(s),
        ))
    } else {
        st.status.as_ref().map(|note| {
            Banner::callout("bench-inspect-status", Tone::Success, note.clone()).build(cx)
        })
    };
    let log = ui::part("bench-inspect-left").title("Eval log").body([col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .children(banner.map(|b| col().w_full().shrink(0.0).pad_xy(tk.inset, tk.block).child(b)))
        .child(
            ui::text_area(
                "bench-inspect-json-input",
                "Inspect AI eval log JSON",
                st.json.clone(),
            )
            .placeholder("Paste an inspect-ai/penta-adapter/v1 eval log, then import it from the header.")
            .mono()
            .fill()
            .on_change(|s: &mut App, _, v| {
                s.bench.inspect.json = v;
                s.bench.inspect.alert = None;
            })
            .build(cx),
        )
        ])
    .build(t);
    let view_tabs = ui::segmented(
        "bench-inspect-view",
        "Inspect view",
        ["Task", "Plugins", "Workflow"],
    )
    .selected(Some(match st.view {
        InspectView::Task => 0,
        InspectView::Plugins => 1,
        InspectView::Workflow => 2,
    }))
    .on_select(|s: &mut App, _, idx| {
        s.bench.inspect.view = match idx {
            1 => InspectView::Plugins,
            2 => InspectView::Workflow,
            _ => InspectView::Task,
        };
        s.bench.inspect.view_open = false;
    })
    .fold(size, st.view_open, |s, open| {
        s.bench.inspect.view_open = open
    })
    .build(cx);
    let place = super::place(app, cx, BODY).list_detail(240.0, grid::cols_w(&NODE_COLS));
    let width = place.layout().second.0;
    let mut trailing = vec![view_tabs];
    let body = match st.view {
        InspectView::Task => {
            trailing.push(
                ui::select("bench-inspect-suite", "Suite")
                    .options(SUITE_LABELS)
                    .selected(Some(st.suite.index()))
                    .open(st.suite_open)
                    .on_open(|s: &mut App, open| s.bench.inspect.suite_open = open)
                    .on_choose(|s, i| choose_suite(s, SuiteTemplate::from_index(i)))
                    .max_w(240.0)
                    .build(cx),
            );
            if st.task_preview.is_empty() {
                ui::empty_state(
                    cx,
                    "bench-inspect-task-empty",
                    "No task",
                    Some("The suite could not be exported as an Inspect task."),
                    None,
                )
            } else {
                let version = ui::text_version(&st.task_preview);
                ui::code_view("bench-inspect-task-code", st.task_preview.clone(), version).build(cx)
            }
        }
        InspectView::Plugins => {
            trailing.push(
                ui::icon_button(
                    cx,
                    "bench-refresh-plugins",
                    "Refresh plugins",
                    Builtin::Refresh,
                )
                .on_press(|s: &mut App, _| s.bench.inspect.plugins = load_genai_plugins_summary())
                .build(cx)
                .tooltip("Refresh plugins"),
            );
            trailing.push(
                ui::icon_button(cx, "bench-open-tools", "Open Tools", Builtin::Wrench)
                    .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Tools))
                    .build(cx)
                    .tooltip("Open Tools"),
            );
            plugins_table(app, cx, width)
        }
        InspectView::Workflow => {
            trailing.push(
                ui::icon_button(
                    cx,
                    "bench-open-workflows",
                    "Open Workflows",
                    Builtin::ListChecks,
                )
                .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Workflows))
                .build(cx)
                .tooltip("Open Workflows"),
            );
            workflow_table(app, cx, width)
        }
    };
    let right = ui::part("bench-plugins-right")
        .title("Details")
        .actions(trailing)
        .body([body])
        .build(t);
    place
        .build(cx, log, right, |s| s.bench.splits.at(BODY))
        .grow(1.0)
        .h(0.0)
}

fn plugins_table(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::under_strip(cx.theme(), ui::Surface::Island);
    let table = grid::Table::new(&ink, &PLUGIN_COLS).fit(width);
    let rows = app
        .bench
        .inspect
        .plugins
        .iter()
        .map(|p| {
            let (status, tone) = match (p.registered, p.installed_on_path) {
                (false, _) => ("Not in the registry", Tone::Warning),
                (true, true) => ("On PATH", Tone::Success),
                (true, false) => ("Not installed", Tone::Neutral),
            };
            table
                .row(
                    false,
                    vec![
                        Some(grid::words(&ink, p.name.clone(), ink.body)),
                        Some(grid::mono(&ink, p.version.clone(), ink.body)),
                        Some(grid::figure(&ink, p.tier.to_string())),
                        Some(ui::tag(
                            cx,
                            ui::text::capitalize(risk_label(p.risk)),
                            risk_tone(p.risk),
                        )),
                        Some(ui::tag(cx, status.to_string(), tone)),
                    ],
                )
                .key(format!("bench-plugin-{}", p.id))
                .tooltip(if p.registered {
                    format!("{} Can: {}.", p.summary, p.capabilities.join(", "))
                } else {
                    "The plugin registry does not list this plugin.".to_string()
                })
        })
        .collect();
    table.list(cx, "bench-plugins", "bench-plugins-scroll", rows, None)
}

fn workflow_table(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::under_strip(cx.theme(), ui::Surface::Island);
    let table = grid::Table::new(&ink, &NODE_COLS).fit(width);
    let Some(wf) = &app.bench.inspect.w20 else {
        return ui::empty_state(
            cx,
            "bench-w20-empty",
            "No workflow",
            Some("The W20 eval workflow is not in this build's catalog."),
            None,
        );
    };
    let rows = wf
        .nodes
        .iter()
        .enumerate()
        .map(|(idx, node)| {
            let next = if node.next.is_empty() {
                "End".to_string()
            } else {
                node.next.join(", ")
            };
            table
                .row(
                    false,
                    vec![
                        Some(grid::words(&ink, node.title.clone(), ink.body)),
                        Some(grid::mono(&ink, node.id.clone(), ink.body)),
                        Some(ui::tag(
                            cx,
                            ui::text::capitalize(risk_label(node.risk)),
                            risk_tone(node.risk),
                        )),
                        Some(grid::mono(&ink, next, ink.body)),
                    ],
                )
                .key(format!("bench-w20-node-{idx}"))
        })
        .collect();
    table.list(
        cx,
        "bench-w20",
        "bench-w20-scroll",
        rows,
        Some(format!(
            "{}: {}. Standards: {}.",
            wf.name,
            wf.summary.trim_end_matches('.'),
            wf.standards.join(", ")
        )),
    )
}

// ---- Unit Tests ---------------------------------------------------------------------------
