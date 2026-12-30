//! Inspect AI: export a run's graded report as an Inspect eval log, import and verify one (it
//! becomes a run), preview the Inspect task of a built-in suite, and the Tier-2 GenAI plugins
//! and the eval workflow beside it.

use std::collections::BTreeMap;

use policy::ActionRisk;
use weft::kit::{MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, Strings, col};
use workflow::{
    BenchRun, RunMode, WorkflowSpec, export_inspect_eval_log_json, export_inspect_task_json,
    find_builtin_workflow, import_inspect_eval_log_json,
};

use super::store;
use super::templates::{SUITE_LABELS, SuiteTemplate, builtin_suite_template};
use crate::App;
use crate::host::now_ms;
use crate::panes::{Pane, tools};
use ui::{self, Tokens, grid};

const GENAI_PLUGIN_IDS: [&str; 3] = ["promptfoo", "garak", "inspect-ai"];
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

/// The three GenAI plugins as the registry lists them; one it does not list is shown as
/// not registered, with nothing made up for it.
fn load_genai_plugins_summary() -> Vec<GenAiPluginSummary> {
    let (_, loaded) = tools::load_registry_plugins(plugins::resolve_registry_path().as_deref());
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

fn risk_key(risk: ActionRisk) -> &'static str {
    match risk {
        ActionRisk::Passive => "bench.risk.passive",
        ActionRisk::Active => "bench.risk.active",
        ActionRisk::Intrusive => "bench.risk.intrusive",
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
        app.toast(Tone::Warning, app.text("bench.inspect.choose_run"));
        return;
    };
    let Some(report) = run.report.as_deref() else {
        app.toast(Tone::Warning, app.text("bench.inspect.no_report"));
        return;
    };
    match export_inspect_eval_log_json(report) {
        Ok(raw) => {
            let samples = app.plural(
                "bench.count.samples",
                report.samples.len() as f64,
                &[("count", &report.samples.len())],
            );
            let note = app.format(
                "bench.inspect.exported",
                &[("suite", &report.suite_id), ("samples", &samples)],
            );
            let st = &mut app.bench.inspect;
            st.json = raw;
            st.alert = None;
            app.toast(Tone::Success, note);
        }
        Err(e) => {
            app.bench.inspect.alert = Some(e.to_string());
        }
    }
}

/// Checks the pasted log's receipt and schema; a log that passes becomes a run.
fn import(app: &mut App) {
    let raw = app.bench.inspect.json.trim().to_string();
    if raw.is_empty() {
        app.bench.inspect.alert = Some(app.text("bench.inspect.paste_first"));
        return;
    }
    match import_inspect_eval_log_json(&raw) {
        Ok(report) => {
            let short = truncate_chars(report.receipt_blake3(), 16);
            let note = app.format(
                "bench.inspect.verified",
                &[
                    ("suite", &report.suite_id),
                    ("model", &report.model),
                    ("receipt", &short),
                ],
            );
            let run = BenchRun::from_eval_report(report, RunMode::Imported, 0, now_ms(), 0.0, 0.0);
            app.bench.push_run(run);
            store::save(app);
            app.bench.inspect.alert = None;
            app.toast(Tone::Success, note);
        }
        Err(e) => {
            app.bench.inspect.alert = Some(e.to_string());
        }
    }
}

pub(super) fn header_tools(app: &App, mut tools: ui::HeaderTools<App>) -> ui::HeaderTools<App> {
    let st = &app.bench;
    let can_export = st.chosen().is_some_and(|r| r.report.is_some());
    tools = tools.tool(
        "bench-inspect-export",
        &app.text("bench.inspect.export"),
        Builtin::Download,
        !can_export,
        |s: &mut App, _| export(s),
    );
    if !st.inspect.json.is_empty() {
        let copy = st.inspect.json.clone();
        tools = tools.more(
            MenuOption::new(app.text("bench.inspect.copy_log"))
                .icon(Builtin::Copy)
                .on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(copy.clone());
                    s.toast(Tone::Success, s.text("bench.inspect.copied"));
                }),
        );
    }
    tools.primary(
        "bench-inspect-import",
        &app.text("bench.inspect.import"),
        None,
        false,
        |s: &mut App, _| import(s),
    )
}

fn plugin_cols(words: &Strings) -> [grid::Col<'_>; 5] {
    [
        grid::Col::fill("Plugin", 140.0),
        grid::Col::text(words.get("bench.col.version"), 80.0).drops(2),
        grid::Col::num(words.get("bench.col.tier"), 48.0).drops(1),
        grid::Col::text(words.get("bench.col.risk"), 88.0),
        grid::Col::text(words.get("ui.status"), 120.0),
    ]
}

fn node_cols(words: &Strings) -> [grid::Col<'_>; 4] {
    [
        grid::Col::fill(words.get("bench.col.step"), 140.0),
        grid::Col::text("Id", 140.0).drops(1),
        grid::Col::text(words.get("bench.col.risk"), 88.0),
        grid::Col::text(words.get("bench.col.next"), 140.0).drops(2),
    ]
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let size = app.pane_size(cx, Pane::Bench);
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.bench.inspect;
    let failed = st.alert.as_ref().map(|alert| {
        let words = cx.format("bench.inspect.rejected", &[("error", alert)]);
        ui::form::error(t, "bench-inspect-alert", &words)
            .tooltip(words)
            .w_full()
    });
    let log = ui::part("bench-inspect-left")
        .title(cx.text("bench.inspect.log"))
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .children(failed.map(|b| {
                col()
                    .w_full()
                    .shrink(0.0)
                    .pad_xy(tk.inset, tk.block)
                    .child(b)
            }))
            .child(
                ui::text_area(
                    "bench-inspect-json-input",
                    cx.text("bench.inspect.log_label"),
                    st.json.clone(),
                )
                .placeholder(cx.text("bench.inspect.log_hint"))
                .mono()
                .fill()
                .on_change(|s: &mut App, _, v| {
                    s.bench.inspect.json = v;
                    s.bench.inspect.alert = None;
                })
                .build(cx),
            )])
        .build(t);
    let view_tabs = ui::segmented(
        "bench-inspect-view",
        cx.text("bench.inspect.view"),
        [cx.text("bench.inspect.task"), "Plugins", "Workflow"],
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
    let place =
        super::place(app, cx, BODY).list_detail(240.0, grid::cols_w(&node_cols(cx.strings())));
    let width = place.layout().second.0;
    let mut trailing = vec![view_tabs];
    let body = match st.view {
        InspectView::Task => {
            trailing.push(
                ui::select("bench-inspect-suite", cx.text("bench.dialog.suite"))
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
                    cx.text("bench.inspect.no_task"),
                    Some(cx.text("bench.inspect.no_task_body")),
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
                    cx.text("bench.inspect.refresh_plugins"),
                    Builtin::Refresh,
                )
                .on_press(|s: &mut App, _| {
                    s.refreshing(|s| s.bench.inspect.plugins = load_genai_plugins_summary());
                })
                .build(cx)
                .tooltip(cx.text("bench.inspect.refresh_plugins")),
            );
            trailing.push(
                ui::icon_button(
                    cx,
                    "bench-open-tools",
                    cx.text("bench.inspect.open_tools"),
                    Builtin::Wrench,
                )
                .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Tools))
                .build(cx)
                .tooltip(cx.text("bench.inspect.open_tools")),
            );
            plugins_table(app, cx, width)
        }
        InspectView::Workflow => {
            trailing.push(
                ui::icon_button(
                    cx,
                    "bench-open-workflows",
                    cx.text("bench.inspect.open_workflows"),
                    Builtin::ListChecks,
                )
                .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Workflows))
                .build(cx)
                .tooltip(cx.text("bench.inspect.open_workflows")),
            );
            workflow_table(app, cx, width)
        }
    };
    let right = ui::part("bench-plugins-right")
        .title(cx.text("bench.inspect.details"))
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
    let cols = plugin_cols(cx.strings());
    let table = grid::Table::new(&ink, &cols).fit(width);
    let rows = app
        .bench
        .inspect
        .plugins
        .iter()
        .map(|p| {
            let (status, tone) = match (p.registered, p.installed_on_path) {
                (false, _) => ("bench.inspect.unregistered", Tone::Warning),
                (true, true) => ("bench.inspect.on_path", Tone::Success),
                (true, false) => ("bench.inspect.not_installed", Tone::Neutral),
            };
            table
                .row(
                    false,
                    vec![
                        Some(grid::words(&ink, p.name.clone(), ink.body)),
                        Some(grid::mono(&ink, p.version.clone(), ink.body)),
                        Some(grid::figure(&ink, p.tier.to_string())),
                        Some(ui::tag(cx, cx.text(risk_key(p.risk)), risk_tone(p.risk))),
                        Some(ui::tag(cx, cx.text(status), tone)),
                    ],
                )
                .key(format!("bench-plugin-{}", p.id))
                .tooltip(if p.registered {
                    cx.format(
                        "bench.inspect.can",
                        &[
                            ("summary", &p.summary),
                            ("list", &p.capabilities.join(", ")),
                        ],
                    )
                } else {
                    cx.text("bench.inspect.unregistered_tip").to_string()
                })
        })
        .collect();
    table.list(cx, "bench-plugins", "bench-plugins-scroll", rows, None)
}

fn workflow_table(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::under_strip(cx.theme(), ui::Surface::Island);
    let cols = node_cols(cx.strings());
    let table = grid::Table::new(&ink, &cols).fit(width);
    let Some(wf) = &app.bench.inspect.w20 else {
        return ui::empty_state(
            cx,
            "bench-w20-empty",
            cx.text("bench.inspect.no_workflow"),
            Some(cx.text("bench.inspect.no_workflow_body")),
            None,
        );
    };
    let rows = wf
        .nodes
        .iter()
        .enumerate()
        .map(|(idx, node)| {
            let next = if node.next.is_empty() {
                cx.text("bench.inspect.end").to_string()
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
                            cx.text(risk_key(node.risk)),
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
        Some(cx.format(
            "bench.inspect.standards",
            &[
                ("summary", &wf.summary.trim_end_matches('.')),
                ("standards", &wf.standards.join(", ")),
            ],
        )),
    )
}

// ---- Unit Tests ---------------------------------------------------------------------------
