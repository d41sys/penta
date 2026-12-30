//! Toolchain: the Dynamic RE and firmware plugins the registry lists and the workflow that
//! chains them. It only lists: nothing here starts a tool.

use policy::ActionRisk;
use weft::kit::Tone;
use weft::{Act, Builtin, Cx, El};
use workflow::{WorkflowSpec, find_builtin_workflow};

use crate::App;
use crate::panes::{Pane, tools};
use ui::{self, grid, part};

/// The plugins this pane shows, by registry id.
const PLUGIN_IDS: [&str; 6] = ["frida", "ghidra", "aflpp", "foundry", "binwalk", "qemu"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Plugin {
    id: String,
    name: String,
    version: String,
    tier: u8,
    risk: ActionRisk,
    summary: String,
    capabilities: Vec<String>,
    installed: bool,
}

pub(super) struct State {
    /// `None` while the registry is read.
    plugins: Option<Vec<Plugin>>,
    workflow: Option<WorkflowSpec>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            plugins: None,
            workflow: find_builtin_workflow("dynamic-re-fuzz-firmware"),
        }
    }
}

/// The registry's entries for [`PLUGIN_IDS`], in that order; one the registry lacks is absent.
/// Blocking: reads the registry and looks the tools up.
fn load() -> Vec<Plugin> {
    let (_, loaded) = tools::load_registry_plugins(plugins::resolve_registry_path().as_deref());
    PLUGIN_IDS
        .iter()
        .filter_map(|id| {
            loaded
                .iter()
                .find(|p| p.id.eq_ignore_ascii_case(id))
                .map(|p| Plugin {
                    id: p.id.clone(),
                    name: p.name.clone(),
                    version: p.version.clone(),
                    tier: p.tier,
                    risk: p.risk,
                    summary: p.summary.clone(),
                    capabilities: p.capabilities.clone(),
                    installed: p.installed_on_path,
                })
        })
        .collect()
}

pub(super) fn refresh(app: &mut App) {
    app.dynamic_re.toolchain.plugins = None;
    app.spawn(
        async { tokio::task::spawn_blocking(load).await.unwrap_or_default() },
        |app, _, plugins| app.dynamic_re.toolchain.plugins = Some(plugins),
    );
}

fn risk_tone(risk: ActionRisk) -> Tone {
    match risk {
        ActionRisk::Passive => Tone::Neutral,
        ActionRisk::Active => Tone::Warning,
        ActionRisk::Intrusive => Tone::Danger,
    }
}

/// The catalog key of the risk as a tag.
fn risk_key(risk: ActionRisk) -> &'static str {
    match risk {
        ActionRisk::Passive => "dynamic_re.toolchain.passive",
        ActionRisk::Active => "dynamic_re.toolchain.active",
        ActionRisk::Intrusive => "dynamic_re.toolchain.intrusive",
    }
}

fn plugins_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let refresh_btn = ui::icon_button(
        cx,
        "dynamic-re-refresh-plugins",
        cx.text("dynamic_re.toolchain.refresh"),
        Builtin::Refresh,
    )
    .on_press(|s: &mut App, _| s.refreshing(refresh))
    .build(cx);
    let open = ui::icon_button(
        cx,
        "dynamic-re-open-tools",
        cx.text("dynamic_re.toolchain.open_tools"),
        Builtin::Wrench,
    )
    .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Tools))
    .build(cx);
    let part_ = part("dynamic-re-analysis-left")
        .title(cx.text("dynamic_re.toolchain.plugins"))
        .actions([refresh_btn, open]);
    let Some(plugins) = &app.dynamic_re.toolchain.plugins else {
        return part_
            .body([ui::loading_state(
                cx,
                "dynamic-re-plugins-loading",
                cx.text("dynamic_re.toolchain.reading"),
            )])
            .build(t);
    };
    if plugins.is_empty() {
        return part_
            .body([ui::empty_state(
                cx,
                "dynamic-re-plugins-empty",
                cx.text("dynamic_re.toolchain.no_plugins"),
                Some(cx.text("dynamic_re.toolchain.no_plugins_help")),
                None,
            )])
            .build(t);
    }
    let cols = [
        grid::Col::fill(cx.text("dynamic_re.toolchain.plugin"), 120.0),
        grid::Col::text(cx.text("dynamic_re.toolchain.version"), 72.0).drops(2),
        grid::Col::num(cx.text("dynamic_re.toolchain.tier"), 48.0).drops(3),
        grid::Col::text(cx.text("dynamic_re.toolchain.risk"), 88.0).drops(1),
        grid::Col::text(cx.text("ui.status"), 112.0),
    ];
    let table = grid::Table::new(&ink, &cols).fit(width);
    let rows = plugins
        .iter()
        .map(|p| {
            let (status, tone) = if p.installed {
                (cx.text("dynamic_re.toolchain.on_path"), Tone::Success)
            } else {
                (cx.text("dynamic_re.status.missing"), Tone::Neutral)
            };
            table
                .row(
                    false,
                    vec![
                        Some(grid::words(&ink, p.name.clone(), ink.body)),
                        Some(grid::mono(&ink, p.version.clone(), ink.body)),
                        Some(grid::figure(&ink, p.tier.to_string())),
                        Some(ui::tag(cx, cx.text(risk_key(p.risk)), risk_tone(p.risk))),
                        Some(ui::tag(cx, status.to_string(), tone)),
                    ],
                )
                .key(format!("dynamic-re-plugin-{}", p.id))
                .tooltip(cx.format(
                    "dynamic_re.toolchain.can",
                    &[
                        ("summary", &p.summary),
                        ("capabilities", &p.capabilities.join(", ")),
                    ],
                ))
        })
        .collect();
    part_
        .body([
            ui::strip(cx, "dynamic-re-plugins-note")
                .child(ui::text::caption(t, cx.text("dynamic_re.toolchain.note"))),
            table.list(
                cx,
                "dynamic-re-plugins",
                "dynamic-re-plugins-scroll",
                rows,
                None,
            ),
        ])
        .build(t)
}

fn workflow_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let open = ui::icon_button(
        cx,
        "dynamic-re-open-workflows",
        cx.text("dynamic_re.toolchain.open_workflows"),
        Builtin::ListChecks,
    )
    .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Workflows))
    .build(cx);
    let Some(wf) = &app.dynamic_re.toolchain.workflow else {
        return part("dynamic-re-analysis-right")
            .title(cx.text("dynamic_re.toolchain.workflow"))
            .actions([open])
            .body([ui::empty_state(
                cx,
                "dynamic-re-w15-empty",
                cx.text("dynamic_re.toolchain.no_workflow"),
                Some(cx.text("dynamic_re.toolchain.no_workflow_help")),
                None,
            )])
            .build(t);
    };
    let cols = [
        grid::Col::fill(cx.text("dynamic_re.toolchain.step"), 120.0),
        grid::Col::fill(cx.text("dynamic_re.toolchain.id"), 120.0).drops(2),
        grid::Col::text(cx.text("dynamic_re.toolchain.risk"), 88.0).drops(1),
        grid::Col::fill(cx.text("dynamic_re.toolchain.next"), 120.0).drops(3),
    ];
    let table = grid::Table::new(&ink, &cols).fit(width);
    let rows = wf
        .nodes
        .iter()
        .enumerate()
        .map(|(idx, node)| {
            let next = if node.next.is_empty() {
                cx.text("dynamic_re.toolchain.end").to_string()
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
                .key(format!("dynamic-re-w15-node-{idx}"))
        })
        .collect();
    let note = cx.format(
        "dynamic_re.toolchain.summary",
        &[
            (
                "summary",
                &wf.summary.trim_end_matches('.').replace("->", "→"),
            ),
            ("standards", &wf.standards.join(", ")),
            (
                "risk",
                &cx.text(risk_key(wf.safety.max_risk)).to_lowercase(),
            ),
        ],
    );
    part("dynamic-re-analysis-right")
        // The catalogue's number ("W15 · ") means nothing here.
        .title(
            wf.name
                .split_once(" · ")
                .map_or(wf.name.as_str(), |(_, name)| name)
                .to_string(),
        )
        .actions([open])
        .body([table.list(
            cx,
            "dynamic-re-w15",
            "dynamic-re-plans-scroll",
            rows,
            Some(note),
        )])
        .build(t)
}

pub(super) fn view(app: &App, cx: &Cx, span: (f32, f32)) -> El<App> {
    let split = super::place(app, cx, "dynamic-re-analysis-body", span).over(0.5);
    let layout = split.layout();
    split
        .build(
            cx,
            plugins_part(app, cx, layout.first.0),
            workflow_part(app, cx, layout.second.0),
            |s| s.dynamic_re.splits.at("dynamic-re-analysis-body"),
        )
        .grow(1.0)
        .h(0.0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_workflow_is_in_the_catalog_and_the_plugins_are_those_the_registry_lists() {
        let wf = State::default().workflow.expect("dynamic-re-fuzz-firmware");
        assert_eq!(wf.id, "dynamic-re-fuzz-firmware");
        assert!(!wf.nodes.is_empty());
        let plugins = load();
        assert!(
            plugins
                .iter()
                .all(|p| PLUGIN_IDS.contains(&p.id.to_lowercase().as_str()))
        );
        // A plugin with no pullable image runs from a pinned source (tier 3).
        assert!(plugins.iter().all(|p| matches!(p.tier, 2 | 3)));
    }
}
