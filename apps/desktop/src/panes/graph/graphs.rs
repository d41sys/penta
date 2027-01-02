//! The two canvas tabs, Asset graph and Exploration graph: the header's tools (search, count,
//! filters, the node list), the canvas and, beside it while a node is chosen, the node's part.

use weft::kit::MenuOption;
use weft::{Builtin, Cx, El, col, row};

use super::actions::{self, clear_dsl, run_dsl_filter, set_panel};
use super::canvas::{Canvas, canvas};
use super::model::{
    ASSET_GROUPS, EXPLORATION_GROUPS, EXPLORATION_STATUSES, GraphTab, asset_group,
    exploration_group, exploration_status_key,
};
use super::scene::Scene;
use super::{Panel, detail, drawn_count, rebuild};
use crate::App;
use crate::panes::Pane;
use ui::{self, Kind, Size, Tokens, space, text as role};

/// Under this width the node goes under the graph: beside it the labels do not read.
const STACK_BELOW_W: f32 = 720.0;
/// The asset search in the header.
const SEARCH_W: f32 = 240.0;

/// The canvas's box, from the pane's: what is left of the body once the side part's share and,
/// in Surfaces, the part's insets are taken off. Events carry the canvas's own size; this is
/// what a frame is built for.
pub fn canvas_box(app: &App, cx: &Cx, size: Size) -> (f32, f32) {
    let tk = Tokens::of(cx.theme());
    let (w, h) = parts_span(app, cx);
    let first = if app.graph.side_open() {
        side_split(app, size, (w, h)).layout().first
    } else {
        (w, h)
    };
    match tk.parts {
        ui::Parts::Lines => first,
        ui::Parts::Surfaces => (
            (first.0 - 2.0 * tk.inset).max(0.0),
            (first.1 - 2.0 * tk.inset).max(0.0),
        ),
    }
}

/// The box the parts of a canvas tab share: under the line that says a search was not
/// understood.
fn parts_span(app: &App, cx: &Cx) -> (f32, f32) {
    let tk = Tokens::of(cx.theme());
    let (w, h) = app.body_box(cx, Pane::Graph);
    if app.graph.dsl_error.is_some() && app.graph.tab == GraphTab::AssetGraph {
        (w, (h - tk.text.label.line - 2.0 * space::SM).max(0.0))
    } else {
        (w, h)
    }
}

/// The split of the canvas part and the node's part.
fn side_split(app: &App, size: Size, span: (f32, f32)) -> ui::Split {
    ui::split(
        "graph-canvas-split",
        &app.text("graph.canvas.resize"),
        &app.graph.canvas_split,
        span,
    )
    .stack(size == Size::Compact || span.0 < STACK_BELOW_W)
    .min(280.0, 280.0)
    .initial(0.68)
    .bounds(0.3, 0.85)
}

/// The header's tools of a canvas tab: the asset search, the count of what is drawn, Filter,
/// the node list and Refresh.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let g = &app.graph;
    let refresh = |tools: ui::HeaderTools<App>| {
        tools.tool(
            "graph-refresh",
            cx.text("ui.refresh"),
            Builtin::Refresh,
            g.loading,
            |app: &mut App, _| app.refreshing(super::refresh),
        )
    };
    let asset = g.tab == GraphTab::AssetGraph;
    let empty = if asset {
        g.asset.nodes.is_empty()
    } else {
        g.exploration.nodes.is_empty()
    };
    let mut tools = ui::header_tools("graph-toolbar");
    if empty {
        return refresh(tools);
    }
    if asset {
        let field = ui::field(
            cx,
            "graph-dsl-query",
            cx.text("graph.search.label"),
            g.dsl_query.clone(),
        )
        .placeholder(cx.text("graph.search.hint"))
        .on_change(|app: &mut App, _, v| app.graph.dsl_query = v)
        .on_submit(|app: &mut App, _| run_dsl_filter(app))
        .build(cx)
        .w(SEARCH_W)
        .h(Tokens::of(cx.theme()).chrome_h);
        tools = tools.control(field, SEARCH_W);
    }
    if let Some(scene) = g.scene() {
        tools = tools.count(counts(cx, &scene));
    }
    let filter = (g.panel == Some(Panel::Filter)).then(|| filter_panel(app, cx));
    let list_open = g.list_open;
    tools = tools
        .filter(
            "graph-filter",
            g.active_filters(),
            |app: &mut App, on| set_panel(app, Panel::Filter, on),
            filter,
        )
        .tool(
            "graph-nodes",
            cx.text(if list_open {
                "graph.list.hide"
            } else {
                "graph.list.show"
            }),
            Builtin::List,
            false,
            move |app: &mut App, _| app.graph.list_open = !list_open,
        );
    tools = refresh(tools);
    if asset {
        tools = tools.more(
            MenuOption::new(cx.text("graph.search.clear"))
                .disabled(g.dsl_matches.is_none() && g.dsl_error.is_none())
                .on_press(|app: &mut App, _| clear_dsl(app)),
        );
    }
    tools.more(
        MenuOption::new(cx.text("graph.fit")).on_press(move |app: &mut App, _| {
            if asset {
                app.graph.asset_view.fit();
            } else {
                app.graph.exploration_view.fit();
            }
        }),
    )
}

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let g = &app.graph;
    let panel = ui::popover_panel("graph-filter-panel", "graph-filter", cx.text("ui.filter"));
    let panel = if g.tab == GraphTab::ExplorationGraph {
        let mut kinds = ui::option_list("graph-filter-kind", cx.text("ui.kind"));
        for (i, grp) in EXPLORATION_GROUPS.iter().enumerate() {
            let n = g
                .exploration
                .nodes
                .iter()
                .filter(|x| exploration_group(x.kind) == i)
                .count();
            kinds = kinds.option(
                format!("graph-filter-kind-{i}"),
                cx.text(grp.key),
                drawn_count(cx.strings(), n, n, "graph.count.nodes"),
                g.exploration_kinds[i],
            );
        }
        let kinds = kinds
            .on_toggle(|app: &mut App, _, i, on| {
                if let Some(slot) = app.graph.exploration_kinds.get_mut(i) {
                    *slot = on;
                }
                rebuild(app);
            })
            .on_all(|app: &mut App, _, on| {
                app.graph.exploration_kinds = [on; 5];
                rebuild(app);
            })
            .build(cx);
        let mut states = ui::option_list("graph-filter-status", cx.text("ui.status"));
        for (i, st) in EXPLORATION_STATUSES.iter().enumerate() {
            states = states.option(
                format!("graph-filter-status-{i}"),
                cx.text(exploration_status_key(*st)),
                "",
                g.exploration_statuses[i],
            );
        }
        let states = states
            .on_toggle(|app: &mut App, _, i, on| {
                if let Some(slot) = app.graph.exploration_statuses.get_mut(i) {
                    *slot = on;
                }
                rebuild(app);
            })
            .on_all(|app: &mut App, _, on| {
                app.graph.exploration_statuses = [on; 5];
                rebuild(app);
            })
            .build(cx);
        panel.child(kinds).child(states)
    } else {
        let mut kinds = ui::option_list("graph-filter-kind", cx.text("ui.kind"));
        for (i, grp) in ASSET_GROUPS.iter().enumerate() {
            let n = g
                .asset
                .nodes
                .iter()
                .filter(|x| asset_group(x.kind) == i)
                .count();
            kinds = kinds.option(
                format!("graph-filter-kind-{i}"),
                cx.text(grp.key),
                drawn_count(cx.strings(), n, n, "graph.count.nodes"),
                g.asset_groups[i],
            );
        }
        let kinds = kinds
            .two_columns(true)
            .on_toggle(|app: &mut App, _, i, on| {
                if let Some(slot) = app.graph.asset_groups.get_mut(i) {
                    *slot = on;
                }
                rebuild(app);
            })
            .on_all(|app: &mut App, _, on| {
                app.graph.asset_groups = [on; 7];
                rebuild(app);
            })
            .build(cx);
        panel.child(kinds)
    };
    panel
        .on_reset(g.active_filters() > 0, |app: &mut App, _| {
            app.graph.asset_groups = [true; 7];
            app.graph.exploration_kinds = [true; 5];
            app.graph.exploration_statuses = [true; 5];
            actions::show_path_only(app, false);
        })
        .on_close(|app: &mut App, _| app.graph.panel = None)
        .build(cx)
}

/// Loading or error: what stands in a canvas's place, `None` once the graph is read.
pub fn graph_placeholder(app: &App, cx: &Cx, what: &str) -> Option<El<App>> {
    let g = &app.graph;
    if let Some(err) = &g.load_error {
        return Some(ui::error_state(cx, "graph-load-error", err, |app, _| {
            super::refresh(app)
        }));
    }
    if !g.loaded {
        return Some(ui::loading_state(
            cx,
            &format!("graph-{what}-loading"),
            cx.text("graph.loading"),
        ));
    }
    None
}

/// What stands in a canvas's place while its scene is not ready or has nothing in it: the
/// layout under way, or the filters letting nothing through. `None` when there is a scene to
/// draw.
fn scene_stand_in(
    app: &App,
    cx: &Cx,
    what: &str,
    filtered: impl FnOnce() -> El<App>,
) -> Option<El<App>> {
    let scene = app.graph.scene();
    let laying_out = app.graph.laying_out();
    match scene {
        None => Some(ui::loading_state(
            cx,
            &format!("graph-{what}-laying-out"),
            cx.text("graph.laying_out"),
        )),
        Some(s) if s.layout.nodes.is_empty() && laying_out => Some(ui::loading_state(
            cx,
            &format!("graph-{what}-laying-out"),
            cx.text("graph.laying_out"),
        )),
        Some(s) if s.layout.nodes.is_empty() => Some(filtered()),
        Some(_) => None,
    }
}

/// The graph is empty: what builds it, and the way there.
fn graph_empty(cx: &Cx, key: &str, title: &str, message: &str) -> El<App> {
    ui::empty_state(
        cx,
        key,
        title,
        Some(message),
        Some(
            ui::button(
                cx,
                &format!("{key}-ingest"),
                cx.text("graph.import_scan"),
                Kind::Primary,
            )
            .on_press(|app: &mut App, _| {
                app.graph.tab = GraphTab::Ingest;
                app.graph.panel = None;
            })
            .build(cx),
        ),
    )
}

/// The canvas part: the canvas, or what stands in its place.
fn canvas_part(cx: &Cx, content: El<App>, well: bool) -> El<App> {
    let part = ui::part("graph-canvas");
    if well {
        part.well(content).build(cx.theme())
    } else {
        part.body([content]).build(cx.theme())
    }
}

/// The text of a canvas's count: "12 nodes, 14 edges", or "showing 10000 of 52000 edges" when
/// the canvas draws fewer than there are.
fn counts(cx: &Cx, scene: &Scene) -> String {
    let words = cx.strings();
    format!(
        "{}, {}",
        drawn_count(
            words,
            scene.layout.nodes.len(),
            scene.shown,
            "graph.count.nodes"
        ),
        drawn_count(
            words,
            scene.layout.edges.len(),
            scene.layout.edges_total,
            "graph.count.edges"
        )
    )
}

/// What fills a canvas part: the canvas, or what stands in its place (loading, an error, an
/// empty graph).
enum Body<'a> {
    Canvas(Canvas<'a>),
    StandIn(Box<El<App>>),
}

/// What a canvas tab is made from.
struct Tab<'a> {
    body: Body<'a>,
    /// The line above the parts (a search that was not understood).
    note: Option<El<App>>,
}

fn tab_body(app: &App, cx: &Cx, size: Size, tab: Tab<'_>) -> El<App> {
    let Tab { body, note } = tab;
    let out = col().w_full().grow(1.0).h(0.0).children(note);
    let first = match body {
        Body::StandIn(state) => canvas_part(cx, *state, false),
        Body::Canvas(c) => canvas_part(cx, canvas(app, cx, c), true),
    };
    let body = if app.graph.side_open() {
        side_split(app, size, parts_span(app, cx))
            .build(cx, first, detail::side(app, cx), |s: &mut App| {
                &mut s.graph.canvas_split
            })
            .w_full()
            .grow(1.0)
            .h(0.0)
    } else {
        first.w_full().grow(1.0).h(0.0)
    };
    out.child(body)
}

pub fn asset_graph_view(app: &App, cx: &Cx, size: Size, view: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;

    let stand_in = if let Some(stand_in) = graph_placeholder(app, cx, "asset") {
        Some(stand_in)
    } else if g.asset.nodes.is_empty() {
        Some(graph_empty(
            cx,
            "graph-asset-empty",
            cx.text("graph.asset_empty.title"),
            cx.text("graph.asset_empty.body"),
        ))
    } else {
        scene_stand_in(app, cx, "asset", || {
            ui::empty_state(
                cx,
                "graph-asset-filtered",
                cx.text("graph.asset_filtered.title"),
                Some(cx.text("graph.asset_filtered.body")),
                None,
            )
        })
    };
    let note = g.dsl_error.as_ref().map(|err| {
        row()
            .key("graph-dsl-error")
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::SM)
            .child(
                role::label(t, cx.format("graph.search.bad", &[("error", err)]))
                    .color(t.colors.danger)
                    .tooltip(err.clone())
                    .min_w(0.0),
            )
    });
    let body = match (stand_in, g.scene()) {
        (None, Some(scene)) => Body::Canvas(Canvas {
            key: actions::ASSET_CANVAS,
            label: cx.text("graph.tab.asset"),
            scene,
            groups: &ASSET_GROUPS,
            selected: g.selected_asset_id.as_deref(),
            viewport: &g.asset_view,
            get: |app: &mut App| &mut app.graph.asset_view,
            select: actions::select_asset,
            view,
            legend_open: g.legend_shown(view),
            menu: true,
        }),
        (Some(stand_in), _) => Body::StandIn(Box::new(stand_in)),
        (None, None) => Body::StandIn(Box::new(ui::loading_state(
            cx,
            "graph-asset-laying-out",
            cx.text("graph.laying_out"),
        ))),
    };
    tab_body(app, cx, size, Tab { body, note })
}

pub fn exploration_graph_view(app: &App, cx: &Cx, size: Size, view: (f32, f32)) -> El<App> {
    let g = &app.graph;
    let stand_in = if let Some(stand_in) = graph_placeholder(app, cx, "exploration") {
        Some(stand_in)
    } else if g.exploration.nodes.is_empty() {
        Some(ui::empty_state(
            cx,
            "graph-exploration-empty",
            cx.text("graph.exploration_empty.title"),
            Some(cx.text("graph.exploration_empty.body")),
            None,
        ))
    } else {
        scene_stand_in(app, cx, "exploration", || {
            ui::empty_state(
                cx,
                "graph-exploration-filtered",
                cx.text("graph.exploration_filtered.title"),
                Some(cx.text("graph.exploration_filtered.body")),
                None,
            )
        })
    };
    let body = match (stand_in, g.scene()) {
        (None, Some(scene)) => Body::Canvas(Canvas {
            key: actions::EXPLORATION_CANVAS,
            label: cx.text("graph.tab.exploration"),
            scene,
            groups: &EXPLORATION_GROUPS,
            selected: g.selected_exploration_id.as_deref(),
            viewport: &g.exploration_view,
            get: |app: &mut App| &mut app.graph.exploration_view,
            select: actions::select_exploration,
            view,
            legend_open: g.legend_shown(view),
            menu: false,
        }),
        (Some(stand_in), _) => Body::StandIn(Box::new(stand_in)),
        (None, None) => Body::StandIn(Box::new(ui::loading_state(
            cx,
            "graph-exploration-laying-out",
            cx.text("graph.laying_out"),
        ))),
    };
    tab_body(app, cx, size, Tab { body, note: None })
}
