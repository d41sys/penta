//! The two canvas tabs, Asset graph and Exploration graph: a toolbar (search, filters, the node
//! list), the canvas part and, beside it while a node is chosen, the node's part.

use weft::kit::{MenuOption, Tone};
use weft::{Builtin, Cx, El, col, row};

use super::actions::{self, clear_dsl, run_dsl_filter, set_panel};
use super::canvas::{Canvas, canvas};
use super::model::{
    ASSET_GROUPS, EXPLORATION_GROUPS, EXPLORATION_STATUSES, GraphTab, asset_group,
    exploration_group, exploration_status_label,
};
use super::scene::Scene;
use super::{Panel, button_w, detail, drawn_count, rebuild, strip_h};
use crate::App;
use crate::panes::Pane;
use ui::{self, Item, Kind, Size, Tokens, space, text as role};

/// The canvas's box, from the pane's: what is left of the part holding it once the toolbar, the
/// side part's share, the part's strip and, in Surfaces, its insets are taken off. Events carry
/// the canvas's own size; this is what a frame is built for.
pub fn canvas_box(app: &App, cx: &Cx, size: Size) -> (f32, f32) {
    let tk = Tokens::of(cx.theme());
    let (w, h) = parts_span(app, cx);
    let first = if app.graph.side_open() {
        side_split(app, size, (w, h)).layout().first
    } else {
        (w, h)
    };
    let strip = strip_h(&tk);
    match tk.parts {
        ui::Parts::Lines => (first.0, (first.1 - strip).max(0.0)),
        ui::Parts::Surfaces => (
            (first.0 - 2.0 * tk.inset).max(0.0),
            (first.1 - strip - tk.gap - tk.inset).max(0.0),
        ),
    }
}

/// The box the parts of a canvas tab share: under the toolbar and the line that says a search
/// was not understood.
fn parts_span(app: &App, cx: &Cx) -> (f32, f32) {
    let tk = Tokens::of(cx.theme());
    let (w, h) = app.body_span(cx, Pane::Graph);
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
        "Resize the graph and the node",
        &app.graph.canvas_split,
        span,
    )
    .stack(size == Size::Compact)
    .min(280.0, 280.0)
    .initial(0.68)
    .bounds(0.3, 0.85)
}

/// The toolbar of a canvas tab: `start` items, then Filter, the node list and More.
fn canvas_toolbar(
    app: &App,
    cx: &Cx,
    width: f32,
    start: Vec<Item<App>>,
    more: Vec<MenuOption<App>>,
) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let g = &app.graph;
    let mut bar = ui::toolbar("graph-toolbar", width);
    for item in start {
        bar = bar.start(item);
    }
    let filter = (g.panel == Some(Panel::Filter)).then(|| filter_panel(app, cx));
    let list_open = g.list_open;
    let nodes = ui::icon_button(cx, "graph-nodes", "Node list", Builtin::List)
        .selected(list_open)
        .on_press(move |app: &mut App, _| app.graph.list_open = !list_open)
        .build(cx);
    let mut bar = bar
        .end(
            Item::new(nodes, tk.control_h).fold(
                4,
                MenuOption::new(if list_open {
                    "Hide node list"
                } else {
                    "Show node list"
                })
                .on_press(move |app: &mut App, _| app.graph.list_open = !list_open),
            ),
        )
        .filter(
            cx,
            "graph-filter",
            g.active_filters(),
            |app: &mut App, on| set_panel(app, Panel::Filter, on),
            filter,
        );
    for m in more {
        bar = bar.more(m);
    }
    bar.build(app, cx)
}

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let g = &app.graph;
    let panel = ui::popover_panel("graph-filter-panel", "graph-filter", "Filter");
    let panel = if g.tab == GraphTab::ExplorationGraph {
        let mut kinds = ui::option_list("graph-filter-kind", "Kind");
        for (i, grp) in EXPLORATION_GROUPS.iter().enumerate() {
            let n = g
                .exploration
                .nodes
                .iter()
                .filter(|x| exploration_group(x.kind) == i)
                .count();
            kinds = kinds.option(
                format!("graph-filter-kind-{i}"),
                grp.name,
                drawn_count(n, n, "node"),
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
        let mut states = ui::option_list("graph-filter-status", "Status");
        for (i, st) in EXPLORATION_STATUSES.iter().enumerate() {
            states = states.option(
                format!("graph-filter-status-{i}"),
                exploration_status_label(*st),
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
        let mut kinds = ui::option_list("graph-filter-kind", "Kind");
        for (i, grp) in ASSET_GROUPS.iter().enumerate() {
            let n = g
                .asset
                .nodes
                .iter()
                .filter(|x| asset_group(x.kind) == i)
                .count();
            kinds = kinds.option(
                format!("graph-filter-kind-{i}"),
                grp.name,
                drawn_count(n, n, "node"),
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
            rebuild(app);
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
            "Loading the graph…",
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
            "Laying out the graph…",
        )),
        Some(s) if s.layout.nodes.is_empty() && laying_out => Some(ui::loading_state(
            cx,
            &format!("graph-{what}-laying-out"),
            "Laying out the graph…",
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
            ui::button(cx, &format!("{key}-ingest"), "Ingest a scan", Kind::Quiet)
                .on_press(|app: &mut App, _| {
                    app.graph.tab = GraphTab::Ingest;
                    app.graph.panel = None;
                })
                .build(cx),
        ),
    )
}

/// The canvas part: its title strip (the tab's name and how many nodes and edges it draws)
/// over `content`, the canvas or what stands in its place.
fn canvas_part(
    cx: &Cx,
    title: &str,
    count: Option<String>,
    status: Option<(String, Tone)>,
    content: El<App>,
    well: bool,
) -> El<App> {
    let t = cx.theme();
    let bar = ui::part::title_strip(
        t,
        "graph-canvas-strip",
        Some(title),
        count.as_deref(),
        status,
        [],
    );
    let part = ui::part("graph-canvas").bar(bar);
    if well {
        part.well(content).build(t)
    } else {
        part.body([content]).build(t)
    }
}

/// The text of a canvas's count: "12 nodes, 14 edges", or "showing 10000 of 52000 edges" when
/// the canvas draws fewer than there are.
fn counts(scene: &Scene) -> String {
    format!(
        "{}, {}",
        drawn_count(scene.layout.nodes.len(), scene.shown, "node"),
        drawn_count(scene.layout.edges.len(), scene.layout.edges_total, "edge")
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
    toolbar: El<App>,
    title: &'a str,
    body: Body<'a>,
    /// The line above the parts (a search that was not understood).
    note: Option<El<App>>,
}

fn tab_body(app: &App, cx: &Cx, size: Size, tab: Tab<'_>) -> El<App> {
    let Tab {
        toolbar,
        title,
        body,
        note,
    } = tab;
    let mut out = col().w_full().grow(1.0).h(0.0).child(toolbar);
    out = out.children(note);
    let first = match body {
        Body::StandIn(state) => canvas_part(cx, title, None, None, *state, false),
        Body::Canvas(c) => {
            let count = counts(&c.scene);
            let status = app
                .graph
                .laying_out()
                .then(|| ("Laying out…".to_string(), Tone::Neutral));
            canvas_part(cx, title, Some(count), status, canvas(app, cx, c), true)
        }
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

pub fn asset_graph_view(app: &App, cx: &Cx, size: Size, width: f32, view: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;

    let search_w = (width * 0.4).clamp(220.0, 420.0);
    let dsl_field = ui::field(
        cx,
        "graph-dsl-query",
        "Asset DSL search",
        g.dsl_query.clone(),
    )
    .placeholder(if size == Size::Compact {
        "domain=lab AND …"
    } else {
        "domain=lab AND status_code>=200"
    })
    .on_change(|app: &mut App, _, v| app.graph.dsl_query = v)
    .on_submit(|app: &mut App, _| run_dsl_filter(app))
    .build(cx)
    .w(search_w);
    let apply = ui::button(cx, "graph-dsl-apply", "Search", Kind::Quiet)
        .on_press(|app: &mut App, _| run_dsl_filter(app))
        .build(cx);
    let toolbar = canvas_toolbar(
        app,
        cx,
        width,
        vec![
            Item::new(dsl_field, search_w),
            Item::new(apply, button_w(t, "Search")).fold(
                3,
                MenuOption::new("Search").on_press(|app: &mut App, _| run_dsl_filter(app)),
            ),
        ],
        vec![
            MenuOption::new("Clear search")
                .disabled(g.dsl_matches.is_none() && g.dsl_error.is_none())
                .on_press(|app: &mut App, _| clear_dsl(app)),
            MenuOption::new("Fit to view").on_press(|app: &mut App, _| app.graph.asset_view.fit()),
        ],
    );

    let stand_in = if let Some(stand_in) = graph_placeholder(app, cx, "asset") {
        Some(stand_in)
    } else if g.asset.nodes.is_empty() {
        Some(graph_empty(
            cx,
            "graph-asset-empty",
            "The asset graph is empty",
            "Captured traffic, host enrichment and ingested scans or API schemas add hosts, endpoints and parameters here.",
        ))
    } else {
        scene_stand_in(app, cx, "asset", || {
            ui::empty_state(
                cx,
                "graph-asset-filtered",
                "No assets match",
                Some("Clear the search or turn kinds back on in Filter."),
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
                role::label(t, format!("Search not understood: {err}"))
                    .color(t.colors.danger)
                    .tooltip(err.clone())
                    .min_w(0.0),
            )
    });
    let body = match (stand_in, g.scene()) {
        (None, Some(scene)) => Body::Canvas(Canvas {
            key: actions::ASSET_CANVAS,
            label: "Asset graph",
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
            "Laying out the graph…",
        ))),
    };
    tab_body(
        app,
        cx,
        size,
        Tab {
            toolbar,
            title: "Asset graph",
            body,
            note,
        },
    )
}

pub fn exploration_graph_view(
    app: &App,
    cx: &Cx,
    size: Size,
    width: f32,
    view: (f32, f32),
) -> El<App> {
    let g = &app.graph;
    let toolbar = canvas_toolbar(
        app,
        cx,
        width,
        Vec::new(),
        vec![
            MenuOption::new("Fit to view")
                .on_press(|app: &mut App, _| app.graph.exploration_view.fit()),
        ],
    );
    let stand_in = if let Some(stand_in) = graph_placeholder(app, cx, "exploration") {
        Some(stand_in)
    } else if g.exploration.nodes.is_empty() {
        Some(ui::empty_state(
            cx,
            "graph-exploration-empty",
            "The exploration graph is empty",
            Some(
                "An agent assessment or a scan records its goals, intents, actions, outcomes and findings here.",
            ),
            None,
        ))
    } else {
        scene_stand_in(app, cx, "exploration", || {
            ui::empty_state(
                cx,
                "graph-exploration-filtered",
                "No nodes match",
                Some("Turn kinds or states back on in Filter."),
                None,
            )
        })
    };
    let body = match (stand_in, g.scene()) {
        (None, Some(scene)) => Body::Canvas(Canvas {
            key: actions::EXPLORATION_CANVAS,
            label: "Exploration graph",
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
            "Laying out the graph…",
        ))),
    };
    tab_body(
        app,
        cx,
        size,
        Tab {
            toolbar,
            title: "Exploration graph",
            body,
            note: None,
        },
    )
}
