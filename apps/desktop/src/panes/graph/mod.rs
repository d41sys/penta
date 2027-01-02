//! Attack graph (Dual Graph) pane: the asset graph and the exploration graph drawn as layered
//! canvases (a dot grid, labelled nodes marked by kind, edges routed between the columns, pan,
//! zoom and fit, a legend, a side part for the chosen node), Asset DSL search, scope-gated host
//! enrichment, planner hypotheses with enforced close reasons, and deterministic OpenAPI /
//! GraphQL / scanner ingestion (`nmap_xml`, `nuclei_jsonl`, `httpx_json`, `ffuf_json`, `sarif`,
//! `trivy_json`, `capa_json`, `floss_json`). Kubernetes RBAC, AWS IAM and BloodHound files add who
//! can become whom, and the chosen node's part finds the path from one node to another.

mod actions;
mod canvas;
mod detail;
mod graphs;
mod host;
mod hypotheses;
mod ingest;
mod model;
mod scene;
#[cfg(test)]
mod tests;
mod viewport;

use std::cell::RefCell;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::rc::Rc;
use std::sync::Arc;

use agent::ScanIngestionReport;
use domain::{AssetNode, ExplorationNode, GraphSnapshot, HypothesisRecord, SearchableAsset};
use proxy::ImportedApiEndpoint;
use weft::kit::{ContextMenu, ContextMenuModel};
use weft::{Act, Cx, El, KeyEvent, Path, Strings, col, el};
use workflow::{KeptFile, Missing, PathHop};

use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use crate::panes::message::{self, MenuKind, Message};
use ui::{self, Size, color};

pub use actions::on_file_choice;
use actions::{asset_message, open_menu};
use model::{
    GraphTab, Group, IngestKind, Shape, asset_group, build_asset_node_graph,
    build_exploration_node_graph, exploration_group, exploration_status_index,
    filter_asset_snapshot_dsl,
};
use scene::Scene;
use viewport::Viewport;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenMenu {
    IngestKind,
}

/// The toolbar panel that is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Panel {
    Filter,
}

/// A canvas's scene as the pane holds it: the one on screen with the key of what it was made
/// from, and the key of the layout under way off the UI thread. While a new one is made the
/// held one stays on screen.
#[derive(Default)]
struct Slot {
    held: Option<(u64, Rc<Scene>)>,
    pending: Option<u64>,
}

/// What a layout is made from, owned so it can run off the UI thread: the graph and the
/// filters that choose what the canvas draws of it.
enum Job {
    Asset {
        snap: Arc<GraphSnapshot<AssetNode>>,
        /// The ids the search lets through, when there is a search.
        allowed: Option<HashSet<String>>,
        groups: [bool; 7],
    },
    Exploration {
        snap: Arc<GraphSnapshot<ExplorationNode>>,
        kinds: [bool; 5],
        statuses: [bool; 5],
    },
}

impl Job {
    /// The scene of the graph: the nodes the filters let through, laid out.
    fn run(self) -> Scene {
        match self {
            Job::Asset {
                snap,
                allowed,
                groups,
            } => {
                let visible: Vec<&AssetNode> = snap
                    .nodes
                    .iter()
                    .filter(|n| allowed.as_ref().is_none_or(|a| a.contains(n.id.as_str())))
                    .filter(|n| groups[asset_group(n.kind)])
                    .collect();
                let layout = build_asset_node_graph(visible.iter().copied(), &snap.edges);
                Scene::new(layout, visible.len(), 0)
            }
            Job::Exploration {
                snap,
                kinds,
                statuses,
            } => {
                let visible: Vec<&ExplorationNode> = snap
                    .nodes
                    .iter()
                    .filter(|n| {
                        kinds[exploration_group(n.kind)]
                            && statuses[exploration_status_index(n.status)]
                    })
                    .collect();
                let layout = build_exploration_node_graph(visible.iter().copied(), &snap.edges);
                Scene::new(layout, visible.len(), 0)
            }
        }
    }
}

/// The dots of a canvas, kept with the spacing and the view they were made for.
type Dots = RefCell<Option<((u32, u32, u32), Arc<Path>, (f32, f32))>>;

/// What looking for a path found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The steps; none when there is no path.
    hops: Option<Vec<PathHop>>,
    /// What the files name and do not hold: a path through it is not seen.
    missing: Missing,
}

/// The attack path asked for: where it starts, where it should end, and what was found.
#[derive(Default)]
struct Route {
    start: Option<String>,
    goal: Option<String>,
    /// None while it is not known.
    found: Option<Found>,
    /// The canvas draws only the nodes of the path.
    only: bool,
}

impl Route {
    fn hops(&self) -> Option<&[PathHop]> {
        self.found.as_ref()?.hops.as_deref()
    }

    /// The ids the canvas is held to, when it draws the path only.
    fn held_to(&self) -> Option<impl Iterator<Item = &str>> {
        let hops = self.hops().filter(|_| self.only)?;
        Some(hops.iter().map(|h| h.id.as_str()))
    }
}

pub struct State {
    tab: GraphTab,
    open_menu: Option<OpenMenu>,
    panel: Option<Panel>,
    asset: Arc<GraphSnapshot<AssetNode>>,
    exploration: Arc<GraphSnapshot<ExplorationNode>>,
    hypotheses: Vec<HypothesisRecord>,
    selected_asset_id: Option<String>,
    selected_exploration_id: Option<String>,
    selected_hypothesis: Option<String>,
    route: Route,
    /// The canvas's share of the body beside (or over) the chosen node's part.
    canvas_split: ui::SplitState,
    /// The hypothesis list's share of the width beside the form.
    hyp_split: ui::SplitState,
    asset_view: Viewport,
    exploration_view: Viewport,
    /// Whether the legend over a canvas is open, once the person has chosen.
    legend_open: Option<bool>,
    /// Whether the node list stands in the side part while no node is chosen.
    list_open: bool,
    /// The box of the canvas the pointer was last over.
    canvas_size: Option<(f32, f32)>,
    /// Which of [`ASSET_GROUPS`] the asset canvas shows.
    asset_groups: [bool; 7],
    /// Which of [`model::EXPLORATION_GROUPS`] the exploration canvas shows.
    exploration_kinds: [bool; 5],
    /// Which of [`model::EXPLORATION_STATUSES`] the exploration canvas shows.
    exploration_statuses: [bool; 5],
    /// The message menu on a request node or an imported endpoint.
    menu: ContextMenuModel,
    menu_message: Option<Message>,
    // Asset DSL search
    dsl_query: String,
    dsl_matches: Option<Vec<SearchableAsset>>,
    dsl_error: Option<String>,
    // Host enrichment
    enrich_target: String,
    enrich_busy: bool,
    // Hypotheses form
    hyp_statement: String,
    hyp_direction: String,
    /// What was typed for the chosen hypothesis's close reason or new evidence; cleared when
    /// another is chosen.
    hyp_transition_note: String,
    /// A hypothesis is being saved: a second press waits.
    hyp_busy: bool,
    // Ingest form
    ingest_kind: IngestKind,
    ingest_base_url: String,
    /// Who the IAM policy to import is attached to.
    ingest_principal: String,
    /// The cluster the Kubernetes file to import is from.
    ingest_cluster: String,
    /// The identity files the workspace keeps, or why they cannot be read.
    identity_files: Result<Vec<KeptFile>, String>,
    pub(in crate::panes) ingest_payload: String,
    ingest_busy: bool,
    imported_endpoints: Vec<ImportedApiEndpoint>,
    /// What the last API import left out, could not read or found outside the scope.
    import_notes: Vec<String>,
    last_ingest_report: Option<ScanIngestionReport>,
    // What the canvases draw, kept while it stays the same
    /// Changes when the graph or the search does.
    rev: u64,
    /// How many scenes were made: each has its own number.
    scene_seq: u64,
    asset_scene: Slot,
    exploration_scene: Slot,
    dots: Dots,
    // Lifecycle
    next_seq: u64,
    loaded: bool,
    loading: bool,
    load_error: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            tab: GraphTab::AssetGraph,
            open_menu: None,
            panel: None,
            asset: Arc::new(GraphSnapshot {
                nodes: Vec::new(),
                edges: Vec::new(),
            }),
            exploration: Arc::new(GraphSnapshot {
                nodes: Vec::new(),
                edges: Vec::new(),
            }),
            hypotheses: Vec::new(),
            selected_asset_id: None,
            selected_exploration_id: None,
            selected_hypothesis: None,
            route: Route::default(),
            canvas_split: ui::SplitState::default(),
            hyp_split: ui::SplitState::default(),
            asset_view: Viewport::default(),
            exploration_view: Viewport::default(),
            legend_open: None,
            list_open: false,
            canvas_size: None,
            asset_groups: [true; 7],
            exploration_kinds: [true; 5],
            exploration_statuses: [true; 5],
            menu: ContextMenuModel::new(),
            menu_message: None,
            dsl_query: String::new(),
            dsl_matches: None,
            dsl_error: None,
            enrich_target: "http://127.0.0.1:3000".to_string(),
            enrich_busy: false,
            hyp_statement: String::new(),
            hyp_direction: String::new(),
            hyp_transition_note: String::new(),
            hyp_busy: false,
            ingest_kind: IngestKind::ApiSchema,
            ingest_base_url: String::new(),
            ingest_principal: String::new(),
            ingest_cluster: String::new(),
            identity_files: Ok(Vec::new()),
            ingest_payload: IngestKind::ApiSchema.sample_payload().to_string(),
            ingest_busy: false,
            imported_endpoints: Vec::new(),
            import_notes: Vec::new(),
            last_ingest_report: None,
            rev: 0,
            scene_seq: 0,
            asset_scene: Slot::default(),
            exploration_scene: Slot::default(),
            dots: RefCell::new(None),
            next_seq: 0,
            loaded: false,
            loading: false,
            load_error: None,
        }
    }
}

impl State {
    fn next_id(&mut self, prefix: &str) -> String {
        self.next_seq = self.next_seq.saturating_add(1);
        format!("{prefix}-{}-{}", now_ms(), self.next_seq)
    }

    /// The graph or the search changed: what the canvases kept is made again.
    fn touched(&mut self) {
        self.rev = self.rev.wrapping_add(1);
    }

    /// What `tab`'s canvas is made from: changes when the graph, the search or Filter does.
    /// `None` on a tab with no canvas.
    fn key_of(&self, tab: GraphTab) -> Option<u64> {
        let mut h = std::hash::DefaultHasher::new();
        match tab {
            GraphTab::AssetGraph => (self.rev, self.asset_groups).hash(&mut h),
            GraphTab::ExplorationGraph => {
                (self.rev, self.exploration_kinds, self.exploration_statuses).hash(&mut h);
            }
            _ => return None,
        }
        Some(h.finish())
    }

    /// The layout of `tab`'s canvas, owned: the graph is shared, not copied.
    fn job_of(&self, tab: GraphTab) -> Option<Job> {
        match tab {
            GraphTab::AssetGraph => Some(Job::Asset {
                snap: Arc::clone(&self.asset),
                allowed: match self.route.held_to() {
                    Some(path) => Some(path.map(str::to_string).collect()),
                    None => self
                        .dsl_matches
                        .as_ref()
                        .map(|m| m.iter().map(|m| m.id.clone()).collect()),
                },
                groups: self.asset_groups,
            }),
            GraphTab::ExplorationGraph => Some(Job::Exploration {
                snap: Arc::clone(&self.exploration),
                kinds: self.exploration_kinds,
                statuses: self.exploration_statuses,
            }),
            _ => None,
        }
    }

    fn slot(&self, tab: GraphTab) -> Option<&Slot> {
        match tab {
            GraphTab::AssetGraph => Some(&self.asset_scene),
            GraphTab::ExplorationGraph => Some(&self.exploration_scene),
            _ => None,
        }
    }

    fn slot_mut(&mut self, tab: GraphTab) -> Option<&mut Slot> {
        match tab {
            GraphTab::AssetGraph => Some(&mut self.asset_scene),
            GraphTab::ExplorationGraph => Some(&mut self.exploration_scene),
            _ => None,
        }
    }

    /// The canvas's scene on the tab that is open, when it is a canvas and one was laid out:
    /// the last one, while a new one is made.
    fn scene(&self) -> Option<Rc<Scene>> {
        let held = self.slot(self.tab)?.held.as_ref()?;
        Some(Rc::clone(&held.1))
    }

    /// The open canvas's layout is under way: what it shows is of an earlier graph or filter.
    fn laying_out(&self) -> bool {
        let Some(slot) = self.slot(self.tab) else {
            return false;
        };
        self.key_of(self.tab)
            .is_some_and(|key| slot.held.as_ref().is_none_or(|(k, _)| *k != key))
    }

    /// The node chosen on the canvas that is open.
    fn selected(&self) -> Option<&str> {
        match self.tab {
            GraphTab::AssetGraph => self.selected_asset_id.as_deref(),
            GraphTab::ExplorationGraph => self.selected_exploration_id.as_deref(),
            _ => None,
        }
    }

    /// The side part of a canvas tab is open: a node is chosen, or the node list is shown.
    fn side_open(&self) -> bool {
        matches!(self.tab, GraphTab::AssetGraph | GraphTab::ExplorationGraph)
            && (self.selected().is_some() || self.list_open)
    }

    /// Closes what the side part shows: the chosen node, then the list. False when it is shut.
    fn close_side(&mut self) -> bool {
        let chosen = match self.tab {
            GraphTab::AssetGraph => self.selected_asset_id.take().is_some(),
            GraphTab::ExplorationGraph => self.selected_exploration_id.take().is_some(),
            _ => return false,
        };
        chosen || std::mem::take(&mut self.list_open)
    }

    /// Whether the legend is open on a canvas of `view`: as the person left it, else open where
    /// there is room for it beside the graph.
    fn legend_shown(&self, view: (f32, f32)) -> bool {
        viewport::legend_shown(self.legend_open, view)
    }

    /// The person opened or folded the legend: both canvases keep it, and fit leaves room
    /// for it.
    fn set_legend(&mut self, open: bool) {
        self.legend_open = Some(open);
        self.asset_view.legend = self.legend_open;
        self.exploration_view.legend = self.legend_open;
    }

    /// The groups of node the graph on screen holds, each with whether the filter shows it.
    fn legend_groups(&self) -> Vec<(usize, bool)> {
        let exploration = self.tab == GraphTab::ExplorationGraph;
        let mut held = [false; 7];
        if exploration {
            for n in &self.exploration.nodes {
                held[model::exploration_group(n.kind)] = true;
            }
        } else {
            for n in &self.asset.nodes {
                held[model::asset_group(n.kind)] = true;
            }
        }
        let shown: &[bool] = if exploration {
            &self.exploration_kinds
        } else {
            &self.asset_groups
        };
        shown
            .iter()
            .enumerate()
            .filter(|&(i, _)| held[i])
            .map(|(i, &on)| (i, on))
            .collect()
    }

    /// Hides or shows group `i` of the canvas on screen.
    fn toggle_group(&mut self, i: usize) {
        let slot = if self.tab == GraphTab::ExplorationGraph {
            self.exploration_kinds.get_mut(i)
        } else {
            self.asset_groups.get_mut(i)
        };
        if let Some(on) = slot {
            *on = !*on;
        }
    }

    /// How many filter groups hide something on the current canvas.
    fn active_filters(&self) -> usize {
        match self.tab {
            GraphTab::ExplorationGraph => {
                usize::from(self.exploration_kinds.contains(&false))
                    + usize::from(self.exploration_statuses.contains(&false))
            }
            _ => {
                usize::from(self.asset_groups.contains(&false))
                    + usize::from(self.route.held_to().is_some())
            }
        }
    }
}

// ---- Lifecycle ---------------------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.graph.loaded && !app.graph.loading {
        refresh(app);
    } else {
        rebuild(app);
    }
}

pub fn refresh(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.graph.loading = true;
    app.spawn(host.graph_load(), |app, _, result| {
        app.graph.loading = false;
        app.graph.loaded = true;
        match result {
            Ok(snap) => {
                let g = &mut app.graph;
                g.load_error = None;
                g.asset = Arc::new(snap.asset);
                g.exploration = Arc::new(snap.exploration);
                g.hypotheses = snap.hypotheses;
                g.identity_files = snap.identity_files;
                if !g.dsl_query.trim().is_empty() && g.dsl_matches.is_some() {
                    match filter_asset_snapshot_dsl(&g.asset, &g.dsl_query) {
                        Ok(res) => {
                            g.dsl_matches = Some(res);
                            g.dsl_error = None;
                        }
                        Err(e) => {
                            g.dsl_error = Some(e);
                        }
                    }
                }
                if g.selected_asset_id
                    .as_deref()
                    .is_some_and(|id| !g.asset.nodes.iter().any(|n| n.id == id))
                {
                    g.selected_asset_id = None;
                }
                if g.selected_exploration_id
                    .as_deref()
                    .is_some_and(|id| !g.exploration.nodes.iter().any(|n| n.id == id))
                {
                    g.selected_exploration_id = None;
                }
                let gone = [&g.route.start, &g.route.goal]
                    .into_iter()
                    .flatten()
                    .any(|id| !g.asset.nodes.iter().any(|n| n.id == *id));
                if gone {
                    g.route = Route::default();
                }
                g.touched();
                actions::find_path(app, false);
            }
            Err(e) => {
                app.graph.load_error = Some(e);
                app.read_failed();
            }
        }
        rebuild(app);
    });
}

/// Starts the open canvas's layout when what it draws is not what its scene was made from and
/// none is under way, off the UI thread: the graph is shared, the work runs in
/// `spawn_blocking`. Called wherever the graph, the search, Filter or the tab changes.
pub fn rebuild(app: &mut App) {
    let tab = app.graph.tab;
    let Some(key) = app.graph.key_of(tab) else {
        return;
    };
    if !app.graph.loaded || !app.graph.laying_out() {
        return;
    }
    let Some(job) = app.graph.job_of(tab) else {
        return;
    };
    let Some(slot) = app.graph.slot_mut(tab) else {
        return;
    };
    if slot.pending.is_some() {
        return;
    }
    slot.pending = Some(key);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || job.run())
                .await
                .map_err(|e| format!("lay out the graph: {e}"))
        },
        move |app, _, built| landed(app, tab, key, built),
    );
}

/// A layout made for `key` is back: it is the canvas's scene if the graph and the filters are
/// still what it was made from, dropped if they changed meanwhile (the next layout is started).
fn landed(app: &mut App, tab: GraphTab, key: u64, built: Result<Scene, String>) {
    let g = &mut app.graph;
    if let Some(slot) = g.slot_mut(tab) {
        slot.pending = None;
    }
    let current = g.key_of(tab) == Some(key);
    match built {
        Ok(mut scene) if current => {
            g.scene_seq += 1;
            scene.id = g.scene_seq;
            if let Some(slot) = g.slot_mut(tab) {
                slot.held = Some((key, Rc::new(scene)));
            }
        }
        Ok(_) => {}
        Err(e) => {
            g.load_error = Some(e);
            return;
        }
    }
    rebuild(app);
}

// ---- Helpers -----------------------------------------------------------------------------

/// "12 nodes", or "60 of 75 nodes" when the canvas draws fewer than there are. `noun` is the
/// catalog key of a counted word.
fn drawn_count(words: &Strings, drawn: usize, total: usize, noun: &str) -> String {
    let all = words.plural(noun, total as f64, &[("count", &total)]);
    if drawn < total {
        words.format("graph.count.of", &[("drawn", &drawn), ("all", &all)])
    } else {
        all
    }
}

fn group_color(t: &weft::Theme, g: &Group) -> weft::Color {
    g.hue.map_or(t.colors.text_muted, |h| color::hue(t, h))
}

/// A group's mark: a square, a circle or a diamond in its colour.
fn marker(t: &weft::Theme, g: &Group) -> El<App> {
    let c = group_color(t, g);
    let mark = match g.shape {
        Shape::Square => el().size(10.0, 10.0).fill(c),
        Shape::Circle => el().size(10.0, 10.0).radius(5.0).fill(c),
        Shape::Diamond => el().size(8.0, 8.0).fill(c).rotate(45.0),
    };
    el().size(12.0, 12.0).shrink(0.0).center().child(mark)
}

// ---- View --------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let labels = GraphTab::ALL.map(|tab| app.text(tab.key()));
    super::sections(
        "graph-tabs",
        labels.iter().map(String::as_str),
        GraphTab::ALL
            .iter()
            .position(|&x| x == app.graph.tab)
            .unwrap_or(0),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.graph.open_menu = None;
    app.graph.panel = None;
    if let Some(&tab) = GraphTab::ALL.get(index) {
        app.graph.tab = tab;
    }
    rebuild(app);
}

/// The island header's tools (`panes::header_actions`), for the tab on screen.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    match app.graph.tab {
        GraphTab::AssetGraph | GraphTab::ExplorationGraph => graphs::header_tools(app, cx),
        GraphTab::Hypotheses | GraphTab::Ingest => ui::header_tools("graph-toolbar").tool(
            "graph-refresh",
            cx.text("ui.refresh"),
            weft::Builtin::Refresh,
            app.graph.loading,
            |app: &mut App, _| app.refreshing(refresh),
        ),
    }
}

/// Escape shuts the side part (focus then goes to the canvas, see [`actions::close_side`]); Cmd with + − 0 zoom the canvas wherever the focus is in the pane.
fn pane_keys(view: (f32, f32)) -> impl Fn(&mut App, &mut Act, &KeyEvent) -> bool + 'static {
    move |app, act, ev| {
        if ev.key == "Escape" && !(ev.mods.cmd || ev.mods.ctrl || ev.mods.alt) {
            return app.graph.panel.is_none() && actions::close_side(app, act);
        }
        let Some(scene) = app.graph.scene() else {
            return false;
        };
        let get: fn(&mut App) -> &mut Viewport = if app.graph.tab == GraphTab::AssetGraph {
            |app| &mut app.graph.asset_view
        } else {
            |app| &mut app.graph.exploration_view
        };
        canvas::keys(get, scene.content(), view, false)(app, act, ev)
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Graph);
    let size = Size::of(width);
    let view = graphs::canvas_box(app, cx, size);
    let body = match app.graph.tab {
        GraphTab::AssetGraph => graphs::asset_graph_view(app, cx, size, view),
        GraphTab::ExplorationGraph => graphs::exploration_graph_view(app, cx, size, view),
        GraphTab::Hypotheses => hypotheses::view(app, cx),
        GraphTab::Ingest => ingest::view(app, cx, width),
    };
    // The message menu exists only while a node's menu is open: a right click anywhere else
    // (the empty canvas, a node with no request) opens nothing.
    let open = app.graph.menu.is_open();
    let items = app
        .graph
        .menu_message
        .as_ref()
        .filter(|_| open)
        .map(|m| message::menu(app, cx, m, MenuKind::default()))
        .unwrap_or_default();
    let body = ContextMenu::new("graph-menu", body).items(items);
    let body = if open {
        body.bind(&app.graph.menu, |s: &mut App| &mut s.graph.menu)
    } else {
        body
    };
    let body = body.build(cx);
    col()
        .key("graph-pane")
        .w_full()
        .h_full()
        .on_key_with(pane_keys(view))
        .child(body)
}
