//! Attack graph (Dual Graph) pane: the asset graph and the exploration graph drawn as layered
//! canvases (labelled nodes marked by kind, a legend, edges routed between the columns, pan,
//! zoom and fit, an inspector for the chosen node), Asset DSL search, scope-gated host
//! enrichment, planner hypotheses with enforced close reasons, and deterministic OpenAPI /
//! GraphQL / scanner ingestion (`nmap_xml`, `nuclei_jsonl`, `httpx_json`, `ffuf_json`, `sarif`,
//! `trivy_json`, `capa_json`, `floss_json`).

mod host;
mod model;

use std::collections::HashSet;

use penta_agent::ScanIngestionReport;
use penta_core::{
    AssetNode, ExplorationNode, GraphEdgeView, GraphSnapshot, HypothesisRecord, SearchableAsset,
};
use penta_proxy::ImportedApiEndpoint;
use weft::kit::{ContextMenu, ContextMenuModel, MenuOption, Tone, ZoomPanModel};
use weft::{
    Act, Align, Builtin, Cap, ContextEvent, Cursor, Cx, DragEvent, El, KeyEvent, Path, Point, Rect,
    Role, WheelEvent, col, el, path, row, wrap_row,
};

use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use crate::panes::message::{self, MenuKind, Message, Part};
use crate::ui::{
    self, FadeScroll, Item, Kind, Size, Tokens, color, form, grid, space, text as role, text_w,
};

use model::{
    ASSET_GROUPS, EXPLORATION_GROUPS, EXPLORATION_STATUSES, GraphTab, Group, IngestKind,
    MAX_CANVAS_NODES, NODE_H, NODE_W, Shape, VisualGraphLayout, asset_group, asset_kind_label,
    build_asset_node_graph, build_exploration_node_graph, build_http_request_for_endpoint,
    exploration_group, exploration_status_index, exploration_status_label,
    extract_asset_repeater_seed, filter_asset_snapshot_dsl, validate_hypothesis,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenMenu {
    IngestKind,
}

/// The toolbar panel that is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Panel {
    Filter,
}

pub struct State {
    tab: GraphTab,
    open_menu: Option<OpenMenu>,
    panel: Option<Panel>,
    asset: GraphSnapshot<AssetNode>,
    exploration: GraphSnapshot<ExplorationNode>,
    hypotheses: Vec<HypothesisRecord>,
    selected_asset_id: Option<String>,
    selected_exploration_id: Option<String>,
    selected_hypothesis: Option<String>,
    /// The canvas's share of the body beside (or over) its inspector.
    canvas_split: ui::SplitState,
    /// The hypothesis table's share of the height over the chosen hypothesis.
    hyp_split: ui::SplitState,
    asset_zoom: ZoomPanModel,
    exploration_zoom: ZoomPanModel,
    /// Which of [`ASSET_GROUPS`] the asset canvas shows.
    asset_groups: [bool; 7],
    /// Which of [`EXPLORATION_GROUPS`] the exploration canvas shows.
    exploration_kinds: [bool; 5],
    /// Which of [`EXPLORATION_STATUSES`] the exploration canvas shows.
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
    hyp_transition_note: String,
    // Ingest form
    ingest_kind: IngestKind,
    ingest_base_url: String,
    ingest_payload: String,
    ingest_busy: bool,
    imported_endpoints: Vec<ImportedApiEndpoint>,
    last_ingest_report: Option<ScanIngestionReport>,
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
            asset: GraphSnapshot {
                nodes: Vec::new(),
                edges: Vec::new(),
            },
            exploration: GraphSnapshot {
                nodes: Vec::new(),
                edges: Vec::new(),
            },
            hypotheses: Vec::new(),
            selected_asset_id: None,
            selected_exploration_id: None,
            selected_hypothesis: None,
            canvas_split: ui::SplitState::new(0.72),
            hyp_split: ui::SplitState::new(0.55),
            asset_zoom: ZoomPanModel::new(),
            exploration_zoom: ZoomPanModel::new(),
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
            ingest_kind: IngestKind::ApiSchema,
            ingest_base_url: "http://127.0.0.1:3000".to_string(),
            ingest_payload: IngestKind::ApiSchema.sample_payload().to_string(),
            ingest_busy: false,
            imported_endpoints: Vec::new(),
            last_ingest_report: None,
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

    /// The assets the canvas draws: the DSL's matches, of the kinds Filter shows.
    fn visible_asset_nodes(&self) -> Vec<AssetNode> {
        let allowed: Option<HashSet<&str>> = self
            .dsl_matches
            .as_ref()
            .map(|m| m.iter().map(|m| m.id.as_str()).collect());
        self.asset
            .nodes
            .iter()
            .filter(|n| allowed.as_ref().is_none_or(|a| a.contains(n.id.as_str())))
            .filter(|n| self.asset_groups[asset_group(n.kind)])
            .cloned()
            .collect()
    }

    /// The exploration nodes of the kinds and states Filter shows.
    fn visible_exploration_nodes(&self) -> Vec<ExplorationNode> {
        self.exploration
            .nodes
            .iter()
            .filter(|n| {
                self.exploration_kinds[exploration_group(n.kind)]
                    && self.exploration_statuses[exploration_status_index(n.status)]
            })
            .cloned()
            .collect()
    }

    /// How many filter groups hide something on the current canvas.
    fn active_filters(&self) -> usize {
        match self.tab {
            GraphTab::ExplorationGraph => {
                usize::from(self.exploration_kinds.contains(&false))
                    + usize::from(self.exploration_statuses.contains(&false))
            }
            _ => usize::from(self.asset_groups.contains(&false)),
        }
    }
}

// ---- Lifecycle ---------------------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.graph.loaded && !app.graph.loading {
        refresh(app);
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
                g.asset = snap.asset;
                g.exploration = snap.exploration;
                g.hypotheses = snap.hypotheses;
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
            }
            Err(e) => app.graph.load_error = Some(e),
        }
    });
}

// ---- Actions -----------------------------------------------------------------------------

fn run_dsl_filter(app: &mut App) {
    let q = app.graph.dsl_query.trim().to_string();
    if q.is_empty() {
        clear_dsl(app);
        return;
    }
    match filter_asset_snapshot_dsl(&app.graph.asset, &q) {
        Ok(res) => {
            app.graph.dsl_error = None;
            app.graph.dsl_matches = Some(res);
            app.graph.asset_zoom.reset();
        }
        Err(err) => app.graph.dsl_error = Some(err),
    }
}

fn clear_dsl(app: &mut App) {
    app.graph.dsl_query.clear();
    app.graph.dsl_matches = None;
    app.graph.dsl_error = None;
}

fn enrich_host(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.graph.enrich_busy {
        return;
    }
    let target = app.graph.enrich_target.trim().to_string();
    if target.is_empty() {
        app.toast(Tone::Warning, "Enter a target URL to enrich.");
        return;
    }
    app.graph.enrich_busy = true;
    app.spawn(host.graph_enrich_host(target), |app, _, result| {
        app.graph.enrich_busy = false;
        match result {
            Ok(res) => {
                let ips = if res.resolved_ips.is_empty() {
                    "no DNS addresses".to_string()
                } else {
                    res.resolved_ips.join(", ")
                };
                let missing = if res.missing_security_headers.is_empty() {
                    String::new()
                } else {
                    format!(
                        ". Missing headers: {}",
                        res.missing_security_headers.join(", ")
                    )
                };
                app.toast(
                    Tone::Success,
                    format!(
                        "Enriched {} ({ips}), HTTP {}, {} new nodes{missing}",
                        res.host,
                        res.status_code
                            .map_or_else(|| "n/a".to_string(), |s| s.to_string()),
                        res.nodes_added,
                    ),
                );
                refresh(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Enrichment blocked or failed: {e}")),
        }
    });
}

fn add_hypothesis(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let id = app.graph.next_id("hyp");
    let rec = match validate_hypothesis(
        id,
        app.graph.hyp_statement.clone(),
        app.graph.hyp_direction.clone(),
        "open".to_string(),
        String::new(),
        String::new(),
        String::new(),
    ) {
        Ok(r) => r,
        Err(e) => {
            app.toast(Tone::Warning, e);
            return;
        }
    };
    app.spawn(
        host.graph_upsert_hypothesis(rec),
        |app, _, result| match result {
            Ok(saved) => {
                app.graph.selected_hypothesis = Some(saved.id.clone());
                app.graph.hypotheses.insert(0, saved);
                app.graph.hyp_statement.clear();
                app.graph.hyp_direction.clear();
                app.toast(Tone::Success, "Added the hypothesis.");
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to save hypothesis: {e}")),
        },
    );
}

fn toggle_hypothesis(app: &mut App, hyp_id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(item) = app
        .graph
        .hypotheses
        .iter()
        .find(|h| h.id == hyp_id)
        .cloned()
    else {
        return;
    };
    let closing = item.status.eq_ignore_ascii_case("open");
    let note = app.graph.hyp_transition_note.trim().to_string();
    let rec = if closing {
        match validate_hypothesis(
            item.id,
            item.hypothesis,
            item.direction,
            "closed".to_string(),
            note,
            item.new_evidence,
            item.reopen_reason,
        ) {
            Ok(r) => r,
            Err(err) => {
                app.toast(
                    Tone::Warning,
                    format!("{err}. Write the close reason first."),
                );
                return;
            }
        }
    } else {
        let reopen_note = if note.is_empty() {
            "Reopened for follow-up validation".to_string()
        } else {
            note.clone()
        };
        let evidence = if note.is_empty() {
            "New response signal observed".to_string()
        } else {
            note
        };
        match validate_hypothesis(
            item.id,
            item.hypothesis,
            item.direction,
            "open".to_string(),
            item.close_reason,
            evidence,
            reopen_note,
        ) {
            Ok(r) => r,
            Err(err) => {
                app.toast(Tone::Warning, err);
                return;
            }
        }
    };

    app.spawn(
        host.graph_upsert_hypothesis(rec),
        |app, _, result| match result {
            Ok(saved) => {
                if let Some(slot) = app.graph.hypotheses.iter_mut().find(|h| h.id == saved.id) {
                    *slot = saved;
                }
                app.graph.hyp_transition_note.clear();
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to update hypothesis: {e}")),
        },
    );
}

fn run_ingest(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.graph.ingest_busy {
        return;
    }
    let payload = app.graph.ingest_payload.clone();
    if payload.trim().is_empty() {
        app.toast(
            Tone::Warning,
            "Paste an API schema or scanner output first.",
        );
        return;
    }
    app.graph.ingest_busy = true;
    match app.graph.ingest_kind.scan_format() {
        None => {
            let base = app.graph.ingest_base_url.trim().to_string();
            app.spawn(
                host.graph_import_api_schema(payload, base),
                |app, _, result| {
                    app.graph.ingest_busy = false;
                    match result {
                        Ok(res) => {
                            let count = res.endpoints.len();
                            let added = res.nodes_added;
                            let kind = schema_kind_name(&res.schema_kind);
                            let endpoints = drawn_count(count, count, "endpoint");
                            let nodes = drawn_count(added, added, "graph node");
                            app.graph.imported_endpoints = res.endpoints;
                            app.graph.last_ingest_report = None;
                            app.toast(
                                Tone::Success,
                                format!("Imported {kind} schema: {endpoints} (+{nodes})."),
                            );
                            refresh(app);
                        }
                        Err(e) => app.toast(Tone::Danger, format!("API schema import failed: {e}")),
                    }
                },
            );
        }
        Some(scan_fmt) => {
            app.spawn(
                host.graph_ingest_scan(scan_fmt, payload),
                |app, _, result| {
                    app.graph.ingest_busy = false;
                    match result {
                        Ok(report) => {
                            app.toast(
                                Tone::Success,
                                format!(
                                    "Ingested {}: +{} assets, +{} findings ({} deduplicated), +{} coverage.",
                                    report.format,
                                    report.assets_added,
                                    report.findings_added,
                                    report.findings_deduplicated,
                                    report.coverage_added
                                ),
                            );
                            app.graph.last_ingest_report = Some(report);
                            refresh(app);
                        }
                        Err(e) => app.toast(Tone::Danger, format!("Scan ingestion failed: {e}")),
                    }
                },
            );
        }
    }
}

/// The request an endpoint makes, as a message the shared menu and Repeater take.
fn endpoint_message(method: &str, url: &str, body: &str) -> Option<Message> {
    let (full_url, req_text, _) = build_http_request_for_endpoint(method, url, body)?;
    Some(Message::from_raw(&full_url, req_text, None, "Attack graph"))
}

fn send_to_repeater(app: &mut App, act: &mut Act, msg: &Message) {
    message::send(app, act, Pane::Repeater, msg, Part::Request);
}

fn open_menu(app: &mut App, msg: Message, ev: ContextEvent) {
    app.graph.menu_message = Some(msg);
    app.graph.menu.open_at(ev.at);
}

/// The message of the asset `id`, when it is a request.
fn asset_message(app: &App, id: &str) -> Option<Message> {
    let node = app.graph.asset.nodes.iter().find(|n| n.id == id)?;
    let (m, u, b) = extract_asset_repeater_seed(node)?;
    endpoint_message(&m, &u, &b)
}

fn set_panel(app: &mut App, panel: Panel, open: bool) {
    app.graph.panel = open.then_some(panel);
}

// ---- Helpers -----------------------------------------------------------------------------

/// "12 nodes", or "60 of 75 nodes" when the canvas draws fewer than there are.
fn drawn_count(drawn: usize, total: usize, noun: &str) -> String {
    let plural = if total == 1 { "" } else { "s" };
    if drawn < total {
        format!("{drawn} of {total} {noun}{plural}")
    } else {
        format!("{total} {noun}{plural}")
    }
}

/// How many nodes the inspector's list shows before it stops.
const NODE_LIST_MAX: usize = MAX_CANVAS_NODES * 2;

/// The inspector list's heading over `total` nodes: "120 of 300 assets" once the list stops short.
fn node_list_label(total: usize, noun: &str) -> String {
    drawn_count(total.min(NODE_LIST_MAX), total, noun)
}

/// How the schema format is written: "openapi" reads as OpenAPI.
fn schema_kind_name(kind: &str) -> String {
    match kind.to_ascii_lowercase().as_str() {
        "openapi" => "OpenAPI".to_string(),
        "swagger" => "Swagger".to_string(),
        "graphql" => "GraphQL".to_string(),
        _ => kind.to_ascii_uppercase(),
    }
}

fn button_w(t: &weft::Theme, label: &str) -> f32 {
    let tk = Tokens::of(t);
    text_w(tk.text.label.size, label) + 2.0 * space::MD + space::XS
}

fn group_color(t: &weft::Theme, g: &Group) -> weft::Color {
    g.hue.map_or(t.colors.text_muted, |h| color::hue(t, h))
}

/// A group's mark: a square, a circle or a diamond in its colour.
fn marker(t: &weft::Theme, g: &Group) -> El<App> {
    let c = group_color(t, g);
    let mark = match g.shape {
        Shape::Square => el().size(10.0, 10.0).radius(2.0).fill(c),
        Shape::Circle => el().size(10.0, 10.0).radius(5.0).fill(c),
        Shape::Diamond => el().size(8.0, 8.0).radius(1.0).fill(c).rotate(45.0),
    };
    el().size(12.0, 12.0).shrink(0.0).center().child(mark)
}

/// The canvas viewport's size: the pane body less the toolbar, and less the inspector's share.
fn viewport_size(app: &App, cx: &Cx, size: Size) -> (f32, f32) {
    canvas_layout(app, cx, size).layout().first
}

/// The canvas beside (or over, compact) its inspector, under the toolbar.
fn canvas_layout(app: &App, cx: &Cx, size: Size) -> ui::Split {
    let (w, _) = crate::shell::pane_body_size(app, cx, Pane::Graph).unwrap_or((900.0, 600.0));
    ui::split(
        "graph-canvas-split",
        "Resize the graph and the inspector",
        &app.graph.canvas_split,
        (w, app.below_toolbar(cx, Pane::Graph)),
    )
    .stack(size == Size::Compact)
    .bounds(0.3, 0.85)
}

/// What the canvas scale starts at: the whole graph in view, never larger than life and never
/// so small its labels stop being readable (the rest is a pan away).
fn fit_scale(layout: &VisualGraphLayout, view: (f32, f32)) -> f32 {
    let fit = (view.0 / layout.width).min(view.1 / layout.height);
    if fit.is_finite() {
        fit.clamp(0.75, 1.0)
    } else {
        1.0
    }
}

/// One canvas's inputs.
struct Canvas<'a> {
    key: &'a str,
    label: &'a str,
    layout: &'a VisualGraphLayout,
    groups: &'a [Group],
    selected: Option<&'a str>,
    model: &'a ZoomPanModel,
    get: fn(&mut App) -> &mut ZoomPanModel,
    select: fn(&mut App, String),
    view: (f32, f32),
}

/// A layered canvas: drag pans, Cmd+scroll zooms about the pointer, arrows pan, + and − zoom,
/// 0 fits; a legend top left and the zoom controls bottom right. The viewport is keyed
/// `<key>` and its fit button `<key>:reset`.
fn canvas(app: &App, cx: &Cx, c: Canvas<'_>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let layout = c.layout;
    let (w, h) = (layout.width, layout.height);
    let fit = fit_scale(layout, c.view);
    let get = c.get;
    let pct = (fit * c.model.zoom * 100.0).round() as i32;

    // Edges first, the chosen node's on top in the accent.
    let mut quiet = Path::new();
    let mut lit = Path::new();
    for e in &layout.edges {
        let on = c.selected.is_some_and(|s| s == e.source || s == e.target);
        let p = if on { &mut lit } else { &mut quiet };
        let Some(&(x0, y0)) = e.points.first() else {
            continue;
        };
        p.move_to(Point::new(x0, y0));
        for pair in e.points.windows(2) {
            let ((ax, ay), (bx, by)) = (pair[0], pair[1]);
            if (ay - by).abs() < 0.5 {
                p.line_to(Point::new(bx, by));
            } else {
                let dx = (bx - ax) * 0.5;
                p.cubic_to(
                    Point::new(ax + dx, ay),
                    Point::new(bx - dx, by),
                    Point::new(bx, by),
                );
            }
        }
    }
    let view_box = Rect::new(0.0, 0.0, w, h);
    let wires = |p: Path, ink: weft::Color, width: f32| {
        path(p)
            .view_box(view_box)
            .path_stroke(ink, width)
            .stroke_cap(Cap::Round)
            .size(w, h)
            .absolute()
            .left(0.0)
            .top(0.0)
    };
    let mut content = el()
        .size(w, h)
        .shrink(0.0)
        .child(wires(quiet, t.colors.text_muted.with_alpha(0.45), 1.25))
        .child(wires(lit, t.colors.accent, 1.75));
    for (i, n) in layout.nodes.iter().enumerate() {
        let chosen = c.selected == Some(n.id.as_str());
        let group = c.groups.get(n.group).copied().unwrap_or(c.groups[0]);
        let id = n.id.clone();
        let menu_id = n.id.clone();
        let select = c.select;
        let mut node = row()
            .key(format!("{}-node-{i}", c.key))
            .role(Role::Button)
            .label(n.label.clone())
            .absolute()
            .left(n.x)
            .top(n.y)
            .size(NODE_W, NODE_H)
            .pad_xy(space::SM, 0.0)
            .gap(space::SM)
            .align(Align::Center)
            .radius(tk.radius.control)
            .fill(if chosen {
                color::selection(t)
            } else {
                t.colors.raised
            })
            .border(
                1.0,
                if chosen {
                    t.colors.accent
                } else {
                    t.colors.line
                },
            )
            .hover_fill(color::selection(t))
            .cursor(Cursor::Pointer)
            .tooltip(n.label.clone())
            .on_press(move |app: &mut App| select(app, id.clone()))
            .child(marker(t, &group))
            .child(
                role::label(t, n.label.clone())
                    .color(t.colors.text_strong)
                    .max_lines(1)
                    .w(0.0)
                    .grow(1.0),
            );
        if c.key == "graph-asset-view" && asset_message(app, &n.id).is_some() {
            node = node.on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                select(app, menu_id.clone());
                if let Some(msg) = asset_message(app, &menu_id) {
                    open_menu(app, msg, ev);
                }
            });
        }
        content = content.child(node);
    }

    let stage = el()
        .w_full()
        .h_full()
        .center()
        .translate(c.model.pan_x, c.model.pan_y)
        .scale(fit * c.model.zoom)
        .child(content);

    // The legend: only the groups on the canvas.
    let present: HashSet<usize> = layout.nodes.iter().map(|n| n.group).collect();
    let mut legend = wrap_row()
        .key(format!("{}-legend", c.key))
        .absolute()
        .left(space::SM)
        .top(space::SM)
        .max_w((c.view.0 - 2.0 * space::SM).max(120.0))
        .pad_xy(space::SM, space::XS)
        .gap(space::MD)
        .align(Align::Center)
        .fill(t.colors.raised)
        .border(1.0, t.colors.line)
        .radius(tk.radius.control);
    for (i, g) in c.groups.iter().enumerate() {
        if present.contains(&i) {
            legend = legend.child(
                row()
                    .gap(space::XS)
                    .align(Align::Center)
                    .child(marker(t, g))
                    .child(role::caption(t, g.name)),
            );
        }
    }

    let hud = row()
        .absolute()
        .right(space::SM)
        .bottom(space::SM)
        .pad(space::XXS)
        .gap(space::XXS)
        .align(Align::Center)
        .fill(t.colors.raised)
        .border(1.0, t.colors.line)
        .radius(tk.radius.control)
        .child(
            ui::chrome_button(&format!("{}:out", c.key), "Zoom out", Builtin::Minus)
                .on_press(move |app: &mut App, _| get(app).zoom_by(0.8))
                .build(cx)
                .tooltip("Zoom out"),
        )
        .child(
            ui::button(
                cx,
                &format!("{}:reset", c.key),
                &format!("{pct}%"),
                Kind::Ghost,
            )
            .on_press(move |app: &mut App, _| get(app).reset())
            .build(cx)
            .tooltip("Fit to view"),
        )
        .child(
            ui::chrome_button(&format!("{}:in", c.key), "Zoom in", Builtin::Plus)
                .on_press(move |app: &mut App, _| get(app).zoom_by(1.25))
                .build(cx)
                .tooltip("Zoom in"),
        );

    el().key(c.key)
        .role(Role::Group)
        .label(c.label)
        .value_text(format!("{pct}%"))
        .w_full()
        .h_full()
        .clip()
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .cursor(Cursor::Grab)
        .on_drag_with(move |app: &mut App, _, ev: DragEvent| get(app).handle_drag(ev))
        .on_wheel_with(move |app: &mut App, _, ev: WheelEvent| get(app).handle_wheel(&ev))
        .on_key_with(move |app: &mut App, _, ev: &KeyEvent| {
            if ev.mods.cmd || ev.mods.ctrl || ev.mods.alt {
                return false;
            }
            const PAN_STEP: f32 = 24.0;
            let m = get(app);
            match ev.key.as_str() {
                "ArrowLeft" => m.pan_x += PAN_STEP,
                "ArrowRight" => m.pan_x -= PAN_STEP,
                "ArrowUp" => m.pan_y += PAN_STEP,
                "ArrowDown" => m.pan_y -= PAN_STEP,
                "+" | "=" => m.zoom_by(1.25),
                "-" => m.zoom_by(0.8),
                "0" => m.reset(),
                _ => return false,
            }
            true
        })
        .child(stage)
        .child(legend)
        .child(hud)
}

/// A labelled value of an inspector: the label, then the value in mono.
fn fact(t: &weft::Theme, label: &str, value: String) -> El<App> {
    row()
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(role::label(t, label).w(88.0).shrink(0.0))
        .child(role::data(t, value.clone()).tooltip(value).min_w(0.0))
}

/// An inspector's region under a hairline: its title, then its rows, on the inset.
fn region(cx: &Cx, key: &str, title: &str, body: Vec<El<App>>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(key)
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(role::body_strong(t, title).role(Role::Heading))
        .children(body)
}

/// A pressable row of an inspector list, edge to edge, its words on the inset.
fn list_row(t: &weft::Theme, selected: bool) -> El<App> {
    let r = row()
        .w_full()
        .h(Tokens::of(t).row_h)
        .shrink(0.0)
        .pad_xy(Tokens::of(t).inset, 0.0)
        .gap(space::SM)
        .align(Align::Center)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .cursor(Cursor::Pointer)
        .hover_fill(if selected {
            color::selection(t)
        } else {
            color::hover(t)
        });
    if selected {
        r.fill(color::selection(t))
    } else {
        r
    }
}

/// Loading or error: what stands in a canvas's place, `None` once the graph is read.
fn graph_placeholder(app: &App, cx: &Cx, what: &str) -> Option<El<App>> {
    let g = &app.graph;
    if let Some(err) = &g.load_error {
        return Some(ui::empty_state(
            cx,
            "graph-load-error",
            "The attack graph did not load",
            Some(err.as_str()),
            Some(
                ui::button(cx, "graph-retry", "Try again", Kind::Quiet)
                    .icon(Builtin::Refresh)
                    .on_press(|app: &mut App, _| refresh(app))
                    .build(cx),
            ),
        ));
    }
    if !g.loaded {
        return Some(ui::empty_state(
            cx,
            &format!("graph-{what}-loading"),
            "Loading the graph…",
            None,
            None,
        ));
    }
    None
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

// ---- View --------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections(
        "graph-tabs",
        GraphTab::ALL.map(GraphTab::label),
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
}

/// The island header's actions (`panes::header_actions`): Refresh.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    vec![
        ui::chrome_button("graph-refresh", "Refresh", Builtin::Refresh)
            .disabled(app.graph.loading)
            .on_press(|app: &mut App, _| refresh(app))
            .build(cx)
            .tooltip("Refresh"),
    ]
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Graph);
    let size = Size::of(width);
    let body = match app.graph.tab {
        GraphTab::AssetGraph => asset_graph_view(app, cx, size, width),
        GraphTab::ExplorationGraph => exploration_graph_view(app, cx, size, width),
        GraphTab::Hypotheses => hypotheses_view(app, cx, size, width),
        GraphTab::Ingest => ingest_view(app, cx, size, width),
    };
    let items = app
        .graph
        .menu_message
        .as_ref()
        .map(|m| message::menu(app, cx, m, MenuKind::default()))
        .unwrap_or_default();
    let body = ContextMenu::new("graph-menu", body)
        .items(items)
        .bind(&app.graph.menu, |s: &mut App| &mut s.graph.menu)
        .build(cx);
    col().key("graph-pane").w_full().h_full().child(body)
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
            })
            .on_all(|app: &mut App, _, on| app.graph.exploration_kinds = [on; 5])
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
            })
            .on_all(|app: &mut App, _, on| app.graph.exploration_statuses = [on; 5])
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
            })
            .on_all(|app: &mut App, _, on| app.graph.asset_groups = [on; 7])
            .build(cx);
        panel.child(kinds)
    };
    panel
        .on_reset(g.active_filters() > 0, |app: &mut App, _| {
            app.graph.asset_groups = [true; 7];
            app.graph.exploration_kinds = [true; 5];
            app.graph.exploration_statuses = [true; 5];
        })
        .on_close(|app: &mut App, _| app.graph.panel = None)
        .build(cx)
}

/// A canvas tab's toolbar: `start` items, then the counts, Filter and More.
fn canvas_toolbar(
    app: &App,
    cx: &Cx,
    width: f32,
    start: Vec<Item>,
    counts: String,
    more: Vec<MenuOption<App>>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;
    let count_w = text_w(tk.text.label.size, &counts) + space::XS;
    let mut bar = ui::toolbar("graph-toolbar", width);
    for item in start {
        bar = bar.start(item);
    }
    let filter = (g.panel == Some(Panel::Filter)).then(|| filter_panel(app, cx));
    let mut bar = bar
        .end(Item::new(
            role::label(t, counts).key("graph-count").tabular_nums(),
            count_w,
        ))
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

/// The canvas beside (or over) its inspector; the divider resizes.
fn canvas_split(
    app: &App,
    cx: &Cx,
    size: Size,
    canvas_area: El<App>,
    inspector: El<App>,
) -> El<App> {
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(
            canvas_layout(app, cx, size)
                .build(cx, canvas_area, inspector, |s| &mut s.graph.canvas_split),
        )
}

fn asset_graph_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;

    let visible = g.visible_asset_nodes();
    let layout = build_asset_node_graph(&visible, &g.asset.edges);

    let search_w = (width * 0.4).clamp(220.0, 420.0);
    let dsl_field = ui::field(
        cx,
        "graph-dsl-query",
        "Asset DSL search",
        g.dsl_query.clone(),
    )
    .placeholder("domain=lab AND status_code>=200")
    .on_change(|app: &mut App, _, v| app.graph.dsl_query = v)
    .on_submit(|app: &mut App, _| run_dsl_filter(app))
    .build(cx)
    .w(search_w);
    let apply = ui::button(cx, "graph-dsl-apply", "Search", Kind::Quiet)
        .on_press(|app: &mut App, _| run_dsl_filter(app))
        .build(cx);
    let counts = format!(
        "{}, {}",
        drawn_count(layout.nodes.len(), visible.len(), "node"),
        drawn_count(layout.edges.len(), layout.edges.len(), "edge")
    );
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
        counts,
        vec![
            MenuOption::new("Clear search")
                .disabled(g.dsl_matches.is_none() && g.dsl_error.is_none())
                .on_press(|app: &mut App, _| clear_dsl(app)),
            MenuOption::new("Fit to view")
                .on_press(|app: &mut App, _| app.graph.asset_zoom.reset()),
        ],
    );

    let canvas_area = if let Some(stand_in) = graph_placeholder(app, cx, "asset") {
        stand_in
    } else if g.asset.nodes.is_empty() {
        graph_empty(
            cx,
            "graph-asset-empty",
            "The asset graph is empty",
            "Captured traffic, host enrichment and ingested scans or API schemas add hosts, endpoints and parameters here.",
        )
    } else if visible.is_empty() {
        ui::empty_state(
            cx,
            "graph-asset-filtered",
            "No assets match",
            Some("Clear the search or turn kinds back on in Filter."),
            None,
        )
    } else {
        canvas(
            app,
            cx,
            Canvas {
                key: "graph-asset-view",
                label: "Asset graph",
                layout: &layout,
                groups: &ASSET_GROUPS,
                selected: g.selected_asset_id.as_deref(),
                model: &g.asset_zoom,
                get: |app: &mut App| &mut app.graph.asset_zoom,
                select: |app: &mut App, id| app.graph.selected_asset_id = Some(id),
                view: viewport_size(app, cx, size),
            },
        )
    };

    let mut out = col().w_full().grow(1.0).h(0.0).child(toolbar);
    if let Some(err) = &g.dsl_error {
        out = out.child(ui::divider(t)).child(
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
                ),
        );
    }
    out.child(ui::divider(t)).child(canvas_split(
        app,
        cx,
        size,
        canvas_area,
        asset_inspector(app, cx, &visible),
    ))
}

fn asset_inspector(app: &App, cx: &Cx, visible: &[AssetNode]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;
    let selected = g
        .selected_asset_id
        .as_deref()
        .and_then(|id| g.asset.nodes.iter().find(|n| n.id == id));
    let mut body = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "graph-asset-inspector-scroll",
        ui::Surface::Island,
    );

    let Some(node) = selected else {
        body = body.child(col().w_full().pad_xy(tk.inset, tk.block).child(
            role::body(t, "Choose a node on the canvas or in the list.").color(t.colors.text_muted),
        ));
        body = body.child(ui::divider(t)).child(
            row()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .child(role::label(t, node_list_label(visible.len(), "asset"))),
        );
        for n in visible.iter().take(NODE_LIST_MAX) {
            let id = n.id.clone();
            body = body.child(
                list_row(t, false)
                    .key(format!("graph-asset-list-{}", n.id))
                    .on_press(move |app: &mut App| {
                        app.graph.selected_asset_id = Some(id.clone());
                    })
                    .child(marker(t, &ASSET_GROUPS[asset_group(n.kind)]))
                    .child(
                        role::data(t, n.label.clone())
                            .tooltip(n.label.clone())
                            .min_w(0.0),
                    ),
            );
        }
        return body;
    };

    let msg = asset_message(app, &node.id);
    let group = ASSET_GROUPS[asset_group(node.kind)];
    let head = col()
        .key("graph-asset-inspector-head")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(marker(t, &group))
                .child(
                    role::title(t, node.label.clone())
                        .role(Role::Heading)
                        .tooltip(node.label.clone())
                        .min_w(0.0),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(role::label(t, asset_kind_label(node.kind)).shrink(0.0))
                .child(
                    role::data_muted(t, node.id.clone())
                        .tooltip(node.id.clone())
                        .min_w(0.0),
                ),
        )
        .children(msg.map(|m| {
            ui::button(cx, "graph-send-repeater", "Send to Repeater", Kind::Quiet)
                .icon(Builtin::Send)
                .on_press(move |app: &mut App, act| send_to_repeater(app, act, &m))
                .build(cx)
        }));

    let meta = serde_json::to_string_pretty(&node.metadata).unwrap_or_else(|_| "{}".to_string());
    let metadata = region(
        cx,
        "graph-asset-metadata",
        "Metadata",
        vec![
            ui::code_view("graph-asset-meta", meta.clone(), ui::text_version(&meta))
                .max_height(200.0)
                .build(cx),
        ],
    );

    let mut links: Vec<El<App>> = Vec::new();
    for (e, out) in g
        .asset
        .edges
        .iter()
        .filter_map(|e| {
            if e.source == node.id {
                Some((e, true))
            } else if e.target == node.id {
                Some((e, false))
            } else {
                None
            }
        })
        .take(24)
    {
        links.push(connection(app, cx, e, out));
    }
    if links.is_empty() {
        links.push(role::label(t, "No connections."));
    }

    body.child(head)
        .child(ui::divider(t))
        .child(metadata)
        .child(ui::divider(t))
        .child(region(cx, "graph-asset-connections", "Connections", links))
}

/// A connection of the chosen asset: where it leads (or comes from) and how; pressing it
/// chooses the other end.
fn connection(app: &App, cx: &Cx, e: &GraphEdgeView, out: bool) -> El<App> {
    let t = cx.theme();
    let other = if out { &e.target } else { &e.source };
    let name = app
        .graph
        .asset
        .nodes
        .iter()
        .find(|n| &n.id == other)
        .map_or_else(|| other.clone(), |n| n.label.clone());
    let id = other.clone();
    row()
        .key(format!("graph-link-{}", e.id))
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .cursor(Cursor::Pointer)
        .on_press(move |app: &mut App| app.graph.selected_asset_id = Some(id.clone()))
        .child(
            role::label(t, if out { "To" } else { "From" })
                .w(40.0)
                .shrink(0.0),
        )
        .child(
            role::data(t, name.clone())
                .tooltip(name)
                .min_w(0.0)
                .grow(1.0),
        )
        .child(role::data_muted(t, e.relation.clone()).shrink(0.0))
}

fn exploration_graph_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;
    let visible = g.visible_exploration_nodes();
    let layout = build_exploration_node_graph(&visible, &g.exploration.edges);
    let counts = format!(
        "{}, {}",
        drawn_count(layout.nodes.len(), visible.len(), "node"),
        drawn_count(layout.edges.len(), layout.edges.len(), "edge")
    );
    let toolbar = canvas_toolbar(
        app,
        cx,
        width,
        Vec::new(),
        counts,
        vec![
            MenuOption::new("Fit to view")
                .on_press(|app: &mut App, _| app.graph.exploration_zoom.reset()),
        ],
    );

    let canvas_area = if let Some(stand_in) = graph_placeholder(app, cx, "exploration") {
        stand_in
    } else if g.exploration.nodes.is_empty() {
        ui::empty_state(
            cx,
            "graph-exploration-empty",
            "The exploration graph is empty",
            Some(
                "An agent assessment or a scan records its goals, intents, actions, outcomes and findings here.",
            ),
            None,
        )
    } else if visible.is_empty() {
        ui::empty_state(
            cx,
            "graph-exploration-filtered",
            "No nodes match",
            Some("Turn kinds or states back on in Filter."),
            None,
        )
    } else {
        canvas(
            app,
            cx,
            Canvas {
                key: "graph-exploration-view",
                label: "Exploration graph",
                layout: &layout,
                groups: &EXPLORATION_GROUPS,
                selected: g.selected_exploration_id.as_deref(),
                model: &g.exploration_zoom,
                get: |app: &mut App| &mut app.graph.exploration_zoom,
                select: |app: &mut App, id| app.graph.selected_exploration_id = Some(id),
                view: viewport_size(app, cx, size),
            },
        )
    };

    let selected = g
        .selected_exploration_id
        .as_deref()
        .and_then(|id| g.exploration.nodes.iter().find(|n| n.id == id));
    let mut body = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "graph-exp-inspector-scroll",
        ui::Surface::Island,
    );
    if let Some(node) = selected {
        let group = EXPLORATION_GROUPS[exploration_group(node.kind)];
        body = body.child(
            col()
                .key("graph-exp-inspector-head")
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .gap(space::SM)
                .child(
                    row()
                        .w_full()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(marker(t, &group))
                        .child(
                            role::title(t, node.title.clone())
                                .role(Role::Heading)
                                .tooltip(node.title.clone())
                                .min_w(0.0),
                        ),
                )
                .child(
                    row()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(role::label(t, group.name))
                        .child(ui::tag(
                            cx,
                            exploration_status_label(node.status),
                            Tone::Neutral,
                        )),
                ),
        );
        body = body.child(ui::divider(t)).child(region(
            cx,
            "graph-exp-facts",
            "Details",
            vec![
                fact(t, "Node ID", node.id.clone()),
                fact(
                    t,
                    "Asset",
                    node.asset_anchor
                        .clone()
                        .unwrap_or_else(|| "None".to_string()),
                ),
            ],
        ));
    } else {
        body = body.child(col().w_full().pad_xy(tk.inset, tk.block).child(
            role::body(t, "Choose a node on the canvas or in the list.").color(t.colors.text_muted),
        ));
        body = body.child(ui::divider(t)).child(
            row()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .child(role::label(t, node_list_label(visible.len(), "node"))),
        );
        for n in visible.iter().take(NODE_LIST_MAX) {
            let id = n.id.clone();
            body = body.child(
                list_row(t, false)
                    .key(format!("graph-exp-list-{}", n.id))
                    .on_press(move |app: &mut App| {
                        app.graph.selected_exploration_id = Some(id.clone());
                    })
                    .child(marker(t, &EXPLORATION_GROUPS[exploration_group(n.kind)]))
                    .child(
                        role::data(t, n.title.clone())
                            .tooltip(n.title.clone())
                            .min_w(0.0),
                    ),
            );
        }
    }

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(toolbar)
        .child(ui::divider(t))
        .child(canvas_split(app, cx, size, canvas_area, body))
}

fn hypotheses_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;

    let stmt_field = ui::field(
        cx,
        "graph-hyp-statement",
        "Hypothesis",
        g.hyp_statement.clone(),
    )
    .placeholder("Invoice download lacks a tenant check")
    .on_change(|app: &mut App, _, v| app.graph.hyp_statement = v)
    .on_submit(|app: &mut App, _| add_hypothesis(app))
    .build(cx);
    let dir_field = ui::field(
        cx,
        "graph-hyp-direction",
        "Direction",
        g.hyp_direction.clone(),
    )
    .placeholder("IDOR, authorization")
    .on_change(|app: &mut App, _, v| app.graph.hyp_direction = v)
    .on_submit(|app: &mut App, _| add_hypothesis(app))
    .build(cx);
    let add_btn = ui::button(cx, "graph-hyp-add", "Add", Kind::Primary)
        .icon(Builtin::Plus)
        .disabled(g.hyp_statement.trim().is_empty())
        .on_press(|app: &mut App, _| add_hypothesis(app))
        .build(cx);
    let form = row()
        .key("graph-hyp-form")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(space::SM)
        .align(Align::Center)
        .child(stmt_field.min_w(0.0).grow(2.0))
        .child(dir_field.min_w(0.0).grow(1.0))
        .child(add_btn);

    let list = if let Some(stand_in) = graph_placeholder(app, cx, "hyp") {
        stand_in
    } else if g.hypotheses.is_empty() {
        ui::empty_state(
            cx,
            "graph-hyp-empty",
            "No hypotheses yet",
            Some(
                "Write what you suspect above. Closing one asks for a reason; reopening asks for new evidence.",
            ),
            None,
        )
    } else {
        let ink = grid::Ink::of(t);
        let (status_w, dir_w) = (96.0, 168.0);
        let wide = size == Size::Wide;
        let note_w = if wide { 280.0 } else { 0.0 };
        let text_w = (width - status_w - dir_w - note_w).max(200.0);
        let mut heads = vec![
            ("Status", status_w),
            ("Hypothesis", text_w),
            ("Direction", dir_w),
        ];
        if wide {
            heads.push(("Latest note", note_w));
        }
        let mut head = row()
            .role(Role::Row)
            .w_full()
            .h(ink.row_h)
            .shrink(0.0)
            .align(Align::Center);
        for (d, (label, w)) in heads.iter().enumerate() {
            head = head.child(grid::header_cell(&ink, d, *w, label, false));
        }
        let head = head.child(
            el().absolute()
                .left(0.0)
                .right(0.0)
                .bottom(0.0)
                .h(1.0)
                .fill(ink.line),
        );
        let mut rows = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
            cx,
            "graph-hyp-list",
            ui::Surface::Island,
        );
        for h in &g.hypotheses {
            let open = h.status.eq_ignore_ascii_case("open");
            let mut cells = vec![
                ui::tag(
                    cx,
                    if open { "Open" } else { "Closed" },
                    if open { Tone::Accent } else { Tone::Neutral },
                ),
                role::label(t, h.hypothesis.clone())
                    .color(t.colors.text_strong)
                    .tooltip(h.hypothesis.clone())
                    .w(0.0)
                    .grow(1.0),
                grid::data(&ink, h.direction.clone(), ink.body).tooltip(h.direction.clone()),
            ];
            if wide {
                let note = hypothesis_note(h);
                cells.push(role::label(t, note.clone()).tooltip(note).w(0.0).grow(1.0));
            }
            let cells = cells
                .into_iter()
                .zip(&heads)
                .enumerate()
                .map(|(d, (inner, (_, w)))| grid::cell(&ink, d, *w, Some(inner)));
            let id = h.id.clone();
            let chosen = g.selected_hypothesis.as_deref() == Some(h.id.as_str());
            rows = rows.child(
                grid::row_of(&ink, chosen, None, 0.0, cells)
                    .key(format!("graph-hyp-row-{}", h.id))
                    .cursor(Cursor::Pointer)
                    .on_press(move |app: &mut App| {
                        app.graph.selected_hypothesis = Some(id.clone());
                        app.graph.hyp_transition_note.clear();
                    }),
            );
        }
        let table = col()
            .key("graph-hyp-table")
            .role(Role::Grid)
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(head)
            .child(rows);
        match g
            .selected_hypothesis
            .as_deref()
            .and_then(|id| g.hypotheses.iter().find(|h| h.id == id))
        {
            Some(h) => col().w_full().grow(1.0).h(0.0).child(
                // Below the toolbar sits the one-row hypothesis form and its hairline.
                ui::split(
                    "graph-hyp-split",
                    "Resize the hypotheses and the chosen one",
                    &g.hyp_split,
                    (
                        app.pane_width(cx, Pane::Graph),
                        (app.below_toolbar(cx, Pane::Graph) - tk.control_h - 2.0 * tk.block - 1.0)
                            .max(0.0),
                    ),
                )
                .axis(ui::Axis::Vertical)
                .bounds(0.2, 0.85)
                .build(cx, table, hypothesis_detail(cx, h), |s| {
                    &mut s.graph.hyp_split
                }),
            ),
            None => table,
        }
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(form)
        .child(ui::divider(t))
        .child(list)
}

/// The latest word on a hypothesis: why it closed, why it reopened, or its new evidence.
fn hypothesis_note(h: &HypothesisRecord) -> String {
    if !h.status.eq_ignore_ascii_case("open") {
        format!("Closed: {}", h.close_reason)
    } else if !h.reopen_reason.is_empty() {
        format!("Reopened: {}", h.reopen_reason)
    } else if !h.new_evidence.is_empty() {
        format!("Evidence: {}", h.new_evidence)
    } else {
        "Under investigation".to_string()
    }
}

fn hypothesis_detail(cx: &Cx, h: &HypothesisRecord) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let open = h.status.eq_ignore_ascii_case("open");
    let hid = h.id.clone();
    let note = ui::field(
        cx,
        "graph-hyp-note",
        if open { "Close reason" } else { "New evidence" },
        String::new(),
    )
    .placeholder(if open {
        "Why it does not hold, e.g. 403 across tenants"
    } else {
        "What changed, e.g. a new response signal"
    })
    .on_change(|app: &mut App, _, v| app.graph.hyp_transition_note = v)
    .build(cx);
    let toggle = ui::button(
        cx,
        "graph-hyp-toggle",
        if open { "Close" } else { "Reopen" },
        Kind::Quiet,
    )
    .on_press(move |app: &mut App, _| toggle_hypothesis(app, hid.clone()))
    .build(cx);
    col()
        .key("graph-hyp-detail")
        .w_full()
        .h_full()
        .fade_scroll_y(cx, "graph-hyp-detail-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(
            role::body_strong(t, h.hypothesis.clone())
                .tooltip(h.hypothesis.clone())
                .min_w(0.0),
        )
        .child(role::label(t, hypothesis_note(h)).max_lines(2))
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(note.min_w(0.0).grow(1.0))
                .child(toggle),
        )
}

fn ingest_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;

    let kind_idx = IngestKind::ALL
        .iter()
        .position(|&k| k == g.ingest_kind)
        .unwrap_or(0);
    let kind_select = ui::select("graph-ingest-kind", "Format")
        .options(IngestKind::ALL.map(IngestKind::label))
        .selected(Some(kind_idx))
        .open(g.open_menu == Some(OpenMenu::IngestKind))
        .on_open(|app: &mut App, open| {
            app.graph.open_menu = open.then_some(OpenMenu::IngestKind);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&k) = IngestKind::ALL.get(i) {
                app.graph.ingest_kind = k;
            }
        })
        .build(cx);
    let field_w = (width * 0.4).clamp(220.0, 360.0);
    let mut import_rows = vec![form::row(
        cx,
        "graph-ingest-kind-row",
        size,
        "Format",
        "An API schema adds endpoints; scanner output adds assets, findings and coverage.",
        kind_select,
    )];
    if g.ingest_kind == IngestKind::ApiSchema {
        import_rows.push(form::row(
            cx,
            "graph-ingest-base-row",
            size,
            "Base URL",
            "Used when the schema names no server.",
            ui::field(
                cx,
                "graph-ingest-base-url",
                "Base URL",
                g.ingest_base_url.clone(),
            )
            .placeholder("http://127.0.0.1:3000")
            .on_change(|app: &mut App, _, v| app.graph.ingest_base_url = v)
            .build(cx)
            .w(field_w),
        ));
    }
    import_rows.push(form::stacked(
        cx,
        "graph-ingest-payload-row",
        "Payload",
        "Paste the schema or the tool's output as it wrote it.",
        ui::text_area(
            "graph-ingest-payload",
            "Payload",
            g.ingest_payload.clone(),
        )
        .placeholder("OpenAPI, Swagger or GraphQL JSON; Nmap, Nuclei, httpx, ffuf, SARIF, Trivy, capa or FLOSS output")
        .mono()
        .min_height(160.0)
        .on_change(|app: &mut App, _, v| app.graph.ingest_payload = v)
        .build(cx),
    ));
    import_rows.push(
        row()
            .key("graph-ingest-actions")
            .w_full()
            .pad_xy(0.0, tk.block)
            .gap(space::SM)
            .align(Align::Center)
            .child(
                ui::button(cx, "graph-ingest-sample", "Load sample", Kind::Ghost)
                    .on_press(|app: &mut App, _| {
                        let sample = app.graph.ingest_kind.sample_payload();
                        app.graph.ingest_payload = sample.to_string();
                    })
                    .build(cx),
            )
            .child(el().grow(1.0))
            .child(
                ui::button(
                    cx,
                    "graph-ingest-run",
                    if g.ingest_busy {
                        "Importing…"
                    } else {
                        "Import"
                    },
                    Kind::Primary,
                )
                .disabled(g.ingest_busy || g.ingest_payload.trim().is_empty())
                .on_press(|app: &mut App, _| run_ingest(app))
                .build(cx),
            ),
    );
    let import = form::section(
        cx,
        "graph-ingest-import",
        "Import",
        Some("Deterministic: the same input always adds the same nodes."),
        import_rows,
    );

    let enrich = form::section(
        cx,
        "graph-ingest-enrich",
        "Enrich a host",
        Some("Resolves DNS and reads the host's headers, inside the scope policy."),
        [form::row(
            cx,
            "graph-enrich-row",
            size,
            "Target URL",
            "",
            row()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::field(
                        cx,
                        "graph-enrich-target",
                        "Target URL",
                        g.enrich_target.clone(),
                    )
                    .placeholder("http://127.0.0.1:3000")
                    .on_change(|app: &mut App, _, v| app.graph.enrich_target = v)
                    .on_submit(|app: &mut App, _| enrich_host(app))
                    .build(cx)
                    .w(field_w),
                )
                .child(
                    ui::button(
                        cx,
                        "graph-enrich-btn",
                        if g.enrich_busy {
                            "Enriching…"
                        } else {
                            "Enrich"
                        },
                        Kind::Quiet,
                    )
                    .disabled(g.enrich_busy || g.enrich_target.trim().is_empty())
                    .on_press(|app: &mut App, _| enrich_host(app))
                    .build(cx),
                ),
        )],
    );

    let mut parts = vec![import];
    if let Some(rep) = &g.last_ingest_report {
        parts.push(form::section(
            cx,
            "graph-ingest-report",
            "Last import",
            None,
            [col()
                .w_full()
                .pad_xy(0.0, tk.block)
                .gap(space::XS)
                .child(fact(t, "Format", rep.format.clone()))
                .child(fact(t, "Assets", format!("+{}", rep.assets_added)))
                .child(fact(
                    t,
                    "Findings",
                    format!(
                        "+{} ({} deduplicated)",
                        rep.findings_added, rep.findings_deduplicated
                    ),
                ))
                .child(fact(t, "Coverage", format!("+{}", rep.coverage_added)))],
        ));
    }
    if !g.imported_endpoints.is_empty() {
        let mut rows = Vec::new();
        for (idx, ep) in g.imported_endpoints.iter().enumerate() {
            let msg = endpoint_message(&ep.method, &ep.url, &ep.sample_body);
            let mut line = row()
                .key(format!("graph-imported-ep-{idx}"))
                .w_full()
                .h(tk.row_h)
                .gap(space::SM)
                .align(Align::Center)
                .child(role::method(t, &ep.method).w(56.0).shrink(0.0))
                .child(
                    role::data(t, ep.url.clone())
                        .tooltip(ep.url.clone())
                        .min_w(0.0)
                        .grow(1.0),
                );
            if let Some(msg) = msg {
                let (send, menu) = (msg.clone(), msg);
                line = line
                    .on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                        open_menu(app, menu.clone(), ev);
                    })
                    .child(
                        ui::button(
                            cx,
                            &format!("graph-ep-repeater-{idx}"),
                            "Send to Repeater",
                            Kind::Ghost,
                        )
                        .on_press(move |app: &mut App, act| send_to_repeater(app, act, &send))
                        .build(cx),
                    );
            }
            rows.push(line);
        }
        parts.push(form::section(
            cx,
            "graph-ingest-endpoints",
            "Imported endpoints",
            Some("Right-click an endpoint for the message menu."),
            rows,
        ));
    }
    parts.push(enrich);

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "graph-ingest-scroll", ui::Surface::Island)
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, space::XL)
                .child(form::sections("graph-ingest-form", parts)),
        )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use penta_agent::{ScanFormat, ingest_scan_output};
    use penta_core::{AssetKind, AssetNode, WorkspaceStore};
    use penta_proxy::import_api_schema;
    use serde_json::json;

    use super::*;

    #[test]
    fn node_list_label_says_how_many_of_the_total_the_list_shows() {
        assert_eq!(node_list_label(1, "asset"), "1 asset");
        assert_eq!(
            node_list_label(NODE_LIST_MAX, "node"),
            format!("{NODE_LIST_MAX} nodes")
        );
        assert_eq!(
            node_list_label(NODE_LIST_MAX + 180, "asset"),
            format!("{NODE_LIST_MAX} of {} assets", NODE_LIST_MAX + 180)
        );
    }

    #[test]
    fn dsl_asset_filtering_matches_and_rejects_invalid_syntax() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store
            .upsert_asset(
                &AssetNode {
                    id: "origin:lab.local".into(),
                    kind: AssetKind::Origin,
                    label: "http://lab.local".into(),
                    metadata: json!({"host": "lab.local", "status_code": 200, "tech": ["rust"]}),
                },
                1000,
            )
            .unwrap();
        store
            .upsert_asset(
                &AssetNode {
                    id: "ep:post-orders".into(),
                    kind: AssetKind::Endpoint,
                    label: "POST /api/orders".into(),
                    metadata: json!({"host": "api.prod.local", "method": "POST", "status_code": 201}),
                },
                1001,
            )
            .unwrap();
        store
            .add_asset_edge("origin:lab.local", "ep:post-orders", "exposes")
            .unwrap();

        let snap = store.load_asset_graph().unwrap().export_snapshot();
        let hits = filter_asset_snapshot_dsl(&snap, "domain=lab AND status_code>=200").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "origin:lab.local");

        let post_hits = filter_asset_snapshot_dsl(&snap, "method=POST").unwrap();
        assert_eq!(post_hits.len(), 1);
        assert_eq!(post_hits[0].id, "ep:post-orders");

        // Invalid DSL returns an error
        assert!(filter_asset_snapshot_dsl(&snap, "status_code >= not_a_number").is_err());

        // Layout produces distinct positions for connected layers
        let layout = build_asset_node_graph(&snap.nodes, &snap.edges);
        assert_eq!(layout.nodes.len(), 2);
        assert_eq!(layout.edges.len(), 1);
        assert_ne!(layout.nodes[0].x, layout.nodes[1].x);
    }

    fn asset(id: &str, kind: AssetKind) -> AssetNode {
        AssetNode {
            id: id.into(),
            kind,
            label: id.into(),
            metadata: json!({}),
        }
    }

    fn edge(source: &str, target: &str, relation: &str) -> GraphEdgeView {
        GraphEdgeView {
            id: format!("{source}->{target}:{relation}"),
            source: source.into(),
            target: target.into(),
            relation: relation.into(),
        }
    }

    fn column_of(layout: &model::VisualGraphLayout, id: &str) -> f32 {
        layout.nodes.iter().find(|n| n.id == id).unwrap().x
    }

    #[test]
    fn layout_draws_one_wire_per_pair_and_keeps_cycles_left_to_right() {
        let nodes = [
            asset("origin", AssetKind::Origin),
            asset("a", AssetKind::Endpoint),
            asset("b", AssetKind::Endpoint),
            asset("c", AssetKind::Endpoint),
            asset("lone", AssetKind::Technology),
        ];
        let edges = [
            edge("origin", "a", "exposes"),
            edge("origin", "a", "links"),
            edge("origin", "b", "exposes"),
            edge("b", "c", "calls"),
            edge("c", "b", "calls"),
            edge("a", "a", "self"),
            edge("origin", "hidden", "exposes"),
        ];
        let layout = build_asset_node_graph(&nodes, &edges);
        assert_eq!(layout.nodes.len(), 5);
        // origin->a twice is one wire; the self-loop and the edge to a missing node are none.
        assert_eq!(layout.edges.len(), 4);
        // b is one step from the root like a, though it sits on the b <-> c cycle.
        assert_eq!(column_of(&layout, "a"), column_of(&layout, "b"));
        assert!(column_of(&layout, "origin") < column_of(&layout, "b"));
        assert!(column_of(&layout, "b") < column_of(&layout, "c"));
        // The isolated node is drawn, with no edge to or from it.
        assert!(layout.nodes.iter().any(|n| n.id == "lone"));
        assert!(
            !layout
                .edges
                .iter()
                .any(|e| e.source == "lone" || e.target == "lone")
        );
    }

    #[test]
    fn layout_of_a_cycle_with_no_root_uses_default_columns() {
        let nodes = [
            asset("a", AssetKind::Origin),
            asset("b", AssetKind::Endpoint),
        ];
        let edges = [edge("a", "b", "x"), edge("b", "a", "y")];
        let layout = build_asset_node_graph(&nodes, &edges);
        assert_eq!(layout.edges.len(), 2);
        assert!(column_of(&layout, "a") < column_of(&layout, "b"));
    }

    #[test]
    fn hypothesis_validation_requires_close_reason_when_closing() {
        let store = WorkspaceStore::open_in_memory().unwrap();

        // Closing without close_reason must fail
        let missing_reason = validate_hypothesis(
            "hyp-1".into(),
            "Invoice endpoint missing tenant check".into(),
            "IDOR".into(),
            "closed".into(),
            "   ".into(),
            String::new(),
            String::new(),
        );
        assert!(missing_reason.is_err());

        // Opening works and persists
        let open_rec = validate_hypothesis(
            "hyp-1".into(),
            "Invoice endpoint missing tenant check".into(),
            "IDOR".into(),
            "open".into(),
            String::new(),
            String::new(),
            String::new(),
        )
        .unwrap();
        store.upsert_hypothesis(&open_rec).unwrap();

        // Closing with non-empty close_reason succeeds and persists
        let closed_rec = validate_hypothesis(
            "hyp-1".into(),
            open_rec.hypothesis,
            open_rec.direction,
            "closed".into(),
            "Verified 403 returned across tenants".into(),
            String::new(),
            String::new(),
        )
        .unwrap();
        store.upsert_hypothesis(&closed_rec).unwrap();

        let saved = store.list_hypotheses().unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].status, "closed");
        assert_eq!(
            saved[0].close_reason,
            "Verified 403 returned across tenants"
        );
    }

    #[test]
    fn api_schema_and_scan_output_ingestion_populate_store() {
        let store = WorkspaceStore::open_in_memory().unwrap();

        // OpenAPI import
        let api_res = import_api_schema(
            IngestKind::ApiSchema.sample_payload(),
            "http://127.0.0.1:3000",
            Some(&store),
        )
        .unwrap();
        assert_eq!(api_res.endpoints.len(), 1);
        assert!(api_res.nodes_added >= 1);

        // Nmap XML ingest
        let nmap = ingest_scan_output(
            ScanFormat::NmapXml,
            IngestKind::NmapXml.sample_payload(),
            &store,
        )
        .unwrap();
        assert!(nmap.assets_added >= 1);

        // Nuclei JSONL ingest
        let nuclei = ingest_scan_output(
            ScanFormat::NucleiJsonl,
            IngestKind::NucleiJsonl.sample_payload(),
            &store,
        )
        .unwrap();
        assert!(nuclei.findings_added >= 1 || nuclei.assets_added >= 1);

        let snap = store.load_asset_graph().unwrap().export_snapshot();
        assert!(!snap.nodes.is_empty());
    }
}
