//! Attack Graph (Dual Graph) pane: interactive Asset Graph & Exploration Graph powered by
//! `weft::kit::NodeGraph` + `ZoomPan`, Asset DSL search, scope-gated Host Enrichment,
//! planner Hypotheses with enforced close reasons, and deterministic OpenAPI / GraphQL / Scanner
//! ingestion (`nmap_xml`, `nuclei_jsonl`, `httpx_json`, `ffuf_json`, `sarif`, `trivy_json`,
//! `capa_json`, `floss_json`).
//!
//! Interactive dual graph (asset graph + exploration graph), hypotheses, and scan ingestion.

mod host;
mod model;

use std::collections::HashSet;

use penta_agent::ScanIngestionReport;
use penta_core::{
    AssetNode, ExplorationNode, GraphEdgeView, GraphSnapshot, HypothesisRecord, SearchableAsset,
};
use penta_proxy::ImportedApiEndpoint;
use weft::kit::{Banner, MenuOption, NodeGraph, Textarea, Tone, ZoomPan, ZoomPanModel};
use weft::{Act, Align, Builtin, Cx, El, col, el, row, wrap_row};

use crate::App;
use crate::host::now_ms;
use crate::panes::{Pane, repeater};
use crate::ui::{self, Item, Kind, Size, Tokens, color, space, text as role, text_w};

use model::{
    GraphTab, IngestKind, asset_kind_label, asset_kind_tone, build_asset_node_graph,
    build_exploration_node_graph, build_http_request_for_endpoint, exploration_kind_label,
    exploration_node_tone, exploration_status_label, extract_asset_repeater_seed,
    filter_asset_snapshot_dsl, validate_hypothesis,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenMenu {
    Tab,
    IngestKind,
}

pub struct State {
    tab: GraphTab,
    open_menu: Option<OpenMenu>,
    asset: GraphSnapshot<AssetNode>,
    exploration: GraphSnapshot<ExplorationNode>,
    hypotheses: Vec<HypothesisRecord>,
    selected_asset_id: Option<String>,
    selected_exploration_id: Option<String>,
    asset_zoom: ZoomPanModel,
    exploration_zoom: ZoomPanModel,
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
}

impl Default for State {
    fn default() -> Self {
        Self {
            tab: GraphTab::AssetGraph,
            open_menu: None,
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
            asset_zoom: ZoomPanModel::new(),
            exploration_zoom: ZoomPanModel::new(),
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
        }
    }
}

impl State {
    fn next_id(&mut self, prefix: &str) -> String {
        self.next_seq = self.next_seq.saturating_add(1);
        format!("{prefix}-{}-{}", now_ms(), self.next_seq)
    }

    fn visible_asset_nodes(&self) -> Vec<AssetNode> {
        let Some(matches) = &self.dsl_matches else {
            return self.asset.nodes.clone();
        };
        let allowed: HashSet<&str> = matches.iter().map(|m| m.id.as_str()).collect();
        self.asset
            .nodes
            .iter()
            .filter(|n| allowed.contains(n.id.as_str()))
            .cloned()
            .collect()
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
            Err(e) => app.toast(Tone::Danger, format!("Attack graph failed to load: {e}")),
        }
    });
}

// ---- Actions -----------------------------------------------------------------------------

fn run_dsl_filter(app: &mut App) {
    let q = app.graph.dsl_query.trim().to_string();
    if q.is_empty() {
        app.graph.dsl_matches = None;
        app.graph.dsl_error = None;
        return;
    }
    match filter_asset_snapshot_dsl(&app.graph.asset, &q) {
        Ok(res) => {
            app.graph.dsl_error = None;
            let count = res.len();
            app.graph.dsl_matches = Some(res);
            app.toast(
                Tone::Neutral,
                format!("DSL filter matched {count} asset(s)."),
            );
        }
        Err(err) => {
            app.graph.dsl_error = Some(err.clone());
            app.toast(Tone::Danger, format!("DSL parse error: {err}"));
        }
    }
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
                    "no DNS IPs".to_string()
                } else {
                    res.resolved_ips.join(", ")
                };
                let missing = if res.missing_security_headers.is_empty() {
                    String::new()
                } else {
                    format!(" · missing: {}", res.missing_security_headers.join(", "))
                };
                app.toast(
                    Tone::Success,
                    format!(
                        "Enriched {} ({ips}), HTTP {}, +{} nodes{missing}",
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
                app.graph.hypotheses.insert(0, saved);
                app.graph.hyp_statement.clear();
                app.graph.hyp_direction.clear();
                app.toast(Tone::Success, "Added planner hypothesis.");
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
                    format!("{err}. Enter a close reason in the evidence note box first."),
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

fn send_endpoint_to_repeater(app: &mut App, act: &mut Act, method: &str, url: &str, body: &str) {
    let Some((full_url, req_text, req_body)) = build_http_request_for_endpoint(method, url, body)
    else {
        app.toast(Tone::Warning, "Endpoint does not have a valid HTTP(S) URL.");
        return;
    };
    repeater::load_request(app, act, &full_url, req_text, req_body);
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

/// How the schema format is written: "openapi" reads as OpenAPI.
fn schema_kind_name(kind: &str) -> String {
    match kind.to_ascii_lowercase().as_str() {
        "openapi" => "OpenAPI".to_string(),
        "swagger" => "Swagger".to_string(),
        "graphql" => "GraphQL".to_string(),
        _ => kind.to_ascii_uppercase(),
    }
}

/// The how-to line beside a canvas's counts; it gives way to them when space runs out.
fn canvas_hint(t: &weft::Theme, words: &str) -> El<App> {
    role::caption(t, words)
        .max_lines(1)
        .tooltip(words.to_string())
        .min_w(0.0)
        .shrink(1.0)
}

fn button_w(t: &weft::Theme, label: &str) -> f32 {
    let tk = Tokens::of(t);
    text_w(tk.text.label.size, label) + 2.0 * space::MD + space::XS
}

fn segmented_w(t: &weft::Theme, labels: &[&str], size: Size) -> f32 {
    if size == Size::Compact {
        return 144.0;
    }
    let tk = Tokens::of(t);
    labels
        .iter()
        .map(|l| text_w(tk.text.label.size, l) + 2.0 * space::MD + space::XXS)
        .sum::<f32>()
        + space::SM
}

// ---- View --------------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Graph);
    let size = Size::of(width);
    let g = &app.graph;

    let tab_labels = GraphTab::ALL.map(GraphTab::label);
    let tab_idx = GraphTab::ALL.iter().position(|&x| x == g.tab).unwrap_or(0);
    let tab_seg = ui::segmented("graph-tabs", "Attack graph view", tab_labels)
        .selected(Some(tab_idx))
        .on_select(|app: &mut App, _, i| {
            app.graph.open_menu = None;
            if let Some(&tab) = GraphTab::ALL.get(i) {
                app.graph.tab = tab;
            }
        })
        .fold(
            size,
            g.open_menu == Some(OpenMenu::Tab),
            |app: &mut App, open| {
                app.graph.open_menu = open.then_some(OpenMenu::Tab);
            },
        )
        .build(cx);

    let refresh_btn = ui::button(cx, "graph-refresh", "Refresh", Kind::Quiet)
        .icon(Builtin::Refresh)
        .disabled(g.loading)
        .on_press(|app: &mut App, _| refresh(app))
        .build(cx);

    let toolbar = ui::toolbar("graph-toolbar", width)
        .start(Item::new(tab_seg, segmented_w(t, &tab_labels, size)))
        .end(
            Item::new(refresh_btn, button_w(t, "Refresh") + tk.icon + space::XS).fold(
                1,
                MenuOption::new("Refresh").on_press(|app: &mut App, _| refresh(app)),
            ),
        )
        .build(app, cx);

    let body = match g.tab {
        GraphTab::AssetGraph => asset_graph_view(app, cx, size, width),
        GraphTab::ExplorationGraph => exploration_graph_view(app, cx, size),
        GraphTab::Hypotheses => hypotheses_view(app, cx, size),
        GraphTab::Ingest => ingest_view(app, cx, size),
    };

    col()
        .key("graph-pane")
        .w_full()
        .h_full()
        .child(toolbar)
        .child(ui::divider(t))
        .child(body)
}

fn asset_graph_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;

    // Secondary control row: DSL search + Host Enrichment
    let dsl_field = ui::field(
        cx,
        "graph-dsl-query",
        "Asset DSL search",
        g.dsl_query.clone(),
    )
    .placeholder("Asset DSL: domain=lab AND status_code>=200")
    .on_change(|app: &mut App, _, v| app.graph.dsl_query = v)
    .on_submit(|app: &mut App, _| run_dsl_filter(app))
    .build(cx);
    let dsl_btn = ui::button(cx, "graph-dsl-apply", "Filter DSL", Kind::Quiet)
        .on_press(|app: &mut App, _| run_dsl_filter(app))
        .build(cx);
    let dsl_clear = (g.dsl_matches.is_some() || g.dsl_error.is_some()).then(|| {
        ui::button(cx, "graph-dsl-clear", "Clear", Kind::Ghost)
            .on_press(|app: &mut App, _| {
                app.graph.dsl_query.clear();
                app.graph.dsl_matches = None;
                app.graph.dsl_error = None;
            })
            .build(cx)
    });

    let enrich_field = ui::field(
        cx,
        "graph-enrich-target",
        "Target URL to enrich",
        g.enrich_target.clone(),
    )
    .placeholder("http://127.0.0.1:3000")
    .on_change(|app: &mut App, _, v| app.graph.enrich_target = v)
    .on_submit(|app: &mut App, _| enrich_host(app))
    .build(cx);
    let enrich_btn = ui::button(
        cx,
        "graph-enrich-btn",
        if g.enrich_busy {
            "Enriching…"
        } else {
            "Enrich"
        },
        Kind::Primary,
    )
    .disabled(g.enrich_busy || g.enrich_target.trim().is_empty())
    .on_press(|app: &mut App, _| enrich_host(app))
    .build(cx);

    let controls_bar = if size == Size::Compact {
        col()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::SM)
            .gap(space::SM)
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(dsl_field.min_w(0.0).grow(1.0))
                    .child(dsl_btn)
                    .children(dsl_clear),
            )
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(enrich_field.min_w(0.0).grow(1.0))
                    .child(enrich_btn),
            )
    } else {
        row()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::SM)
            .gap(tk.inset)
            .align(Align::Center)
            .child(
                row()
                    .min_w(0.0)
                    .grow(1.0)
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(dsl_field.min_w(0.0).grow(1.0))
                    .child(dsl_btn)
                    .children(dsl_clear),
            )
            .child(
                row()
                    .shrink(0.0)
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(enrich_field.w(210.0).shrink(0.0))
                    .child(enrich_btn),
            )
    };

    let visible_nodes = g.visible_asset_nodes();
    let canvas_area = if !g.loaded {
        ui::empty_state(
            cx,
            "graph-asset-loading",
            "Loading asset graph…",
            None,
            None,
        )
    } else if visible_nodes.is_empty() {
        ui::empty_state(
            cx,
            "graph-asset-empty",
            if g.asset.nodes.is_empty() {
                "Asset Graph is empty"
            } else {
                "No assets match DSL filter"
            },
            Some(if g.asset.nodes.is_empty() {
                "Enrich a scoped host above, capture proxy traffic, or ingest an OpenAPI/scanner output to populate the Asset Graph."
            } else {
                "Clear or broaden the DSL search expression."
            }),
            None,
        )
    } else {
        let layout = build_asset_node_graph(&visible_nodes, &g.asset.edges);
        let node_count = drawn_count(layout.nodes.len(), visible_nodes.len(), "node");
        let edge_count = drawn_count(layout.edges.len(), layout.edges.len(), "edge");
        let graph_el = NodeGraph::new("graph-asset-canvas", layout.nodes, layout.edges)
            .selected(g.selected_asset_id.clone())
            .size(layout.width, layout.height)
            .on_select(|app: &mut App, _, id| {
                app.graph.selected_asset_id = Some(id);
            })
            .build(cx);

        let viewport_h = if size == Size::Compact { 260.0 } else { 420.0 };
        let zoom_el = ZoomPan::new(
            "graph-asset-zoom",
            "Asset Graph viewport",
            &g.asset_zoom,
            |app: &mut App| &mut app.graph.asset_zoom,
            graph_el,
        )
        .height(viewport_h)
        .build(cx);

        let mut canvas_col = col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .scroll_y()
            .pad(tk.inset)
            .gap(space::MD)
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::tag(cx, node_count, Tone::Accent))
                    .child(ui::tag(cx, edge_count, Tone::Neutral))
                    .child(el().grow(1.0))
                    .child(canvas_hint(
                        t,
                        "Drag to pan · Cmd+scroll to zoom · Click a node to inspect",
                    )),
            )
            .children(g.dsl_error.as_ref().map(|err| {
                Banner::callout("graph-dsl-error", Tone::Danger, format!("DSL error: {err}"))
                    .build(cx)
            }))
            .child(zoom_el);

        if let Some(matches) = &g.dsl_matches {
            let mut tbl = col().w_full().gap(space::XS);
            tbl = tbl.child(role::body_strong(
                t,
                format!("DSL Matches ({})", matches.len()),
            ));
            for m in matches.iter().take(50) {
                let id = m.id.clone();
                tbl = tbl.child(
                    row()
                        .key(format!("graph-dsl-row-{}", m.id))
                        .w_full()
                        .pad_xy(0.0, space::XS)
                        .gap(space::SM)
                        .align(Align::Center)
                        .hover_fill(color::hover(t))
                        .on_press(move |app: &mut App| {
                            app.graph.selected_asset_id = Some(id.clone());
                        })
                        .child(ui::tag(cx, m.kind.clone(), Tone::Accent))
                        .child(
                            role::data(t, m.label.clone())
                                .tooltip(m.label.clone())
                                .min_w(0.0)
                                .grow(1.0),
                        )
                        .child(
                            role::data_muted(
                                t,
                                if !m.domain.is_empty() {
                                    m.domain.clone()
                                } else {
                                    m.ip.clone()
                                },
                            )
                            .shrink(0.0),
                        ),
                );
            }
            canvas_col = canvas_col.child(tbl);
        }
        canvas_col
    };

    let inspector = asset_inspector_sidebar(app, cx, &visible_nodes);
    let side_w = match size {
        Size::Compact => width,
        Size::Regular => 290.0,
        Size::Wide => 340.0,
    };

    let split = if size == Size::Compact {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w_full().grow(1.0).h(0.0).child(canvas_area))
            .child(ui::divider(t))
            .child(col().w_full().grow(1.0).h(0.0).child(inspector))
    } else {
        row()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w(0.0).grow(1.0).h_full().child(canvas_area))
            .child(ui::vdivider(t))
            .child(col().w(side_w).shrink(0.0).h_full().child(inspector))
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(controls_bar)
        .child(ui::divider(t))
        .child(split)
}

fn asset_inspector_sidebar(app: &App, cx: &Cx, visible_nodes: &[AssetNode]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;
    let selected = g
        .selected_asset_id
        .as_deref()
        .and_then(|id| g.asset.nodes.iter().find(|n| n.id == id));

    let head = ui::section_header(cx, "graph-asset-inspector-head", "Inspector", []);
    let mut body = col()
        .key("graph-asset-inspector-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if let Some(node) = selected {
        let seed = extract_asset_repeater_seed(node);
        let meta_pretty =
            serde_json::to_string_pretty(&node.metadata).unwrap_or_else(|_| "{}".to_string());
        let outgoing: Vec<&GraphEdgeView> = g
            .asset
            .edges
            .iter()
            .filter(|e| e.source == node.id)
            .collect();
        let incoming: Vec<&GraphEdgeView> = g
            .asset
            .edges
            .iter()
            .filter(|e| e.target == node.id)
            .collect();

        body = body
            .child(
                col()
                    .w_full()
                    .pad(tk.inset)
                    .gap(space::SM)
                    .child(
                        row()
                            .w_full()
                            .gap(space::SM)
                            .align(Align::Center)
                            .child(ui::tag(
                                cx,
                                asset_kind_label(node.kind),
                                asset_kind_tone(node.kind),
                            ))
                            .child(el().grow(1.0))
                            .children(seed.map(|(m, u, b)| {
                                ui::button(
                                    cx,
                                    "graph-send-repeater",
                                    "Send to Repeater",
                                    Kind::Quiet,
                                )
                                .on_press(move |app: &mut App, act| {
                                    send_endpoint_to_repeater(app, act, &m, &u, &b);
                                })
                                .build(cx)
                            })),
                    )
                    .child(
                        role::body_strong(t, node.label.clone())
                            .tooltip(node.label.clone())
                            .min_w(0.0),
                    )
                    .child(
                        role::data_muted(t, node.id.clone())
                            .tooltip(node.id.clone())
                            .min_w(0.0),
                    ),
            )
            .child(
                col()
                    .w_full()
                    .pad_xy(tk.inset, tk.block)
                    .fill(color::well(t))
                    .gap(space::XS)
                    .child(role::label(t, "Metadata"))
                    .child(
                        role::data(t, meta_pretty.clone())
                            .max_lines(12)
                            .tooltip(meta_pretty)
                            .min_w(0.0),
                    ),
            );

        if !outgoing.is_empty() || !incoming.is_empty() {
            body = body.child(list_head(
                t,
                format!(
                    "Connections ({} in / {} out)",
                    incoming.len(),
                    outgoing.len()
                ),
            ));
            for e in outgoing.into_iter().take(12) {
                let target_id = e.target.clone();
                let line = format!("→ {} ({})", e.target, e.relation);
                body = body.child(
                    list_row(t, false)
                        .on_press(move |app: &mut App| {
                            app.graph.selected_asset_id = Some(target_id.clone());
                        })
                        .child(role::data(t, line.clone()).tooltip(line).min_w(0.0)),
                );
            }
            for e in incoming.into_iter().take(12) {
                let src_id = e.source.clone();
                let line = format!("← {} ({})", e.source, e.relation);
                body = body.child(
                    list_row(t, false)
                        .on_press(move |app: &mut App| {
                            app.graph.selected_asset_id = Some(src_id.clone());
                        })
                        .child(role::data_muted(t, line.clone()).tooltip(line).min_w(0.0)),
                );
            }
        }
    } else {
        body = body.child(
            col().w_full().pad(tk.inset).child(
                role::body(t, "Select a node on the canvas or from the list below to inspect its metadata and connections.")
                    .color(t.colors.text_muted),
            ),
        );
    }

    body = body.child(ui::divider(t)).child(list_head(
        t,
        format!("Asset Nodes ({})", visible_nodes.len()),
    ));
    for n in visible_nodes.iter().take(100) {
        let id = n.id.clone();
        let is_sel = g.selected_asset_id.as_deref() == Some(id.as_str());
        body = body.child(
            list_row(t, is_sel)
                .key(format!("graph-asset-list-{}", n.id))
                .on_press(move |app: &mut App| {
                    app.graph.selected_asset_id = Some(id.clone());
                })
                .child(ui::tag(
                    cx,
                    asset_kind_label(n.kind),
                    asset_kind_tone(n.kind),
                ))
                .child(
                    role::data(t, n.label.clone())
                        .tooltip(n.label.clone())
                        .min_w(0.0),
                ),
        );
    }

    col().w_full().grow(1.0).h_full().child(head).child(body)
}

/// The label over a list in an inspector, on the inset.
fn list_head(t: &weft::Theme, words: String) -> El<App> {
    row()
        .w_full()
        .pad_xy(Tokens::of(t).inset, space::SM)
        .child(role::label(t, words.clone()).tooltip(words).min_w(0.0))
}

/// A pressable row of an inspector list, edge to edge, its words on the inset.
fn list_row(t: &weft::Theme, selected: bool) -> El<App> {
    let r = row()
        .w_full()
        .shrink(0.0)
        .pad_xy(Tokens::of(t).inset, space::XS)
        .gap(space::SM)
        .align(Align::Center)
        .focusable()
        .focus_ring(t.colors.focus_ring)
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

fn exploration_graph_view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;

    let canvas_area = if !g.loaded {
        ui::empty_state(
            cx,
            "graph-exploration-loading",
            "Loading exploration graph…",
            None,
            None,
        )
    } else if g.exploration.nodes.is_empty() {
        ui::empty_state(
            cx,
            "graph-exploration-empty",
            "Exploration Graph is empty",
            Some(
                "Run an autonomous agent assessment or scan to record goals, intents, actions, outcomes, and findings.",
            ),
            None,
        )
    } else {
        let layout = build_exploration_node_graph(&g.exploration.nodes, &g.exploration.edges);
        let node_count = drawn_count(layout.nodes.len(), g.exploration.nodes.len(), "node");
        let edge_count = drawn_count(layout.edges.len(), layout.edges.len(), "edge");
        let graph_el = NodeGraph::new("graph-exploration-canvas", layout.nodes, layout.edges)
            .selected(g.selected_exploration_id.clone())
            .size(layout.width, layout.height)
            .on_select(|app: &mut App, _, id| {
                app.graph.selected_exploration_id = Some(id);
            })
            .build(cx);

        let viewport_h = if size == Size::Compact { 260.0 } else { 420.0 };
        let zoom_el = ZoomPan::new(
            "graph-exploration-zoom",
            "Exploration Graph viewport",
            &g.exploration_zoom,
            |app: &mut App| &mut app.graph.exploration_zoom,
            graph_el,
        )
        .height(viewport_h)
        .build(cx);

        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .scroll_y()
            .pad(tk.inset)
            .gap(space::MD)
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::tag(cx, node_count, Tone::Accent))
                    .child(ui::tag(cx, edge_count, Tone::Neutral))
                    .child(el().grow(1.0))
                    .child(canvas_hint(t, "Goal → Intent → Action → Outcome → Finding")),
            )
            .child(zoom_el)
    };

    let selected = g
        .selected_exploration_id
        .as_deref()
        .and_then(|id| g.exploration.nodes.iter().find(|n| n.id == id));

    let mut inspector_body = col()
        .key("graph-exp-inspector-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if let Some(node) = selected {
        let tone = exploration_node_tone(node.kind, node.status);
        inspector_body = inspector_body.child(
            col()
                .w_full()
                .pad(tk.inset)
                .gap(space::SM)
                .child(
                    wrap_row()
                        .w_full()
                        .gap(space::XS)
                        .child(ui::tag(cx, exploration_kind_label(node.kind), tone))
                        .child(ui::tag(
                            cx,
                            exploration_status_label(node.status),
                            Tone::Neutral,
                        )),
                )
                .child(
                    role::body_strong(t, node.title.clone())
                        .tooltip(node.title.clone())
                        .min_w(0.0),
                )
                .child(
                    role::data_muted(t, node.id.clone())
                        .tooltip(node.id.clone())
                        .min_w(0.0),
                )
                .children(node.asset_anchor.as_ref().map(|anchor| {
                    let line = format!("Asset anchor: {anchor}");
                    role::caption(t, line.clone()).tooltip(line).min_w(0.0)
                })),
        );
    } else {
        inspector_body = inspector_body.child(
            col().w_full().pad(tk.inset).child(
                role::body(
                    t,
                    "Select an exploration node to inspect its status and asset anchor.",
                )
                .color(t.colors.text_muted),
            ),
        );
    }

    inspector_body = inspector_body.child(ui::divider(t)).child(list_head(
        t,
        format!("Exploration Nodes ({})", g.exploration.nodes.len()),
    ));
    for n in g.exploration.nodes.iter().take(100) {
        let id = n.id.clone();
        let is_sel = g.selected_exploration_id.as_deref() == Some(id.as_str());
        let tone = exploration_node_tone(n.kind, n.status);
        inspector_body = inspector_body.child(
            list_row(t, is_sel)
                .key(format!("graph-exp-list-{}", n.id))
                .on_press(move |app: &mut App| {
                    app.graph.selected_exploration_id = Some(id.clone());
                })
                .child(ui::tag(cx, exploration_kind_label(n.kind), tone))
                .child(
                    role::data(t, n.title.clone())
                        .tooltip(n.title.clone())
                        .min_w(0.0),
                ),
        );
    }

    let inspector = col()
        .w_full()
        .grow(1.0)
        .h_full()
        .child(ui::section_header(
            cx,
            "graph-exp-inspector-head",
            "Inspector",
            [],
        ))
        .child(inspector_body);

    let side_w = match size {
        Size::Compact => 0.0,
        Size::Regular => 290.0,
        Size::Wide => 340.0,
    };

    if size == Size::Compact {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w_full().grow(1.0).h(0.0).child(canvas_area))
            .child(ui::divider(t))
            .child(col().w_full().grow(1.0).h(0.0).child(inspector))
    } else {
        row()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w(0.0).grow(1.0).h_full().child(canvas_area))
            .child(ui::vdivider(t))
            .child(col().w(side_w).shrink(0.0).h_full().child(inspector))
    }
}

fn hypotheses_view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;

    let stmt_field = ui::field(
        cx,
        "graph-hyp-statement",
        "Hypothesis statement",
        g.hyp_statement.clone(),
    )
    .placeholder("Hypothesis (e.g., Invoice download lacks tenant check)")
    .on_change(|app: &mut App, _, v| app.graph.hyp_statement = v)
    .build(cx);

    let dir_field = ui::field(
        cx,
        "graph-hyp-direction",
        "Investigation direction",
        g.hyp_direction.clone(),
    )
    .placeholder("Direction (e.g., IDOR / AuthZ)")
    .on_change(|app: &mut App, _, v| app.graph.hyp_direction = v)
    .build(cx);

    let note_field = ui::field(
        cx,
        "graph-hyp-note",
        "Close/reopen reason",
        g.hyp_transition_note.clone(),
    )
    .placeholder("Required close reason / reopen evidence…")
    .on_change(|app: &mut App, _, v| app.graph.hyp_transition_note = v)
    .build(cx);

    let add_btn = ui::button(cx, "graph-hyp-add", "Add Hypothesis", Kind::Primary)
        .disabled(g.hyp_statement.trim().is_empty())
        .on_press(|app: &mut App, _| add_hypothesis(app))
        .build(cx);

    let form = if size != Size::Wide {
        col()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::MD)
            .gap(space::SM)
            .child(stmt_field.w_full())
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(dir_field.min_w(0.0).grow(1.0))
                    .child(note_field.min_w(0.0).grow(1.0))
                    .child(add_btn),
            )
    } else {
        row()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::MD)
            .gap(space::SM)
            .align(Align::Center)
            .child(stmt_field.min_w(0.0).grow(2.0))
            .child(dir_field.min_w(0.0).grow(1.0))
            .child(note_field.min_w(0.0).grow(1.0))
            .child(add_btn)
    };

    let list = if g.hypotheses.is_empty() {
        ui::empty_state(
            cx,
            "graph-hyp-empty",
            "No planner hypotheses logged yet",
            Some(
                "Track security hypotheses with mandatory close reasons and explicit evidence before reopening.",
            ),
            None,
        )
    } else {
        let mut rows = col()
            .key("graph-hyp-list")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .scroll_y();
        for h in &g.hypotheses {
            let hid = h.id.clone();
            let open = h.status.eq_ignore_ascii_case("open");
            let reason_line = if !open {
                format!("Closed: {}", h.close_reason)
            } else if !h.reopen_reason.is_empty() {
                format!("Reopened: {}", h.reopen_reason)
            } else if !h.new_evidence.is_empty() {
                format!("Evidence: {}", h.new_evidence)
            } else {
                "Active investigation".to_string()
            };
            rows = rows
                .child(
                    row()
                        .key(format!("graph-hyp-row-{}", h.id))
                        .w_full()
                        .shrink(0.0)
                        .pad_xy(tk.inset, space::SM)
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(ui::tag(
                            cx,
                            h.status.clone(),
                            if open { Tone::Accent } else { Tone::Neutral },
                        ))
                        .child(
                            col()
                                .min_w(0.0)
                                .grow(1.0)
                                .gap(space::XXS)
                                .child(
                                    role::body_strong(t, h.hypothesis.clone())
                                        .tooltip(h.hypothesis.clone())
                                        .min_w(0.0),
                                )
                                .child(
                                    role::caption(t, format!("{} · {reason_line}", h.direction))
                                        .tooltip(format!("{} · {reason_line}", h.direction))
                                        .min_w(0.0),
                                ),
                        )
                        .child(
                            ui::button(
                                cx,
                                &format!("graph-hyp-toggle-{}", h.id),
                                if open { "Close" } else { "Reopen" },
                                Kind::Quiet,
                            )
                            .on_press(move |app: &mut App, _| toggle_hypothesis(app, hid.clone()))
                            .build(cx),
                        ),
                )
                .child(ui::divider(t));
        }
        rows
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(form)
        .child(ui::divider(t))
        .child(list)
}

fn ingest_view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;

    let kind_idx = IngestKind::ALL
        .iter()
        .position(|&k| k == g.ingest_kind)
        .unwrap_or(0);
    let kind_select = ui::select("graph-ingest-kind", "Import format")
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

    let base_url_field = (g.ingest_kind == IngestKind::ApiSchema).then(|| {
        ui::field(
            cx,
            "graph-ingest-base-url",
            "Default API base URL",
            g.ingest_base_url.clone(),
        )
        .placeholder("http://127.0.0.1:3000")
        .on_change(|app: &mut App, _, v| app.graph.ingest_base_url = v)
        .build(cx)
    });

    let sample_btn = ui::button(cx, "graph-ingest-sample", "Load Sample", Kind::Ghost)
        .on_press(|app: &mut App, _| {
            let sample = app.graph.ingest_kind.sample_payload();
            app.graph.ingest_payload = sample.to_string();
        })
        .build(cx);

    let import_btn = ui::button(
        cx,
        "graph-ingest-run",
        if g.ingest_busy {
            "Importing…"
        } else {
            "Import Deterministically"
        },
        Kind::Primary,
    )
    .disabled(g.ingest_busy || g.ingest_payload.trim().is_empty())
    .on_press(|app: &mut App, _| run_ingest(app))
    .build(cx);

    let controls = if size != Size::Wide {
        col()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::MD)
            .gap(space::SM)
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(kind_select)
                    .children(base_url_field.map(|f| f.min_w(0.0).grow(1.0))),
            )
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(sample_btn)
                    .child(el().grow(1.0))
                    .child(import_btn),
            )
    } else {
        row()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::MD)
            .gap(space::SM)
            .align(Align::Center)
            .child(kind_select)
            .children(base_url_field.map(|f| f.w(220.0).shrink(0.0)))
            .child(sample_btn)
            .child(el().grow(1.0))
            .child(import_btn)
    };

    let editor = Textarea::new(
        "graph-ingest-payload",
        "API schema or scanner output payload",
        g.ingest_payload.clone(),
    )
    .placeholder("Paste OpenAPI / Swagger / GraphQL JSON or Nmap/Nuclei/httpx/ffuf/SARIF/Trivy/capa/FLOSS output…")
    .min_height(180.0)
    .on_change(|app: &mut App, _, v| app.graph.ingest_payload = v)
    .build(cx);

    let mut content = col()
        .key("graph-ingest-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad(tk.inset)
        .gap(space::MD)
        .child(editor);

    if let Some(rep) = &g.last_ingest_report {
        content = content.child(
            wrap_row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(ui::tag(cx, rep.format.clone(), Tone::Accent))
                .child(ui::tag(
                    cx,
                    format!("+{} assets", rep.assets_added),
                    Tone::Success,
                ))
                .child(ui::tag(
                    cx,
                    format!("+{} findings", rep.findings_added),
                    Tone::Warning,
                ))
                .child(ui::tag(
                    cx,
                    format!("{} deduped", rep.findings_deduplicated),
                    Tone::Neutral,
                ))
                .child(ui::tag(
                    cx,
                    format!("+{} coverage", rep.coverage_added),
                    Tone::Neutral,
                )),
        );
    }

    if !g.imported_endpoints.is_empty() {
        let mut ep_col = col().w_full().gap(space::XS);
        ep_col = ep_col.child(role::body_strong(
            t,
            format!("Imported API Endpoints ({})", g.imported_endpoints.len()),
        ));
        for (idx, ep) in g.imported_endpoints.iter().enumerate() {
            let m = ep.method.clone();
            let u = ep.url.clone();
            let b = ep.sample_body.clone();
            ep_col = ep_col
                .child(
                    row()
                        .key(format!("graph-imported-ep-{idx}"))
                        .w_full()
                        .pad_xy(0.0, space::XS)
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(role::method(t, &ep.method).w(56.0).shrink(0.0))
                        .child(
                            role::data(t, ep.url.clone())
                                .tooltip(ep.url.clone())
                                .min_w(0.0)
                                .grow(1.0),
                        )
                        .child(
                            ui::button(
                                cx,
                                &format!("graph-ep-repeater-{idx}"),
                                "Send to Repeater",
                                Kind::Ghost,
                            )
                            .on_press(move |app: &mut App, act| {
                                send_endpoint_to_repeater(app, act, &m, &u, &b);
                            })
                            .build(cx),
                        ),
                )
                .child(ui::divider(t));
        }
        content = content.child(ep_col);
    }

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(controls)
        .child(ui::divider(t))
        .child(content)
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
        assert_ne!(layout.nodes[0].pos.x, layout.nodes[1].pos.x);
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
        layout.nodes.iter().find(|n| n.id == id).unwrap().pos.x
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
        // The isolated node keeps its kind's column.
        let lone = layout.nodes.iter().find(|n| n.id == "lone").unwrap();
        assert!(lone.inputs.is_empty() && lone.outputs.is_empty());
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
