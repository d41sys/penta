//! What the pane does: search, enrich, hypotheses, ingestion, and the hand-off of a node's
//! request to the message menu and Repeater.

use weft::kit::Tone;
use weft::{Act, ContextEvent};

use super::model::{
    build_http_request_for_endpoint, extract_asset_repeater_seed, filter_asset_snapshot_dsl,
    validate_hypothesis,
};
use super::{GraphTab, Panel, drawn_count, rebuild, refresh};
use crate::App;
use crate::panes::Pane;
use crate::panes::message::{self, Message, Part};

pub fn run_dsl_filter(app: &mut App) {
    let q = app.graph.dsl_query.trim().to_string();
    if q.is_empty() {
        clear_dsl(app);
        return;
    }
    match filter_asset_snapshot_dsl(&app.graph.asset, &q) {
        Ok(res) => {
            app.graph.dsl_error = None;
            app.graph.dsl_matches = Some(res);
            app.graph.asset_view.fit();
            app.graph.touched();
            rebuild(app);
        }
        Err(err) => app.graph.dsl_error = Some(err),
    }
}

pub fn clear_dsl(app: &mut App) {
    app.graph.dsl_query.clear();
    app.graph.dsl_matches = None;
    app.graph.dsl_error = None;
    app.graph.touched();
    rebuild(app);
}

pub fn enrich_host(app: &mut App) {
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

pub fn add_hypothesis(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.graph.hyp_busy {
        return;
    }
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
    app.graph.hyp_busy = true;
    app.spawn(host.graph_upsert_hypothesis(rec), |app, _, result| {
        app.graph.hyp_busy = false;
        match result {
            Ok(saved) => {
                app.graph.selected_hypothesis = Some(saved.id.clone());
                app.graph.hyp_transition_note.clear();
                app.graph.hypotheses.insert(0, saved);
                app.graph.hyp_statement.clear();
                app.graph.hyp_direction.clear();
                app.toast(Tone::Success, "Added the hypothesis.");
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to save hypothesis: {e}")),
        }
    });
}

pub fn toggle_hypothesis(app: &mut App, hyp_id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.graph.hyp_busy {
        return;
    }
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

    app.graph.hyp_busy = true;
    app.spawn(host.graph_upsert_hypothesis(rec), |app, _, result| {
        app.graph.hyp_busy = false;
        match result {
            Ok(saved) => {
                if app.graph.selected_hypothesis.as_deref() == Some(saved.id.as_str()) {
                    app.graph.hyp_transition_note.clear();
                }
                if let Some(slot) = app.graph.hypotheses.iter_mut().find(|h| h.id == saved.id) {
                    *slot = saved;
                }
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to update hypothesis: {e}")),
        }
    });
}

pub fn run_ingest(app: &mut App) {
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
                                    "Ingested {}: +{} assets, +{} findings{}, +{} coverage.",
                                    report.format,
                                    report.assets_added,
                                    report.findings_added,
                                    known_words(&report),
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

/// What an import met that was here before, in brackets after the count of new findings; empty
/// when there was nothing.
pub(super) fn known_words(report: &agent::ScanIngestionReport) -> String {
    let words: Vec<String> = [
        (report.findings_deduplicated, "already known"),
        (report.findings_reopened, "reopened"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, what)| format!("{n} {what}"))
    .collect();
    if words.is_empty() {
        String::new()
    } else {
        format!(" ({})", words.join(", "))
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

/// The request an endpoint makes, as a message the shared menu and Repeater take.
pub fn endpoint_message(method: &str, url: &str, body: &str) -> Option<Message> {
    let (full_url, req_text, _) = build_http_request_for_endpoint(method, url, body)?;
    Some(Message::from_raw(&full_url, req_text, None, "Attack graph"))
}

pub fn send_to_repeater(app: &mut App, act: &mut Act, msg: &Message) {
    message::send(app, act, Pane::Repeater, msg, Part::Request);
}

/// The canvas's key on each canvas tab.
pub const ASSET_CANVAS: &str = "graph-asset-view";
pub const EXPLORATION_CANVAS: &str = "graph-exploration-view";

/// Closes what the side part shows (Escape and its close button) and puts the focus on the
/// canvas, which the part had been opened from: the next Escape then reaches the pane as the
/// canvas's own key and closes the next thing the part holds (the node list after a node), and
/// does nothing when the part is shut. False when it was already shut.
pub fn close_side(app: &mut App, act: &mut Act) -> bool {
    let canvas = match app.graph.tab {
        GraphTab::AssetGraph => ASSET_CANVAS,
        GraphTab::ExplorationGraph => EXPLORATION_CANVAS,
        _ => return false,
    };
    let closed = app.graph.close_side();
    if closed {
        act.focus(canvas);
    }
    closed
}

pub fn open_menu(app: &mut App, msg: Message, ev: ContextEvent) {
    app.graph.menu_message = Some(msg);
    app.graph.menu.open_at(ev.at);
}

/// The message of the asset `id`, when it is a request.
pub fn asset_message(app: &App, id: &str) -> Option<Message> {
    let node = app.graph.asset.nodes.iter().find(|n| n.id == id)?;
    let (m, u, b) = extract_asset_repeater_seed(node)?;
    endpoint_message(&m, &u, &b)
}

pub fn set_panel(app: &mut App, panel: Panel, open: bool) {
    app.graph.panel = open.then_some(panel);
}

/// Chooses the node `id` on the canvas that is open; its part opens beside the canvas.
pub fn select_asset(app: &mut App, id: String) {
    app.graph.selected_asset_id = Some(id);
}

pub fn select_exploration(app: &mut App, id: String) {
    app.graph.selected_exploration_id = Some(id);
}

/// Chooses `id` from the node list or a connection: the canvas centres on it, at the scale
/// it has.
pub fn choose_node(app: &mut App, id: String) {
    let Some(scene) = app.graph.scene() else {
        return;
    };
    let at = scene
        .index
        .get(&id)
        .map(|&i| &scene.layout.nodes[i])
        .map(|n| {
            (
                n.x + super::model::NODE_W * 0.5,
                n.y + super::model::NODE_H * 0.5,
            )
        });
    let content = scene.content();
    let view = app
        .graph
        .pointer
        .map_or((content.0.min(900.0), content.1.min(600.0)), |(_, size)| {
            size
        });
    match app.graph.tab {
        GraphTab::AssetGraph => {
            app.graph.selected_asset_id = Some(id);
            if let Some(at) = at {
                app.graph.asset_view.centre_on(at, content, view);
            }
        }
        GraphTab::ExplorationGraph => {
            app.graph.selected_exploration_id = Some(id);
            if let Some(at) = at {
                app.graph.exploration_view.centre_on(at, content, view);
            }
        }
        _ => {}
    }
}
