//! What the pane does: search, enrich, hypotheses, ingestion, and the hand-off of a node's
//! request to the message menu and Repeater.

use weft::kit::Tone;
use weft::{Act, ContextEvent};

use super::host::IdentitySource;
use super::model::{
    HypothesisError, build_http_request_for_endpoint, extract_asset_repeater_seed,
    filter_asset_snapshot_dsl, validate_hypothesis,
};
use super::{Found, GraphTab, Panel, rebuild, refresh};
use crate::App;
use crate::panes::Pane;
use crate::panes::message::{self, Message, Part};
use proxy::{ApiImportResult, ImportNote, ImportedApiEndpoint};
use workflow::{FileId, FileSource, IdentityChange, IdentityFormat, Missing, path_is_certain};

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
        app.toast(Tone::Warning, app.text("graph.enrich.need_target"));
        return;
    }
    app.graph.enrich_busy = true;
    app.spawn(host.graph_enrich_host(target), |app, _, result| {
        app.graph.enrich_busy = false;
        match result {
            Ok(res) => {
                let ips = if res.resolved_ips.is_empty() {
                    app.text("graph.enrich.no_dns")
                } else {
                    res.resolved_ips.join(", ")
                };
                let key = if res.missing_security_headers.is_empty() {
                    "graph.enrich.done"
                } else {
                    "graph.enrich.done_missing"
                };
                let status = res
                    .status_code
                    .map_or_else(|| "n/a".to_string(), |s| s.to_string());
                let message = app.format(
                    key,
                    &[
                        ("host", &res.host),
                        ("ips", &ips),
                        ("status", &status),
                        ("count", &res.nodes_added),
                        ("headers", &res.missing_security_headers.join(", ")),
                    ],
                );
                app.toast(Tone::Success, message);
                refresh(app);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("graph.enrich.failed", &[("error", &e)]),
            ),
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
            app.toast(Tone::Warning, app.text(refusal_key(e)));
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
                app.toast(Tone::Success, app.text("graph.hyp.added"));
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("graph.hyp.save_failed", &[("error", &e)]),
            ),
        }
    });
}

/// What a refused hypothesis says.
fn refusal_key(error: HypothesisError) -> &'static str {
    match error {
        HypothesisError::EmptyStatement => "graph.hyp.need_statement",
        HypothesisError::NoCloseReason => "graph.hyp.need_reason",
    }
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
                app.toast(Tone::Warning, app.text(refusal_key(err)));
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
                app.toast(Tone::Warning, app.text(refusal_key(err)));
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
            Err(e) => app.toast(
                Tone::Danger,
                app.format("graph.hyp.update_failed", &[("error", &e)]),
            ),
        }
    });
}

/// The switch that enriches new hosts.
pub fn set_auto_enrich(app: &mut App, on: bool) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if let Err(error) = host.set_auto_enrich(on) {
        let message = app.format("graph.enrich.auto_unsaved", &[("error", &error)]);
        app.toast(Tone::Danger, message);
    }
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
        app.toast(Tone::Warning, app.text("graph.ingest.need_payload"));
        return;
    }
    if let Some(format) = app.graph.ingest_kind.identity_format() {
        import_identity(app, format, IdentitySource::Pasted(payload));
        return;
    }
    app.graph.ingest_busy = true;
    // The notes of the import before say nothing of this one.
    app.graph.import_notes.clear();
    match app.graph.ingest_kind.scan_format() {
        None => {
            let base = app.graph.ingest_base_url.trim().to_string();
            app.spawn(
                host.graph_import_api_schema(payload, base),
                |app, _, result| {
                    app.graph.ingest_busy = false;
                    match result {
                        Ok((res, outside)) => {
                            app.graph.import_notes = import_notes(app, &res, &outside);
                            let count = res.endpoints.len();
                            let added = res.nodes_added;
                            let kind = schema_kind_name(&res.schema_kind);
                            let endpoints = app.plural(
                                "graph.count.endpoints",
                                count as f64,
                                &[("count", &count)],
                            );
                            let nodes = app.plural(
                                "graph.count.graph_nodes",
                                added as f64,
                                &[("count", &added)],
                            );
                            app.graph.imported_endpoints = res.endpoints;
                            app.graph.last_ingest_report = None;
                            let message = app.format(
                                "graph.ingest.imported",
                                &[
                                    ("kind", &kind),
                                    ("endpoints", &endpoints),
                                    ("nodes", &nodes),
                                ],
                            );
                            app.toast(Tone::Success, message);
                            refresh(app);
                        }
                        Err(e) => app.toast(
                            Tone::Danger,
                            app.format("graph.ingest.schema_failed", &[("error", &e)]),
                        ),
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
                            let message = app.format(
                                "graph.ingest.ingested",
                                &[
                                    ("format", &report.format),
                                    ("assets", &report.assets_added),
                                    ("findings", &report.findings_added),
                                    ("known", &known_words(app, &report)),
                                    ("coverage", &report.coverage_added),
                                ],
                            );
                            let tone = if report.findings_not_saved > 0 {
                                Tone::Warning
                            } else {
                                Tone::Success
                            };
                            app.toast(tone, message);
                            app.graph.last_ingest_report = Some(report);
                            refresh(app);
                        }
                        Err(e) => app.toast(
                            Tone::Danger,
                            app.format("graph.ingest.scan_failed", &[("error", &e)]),
                        ),
                    }
                },
            );
        }
    }
}

/// The file panel's tag for an identity file.
pub const IDENTITY_FILE: &str = "graph-identity-file";

/// Imports the identity file chosen for the format on show; none chosen changes nothing.
pub fn on_file_choice(app: &mut App, choice: &weft::FileChoice) {
    if choice.tag == IDENTITY_FILE
        && let Some(format) = app.graph.ingest_kind.identity_format()
        && let Some(path) = choice.paths.first()
    {
        import_identity(app, format, IdentitySource::File(path.clone()));
    }
}

fn import_identity(app: &mut App, format: IdentityFormat, source: IdentitySource) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.graph.ingest_busy {
        return;
    }
    app.graph.ingest_busy = true;
    app.graph.import_notes.clear();
    app.graph.last_ingest_report = None;
    let scope = match format {
        IdentityFormat::Kubernetes => app.graph.ingest_cluster.clone(),
        IdentityFormat::AwsIam => app.graph.ingest_principal.clone(),
        IdentityFormat::BloodHound => String::new(),
    };
    app.spawn(
        host.graph_import_identity(format, scope, source),
        |app, _, result| {
            app.graph.ingest_busy = false;
            match result {
                Ok(change) => {
                    let (tone, words) = imported_words(app, &change);
                    app.toast(tone, words);
                    refresh(app);
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("graph.ingest.identity_failed", &[("error", &e)]),
                ),
            }
        },
    );
}

fn imported_words(app: &App, change: &IdentityChange) -> (Tone, String) {
    let counted = |key: &str, count: usize| app.plural(key, count as f64, &[("count", &count)]);
    let mut words = app.format(
        "graph.ingest.identity_done",
        &[
            ("nodes", &counted("graph.count.nodes", change.nodes)),
            ("edges", &counted("graph.count.edges", change.edges)),
        ],
    );
    if change.edges_gone > 0 {
        words.push(' ');
        words.push_str(&counted("graph.ingest.edges_gone", change.edges_gone));
    }
    let mut tone = Tone::Success;
    for missing in missing_words(&change.missing) {
        tone = Tone::Warning;
        words.push(' ');
        words.push_str(&missing);
    }
    (tone, words)
}

/// What the identity files name and do not hold, a sentence for each kind.
pub(super) fn missing_words(missing: &Missing) -> Vec<String> {
    [
        ("graph.ingest.missing_roles", missing.roles),
        ("graph.ingest.missing_policies", missing.policies),
        ("graph.ingest.missing_groups", missing.groups),
    ]
    .into_iter()
    .filter(|(_, count)| *count > 0)
    .map(|(key, count)| crate::i18n::plural(key, count as f64, &[("count", &count)]))
    .collect()
}

/// Takes an identity file out of the workspace, with the rights only it gave.
pub fn remove_identity(app: &mut App, file: FileId) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.graph.ingest_busy {
        return;
    }
    app.graph.ingest_busy = true;
    let name = file_name(app, &file);
    app.spawn(host.graph_remove_identity(file), move |app, _, result| {
        app.graph.ingest_busy = false;
        match result {
            Ok(_) => {
                let words = app.format("graph.ingest.identity_removed", &[("name", &name)]);
                app.toast(Tone::Success, words);
                refresh(app);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("graph.ingest.identity_not_removed", &[("error", &e)]),
            ),
        }
    });
}

/// What a kept identity file is called.
pub(super) fn file_name(app: &App, file: &FileId) -> String {
    match &file.source {
        FileSource::Pasted(_) => app.text("graph.ingest.pasted"),
        FileSource::Path(path) => std::path::Path::new(path)
            .file_name()
            .map_or_else(|| path.clone(), |name| name.to_string_lossy().into_owned()),
    }
}

/// Which end of the attack path a node is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathEnd {
    Start,
    Goal,
}

/// Makes the node `id` an end of the attack path and looks for the path once both are set.
pub fn set_path_end(app: &mut App, end: PathEnd, id: String) {
    let route = &mut app.graph.route;
    let (this, other) = match end {
        PathEnd::Start => (&mut route.start, &mut route.goal),
        PathEnd::Goal => (&mut route.goal, &mut route.start),
    };
    if other.as_ref() == Some(&id) {
        *other = None;
    }
    *this = Some(id);
    // The path between the ends before says nothing of these.
    route.found = None;
    find_path(app, true);
}

pub fn clear_path(app: &mut App) {
    app.graph.route = super::Route::default();
    app.graph.touched();
    rebuild(app);
}

/// Draws only the nodes of the path, or every node again.
pub fn show_path_only(app: &mut App, only: bool) {
    app.graph.route.only = only;
    app.graph.asset_view.fit();
    app.graph.touched();
    rebuild(app);
}

/// Looks for the path between the two ends, off the UI thread; `told` says how it went.
pub fn find_path(app: &mut App, told: bool) {
    let (Some(host), Some(start), Some(goal)) = (
        app.host.clone(),
        app.graph.route.start.clone(),
        app.graph.route.goal.clone(),
    ) else {
        path_found(app, None);
        return;
    };
    let ends = (Some(start.clone()), Some(goal.clone()));
    app.spawn(host.graph_path(start, goal), move |app, _, result| {
        let route = &app.graph.route;
        if (&route.start, &route.goal) != (&ends.0, &ends.1) {
            return;
        }
        match result {
            Ok(found) => {
                if told {
                    let words = found.hops.as_ref().map_or_else(
                        || {
                            let mut words = vec![app.text("graph.path.none")];
                            words.extend(missing_words(&found.missing));
                            words.join(" ")
                        },
                        |hops| {
                            let steps = hops.len().saturating_sub(1);
                            let key = if path_is_certain(hops) {
                                "graph.path.found"
                            } else {
                                "graph.path.found_possible"
                            };
                            app.plural(key, steps as f64, &[("count", &steps)])
                        },
                    );
                    app.toast(Tone::Neutral, words);
                }
                path_found(app, Some(found));
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("graph.path.failed", &[("error", &e)]),
            ),
        }
    });
}

/// Keeps what was found; a canvas that draws the path only is made again when it changed.
fn path_found(app: &mut App, found: Option<Found>) {
    let route = &mut app.graph.route;
    if route.found == found {
        return;
    }
    route.found = found;
    if route.only {
        app.graph.touched();
        rebuild(app);
    }
}

/// What an import met that was here before, in brackets after the count of new findings; empty
/// when there was nothing.
pub(super) fn known_words(app: &App, report: &agent::ScanIngestionReport) -> String {
    let words: Vec<String> = [
        (report.findings_deduplicated, "graph.ingest.known"),
        (report.findings_reopened, "graph.ingest.reopened"),
        (report.findings_not_saved, "graph.ingest.not_saved"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, what)| {
        // Only the words for what was not saved have a place for why.
        let why = report.not_saved_why.as_deref().unwrap_or_default();
        app.format(what, &[("count", &n), ("why", &why)])
    })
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
        "postman" => "Postman".to_string(),
        "wsdl" => "WSDL".to_string(),
        "url_list" => crate::i18n::text("graph.ingest.url_list"),
        _ => kind.to_ascii_uppercase(),
    }
}

/// What of an import has to be said besides how much it took.
fn import_notes(app: &App, res: &ApiImportResult, outside: &[String]) -> Vec<String> {
    let mut notes = Vec::new();
    let counted = |key: &str, count: usize| app.plural(key, count as f64, &[("count", &count)]);
    if res.cut > 0 {
        notes.push(counted("graph.ingest.cut", res.cut));
    }
    if !outside.is_empty() {
        notes.push(counted("graph.ingest.outside", outside.len()));
        notes.extend(outside.iter().take(NAMED_OUTSIDE).cloned());
    }
    notes.extend(res.notes.iter().map(|note| note_text(app, note)));
    notes
}

/// `note` in the window's language.
fn note_text(app: &App, note: &ImportNote) -> String {
    let counted = |key: &str, count: usize| app.plural(key, count as f64, &[("count", &count)]);
    match note {
        ImportNote::HandlesDefused { count } => counted("graph.note.handles", *count),
        ImportNote::ScriptsNotRun { count } => counted("graph.note.scripts", *count),
        ImportNote::FilesNotRead { count } => counted("graph.note.files", *count),
        ImportNote::RequestsLeftOut { count } => counted("graph.note.requests", *count),
        ImportNote::HeadersLeftOut { count } => counted("graph.note.headers", *count),
        ImportNote::FoldersLeftOut { count } => counted("graph.note.folders", *count),
        ImportNote::UnknownAuth { name, count } => app.plural(
            "graph.note.auth",
            *count as f64,
            &[("count", count), ("name", name)],
        ),
        ImportNote::BadLines { count, lines } => app.plural(
            "graph.note.lines",
            *count as f64,
            &[("count", count), ("lines", lines)],
        ),
        ImportNote::NotFetched { location } => {
            app.format("graph.note.not_fetched", &[("location", location)])
        }
        ImportNote::Undefined { name } => app.format("graph.note.undefined", &[("name", name)]),
        ImportNote::BodiesCut => app.text("graph.note.bodies_cut"),
        ImportNote::TooMuchWork => app.text("graph.note.too_much_work"),
        ImportNote::OtherPorts { count } => counted("graph.note.ports", *count),
        ImportNote::NoAddress { count } => counted("graph.note.no_address", *count),
        ImportNote::MoreNotes { count } => counted("graph.note.more", *count),
    }
}

/// Out-of-scope addresses named one by one; the count is of all of them.
const NAMED_OUTSIDE: usize = 20;

/// The request an imported endpoint makes; none while it needs a variable.
pub fn imported_message(ep: &ImportedApiEndpoint) -> Option<Message> {
    if !ep.unresolved.is_empty() {
        return None;
    }
    let (full_url, req_text, _) =
        build_http_request_for_endpoint(&ep.method, &ep.url, &ep.headers, &ep.sample_body)?;
    Some(Message::from_raw(&full_url, req_text, None, "Attack graph"))
}

/// The request an endpoint makes, as a message the shared menu and Repeater take.
pub fn endpoint_message(method: &str, url: &str, body: &str) -> Option<Message> {
    let (full_url, req_text, _) = build_http_request_for_endpoint(method, url, &[], body)?;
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
        .canvas_size
        .unwrap_or((content.0.min(900.0), content.1.min(600.0)));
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
