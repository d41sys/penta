//! The Import tab: import an API schema or scanner output into the graph, and enrich a host.

use weft::{Align, Builtin, ContextEvent, Cx, El, col, el, row};

use super::OpenMenu;
use super::actions::{
    IDENTITY_FILE, enrich_host, file_name, imported_message, open_menu, remove_identity,
    run_ingest, send_to_repeater, set_auto_enrich,
};
use super::model::{IngestKind, SAMPLE_CLUSTER, SAMPLE_PRINCIPAL};
use crate::App;
use crate::panes::api_file;
use ui::{self, FadeScroll, Kind, Surface, Tokens, form, space, text as role};
use workflow::{FileSource, KeptFile};

/// The format of a report in the words the Format choice uses.
fn format_words(format: &str) -> String {
    IngestKind::ALL
        .into_iter()
        .find(|k| k.scan_format().is_some_and(|f| f.as_str() == format))
        .map_or_else(|| format.to_string(), |k| k.label().to_string())
}

/// The identity files the workspace keeps, each with a button that takes it out.
fn identity_files(app: &App, cx: &Cx) -> Option<El<App>> {
    let t = cx.theme();
    let rows = match &app.graph.identity_files {
        Ok(files) if files.is_empty() => return None,
        Ok(files) => files
            .iter()
            .rev()
            .enumerate()
            .map(|(i, file)| identity_file(app, cx, i, file))
            .collect(),
        Err(e) => vec![role::body(t, e.clone()).w_full()],
    };
    Some(form::group(
        cx,
        "graph-ingest-identities",
        cx.text("graph.ingest.identity_files"),
        Some(ui::info(
            cx,
            "graph-ingest-identities-help",
            cx.text("graph.ingest.identity_files_help"),
        )),
        rows,
    ))
}

fn identity_file(app: &App, cx: &Cx, at: usize, file: &KeptFile) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let name = file_name(app, &file.id);
    let about = if file.id.scope.is_empty() {
        ui::utc_stamp(file.read_ms)
    } else {
        format!("{}, {}", file.id.scope, ui::utc_stamp(file.read_ms))
    };
    let full = match &file.id.source {
        FileSource::Pasted(_) => name.clone(),
        FileSource::Path(path) => path.clone(),
    };
    let id = file.id.clone();
    row()
        .key(format!("graph-identity-file-{at}"))
        .w_full()
        .h(tk.row_h)
        .gap(space::SM)
        .align(Align::Center)
        .child(role::data(t, name).tooltip(full).min_w(0.0).grow(1.0))
        .child(role::label(t, about.clone()).tooltip(about).min_w(0.0))
        .child(
            ui::icon_button(
                cx,
                &format!("graph-identity-remove-{at}"),
                cx.text("graph.ingest.identity_remove"),
                Builtin::Trash,
            )
            .disabled(app.graph.ingest_busy)
            .on_press(move |app: &mut App, _| remove_identity(app, id.clone()))
            .build(cx),
        )
}

pub fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;
    let inner = form::group_w(t, width);

    let kind_idx = IngestKind::ALL
        .iter()
        .position(|&k| k == g.ingest_kind)
        .unwrap_or(0);
    let kind_select = ui::select("graph-ingest-kind", cx.text("graph.ingest.format"))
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
        .build(cx)
        .w_full()
        .min_w(0.0);
    let mut cells = vec![(
        form::Width::Medium,
        form::field(
            cx,
            "graph-ingest-kind-row",
            cx.text("graph.ingest.format"),
            kind_select,
        ),
    )];
    if g.ingest_kind == IngestKind::ApiSchema {
        let base = ui::field(
            cx,
            "graph-ingest-base-url",
            cx.text("graph.ingest.base_spoken"),
            g.ingest_base_url.clone(),
        )
        .placeholder("http://127.0.0.1:3000")
        .on_change(|app: &mut App, _, v| app.graph.ingest_base_url = v)
        .build(cx)
        .w_full();
        cells.push((
            form::Width::Medium,
            form::field(
                cx,
                "graph-ingest-base-row",
                cx.text("graph.ingest.base"),
                base,
            ),
        ));
    }
    if g.ingest_kind == IngestKind::Kubernetes {
        let label = cx.text("graph.ingest.cluster");
        let cluster = ui::field(cx, "graph-ingest-cluster", label, g.ingest_cluster.clone())
            .placeholder(SAMPLE_CLUSTER)
            .on_change(|app: &mut App, _, v| app.graph.ingest_cluster = v)
            .build(cx)
            .w_full();
        cells.push((
            form::Width::Medium,
            form::field(cx, "graph-ingest-cluster-row", label, cluster),
        ));
    }
    if g.ingest_kind == IngestKind::AwsIam {
        let label = cx.text("graph.ingest.principal");
        let principal = ui::field(
            cx,
            "graph-ingest-principal",
            label,
            g.ingest_principal.clone(),
        )
        .placeholder(SAMPLE_PRINCIPAL)
        .on_change(|app: &mut App, _, v| app.graph.ingest_principal = v)
        .build(cx)
        .w_full();
        cells.push((
            form::Width::Medium,
            form::field(cx, "graph-ingest-principal-row", label, principal),
        ));
    }
    let payload = ui::text_area("graph-ingest-payload", "Payload", g.ingest_payload.clone())
        .placeholder(cx.text("graph.ingest.payload_hint"))
        .mono()
        .min_height(160.0)
        .on_change(|app: &mut App, _, v: String| app.graph.ingest_payload = v)
        .build(cx);
    cells.push((
        form::Width::Full,
        form::field(cx, "graph-ingest-payload-row", "Payload", payload),
    ));
    let actions = row()
        .key("graph-ingest-actions")
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(
            ui::button(
                cx,
                "graph-ingest-sample",
                cx.text("graph.ingest.sample"),
                Kind::Quiet,
            )
            .on_press(|app: &mut App, _| {
                let g = &mut app.graph;
                g.ingest_payload = g.ingest_kind.sample_payload().to_string();
                let (scope, sample) = match g.ingest_kind {
                    IngestKind::Kubernetes => (&mut g.ingest_cluster, SAMPLE_CLUSTER),
                    IngestKind::AwsIam => (&mut g.ingest_principal, SAMPLE_PRINCIPAL),
                    _ => return,
                };
                if scope.trim().is_empty() {
                    *scope = sample.to_string();
                }
            })
            .build(cx),
        )
        .child(if g.ingest_kind == IngestKind::ApiSchema {
            api_file::button(cx, api_file::Target::Graph)
        } else if g.ingest_kind.identity_format().is_some() {
            ui::button(
                cx,
                IDENTITY_FILE,
                cx.text("graph.ingest.import_file"),
                Kind::Quiet,
            )
            .disabled(g.ingest_busy)
            .on_press(|app: &mut App, act| {
                let title = app.text("graph.ingest.import_file");
                act.open_panel(IDENTITY_FILE, weft::OpenOptions::new().title(title));
            })
            .build(cx)
        } else {
            el()
        })
        .child(el().grow(1.0))
        .child(
            ui::button(
                cx,
                "graph-ingest-run",
                cx.text(if g.ingest_busy {
                    "graph.ingest.busy"
                } else {
                    "ui.import"
                }),
                Kind::Primary,
            )
            .disabled(g.ingest_busy || g.ingest_payload.trim().is_empty())
            .on_press(|app: &mut App, _| run_ingest(app))
            .build(cx),
        );
    let auto = form::inline(
        cx,
        "graph-ingest-auto-row",
        cx.text("graph.enrich.auto"),
        cx.text("graph.enrich.auto_help"),
        ui::switch("graph-ingest-auto", cx.text("graph.enrich.auto"))
            .on(app.host.as_ref().is_some_and(|h| h.auto_enriching()))
            .hide_label()
            .on_change(|app: &mut App, _, on| set_auto_enrich(app, on))
            .build(cx),
    );
    let mut parts = vec![form::group(
        cx,
        "graph-ingest-import",
        cx.text("graph.import_scan"),
        Some(ui::info(
            cx,
            "graph-ingest-help",
            cx.text("graph.ingest.help"),
        )),
        [form::grid(cx, inner, cells), actions, auto],
    )];

    parts.extend(identity_files(app, cx));
    if let Some(rep) = &g.last_ingest_report {
        let findings = format!(
            "+{}{}",
            rep.findings_added,
            super::actions::known_words(app, rep)
        );
        parts.push(form::group(
            cx,
            "graph-ingest-report",
            cx.text("graph.ingest.last"),
            None,
            [
                form::fact(t, cx.text("graph.ingest.format"), format_words(&rep.format)),
                form::fact(
                    t,
                    cx.text("graph.ingest.assets"),
                    format!("+{}", rep.assets_added),
                ),
                form::fact(t, cx.text("pane.findings"), findings),
                form::fact(
                    t,
                    cx.text("graph.ingest.coverage"),
                    format!("+{}", rep.coverage_added),
                ),
            ],
        ));
    }
    if !g.import_notes.is_empty() {
        let notes: Vec<_> = g
            .import_notes
            .iter()
            .map(|note| role::body(t, note.clone()).w_full())
            .collect();
        parts.push(form::group(
            cx,
            "graph-ingest-notes",
            cx.text("graph.ingest.notes"),
            None,
            notes,
        ));
    }
    if !g.imported_endpoints.is_empty() {
        let mut rows = Vec::new();
        for (idx, ep) in g.imported_endpoints.iter().enumerate() {
            let msg = imported_message(ep);
            let shown = ep.shown.clone();
            let mut line = row()
                .key(format!("graph-imported-ep-{idx}"))
                .w_full()
                .h(tk.row_h)
                .gap(space::SM)
                .align(Align::Center)
                .child(role::method(t, &ep.method).w(56.0).shrink(0.0))
                .child(
                    role::data(t, shown.clone())
                        .tooltip(shown)
                        .min_w(0.0)
                        .grow(1.0),
                );
            if !ep.unresolved.is_empty() {
                let needs = app.format(
                    "graph.ingest.needs",
                    &[("names", &ep.unresolved.join(", "))],
                );
                line = line.child(role::data(t, needs.clone()).tooltip(needs).min_w(0.0));
            }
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
                            cx.text("graph.send_repeater"),
                            Kind::Ghost,
                        )
                        .icon(Builtin::Send)
                        .on_press(move |app: &mut App, act| send_to_repeater(app, act, &send))
                        .build(cx),
                    );
            }
            rows.push(line);
        }
        parts.push(form::group(
            cx,
            "graph-ingest-endpoints",
            cx.text("graph.ingest.endpoints"),
            None,
            rows,
        ));
    }

    let target = ui::field(
        cx,
        "graph-enrich-target",
        cx.text("graph.enrich.target"),
        g.enrich_target.clone(),
    )
    .placeholder("http://127.0.0.1:3000")
    .on_change(|app: &mut App, _, v| app.graph.enrich_target = v)
    .on_submit(|app: &mut App, _| enrich_host(app))
    .build(cx)
    .w_full();
    let enrich = ui::button(
        cx,
        "graph-enrich-btn",
        cx.text(if g.enrich_busy {
            "graph.enrich.busy"
        } else {
            "graph.enrich.run"
        }),
        Kind::Quiet,
    )
    .disabled(g.enrich_busy || g.enrich_target.trim().is_empty())
    .on_press(|app: &mut App, _| enrich_host(app))
    .build(cx);
    parts.push(form::group(
        cx,
        "graph-ingest-enrich",
        cx.text("graph.enrich.title"),
        Some(ui::info(
            cx,
            "graph-enrich-help",
            cx.text("graph.enrich.help"),
        )),
        [
            form::field(
                cx,
                "graph-enrich-row",
                cx.text("graph.enrich.target"),
                target,
            ),
            row().w_full().child(el().grow(1.0)).child(enrich),
        ],
    ));

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "graph-ingest-scroll", Surface::Island)
        .pad_xy(tk.inset, space::LG)
        .child(form::column(
            "graph-ingest-column",
            form::sections("graph-ingest-form", parts),
        ))
}
