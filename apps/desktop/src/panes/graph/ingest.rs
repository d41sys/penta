//! The Ingest tab: import an API schema or scanner output into the graph, and enrich a host.

use weft::{Align, Builtin, ContextEvent, Cx, El, col, el, row};

use super::OpenMenu;
use super::actions::{endpoint_message, enrich_host, open_menu, run_ingest, send_to_repeater};
use super::model::IngestKind;
use crate::App;
use crate::ui::{self, FadeScroll, Kind, Size, Surface, Tokens, form, space, text as role};

pub fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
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
        ui::text_area("graph-ingest-payload", "Payload", g.ingest_payload.clone())
            .placeholder(
                "OpenAPI, Swagger or GraphQL JSON; Nmap, Nuclei, httpx, ffuf, SARIF, Trivy, capa or FLOSS output",
            )
            .mono()
            .min_height(160.0)
            .on_change(|app: &mut App, _, v: String| app.graph.ingest_payload = v)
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
                .child(ui::form::fact(t, "Format", rep.format.clone()))
                .child(ui::form::fact(
                    t,
                    "Assets",
                    format!("+{}", rep.assets_added),
                ))
                .child(ui::form::fact(
                    t,
                    "Findings",
                    format!(
                        "+{} ({} deduplicated)",
                        rep.findings_added, rep.findings_deduplicated
                    ),
                ))
                .child(ui::form::fact(
                    t,
                    "Coverage",
                    format!("+{}", rep.coverage_added),
                ))],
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
                        .icon(Builtin::Send)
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
        .fade_scroll_y(cx, "graph-ingest-scroll", Surface::Island)
        .pad_xy(tk.inset, space::LG)
        .child(form::column(
            "graph-ingest-column",
            form::sections("graph-ingest-form", parts),
        ))
}
