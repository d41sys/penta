//! The Import tab: import an API schema or scanner output into the graph, and enrich a host.

use weft::{Align, Builtin, ContextEvent, Cx, El, col, el, row};

use super::OpenMenu;
use super::actions::{endpoint_message, enrich_host, open_menu, run_ingest, send_to_repeater};
use super::model::IngestKind;
use crate::App;
use ui::{self, FadeScroll, Kind, Surface, Tokens, form, space, text as role};

/// The format of a report in the words the Format choice uses.
fn format_words(format: &str) -> String {
    IngestKind::ALL
        .into_iter()
        .find(|k| k.scan_format().is_some_and(|f| f.as_str() == format))
        .map_or_else(|| format.to_string(), |k| k.label().to_string())
}

pub fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let g = &app.graph;
    let inner = (width.min(form::COLUMN_W) - 2.0 * tk.inset - 2.0 * space::LG).max(0.0);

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
        .build(cx)
        .w_full()
        .min_w(0.0);
    let mut cells = vec![(
        form::Width::Medium,
        form::field(cx, "graph-ingest-kind-row", "Format", kind_select),
    )];
    if g.ingest_kind == IngestKind::ApiSchema {
        let base = ui::field(
            cx,
            "graph-ingest-base-url",
            "Base URL, used when the schema names no server",
            g.ingest_base_url.clone(),
        )
        .placeholder("http://127.0.0.1:3000")
        .on_change(|app: &mut App, _, v| app.graph.ingest_base_url = v)
        .build(cx)
        .w_full();
        cells.push((
            form::Width::Medium,
            form::field(cx, "graph-ingest-base-row", "Base URL", base),
        ));
    }
    let payload = ui::text_area("graph-ingest-payload", "Payload", g.ingest_payload.clone())
        .placeholder("Paste the schema or the tool's output as it wrote it")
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
            ui::button(cx, "graph-ingest-sample", "Load sample", Kind::Quiet)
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
        );
    let mut parts = vec![form::group(
        cx,
        "graph-ingest-import",
        "Import a scan",
        Some(ui::info(
            cx,
            "graph-ingest-help",
            "An API schema adds endpoints; scanner output adds assets, findings and coverage. The same input always adds the same nodes.",
        )),
        [form::grid(cx, inner, cells), actions],
    )];

    if let Some(rep) = &g.last_ingest_report {
        let findings = match rep.findings_deduplicated {
            0 => format!("+{}", rep.findings_added),
            n => format!("+{} ({n} already known)", rep.findings_added),
        };
        parts.push(form::group(
            cx,
            "graph-ingest-report",
            "Last import",
            None,
            [
                form::fact(t, "Format", format_words(&rep.format)),
                form::fact(t, "Assets", format!("+{}", rep.assets_added)),
                form::fact(t, "Findings", findings),
                form::fact(t, "Coverage", format!("+{}", rep.coverage_added)),
            ],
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
        parts.push(form::group(
            cx,
            "graph-ingest-endpoints",
            "Imported endpoints",
            None,
            rows,
        ));
    }

    let target = ui::field(
        cx,
        "graph-enrich-target",
        "Target URL",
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
        if g.enrich_busy {
            "Enriching…"
        } else {
            "Enrich"
        },
        Kind::Quiet,
    )
    .disabled(g.enrich_busy || g.enrich_target.trim().is_empty())
    .on_press(|app: &mut App, _| enrich_host(app))
    .build(cx);
    parts.push(form::group(
        cx,
        "graph-ingest-enrich",
        "Enrich a host",
        Some(ui::info(
            cx,
            "graph-enrich-help",
            "Resolves DNS and reads the host's headers, inside the scope policy.",
        )),
        [
            form::field(cx, "graph-enrich-row", "Target URL", target),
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
