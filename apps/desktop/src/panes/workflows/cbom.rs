use std::sync::Arc;

use super::*;

/// A report and its CycloneDX JSON, written once when the report is made rather than on every
/// frame the JSON view is shown.
pub(super) struct Analysis {
    pub report: CbomReadinessReport,
    json: Arc<str>,
    json_version: u64,
}

impl Analysis {
    pub(super) fn new(report: CbomReadinessReport) -> Self {
        let json: Arc<str> = serde_json::to_string_pretty(&report.cyclonedx_json)
            .unwrap_or_else(|e| format!("CycloneDX JSON could not be written: {e}"))
            .into();
        let json_version = ui::text_version(&json);
        Self {
            report,
            json,
            json_version,
        }
    }
}

/// The header: the sample, the report's view and its copy, then Analyze.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.workflows;
    let mut tools = tools.tool(
        "workflows-cbom-sample",
        cx.text("workflows.cbom.sample"),
        Builtin::File,
        false,
        |s: &mut App, _| {
            s.workflows.cbom_input = DEFAULT_CBOM_INPUT.to_string();
            s.workflows.cbom_location = PASTED.to_string();
            run_cbom_analysis(s);
        },
    );
    if st.cbom_report.is_some() {
        let views = [cx.text("workflows.cbom.summary"), "CycloneDX JSON"];
        let views_w = crate::panes::intercept::table::segmented_w(cx.theme(), &views);
        let segmented = ui::segmented("workflows-cbom-view", cx.text("workflows.cbom.view"), views)
            .selected(Some(usize::from(st.cbom_show_json)))
            .on_select(|s: &mut App, _, i| s.workflows.cbom_show_json = i == 1)
            .chrome()
            .build(cx);
        tools = tools.control(segmented, views_w).tool(
            "workflows-cbom-copy-json",
            cx.text("workflows.cbom.copy"),
            Builtin::Copy,
            false,
            copy_cbom_json,
        );
    }
    tools.primary(
        "workflows-cbom-run",
        cx.text("workflows.cbom.analyze"),
        Some(Builtin::Play),
        st.cbom_input.trim().is_empty(),
        |s: &mut App, _| run_cbom_analysis(s),
    )
}

pub(super) fn view_cbom(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;
    let size = app.pane_size(cx, Pane::Workflows);

    let location = form::field(
        cx,
        "workflows-cbom-source",
        cx.text("workflows.cbom.source"),
        ui::field(
            cx,
            "workflows-cbom-location",
            cx.text("workflows.cbom.source"),
            st.cbom_location.clone(),
        )
        .placeholder(cx.text("workflows.cbom.source_hint"))
        .on_change(|s: &mut App, _, v| s.workflows.cbom_location = v)
        .build(cx)
        .w_full(),
    );
    let source = col()
        .w_full()
        .h_full()
        .child(
            el().w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, tk.block)
                .child(location.w_full()),
        )
        .child(
            col().w_full().grow(1.0).h(0.0).child(
                ui::text_area(
                    "workflows-cbom-input",
                    cx.text("workflows.cbom.text"),
                    st.cbom_input.clone(),
                )
                .placeholder(cx.text("workflows.cbom.text_hint"))
                .mono()
                .fill()
                .on_change(|s: &mut App, _, v| {
                    s.workflows.cbom_input = v;
                    // A report of text that is gone would mislead.
                    if s.workflows.cbom_input.trim().is_empty() {
                        s.workflows.cbom_report = None;
                    }
                })
                .build(cx),
            ),
        );
    let input = ui::part("workflows-cbom-config")
        .title(cx.text("workflows.cbom.config"))
        .body([source])
        .build(t);

    let report = match &st.cbom_report {
        None => ui::empty_state(
            cx,
            "workflows-cbom-empty",
            cx.text("workflows.cbom.empty"),
            Some(cx.text("workflows.cbom.empty_body")),
            None,
        ),
        Some(a) if st.cbom_show_json => ui::code_view(
            "workflows-cbom-json-view",
            Arc::clone(&a.json),
            a.json_version,
        )
        .build(cx),
        Some(a) => view_cbom_report(app, cx, &a.report),
    };
    let report = ui::part("workflows-cbom-report-part")
        .title(cx.text("workflows.cbom.report"))
        .body([report])
        .build(t);

    let compact = size == Size::Compact;
    ui::split(
        "workflows-cbom-split",
        cx.text("workflows.drag_resize"),
        &st.splits.get("workflows-cbom-split"),
        app.body_span(cx, Pane::Workflows),
    )
    .stack(compact)
    .initial(if compact { 0.4 } else { 0.5 })
    .build(cx, input, report, |s| {
        s.workflows.splits.at("workflows-cbom-split")
    })
    .grow(1.0)
    .h(0.0)
}

fn view_cbom_report(app: &App, cx: &Cx, report: &CbomReadinessReport) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let score = compute_quantum_readiness_score(report);
    let score_tone = if score >= 80 {
        Tone::Success
    } else if score >= 45 {
        Tone::Warning
    } else {
        Tone::Danger
    };
    // The report takes its half of the pane, or the whole of it when the two stack.
    let pane_w = app.pane_width(cx, Pane::Workflows);
    let half = if app.pane_size(cx, Pane::Workflows) == Size::Compact {
        pane_w
    } else {
        pane_w / 2.0
    };
    let figure = |key: &str, label: &str, value: String| {
        (
            form::Width::Short,
            form::field(cx, key, label, ui::text::title(t, value)),
        )
    };
    let summary = form::grid(
        cx,
        half - 2.0 * (tk.inset + tk.block),
        vec![
            (
                form::Width::Short,
                form::field(
                    cx,
                    "workflows-cbom-score",
                    cx.text("workflows.cbom.readiness_score"),
                    ui::text::title(t, format!("{score}%")).color(tone_ink(t, score_tone)),
                ),
            ),
            figure(
                "workflows-cbom-pqc",
                cx.text("workflows.posture.pqc"),
                report.pqc_ready_count.to_string(),
            ),
            figure(
                "workflows-cbom-vulnerable",
                cx.text("workflows.posture.vulnerable"),
                report.quantum_vulnerable_count.to_string(),
            ),
            figure(
                "workflows-cbom-weak",
                cx.text("workflows.posture.weak"),
                report.deprecated_weak_count.to_string(),
            ),
        ],
    );
    let recs: Vec<El<App>> = cbom_migration_recommendations(report)
        .into_iter()
        .enumerate()
        .map(|(i, rec)| {
            row()
                .key(format!("workflows-cbom-rec-{i}"))
                .w_full()
                .child(ui::text::body(t, rec).min_w(0.0).grow(1.0))
        })
        .collect();
    let assets: Vec<El<App>> = report
        .assets
        .iter()
        .enumerate()
        .map(|(i, a)| view_cbom_asset(cx, i, a))
        .collect();
    let found = cx.plural(
        "workflows.count.assets",
        assets.len() as f64,
        &[("count", &assets.len())],
    );
    let assets = if assets.is_empty() {
        vec![ui::text::body(t, cx.text("workflows.cbom.none_found")).color(t.colors.text_muted)]
    } else {
        assets
    };
    let content = col()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.inset)
        .gap(tk.inset)
        .child(form::group(
            cx,
            "workflows-cbom-summary",
            cx.text("workflows.cbom.readiness"),
            None,
            [summary],
        ))
        .child(form::group(
            cx,
            "workflows-cbom-recs",
            cx.text("workflows.cbom.migration"),
            None,
            recs,
        ))
        .child(form::group(
            cx,
            "workflows-cbom-assets",
            &found,
            None,
            assets,
        ));
    col()
        .key("workflows-cbom-report")
        .w_full()
        .h_full()
        .fade_scroll_y(cx, "workflows-cbom-report-scroll", ui::Surface::Island)
        .child(content)
}

/// Copies the report shown now.
pub(super) fn copy_cbom_json(app: &mut App, act: &mut Act) {
    let Some(analysis) = &app.workflows.cbom_report else {
        return;
    };
    act.copy(analysis.json.to_string());
    app.toast(Tone::Success, app.text("workflows.cbom.copied"));
}

fn view_cbom_asset(cx: &Cx, idx: usize, asset: &CryptoAssetFinding) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (posture, tone) = posture_key_tone(asset.posture);
    col()
        .key(format!("workflows-cbom-asset-{idx}"))
        .w_full()
        .gap(space::XXS)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::text::body_strong(t, asset.algorithm.as_str())
                        .min_w(0.0)
                        .grow(1.0)
                        .tooltip(asset.algorithm.clone()),
                )
                .child(
                    ui::text::label(t, cx.text(posture))
                        .color(tone_ink(t, tone))
                        .shrink(0.0),
                ),
        )
        .child(
            ui::text::body(t, asset.fips_target.clone())
                .color(t.colors.text_muted)
                .w_full()
                .min_w(0.0),
        )
        .child(
            ui::text::data_muted(t, asset.location.clone())
                .w_full()
                .min_w(0.0)
                .tooltip(asset.location.clone()),
        )
}
