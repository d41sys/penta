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

pub(super) fn view_cbom(app: &App, cx: &Cx, size: Size, pane_w: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.workflows;

    let loc_w = if size == Size::Compact { 160.0 } else { 220.0 };
    let location = ui::field(
        cx,
        "workflows-cbom-location",
        "Source location",
        st.cbom_location.clone(),
    )
    .placeholder("Source, e.g. nginx.conf")
    .on_change(|s: &mut App, _, v| s.workflows.cbom_location = v)
    .build(cx)
    .w(loc_w);
    let sample_label = "Load sample";
    let sample = ui::button(cx, "workflows-cbom-sample", sample_label, Kind::Quiet)
        .on_press(|s: &mut App, _| {
            s.workflows.cbom_input = DEFAULT_CBOM_INPUT.to_string();
            s.workflows.cbom_location = "editor".to_string();
            run_cbom_analysis(s);
        })
        .build(cx);
    let bar = ui::toolbar("workflows-cbom-toolbar", pane_w)
        .start(Item::new(location, loc_w))
        .start(
            Item::new(sample, ui::control_w(cx.theme(), sample_label, false)).fold(
                1,
                MenuOption::new(sample_label).on_press(|s: &mut App, _| {
                    s.workflows.cbom_input = DEFAULT_CBOM_INPUT.to_string();
                    s.workflows.cbom_location = "editor".to_string();
                    run_cbom_analysis(s);
                }),
            ),
        );

    let input = ui::part("workflows-cbom-config")
        .title("Configuration")
        .well(
            ui::text_area(
                "workflows-cbom-input",
                "Configuration or CBOM text",
                st.cbom_input.clone(),
            )
            .placeholder("Paste TLS, SSH or certificate configuration…")
            .mono()
            .fill()
            .on_change(|s: &mut App, _, v| s.workflows.cbom_input = v)
            .build(cx),
        )
        .build(t);

    let mut report = ui::part("workflows-cbom-report-part").title("Report");
    if st.cbom_report.is_some() {
        report = report.actions([ui::segmented(
            "workflows-cbom-view",
            "Report view",
            ["Report", "CycloneDX JSON"],
        )
        .selected(Some(usize::from(st.cbom_show_json)))
        .on_select(|s: &mut App, _, i| s.workflows.cbom_show_json = i == 1)
        .build(cx)]);
    }
    let report = match &st.cbom_report {
        None => report.body([ui::empty_state(
            cx,
            "workflows-cbom-empty",
            "No CBOM report yet",
            Some("Paste configuration in the Configuration part, then analyze it to rate its post-quantum readiness."),
            Some(
                ui::button(cx, "workflows-cbom-analyze", "Analyze", Kind::Quiet)
                    .icon(Builtin::Play)
                    .disabled(st.cbom_input.trim().is_empty())
                    .on_press(|s: &mut App, _| run_cbom_analysis(s))
                    .build(cx),
            ),
        )]),
        Some(a) if st.cbom_show_json => report.well(
            ui::code_view(
                "workflows-cbom-json-view",
                Arc::clone(&a.json),
                a.json_version,
            )
            .build(cx),
        ),
        Some(a) => report.body([view_cbom_report(cx, size, &a.report)]),
    }
    .build(t);

    let compact = size == Size::Compact;
    let split = ui::split(
        "workflows-cbom-split",
        "Drag to resize",
        &st.splits.get("workflows-cbom-split"),
        app.body_span(cx, Pane::Workflows),
    )
    .stack(compact)
    .initial(if compact { 0.4 } else { 0.5 })
    .build(cx, input, report, |s| {
        s.workflows.splits.at("workflows-cbom-split")
    })
    .grow(1.0)
    .h(0.0);

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(bar.build(app, cx))
        .child(split)
}

fn view_cbom_report(cx: &Cx, size: Size, report: &CbomReadinessReport) -> El<App> {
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
    let summary = [
        form::row(
            cx,
            "workflows-cbom-score",
            size,
            "Quantum readiness",
            "",
            ui::text::figure(t, format!("{score}%")).color(tone_ink(t, score_tone)),
        ),
        form::row(
            cx,
            "workflows-cbom-pqc",
            size,
            "PQC ready",
            "",
            ui::text::figure(t, report.pqc_ready_count.to_string()),
        ),
        form::row(
            cx,
            "workflows-cbom-vulnerable",
            size,
            "Quantum vulnerable",
            "",
            ui::text::figure(t, report.quantum_vulnerable_count.to_string()),
        ),
        form::row(
            cx,
            "workflows-cbom-weak",
            size,
            "Deprecated or weak",
            "",
            ui::text::figure(t, report.deprecated_weak_count.to_string()),
        ),
    ];
    let recs: Vec<El<App>> = cbom_migration_recommendations(report)
        .into_iter()
        .enumerate()
        .map(|(i, rec)| {
            row()
                .key(format!("workflows-cbom-rec-{i}"))
                .w_full()
                .pad_xy(0.0, tk.gap)
                .child(ui::text::body(t, rec).min_w(0.0).grow(1.0))
        })
        .collect();
    let assets: Vec<El<App>> = report
        .assets
        .iter()
        .enumerate()
        .map(|(i, a)| view_cbom_asset(cx, i, a))
        .collect();
    let assets_section = if assets.is_empty() {
        col()
            .key("workflows-cbom-no-assets")
            .w_full()
            .gap(tk.gap)
            .child(ui::text::title(t, "Assets"))
            .child(
                ui::text::body(t, "No cryptographic primitive was found in the text.")
                    .color(t.colors.text_muted),
            )
    } else {
        form::section(
            cx,
            "workflows-cbom-assets",
            "Assets",
            Some(&format!("{} found.", assets.len())),
            assets,
        )
    };
    col()
        .key("workflows-cbom-report")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "workflows-cbom-report-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(form::section(
            cx,
            "workflows-cbom-summary",
            "Readiness",
            None,
            summary,
        ))
        .child(form::section(
            cx,
            "workflows-cbom-recs",
            "Migration",
            None,
            recs,
        ))
        .child(assets_section)
}

/// Copies the report shown now.
pub(super) fn copy_cbom_json(app: &mut App, act: &mut Act) {
    let Some(analysis) = &app.workflows.cbom_report else {
        return;
    };
    act.copy(analysis.json.to_string());
    app.toast(Tone::Success, "Copied CycloneDX 1.6 CBOM JSON.");
}

fn view_cbom_asset(cx: &Cx, idx: usize, asset: &CryptoAssetFinding) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (posture, tone) = posture_label_tone(asset.posture);
    col()
        .key(format!("workflows-cbom-asset-{idx}"))
        .w_full()
        .pad_xy(0.0, tk.gap)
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
                    ui::text::label(t, posture)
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
