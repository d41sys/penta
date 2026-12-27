//! The two analyzers that read pasted JSON: the data-lineage analysis (Inventory's Lineage
//! view: surfaces, flows, LINDDUN threats, AI training alerts, a data-flow diagram) and the
//! pre-consent tracker audit (PII in traffic's second view). Each has its input on the left
//! and its assessment on the right; an empty input offers a sample to insert.

use std::rc::Rc;

use domain::PrivacyEvidencePackInput;
use protect::{PrivacyLineageReport, analyze_privacy_lineage, parse_privacy_lineage_input_json};
use proxy::{PreConsentAuditReport, PreConsentExchange, audit_pre_consent_traffic};
use weft::kit::{CodeEditor, MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, TextAlign, Theme, col};

use super::evidence::{
    ai_governance_alerts, audit_category_key, audit_severity_key, audit_severity_tone,
    consent_basis_key, consent_basis_tone, linddun_key, lineage_severity_key,
    lineage_severity_tone,
};
use super::model::label_key;
use super::samples::{sample_pre_consent_exchanges_json, sample_privacy_lineage_json};
use crate::App;
use crate::i18n::text;
use crate::panes::Pane;
use ui::grid::{self as cells, Col, Ink, Table};
use ui::tool::{detail, note, preview, region, result_scroll, summary, tone_ink};
use ui::{self, Held, Kind};

#[derive(Default)]
pub(super) struct State {
    input: String,
    report: Option<Rc<Held<PrivacyLineageReport>>>,
    sel: usize,
    error: Option<String>,
    split: ui::SplitState,

    pc_input: String,
    pc_report: Option<PreConsentAuditReport>,
    pc_sel: usize,
    pc_error: Option<String>,
    pc_split: ui::SplitState,
}

// ---- Actions ------------------------------------------------------------------------------

fn analyze(app: &mut App) {
    let st = &mut app.privacy.lineage;
    match parse_privacy_lineage_input_json(&st.input).and_then(|i| analyze_privacy_lineage(&i)) {
        Ok(report) => {
            st.report = Some(Held::new(report));
            st.sel = 0;
            st.error = None;
        }
        Err(e) => {
            st.report = None;
            st.error = Some(e.to_string());
        }
    }
}

fn insert_lineage(app: &mut App, hardened: bool) {
    app.privacy.lineage.input = sample_privacy_lineage_json(hardened);
    analyze(app);
}

fn audit(app: &mut App) {
    let st = &mut app.privacy.lineage;
    match serde_json::from_str::<Vec<PreConsentExchange>>(&st.pc_input) {
        Ok(exchanges) => {
            st.pc_report = Some(audit_pre_consent_traffic(&exchanges));
            st.pc_sel = 0;
            st.pc_error = None;
        }
        Err(e) => {
            st.pc_report = None;
            let words = app.format("privacy.audit.not_a_list", &[("e", &e)]);
            app.privacy.lineage.pc_error = Some(words);
        }
    }
}

fn insert_capture(app: &mut App, compliant: bool) {
    app.privacy.lineage.pc_input = sample_pre_consent_exchanges_json(compliant);
    audit(app);
}

/// Writes the analysis's shadow-PII count into the evidence pack on the Exports tab.
fn send_to_exports(app: &mut App) {
    let Some(count) = app
        .privacy
        .lineage
        .report
        .as_ref()
        .map(|r| r.shadow_pii_flow_count)
    else {
        app.toast(Tone::Warning, app.text("privacy.lineage.analyze_first"));
        return;
    };
    match serde_json::from_str::<PrivacyEvidencePackInput>(app.privacy.exports.pack_text()) {
        Ok(mut pack) => {
            pack.shadow_pii_count = count;
            match serde_json::to_string_pretty(&pack) {
                Ok(pretty) => {
                    app.privacy.exports.set_pack(pretty);
                    app.toast(
                        Tone::Success,
                        app.format("privacy.lineage.count_put", &[("count", &count)]),
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("privacy.lineage.pack_not_written", &[("e", &e)]),
                ),
            }
        }
        Err(e) => app.toast(
            Tone::Danger,
            app.format("privacy.lineage.pack_invalid", &[("e", &e)]),
        ),
    }
}

// ---- Shared pieces ------------------------------------------------------------------------

fn risk_tone(score: u8) -> Tone {
    if score >= 75 {
        Tone::Danger
    } else if score >= 40 {
        Tone::Warning
    } else {
        Tone::Success
    }
}

fn table_head(cx: &Cx, key: &str, title: &str) -> El<App> {
    ui::section_header(cx, key, title, std::iter::empty::<El<App>>())
}

fn input_region(cx: &Cx, key: &str, title: &str, editor: CodeEditor<App>) -> El<App> {
    let t = cx.theme();
    region(
        key,
        t,
        ui::part::title_strip(t, &format!("{key}-strip"), Some(title), None, None, []),
        [ui::code_editor(cx, &format!("{key}-code"), editor)],
    )
}

// ---- Lineage ------------------------------------------------------------------------------

/// The Lineage view's header tools: Analyze, and the samples in More.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.privacy.lineage;
    tools
        .more(
            MenuOption::new(cx.text("privacy.lineage.insert_multi"))
                .on_press(|a: &mut App, _| insert_lineage(a, false)),
        )
        .more(
            MenuOption::new(cx.text("privacy.lineage.insert_hardened"))
                .on_press(|a: &mut App, _| insert_lineage(a, true)),
        )
        .more(
            MenuOption::new(cx.text("privacy.lineage.put_count"))
                .disabled(st.report.is_none())
                .on_press(|a: &mut App, _| send_to_exports(a)),
        )
        .primary(
            "privacy-lineage-run",
            cx.text("privacy.lineage.analyze"),
            Some(Builtin::Play),
            st.input.trim().is_empty(),
            |a: &mut App, _| analyze(a),
        )
}

/// The Pre-consent audit's header tools: Audit, and the samples in More.
pub(super) fn preconsent_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    tools
        .more(
            MenuOption::new(cx.text("privacy.audit.insert_violations"))
                .on_press(|a: &mut App, _| insert_capture(a, false)),
        )
        .more(
            MenuOption::new(cx.text("privacy.audit.insert_compliant"))
                .on_press(|a: &mut App, _| insert_capture(a, true)),
        )
        .primary(
            "privacy-preconsent-run",
            cx.text("privacy.audit.run"),
            Some(Builtin::Play),
            app.privacy.lineage.pc_input.trim().is_empty(),
            |a: &mut App, _| audit(a),
        )
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.privacy.lineage;
    let width = app.pane_width(cx, Pane::Privacy);
    let input = input_region(
        cx,
        "privacy-lineage-input",
        cx.text("privacy.lineage.surfaces_json"),
        CodeEditor::new(
            "privacy-lineage-editor",
            cx.text("privacy.lineage.editor"),
            st.input.as_str(),
        )
        .language("json")
        .on_change(|a: &mut App, _, v| a.privacy.lineage.input = v),
    );
    let split = ui::split(
        "privacy-lineage-split",
        cx.text("privacy.lineage.resize"),
        &st.split,
        (width, app.body_box(cx, Pane::Privacy).1),
    )
    .list_detail(280.0, 320.0);
    let rw = split.layout().second.0;
    let result = lineage_result(app, cx, rw);
    let body = split
        .build(cx, input, result, |s| &mut s.privacy.lineage.split)
        .w_full()
        .grow(1.0)
        .h(0.0);
    let mut out = col().key("privacy-lineage-root").w_full().h_full();
    if app.privacy.demo {
        out = out.child(super::demo_line(cx));
    }
    out.child(body)
}

fn lineage_result(app: &App, cx: &Cx, rw: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.privacy.lineage;
    let mut trailing = Vec::new();
    let mut scroll = result_scroll(cx, "privacy-lineage-scroll");
    if let Some(e) = &st.error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "privacy-lineage-error",
            e,
            |a: &mut App, _| analyze(a),
        ));
    }
    let Some(report) = &st.report else {
        if st.error.is_none() {
            return region(
                "privacy-lineage-result",
                t,
                ui::part::title_strip(
                    t,
                    "privacy-lineage-result-strip",
                    Some(cx.text("privacy.lineage.assessment")),
                    None,
                    None,
                    [],
                ),
                [ui::empty_state(
                    cx,
                    "privacy-lineage-empty",
                    cx.text("privacy.lineage.empty_title"),
                    Some(cx.text("privacy.lineage.empty_body")),
                    Some(
                        ui::button(
                            cx,
                            "privacy-lineage-sample",
                            cx.text("privacy.load_demo"),
                            Kind::Ghost,
                        )
                        .on_press(|a: &mut App, _| insert_lineage(a, false))
                        .build(cx),
                    ),
                )],
            );
        }
        return region(
            "privacy-lineage-result",
            t,
            ui::part::title_strip(
                t,
                "privacy-lineage-result-strip",
                Some(cx.text("privacy.lineage.assessment")),
                None,
                None,
                [],
            ),
            [scroll],
        );
    };
    trailing.push(ui::tag(
        cx,
        cx.format(
            "privacy.lineage.risk",
            &[("score", &report.overall_risk_score)],
        ),
        risk_tone(report.overall_risk_score),
    ));
    let alarm = |n: usize| if n > 0 { Tone::Danger } else { Tone::Success };
    scroll = scroll.child(summary(
        cx,
        "privacy-lineage-metrics",
        [
            (
                cx.text("privacy.lineage.workspace"),
                report.workspace_name.clone(),
                Tone::Neutral,
            ),
            (
                cx.text("privacy.lineage.surfaces"),
                report.surfaces_analyzed.to_string(),
                Tone::Neutral,
            ),
            (
                cx.text("privacy.lineage.flows"),
                report.flows.len().to_string(),
                Tone::Neutral,
            ),
            (
                cx.text("privacy.lineage.shadow_flows"),
                report.shadow_pii_flow_count.to_string(),
                alarm(report.shadow_pii_flow_count),
            ),
            (
                cx.text("privacy.lineage.ai_alerts"),
                report.ai_training_violation_count.to_string(),
                alarm(report.ai_training_violation_count),
            ),
            (
                cx.text("privacy.findings"),
                report.findings.len().to_string(),
                Tone::Neutral,
            ),
        ],
    ));
    scroll = scroll.child(table_head(
        cx,
        "privacy-findings-head",
        cx.text("privacy.findings"),
    ));
    if report.findings.is_empty() {
        scroll = scroll.child(note(
            cx,
            "privacy-findings-empty",
            cx.text("privacy.lineage.no_threat"),
            None,
        ));
    } else {
        let sel = st.sel.min(report.findings.len() - 1);
        scroll = scroll.child(ui::memo_block(
            cx,
            "privacy-findings",
            report,
            &[sel as u64, u64::from(rw.to_bits())],
            move |t, r| findings_table(t, r, sel, rw),
        ));
        if let Some(f) = report.findings.get(sel) {
            let refs = f.compliance_refs.join(", ");
            scroll = scroll.child(detail(
                cx,
                "privacy-finding-detail",
                &f.title,
                &[
                    ("", &f.summary),
                    (cx.text("privacy.lineage.remediation"), &f.remediation),
                    (cx.text("privacy.lineage.references"), &refs),
                ],
            ));
        }
    }
    scroll = scroll.child(table_head(
        cx,
        "privacy-flows-head",
        cx.text("privacy.lineage.data_flows"),
    ));
    if report.flows.is_empty() {
        scroll = scroll.child(note(
            cx,
            "privacy-flows-empty",
            cx.text("privacy.lineage.no_flows"),
            None,
        ));
    } else {
        scroll = scroll.child(ui::memo_block(
            cx,
            "privacy-flows",
            report,
            &[u64::from(rw.to_bits())],
            move |t, r| flows_table(t, r, rw),
        ));
    }
    scroll = scroll
        .child(table_head(
            cx,
            "privacy-linddun-head",
            cx.text("privacy.lineage.linddun"),
        ))
        .child(ui::memo_block(
            cx,
            "privacy-linddun-matrix",
            report,
            &[u64::from(rw.to_bits())],
            move |t, r| linddun_table(t, r, rw),
        ));
    scroll = scroll.child(table_head(
        cx,
        "privacy-ai-gov-head",
        cx.text("privacy.lineage.ai_data"),
    ));
    if ai_governance_alerts(report).is_empty() {
        scroll = scroll.child(note(
            cx,
            "privacy-ai-gov-clean",
            cx.text("privacy.lineage.ai_clean"),
            None,
        ));
    } else {
        scroll = scroll.child(ui::memo_block(
            cx,
            "privacy-ai-gov-alerts",
            report,
            &[u64::from(rw.to_bits())],
            move |t, r| ai_alerts_table(t, r, rw),
        ));
    }
    let copy = report.mermaid_dfd.clone();
    scroll = scroll
        .child(ui::section_header(
            cx,
            "privacy-mermaid-head",
            cx.text("privacy.lineage.diagram"),
            [ui::icon_button(
                cx,
                "privacy-copy-mermaid",
                cx.text("privacy.lineage.copy_diagram"),
                Builtin::Copy,
            )
            .on_press(move |a: &mut App, act: &mut Act| {
                act.copy(copy.clone());
                a.toast(Tone::Success, a.text("privacy.lineage.diagram_copied"));
            })
            .build(cx)],
        ))
        .child(preview(cx, "privacy-mermaid-panel", &report.mermaid_dfd));
    region(
        "privacy-lineage-result",
        t,
        ui::part::title_strip(
            t,
            "privacy-lineage-result-strip",
            Some(cx.text("privacy.lineage.assessment")),
            None,
            None,
            trailing,
        ),
        [scroll],
    )
}

fn findings_table(t: &Theme, r: &PrivacyLineageReport, sel: usize, rw: f32) -> El<App> {
    let ink = Ink::under_strip(t, ui::Surface::Island);
    let lines = r
        .findings
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            cells::Line::new(
                format!("privacy-finding-{idx}"),
                vec![
                    cells::words(
                        &ink,
                        text(lineage_severity_key(f.severity)),
                        tone_ink(t, lineage_severity_tone(f.severity)),
                    ),
                    cells::words(&ink, surface_name(&f.surface), ink.body),
                    cells::words(&ink, f.title.as_str(), ink.body),
                    cells::mono(&ink, f.location.as_str(), ink.body),
                ],
            )
            .chosen(idx == sel, move |a: &mut App| a.privacy.lineage.sel = idx)
        })
        .collect();
    Table::new(
        &ink,
        &[
            Col::text(&text("privacy.col.severity"), 104.0),
            Col::text(&text("privacy.col.surface"), 140.0).drops(2),
            Col::fill(&text("privacy.col.finding"), 160.0),
            Col::text(&text("privacy.col.location"), 160.0).drops(3),
        ],
    )
    .fit(rw)
    .block("privacy-findings", lines)
}

fn flows_table(t: &Theme, r: &PrivacyLineageReport, rw: f32) -> El<App> {
    let ink = Ink::under_strip(t, ui::Surface::Island);
    let lines = r
        .flows
        .iter()
        .enumerate()
        .map(|(idx, flow)| {
            let pii = flow
                .pii_categories
                .iter()
                .map(|c| text(label_key(*c)))
                .collect::<Vec<_>>()
                .join(", ");
            cells::Line::new(
                format!("privacy-flow-{idx}"),
                vec![
                    cells::mono(
                        &ink,
                        format!("{} -> {}", flow.source, flow.destination),
                        ink.body,
                    ),
                    cells::words(
                        &ink,
                        text(consent_basis_key(flow.legal_basis)),
                        tone_ink(t, consent_basis_tone(flow.legal_basis)),
                    ),
                    cells::words(&ink, pii, ink.body),
                    cells::data(
                        &ink,
                        flow.risk_score.to_string(),
                        tone_ink(t, risk_tone(flow.risk_score)),
                    )
                    .text_align(TextAlign::End),
                    cells::words(
                        &ink,
                        text(if flow.shadow_pii {
                            "privacy.lineage.shadow"
                        } else {
                            "privacy.lineage.declared"
                        }),
                        if flow.shadow_pii {
                            tone_ink(t, Tone::Danger)
                        } else {
                            ink.body
                        },
                    ),
                ],
            )
        })
        .collect();
    Table::new(
        &ink,
        &[
            Col::fill(&text("privacy.col.flow"), 160.0),
            Col::text(&text("privacy.col.legal_basis"), 112.0),
            Col::text(&text("privacy.col.personal_data"), 140.0).drops(2),
            Col::num(&text("privacy.risk_word"), 56.0),
            Col::text(&text("ui.status"), 80.0).drops(1),
        ],
    )
    .fit(rw)
    .block("privacy-flows", lines)
}

fn linddun_table(t: &Theme, r: &PrivacyLineageReport, rw: f32) -> El<App> {
    let ink = Ink::under_strip(t, ui::Surface::Island);
    let lines = r
        .linddun_matrix
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let (words, tone) = item.max_severity.map_or(("ui.none", Tone::Success), |s| {
                (lineage_severity_key(s), lineage_severity_tone(s))
            });
            cells::Line::new(
                format!("privacy-linddun-cell-{idx}"),
                vec![
                    cells::words(&ink, text(linddun_key(item.category)), ink.body),
                    cells::figure(&ink, item.finding_count.to_string()),
                    cells::words(&ink, text(words), tone_ink(t, tone)),
                ],
            )
        })
        .collect();
    Table::new(
        &ink,
        &[
            Col::fill(&text("privacy.col.category"), 120.0),
            Col::num(&text("privacy.findings"), 80.0).drops(1),
            Col::text(&text("privacy.col.highest"), 128.0),
        ],
    )
    .fit(rw)
    .block("privacy-linddun-matrix", lines)
}

fn ai_alerts_table(t: &Theme, r: &PrivacyLineageReport, rw: f32) -> El<App> {
    let ink = Ink::under_strip(t, ui::Surface::Island);
    let lines = ai_governance_alerts(r)
        .iter()
        .enumerate()
        .map(|(idx, a)| {
            cells::Line::new(
                format!("privacy-ai-alert-{idx}"),
                vec![
                    cells::words(
                        &ink,
                        text(lineage_severity_key(a.severity)),
                        tone_ink(t, lineage_severity_tone(a.severity)),
                    ),
                    cells::mono(&ink, a.location.as_str(), ink.body),
                    cells::words(&ink, a.summary.as_str(), ink.body),
                ],
            )
        })
        .collect();
    Table::new(
        &ink,
        &[
            Col::text(&text("privacy.col.severity"), 104.0),
            Col::text(&text("privacy.col.location"), 180.0).drops(1),
            Col::fill(&text("privacy.col.alert"), 160.0),
        ],
    )
    .fit(rw)
    .block("privacy-ai-gov-alerts", lines)
}

// ---- Pre-consent audit --------------------------------------------------------------------

/// PII in traffic's second view: the tracker audit of a pasted capture.
pub(super) fn preconsent(app: &App, cx: &Cx) -> El<App> {
    let st = &app.privacy.lineage;
    let width = app.pane_width(cx, Pane::Privacy);
    let input = input_region(
        cx,
        "privacy-preconsent-input",
        cx.text("privacy.audit.captured"),
        CodeEditor::new(
            "privacy-preconsent-editor",
            cx.text("privacy.audit.editor"),
            st.pc_input.as_str(),
        )
        .language("json")
        .on_change(|a: &mut App, _, v| a.privacy.lineage.pc_input = v),
    );
    let split = ui::split(
        "privacy-preconsent-split",
        cx.text("privacy.audit.resize"),
        &st.pc_split,
        (width, app.body_box(cx, Pane::Privacy).1),
    )
    .list_detail(280.0, 320.0);
    let rw = split.layout().second.0;
    let result = preconsent_result(app, cx, rw);
    let body = split
        .build(cx, input, result, |s| &mut s.privacy.lineage.pc_split)
        .w_full()
        .grow(1.0)
        .h(0.0);
    col()
        .key("privacy-preconsent-root")
        .w_full()
        .h_full()
        .child(body)
}

fn preconsent_result(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    let st = &app.privacy.lineage;
    let strip = || {
        ui::part::title_strip(
            t,
            "privacy-preconsent-result-strip",
            Some(cx.text("privacy.findings")),
            None,
            None,
            [],
        )
    };
    let mut scroll = result_scroll(cx, "privacy-preconsent-scroll");
    if let Some(e) = &st.pc_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "privacy-preconsent-error",
            e,
            |a: &mut App, _| audit(a),
        ));
    }
    let Some(report) = &st.pc_report else {
        if st.pc_error.is_none() {
            return region(
                "privacy-preconsent-result",
                t,
                strip(),
                [ui::empty_state(
                    cx,
                    "privacy-preconsent-empty",
                    cx.text("privacy.audit.empty_title"),
                    Some(cx.text("privacy.audit.empty_body")),
                    Some(
                        ui::button(
                            cx,
                            "privacy-preconsent-sample",
                            cx.text("privacy.load_demo"),
                            Kind::Ghost,
                        )
                        .on_press(|a: &mut App, _| insert_capture(a, false))
                        .build(cx),
                    ),
                )],
            );
        }
        return region("privacy-preconsent-result", t, strip(), [scroll]);
    };
    let alarm = |n: usize, tone: Tone| if n > 0 { tone } else { Tone::Success };
    scroll = scroll.child(summary(
        cx,
        "privacy-preconsent-metrics",
        [
            (
                cx.text("privacy.exchanges"),
                report.exchanges_scanned.to_string(),
                Tone::Neutral,
            ),
            (
                cx.text("privacy.audit.trackers"),
                report.tracker_beacon_count.to_string(),
                alarm(report.tracker_beacon_count, Tone::Danger),
            ),
            (
                cx.text("privacy.audit.cookies"),
                report.tracking_cookie_count.to_string(),
                alarm(report.tracking_cookie_count, Tone::Warning),
            ),
            (
                cx.text("privacy.audit.leaks"),
                report.pii_leak_count.to_string(),
                alarm(report.pii_leak_count, Tone::Danger),
            ),
            (
                cx.text("privacy.audit.fingerprinting"),
                report.fingerprinting_count.to_string(),
                alarm(report.fingerprinting_count, Tone::Warning),
            ),
            (
                cx.text("privacy.audit.reidentification"),
                report.reidentification_count.to_string(),
                alarm(report.reidentification_count, Tone::Warning),
            ),
        ],
    ));
    if report.findings.is_empty() {
        scroll = scroll.child(note(
            cx,
            "privacy-preconsent-clean",
            cx.text("privacy.audit.clean"),
            None,
        ));
    } else {
        let sel = st.pc_sel.min(report.findings.len() - 1);
        let lines = report
            .findings
            .iter()
            .enumerate()
            .map(|(idx, f)| {
                cells::Line::new(
                    format!("privacy-preconsent-finding-{idx}"),
                    vec![
                        cells::words(
                            &ink,
                            cx.text(audit_severity_key(f.severity)),
                            tone_ink(t, audit_severity_tone(f.severity)),
                        ),
                        cells::words(&ink, cx.text(audit_category_key(f.category)), ink.body),
                        cells::mono(&ink, f.rule_id.as_str(), ink.body),
                        cells::words(&ink, f.title.as_str(), ink.body),
                    ],
                )
                .chosen(idx == sel, move |a: &mut App| {
                    a.privacy.lineage.pc_sel = idx
                })
            })
            .collect();
        scroll = scroll.child(
            Table::new(
                &ink,
                &[
                    Col::text(cx.text("privacy.col.severity"), 104.0),
                    Col::text(cx.text("privacy.col.category"), 132.0).drops(1),
                    Col::text(cx.text("privacy.col.rule"), 176.0).drops(2),
                    Col::fill(cx.text("privacy.col.finding"), 160.0),
                ],
            )
            .fit(width)
            .block("privacy-preconsent-findings", lines),
        );
        if let Some(f) = report.findings.get(sel) {
            scroll = scroll.child(detail(
                cx,
                "privacy-preconsent-detail",
                &f.title,
                &[
                    ("", &f.detail),
                    (
                        cx.text("privacy.audit.evidence_redacted"),
                        &f.evidence_redacted,
                    ),
                    ("URL", &f.url),
                ],
            ));
        }
    }
    region("privacy-preconsent-result", t, strip(), [scroll])
}

/// A lineage surface as a person reads it ("http_llm_payload" is "HTTP LLM payload").
fn surface_name(raw: &str) -> String {
    ui::text::capitalize(&raw.replace('_', " "))
        .replace("Http", "HTTP")
        .replace("llm", "LLM")
}
