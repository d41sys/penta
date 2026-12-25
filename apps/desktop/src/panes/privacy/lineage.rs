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
    ai_governance_alerts, audit_category_label, audit_severity_label, audit_severity_tone,
    consent_basis_label, consent_basis_tone, linddun_label, lineage_severity_label,
    lineage_severity_tone,
};
use super::model::label;
use super::samples::{sample_pre_consent_exchanges_json, sample_privacy_lineage_json};
use super::traffic;
use crate::App;
use crate::panes::Pane;
use ui::grid::{self as cells, Col, Ink, Table};
use ui::tool::{detail, note, preview, region, result_scroll, summary, tone_ink};
use ui::{self, Held, Item, Kind};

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
            st.pc_error = Some(format!("This is not a list of captured exchanges: {e}"));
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
        app.toast(Tone::Warning, "Analyze the surfaces first.");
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
                        format!("Put shadow_pii_count={count} into the evidence pack."),
                    );
                }
                Err(e) => app.toast(Tone::Danger, format!("Could not write the pack: {e}")),
            }
        }
        Err(e) => app.toast(
            Tone::Danger,
            format!("The evidence pack on the Exports tab is not valid JSON for a pack: {e}"),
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

fn run_button(cx: &Cx, key: &str, words: &str, disabled: bool, f: fn(&mut App)) -> Item<App> {
    Item::new(
        ui::button(cx, key, words, Kind::Primary)
            .icon(Builtin::Play)
            .disabled(disabled)
            .on_press(move |app: &mut App, _| f(app))
            .build(cx),
        ui::control_w(cx.theme(), words, true),
    )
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

/// Inventory's Lineage view; `switch` is the Records / Lineage switch at the start of its bar.
pub(super) fn view(app: &App, cx: &Cx, switch: Item<App>) -> El<App> {
    let st = &app.privacy.lineage;
    let width = app.pane_width(cx, Pane::Privacy);
    let bar = ui::toolbar("privacy-lineage-bar", width)
        .start(switch)
        .end(run_button(
            cx,
            "privacy-lineage-run",
            "Analyze",
            st.input.trim().is_empty(),
            analyze,
        ))
        .more(
            MenuOption::new("Insert the multi-surface sample")
                .on_press(|a: &mut App, _| insert_lineage(a, false)),
        )
        .more(
            MenuOption::new("Insert the hardened sample")
                .on_press(|a: &mut App, _| insert_lineage(a, true)),
        )
        .more(
            MenuOption::new("Put the shadow PII count into the evidence pack")
                .disabled(st.report.is_none())
                .on_press(|a: &mut App, _| send_to_exports(a)),
        )
        .build(app, cx);
    let input = input_region(
        cx,
        "privacy-lineage-input",
        "Data surfaces (JSON)",
        CodeEditor::new(
            "privacy-lineage-editor",
            "Privacy lineage input JSON",
            st.input.as_str(),
        )
        .language("json")
        .on_change(|a: &mut App, _, v| a.privacy.lineage.input = v),
    );
    let split = ui::split(
        "privacy-lineage-split",
        "Resize the input and the assessment",
        &st.split,
        (width, app.below_toolbar(cx, Pane::Privacy)),
    )
    .list_detail(280.0, 320.0);
    let rw = split.layout().second.0;
    let result = lineage_result(app, cx, rw);
    let body = split
        .build(cx, input, result, |s| &mut s.privacy.lineage.split)
        .w_full()
        .grow(1.0)
        .h(0.0);
    let mut out = col()
        .key("privacy-lineage-root")
        .w_full()
        .h_full()
        .child(bar);
    if app.privacy.demo {
        out = out.child(super::demo_banner(cx));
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
                    Some("Assessment"),
                    None,
                    None,
                    [],
                ),
                [ui::empty_state(
                    cx,
                    "privacy-lineage-empty",
                    "No analysis yet",
                    Some(
                        "Paste the data surfaces (SQL schemas, buckets, warehouses, source files, HTTP payloads) as JSON and press Analyze to map where personal data flows.",
                    ),
                    Some(
                        ui::button(
                            cx,
                            "privacy-lineage-sample",
                            "Load demo data",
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
                Some("Assessment"),
                None,
                None,
                [],
            ),
            [scroll],
        );
    };
    trailing.push(ui::tag(
        cx,
        format!("Risk {} of 100", report.overall_risk_score),
        risk_tone(report.overall_risk_score),
    ));
    let alarm = |n: usize| if n > 0 { Tone::Danger } else { Tone::Success };
    scroll = scroll.child(summary(
        cx,
        "privacy-lineage-metrics",
        [
            ("Workspace", report.workspace_name.clone(), Tone::Neutral),
            (
                "Surfaces",
                report.surfaces_analyzed.to_string(),
                Tone::Neutral,
            ),
            ("Flows", report.flows.len().to_string(), Tone::Neutral),
            (
                "Shadow PII flows",
                report.shadow_pii_flow_count.to_string(),
                alarm(report.shadow_pii_flow_count),
            ),
            (
                "AI training alerts",
                report.ai_training_violation_count.to_string(),
                alarm(report.ai_training_violation_count),
            ),
            ("Findings", report.findings.len().to_string(), Tone::Neutral),
        ],
    ));
    scroll = scroll.child(table_head(cx, "privacy-findings-head", "Findings"));
    if report.findings.is_empty() {
        scroll = scroll.child(note(
            cx,
            "privacy-findings-empty",
            "No privacy threat in the analyzed surfaces.",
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
                    ("Remediation", &f.remediation),
                    ("References", &refs),
                ],
            ));
        }
    }
    scroll = scroll.child(table_head(cx, "privacy-flows-head", "Data flows"));
    if report.flows.is_empty() {
        scroll = scroll.child(note(
            cx,
            "privacy-flows-empty",
            "No unmasked personal data flows between the analyzed surfaces.",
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
        .child(table_head(cx, "privacy-linddun-head", "LINDDUN threats"))
        .child(ui::memo_block(
            cx,
            "privacy-linddun-matrix",
            report,
            &[u64::from(rw.to_bits())],
            move |t, r| linddun_table(t, r, rw),
        ));
    scroll = scroll.child(table_head(cx, "privacy-ai-gov-head", "AI training data"));
    if ai_governance_alerts(report).is_empty() {
        scroll = scroll.child(note(
            cx,
            "privacy-ai-gov-clean",
            "No unconsented or unmasked personal data reaches an AI training pipeline.",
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
            "Data-flow diagram (Mermaid)",
            [
                ui::icon_button(cx, "privacy-copy-mermaid", "Copy diagram", Builtin::Copy)
                    .on_press(move |a: &mut App, act: &mut Act| {
                        act.copy(copy.clone());
                        a.toast(Tone::Success, "Copied the Mermaid data-flow diagram.");
                    })
                    .build(cx),
            ],
        ))
        .child(preview(cx, "privacy-mermaid-panel", &report.mermaid_dfd));
    region(
        "privacy-lineage-result",
        t,
        ui::part::title_strip(
            t,
            "privacy-lineage-result-strip",
            Some("Assessment"),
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
                        lineage_severity_label(f.severity),
                        tone_ink(t, lineage_severity_tone(f.severity)),
                    ),
                    cells::words(
                        &ink,
                        surface_name(&f.surface),
                        ink.body,
                    ),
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
            Col::text("Severity", 96.0),
            Col::text("Surface", 140.0).drops(2),
            Col::fill("Finding", 160.0),
            Col::text("Location", 160.0).drops(3),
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
                .map(|c| label(*c))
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
                        consent_basis_label(flow.legal_basis),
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
                        if flow.shadow_pii {
                            "Shadow"
                        } else {
                            "Declared"
                        },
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
            Col::fill("Flow", 160.0),
            Col::text("Legal basis", 112.0),
            Col::text("Personal data", 140.0).drops(2),
            Col::num("Risk", 56.0),
            Col::text("Status", 80.0).drops(1),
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
            let (words, tone) = item.max_severity.map_or(("None", Tone::Success), |s| {
                (lineage_severity_label(s), lineage_severity_tone(s))
            });
            cells::Line::new(
                format!("privacy-linddun-cell-{idx}"),
                vec![
                    cells::words(&ink, linddun_label(item.category), ink.body),
                    cells::figure(&ink, item.finding_count.to_string()),
                    cells::words(&ink, words, tone_ink(t, tone)),
                ],
            )
        })
        .collect();
    Table::new(
        &ink,
        &[
            Col::fill("Category", 120.0),
            Col::num("Findings", 80.0).drops(1),
            Col::text("Highest severity", 128.0),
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
                        lineage_severity_label(a.severity),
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
            Col::text("Severity", 96.0),
            Col::text("Location", 180.0).drops(1),
            Col::fill("Alert", 160.0),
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
    let bar = ui::toolbar("privacy-preconsent-bar", width)
        .start(traffic::switch(cx, traffic::View::PreConsent))
        .end(run_button(
            cx,
            "privacy-preconsent-run",
            "Audit",
            st.pc_input.trim().is_empty(),
            audit,
        ))
        .more(
            MenuOption::new("Insert a capture with violations")
                .on_press(|a: &mut App, _| insert_capture(a, false)),
        )
        .more(
            MenuOption::new("Insert a compliant capture")
                .on_press(|a: &mut App, _| insert_capture(a, true)),
        )
        .build(app, cx);
    let input = input_region(
        cx,
        "privacy-preconsent-input",
        "Captured exchanges before consent (JSON)",
        CodeEditor::new(
            "privacy-preconsent-editor",
            "Pre-consent exchanges JSON",
            st.pc_input.as_str(),
        )
        .language("json")
        .on_change(|a: &mut App, _, v| a.privacy.lineage.pc_input = v),
    );
    let split = ui::split(
        "privacy-preconsent-split",
        "Resize the capture and the findings",
        &st.pc_split,
        (width, app.below_toolbar(cx, Pane::Privacy)),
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
        .child(bar)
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
            Some("Findings"),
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
                    "No audit yet",
                    Some(
                        "Paste the exchanges captured before a visitor gave consent, as JSON, and press Audit to look for trackers, tracking cookies, personal data in URLs and fingerprinting.",
                    ),
                    Some(
                        ui::button(
                            cx,
                            "privacy-preconsent-sample",
                            "Load demo data",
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
                "Exchanges",
                report.exchanges_scanned.to_string(),
                Tone::Neutral,
            ),
            (
                "Trackers",
                report.tracker_beacon_count.to_string(),
                alarm(report.tracker_beacon_count, Tone::Danger),
            ),
            (
                "Cookies",
                report.tracking_cookie_count.to_string(),
                alarm(report.tracking_cookie_count, Tone::Warning),
            ),
            (
                "PII leaks",
                report.pii_leak_count.to_string(),
                alarm(report.pii_leak_count, Tone::Danger),
            ),
            (
                "Fingerprinting",
                report.fingerprinting_count.to_string(),
                alarm(report.fingerprinting_count, Tone::Warning),
            ),
            (
                "Re-identification",
                report.reidentification_count.to_string(),
                alarm(report.reidentification_count, Tone::Warning),
            ),
        ],
    ));
    if report.findings.is_empty() {
        scroll = scroll.child(note(
            cx,
            "privacy-preconsent-clean",
            "No tracker, cookie, personal data leak or fingerprinting before consent.",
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
                            audit_severity_label(f.severity),
                            tone_ink(t, audit_severity_tone(f.severity)),
                        ),
                        cells::words(&ink, audit_category_label(f.category), ink.body),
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
                    Col::text("Severity", 96.0),
                    Col::text("Category", 132.0).drops(1),
                    Col::text("Rule", 176.0).drops(2),
                    Col::fill("Finding", 160.0),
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
                    ("Evidence, redacted", &f.evidence_redacted),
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
