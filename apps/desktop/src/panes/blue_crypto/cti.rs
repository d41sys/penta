//! CTI and forensics: threat intel against the workspace, audit-log compromise assessment, purple-team MTTD.

use super::*;

const CTI_VIEW_LABELS: [&str; 3] = ["Threat intel", "Audit log", "Purple team"];
const AUDIT_SOURCE_LABELS: [&str; 3] =
    ["Okta system log", "Microsoft Entra ID", "GitHub audit log"];

/// What the CTI and forensics section works on: the threat feeds, an identity provider's
/// audit log, or purple-team simulation events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum CtiView {
    #[default]
    ThreatIntel,
    AuditLog,
    PurpleTeam,
}

impl CtiView {
    fn index(self) -> usize {
        match self {
            Self::ThreatIntel => 0,
            Self::AuditLog => 1,
            Self::PurpleTeam => 2,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::AuditLog,
            2 => Self::PurpleTeam,
            _ => Self::ThreatIntel,
        }
    }
}

fn audit_source_index(source: AuditLogSource) -> usize {
    match source {
        AuditLogSource::Okta => 0,
        AuditLogSource::EntraId => 1,
        AuditLogSource::GitHub => 2,
    }
}

fn audit_source_from_index(idx: usize) -> AuditLogSource {
    match idx {
        1 => AuditLogSource::EntraId,
        2 => AuditLogSource::GitHub,
        _ => AuditLogSource::Okta,
    }
}

/// What the CTI and forensics section holds: its inputs and the last run of each view.
pub(super) struct State {
    pub(super) view: CtiView,
    pub(super) view_open: bool,
    pub(super) kev_input: String,
    pub(super) stix_input: String,
    pub(super) kev_entries: Vec<KevEntry>,
    pub(super) stix_summary: Option<StixBundleSummary>,
    /// Demo data adds a sample host to the workspace's assets for the correlation.
    pub(super) include_sample_target: bool,
    pub(super) workspace_asset_count: usize,
    pub(super) workspace_finding_count: usize,
    pub(super) report: Option<CtiCorrelationReport>,
    pub(super) error: Option<String>,

    pub(super) audit_source: AuditLogSource,
    pub(super) audit_source_open: bool,
    pub(super) audit_input: String,
    pub(super) audit_timeline: Option<ForensicTimeline>,
    pub(super) audit_report: Option<CompromiseAssessmentReport>,
    pub(super) audit_sel: usize,
    pub(super) audit_error: Option<String>,

    pub(super) purple_input: String,
    pub(super) purple_report: Option<PurpleMttdReport>,
    pub(super) purple_error: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            view: CtiView::default(),
            view_open: false,
            kev_input: String::new(),
            stix_input: String::new(),
            kev_entries: Vec::new(),
            stix_summary: None,
            include_sample_target: false,
            workspace_asset_count: 0,
            workspace_finding_count: 0,
            report: None,
            error: None,
            audit_source: AuditLogSource::Okta,
            audit_source_open: false,
            audit_input: String::new(),
            audit_timeline: None,
            audit_report: None,
            audit_sel: 0,
            audit_error: None,
            purple_input: String::new(),
            purple_report: None,
            purple_error: None,
        }
    }
}

impl State {
    /// Drops the last correlation, so a feed that fails to parse does not leave its old
    /// counts and matches on screen beside the error.
    fn clear_cti(&mut self) {
        self.kev_entries.clear();
        self.stix_summary = None;
        self.report = None;
    }
}

fn correlate_cti_action(app: &mut App, notify: bool) {
    let kev_raw = app.blue_crypto.cti.kev_input.clone();
    let stix_raw = app.blue_crypto.cti.stix_input.clone();

    let kev = match parse_kev_catalog(&kev_raw) {
        Ok(entries) => entries,
        Err(err) => {
            let msg = format!("KEV parse error: {err}");
            app.blue_crypto.cti.clear_cti();
            app.blue_crypto.cti.error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, msg);
            }
            return;
        }
    };
    let stix = match parse_stix_bundle(&stix_raw) {
        Ok(summary) => summary,
        Err(err) => {
            let msg = format!("STIX 2.1 parse error: {err}");
            app.blue_crypto.cti.clear_cti();
            app.blue_crypto.cti.error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, msg);
            }
            return;
        }
    };

    let (mut graph, mut findings) = if let Some(host) = app.host.as_ref() {
        let g = host.store.load_asset_graph().unwrap_or_default();
        let f = host.store.list_findings().unwrap_or_default();
        (g, f)
    } else {
        (AssetGraph::new(), Vec::new())
    };

    let ws_assets = graph.node_count();
    let ws_findings = findings.len();
    if app.blue_crypto.cti.include_sample_target {
        augment_with_sample_cti_target(&mut graph, &mut findings);
    }

    let report = correlate_cti_with_assets(&graph, &findings, &kev, &stix);
    let kev_hits = report.kev_hit_count;
    let ioc_hits = report.stix_ioc_hit_count;
    let kev_len = kev.len();
    let stix_iocs = stix.iocs.len();

    app.blue_crypto.cti.kev_entries = kev;
    app.blue_crypto.cti.stix_summary = Some(stix);
    app.blue_crypto.cti.workspace_asset_count = ws_assets;
    app.blue_crypto.cti.workspace_finding_count = ws_findings;
    app.blue_crypto.cti.report = Some(report);
    app.blue_crypto.cti.error = None;

    if notify {
        app.toast(
            Tone::Success,
            format!(
                "Parsed {kev_len} KEV(s) & {stix_iocs} STIX IOC(s); correlated {kev_hits} KEV hit(s), {ioc_hits} IOC hit(s)."
            ),
        );
    }
}

/// Demo data: a KEV catalog and STIX bundle that match a sample host.
fn load_cti_demo(app: &mut App) {
    let st = &mut app.blue_crypto.cti;
    st.kev_input = sample_kev_json();
    st.stix_input = sample_stix_json();
    st.include_sample_target = true;
    correlate_cti_action(app, true);
}

/// Demo data: a sample audit log of the chosen source.
fn load_audit_demo(app: &mut App) {
    let source = app.blue_crypto.cti.audit_source;
    app.blue_crypto.cti.audit_input = sample_audit_log(source);
    run_audit_assessment_action(app, true);
}

/// Demo data: five simulated attacks and when each was detected.
fn load_purple_demo(app: &mut App) {
    app.blue_crypto.cti.purple_input = sample_purple_simulations_json();
    run_purple_mttd_action(app, true);
}

fn switch_audit_source_action(app: &mut App, source: AuditLogSource) {
    let st = &mut app.blue_crypto.cti;
    st.audit_source = source;
    st.audit_source_open = false;
    st.audit_timeline = None;
    st.audit_report = None;
    st.audit_error = None;
}

fn run_audit_assessment_action(app: &mut App, notify: bool) {
    let source = app.blue_crypto.cti.audit_source;
    let raw = app.blue_crypto.cti.audit_input.clone();
    match ingest_audit_timeline(source, &raw) {
        Ok(timeline) => {
            let report = run_compromise_assessment(&timeline);
            let finding_count = report.findings.len();
            let risk = report.risk_score;
            app.blue_crypto.cti.audit_timeline = Some(timeline);
            app.blue_crypto.cti.audit_report = Some(report);
            app.blue_crypto.cti.audit_error = None;
            if notify {
                app.toast(
                    if finding_count > 0 {
                        Tone::Warning
                    } else {
                        Tone::Success
                    },
                    format!(
                        "Compromise assessment: {}, risk {risk}/100.",
                        ui::count_label(finding_count, "finding", "findings")
                    ),
                );
            }
        }
        Err(err) => {
            let msg = format!("Audit log ingest failed: {err}");
            app.blue_crypto.cti.audit_timeline = None;
            app.blue_crypto.cti.audit_report = None;
            app.blue_crypto.cti.audit_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, msg);
            }
        }
    }
}

fn run_purple_mttd_action(app: &mut App, notify: bool) {
    let raw = app.blue_crypto.cti.purple_input.clone();
    match serde_json::from_str::<Vec<PurpleSimulationEvent>>(&raw) {
        Ok(sims) => {
            let report = compute_purple_mttd(&sims);
            let rate_pct = report.detection_rate * 100.0;
            let blind = report.blind_spots.len();
            app.blue_crypto.cti.purple_report = Some(report);
            app.blue_crypto.cti.purple_error = None;
            if notify {
                app.toast(
                    if blind > 0 {
                        Tone::Warning
                    } else {
                        Tone::Success
                    },
                    format!("Purple MTTD: {rate_pct:.0}% detected, {blind} blind spot(s)."),
                );
            }
        }
        Err(err) => {
            let msg = format!("Invalid PurpleSimulationEvent JSON array: {err}");
            app.blue_crypto.cti.purple_report = None;
            app.blue_crypto.cti.purple_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, msg);
            }
        }
    }
}

// ---- Tab 3: CTI & Forensics ---------------------------------------------------------------

/// Which source to read, and its run.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    mut tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let t = cx.theme();
    let st = &app.blue_crypto.cti;
    let view_select = ui::select("blue-crypto-cti-view", "Source")
        .options(CTI_VIEW_LABELS)
        .selected(Some(st.view.index()))
        .open(st.view_open)
        .on_open(|s: &mut App, open| s.blue_crypto.cti.view_open = open)
        .on_choose(|s, idx| s.blue_crypto.cti.view = CtiView::from_index(idx))
        .max_w(160.0)
        .chrome()
        .build(cx);
    tools = tools.control(view_select, select_w(t, &CTI_VIEW_LABELS, 160.0));
    match st.view {
        CtiView::ThreatIntel => tools.primary(
            "blue-crypto-cti-correlate",
            "Correlate",
            Some(Builtin::Play),
            false,
            |s, _| correlate_cti_action(s, true),
        ),
        CtiView::AuditLog => {
            let src_select = ui::select("blue-crypto-audit-src", "Audit log source")
                .options(AUDIT_SOURCE_LABELS)
                .selected(Some(audit_source_index(st.audit_source)))
                .open(st.audit_source_open)
                .on_open(|s: &mut App, open| s.blue_crypto.cti.audit_source_open = open)
                .on_choose(|s, idx| {
                    s.blue_crypto.cti.audit_sel = 0;
                    switch_audit_source_action(s, audit_source_from_index(idx));
                })
                .max_w(180.0)
                .chrome()
                .build(cx);
            tools
                .control(src_select, select_w(t, &AUDIT_SOURCE_LABELS, 180.0))
                .primary(
                    "blue-crypto-audit-run",
                    "Assess",
                    Some(Builtin::Play),
                    false,
                    |s, _| run_audit_assessment_action(s, true),
                )
        }
        CtiView::PurpleTeam => tools.primary(
            "blue-crypto-purple-run",
            "Compute",
            Some(Builtin::Play),
            false,
            |s, _| run_purple_mttd_action(s, true),
        ),
    }
}

pub(super) fn view_cti_forensics_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let st = &app.blue_crypto.cti;
    let rw = app.blue_crypto.splits.result_w(width);

    let (input_body, result) = match st.view {
        CtiView::ThreatIntel => {
            let body = vec![
                option_row(
                    cx,
                    "blue-crypto-cti-options",
                    "Target",
                    row().child(
                        ui::chip_toggle(
                            cx,
                            "blue-crypto-cti-sample-toggle",
                            "Include sample target",
                            st.include_sample_target,
                        )
                        .on_change(|s: &mut App, _, on| {
                            s.blue_crypto.cti.include_sample_target = on;
                            correlate_cti_action(s, true);
                        })
                        .build(cx),
                    ),
                ),
                editor_region(
                    cx,
                    "blue-crypto-kev-input-code",
                    "CISA KEV catalogue",
                    CodeEditor::new(
                        "blue-crypto-kev-input",
                        "CISA KEV JSON",
                        st.kev_input.as_str(),
                    )
                    .language("json")
                    .on_change(|s: &mut App, _, v| s.blue_crypto.cti.kev_input = v),
                ),
                editor_region(
                    cx,
                    "blue-crypto-stix-input-code",
                    "STIX 2.1 bundle",
                    CodeEditor::new(
                        "blue-crypto-stix-input",
                        "STIX 2.1 bundle JSON",
                        st.stix_input.as_str(),
                    )
                    .language("json")
                    .on_change(|s: &mut App, _, v| s.blue_crypto.cti.stix_input = v),
                ),
            ];
            (body, cti_report(app, cx, rw))
        }
        CtiView::AuditLog => {
            let body = vec![ui::code_editor(
                cx,
                "blue-crypto-audit-input-code",
                CodeEditor::new(
                    "blue-crypto-audit-input",
                    "Audit log JSON or JSONL",
                    st.audit_input.as_str(),
                )
                .language("json")
                .on_change(|s: &mut App, _, v| s.blue_crypto.cti.audit_input = v),
            )];
            (body, audit_report(app, cx, rw))
        }
        CtiView::PurpleTeam => {
            let body = vec![ui::code_editor(
                cx,
                "blue-crypto-purple-input-code",
                CodeEditor::new(
                    "blue-crypto-purple-input",
                    "Purple-team simulation events JSON",
                    st.purple_input.as_str(),
                )
                .language("json")
                .on_change(|s: &mut App, _, v| s.blue_crypto.cti.purple_input = v),
            )];
            (body, purple_report(app, cx, rw))
        }
    };
    let input = input_part(cx, "blue-crypto-cti-left", input_body);
    tool(app, cx, "blue-crypto-cti-body", width, input, result)
}

/// The threat-intel result: the feeds' figures, then the workspace findings and assets they
/// match.
fn cti_report(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.blue_crypto.cti;
    let mut scroll = result_scroll(cx, "blue-crypto-cti-report-scroll");
    if let Some(err) = &st.error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "blue-crypto-cti-error",
            err,
            |s: &mut App, _| correlate_cti_action(s, true),
        ));
    }
    match &st.report {
        Some(corr) => {
            let hits = |n: usize, tone: Tone| if n > 0 { tone } else { Tone::Neutral };
            let stix = st.stix_summary.as_ref();
            scroll = scroll.child(summary(
                cx,
                "blue-crypto-cti-metrics",
                [
                    (
                        "KEV entries",
                        st.kev_entries.len().to_string(),
                        Tone::Neutral,
                    ),
                    (
                        "KEV hits",
                        corr.kev_hit_count.to_string(),
                        hits(corr.kev_hit_count, Tone::Danger),
                    ),
                    (
                        "STIX indicators",
                        stix.map_or(0, |s| s.iocs.len()).to_string(),
                        Tone::Neutral,
                    ),
                    (
                        "Threat actors",
                        stix.map_or(0, |s| s.threat_actors.len()).to_string(),
                        Tone::Neutral,
                    ),
                    (
                        "Indicator hits",
                        corr.stix_ioc_hit_count.to_string(),
                        hits(corr.stix_ioc_hit_count, Tone::Warning),
                    ),
                    (
                        "Workspace assets",
                        st.workspace_asset_count.to_string(),
                        Tone::Neutral,
                    ),
                    (
                        "Stored findings",
                        st.workspace_finding_count.to_string(),
                        Tone::Neutral,
                    ),
                ],
            ));
            if corr.matched_findings.is_empty() && corr.matched_assets.is_empty() {
                scroll = scroll.child(note(
                    cx,
                    "blue-crypto-cti-empty",
                    "No workspace asset or finding matches the KEV entries or STIX indicators.",
                    (!st.include_sample_target).then(|| {
                        ui::button(
                            cx,
                            "blue-crypto-cti-empty-sample",
                            "Include sample target",
                            Kind::Quiet,
                        )
                        .on_press(|s: &mut App, _| {
                            s.blue_crypto.cti.include_sample_target = true;
                            correlate_cti_action(s, true);
                        })
                        .build(cx)
                    }),
                ));
            } else {
                let findings = corr.matched_findings.iter().enumerate().map(|(idx, mf)| {
                    grid::Line::new(
                        format!("blue-crypto-cti-finding-{idx}"),
                        vec![
                            grid::words(&ink, "Finding", ink.body),
                            grid::mono(&ink, mf.finding_id.as_str(), ink.body),
                            grid::words(&ink, mf.title.replace('`', ""), ink.body),
                            grid::words(
                                &ink,
                                if mf.ransomware_linked {
                                    "KEV, ransomware"
                                } else if mf.in_kev {
                                    "CISA KEV"
                                } else {
                                    "STIX indicator"
                                },
                                tone_ink(cx.theme(), Tone::Warning),
                            ),
                            grid::figure(&ink, format!("+{}", mf.priority_boost)),
                            grid::figure(&ink, mf.recommended_priority_score.to_string()),
                        ],
                    )
                });
                let assets = corr.matched_assets.iter().enumerate().map(|(idx, ma)| {
                    grid::Line::new(
                        format!("blue-crypto-cti-asset-{idx}"),
                        vec![
                            grid::words(&ink, "Asset", ink.body),
                            grid::mono(&ink, ma.asset_id.as_str(), ink.body),
                            grid::words(&ink, ma.asset_label.as_str(), ink.body),
                            grid::words(&ink, "", ink.body),
                            grid::figure(&ink, format!("+{}", ma.priority_boost)),
                            grid::figure(&ink, ""),
                        ],
                    )
                });
                scroll = scroll.child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::text("Kind", 72.0),
                            grid::Col::text("ID", 120.0).drops(2),
                            grid::Col::fill("Name", 160.0),
                            grid::Col::text("Source", 120.0).drops(1),
                            grid::Col::num("Boost", 64.0),
                            grid::Col::num("Score", 64.0).drops(3),
                        ],
                    )
                    .fit(width)
                    .block("blue-crypto-cti-matches", findings.chain(assets).collect()),
                );
            }
        }
        None if st.error.is_none() => {
            scroll = scroll.child(demo_empty(
                cx,
                "blue-crypto-cti-idle",
                "No feeds correlated yet",
                "Paste a CISA KEV catalogue and a STIX 2.1 bundle, then press Correlate.",
                load_cti_demo,
            ));
        }
        None => {}
    }
    col()
        .key("blue-crypto-cti-right")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "blue-crypto-cti-report-head",
            "Matches",
            std::iter::empty::<El<App>>(),
        ))
        .child(scroll)
}

/// The audit-log result: the assessment's figures, its findings and the chosen one's account.
fn audit_report(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.blue_crypto.cti;
    let mut scroll = result_scroll(cx, "blue-crypto-audit-scroll");
    let mut trailing = Vec::new();
    if let Some(err) = &st.audit_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "blue-crypto-audit-err",
            err,
            |s: &mut App, _| run_audit_assessment_action(s, true),
        ));
    }
    match &st.audit_report {
        Some(ca) => {
            let risk_tone = if ca.risk_score >= 70 {
                Tone::Danger
            } else if ca.risk_score > 0 {
                Tone::Warning
            } else {
                Tone::Success
            };
            trailing.push(ui::tag(
                cx,
                format!("Risk {} of 100", ca.risk_score),
                risk_tone,
            ));
            let tl = st.audit_timeline.as_ref();
            scroll = scroll
                .child(summary(
                    cx,
                    "blue-crypto-audit-summary",
                    [
                        (
                            "Source",
                            AUDIT_SOURCE_LABELS
                                .get(audit_source_index(st.audit_source))
                                .map_or_else(|| ca.source.to_string(), |l| (*l).to_string()),
                            Tone::Neutral,
                        ),
                        ("Findings", ca.findings.len().to_string(), Tone::Neutral),
                        (
                            "Actors",
                            tl.map_or(0, |t| t.unique_actors).to_string(),
                            Tone::Neutral,
                        ),
                        (
                            "Source IPs",
                            tl.map_or(0, |t| t.unique_source_ips).to_string(),
                            Tone::Neutral,
                        ),
                        (
                            "Techniques",
                            ca.attack_techniques_observed.join(", "),
                            Tone::Neutral,
                        ),
                    ],
                ))
                .child(note(cx, "blue-crypto-audit-techniques", &ca.summary, None));
            if ca.findings.is_empty() {
                scroll = scroll.child(note(
                    cx,
                    "blue-crypto-audit-clean",
                    "No sign of compromise in this log.",
                    None,
                ));
            } else {
                let sel = st.audit_sel.min(ca.findings.len() - 1);
                let lines = ca
                    .findings
                    .iter()
                    .enumerate()
                    .map(|(idx, cf)| {
                        grid::Line::new(
                            format!("blue-crypto-audit-finding-{idx}"),
                            vec![
                                grid::words(
                                    &ink,
                                    forensic_severity_label(cf.severity),
                                    tone_ink(cx.theme(), forensic_severity_tone(cf.severity)),
                                ),
                                grid::mono(&ink, cf.id.as_str(), ink.body),
                                grid::mono(&ink, cf.actor.as_str(), ink.body),
                                grid::words(&ink, cf.title.replace('`', ""), ink.body),
                                grid::mono(&ink, cf.attack_techniques.join(", "), ink.body),
                            ],
                        )
                        .chosen(idx == sel, move |s: &mut App| {
                            s.blue_crypto.cti.audit_sel = idx
                        })
                    })
                    .collect();
                scroll = scroll.child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::text("Severity", 96.0),
                            grid::Col::text("ID", 120.0).drops(2),
                            grid::Col::text("Actor", 140.0).drops(1),
                            grid::Col::fill("Finding", 160.0),
                            grid::Col::text("Techniques", 120.0).drops(3),
                        ],
                    )
                    .fit(width)
                    .block("blue-crypto-audit-findings", lines),
                );
                if let Some(cf) = ca.findings.get(sel) {
                    scroll = scroll.child(detail(
                        cx,
                        "blue-crypto-audit-detail",
                        &cf.title.replace('`', ""),
                        &[
                            ("", &cf.summary.replace('`', "")),
                            ("Containment", &cf.recommended_containment.replace('`', "")),
                        ],
                    ));
                }
            }
        }
        None if st.audit_error.is_none() => {
            scroll = scroll.child(demo_empty(
                cx,
                "blue-crypto-audit-idle",
                "No audit log assessed yet",
                "Paste an identity provider's audit log, then press Assess.",
                load_audit_demo,
            ));
        }
        None => {}
    }
    col()
        .key("blue-crypto-audit-right")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "blue-crypto-audit-head",
            "Compromise assessment",
            trailing,
        ))
        .child(scroll)
}

/// The purple-team result: detection figures, then each technique's rate and times.
fn purple_report(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.blue_crypto.cti;
    let mut scroll = result_scroll(cx, "blue-crypto-purple-scroll");
    if let Some(err) = &st.purple_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "blue-crypto-purple-err",
            err,
            |s: &mut App, _| run_purple_mttd_action(s, true),
        ));
    }
    let secs = |v: Option<f64>| v.map_or_else(|| "No data".to_string(), |v| format!("{v:.0} s"));
    match &st.purple_report {
        Some(mttd) => {
            scroll = scroll.child(summary(
                cx,
                "blue-crypto-purple-metrics",
                [
                    (
                        "Detected",
                        format!(
                            "{} of {}",
                            mttd.detected_simulations, mttd.total_simulations
                        ),
                        if mttd.missed_simulations == 0 {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                    (
                        "Rate",
                        format!("{:.0}%", mttd.detection_rate * 100.0),
                        Tone::Neutral,
                    ),
                    (
                        "Median time to detect",
                        secs(mttd.median_mttd_secs),
                        Tone::Neutral,
                    ),
                    ("95th percentile", secs(mttd.p95_mttd_secs), Tone::Neutral),
                    (
                        "Blind spots",
                        if mttd.blind_spots.is_empty() {
                            "No data".to_string()
                        } else {
                            mttd.blind_spots.join(", ")
                        },
                        if mttd.blind_spots.is_empty() {
                            Tone::Success
                        } else {
                            Tone::Danger
                        },
                    ),
                ],
            ));
            let lines = mttd
                .per_technique
                .iter()
                .enumerate()
                .map(|(idx, tech)| {
                    let status = if tech.is_blind_spot {
                        ("Blind spot", Tone::Danger)
                    } else {
                        ("Detected", Tone::Success)
                    };
                    grid::Line::new(
                        format!("blue-crypto-purple-tech-{idx}"),
                        vec![
                            grid::mono(&ink, tech.attack_technique_id.as_str(), ink.body),
                            grid::words(&ink, tech.technique_name.as_str(), ink.body),
                            grid::figure(&ink, format!("{:.0}%", tech.detection_rate * 100.0)),
                            grid::figure(&ink, secs(tech.median_mttd_secs)),
                            grid::figure(&ink, secs(tech.p95_mttd_secs)),
                            grid::words(&ink, status.0, tone_ink(cx.theme(), status.1)),
                        ],
                    )
                })
                .collect();
            scroll = scroll.child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text("Technique", 96.0),
                        grid::Col::fill("Name", 160.0),
                        grid::Col::num("Detected", 80.0),
                        grid::Col::num("Median", 72.0).drops(2),
                        grid::Col::num("95th percentile", 72.0).drops(3),
                        grid::Col::text("Status", 96.0).drops(1),
                    ],
                )
                .fit(width)
                .block("blue-crypto-purple-techs", lines),
            );
        }
        None if st.purple_error.is_none() => {
            scroll = scroll.child(demo_empty(
                cx,
                "blue-crypto-purple-idle",
                "No simulation events yet",
                "Paste purple-team simulation events as JSON, then press Compute.",
                load_purple_demo,
            ));
        }
        None => {}
    }
    col()
        .key("blue-crypto-purple-right")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "blue-crypto-purple-head",
            "Detection coverage",
            std::iter::empty::<El<App>>(),
        ))
        .child(scroll)
}
