//! Audit tools: OAuth 2 and OIDC, SAML, nonce and timing, key zeroization, and the known-answer tests.

use super::*;

const CRYPTO_TOOL_LABELS: [&str; 5] = [
    "OAuth 2 and OIDC",
    "SAML 2.0",
    "Nonce and timing",
    "Key zeroization",
    "Known-answer tests",
];

/// The height of a verifier's input, over its results.
const EDITOR_H: f32 = 260.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum CryptoTool {
    #[default]
    OAuthOidc,
    SamlXml,
    NonceAndTiming,
    KeyZeroization,
    /// The NIST and RFC vectors: they take no input.
    Vectors,
}

impl CryptoTool {
    fn index(self) -> usize {
        match self {
            Self::OAuthOidc => 0,
            Self::SamlXml => 1,
            Self::NonceAndTiming => 2,
            Self::KeyZeroization => 3,
            Self::Vectors => 4,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::SamlXml,
            2 => Self::NonceAndTiming,
            3 => Self::KeyZeroization,
            4 => Self::Vectors,
            _ => Self::OAuthOidc,
        }
    }
}

/// What the audit tools hold: each verifier's input, and the last run.
#[derive(Default)]
pub(super) struct State {
    pub(super) tool: CryptoTool,
    split: ui::SplitState,
    pub(super) finding_sel: usize,
    pub(super) oauth_input: String,
    pub(super) saml_input: String,
    pub(super) nonce_input: String,
    pub(super) timing_baseline_input: String,
    pub(super) timing_candidate_input: String,
    pub(super) zeroize_input: String,
    pub(super) findings: Vec<CryptoAuditFinding>,
    pub(super) timing_report: Option<TimingAnalysisReport>,
    pub(super) kat_report: Option<CryptoVectorSuiteReport>,
    pub(super) error: Option<String>,
    /// The verifier on show has run on its input.
    pub(super) ran: bool,
    /// A run is off the UI thread.
    pub(super) busy: bool,
    /// Counts runs so a result older than the newest is dropped.
    pub(super) generation: u64,
}

/// The most an audit input may hold: the verifiers parse it in memory.
const MAX_INPUT_BYTES: usize = 1 << 20;

/// What one run of the verifier on show reads, copied so the run can leave the UI thread.
struct Inputs {
    tool: CryptoTool,
    oauth: String,
    saml: String,
    nonce: String,
    baseline: String,
    candidate: String,
    zeroize: String,
}

/// What a run found.
struct Outcome {
    findings: Vec<CryptoAuditFinding>,
    timing: Option<TimingAnalysisReport>,
    error: Option<String>,
    toast: (Tone, String),
}

impl Outcome {
    fn failed(message: String) -> Self {
        Self {
            findings: Vec::new(),
            timing: None,
            toast: (Tone::Danger, message.clone()),
            error: Some(message),
        }
    }

    fn found(findings: Vec<CryptoAuditFinding>, warn: Tone, words: String) -> Self {
        Self {
            toast: (
                if findings.is_empty() {
                    Tone::Success
                } else {
                    warn
                },
                words,
            ),
            findings,
            timing: None,
            error: None,
        }
    }
}

fn counted(findings: usize) -> String {
    ui::count_label(findings, "finding", "findings")
}

fn compute(i: Inputs) -> Outcome {
    let sizes = [
        &i.oauth,
        &i.saml,
        &i.nonce,
        &i.baseline,
        &i.candidate,
        &i.zeroize,
    ];
    if sizes.iter().any(|t| t.len() > MAX_INPUT_BYTES) {
        return Outcome::failed(format!(
            "An input is over {} KiB: paste the part to audit.",
            MAX_INPUT_BYTES / 1024
        ));
    }
    match i.tool {
        CryptoTool::OAuthOidc => match serde_json::from_str::<OAuthFlowSample>(&i.oauth) {
            Ok(sample) => {
                let findings = audit_oauth_oidc_flow(&sample);
                let words = format!("OAuth2/OIDC audit complete: {}.", counted(findings.len()));
                Outcome::found(findings, Tone::Warning, words)
            }
            Err(e) => Outcome::failed(format!("Invalid OAuthFlowSample JSON: {e}")),
        },
        CryptoTool::SamlXml => match audit_saml_assertion(&i.saml) {
            Ok(findings) => {
                let words = format!("SAML 2.0 XML audit complete: {}.", counted(findings.len()));
                Outcome::found(findings, Tone::Warning, words)
            }
            Err(e) => Outcome::failed(format!("SAML audit error: {e}")),
        },
        CryptoTool::KeyZeroization => {
            let findings = audit_key_zeroization_source(&i.zeroize);
            let words = format!(
                "Key zeroization audit complete: {}.",
                counted(findings.len())
            );
            Outcome::found(findings, Tone::Warning, words)
        }
        CryptoTool::NonceAndTiming => compute_nonce_timing(&i),
        // Its button runs `run_kat_vectors_action`.
        CryptoTool::Vectors => Outcome::found(Vec::new(), Tone::Warning, String::new()),
    }
}

fn compute_nonce_timing(i: &Inputs) -> Outcome {
    let nonces = !i.nonce.trim().is_empty();
    let timings = !i.baseline.trim().is_empty() || !i.candidate.trim().is_empty();
    if !nonces && !timings {
        return Outcome::failed("Give nonce samples, timings, or both.".to_string());
    }
    let mut out = Outcome::found(Vec::new(), Tone::Danger, String::new());
    let mut error = None;
    if nonces {
        match serde_json::from_str::<Vec<NonceSample>>(&i.nonce) {
            Ok(samples) => {
                out.findings = detect_nonce_iv_reuse(&samples);
                let words = format!(
                    "Checked {}: {}.",
                    ui::count_label(samples.len(), "nonce sample", "nonce samples"),
                    counted(out.findings.len())
                );
                out.toast = (
                    if out.findings.is_empty() {
                        Tone::Success
                    } else {
                        Tone::Danger
                    },
                    words,
                );
            }
            Err(e) => error = Some(format!("Invalid NonceSample JSON array: {e}")),
        }
    }
    if timings {
        match (
            parse_timing_csv(&i.baseline),
            parse_timing_csv(&i.candidate),
        ) {
            (Ok(base), Ok(cand)) => {
                let report = analyze_timing_side_channel(&base, &cand);
                let verdict = TimingVerdict::of(&report);
                if let Some(finding) = report.finding.clone() {
                    out.findings.insert(0, finding);
                }
                out.toast = (verdict.tone, verdict.toast);
                out.timing = Some(report);
            }
            (Err(e), _) | (_, Err(e)) => error = error.or(Some(e)),
        }
    }
    if let Some(e) = error {
        out.toast = (Tone::Danger, e.clone());
        out.error = Some(e);
    }
    out
}

/// What a Welch's t-test report says, for its stat, its tag and its toast. Too few readings or
/// no variance leave t undefined: the test says nothing, which is not "constant-time".
pub(super) struct TimingVerdict {
    value: String,
    pub(super) tag: &'static str,
    pub(super) tone: Tone,
    toast: String,
}

impl TimingVerdict {
    pub(super) fn of(tr: &TimingAnalysisReport) -> Self {
        let t_abs = tr.welch_t.abs();
        if tr.insufficient_samples {
            let caption = format!("Needs {MIN_TIMING_SAMPLES_PER_CLASS}+ readings in each series");
            return Self {
                value: "Not enough readings".to_string(),
                toast: format!("Welch's t-test inconclusive: {caption}."),
                tag: "Insufficient samples",
                tone: Tone::Warning,
            };
        }
        if tr.zero_variance {
            return Self {
                value: "|t| undefined".to_string(),
                toast: "Welch's t-test inconclusive: both series have zero variance.".to_string(),
                tag: "Zero variance",
                tone: Tone::Warning,
            };
        }
        if tr.significant_leak {
            Self {
                value: format!("|t| {t_abs:.2}"),
                tag: "Timing leak (CWE-208)",
                tone: Tone::Danger,
                toast: format!(
                    "Welch's t-test complete: |t| = {t_abs:.2} (significant timing leak)."
                ),
            }
        } else {
            Self {
                value: format!("|t| {t_abs:.2}"),
                tag: "Constant-time OK",
                tone: Tone::Success,
                toast: format!(
                    "Welch's t-test complete: |t| = {t_abs:.2} (within constant-time threshold)."
                ),
            }
        }
    }
}

/// Runs the verifier on show on its input, off the UI thread; a result for input that was
/// run again since is dropped.
fn run_active_crypto_tool_action(app: &mut App) {
    let st = &mut app.blue_crypto.audit;
    st.ran = true;
    st.busy = true;
    st.generation += 1;
    let generation = st.generation;
    let inputs = Inputs {
        tool: st.tool,
        oauth: st.oauth_input.clone(),
        saml: st.saml_input.clone(),
        nonce: st.nonce_input.clone(),
        baseline: st.timing_baseline_input.clone(),
        candidate: st.timing_candidate_input.clone(),
        zeroize: st.zeroize_input.clone(),
    };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || compute(inputs))
                .await
                .map_err(|e| e.to_string())
        },
        move |app, _, result| {
            let st = &mut app.blue_crypto.audit;
            if st.generation != generation {
                return;
            }
            st.busy = false;
            let out = match result {
                Ok(out) => out,
                Err(e) => Outcome::failed(e),
            };
            st.findings = out.findings;
            st.timing_report = out.timing;
            st.error = out.error;
            st.finding_sel = 0;
            app.toast(out.toast.0, out.toast.1);
        },
    );
}

fn run_kat_vectors_action(app: &mut App) {
    app.spawn(
        async {
            tokio::task::spawn_blocking(run_crypto_test_vectors)
                .await
                .map_err(|e| e.to_string())
        },
        |app, _, result| match result {
            Ok(report) => {
                let (passed, total, ok) = (report.passed, report.total, report.all_passed);
                app.blue_crypto.audit.kat_report = Some(report);
                app.toast(
                    if ok { Tone::Success } else { Tone::Danger },
                    format!("NIST/RFC Known-Answer Tests: {passed}/{total} passed."),
                );
            }
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

// ---- Tab 1: Crypto & Protocols (W16) ------------------------------------------------------

/// What each verifier's two samples are called in the header's More menu.
fn sample_labels(tool: CryptoTool) -> Option<[&'static str; 2]> {
    Some(match tool {
        CryptoTool::OAuthOidc => ["Load vulnerable flow", "Load hardened flow (RFC 9700)"],
        CryptoTool::SamlXml => ["Load XSW and SHA-1 sample", "Load signed hardened sample"],
        CryptoTool::NonceAndTiming => ["Load leaky timings", "Load constant-time timings"],
        CryptoTool::KeyZeroization => ["Load unwiped key sample", "Load zeroizing guard sample"],
        CryptoTool::Vectors => return None,
    })
}

fn load_crypto_sample(app: &mut App, hardened: bool) {
    let st = &mut app.blue_crypto.audit;
    match st.tool {
        CryptoTool::OAuthOidc => st.oauth_input = sample_oauth_flow_json(hardened),
        CryptoTool::SamlXml => st.saml_input = sample_saml_xml(hardened),
        CryptoTool::NonceAndTiming => {
            let (b, c) = sample_timing_series(!hardened);
            st.timing_baseline_input = b;
            st.timing_candidate_input = c;
            st.nonce_input = if hardened {
                String::new()
            } else {
                sample_nonce_samples_json()
            };
        }
        CryptoTool::KeyZeroization => st.zeroize_input = sample_zeroization_source(hardened),
        CryptoTool::Vectors => return,
    }
    run_active_crypto_tool_action(app);
}

/// The header's tools: the run of the tool on show, and its samples under More.
pub(super) fn header_tools(app: &App) -> ui::HeaderTools<App> {
    let st = &app.blue_crypto.audit;
    let tools = ui::header_tools("blue-crypto-tools");
    let Some([vulnerable, hardened]) = sample_labels(st.tool) else {
        return tools.primary(
            "blue-crypto-run-kat",
            if st.kat_report.is_some() {
                "Run again"
            } else {
                "Run known-answer tests"
            },
            Some(Builtin::Play),
            false,
            |s: &mut App, _| run_kat_vectors_action(s),
        );
    };
    tools
        .more(MenuOption::new(vulnerable).on_press(|s: &mut App, _| load_crypto_sample(s, false)))
        .more(MenuOption::new(hardened).on_press(|s: &mut App, _| load_crypto_sample(s, true)))
        .primary(
            "blue-crypto-run-audit",
            "Run",
            Some(Builtin::Play),
            st.busy,
            |s: &mut App, _| run_active_crypto_tool_action(s),
        )
}

/// The verifiers in a rail, the chosen one's input over its results beside it.
pub(super) fn view_crypto_tab(app: &App, cx: &Cx) -> El<App> {
    let st = &app.blue_crypto.audit;
    let split = ui::master_detail(
        "blue-crypto-audit-body",
        "Resize tools and input",
        &st.split,
        app.body_box(cx, Pane::BlueCrypto),
    );
    let width = split.layout().second.0;
    let rows: Vec<_> = CRYPTO_TOOL_LABELS
        .into_iter()
        .enumerate()
        .map(|(idx, name)| {
            let mut entry = ui::rail_row(format!("blue-crypto-tool-{idx}"), name)
                .selected(st.tool.index() == idx)
                .on_press(move |s: &mut App, _| {
                    let audit = &mut s.blue_crypto.audit;
                    audit.tool = CryptoTool::from_index(idx);
                    audit.findings = Vec::new();
                    audit.timing_report = None;
                    audit.finding_sel = 0;
                    audit.ran = false;
                    audit.error = None;
                    // A run of the tool left behind must not fill this one.
                    audit.generation += 1;
                    audit.busy = false;
                });
            if idx == CryptoTool::Vectors.index()
                && let Some(kat) = &st.kat_report
            {
                let ink = if kat.all_passed {
                    cx.theme().colors.success
                } else {
                    cx.theme().colors.danger
                };
                entry = entry.trail(
                    ui::text::figure(cx.theme(), format!("{}/{}", kat.passed, kat.total))
                        .color(ink),
                );
            }
            entry
        })
        .collect();
    let rail = ui::rail_list(cx, "blue-crypto-tools-list", "Audit tools", rows);
    let detail = col()
        .key("blue-crypto-audit-right")
        .w_full()
        .h_full()
        .child(if st.tool == CryptoTool::Vectors {
            vectors_report(app, cx, width)
        } else {
            verifier(app, cx, width)
        });
    split.build(cx, rail, detail, |s: &mut App| {
        &mut s.blue_crypto.audit.split
    })
}

/// A verifier's input, then what its last run found.
fn verifier(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.blue_crypto.audit;
    let editor = match st.tool {
        CryptoTool::SamlXml => CodeEditor::new(
            "blue-crypto-saml-input",
            "SAML 2.0 assertion XML",
            st.saml_input.as_str(),
        )
        .language("xml")
        .on_change(|s: &mut App, _, v| s.blue_crypto.audit.saml_input = v),
        CryptoTool::NonceAndTiming => CodeEditor::new(
            "blue-crypto-nonce-input",
            "Nonce samples JSON",
            st.nonce_input.as_str(),
        )
        .language("json")
        .on_change(|s: &mut App, _, v| s.blue_crypto.audit.nonce_input = v),
        CryptoTool::KeyZeroization => CodeEditor::new(
            "blue-crypto-zeroize-input",
            "Key handling source",
            st.zeroize_input.as_str(),
        )
        .language("rust")
        .on_change(|s: &mut App, _, v| s.blue_crypto.audit.zeroize_input = v),
        CryptoTool::OAuthOidc | CryptoTool::Vectors => CodeEditor::new(
            "blue-crypto-oauth-input",
            "OAuth 2 and OIDC flow JSON",
            st.oauth_input.as_str(),
        )
        .language("json")
        .on_change(|s: &mut App, _, v| s.blue_crypto.audit.oauth_input = v),
    };

    let mut scroll = result_scroll(cx, "blue-crypto-audit-report-scroll");
    if st.tool == CryptoTool::NonceAndTiming {
        scroll = scroll
            .child(option_row(
                cx,
                "blue-crypto-timing-baseline-row",
                "Baseline ns",
                // The area asks for the whole width: the column gives it what is left.
                col().child(
                    ui::text_area(
                        "blue-crypto-timing-baseline",
                        "Baseline timings in ns, comma-separated",
                        st.timing_baseline_input.clone(),
                    )
                    .height(64.0)
                    .mono()
                    .placeholder("Comma-separated readings")
                    .on_change(|s: &mut App, a, v| {
                        s.blue_crypto.audit.timing_baseline_input = v;
                        // Only an action reads the text: the view has nothing to redraw.
                        a.view_unchanged();
                    })
                    .build(cx),
                ),
            ))
            .child(option_row(
                cx,
                "blue-crypto-timing-candidate-row",
                "Candidate ns",
                // The area asks for the whole width: the column gives it what is left.
                col().child(
                    ui::text_area(
                        "blue-crypto-timing-candidate",
                        "Candidate timings in ns, comma-separated",
                        st.timing_candidate_input.clone(),
                    )
                    .height(64.0)
                    .mono()
                    .placeholder("Comma-separated readings")
                    .on_change(|s: &mut App, a, v| {
                        s.blue_crypto.audit.timing_candidate_input = v;
                        // Only an action reads the text: the view has nothing to redraw.
                        a.view_unchanged();
                    })
                    .build(cx),
                ),
            ));
    }
    scroll = scroll.child(
        col()
            .w_full()
            .h(EDITOR_H)
            .shrink(0.0)
            .child(ui::code_editor(cx, "blue-crypto-audit-editor", editor)),
    );

    if let Some(err) = &st.error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "blue-crypto-audit-error",
            err,
            |s: &mut App, _| run_active_crypto_tool_action(s),
        ));
    }
    if !st.ran {
        if st.error.is_none() {
            scroll = scroll.child(demo_empty(
                cx,
                "blue-crypto-audit-empty",
                "Nothing audited yet",
                "Paste the input above and press Run, or load a sample.",
                |s| load_crypto_sample(s, false),
            ));
        }
        return scroll;
    }

    let findings_tone = if st.findings.is_empty() {
        Tone::Success
    } else if st.findings.iter().any(|f| {
        matches!(
            f.severity,
            CryptoAuditSeverity::Critical | CryptoAuditSeverity::High
        )
    }) {
        Tone::Danger
    } else {
        Tone::Warning
    };
    let mut figures = vec![("Findings", st.findings.len().to_string(), findings_tone)];
    if st.tool == CryptoTool::NonceAndTiming
        && let Some(tr) = &st.timing_report
    {
        let v = TimingVerdict::of(tr);
        figures.push(("Welch's t", v.value, v.tone));
    }
    scroll = scroll.child(summary(cx, "blue-crypto-metrics", figures));
    if st.findings.is_empty() {
        scroll = scroll.child(note(
            cx,
            "blue-crypto-findings-empty",
            "No findings: the input passes every check this verifier runs.",
            None,
        ));
    } else {
        let sel = st.finding_sel.min(st.findings.len() - 1);
        let lines = st
            .findings
            .iter()
            .enumerate()
            .map(|(idx, f)| {
                grid::Line::new(
                    format!("blue-crypto-finding-{idx}"),
                    vec![
                        grid::words(
                            &ink,
                            crypto_severity_label(f.severity),
                            tone_ink(cx.theme(), crypto_severity_tone(f.severity)),
                        ),
                        grid::mono(&ink, f.cwe.as_str(), ink.body),
                        grid::words(&ink, crypto_category_label(f.category), ink.body),
                        grid::words(&ink, f.title.replace('`', ""), ink.body),
                        grid::mono(&ink, f.location.as_deref().unwrap_or(""), ink.body),
                    ],
                )
                .chosen(idx == sel, move |s: &mut App| {
                    s.blue_crypto.audit.finding_sel = idx
                })
            })
            .collect();
        scroll = scroll.child(
            grid::Table::new(
                &grid::Ink::of(cx.theme()),
                &[
                    grid::Col::text("Severity", 96.0),
                    grid::Col::text("CWE", 96.0).drops(1),
                    grid::Col::text("Category", 120.0).drops(3),
                    grid::Col::fill("Finding", 160.0),
                    grid::Col::text("Location", 160.0).drops(2),
                ],
            )
            .fit(width)
            .block("blue-crypto-findings", lines),
        );
        if let Some(f) = st.findings.get(sel) {
            scroll = scroll.child(detail(
                cx,
                "blue-crypto-finding-detail",
                &f.title.replace('`', ""),
                &[
                    ("", &f.detail.replace('`', "")),
                    ("Remediation", &f.remediation.replace('`', "")),
                ],
            ));
        }
    }

    if st.tool == CryptoTool::NonceAndTiming
        && let Some(tr) = &st.timing_report
    {
        let v = TimingVerdict::of(tr);
        scroll = scroll
            .child(ui::section_header(
                cx,
                "blue-crypto-timing-head",
                "Welch's t-test",
                [ui::tag(cx, v.tag, v.tone)],
            ))
            .child(
                grid::Table::new(
                    &grid::Ink::under_strip(cx.theme(), ui::Surface::Island),
                    &[
                        grid::Col::fill("Series", 160.0),
                        grid::Col::num("Readings", 96.0),
                        grid::Col::num("Mean ns", 120.0),
                    ],
                )
                .fit(width)
                .block(
                    "blue-crypto-timing-report",
                    vec![
                        grid::Line::new(
                            "blue-crypto-timing-baseline-line",
                            vec![
                                grid::words(&ink, "Baseline", ink.body),
                                grid::figure(&ink, tr.baseline_count.to_string()),
                                grid::figure(&ink, format!("{:.1}", tr.baseline_mean_ns)),
                            ],
                        ),
                        grid::Line::new(
                            "blue-crypto-timing-candidate-line",
                            vec![
                                grid::words(&ink, "Candidate", ink.body),
                                grid::figure(&ink, tr.candidate_count.to_string()),
                                grid::figure(&ink, format!("{:.1}", tr.candidate_mean_ns)),
                            ],
                        ),
                    ],
                ),
            )
            .child(summary(
                cx,
                "blue-crypto-timing-figures",
                [
                    (
                        "Difference",
                        format!("{:+.1} ns", tr.mean_diff_ns),
                        Tone::Neutral,
                    ),
                    ("t", format!("{:.3}", tr.welch_t), v.tone),
                    (
                        "Degrees of freedom",
                        format!("{:.1}", tr.degrees_of_freedom),
                        Tone::Neutral,
                    ),
                    ("Threshold", format!("{:.1}", tr.threshold), Tone::Neutral),
                ],
            ));
    }

    scroll
}

/// The known-answer tests' results.
fn vectors_report(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.blue_crypto.audit;
    let mut scroll = result_scroll(cx, "blue-crypto-audit-report-scroll");
    match &st.kat_report {
        Some(kat) => {
            let lines = kat
                .results
                .iter()
                .enumerate()
                .map(|(idx, v)| {
                    grid::Line::new(
                        format!("blue-crypto-kat-row-{idx}"),
                        vec![
                            grid::words(
                                &ink,
                                if v.passed { "Pass" } else { "Fail" },
                                tone_ink(
                                    cx.theme(),
                                    if v.passed {
                                        Tone::Success
                                    } else {
                                        Tone::Danger
                                    },
                                ),
                            ),
                            grid::words(&ink, v.algorithm.as_str(), ink.body),
                            grid::words(&ink, v.standard.as_str(), ink.body),
                            grid::words(&ink, v.detail.as_str(), ink.body),
                        ],
                    )
                })
                .collect();
            scroll = scroll.child(
                grid::Table::new(
                    &grid::Ink::under_strip(cx.theme(), ui::Surface::Island),
                    &[
                        grid::Col::text("Result", 80.0),
                        grid::Col::text("Algorithm", 120.0),
                        grid::Col::text("Standard", 140.0).drops(1),
                        grid::Col::fill("Vector", 160.0),
                    ],
                )
                .fit(width)
                .block("blue-crypto-kat-panel", lines),
            );
        }
        None => {
            scroll = scroll.child(note(
                cx,
                "blue-crypto-kat-empty",
                "The NIST and RFC vectors have not run yet. Press Run known-answer tests.",
                None,
            ));
        }
    }
    scroll
}
