//! TLS: what a server in scope offers and presents, tested with rustls through the same
//! scope, address and pacing checks the scanners use.
//!
//! Each assessment is stored per target with the last 20 kept. What rustls cannot offer
//! (SSL 3, TLS 1.0 and 1.1, CBC, RC4 and the like) is listed as not tested, never guessed.

use std::rc::Rc;

use domain::FindingRecord;
use proxy::{CryptoAuditSeverity, GRADING_RULES, Probe, TlsAssessment, TlsFinding};
use weft::kit::{MenuOption, Tone};
use weft::{Cursor, Cx, El, col, row, wrap_row};

use super::inset;
use super::table::{Grid, grid};
use super::tls_store;
use crate::App;
use crate::panes::Pane;
use ui::grid::{Col, Ink, Table};
use ui::tool::{detail, tone_ink};
use ui::{self, FadeScroll, Held, Item, Kind, Tokens, grid as cells, space};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Section {
    #[default]
    Overview,
    Suites,
    Certificates,
    Findings,
    Grade,
}

/// What a card's inset and the island's edge take from a table's width.
const TABLE_MARGIN: f32 = 16.0;

const SECTIONS: [(&str, Section); 5] = [
    ("Overview", Section::Overview),
    ("Suites", Section::Suites),
    ("Certificates", Section::Certificates),
    ("Findings", Section::Findings),
    ("Grade", Section::Grade),
];

#[derive(Default)]
pub(super) struct State {
    /// What is typed in the target field.
    pub(super) target: String,
    busy: bool,
    error: Option<String>,
    /// The saved targets have been read.
    pub(super) loaded: bool,
    /// The newest assessment of each target, most recently assessed first.
    pub(super) latest: Option<Rc<Held<Vec<TlsAssessment>>>>,
    /// The target on show.
    chosen: Option<String>,
    /// The assessments of the chosen target, newest first.
    history: Vec<TlsAssessment>,
    /// Which of them is on show.
    run: usize,
    run_open: bool,
    section_open: bool,
    /// What is on show is demo data: not stored, not in the inventory.
    pub(super) demo: bool,
    section: Section,
    finding: usize,
    split: ui::SplitState,
}

impl State {
    /// The assessment on show.
    pub(super) fn shown(&self) -> Option<&TlsAssessment> {
        self.history.get(self.run)
    }

    /// The assessments that were made and stored: none while demo data is on show.
    pub(super) fn stored_assessments(&self) -> &[TlsAssessment] {
        if self.demo {
            &[]
        } else {
            self.latest_assessments()
        }
    }

    pub(super) fn latest_assessments(&self) -> &[TlsAssessment] {
        self.latest.as_ref().map_or(&[], |l| l.as_slice())
    }
}

// ---- Loading and running ------------------------------------------------------------------

/// Reads the saved targets, off the UI thread.
pub(super) fn load(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.blue_crypto.tls.loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let targets = tls_store::targets(&host.store)?;
                Ok::<_, String>(tls_store::latest(&host.store, &targets))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, result| match result {
            Ok(latest) => {
                let tls = &mut app.blue_crypto.tls;
                tls.latest = Some(Held::new(latest));
                super::inventory::stale(app);
            }
            Err(e) => app.blue_crypto.tls.error = Some(e),
        },
    );
}

/// The host and port a target field names: `host`, `host:port`, `[v6]:port` or a URL.
pub(super) fn parse_target(input: &str) -> Result<(String, u16), String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("Enter a host, host:port or an https URL.".to_string());
    }
    let rest = input.split_once("://").map_or(input, |(_, rest)| rest);
    let url = url::Url::parse(&format!("https://{rest}"))
        .map_err(|e| format!("{input} is not a host and port: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| format!("{input} has no host."))?
        .trim_matches(['[', ']'])
        .to_string();
    Ok((host, url.port().unwrap_or(443)))
}

/// What a finished assessment hands back.
struct Done {
    history: Vec<TlsAssessment>,
    assessed: TlsAssessment,
}

pub(super) fn assess(app: &mut App) {
    if app.blue_crypto.tls.busy {
        return;
    }
    let (host_name, port) = match parse_target(&app.blue_crypto.tls.target) {
        Ok(v) => v,
        Err(e) => {
            app.blue_crypto.tls.error = Some(e);
            return;
        }
    };
    let Some(host) = app.host.clone() else {
        app.blue_crypto.tls.error = Some("Open a workspace first.".to_string());
        return;
    };
    let tls = &mut app.blue_crypto.tls;
    tls.busy = true;
    tls.error = None;
    app.spawn(
        async move {
            let policy = host.scope.lock().await.clone();
            let pacer = host.pacer.lock().await.clone();
            let assessed = proxy::assess_tls(&host_name, port, &policy, &pacer)
                .await
                .map_err(|e| e.to_string())?;
            let store = host.store.clone();
            let saved = assessed.clone();
            let (history, _) = tokio::task::spawn_blocking(move || {
                tls_store::append(&store, &saved, crate::host::now_ms())
            })
            .await
            .map_err(|e| e.to_string())??;
            Ok::<_, String>(Done { history, assessed })
        },
        |app, _, result| {
            let tls = &mut app.blue_crypto.tls;
            tls.busy = false;
            match result {
                Ok(done) => {
                    let target = done.assessed.target();
                    let mut latest: Vec<TlsAssessment> = tls
                        .stored_assessments()
                        .iter()
                        .filter(|a| a.target() != target)
                        .cloned()
                        .collect();
                    tls.demo = false;
                    latest.insert(0, done.assessed);
                    tls.latest = Some(Held::new(latest));
                    tls.chosen = Some(target);
                    tls.history = done.history;
                    tls.run = 0;
                    tls.finding = 0;
                    super::inventory::stale(app);
                }
                Err(e) => tls.error = Some(e),
            }
        },
    );
}

/// Shows a made-up assessment so the sections can be seen before a server is assessed.
fn load_demo(app: &mut App) {
    let demo = super::samples::demo_tls_assessment(crate::host::now_ms());
    let tls = &mut app.blue_crypto.tls;
    tls.chosen = Some(demo.target());
    tls.latest = Some(Held::new(vec![demo.clone()]));
    tls.history = vec![demo];
    tls.demo = true;
    tls.run = 0;
    tls.finding = 0;
    tls.error = None;
}

fn choose_target(app: &mut App, at: usize) {
    let Some(target) = app
        .blue_crypto
        .tls
        .latest_assessments()
        .get(at)
        .map(TlsAssessment::target)
    else {
        return;
    };
    let tls = &mut app.blue_crypto.tls;
    if tls.chosen.as_deref() == Some(&target) {
        return;
    }
    tls.chosen = Some(target.clone());
    tls.finding = 0;
    tls.run = 0;
    tls.history.clear();
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                tls_store::history(&host.store, &target).map(|h| (target, h))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, result| {
            let tls = &mut app.blue_crypto.tls;
            match result {
                Ok((target, history)) if tls.chosen.as_deref() == Some(&target) => {
                    tls.history = history;
                }
                Ok(_) => {}
                Err(e) => tls.error = Some(e),
            }
        },
    );
}

/// The findings of the assessment on show, as workspace findings (deduplicated by target and
/// finding, so assessing again updates them).
pub(super) fn create_findings(app: &mut App) {
    if app.blue_crypto.tls.demo {
        return;
    }
    let Some(a) = app.blue_crypto.tls.shown().cloned() else {
        return;
    };
    let Some(host) = app.host.clone() else {
        return;
    };
    let target = a.target();
    let now = crate::host::now_ms();
    let mut made = 0usize;
    let mut failed = None;
    for f in &a.findings {
        let record = FindingRecord {
            id: format!("tls-{target}-{}", f.id),
            title: shown(&format!("{} ({target})", f.title)),
            severity: severity_word(f.severity).to_string(),
            vuln_class: f.cwe.clone(),
            status: "open".to_string(),
            asset_id: Some(format!("tls:{target}")),
            traffic_id: None,
            summary: ui::text::sanitize_display(format!(
                "{}\n\nRemediation: {}",
                f.detail, f.remediation
            )),
            poc_script: None,
            created_at_ms: now,
        };
        match host
            .store
            .upsert_finding_dedup_with_fingerprint(&record, &format!("tls:{target}:{}", f.id))
        {
            Ok(_) => made += 1,
            Err(e) => {
                failed = Some(e.to_string());
                break;
            }
        }
    }
    match failed {
        Some(e) => app.toast(Tone::Danger, format!("Could not save the findings: {e}")),
        None if made == 0 => app.toast(Tone::Neutral, "This assessment has no findings to create."),
        None => app.toast(
            Tone::Success,
            format!(
                "{} for {target} in Findings.",
                ui::count_label(made, "finding", "findings")
            ),
        ),
    }
}

fn severity_word(s: CryptoAuditSeverity) -> &'static str {
    match s {
        CryptoAuditSeverity::Critical => "critical",
        CryptoAuditSeverity::High => "high",
        CryptoAuditSeverity::Medium => "medium",
        CryptoAuditSeverity::Low => "low",
        CryptoAuditSeverity::Info => "info",
    }
}

fn severity_label(s: CryptoAuditSeverity) -> &'static str {
    match s {
        CryptoAuditSeverity::Critical => "Critical",
        CryptoAuditSeverity::High => "High",
        CryptoAuditSeverity::Medium => "Medium",
        CryptoAuditSeverity::Low => "Low",
        CryptoAuditSeverity::Info => "Info",
    }
}

fn severity_tone(s: CryptoAuditSeverity) -> Tone {
    match s {
        CryptoAuditSeverity::Critical | CryptoAuditSeverity::High => Tone::Danger,
        CryptoAuditSeverity::Medium => Tone::Warning,
        CryptoAuditSeverity::Low | CryptoAuditSeverity::Info => Tone::Neutral,
    }
}

fn grade_tone(letter: &str) -> Tone {
    match letter {
        "A" | "B" => Tone::Success,
        "C" | "D" => Tone::Warning,
        "-" => Tone::Neutral,
        _ => Tone::Danger,
    }
}

fn probe_words(p: &Probe) -> String {
    match p {
        Probe::Accepted => "Accepted".to_string(),
        Probe::Declined(why) => format!("Declined: {why}"),
        Probe::Failed(why) => format!("Probe failed: {why}"),
        Probe::NotTested(why) => format!("Not tested: {why}"),
    }
}

fn probe_tone(p: &Probe) -> Tone {
    match p {
        Probe::Accepted => Tone::Success,
        Probe::Declined(_) => Tone::Neutral,
        Probe::Failed(_) => Tone::Warning,
        Probe::NotTested(_) => Tone::Neutral,
    }
}

// ---- Views --------------------------------------------------------------------------------

const TARGET_COLS: [Col<'static>; 4] = [
    Col::fill("Target", 150.0),
    Col::text("Grade", 64.0),
    Col::text("Negotiated", 96.0).drops(2),
    Col::text("Assessed", 136.0).drops(1),
];

fn target_row(app: &App, cx: &Cx, width: f32, at: usize) -> El<App> {
    let ink = Ink::of(cx.theme());
    let Some(a) = app.blue_crypto.tls.latest_assessments().get(at) else {
        return col();
    };
    let chosen = app.blue_crypto.tls.chosen.as_deref() == Some(&a.target());
    let letter = a.grade.letter.as_str();
    Table::new(&ink, &TARGET_COLS)
        .fit(width)
        .row(
            chosen,
            [
                Some(cells::words(&ink, a.target(), ink.strong)),
                Some(cells::words(
                    &ink,
                    letter,
                    tone_ink(cx.theme(), grade_tone(letter)),
                )),
                Some(cells::words(&ink, a.negotiated.version.clone(), ink.body)),
                Some(cells::data(
                    &ink,
                    ui::utc_stamp(a.assessed_at_ms),
                    ink.muted,
                )),
            ],
        )
        .key(format!("blue-crypto-tls-target-{at}"))
        .cursor(Cursor::Pointer)
        .on_press(move |app: &mut App| choose_target(app, at))
}

fn targets_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tls = &app.blue_crypto.tls;
    let count = tls.latest_assessments().len();
    let chosen = tls.chosen.as_deref().and_then(|c| {
        tls.latest_assessments()
            .iter()
            .position(|a| a.target() == c)
    });
    let head = Rc::new(move |_: &App, cx: &Cx| {
        let ink = Ink::under_strip(cx.theme(), ui::Surface::Island);
        Table::new(&ink, &TARGET_COLS).fit(width).head()
    });
    let body = grid(
        cx,
        Grid {
            key: "blue-crypto-tls-grid",
            row_key: "blue-crypto-tls-target-",
            label: "Assessed targets",
            count,
            columns: TARGET_COLS.len(),
            head,
            row: Rc::new(move |a, c, r| target_row(a, c, width, r)),
            chosen,
            choose: Some(choose_target),
        },
    );
    let strip = ui::part::title_strip(
        t,
        "blue-crypto-tls-targets-strip",
        Some("Targets"),
        Some(&ui::count_label(count, "target", "targets")),
        None,
        [],
    );
    ui::part("blue-crypto-tls-targets")
        .bar(strip)
        .body([body])
        .build(t)
}

fn facts(t: &weft::Theme, rows: Vec<(&str, String)>) -> El<App> {
    let mut c = col().w_full().gap(space::XS);
    for (k, v) in rows {
        c = c.child(ui::form::fact(t, k, v));
    }
    c
}

fn yes_no(v: Option<bool>, yes: &str, no: &str, unknown: &str) -> String {
    match v {
        Some(true) => yes,
        Some(false) => no,
        None => unknown,
    }
    .to_string()
}

fn overview(cx: &Cx, a: &TlsAssessment, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    let g = &a.grade;
    let n = &a.negotiated;
    let leaf = a.chain.first();
    let mut rows = vec![
        ("Target", a.target()),
        ("Address", a.address.clone()),
        ("Assessed", ui::utc_stamp(a.assessed_at_ms)),
        (
            "Grade",
            match g.score {
                Some(s) => format!("{} ({s} of 100 before caps)", g.letter),
                None => format!("{} (not graded)", g.letter),
            },
        ),
        ("Protocol", n.version.clone()),
        ("Suite", n.suite.clone()),
        (
            "Key exchange",
            n.group
                .clone()
                .unwrap_or_else(|| "not reported".to_string()),
        ),
        (
            "ALPN",
            n.alpn_selected
                .clone()
                .unwrap_or_else(|| format!("none chosen (offered {})", n.alpn_offered.join(", "))),
        ),
        (
            "Names the host",
            yes_no(a.name_matches, "yes", "no", "unknown"),
        ),
        (
            "Trust",
            if a.trust.trusted {
                "chains to a root Penta trusts".to_string()
            } else {
                a.trust
                    .reason
                    .clone()
                    .unwrap_or_else(|| "not trusted".to_string())
            },
        ),
        (
            "OCSP stapling",
            yes_no(
                a.ocsp_stapled,
                "stapled response present",
                "no stapled response",
                "unknown",
            ),
        ),
    ];
    rows.push((
        "Route",
        "Direct: the probe does not use an upstream proxy".to_string(),
    ));
    if let Some(l) = leaf {
        rows.push(("Certificate", shown(&l.subject)));
        rows.push((
            "Valid",
            format!(
                "{} to {}",
                ui::utc_stamp(l.not_before * 1000),
                ui::utc_stamp(l.not_after * 1000)
            ),
        ));
    }
    let not_tested = Table::new(&ink, &NOT_TESTED_COLS).fit(width).block(
        "blue-crypto-tls-not-tested",
        a.not_tested
            .iter()
            .enumerate()
            .map(|(i, n)| {
                cells::Line::new(
                    format!("blue-crypto-tls-not-tested-{i}"),
                    vec![
                        cells::words(&ink, n.what.as_str(), ink.body),
                        cells::words(&ink, n.reason.as_str(), ink.muted),
                    ],
                )
            })
            .collect(),
    );
    col()
        .w_full()
        .gap(space::SM)
        .child(facts(t, rows))
        .child(ui::section_header(
            cx,
            "blue-crypto-tls-not-tested-head",
            "Not tested",
            std::iter::empty::<El<App>>(),
        ))
        .child(not_tested)
}

const NOT_TESTED_COLS: [Col<'static>; 2] = [Col::text("What", 120.0), Col::fill("Why", 160.0)];

const SUITE_COLS: [Col<'static>; 4] = [
    Col::text("Version", 64.0),
    Col::fill("Suite", 140.0),
    Col::text("Forward secrecy", 112.0).drops(1),
    Col::fill("Result", 96.0),
];

const PROTOCOL_COLS: [Col<'static>; 2] = [Col::text("Version", 80.0), Col::fill("Result", 140.0)];

const GROUP_COLS: [Col<'static>; 3] = [
    Col::text("Version", 64.0),
    Col::fill("Group", 120.0),
    Col::fill("Result", 112.0),
];

fn suites(cx: &Cx, a: &TlsAssessment, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    let result = |p: &Probe| cells::words(&ink, probe_words(p), tone_ink(t, probe_tone(p)));
    let protocols = Table::new(&ink, &PROTOCOL_COLS).fit(width).block(
        "blue-crypto-tls-protocols",
        a.protocols
            .iter()
            .enumerate()
            .map(|(i, p)| {
                cells::Line::new(
                    format!("blue-crypto-tls-protocol-{i}"),
                    vec![
                        cells::words(&ink, p.version.as_str(), ink.strong),
                        result(&p.outcome),
                    ],
                )
            })
            .collect(),
    );
    let suite_rows = Table::new(&ink, &SUITE_COLS).fit(width).block(
        "blue-crypto-tls-suites",
        a.suites
            .iter()
            .enumerate()
            .map(|(i, s)| {
                cells::Line::new(
                    format!("blue-crypto-tls-suite-{i}"),
                    vec![
                        cells::words(&ink, s.version.as_str(), ink.body),
                        cells::mono(&ink, s.suite.as_str(), ink.body),
                        cells::words(&ink, if s.forward_secrecy { "Yes" } else { "No" }, ink.body),
                        result(&s.outcome),
                    ],
                )
            })
            .collect(),
    );
    let groups = Table::new(&ink, &GROUP_COLS).fit(width).block(
        "blue-crypto-tls-groups",
        a.groups
            .iter()
            .enumerate()
            .map(|(i, g)| {
                cells::Line::new(
                    format!("blue-crypto-tls-group-{i}"),
                    vec![
                        cells::words(&ink, g.version.as_str(), ink.body),
                        cells::mono(&ink, g.group.as_str(), ink.body),
                        result(&g.outcome),
                    ],
                )
            })
            .collect(),
    );
    let head =
        |key: &str, title: &str| ui::section_header(cx, key, title, std::iter::empty::<El<App>>());
    col()
        .w_full()
        .gap(space::SM)
        .child(head("blue-crypto-tls-protocols-head", "Protocol versions"))
        .child(protocols)
        .child(head(
            "blue-crypto-tls-suites-head",
            "Cipher suites, each offered alone",
        ))
        .child(suite_rows)
        .child(head(
            "blue-crypto-tls-groups-head",
            "Key exchange groups, each offered alone",
        ))
        .child(groups)
}

const CERT_COLS: [Col<'static>; 6] = [
    Col::text("#", 32.0),
    Col::fill("Subject", 140.0),
    Col::fill("Issuer", 140.0).drops(2),
    Col::text("Not after", 128.0),
    Col::text("Key", 88.0).drops(1),
    Col::fill("Signature", 140.0).drops(3),
];

fn certificates(cx: &Cx, a: &TlsAssessment, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    if a.chain.is_empty() {
        return ui::empty_state(
            cx,
            "blue-crypto-tls-no-chain",
            "No certificate was presented",
            None,
            None,
        );
    }
    let lines = a
        .chain
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let key = if c.key_bits > 0 && c.key_algorithm == "RSA" {
                format!("RSA {}", c.key_bits)
            } else {
                c.key_algorithm.clone()
            };
            cells::Line::new(
                format!("blue-crypto-tls-cert-{i}"),
                vec![
                    cells::figure(&ink, i.to_string()),
                    cells::words(&ink, shown(&c.subject), ink.strong),
                    cells::words(&ink, shown(&c.issuer), ink.body),
                    cells::data(&ink, ui::utc_stamp(c.not_after * 1000), ink.body),
                    cells::words(&ink, key, ink.body),
                    cells::mono(&ink, c.signature_algorithm.as_str(), ink.body),
                ],
            )
        })
        .collect();
    let table = Table::new(&ink, &CERT_COLS)
        .fit(width)
        .block("blue-crypto-tls-chain", lines);
    let mut out = col().w_full().gap(space::SM).child(table);
    if let Some(leaf) = a.chain.first() {
        let names = if leaf.sans.is_empty() {
            "none".to_string()
        } else {
            leaf.sans
                .iter()
                .take(20)
                .map(|n| shown(n))
                .collect::<Vec<_>>()
                .join(", ")
        };
        out = out.child(facts(
            t,
            vec![
                ("Names", names),
                ("Serial", leaf.serial_hex.clone()),
                ("SHA-256", leaf.sha256.clone()),
                (
                    "Self-signed",
                    if leaf.self_signed { "yes" } else { "no" }.to_string(),
                ),
                (
                    "Valid",
                    format!(
                        "{} to {}",
                        ui::utc_stamp(leaf.not_before * 1000),
                        ui::utc_stamp(leaf.not_after * 1000)
                    ),
                ),
            ],
        ));
    }
    if a.chain_cut {
        out = out.child(ui::tool::note(
            cx,
            "blue-crypto-tls-chain-cut",
            "The chain was longer than the probe reads; the rest is not shown.",
            None,
        ));
    }
    out
}

const FINDING_COLS: [Col<'static>; 3] = [
    Col::text("Severity", 88.0),
    Col::fill("Finding", 150.0),
    Col::text("CWE", 80.0).drops(1),
];

fn findings(app: &App, cx: &Cx, a: &TlsAssessment, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    if a.findings.is_empty() {
        return ui::empty_state(
            cx,
            "blue-crypto-tls-no-findings",
            "No findings",
            Some(
                "Nothing in what was tested breaks a rule. That says nothing about what was not tested.",
            ),
            None,
        );
    }
    let sel = app.blue_crypto.tls.finding.min(a.findings.len() - 1);
    let lines = a
        .findings
        .iter()
        .enumerate()
        .map(|(i, f)| {
            cells::Line::new(
                format!("blue-crypto-tls-finding-{i}"),
                vec![
                    cells::words(
                        &ink,
                        severity_label(f.severity),
                        tone_ink(t, severity_tone(f.severity)),
                    ),
                    cells::words(&ink, f.title.as_str(), ink.body),
                    cells::mono(&ink, f.cwe.as_str(), ink.body),
                ],
            )
            .chosen(i == sel, move |s: &mut App| s.blue_crypto.tls.finding = i)
        })
        .collect();
    let table = Table::new(&ink, &FINDING_COLS)
        .fit(width)
        .block("blue-crypto-tls-findings", lines);
    let f: &TlsFinding = &a.findings[sel];
    col().w_full().gap(space::SM).child(table).child(detail(
        cx,
        "blue-crypto-tls-finding-detail",
        &f.title,
        &[("", &f.detail), ("Remediation", &f.remediation)],
    ))
}

const STEP_COLS: [Col<'static>; 2] = [Col::fill("Rule applied", 150.0), Col::fill("Effect", 110.0)];

fn grade_view(cx: &Cx, a: &TlsAssessment, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    let g = &a.grade;
    let table = Table::new(&ink, &STEP_COLS).fit(width).block(
        "blue-crypto-tls-steps",
        g.steps
            .iter()
            .enumerate()
            .map(|(i, s)| {
                cells::Line::new(
                    format!("blue-crypto-tls-step-{i}"),
                    vec![
                        cells::words(&ink, s.rule.as_str(), ink.body),
                        cells::words(&ink, s.effect.as_str(), ink.muted),
                    ],
                )
            })
            .collect(),
    );
    let mut rules = col().w_full().gap(space::XS).key("blue-crypto-tls-rules");
    for (i, r) in GRADING_RULES.iter().enumerate() {
        rules = rules.child(
            ui::text::body(t, format!("{}. {r}", i + 1))
                .max_lines(4)
                .min_w(0.0),
        );
    }
    col()
        .w_full()
        .gap(space::SM)
        .child(
            row()
                .gap(space::SM)
                .child(ui::tag(cx, format!("Grade {}", g.letter), grade_tone(&g.letter)))
                .child(ui::tag(
                    cx,
                    g.score.map_or("No score".to_string(), |s| format!("{s} of 100")),
                    Tone::Neutral,
                )),
        )
        .child(ui::section_header(cx, "blue-crypto-tls-steps-head", "How this grade came out", std::iter::empty::<El<App>>()))
        .child(table)
        .child(ui::section_header(cx, "blue-crypto-tls-rules-head", "The rules", std::iter::empty::<El<App>>()))
        .child(rules)
        .child(ui::tool::note(
            cx,
            "blue-crypto-tls-rules-note",
            "These rules are modelled on the public SSL Labs rating guide. The grade is Penta's, not SSL Labs'.",
            None,
        ))
}

fn run_select(app: &App, cx: &Cx) -> Option<El<App>> {
    let tls = &app.blue_crypto.tls;
    if tls.history.len() < 2 {
        return None;
    }
    let labels: Vec<String> = tls
        .history
        .iter()
        .map(|a| format!("{}  {}", ui::utc_stamp(a.assessed_at_ms), a.grade.letter))
        .collect();
    Some(
        ui::select("blue-crypto-tls-run", "Assessment")
            .options(labels)
            .selected(Some(tls.run))
            .open(tls.run_open)
            .on_open(|s: &mut App, open| s.blue_crypto.tls.run_open = open)
            .on_choose(|s, i| {
                let tls = &mut s.blue_crypto.tls;
                tls.run = i;
                tls.run_open = false;
                tls.finding = 0;
            })
            .max_w(240.0)
            .build(cx),
    )
}

fn assessment_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tls = &app.blue_crypto.tls;
    let Some(a) = tls.shown() else {
        let body = if tls.chosen.is_some() {
            ui::loading_state(
                cx,
                "blue-crypto-tls-loading",
                "Reading the saved assessments",
            )
        } else {
            ui::empty_state(
                cx,
                "blue-crypto-tls-choose",
                "Choose a target",
                Some("Its newest assessment opens here."),
                None,
            )
        };
        return ui::part("blue-crypto-tls-result")
            .title("Assessment")
            .body([body])
            .build(t);
    };
    let letter = a.grade.letter.clone();
    let title = if tls.demo {
        format!("{} (demo data)", a.target())
    } else {
        a.target()
    };
    let strip = ui::part::title_strip(
        t,
        "blue-crypto-tls-result-strip",
        Some(&title),
        None,
        Some((format!("Grade {letter}"), grade_tone(&letter))),
        [],
    );
    let seg = ui::segmented(
        "blue-crypto-tls-section",
        "Assessment section",
        SECTIONS.iter().map(|s| s.0),
    )
    .selected(SECTIONS.iter().position(|s| s.1 == tls.section))
    .on_select(|app: &mut App, _, i| {
        if let Some(s) = SECTIONS.get(i) {
            app.blue_crypto.tls.section = s.1;
            app.blue_crypto.tls.section_open = false;
        }
    })
    .fold(ui::Size::of(width), tls.section_open, |s, open| {
        s.blue_crypto.tls.section_open = open
    })
    .build(cx);
    let mut top = wrap_row().w_full().gap(space::SM).child(seg);
    let tk = Tokens::of(t);
    if let Some(select) = run_select(app, cx) {
        top = top.child(select);
    }
    let body = match tls.section {
        Section::Overview => inset(cx, overview(cx, a, width)),
        Section::Suites => suites(cx, a, width),
        Section::Certificates => inset(cx, certificates(cx, a, width)),
        Section::Findings => findings(app, cx, a, width),
        Section::Grade => inset(cx, grade_view(cx, a, width)),
    };
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "blue-crypto-tls-scroll", ui::Surface::Island)
        .gap(space::SM)
        .child(body);
    ui::part("blue-crypto-tls-result")
        .bar(strip)
        .body([col()
            .w_full()
            .gap(space::SM)
            .children(tls.error.as_ref().map(|e| {
                col().w_full().pad_xy(tk.inset, 0.0).child(ui::error_line(
                    cx,
                    "blue-crypto-tls-error",
                    e.clone(),
                    |s: &mut App, _| assess(s),
                ))
            }))
            .child(col().w_full().pad_xy(tk.inset, 0.0).child(top))
            .child(scroll)
            .grow(1.0)
            .h(0.0)])
        .build(t)
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tls = &app.blue_crypto.tls;
    let width = app.pane_width(cx, Pane::BlueCrypto);
    let field = ui::field(
        cx,
        "blue-crypto-tls-target",
        "Target host and port",
        tls.target.clone(),
    )
    .placeholder("host, host:port or https URL")
    .on_change(|s: &mut App, _, v| s.blue_crypto.tls.target = v)
    .on_submit(|s: &mut App, _| assess(s))
    .build(cx)
    .w(220.0);
    let label = if tls.busy { "Assessing" } else { "Assess" };
    let run = ui::button(cx, "blue-crypto-tls-run", label, Kind::Primary)
        .icon(weft::Builtin::Play)
        .disabled(tls.busy)
        .on_press(|s: &mut App, _| assess(s))
        .build(cx);
    let mut bar = ui::toolbar("blue-crypto-tls-bar", width)
        .start(Item::new(field, 220.0))
        .end(Item::new(run, ui::control_w(t, "Assessing", true)));
    if tls.shown().is_some() && !tls.demo {
        bar = bar
            .more(MenuOption::new("Create findings").on_press(|s: &mut App, _| create_findings(s)));
    }
    let out = col()
        .key("blue-crypto-tls-root")
        .w_full()
        .h_full()
        .child(bar.build(app, cx));
    let known = tls.latest_assessments().len();
    if known == 0 {
        if let Some(e) = &tls.error {
            return out.child(ui::error_state(
                cx,
                "blue-crypto-tls-error",
                e,
                |s: &mut App, _| assess(s),
            ));
        }
        let (title, words) = if tls.busy {
            (
                "Assessing the server",
                "This takes up to a minute: each cipher suite and group is offered alone.",
            )
        } else {
            (
                "No server assessed yet",
                "Enter a host and port that is in scope. Penta offers each TLS version, cipher suite and key exchange group to it with rustls and reads the certificate chain. SSL 3, TLS 1.0 and 1.1 cannot be offered, so they are listed as not tested.",
            )
        };
        return out.child(ui::empty_state(
            cx,
            "blue-crypto-tls-empty",
            title,
            Some(words),
            (!tls.busy).then(|| {
                ui::button(cx, "blue-crypto-tls-demo", "Load demo data", Kind::Primary)
                    .on_press(|s: &mut App, _| load_demo(s))
                    .build(cx)
            }),
        ));
    }
    let span = (width, app.below_toolbar(cx, Pane::BlueCrypto));
    let split = ui::split(
        "blue-crypto-tls-split",
        "Resize the targets and the assessment",
        &tls.split,
        span,
    )
    .master(ui::Size::of(width));
    let lay = split.layout();
    let list = targets_part(app, cx, lay.first.0);
    let result = assessment_part(app, cx, lay.second.0 - TABLE_MARGIN);
    out.child(
        split
            .build(cx, list, result, |s| &mut s.blue_crypto.tls.split)
            .w_full()
            .grow(1.0)
            .h(0.0),
    )
}

/// The most characters of a certificate string the pane shows.
pub(super) const MAX_CERT_TEXT: usize = 120;

/// A string a server chose (certificate subject, issuer or name), made safe to show.
pub(super) fn shown(raw: &str) -> String {
    pty::sanitize_identifier(raw, MAX_CERT_TEXT)
}
