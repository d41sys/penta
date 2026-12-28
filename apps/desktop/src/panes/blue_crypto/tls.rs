//! TLS: what a server in scope offers and presents, tested with rustls through the same
//! scope, address and pacing checks the scanners use.
//!
//! Each assessment is stored per target with the last 20 kept. What rustls cannot offer
//! (SSL 3, TLS 1.0 and 1.1, CBC, RC4 and the like) is listed as not tested, never guessed.

use std::rc::Rc;

use domain::{FindingRecord, VerdictSource};
use proxy::{CryptoAuditSeverity, GRADING_RULES, Probe, TlsAssessment, TlsFinding};
use weft::kit::{MenuOption, Tone};
use weft::{Cx, El, col, row, wrap_row};

use super::inset;
use super::tls_store;
use crate::App;
use crate::panes::Pane;
use ui::grid::{Col, Ink, Table};
use ui::tool::{detail, tone_ink};
use ui::{self, FadeScroll, Held, Kind, Tokens, grid as cells, space};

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
    ("blue_crypto.tls.overview", Section::Overview),
    ("blue_crypto.tls.suites", Section::Suites),
    ("blue_crypto.tls.certificates", Section::Certificates),
    ("blue_crypto.tls.findings", Section::Findings),
    ("blue_crypto.tls.grade", Section::Grade),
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

fn store_words(app: &App) -> tls_store::Words {
    tls_store::Words {
        history: app.text("blue_crypto.tls.history_unreadable"),
        targets: app.text("blue_crypto.tls.targets_unreadable"),
    }
}

/// Reads the saved targets, off the UI thread.
pub(super) fn load(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.blue_crypto.tls.loaded = true;
    let words = store_words(app);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let targets = tls_store::targets(&host.store, &words)?;
                Ok::<_, String>(tls_store::latest(&host.store, &targets, &words))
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
pub(super) fn parse_target(app: &App, input: &str) -> Result<(String, u16), String> {
    let input = input.trim();
    if input.is_empty() {
        return Err(app.text("blue_crypto.tls.enter_target"));
    }
    let rest = input.split_once("://").map_or(input, |(_, rest)| rest);
    let url = url::Url::parse(&format!("https://{rest}")).map_err(|e| {
        app.format(
            "blue_crypto.tls.not_target",
            &[("input", &input), ("error", &e)],
        )
    })?;
    let host = url
        .host_str()
        .ok_or_else(|| app.format("blue_crypto.tls.no_host", &[("input", &input)]))?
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
    let (host_name, port) = match parse_target(app, &app.blue_crypto.tls.target) {
        Ok(v) => v,
        // About the field, not about what is shown: a toast, over an old result too.
        Err(e) => {
            app.toast(weft::kit::Tone::Danger, e);
            return;
        }
    };
    let Some(host) = app.host.clone() else {
        app.blue_crypto.tls.error = Some(app.text("blue_crypto.open_workspace_first"));
        return;
    };
    let words = store_words(app);
    let tls = &mut app.blue_crypto.tls;
    tls.busy = true;
    tls.error = None;
    app.spawn(
        crate::host::stoppable(policy::stop::WorkKind::Analysis, async move {
            let policy = host.scope.lock().await.clone();
            let pacer = host.pacer.lock().await.clone();
            let upstream = proxy::Upstream::load(&host.store)?;
            let assessed = proxy::assess_tls(&host_name, port, &policy, &upstream, &pacer)
                .await
                .map_err(|e| e.to_string())?;
            let store = host.store.clone();
            let saved = assessed.clone();
            let (history, _) = tokio::task::spawn_blocking(move || {
                tls_store::append(&store, &saved, crate::host::now_ms(), &words)
            })
            .await
            .map_err(|e| e.to_string())??;
            Ok::<_, String>(Done { history, assessed })
        }),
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
    let words = store_words(app);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                tls_store::history(&host.store, &target, &words).map(|h| (target, h))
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
        match host.store.upsert_finding_dedup_with_fingerprint(
            &record,
            &format!("tls:{target}:{}", f.id),
            VerdictSource::Scan,
        ) {
            Ok(_) => made += 1,
            Err(e) => {
                failed = Some(e.to_string());
                break;
            }
        }
    }
    match failed {
        Some(e) => app.toast(
            Tone::Danger,
            app.format("blue_crypto.tls.save_findings_failed", &[("error", &e)]),
        ),
        None if made == 0 => app.toast(Tone::Neutral, app.text("blue_crypto.tls.no_to_create")),
        None => app.toast(
            Tone::Success,
            app.plural(
                "blue_crypto.tls.created",
                made as f64,
                &[("count", &made), ("target", &target)],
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

fn probe_words(cx: &Cx, p: &Probe) -> String {
    match p {
        Probe::Accepted => cx.text("blue_crypto.tls.accepted").to_string(),
        Probe::Declined(why) => cx.format("blue_crypto.tls.declined", &[("why", why)]),
        Probe::Failed(why) => cx.format("blue_crypto.tls.probe_failed", &[("why", why)]),
        Probe::NotTested(why) => cx.format("blue_crypto.tls.not_tested_why", &[("why", why)]),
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

/// The assessed targets, two lines each: the target, then its protocol and when; the grade
/// at the end.
fn targets_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tls = &app.blue_crypto.tls;
    let rows = tls.latest_assessments().iter().enumerate().map(|(at, a)| {
        let letter = a.grade.letter.as_str();
        ui::rail_row(format!("blue-crypto-tls-target-{at}"), a.target())
            .detail(format!(
                "{}, {}",
                a.negotiated.version,
                ui::utc_stamp(a.assessed_at_ms)
            ))
            .trail(
                ui::text::body_strong(t, letter)
                    .color(tone_ink(t, grade_tone(letter)))
                    .shrink(0.0),
            )
            .selected(tls.chosen.as_deref() == Some(&a.target()))
            .on_press(move |app: &mut App, _| choose_target(app, at))
    });
    col()
        .key("blue-crypto-tls-targets")
        .w_full()
        .h_full()
        .child(ui::rail_list(
            cx,
            "blue-crypto-tls-grid",
            cx.text("blue_crypto.tls.assessed_targets"),
            rows,
        ))
}

fn facts(t: &weft::Theme, rows: Vec<(&str, String)>) -> El<App> {
    let mut c = col().w_full().gap(space::XS);
    for (k, v) in rows {
        c = c.child(ui::form::fact(t, k, v));
    }
    c
}

/// A grade as it is read; T and M are not on the A to F scale and say what they mean.
fn grade_words(cx: &Cx, letter: &str) -> String {
    match letter {
        "T" => cx.text("blue_crypto.tls.grade_untrusted").to_string(),
        "M" => cx.text("blue_crypto.tls.grade_name").to_string(),
        _ => cx.format("blue_crypto.tls.grade_letter", &[("letter", &letter)]),
    }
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
        (cx.text("blue_crypto.tls.target"), a.target()),
        (cx.text("blue_crypto.tls.address"), a.address.clone()),
        (
            cx.text("blue_crypto.tls.assessed"),
            ui::utc_stamp(a.assessed_at_ms),
        ),
        (
            cx.text("blue_crypto.tls.grade"),
            match g.score {
                Some(s) => cx.format(
                    "blue_crypto.tls.scored",
                    &[("letter", &g.letter), ("score", &s)],
                ),
                None => cx.format("blue_crypto.tls.not_graded", &[("letter", &g.letter)]),
            },
        ),
        (cx.text("blue_crypto.inv.kind_protocol"), n.version.clone()),
        ("Suite", n.suite.clone()),
        (
            cx.text("blue_crypto.tls.key_exchange"),
            n.group
                .clone()
                .unwrap_or_else(|| cx.text("blue_crypto.tls.not_reported").to_string()),
        ),
        (
            "ALPN",
            n.alpn_selected.clone().unwrap_or_else(|| {
                cx.format(
                    "blue_crypto.tls.alpn_none",
                    &[("offered", &n.alpn_offered.join(", "))],
                )
            }),
        ),
        (
            cx.text("blue_crypto.tls.names_host"),
            yes_no(
                a.name_matches,
                cx.text("ui.yes"),
                cx.text("ui.no"),
                cx.text("blue_crypto.unknown"),
            ),
        ),
        (
            cx.text("blue_crypto.tls.trust"),
            if a.trust.trusted {
                cx.text("blue_crypto.tls.trusted").to_string()
            } else {
                a.trust.reason.as_deref().map_or_else(
                    || cx.text("blue_crypto.tls.not_trusted").to_string(),
                    ui::text::capitalize,
                )
            },
        ),
        (
            "OCSP stapling",
            yes_no(
                a.ocsp_stapled,
                cx.text("blue_crypto.tls.stapled"),
                cx.text("blue_crypto.tls.not_stapled"),
                cx.text("blue_crypto.unknown"),
            ),
        ),
    ];
    if let Some(l) = leaf {
        rows.push((
            cx.text("blue_crypto.inv.kind_certificate"),
            shown(&l.subject),
        ));
        rows.push((
            cx.text("blue_crypto.tls.valid"),
            valid_span(cx, l.not_before, l.not_after),
        ));
    }
    let not_tested_cols = [
        Col::fill(cx.text("blue_crypto.tls.what"), 144.0),
        Col::fill(cx.text("blue_crypto.tls.why"), 160.0),
    ];
    let not_tested = Table::new(&ink, &not_tested_cols).fit(width).block(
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
            cx.text("blue_crypto.tls.not_tested"),
            std::iter::empty::<El<App>>(),
        ))
        .child(not_tested)
}

fn suites(cx: &Cx, a: &TlsAssessment, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    let result = |p: &Probe| cells::words(&ink, probe_words(cx, p), tone_ink(t, probe_tone(p)));
    let version = cx.text("blue_crypto.inv.prop_version");
    let outcome = cx.text("blue_crypto.tls.result");
    let protocol_cols = [Col::text(version, 80.0), Col::fill(outcome, 140.0)];
    let suite_cols = [
        Col::text(version, 80.0),
        Col::fill("Suite", 140.0),
        Col::text(cx.text("blue_crypto.tls.forward_secrecy"), 112.0).drops(1),
        Col::fill(outcome, 96.0),
    ];
    let group_cols = [
        Col::text(version, 80.0),
        Col::fill(cx.text("blue_crypto.tls.group"), 120.0),
        Col::fill(outcome, 112.0),
    ];
    let protocols = Table::new(&ink, &protocol_cols).fit(width).block(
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
    let suite_rows = Table::new(&ink, &suite_cols).fit(width).block(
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
                        cells::words(
                            &ink,
                            cx.text(if s.forward_secrecy { "ui.yes" } else { "ui.no" })
                                .to_string(),
                            ink.body,
                        ),
                        result(&s.outcome),
                    ],
                )
            })
            .collect(),
    );
    let groups = Table::new(&ink, &group_cols).fit(width).block(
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
        .child(head(
            "blue-crypto-tls-protocols-head",
            cx.text("blue_crypto.tls.protocol_versions"),
        ))
        .child(protocols)
        .child(head(
            "blue-crypto-tls-suites-head",
            cx.text("blue_crypto.tls.cipher_suites"),
        ))
        .child(suite_rows)
        .child(head(
            "blue-crypto-tls-groups-head",
            cx.text("blue_crypto.tls.groups"),
        ))
        .child(groups)
}

fn certificates(cx: &Cx, a: &TlsAssessment, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    if a.chain.is_empty() {
        return ui::empty_state(
            cx,
            "blue-crypto-tls-no-chain",
            cx.text("blue_crypto.tls.no_certificate"),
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
    let cert_cols = [
        Col::text("#", 32.0),
        Col::fill(cx.text("blue_crypto.inv.prop_subject"), 140.0),
        Col::fill(cx.text("blue_crypto.inv.prop_issuer"), 140.0).drops(2),
        Col::text(cx.text("blue_crypto.tls.not_after"), 128.0),
        Col::text(cx.text("blue_crypto.tls.key"), 88.0).drops(1),
        Col::fill(cx.text("blue_crypto.tls.signature"), 140.0).drops(3),
    ];
    let table = Table::new(&ink, &cert_cols)
        .fit(width)
        .block("blue-crypto-tls-chain", lines);
    let mut out = col().w_full().gap(space::SM).child(table);
    if let Some(leaf) = a.chain.first() {
        let names = if leaf.sans.is_empty() {
            cx.text("blue_crypto.tls.no_names").to_string()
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
                (cx.text("blue_crypto.tls.names"), names),
                (cx.text("blue_crypto.tls.serial"), leaf.serial_hex.clone()),
                ("SHA-256", leaf.sha256.clone()),
                (
                    cx.text("blue_crypto.tls.self_signed"),
                    cx.text(if leaf.self_signed { "ui.yes" } else { "ui.no" })
                        .to_string(),
                ),
                (
                    cx.text("blue_crypto.tls.valid"),
                    valid_span(cx, leaf.not_before, leaf.not_after),
                ),
            ],
        ));
    }
    if a.chain_cut {
        out = out.child(ui::tool::note(
            cx,
            "blue-crypto-tls-chain-cut",
            cx.text("blue_crypto.tls.chain_cut"),
            None,
        ));
    }
    out
}

fn findings(app: &App, cx: &Cx, a: &TlsAssessment, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    if a.findings.is_empty() {
        return ui::empty_state(
            cx,
            "blue-crypto-tls-no-findings",
            cx.text("blue_crypto.tls.no_findings"),
            Some(cx.text("blue_crypto.tls.no_findings_help")),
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
                        cx.text(super::crypto_severity_key(f.severity)).to_string(),
                        tone_ink(t, severity_tone(f.severity)),
                    ),
                    cells::words(&ink, f.title.replace('`', ""), ink.body),
                    cells::mono(&ink, f.cwe.as_str(), ink.body),
                ],
            )
            .chosen(i == sel, move |s: &mut App| s.blue_crypto.tls.finding = i)
        })
        .collect();
    let finding_cols = [
        Col::text(cx.text("blue_crypto.severity.head"), 88.0),
        Col::fill(cx.text("blue_crypto.finding"), 150.0),
        Col::text("CWE", 80.0).drops(1),
    ];
    let table = Table::new(&ink, &finding_cols)
        .fit(width)
        .block("blue-crypto-tls-findings", lines);
    let f: &TlsFinding = &a.findings[sel];
    col().w_full().gap(space::SM).child(table).child(detail(
        cx,
        "blue-crypto-tls-finding-detail",
        &f.title.replace('`', ""),
        &[
            ("", &f.detail.replace('`', "")),
            (
                cx.text("blue_crypto.tls.remediation"),
                &f.remediation.replace('`', ""),
            ),
        ],
    ))
}

fn grade_view(cx: &Cx, a: &TlsAssessment, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    let g = &a.grade;
    let step_cols = [
        Col::fill(cx.text("blue_crypto.tls.rule_applied"), 150.0),
        Col::fill(cx.text("blue_crypto.tls.effect"), 110.0),
    ];
    let table = Table::new(&ink, &step_cols).fit(width).block(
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
                .child(ui::tag(
                    cx,
                    grade_words(cx, &g.letter),
                    grade_tone(&g.letter),
                ))
                .child(ui::tag(
                    cx,
                    g.score.map_or_else(
                        || cx.text("blue_crypto.tls.no_score").to_string(),
                        |s| cx.format("blue_crypto.tls.of_100", &[("score", &s)]),
                    ),
                    Tone::Neutral,
                )),
        )
        .child(ui::section_header(
            cx,
            "blue-crypto-tls-steps-head",
            cx.text("blue_crypto.tls.how_graded"),
            std::iter::empty::<El<App>>(),
        ))
        .child(table)
        .child(ui::section_header(
            cx,
            "blue-crypto-tls-rules-head",
            cx.text("blue_crypto.tls.the_rules"),
            std::iter::empty::<El<App>>(),
        ))
        .child(rules)
        .child(ui::tool::note(
            cx,
            "blue-crypto-tls-rules-note",
            cx.text("blue_crypto.tls.rules_note"),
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
        ui::select(
            "blue-crypto-tls-history",
            cx.text("blue_crypto.tls.assessment"),
        )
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
                cx.text("blue_crypto.tls.reading_saved"),
            )
        } else {
            ui::empty_state(
                cx,
                "blue-crypto-tls-choose",
                cx.text("blue_crypto.tls.choose_target"),
                Some(cx.text("blue_crypto.tls.choose_help")),
                None,
            )
        };
        return ui::part("blue-crypto-tls-result")
            .title(cx.text("blue_crypto.tls.assessment"))
            .body([body])
            .build(t);
    };
    let letter = a.grade.letter.clone();
    let title = if tls.demo {
        cx.format("blue_crypto.tls.demo_title", &[("target", &a.target())])
    } else {
        a.target()
    };
    let strip = ui::part::title_strip(
        t,
        "blue-crypto-tls-result-strip",
        Some(&title),
        None,
        Some((grade_words(cx, &letter), grade_tone(&letter))),
        [],
    );
    let seg = ui::segmented(
        "blue-crypto-tls-section",
        cx.text("blue_crypto.tls.section"),
        SECTIONS.iter().map(|s| cx.text(s.0)),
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

/// The target to assess, and Assess.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    mut tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let tls = &app.blue_crypto.tls;
    let field = ui::field(
        cx,
        "blue-crypto-tls-target",
        cx.text("blue_crypto.tls.target_field"),
        tls.target.clone(),
    )
    .placeholder(cx.text("blue_crypto.tls.target_hint"))
    .on_change(|s: &mut App, _, v| s.blue_crypto.tls.target = v)
    .on_submit(|s: &mut App, _| assess(s))
    .build(cx)
    .w(220.0)
    .h(Tokens::of(cx.theme()).chrome_h);
    tools = tools.control(field, 220.0);
    if tls.shown().is_some() && !tls.demo {
        tools = tools.more(
            MenuOption::new(cx.text("blue_crypto.tls.create_findings"))
                .on_press(|s: &mut App, _| create_findings(s)),
        );
    }
    tools.primary(
        "blue-crypto-tls-run",
        cx.text(if tls.busy {
            "blue_crypto.tls.assessing"
        } else {
            "blue_crypto.tls.assess"
        }),
        Some(weft::Builtin::Play),
        tls.busy,
        |s, _| assess(s),
    )
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let tls = &app.blue_crypto.tls;
    let out = col().key("blue-crypto-tls-root").w_full().h_full();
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
                cx.text("blue_crypto.tls.assessing_server"),
                cx.text("blue_crypto.tls.takes_minute"),
            )
        } else {
            (
                cx.text("blue_crypto.tls.none_yet"),
                cx.text("blue_crypto.tls.none_yet_help"),
            )
        };
        return out.child(ui::empty_state(
            cx,
            "blue-crypto-tls-empty",
            title,
            Some(words),
            (!tls.busy).then(|| {
                ui::button(
                    cx,
                    "blue-crypto-tls-demo",
                    cx.text("blue_crypto.load_demo"),
                    Kind::Quiet,
                )
                .on_press(|s: &mut App, _| load_demo(s))
                .build(cx)
            }),
        ));
    }
    let split = ui::master_detail(
        "blue-crypto-tls-split",
        cx.text("blue_crypto.tls.resize"),
        &tls.split,
        app.body_box(cx, Pane::BlueCrypto),
    );
    let lay = split.layout();
    let list = targets_part(app, cx);
    let result = assessment_part(app, cx, lay.second.0 - TABLE_MARGIN);
    out.child(
        split
            .build(cx, list, result.grow(1.0).h(0.0), |s| {
                &mut s.blue_crypto.tls.split
            })
            .w_full()
            .grow(1.0)
            .h(0.0),
    )
}

fn valid_span(cx: &Cx, not_before: i64, not_after: i64) -> String {
    cx.format(
        "blue_crypto.tls.span",
        &[
            ("from", &ui::utc_stamp(not_before * 1000)),
            ("to", &ui::utc_stamp(not_after * 1000)),
        ],
    )
}

/// The most characters of a certificate string the pane shows.
pub(super) const MAX_CERT_TEXT: usize = 120;

/// A string a server chose (certificate subject, issuer or name), made safe to show.
pub(super) fn shown(raw: &str) -> String {
    pty::sanitize_identifier(raw, MAX_CERT_TEXT)
}
