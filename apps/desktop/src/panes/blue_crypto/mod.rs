//! Crypto & Blue Ops: what a server's TLS offers, the cryptography the workspace has seen, and
//! detection rules tested on captured traffic, with the audit tools, threat intel and incident
//! tabletop beside them.
//!
//! - **TLS** ([`tls`]): assesses a host in scope with rustls through the scope, address and
//!   pacing checks the scanners use; stores each result per target and grades it by stated
//!   rules. What rustls cannot offer is listed as not tested.
//! - **Inventory** ([`inventory`]): algorithms, protocols, certificates and cookie flags from
//!   TLS assessments, captured traffic and code review findings, and the CycloneDX 1.6 CBOM.
//! - **Detection** ([`detection`]): Sigma rules (`sigma-rust`) run over captured traffic mapped to
//!   log-like events, with per-rule test cases; YARA and Falco on Penta's subset interpreter.
//! - **Coverage** ([`coverage`]): the ATT&CK techniques the findings and rules name, each
//!   detected, only logged or a blind spot, with D3FEND countermeasures and a Sigma rule to
//!   start from (`workflow::detection_coverage`).
//! - **Audit tools** ([`audit`]): OAuth 2 and OIDC, SAML, nonce and timing, key zeroization and
//!   the known-answer tests (`proxy::crypto_audit`).
//! - **CTI and forensics** ([`cti`]): CISA KEV and STIX against the workspace, audit-log
//!   compromise assessment, purple-team MTTD (`domain::{cti, forensics}`).
//! - **IR tabletop** ([`tabletop`]): NIST SP 800-61r3 scenarios with scoring (`agent`).
//!
//! Nothing is seeded. A tab with nothing in it says so, and its demo data is loaded on request
//! and held in memory only.

mod audit;
mod coverage;
mod cti;
mod detection;
mod inventory;
mod samples;
mod table;
mod tabletop;
mod tls;
mod tls_store;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

use agent::{
    IrPhase, PhaseScoreSummary, TabletopAfterActionReport, TabletopScenario, TabletopSession,
    builtin_tabletop_scenarios,
};
use domain::{
    AssetGraph, AuditLogSource, CompromiseAssessmentReport, CtiCorrelationReport, ForensicSeverity,
    ForensicTimeline, KevEntry, PurpleMttdReport, PurpleSimulationEvent, StixBundleSummary,
    compute_purple_mttd, correlate_cti_with_assets, ingest_audit_timeline, parse_kev_catalog,
    parse_stix_bundle, run_compromise_assessment,
};
use proxy::{
    CryptoAuditCategory, CryptoAuditFinding, CryptoAuditSeverity, CryptoVectorSuiteReport,
    MIN_TIMING_SAMPLES_PER_CLASS, NonceSample, OAuthFlowSample, TimingAnalysisReport,
    analyze_timing_side_channel, audit_key_zeroization_source, audit_oauth_oidc_flow,
    audit_saml_assertion, detect_nonce_iv_reuse, run_crypto_test_vectors,
};
use serde_json::json;
use weft::kit::{CodeEditor, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cursor, Cx, El, Role, TextAlign, col, row};
use workflow::{DetectionRuleKind, DetectionTestCase};

use crate::App;
use crate::panes::Pane;
use ui::FadeScroll;
use ui::tool::{detail, note, option_row, preview, result_scroll, select_w, summary, tone_ink};
use ui::{self, Kind, Tokens, grid, space};

use samples::*;

const TAB_KEYS: [&str; 7] = [
    "blue_crypto.tab.tls",
    "blue_crypto.tab.inventory",
    "blue_crypto.tab.detection",
    "blue_crypto.tab.coverage",
    "blue_crypto.tab.audit",
    "blue_crypto.tab.cti",
    "blue_crypto.tab.tabletop",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    #[default]
    Tls,
    Inventory,
    Detection,
    Coverage,
    Audit,
    Cti,
    Tabletop,
}

impl Tab {
    const ALL: [Tab; 7] = [
        Tab::Tls,
        Tab::Inventory,
        Tab::Detection,
        Tab::Coverage,
        Tab::Audit,
        Tab::Cti,
        Tab::Tabletop,
    ];

    fn index(self) -> usize {
        Self::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }

    fn from_index(idx: usize) -> Self {
        Self::ALL.get(idx).copied().unwrap_or_default()
    }
}

// ---- Pane State ---------------------------------------------------------------------------

#[derive(Default)]
pub struct State {
    loaded: bool,
    tab: Tab,
    /// The input and result split of the three tool tabs below.
    splits: ui::tool::Splits,
    tls: tls::State,
    inventory: inventory::State,
    detection: detection::State,
    coverage: coverage::State,
    audit: audit::State,
    cti: cti::State,
    tabletop: tabletop::State,
}

// ---- Entry points -------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let labels = TAB_KEYS.map(|key| app.text(key));
    super::sections(
        "blue-crypto-tabs",
        labels.iter().map(String::as_str),
        app.blue_crypto.tab.index(),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.blue_crypto.tab = Tab::from_index(index);
    reread(app);
}

/// Makes the rows of the tab on show again, if it makes them from the workspace.
fn reread(app: &mut App) {
    match app.blue_crypto.tab {
        Tab::Inventory => inventory::refresh(app),
        Tab::Coverage => coverage::refresh(app),
        _ => {}
    }
}

/// The island header's tools: each section's choices and its run.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let tools = ui::header_tools("blue-crypto-tools");
    match app.blue_crypto.tab {
        Tab::Tls => tls::header_tools(app, cx, tools),
        Tab::Inventory => inventory::header_tools(app, cx, tools),
        Tab::Detection => detection::header_tools(app, cx, tools),
        Tab::Coverage => coverage::header_tools(app, cx, tools),
        Tab::Audit => audit::header_tools(app),
        Tab::Cti => cti::header_tools(app, cx, tools),
        Tab::Tabletop => tabletop::header_tools(app, cx, tools),
    }
}

/// The pane was shown: read what it keeps, once.
pub fn opened(app: &mut App, _act: &mut Act) {
    if app.blue_crypto.loaded {
        return;
    }
    app.blue_crypto.loaded = true;
    tls::load(app);
    detection::load(app);
    reread(app);
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::BlueCrypto);
    let body = match app.blue_crypto.tab {
        Tab::Tls => tls::view(app, cx),
        Tab::Inventory => inventory::view(app, cx),
        Tab::Detection => detection::view(app, cx),
        Tab::Coverage => coverage::view(app, cx),
        Tab::Audit => audit::view_crypto_tab(app, cx),
        Tab::Cti => cti::view_cti_forensics_tab(app, cx, width),
        Tab::Tabletop => tabletop::view_tabletop_tab(app, cx, width),
    };
    col().key("blue-crypto-root").w_full().h_full().child(body)
}

// ---- Helpers the tool tabs share ----------------------------------------------------------

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn crypto_severity_tone(sev: CryptoAuditSeverity) -> Tone {
    match sev {
        CryptoAuditSeverity::Critical | CryptoAuditSeverity::High => Tone::Danger,
        CryptoAuditSeverity::Medium => Tone::Warning,
        CryptoAuditSeverity::Low | CryptoAuditSeverity::Info => Tone::Neutral,
    }
}

/// The catalog key of the severity as it is read.
fn crypto_severity_key(sev: CryptoAuditSeverity) -> &'static str {
    match sev {
        CryptoAuditSeverity::Critical => "blue_crypto.severity.critical",
        CryptoAuditSeverity::High => "blue_crypto.severity.high",
        CryptoAuditSeverity::Medium => "blue_crypto.severity.medium",
        CryptoAuditSeverity::Low => "blue_crypto.severity.low",
        CryptoAuditSeverity::Info => "blue_crypto.severity.info",
    }
}

fn crypto_category_key(cat: CryptoAuditCategory) -> &'static str {
    match cat {
        CryptoAuditCategory::OAuthOidc => "blue_crypto.category.oauth",
        CryptoAuditCategory::Saml => "blue_crypto.category.saml",
        CryptoAuditCategory::NonceIvReuse => "blue_crypto.category.nonce",
        CryptoAuditCategory::TimingSideChannel => "blue_crypto.category.timing",
        CryptoAuditCategory::KeyZeroization => "blue_crypto.category.zeroization",
        CryptoAuditCategory::TestVector => "blue_crypto.category.kat",
    }
}

fn forensic_severity_tone(sev: ForensicSeverity) -> Tone {
    match sev {
        ForensicSeverity::Critical | ForensicSeverity::High => Tone::Danger,
        ForensicSeverity::Medium => Tone::Warning,
        ForensicSeverity::Low => Tone::Neutral,
    }
}

fn forensic_severity_key(sev: ForensicSeverity) -> &'static str {
    match sev {
        ForensicSeverity::Critical => "blue_crypto.severity.critical",
        ForensicSeverity::High => "blue_crypto.severity.high",
        ForensicSeverity::Medium => "blue_crypto.severity.medium",
        ForensicSeverity::Low => "blue_crypto.severity.low",
    }
}

/// This pane's tool split, bound to its models.
fn tool(app: &App, cx: &Cx, key: &str, width: f32, input: El<App>, result: El<App>) -> El<App> {
    let h = app.body_box(cx, Pane::BlueCrypto).1;
    let result = ui::part(format!("{key}-result"))
        .body([result])
        .build(cx.theme())
        .w_full()
        .h_full();
    app.blue_crypto
        .splits
        .build(cx, key, (width, h), input, result, |s| {
            &mut s.blue_crypto.splits
        })
}

/// A tool's input beside its result, without a bar of its own: the header holds the choices.
fn input_part(cx: &Cx, key: &str, body: impl IntoIterator<Item = El<App>>) -> El<App> {
    ui::part(key).body(body).build(cx.theme()).w_full().h_full()
}

/// An editor region under its header: the header names it, the well fills the rest.
fn editor_region(cx: &Cx, key: &str, title: &str, editor: CodeEditor<App>) -> El<App> {
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(
            cx,
            &format!("{key}-head"),
            title,
            std::iter::empty::<El<App>>(),
        ))
        .child(ui::code_editor(cx, key, editor))
}

/// `el` held in from the region's edge by the part inset: for a control or a block of words
/// that sits beside tables, which carry their own.
fn inset(cx: &Cx, el: El<App>) -> El<App> {
    col()
        .w_full()
        .pad_xy(Tokens::of(cx.theme()).inset, 0.0)
        .child(el)
}

/// The "nothing here yet" state of a tool's result, with the way to demo data.
fn demo_empty(cx: &Cx, key: &str, title: &str, words: &str, load: fn(&mut App)) -> El<App> {
    ui::empty_state(
        cx,
        key,
        title,
        Some(words),
        Some(
            ui::button(
                cx,
                &format!("{key}-demo"),
                cx.text("blue_crypto.load_demo"),
                Kind::Quiet,
            )
            .on_press(move |s: &mut App, _| load(s))
            .build(cx),
        ),
    )
}
