//! The engines Policy & GRC had before it knew a catalogue, kept as tools under Checks:
//!
//! - `workflow::policy_sspm`: policy-as-code and SSPM audit of pasted OPA/Rego, Kyverno,
//!   Terraform and SSPM JSON.
//! - `proxy::abuse_control`: the scoped abuse-control verification (live, scope-checked).
//! - `domain::grc`: control drift (fed by the workspace's saved posture snapshot, or pasted),
//!   evidence-backed vendor questionnaires and SAMM/CSF maturity scorecards (paste-in).
//! - The retest attestation and board report (fed from the workspace's findings, or pasted).

mod ace;
mod attestation;
mod compliance;
mod engine;
mod labels;
mod policy;
pub(super) mod samples;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use ::policy::ActionRisk;
use domain::HeaderList;
use domain::grc::{
    ComplianceSnapshot, ControlDriftKind, ControlDriftReport, ControlRecord, ControlStatus,
    FrameworkId, MaturityScorecard, MaturityScorecardInput, NistCsfFunction, NistCsfFunctionScore,
    QuestionnaireAnswerStatus, QuestionnaireQuestion, RetestAttestation, RetestAttestationInput,
    RetestFindingRecord, RetestStatus, SammFunction, SammFunctionScore, TprmQuestionnaireReport,
    VerifiedEvidenceRecord, build_retest_attestation, compute_maturity_scorecard,
    diff_compliance_snapshots, draft_tprm_questionnaire, render_grc_board_report_html,
    render_retest_attestation_html, render_retest_attestation_markdown,
};
use proxy::abuse_control::{
    AceConfig, AceReport, AceScenarioKind, MAX_ACE_DELAY_MS, MAX_ACE_REQUESTS,
    default_ace_block_body_markers, default_ace_block_statuses, run_abuse_control_test_with_pacer,
};
use serde::{Deserialize, Serialize};
use weft::kit::{CodeEditor, MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col};
use workflow::policy_sspm::{
    AuditDomain, DeviceTrustPosture, MAX_POLICY_FINDINGS, PolicyArtifact, PolicyArtifactKind,
    PolicySeverity, PolicySspmFinding, PolicySspmReport, SspmProvider, SspmSnapshot,
    audit_policy_and_sspm,
};
use workflow::{WorkflowNodeKind, WorkflowSpec, find_builtin_workflow};

use self::engine::*;
use self::labels::*;
use self::samples::*;
use crate::App;
use crate::panes::Pane;
use ui::tool::{detail, note, preview, region, result_scroll, summary, tone_ink};
use ui::{self, FadeScroll, Kind, Size, Tokens, grid, space};

const TOOL_KEYS: [&str; 4] = [
    "policy.tool.policy_sspm",
    "policy.tool.abuse",
    "policy.tool.compliance",
    "policy.tool.attestation",
];

const POLICY_INPUT_KEYS: [&str; 4] = [
    "policy.kind.rego",
    "policy.kind.kyverno",
    "policy.kind.terraform",
    "policy.kind.sspm",
];

const DOMAIN_FILTER_KEYS: [&str; 4] = [
    "policy.domain.all",
    "policy.domain.code",
    "policy.domain.sspm",
    "policy.domain.device",
];

const ACE_SCENARIO_KEYS: [&str; 4] = [
    "policy.ace.rate",
    "policy.ace.scraping",
    "policy.ace.lockout",
    "policy.ace.replay",
];

const ACE_METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

const GRC_EDITOR_KEYS: [&str; 3] = [
    "policy.cm.drift_snapshots",
    "policy.cm.questionnaire",
    "policy.cm.samm_csf",
];

const EXPORT_FORMAT_KEYS: [&str; 3] = [
    "policy.attest.fmt_md",
    "policy.attest.fmt_html",
    "policy.attest.fmt_board",
];

const W19_WORKFLOW_ID: &str = "cloud-policy-sspm-grc";

// ---- Domain Selectors ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CheckTool {
    #[default]
    PolicySspm,
    AbuseControl,
    ComplianceMaturity,
    AttestationExport,
}

impl CheckTool {
    fn index(self) -> usize {
        match self {
            Self::PolicySspm => 0,
            Self::AbuseControl => 1,
            Self::ComplianceMaturity => 2,
            Self::AttestationExport => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::AbuseControl,
            2 => Self::ComplianceMaturity,
            3 => Self::AttestationExport,
            _ => Self::PolicySspm,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PolicyInputKind {
    #[default]
    OpaRego,
    KyvernoYaml,
    TerraformHcl,
    SspmJson,
}

impl PolicyInputKind {
    fn index(self) -> usize {
        match self {
            Self::OpaRego => 0,
            Self::KyvernoYaml => 1,
            Self::TerraformHcl => 2,
            Self::SspmJson => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::KyvernoYaml,
            2 => Self::TerraformHcl,
            3 => Self::SspmJson,
            _ => Self::OpaRego,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainFilter {
    #[default]
    All,
    PolicyAsCode,
    Sspm,
    DeviceTrust,
}

impl DomainFilter {
    fn index(self) -> usize {
        match self {
            Self::All => 0,
            Self::PolicyAsCode => 1,
            Self::Sspm => 2,
            Self::DeviceTrust => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::PolicyAsCode,
            2 => Self::Sspm,
            3 => Self::DeviceTrust,
            _ => Self::All,
        }
    }

    fn matches(self, domain: AuditDomain) -> bool {
        match self {
            Self::All => true,
            Self::PolicyAsCode => domain == AuditDomain::PolicyAsCode,
            Self::Sspm => domain == AuditDomain::Sspm,
            Self::DeviceTrust => domain == AuditDomain::DeviceTrust,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GrcInputSection {
    #[default]
    Drift,
    Tprm,
    Maturity,
}

impl GrcInputSection {
    fn index(self) -> usize {
        match self {
            Self::Drift => 0,
            Self::Tprm => 1,
            Self::Maturity => 2,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Tprm,
            2 => Self::Maturity,
            _ => Self::Drift,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExportFormat {
    #[default]
    AttestationMarkdown,
    AttestationHtml,
    BoardReportHtml,
}

impl ExportFormat {
    fn index(self) -> usize {
        match self {
            Self::AttestationMarkdown => 0,
            Self::AttestationHtml => 1,
            Self::BoardReportHtml => 2,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::AttestationHtml,
            2 => Self::BoardReportHtml,
            _ => Self::AttestationMarkdown,
        }
    }

    fn title_key(self) -> &'static str {
        match self {
            Self::AttestationMarkdown => "policy.attest.title_md",
            Self::AttestationHtml => "policy.attest.title_html",
            Self::BoardReportHtml => "policy.attest.title_board",
        }
    }
}

fn ace_scenario_from_index(idx: usize) -> AceScenarioKind {
    match idx {
        1 => AceScenarioKind::AntiScraping,
        2 => AceScenarioKind::CredentialLockout,
        3 => AceScenarioKind::BusinessLogicReplay,
        _ => AceScenarioKind::RateLimit,
    }
}

// ---- Editable JSON Envelope Types ---------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftPairInput {
    pub baseline: ComplianceSnapshot,
    pub current: ComplianceSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TprmBundleInput {
    pub questions: Vec<QuestionnaireQuestion>,
    pub evidence: Vec<VerifiedEvidenceRecord>,
}

// ---- State ----------------------------------------------------------------------------------

/// What the tools hold: inputs (empty until typed, pasted or loaded as demo data) and the
/// reports they made.
pub struct Checks {
    // Which run of each engine may land: a result of an older run is dropped.
    policy_gen: u64,
    compliance_gen: u64,
    attest_gen: u64,
    render_gen: u64,
    tool: CheckTool,
    tool_open: bool,
    splits: ui::tool::Splits,
    policy_sel: usize,
    tprm_sel: usize,

    // Tab 1: Cloud Policy & SSPM
    policy_input_kind: PolicyInputKind,
    policy_input_open: bool,
    opa_input: String,
    kyverno_input: String,
    terraform_input: String,
    sspm_input: String,
    domain_filter: DomainFilter,
    domain_filter_open: bool,
    findings_query: String,
    policy_report: Option<PolicySspmReport>,
    policy_error: Option<Said>,

    // Tab 2: Abuse Control (ACE)
    ace_scenario_idx: usize,
    ace_scenario_open: bool,
    ace_method_idx: usize,
    ace_method_open: bool,
    ace_target_url: String,
    ace_max_requests: String,
    ace_min_delay_ms: String,
    ace_block_statuses: String,
    ace_block_markers: String,
    ace_body_template: String,
    ace_stop_on_first_block: bool,
    ace_running: bool,
    ace_report: Option<AceReport>,
    ace_error: Option<Said>,

    // Tab 3: Compliance & Maturity
    grc_input_section: GrcInputSection,
    grc_input_open: bool,
    drift_input: String,
    drift_report: Option<ControlDriftReport>,
    drift_current_snapshot: Option<ComplianceSnapshot>,
    drift_error: Option<Said>,

    tprm_input: String,
    tprm_report: Option<TprmQuestionnaireReport>,
    tprm_error: Option<Said>,

    maturity_input: String,
    maturity_scorecard: Option<MaturityScorecard>,
    maturity_error: Option<Said>,

    // Tab 4: Attestation & Board Export
    attestation_input: String,
    attestation: Option<RetestAttestation>,
    attestation_error: Option<Said>,
    export_format: ExportFormat,
    export_format_open: bool,
    export_preview: Option<String>,
    export_error: Option<Said>,
    w19_workflow: Option<WorkflowSpec>,
}

impl Default for Checks {
    fn default() -> Self {
        let default_statuses = default_ace_block_statuses()
            .into_iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let default_markers = default_ace_block_body_markers().join(", ");
        Self {
            policy_gen: 0,
            compliance_gen: 0,
            attest_gen: 0,
            render_gen: 0,
            tool: CheckTool::PolicySspm,
            tool_open: false,
            splits: ui::tool::Splits::default(),
            policy_sel: 0,
            tprm_sel: 0,
            policy_input_kind: PolicyInputKind::OpaRego,
            policy_input_open: false,
            opa_input: String::new(),
            kyverno_input: String::new(),
            terraform_input: String::new(),
            sspm_input: String::new(),
            domain_filter: DomainFilter::All,
            domain_filter_open: false,
            findings_query: String::new(),
            policy_report: None,
            policy_error: None,

            ace_scenario_idx: 0,
            ace_scenario_open: false,
            ace_method_idx: 1,
            ace_method_open: false,
            ace_target_url: String::new(),
            ace_max_requests: "12".to_string(),
            ace_min_delay_ms: "0".to_string(),
            ace_block_statuses: default_statuses,
            ace_block_markers: default_markers,
            ace_body_template: String::new(),
            ace_stop_on_first_block: true,
            ace_running: false,
            ace_report: None,
            ace_error: None,

            grc_input_section: GrcInputSection::Drift,
            grc_input_open: false,
            drift_input: String::new(),
            drift_report: None,
            drift_current_snapshot: None,
            drift_error: None,

            tprm_input: String::new(),
            tprm_report: None,
            tprm_error: None,

            maturity_input: String::new(),
            maturity_scorecard: None,
            maturity_error: None,

            attestation_input: String::new(),
            attestation: None,
            attestation_error: None,
            export_format: ExportFormat::AttestationMarkdown,
            export_format_open: false,
            export_preview: None,
            export_error: None,
            w19_workflow: find_builtin_workflow(W19_WORKFLOW_ID),
        }
    }
}

// ---- Tools ----------------------------------------------------------------------------------

fn reset_compliance_samples(s: &mut App) {
    s.policy_grc.checks.drift_input = sample_drift_pair_json();
    s.policy_grc.checks.tprm_input = sample_tprm_bundle_json();
    s.policy_grc.checks.maturity_input = sample_maturity_input_json();
    run_compliance_maturity_action(s, true);
}

/// Shows the board report built from the compliance results in the attestation tool.
fn export_board_report_action(s: &mut App) {
    s.policy_grc.checks.export_format = ExportFormat::BoardReportHtml;
    s.policy_grc.checks.tool = CheckTool::AttestationExport;
    render_active_export(s, true);
}

/// The header's tools: which check, then what it runs, loads and filters.
pub fn header_tools(app: &App, cx: &Cx, tools: ui::HeaderTools<App>) -> ui::HeaderTools<App> {
    let st = &app.policy_grc.checks;
    let t = cx.theme();
    let folded = app.pane_width(cx, Pane::PolicyGrc) < VIEWS_FOLD_UNDER;
    let labels = TOOL_KEYS.map(|key| cx.text(key));
    let picker = ui::segmented("policy-grc-check-tool", cx.text("policy.check"), labels)
        .chrome()
        .selected(Some(st.tool.index()))
        .on_select(|s: &mut App, _, i| {
            s.policy_grc.checks.tool = CheckTool::from_index(i);
            s.policy_grc.filters_open = false;
        })
        .fold(
            if folded { Size::Compact } else { Size::Wide },
            st.tool_open,
            |s: &mut App, o| s.policy_grc.checks.tool_open = o,
        )
        .build(cx);
    let picker_w = if folded {
        ui::tool::select_w(t, &labels, 220.0)
    } else {
        crate::panes::intercept::table::segmented_w(t, &labels)
    };
    let tools = tools.control(picker, picker_w);
    match st.tool {
        CheckTool::PolicySspm => policy::header_tools(app, cx, tools),
        CheckTool::AbuseControl => tools.primary(
            "policy-grc-ace-run",
            cx.text(if st.ace_running {
                "policy.ace.probing"
            } else {
                "policy.ace.probe"
            }),
            Some(Builtin::Play),
            st.ace_running,
            |s: &mut App, _| run_ace_test_action(s),
        ),
        CheckTool::ComplianceMaturity => tools
            .more(
                MenuOption::new(cx.text("policy.cm.fill"))
                    .on_press(|s: &mut App, _| fill_drift_from_workspace(s)),
            )
            .tool(
                "policy-grc-cm-export",
                cx.text("policy.cm.export_board"),
                Builtin::Download,
                false,
                |s: &mut App, _| export_board_report_action(s),
            )
            .primary(
                "policy-grc-cm-run",
                cx.text("policy.cm.evaluate"),
                Some(Builtin::Play),
                false,
                |s: &mut App, _| run_compliance_maturity_action(s, true),
            ),
        CheckTool::AttestationExport => tools
            .more(
                MenuOption::new(cx.text("policy.attest.load_secrets")).on_press(
                    |s: &mut App, _| {
                        s.policy_grc.checks.attestation_input = sample_attestation_input_json(true);
                        run_attestation_export_action(s, true);
                    },
                ),
            )
            .more(
                MenuOption::new(cx.text("policy.attest.load_clean")).on_press(|s: &mut App, _| {
                    s.policy_grc.checks.attestation_input = sample_attestation_input_json(false);
                    run_attestation_export_action(s, true);
                }),
            )
            .primary(
                "policy-grc-attest-run",
                cx.text("policy.attest.generate"),
                Some(Builtin::Play),
                false,
                |s: &mut App, _| run_attestation_export_action(s, true),
            ),
    }
}

/// Under this pane width the four checks are a menu in the header.
const VIEWS_FOLD_UNDER: f32 = 1450.0;

/// The Checks tab: the chosen check.
pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::PolicyGrc);
    let body = match app.policy_grc.checks.tool {
        CheckTool::PolicySspm => policy::view(app, cx, width),
        CheckTool::AbuseControl => ace::view(app, cx, width),
        CheckTool::ComplianceMaturity => compliance::view(app, cx, width),
        CheckTool::AttestationExport => attestation::view(app, cx, width),
    };
    col().key("policy-grc-checks").w_full().h_full().child(body)
}

/// Says what a tool reads, in a note above its input.
pub(super) fn paste_in_note(cx: &Cx, key: &str, words: &str) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(key)
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .child(
            ui::text::caption(t, words)
                .color(t.colors.text_muted)
                .w_full()
                .max_lines(4),
        )
}

/// This pane's tool split, bound to its models.
pub(super) fn tool(
    app: &App,
    cx: &Cx,
    key: &str,
    width: f32,
    input: El<App>,
    result: El<App>,
) -> El<App> {
    let h = app.body_box(cx, Pane::PolicyGrc).1;
    app.policy_grc
        .checks
        .splits
        .build(cx, key, (width, h), input, result, |s| {
            &mut s.policy_grc.checks.splits
        })
}

/// A result region: a part with its title and trailing controls, then its scroll.
pub(super) fn result_region(
    cx: &Cx,
    key: &str,
    title: &str,
    trailing: Vec<El<App>>,
    scroll: El<App>,
) -> El<App> {
    ui::part(key)
        .title(title)
        .actions(trailing)
        .body([scroll])
        .build(cx.theme())
        .w_full()
        .h_full()
}

/// A table's header inside a result's scroll.
pub(super) fn table_head(cx: &Cx, key: &str, title: &str) -> El<App> {
    ui::section_header(cx, key, title, std::iter::empty::<El<App>>())
}

/// A copy button for a receipt or digest in a result header.
pub(super) fn copy_button(
    cx: &Cx,
    key: &str,
    label: &str,
    text: Option<String>,
    done: &'static str,
) -> El<App> {
    // `done` is the key of the toast.
    ui::icon_button(cx, key, label, Builtin::Copy)
        .disabled(text.is_none())
        .on_press(move |s: &mut App, act: &mut Act| {
            if let Some(text) = &text {
                act.copy(text.clone());
                s.toast(Tone::Success, s.text(done));
            }
        })
        .build(cx)
}

/// Fills the drift input with the baseline saved from Controls and the current posture, and
/// evaluates it.
pub(super) fn fill_drift_from_workspace(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(open) = app.policy_grc.open.as_ref() else {
        app.toast(Tone::Warning, app.text("policy.cm.choose_first"));
        return;
    };
    let date = crate::panes::policy_grc::today();
    let current = open
        .posture
        .snapshot(&open.cat, &format!("current-{date}"), &date);
    let id = open.cat.id.clone();
    app.spawn(
        host.grc_snapshot(id),
        move |app, _, baseline| match baseline {
            Some(baseline) => {
                let pair = DriftPairInput { baseline, current };
                match serde_json::to_string_pretty(&pair) {
                    Ok(json) => {
                        app.policy_grc.checks.drift_input = json;
                        run_compliance_maturity_action(app, true);
                    }
                    Err(e) => app.toast(
                        Tone::Danger,
                        app.format("policy.cm.pair_failed", &[("e", &e)]),
                    ),
                }
            }
            None => app.toast(Tone::Warning, app.text("policy.cm.no_baseline")),
        },
    );
}
