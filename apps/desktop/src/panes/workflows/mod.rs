//! Workflows & Suites pane: canonical DAG workflows across the 6 Penta domain suites,
//! plugin registry suite breakdown with local PATH/install availability, deterministic
//! `penta-bench` regression bench, and CycloneDX 1.6 PQC CBOM readiness analyzer.

mod canonical;
mod cbom;
mod regression;
mod suites;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use plugins::{DomainSuiteMeta, PluginRegistry, RegistryEntry};
use policy::ActionRisk;
use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, TextAlign, col, el, row, wrap_row};
use workflow::{
    CbomReadinessReport, CryptoAssetFinding, QuantumPosture, SuiteId, WorkflowMode,
    WorkflowNodeKind, WorkflowSpec, analyze_cbom_text, builtin_workflows,
};

use crate::App;
use crate::panes::Pane;
use ui::tool::tone_ink;
use ui::{self, FadeScroll, Kind, Size, Tokens, form, space};

const DEFAULT_CBOM_INPUT: &str = "ssl_ecdh_curve X25519MLKEM768;\n\
legacy_cert RSA-2048;\n\
legacy_hash MD5;\n\
cipher AES-256-GCM;";

/// The source a report names when none is typed.
const PASTED: &str = "Pasted text";

const TAB_LABELS: [&str; 4] = ["Workflows", "Domain suites", "Regression bench", "PQC CBOM"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WorkflowsTab {
    #[default]
    Canonical,
    Suites,
    Bench,
    Cbom,
}

impl WorkflowsTab {
    fn index(self) -> usize {
        match self {
            Self::Canonical => 0,
            Self::Suites => 1,
            Self::Bench => 2,
            Self::Cbom => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Suites,
            2 => Self::Bench,
            3 => Self::Cbom,
            _ => Self::Canonical,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunStagePreview {
    pub order: usize,
    pub node_id: String,
    pub title: String,
    pub kind_label: &'static str,
    pub risk: ActionRisk,
    pub status_label: &'static str,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunPreview {
    pub workflow_id: String,
    pub dag_valid: bool,
    pub summary: String,
    pub stages: Vec<DryRunStagePreview>,
}

#[derive(Debug, Clone)]
pub struct ToolAvailability {
    pub entry: RegistryEntry,
    pub in_path: bool,
    pub resolved_path: Option<String>,
}

pub struct State {
    loaded: bool,
    tab: WorkflowsTab,
    workflows: Vec<WorkflowSpec>,
    query: String,
    suite_filter: Option<SuiteId>,
    suite_open: bool,
    selected_workflow_id: Option<String>,
    dry_run: Option<DryRunPreview>,
    registry: PluginRegistry,
    registry_source: String,
    selected_suite_id: Option<String>,
    tool_availability: Vec<ToolAvailability>,
    regression: regression::State,
    cbom_input: String,
    cbom_location: String,
    cbom_report: Option<cbom::Analysis>,
    cbom_show_json: bool,
    splits: ui::Splits,
}

impl Default for State {
    fn default() -> Self {
        let workflows = builtin_workflows();
        let selected_workflow_id = workflows.first().map(|w| w.id.clone());
        let registry = build_fallback_registry();
        let selected_suite_id = registry.suites.first().map(|s| s.id.clone());
        let cbom_input = DEFAULT_CBOM_INPUT.to_string();
        let cbom_location = PASTED.to_string();
        let cbom_report = Some(cbom::Analysis::new(analyze_cbom_text(
            &cbom_input,
            &cbom_location,
        )));
        Self {
            loaded: false,
            tab: WorkflowsTab::Canonical,
            workflows,
            query: String::new(),
            suite_filter: None,
            suite_open: false,
            selected_workflow_id,
            dry_run: None,
            registry,
            registry_source: "built-in fallback".to_string(),
            selected_suite_id,
            tool_availability: Vec::new(),
            regression: regression::State::default(),
            cbom_input,
            cbom_location,
            cbom_report,
            cbom_show_json: false,
            splits: ui::Splits::default(),
        }
    }
}

/// Build the CLI command matching React's `WorkflowPane.tsx` (`buildWorkflowCliCommand`).
pub fn build_workflow_cli_command(workspace_dir: &str, workflow_id: &str) -> String {
    let safe_ws = workspace_dir.trim();
    let ws = if safe_ws.is_empty() {
        "~/.penta/workspace"
    } else {
        safe_ws
    };
    let escaped = ws.replace('\'', "'\\''");
    format!("penta workflow run --workspace '{escaped}' --workflow {workflow_id}")
}

/// Build a fallback `PluginRegistry` from `workflow::builtin_workflows()` when no
/// `registry/registry.json` is found on disk.
pub fn build_fallback_registry() -> PluginRegistry {
    let mut by_suite: BTreeMap<String, DomainSuiteMeta> = BTreeMap::new();
    for wf in builtin_workflows() {
        let suite_id = wf.suite.as_str().to_string();
        let entry = by_suite
            .entry(suite_id.clone())
            .or_insert_with(|| DomainSuiteMeta {
                id: suite_id.clone(),
                name: suite_short_name(wf.suite).to_string(),
                summary: wf.summary.clone(),
                standards: Vec::new(),
                workflow_ids: Vec::new(),
                default_passive_only: wf.safety.passive_only_lock,
            });
        if !entry.workflow_ids.contains(&wf.id) {
            entry.workflow_ids.push(wf.id);
        }
        for std_ref in wf.standards {
            if !entry.standards.contains(&std_ref) {
                entry.standards.push(std_ref);
            }
        }
    }
    PluginRegistry {
        registry_version: "2.0.0".to_string(),
        suites: by_suite.into_values().collect(),
        data_packs: Vec::new(),
        plugins: Vec::new(),
    }
}

/// Try loading `registry/registry.json` from known repo/workspace candidates, falling back
/// cleanly to [`build_fallback_registry`].
pub fn load_registry_with_fallback(
    folder: Option<&Path>,
    workspace_dir: Option<&Path>,
) -> (PluginRegistry, String) {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(f) = folder {
        candidates.push(f.join("registry/registry.json"));
    }
    if let Some(ws) = workspace_dir {
        candidates.push(ws.join("registry/registry.json"));
    }
    candidates.push(PathBuf::from("registry/registry.json"));
    candidates.push(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("registry/registry.json"),
    );

    for candidate in candidates {
        if candidate.is_file()
            && let Ok(reg) = PluginRegistry::load(&candidate)
        {
            return (reg, candidate.display().to_string());
        }
    }
    (build_fallback_registry(), "built-in fallback".to_string())
}

/// Compute a deterministic dry-run execution preview for `spec` against optional scope metadata.
pub fn preview_workflow_dry_run(
    spec: &WorkflowSpec,
    scope_allow_count: usize,
    scope_passive_lock: bool,
) -> DryRunPreview {
    let effective_passive_lock = spec.safety.passive_only_lock || scope_passive_lock;
    match spec.validate() {
        Ok(order) => {
            let mut stages = Vec::with_capacity(order.len());
            let mut gated_count = 0usize;
            let mut blocked_count = 0usize;
            for (idx, node_id) in order.iter().enumerate() {
                if let Some(node) = spec.nodes.iter().find(|n| &n.id == node_id) {
                    let (status_label, note) =
                        if effective_passive_lock && node.risk != ActionRisk::Passive {
                            blocked_count += 1;
                            (
                                "Blocked (Passive Lock)",
                                "Passive-only lock blocks active/intrusive stage.".to_string(),
                            )
                        } else if node.kind == WorkflowNodeKind::ApprovalGate
                            || node.risk == ActionRisk::Intrusive
                        {
                            gated_count += 1;
                            (
                                "Approval Required",
                                "Operator approval gate required before execution.".to_string(),
                            )
                        } else if node.risk > spec.safety.max_risk {
                            blocked_count += 1;
                            (
                                "Exceeds Max Risk",
                                format!(
                                    "Stage risk exceeds workflow max_risk ({:?}).",
                                    spec.safety.max_risk
                                ),
                            )
                        } else {
                            (
                                "Ready",
                                if node.next.is_empty() {
                                    "Terminal stage.".to_string()
                                } else {
                                    format!("Next: {}", node.next.join(", "))
                                },
                            )
                        };
                    stages.push(DryRunStagePreview {
                        order: idx + 1,
                        node_id: node.id.clone(),
                        title: if node.title.is_empty() {
                            node.id.clone()
                        } else {
                            node.title.clone()
                        },
                        kind_label: node_kind_label(node.kind),
                        risk: node.risk,
                        status_label,
                        note,
                    });
                }
            }
            let scope_note = if scope_allow_count == 0 {
                "scope allowlist empty (fail-closed for active targets)".to_string()
            } else {
                ui::count_label(
                    scope_allow_count,
                    "in-scope host pattern",
                    "in-scope host patterns",
                )
            };
            let summary = format!(
                "DAG valid ({} stages), {scope_note}, {gated_count} gated, {blocked_count} blocked, cleanup: {}",
                stages.len(),
                spec.cleanup_hook
            );
            DryRunPreview {
                workflow_id: spec.id.clone(),
                dag_valid: true,
                summary,
                stages,
            }
        }
        Err(err) => DryRunPreview {
            workflow_id: spec.id.clone(),
            dag_valid: false,
            summary: format!("DAG validation failed: {err}"),
            stages: Vec::new(),
        },
    }
}

/// Compute a 0..=100 quantum-readiness score from a [`CbomReadinessReport`].
pub fn compute_quantum_readiness_score(report: &CbomReadinessReport) -> u32 {
    if report.total_crypto_assets == 0 {
        return 0;
    }
    let mut points = 0u32;
    for asset in &report.assets {
        points += match asset.posture {
            QuantumPosture::QuantumSafePqc => 100,
            QuantumPosture::SymmetricStrong => 85,
            QuantumPosture::QuantumVulnerableAsymmetric => 25,
            QuantumPosture::DeprecatedWeak => 0,
        };
    }
    let denom = u32::try_from(report.assets.len()).unwrap_or(1).max(1);
    points / denom
}

/// Derive concrete PQC migration recommendations from a CBOM readiness report.
pub fn cbom_migration_recommendations(report: &CbomReadinessReport) -> Vec<String> {
    let mut recs = Vec::new();
    if report.deprecated_weak_count > 0 {
        recs.push(format!(
            "Eliminate {} immediately (MD5, SHA-1, RC4, 3DES, RSA-1024): replace hashes with SHA-256 or SHA-384 and ciphers with AES-256-GCM or ChaCha20-Poly1305.",
            ui::count_label(
                report.deprecated_weak_count,
                "deprecated or weak primitive",
                "deprecated or weak primitives"
            )
        ));
    }
    if report.quantum_vulnerable_count > 0 {
        recs.push(format!(
            "Plan hybrid PQC migration for {}: adopt X25519MLKEM768 (NIST FIPS 203) for TLS key exchange and ML-DSA (NIST FIPS 204) for signatures.",
            ui::count_label(
                report.quantum_vulnerable_count,
                "quantum-vulnerable asymmetric asset",
                "quantum-vulnerable asymmetric assets"
            )
        ));
    }
    if report.pqc_ready_count == 0 && report.total_crypto_assets > 0 {
        recs.push(
            "No post-quantum algorithms (ML-KEM / ML-DSA / SLH-DSA) detected yet. Pilot hybrid TLS key exchange on external gateways first."
                .to_string(),
        );
    }
    if recs.is_empty() && report.total_crypto_assets > 0 {
        recs.push(
            "All detected cryptographic assets are PQC-ready or quantum-resilient symmetric primitives."
                .to_string(),
        );
    }
    recs
}

fn evaluate_tool_availability(registry: &PluginRegistry) -> Vec<ToolAvailability> {
    registry
        .plugins
        .iter()
        .map(|entry| {
            let resolved = if entry.tier == 0 {
                Some("Built-in (Tier 0)".to_string())
            } else {
                super::tools::find_on_path(&entry.id).map(|p| p.display().to_string())
            };
            ToolAvailability {
                entry: entry.clone(),
                in_path: resolved.is_some(),
                resolved_path: resolved,
            }
        })
        .collect()
}

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.workflows.loaded {
        return;
    }
    app.workflows.loaded = true;
    regression::load(app);
    reload_registry(app);
}

fn reload_registry(app: &mut App) {
    let (folder, workspace_dir) = match app.host.as_ref() {
        Some(h) => (Some(h.folder.clone()), Some(h.workspace_dir.clone())),
        None => (None, None),
    };
    if app.host.is_some() && app.ui.is_some() {
        app.spawn(
            async move {
                tokio::task::spawn_blocking(move || {
                    let (reg, source) =
                        load_registry_with_fallback(folder.as_deref(), workspace_dir.as_deref());
                    let availability = evaluate_tool_availability(&reg);
                    (reg, source, availability)
                })
                .await
            },
            |app, _, res| {
                if let Ok((reg, source, availability)) = res {
                    apply_loaded_registry(app, reg, source, availability);
                }
            },
        );
    } else {
        let (reg, source) =
            load_registry_with_fallback(folder.as_deref(), workspace_dir.as_deref());
        let availability = evaluate_tool_availability(&reg);
        apply_loaded_registry(app, reg, source, availability);
    }
}

fn apply_loaded_registry(
    app: &mut App,
    reg: PluginRegistry,
    source: String,
    availability: Vec<ToolAvailability>,
) {
    let keep_selected = app
        .workflows
        .selected_suite_id
        .as_ref()
        .is_some_and(|id| reg.suites.iter().any(|s| &s.id == id));
    if !keep_selected {
        app.workflows.selected_suite_id = reg.suites.first().map(|s| s.id.clone());
    }
    app.workflows.registry = reg;
    app.workflows.registry_source = source;
    app.workflows.tool_availability = availability;
}

fn trigger_dry_run(app: &mut App, workflow_id: String) {
    let Some(spec) = app
        .workflows
        .workflows
        .iter()
        .find(|w| w.id == workflow_id)
        .cloned()
    else {
        return;
    };
    if let Some(host) = app.host.clone() {
        app.spawn(host.scope_snapshot(), move |app, _, scope| {
            let preview = preview_workflow_dry_run(
                &spec,
                scope.allow_hosts().len(),
                scope.passive_only_lock(),
            );
            app.workflows.dry_run = Some(preview);
            app.toast(
                Tone::Success,
                format!("Dry-run preview ready for {}.", spec.name),
            );
        });
    } else {
        let preview = preview_workflow_dry_run(&spec, 0, false);
        app.workflows.dry_run = Some(preview);
    }
}

fn run_cbom_analysis(app: &mut App) {
    let text = app.workflows.cbom_input.trim().to_string();
    if text.is_empty() {
        app.workflows.cbom_report = None;
        app.toast(
            Tone::Warning,
            "Paste TLS or cryptographic configuration text first.",
        );
        return;
    }
    let loc = app.workflows.cbom_location.trim();
    let location = if loc.is_empty() { PASTED } else { loc };
    let report = analyze_cbom_text(&text, location);
    let score = compute_quantum_readiness_score(&report);
    app.toast(
        Tone::Success,
        format!(
            "CBOM analyzed: {} asset(s), quantum readiness {score}%.",
            report.total_crypto_assets
        ),
    );
    app.workflows.cbom_report = Some(cbom::Analysis::new(report));
}

// ---- Labels & Formatting ------------------------------------------------------------------

fn suite_short_name(suite: SuiteId) -> &'static str {
    match suite {
        SuiteId::AppWeb => "App & Web",
        SuiteId::AppsecSupplyChain => "AppSec & Supply Chain",
        SuiteId::InfraAdCloud => "Infra, AD & Cloud",
        SuiteId::ClientBinary => "Client & Binary",
        SuiteId::FrontierSpecialists => "Frontier Specialists",
        SuiteId::DfirPurple => "DFIR & Purple",
    }
}

const ALL_SUITES: [SuiteId; 6] = [
    SuiteId::AppWeb,
    SuiteId::AppsecSupplyChain,
    SuiteId::InfraAdCloud,
    SuiteId::ClientBinary,
    SuiteId::FrontierSpecialists,
    SuiteId::DfirPurple,
];

fn mode_label(mode: WorkflowMode) -> &'static str {
    match mode {
        WorkflowMode::Deterministic => "Deterministic",
        WorkflowMode::Hybrid => "Hybrid",
        WorkflowMode::Autonomous => "Autonomous",
        WorkflowMode::PassiveOnly => "Passive only",
        WorkflowMode::AssumeBreach => "Assume breach",
    }
}

fn risk_label(risk: ActionRisk) -> &'static str {
    match risk {
        ActionRisk::Passive => "Passive",
        ActionRisk::Active => "Active",
        ActionRisk::Intrusive => "Intrusive",
    }
}

fn risk_tone(risk: ActionRisk) -> Tone {
    match risk {
        ActionRisk::Passive => Tone::Success,
        ActionRisk::Active => Tone::Warning,
        ActionRisk::Intrusive => Tone::Danger,
    }
}

fn node_kind_label(kind: WorkflowNodeKind) -> &'static str {
    match kind {
        WorkflowNodeKind::PolicyLock => "Policy lock",
        WorkflowNodeKind::Tier0Probe => "Tier-0 probe",
        WorkflowNodeKind::WhiteBoxCorrelate => "White-box correlate",
        WorkflowNodeKind::BaselineDiff => "Baseline diff",
        WorkflowNodeKind::ProtectScan => "Protect scan",
        WorkflowNodeKind::AgentIntent => "Agent intent",
        WorkflowNodeKind::ApprovalGate => "Approval gate",
        WorkflowNodeKind::VerifyPoc => "Verify PoC",
        WorkflowNodeKind::ExportReport => "Export report",
    }
}

fn posture_label_tone(posture: QuantumPosture) -> (&'static str, Tone) {
    match posture {
        QuantumPosture::QuantumSafePqc => ("PQC ready", Tone::Success),
        QuantumPosture::SymmetricStrong => ("Symmetric strong", Tone::Accent),
        QuantumPosture::QuantumVulnerableAsymmetric => ("Quantum vulnerable", Tone::Warning),
        QuantumPosture::DeprecatedWeak => ("Deprecated or weak", Tone::Danger),
    }
}

// ---- View ---------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    super::sections("workflows-tabs", TAB_LABELS, app.workflows.tab.index())
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.workflows.tab = WorkflowsTab::from_index(index);
}

/// The island header's row (`panes::header_actions`): each section's search, choices and
/// main action.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let st = &app.workflows;
    let tools = ui::header_tools("workflows-toolbar");
    match st.tab {
        WorkflowsTab::Canonical => {
            let mut suites = vec!["All suites"];
            suites.extend(ALL_SUITES.iter().map(|s| suite_short_name(*s)));
            let suite_at = st
                .suite_filter
                .and_then(|f| ALL_SUITES.iter().position(|s| *s == f))
                .map_or(0, |i| i + 1);
            let suite_w = ui::tool::select_w(cx.theme(), &suites, 200.0);
            let suite_select = ui::select("workflows-suite-filter", "Suite")
                .options(suites)
                .selected(Some(suite_at))
                .open(st.suite_open)
                .on_open(|s: &mut App, o| s.workflows.suite_open = o)
                .on_choose(|s, i| {
                    s.workflows.suite_open = false;
                    canonical::filter_suite(
                        s,
                        i.checked_sub(1).and_then(|i| ALL_SUITES.get(i).copied()),
                    );
                })
                .max_w(suite_w)
                .chrome()
                .build(cx)
                .w(suite_w);
            let chosen = selected_workflow(st).map(|w| w.id.clone());
            let cli = chosen
                .as_deref()
                .map(|id| build_workflow_cli_command(&workspace_dir(app), id));
            let none = chosen.is_none();
            tools
                .search(
                    "workflows-search",
                    "Search workflows",
                    st.query.as_str(),
                    |s: &mut App, v| s.workflows.query = v,
                )
                .control(suite_select, suite_w)
                .count(format!(
                    "{} of {}",
                    shown_workflows(st).len(),
                    st.workflows.len()
                ))
                .tool(
                    "workflows-copy-cli",
                    "Copy CLI command",
                    Builtin::Copy,
                    none,
                    move |s: &mut App, act: &mut Act| {
                        if let Some(cmd) = &cli {
                            act.copy(cmd.clone());
                            s.toast(Tone::Success, "Copied the workflow's CLI command.");
                        }
                    },
                )
                .primary(
                    "workflows-dry-run",
                    "Dry run",
                    Some(Builtin::Play),
                    none,
                    move |s: &mut App, _| {
                        if let Some(id) = &chosen {
                            trigger_dry_run(s, id.clone());
                        }
                    },
                )
        }
        WorkflowsTab::Suites => tools.tool(
            "workflows-suites-refresh",
            "Refresh registry",
            Builtin::Refresh,
            false,
            |s: &mut App, _| reload_registry(s),
        ),
        WorkflowsTab::Bench => regression::header_tools(app, tools),
        WorkflowsTab::Cbom => cbom::header_tools(app, cx, tools),
    }
}

fn workspace_dir(app: &App) -> String {
    app.host
        .as_ref()
        .map(|h| h.workspace_dir.display().to_string())
        .unwrap_or_else(|| "~/.penta/workspace".to_string())
}

/// The workflows the suite filter and the search leave.
fn shown_workflows(st: &State) -> Vec<&WorkflowSpec> {
    let q = st.query.trim().to_ascii_lowercase();
    st.workflows
        .iter()
        .filter(|w| st.suite_filter.is_none_or(|f| w.suite == f))
        .filter(|w| {
            q.is_empty()
                || w.name.to_ascii_lowercase().contains(&q)
                || w.id.to_ascii_lowercase().contains(&q)
                || w.summary.to_ascii_lowercase().contains(&q)
        })
        .collect()
}

/// The workflow the detail shows: the chosen one while it is shown, else the first shown.
fn selected_workflow(st: &State) -> Option<&WorkflowSpec> {
    let shown = shown_workflows(st);
    st.selected_workflow_id
        .as_deref()
        .and_then(|id| shown.iter().copied().find(|w| w.id == id))
        .or_else(|| shown.first().copied())
}

/// What the last run of `wf` says, in words.
fn last_run_words(st: &State, wf: &WorkflowSpec) -> (&'static str, Tone) {
    match st.dry_run.as_ref().filter(|d| d.workflow_id == wf.id) {
        Some(d) if d.dag_valid => ("Dry run ready", Tone::Success),
        Some(_) => ("DAG invalid", Tone::Danger),
        None => ("Not run", Tone::Neutral),
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let body = match app.workflows.tab {
        WorkflowsTab::Canonical => canonical::view_canonical(app, cx),
        WorkflowsTab::Suites => suites::view_suites(app, cx),
        WorkflowsTab::Bench => regression::view(app, cx),
        WorkflowsTab::Cbom => cbom::view_cbom(app, cx),
    };
    col().key("workflows-root").w_full().h_full().child(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_canonical_workflows_validates_dags_and_builds_cli_command() {
        let workflows = builtin_workflows();
        assert!(
            workflows.len() >= 12,
            "expected at least 12 canonical workflows"
        );
        for wf in &workflows {
            let order = wf.validate();
            assert!(
                order.is_ok(),
                "workflow '{}' failed DAG validation: {:?}",
                wf.id,
                order.err()
            );
            let preview = preview_workflow_dry_run(wf, 2, false);
            assert!(preview.dag_valid);
            assert_eq!(preview.stages.len(), wf.nodes.len());
        }

        let cmd = build_workflow_cli_command("/tmp/o'brien ws", "web-api-audit");
        assert_eq!(
            cmd,
            "penta workflow run --workspace '/tmp/o'\\''brien ws' --workflow web-api-audit"
        );
    }

    #[test]
    fn loads_domain_suite_registry_and_evaluates_fallback() {
        let fallback = build_fallback_registry();
        assert_eq!(fallback.suites.len(), 6);
        let (reg, _source) = load_registry_with_fallback(None, None);
        assert_eq!(reg.suites.len(), 6);
    }

    #[test]
    fn analyzes_cbom_text_and_computes_readiness_score_and_recommendations() {
        let report = analyze_cbom_text(DEFAULT_CBOM_INPUT, "editor");
        assert!(report.total_crypto_assets >= 4);
        assert!(report.pqc_ready_count >= 1);
        assert!(report.quantum_vulnerable_count >= 1);
        assert!(report.deprecated_weak_count >= 1);

        let score = compute_quantum_readiness_score(&report);
        assert!(score > 0 && score < 100);

        let recs = cbom_migration_recommendations(&report);
        assert!(recs.len() >= 2);
        assert!(recs.iter().any(|r| r.contains("deprecated")));
        assert!(recs.iter().any(|r| r.contains("FIPS 203")));

        // Pure PQC input should score 100
        let pure_pqc = analyze_cbom_text("ML-KEM-768 ML-DSA-65", "editor");
        assert_eq!(compute_quantum_readiness_score(&pure_pqc), 100);
    }
}
