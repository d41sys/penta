//! Workflows & Suites pane: canonical DAG workflows across the 6 Penta domain suites,
//! plugin registry suite breakdown with local PATH/install availability, deterministic
//! `penta-bench` regression harness, and CycloneDX 1.6 PQC CBOM readiness analyzer.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use penta_plugins::{DomainSuiteMeta, PluginRegistry, RegistryEntry};
use penta_policy::ActionRisk;
use penta_workflow::{
    BenchmarkCheckResult, BenchmarkReport, CbomReadinessReport, CryptoAssetFinding, QuantumPosture,
    SuiteId, WorkflowMode, WorkflowNodeKind, WorkflowSpec, analyze_cbom_text, builtin_workflows,
    run_regression_benchmark,
};
use weft::kit::{MenuOption, Tone};
use weft::{Act, Align, Builtin, Cursor, Cx, El, Role, TextAlign, col, el, row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, form, grid, space};

const DEFAULT_CBOM_INPUT: &str = "ssl_ecdh_curve X25519MLKEM768;\n\
legacy_cert RSA-2048;\n\
legacy_hash MD5;\n\
cipher AES-256-GCM;";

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
    bench_running: bool,
    bench_report: Option<BenchmarkReport>,
    bench_error: Option<String>,
    cbom_input: String,
    cbom_location: String,
    cbom_report: Option<CbomReadinessReport>,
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
        let cbom_location = "editor".to_string();
        let cbom_report = Some(analyze_cbom_text(&cbom_input, &cbom_location));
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
            bench_running: false,
            bench_report: None,
            bench_error: None,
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

/// Build a fallback `PluginRegistry` from `penta_workflow::builtin_workflows()` when no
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
                format!("{scope_allow_count} in-scope host pattern(s)")
            };
            let summary = format!(
                "DAG valid ({} stages) · {scope_note} · {gated_count} gated · {blocked_count} blocked · cleanup: {}",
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
            "Eliminate {} deprecated/weak primitive(s) immediately (MD5/SHA-1/RC4/3DES/RSA-1024) — replace hashes with SHA-256/SHA-384 and ciphers with AES-256-GCM or ChaCha20-Poly1305.",
            report.deprecated_weak_count
        ));
    }
    if report.quantum_vulnerable_count > 0 {
        recs.push(format!(
            "Plan hybrid PQC migration for {} quantum-vulnerable asymmetric asset(s): adopt X25519MLKEM768 (NIST FIPS 203) for TLS key exchange and ML-DSA (NIST FIPS 204) for signatures.",
            report.quantum_vulnerable_count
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

fn find_in_path(binary_name: &str) -> Option<String> {
    let clean = binary_name.trim();
    if clean.is_empty() {
        return None;
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(clean);
        if candidate.is_file() {
            return Some(candidate.display().to_string());
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{clean}.exe"));
            if exe.is_file() {
                return Some(exe.display().to_string());
            }
        }
    }
    None
}

fn evaluate_tool_availability(registry: &PluginRegistry) -> Vec<ToolAvailability> {
    registry
        .plugins
        .iter()
        .map(|entry| {
            let resolved = if entry.tier == 0 {
                Some("Built-in (Tier 0)".to_string())
            } else {
                find_in_path(&entry.id)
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

fn trigger_benchmark(app: &mut App) {
    if app.workflows.bench_running {
        return;
    }
    if app.host.is_none() || app.ui.is_none() {
        app.workflows.bench_error =
            Some("Workspace host runtime is unavailable to execute penta-bench.".to_string());
        return;
    }
    app.workflows.bench_running = true;
    app.workflows.bench_error = None;
    app.spawn(
        async move { run_regression_benchmark().await },
        |app, _, report| {
            app.workflows.bench_running = false;
            let tone = if report.all_passed {
                Tone::Success
            } else {
                Tone::Danger
            };
            app.toast(
                tone,
                format!(
                    "penta-bench finished: {}/{} checks passed in {}ms.",
                    report.passed_checks, report.total_checks, report.total_duration_ms
                ),
            );
            app.workflows.bench_report = Some(report);
        },
    );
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
    let location = if loc.is_empty() { "editor" } else { loc };
    let report = analyze_cbom_text(&text, location);
    let score = compute_quantum_readiness_score(&report);
    app.toast(
        Tone::Success,
        format!(
            "CBOM analyzed: {} asset(s), quantum readiness {score}%.",
            report.total_crypto_assets
        ),
    );
    app.workflows.cbom_report = Some(report);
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
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections("workflows-tabs", TAB_LABELS, app.workflows.tab.index())
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.workflows.tab = WorkflowsTab::from_index(index);
}

/// The island header's actions (`panes::header_actions`): the section's primary actions.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.workflows;
    let action = |key: &str, label: &str, glyph: Builtin| ui::chrome_button(key, label, glyph);
    match st.tab {
        WorkflowsTab::Canonical => {
            let chosen = selected_workflow(st).map(|w| w.id.clone());
            let cli = chosen
                .as_deref()
                .map(|id| build_workflow_cli_command(&workspace_dir(app), id));
            let dry = chosen.clone();
            vec![
                action("workflows-copy-cli", "Copy CLI command", Builtin::Copy)
                    .disabled(cli.is_none())
                    .on_press(move |s: &mut App, act: &mut Act| {
                        if let Some(cmd) = &cli {
                            act.copy(cmd.clone());
                            s.toast(Tone::Success, "Copied the workflow's CLI command.");
                        }
                    })
                    .build(cx)
                    .tooltip("Copy CLI command"),
                action("workflows-dry-run", "Dry run", Builtin::Play)
                    .disabled(dry.is_none())
                    .on_press(move |s: &mut App, _| {
                        if let Some(id) = &dry {
                            trigger_dry_run(s, id.clone());
                        }
                    })
                    .build(cx)
                    .tooltip("Dry run"),
            ]
        }
        WorkflowsTab::Suites => vec![
            action(
                "workflows-suites-refresh",
                "Refresh registry",
                Builtin::Refresh,
            )
            .on_press(|s: &mut App, _| reload_registry(s))
            .build(cx)
            .tooltip("Refresh registry"),
        ],
        WorkflowsTab::Bench => vec![
            action("workflows-bench-run", "Run penta-bench", Builtin::Play)
                .disabled(st.bench_running)
                .on_press(|s: &mut App, _| trigger_benchmark(s))
                .build(cx)
                .tooltip("Run penta-bench"),
        ],
        WorkflowsTab::Cbom => vec![
            action(
                "workflows-cbom-copy-json",
                "Copy CycloneDX JSON",
                Builtin::Copy,
            )
            .disabled(st.cbom_report.is_none())
            .on_press(copy_cbom_json)
            .build(cx)
            .tooltip("Copy CycloneDX JSON"),
            action("workflows-cbom-run", "Analyze", Builtin::Play)
                .disabled(st.cbom_input.trim().is_empty())
                .on_press(|s: &mut App, _| run_cbom_analysis(s))
                .build(cx)
                .tooltip("Analyze"),
        ],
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

/// The ink of a state shown as words.
pub(super) fn tone_ink(t: &weft::Theme, tone: Tone) -> weft::Color {
    match tone {
        Tone::Danger => t.colors.danger,
        Tone::Warning => t.colors.warning,
        Tone::Success => t.colors.success,
        _ => t.colors.text_body,
    }
}

/// A table column: its head, its width and whether it holds figures.
pub(super) type Column = (&'static str, f32, bool);

/// The width a table's one flexible column takes in `total` beside its `fixed` columns.
pub(super) fn flex_w(total: f32, fixed: &[f32]) -> f32 {
    (total - fixed.iter().sum::<f32>()).max(120.0)
}

/// A table's head row on the region's hairline.
pub(super) fn table_head(cx: &Cx, key: &str, cols: &[Column]) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let min_w: f32 = cols.iter().map(|c| c.1).sum();
    let mut head = row()
        .key(key)
        .role(Role::Row)
        .w_full()
        .min_w(min_w)
        .h(ink.row_h)
        .shrink(0.0)
        .align(Align::Center);
    for (d, (title, w, numeric)) in cols.iter().enumerate() {
        head = head.child(grid::header_cell(&ink, d, *w, title, *numeric));
    }
    head.child(
        el().absolute()
            .left(0.0)
            .right(0.0)
            .bottom(0.0)
            .h(1.0)
            .fill(ink.line),
    )
}

/// Sans words in a table cell.
pub(super) fn cell_words(t: &weft::Theme, s: impl Into<String>, color: weft::Color) -> El<App> {
    ui::text::label(t, s).color(color).w(0.0).grow(1.0)
}

/// A read-only value at the end of a form row.
pub(super) fn value(t: &weft::Theme, s: impl Into<String>) -> El<App> {
    ui::text::body(t, s).max_lines(1)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let pane_w = app.pane_width(cx, Pane::Workflows);
    let size = app.pane_size(cx, Pane::Workflows);
    let body = match app.workflows.tab {
        WorkflowsTab::Canonical => view_canonical(app, cx, size, pane_w),
        WorkflowsTab::Suites => view_suites(app, cx, size),
        WorkflowsTab::Bench => view_bench(app, cx, size),
        WorkflowsTab::Cbom => view_cbom(app, cx, size, pane_w),
    };
    col().key("workflows-root").w_full().h_full().child(body)
}

fn view_canonical(app: &App, cx: &Cx, size: Size, pane_w: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;
    let shown = shown_workflows(st);
    let selected = selected_workflow(st);

    let search_w = if size == Size::Compact { 160.0 } else { 240.0 };
    let search = ui::field(
        cx,
        "workflows-search",
        "Search workflows",
        st.query.as_str(),
    )
    .placeholder("Search workflows")
    .on_change(|s: &mut App, _, v| s.workflows.query = v)
    .build(cx)
    .w(search_w);
    let mut suites = vec!["All suites".to_string()];
    suites.extend(ALL_SUITES.iter().map(|s| suite_short_name(*s).to_string()));
    let suite_at = st
        .suite_filter
        .and_then(|f| ALL_SUITES.iter().position(|s| *s == f))
        .map_or(0, |i| i + 1);
    let suite_select = ui::select("workflows-suite-filter", "Suite")
        .options(suites)
        .selected(Some(suite_at))
        .open(st.suite_open)
        .on_open(|s, o| s.workflows.suite_open = o)
        .on_choose(|s, i| {
            s.workflows.suite_open = false;
            filter_suite(s, i.checked_sub(1).and_then(|i| ALL_SUITES.get(i).copied()));
        })
        .max_w(200.0)
        .build(cx);
    let count = format!("{} of {}", shown.len(), st.workflows.len());
    let count_w = ui::text_w(tk.text.label.size, &count);
    let bar = ui::toolbar("workflows-toolbar", pane_w)
        .start(Item::new(search, search_w))
        .start(Item::new(suite_select, 200.0).fold(
            1,
            MenuOption::new("Show all suites").on_press(|s: &mut App, _| filter_suite(s, None)),
        ))
        .end(Item::new(ui::text::label(t, count.clone()), count_w).fold_info(2, count))
        .build(app, cx);

    let split = ui::split(
        "workflows-canonical-split",
        "Drag to resize",
        &st.splits.get("workflows-canonical-split"),
        app.body_span(cx, Pane::Workflows),
    )
    .master(size);
    let list_w = split.layout().first.0;
    let (steps_w, run_w) = (64.0, 112.0);
    let cols: [Column; 3] = [
        ("Workflow", flex_w(list_w, &[steps_w, run_w]), false),
        ("Steps", steps_w, true),
        ("Last run", run_w, false),
    ];
    let ink = grid::Ink::of(t);
    let mut rows = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "workflows-list-scroll",
        ui::Surface::Island,
    );
    if shown.is_empty() {
        rows = rows.child(ui::empty_state(
            cx,
            "workflows-list-empty",
            "No workflows match",
            Some("Clear the search or show all suites."),
            Some(
                ui::button(cx, "workflows-list-clear", "Show all", Kind::Quiet)
                    .on_press(|s: &mut App, _| {
                        s.workflows.query.clear();
                        filter_suite(s, None);
                    })
                    .build(cx),
            ),
        ));
    } else {
        for wf in &shown {
            let chosen = selected.is_some_and(|s| s.id == wf.id);
            let (run, tone) = last_run_words(st, wf);
            let id = wf.id.clone();
            let cells = [
                grid::cell(
                    &ink,
                    0,
                    cols[0].1,
                    Some(cell_words(t, wf.name.as_str(), ink.strong).tooltip(wf.summary.clone())),
                ),
                grid::cell(
                    &ink,
                    1,
                    cols[1].1,
                    Some(
                        grid::data(&ink, wf.nodes.len().to_string(), ink.body)
                            .text_align(TextAlign::End),
                    ),
                ),
                grid::cell(
                    &ink,
                    2,
                    cols[2].1,
                    Some(cell_words(t, run, tone_ink(t, tone))),
                ),
            ];
            rows = rows.child(
                grid::row_of(&ink, chosen, None, 0.0, cells)
                    .key(format!("workflows-item-{}", wf.id))
                    .label(wf.name.clone())
                    .cursor(Cursor::Pointer)
                    .on_press(move |s: &mut App| {
                        s.workflows.selected_workflow_id = Some(id.clone());
                    }),
            );
        }
    }
    let master = col()
        .key("workflows-list-pane")
        .child(table_head(cx, "workflows-list-head", &cols))
        .child(rows);

    let detail = match selected {
        Some(wf) => view_workflow_detail(app, cx, size, wf),
        None => ui::empty_state(
            cx,
            "workflows-detail-empty",
            "No workflow chosen",
            Some("Choose a workflow to see its steps and run settings."),
            None,
        ),
    };

    col()
        .key("workflows-canonical-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(bar)
        .child(ui::divider(t))
        .child(
            split
                .build(cx, master, detail, |s| {
                    s.workflows.splits.at("workflows-canonical-split")
                })
                .grow(1.0)
                .h(0.0),
        )
}

/// Shows only `suite`'s workflows (all of them for `None`) and selects the first one shown.
fn filter_suite(app: &mut App, suite: Option<SuiteId>) {
    let st = &mut app.workflows;
    st.suite_filter = suite;
    let keep = st
        .selected_workflow_id
        .as_deref()
        .and_then(|id| st.workflows.iter().find(|w| w.id == id))
        .is_some_and(|w| suite.is_none_or(|f| w.suite == f));
    if !keep {
        st.selected_workflow_id = st
            .workflows
            .iter()
            .find(|w| suite.is_none_or(|f| w.suite == f))
            .map(|w| w.id.clone());
    }
}

fn view_workflow_detail(app: &App, cx: &Cx, size: Size, wf: &WorkflowSpec) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;
    let cli = build_workflow_cli_command(&workspace_dir(app), &wf.id);
    let preview = st.dry_run.as_ref().filter(|d| d.workflow_id == wf.id);

    let head = col()
        .w_full()
        .gap(space::XS)
        .child(ui::text::title(t, wf.name.as_str()).tooltip(wf.name.clone()))
        .child(ui::text::body(t, wf.summary.as_str()).color(t.colors.text_muted));

    // The steps, in the order they run.
    let order = wf
        .validate()
        .unwrap_or_else(|_| wf.nodes.iter().map(|n| n.id.clone()).collect());
    let mut steps = Vec::with_capacity(order.len());
    for (at, node_id) in order.iter().enumerate() {
        let Some(node) = wf.nodes.iter().find(|n| &n.id == node_id) else {
            continue;
        };
        let title = if node.title.is_empty() {
            node.id.as_str()
        } else {
            node.title.as_str()
        };
        let stage = preview.and_then(|d| d.stages.iter().find(|s| s.node_id == node.id));
        let next = if node.next.is_empty() {
            "Last step".to_string()
        } else {
            format!("Then {}", node.next.join(", "))
        };
        let mut params = vec![node.id.clone(), next];
        if !node.skills.is_empty() {
            params.push(format!("Skills {}", node.skills.join(", ")));
        }
        let params = params.join("  ");
        let mut line = row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::text::data_muted(t, format!("{}", at + 1))
                    .w(24.0)
                    .shrink(0.0)
                    .text_align(TextAlign::End),
            )
            .child(
                ui::text::body_strong(t, title)
                    .min_w(0.0)
                    .grow(1.0)
                    .tooltip(title.to_string()),
            )
            .child(ui::text::label(t, node_kind_label(node.kind)).shrink(0.0))
            .child(
                ui::text::label(t, risk_label(node.risk))
                    .color(tone_ink(t, risk_tone(node.risk)))
                    .shrink(0.0),
            );
        if let Some(s) = stage {
            let tone = match s.status_label {
                "Ready" => Tone::Success,
                "Approval Required" => Tone::Warning,
                _ => Tone::Danger,
            };
            line = line.child(
                ui::text::label(t, s.status_label)
                    .color(tone_ink(t, tone))
                    .shrink(0.0),
            );
        }
        steps.push(
            col()
                .key(format!("workflows-stage-{}-{}", wf.id, node.id))
                .w_full()
                .pad_xy(0.0, tk.gap)
                .gap(space::XXS)
                .child(line)
                .child(
                    row().w_full().pad_start(24.0 + tk.gap).child(
                        ui::text::data_muted(t, params.as_str())
                            .min_w(0.0)
                            .grow(1.0)
                            .tooltip(params),
                    ),
                ),
        );
    }

    let lock = if wf.safety.passive_only_lock {
        "On (NIST 800-82)"
    } else {
        "Off"
    };
    let standards = if wf.standards.is_empty() {
        "None".to_string()
    } else {
        wf.standards.join(", ")
    };
    let settings = [
        form::row(
            cx,
            "workflows-set-suite",
            size,
            "Suite",
            "",
            value(t, suite_short_name(wf.suite)),
        ),
        form::row(
            cx,
            "workflows-set-mode",
            size,
            "Mode",
            "",
            value(t, mode_label(wf.mode)),
        ),
        form::row(
            cx,
            "workflows-set-risk",
            size,
            "Highest risk",
            "No step goes beyond this.",
            value(t, risk_label(wf.safety.max_risk))
                .color(tone_ink(t, risk_tone(wf.safety.max_risk))),
        ),
        form::row(
            cx,
            "workflows-set-noise",
            size,
            "Noise profile",
            "",
            value(t, wf.safety.noise_profile.clone()),
        ),
        form::row(
            cx,
            "workflows-set-budget",
            size,
            "Token budget",
            "",
            ui::text::figure(t, wf.safety.token_budget.to_string()),
        ),
        form::row(
            cx,
            "workflows-set-lock",
            size,
            "Passive lock",
            "",
            value(t, lock),
        ),
        form::stacked(
            cx,
            "workflows-set-standards",
            "Standards",
            "",
            ui::text::body(t, standards),
        ),
        form::stacked(
            cx,
            "workflows-set-cli",
            "Command",
            "Runs this workflow from a terminal.",
            ui::code_view("workflows-cli", cli.as_str(), ui::text_version(&cli))
                .max_height(80.0)
                .build(cx),
        ),
    ];

    let last_run = match preview {
        Some(d) => {
            let mut out = format!("{}\n", d.summary);
            for s in &d.stages {
                out.push_str(&format!(
                    "\n{:>2}  {:<18} {:<9} {}\n    {}",
                    s.order,
                    s.status_label,
                    risk_label(s.risk),
                    s.title,
                    s.note
                ));
            }
            let version = ui::text_version(&out);
            ui::code_view("workflows-last-run", out, version)
                .max_height(260.0)
                .build(cx)
        }
        None => row()
            .key("workflows-last-run-empty")
            .w_full()
            .pad_xy(0.0, tk.block)
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::text::body(t, "A dry run shows each step's plan here.")
                    .color(t.colors.text_muted)
                    .min_w(0.0)
                    .grow(1.0),
            )
            .child(
                ui::button(cx, "workflows-last-run-dry", "Dry run", Kind::Quiet)
                    .icon(Builtin::Play)
                    .on_press({
                        let id = wf.id.clone();
                        move |s: &mut App, _| trigger_dry_run(s, id.clone())
                    })
                    .build(cx),
            ),
    };

    col()
        .key("workflows-detail-pane")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "workflows-detail-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(head)
        .child(form::section(
            cx,
            "workflows-steps",
            "Steps",
            Some(&format!("{} steps, in the order they run.", steps.len())),
            steps,
        ))
        .child(form::section(
            cx,
            "workflows-settings",
            "Run settings",
            None,
            settings,
        ))
        .child(
            col()
                .key("workflows-last-run-section")
                .w_full()
                .gap(tk.gap)
                .child(ui::text::title(t, "Last run"))
                .child(last_run),
        )
}

fn view_suites(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;
    let ink = grid::Ink::of(t);

    let selected_suite = st
        .selected_suite_id
        .as_deref()
        .and_then(|id| st.registry.suites.iter().find(|s| s.id == id))
        .or_else(|| st.registry.suites.first());

    let split = ui::split(
        "workflows-suites-split",
        "Drag to resize",
        &st.splits.get("workflows-suites-split"),
        app.body_span(cx, Pane::Workflows),
    )
    .master(size);
    let list_w = split.layout().first.0;
    let num_w = 64.0;
    let cols: [Column; 3] = [
        ("Suite", flex_w(list_w, &[num_w, num_w]), false),
        ("Flows", num_w, true),
        ("Tools", num_w, true),
    ];
    let mut rows = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "workflows-suites-list",
        ui::Surface::Island,
    );
    if st.registry.suites.is_empty() {
        rows = rows.child(ui::empty_state(
            cx,
            "workflows-suites-empty",
            "No domain suites loaded",
            Some("Refresh the plugin registry to list its suites."),
            Some(
                ui::button(cx, "workflows-suites-reload", "Refresh", Kind::Quiet)
                    .on_press(|s: &mut App, _| reload_registry(s))
                    .build(cx),
            ),
        ));
    }
    for suite in &st.registry.suites {
        let tools = st
            .tool_availability
            .iter()
            .filter(|a| a.entry.suite == suite.id)
            .count();
        let flows = st
            .workflows
            .iter()
            .filter(|w| w.suite.as_str() == suite.id)
            .count();
        let chosen = selected_suite.is_some_and(|s| s.id == suite.id);
        let sid = suite.id.clone();
        let cells = [
            grid::cell(
                &ink,
                0,
                cols[0].1,
                Some(cell_words(t, suite.name.as_str(), ink.strong).tooltip(suite.summary.clone())),
            ),
            grid::cell(
                &ink,
                1,
                num_w,
                Some(grid::data(&ink, flows.to_string(), ink.body).text_align(TextAlign::End)),
            ),
            grid::cell(
                &ink,
                2,
                num_w,
                Some(grid::data(&ink, tools.to_string(), ink.body).text_align(TextAlign::End)),
            ),
        ];
        rows = rows.child(
            grid::row_of(&ink, chosen, None, 0.0, cells)
                .key(format!("workflows-suite-{}", suite.id))
                .label(suite.name.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |s: &mut App| s.workflows.selected_suite_id = Some(sid.clone())),
        );
    }
    let master = col()
        .key("workflows-suites-left")
        .child(table_head(cx, "workflows-suites-head", &cols))
        .child(rows);

    let detail = match selected_suite {
        Some(suite) => {
            let tools: Vec<&ToolAvailability> = st
                .tool_availability
                .iter()
                .filter(|a| a.entry.suite == suite.id)
                .collect();
            let on_path = tools.iter().filter(|a| a.in_path).count();
            let standards = if suite.standards.is_empty() {
                "None".to_string()
            } else {
                suite.standards.join(", ")
            };
            let facts = [
                form::row(
                    cx,
                    "workflows-suite-id",
                    size,
                    "Id",
                    "",
                    ui::text::data(t, suite.id.clone()),
                ),
                form::row(
                    cx,
                    "workflows-suite-lock",
                    size,
                    "Passive lock",
                    "Whether its workflows start passive only.",
                    value(
                        t,
                        if suite.default_passive_only {
                            "On"
                        } else {
                            "Off"
                        },
                    ),
                ),
                form::stacked(
                    cx,
                    "workflows-suite-source",
                    "Registry",
                    "",
                    value(t, st.registry_source.clone())
                        .w_full()
                        .min_w(0.0)
                        .tooltip(st.registry_source.clone()),
                ),
                form::stacked(
                    cx,
                    "workflows-suite-standards",
                    "Standards",
                    "",
                    ui::text::body(t, standards),
                ),
            ];
            let mut tool_rows = Vec::with_capacity(tools.len());
            for avail in &tools {
                let p = &avail.entry;
                let (state, tone) = if avail.in_path {
                    ("On PATH", Tone::Success)
                } else {
                    ("Missing", Tone::Neutral)
                };
                let path = avail
                    .resolved_path
                    .clone()
                    .unwrap_or_else(|| "Install it from Tools, or put it on PATH.".to_string());
                tool_rows.push(
                    col()
                        .key(format!("workflows-suite-tool-{}", p.id))
                        .w_full()
                        .pad_xy(0.0, tk.gap)
                        .gap(space::XXS)
                        .child(
                            row()
                                .w_full()
                                .gap(tk.gap)
                                .align(Align::Center)
                                .child(
                                    ui::text::body_strong(t, p.name.as_str())
                                        .min_w(0.0)
                                        .grow(1.0)
                                        .tooltip(p.summary.clone()),
                                )
                                .child(ui::text::data_muted(t, p.version.clone()).shrink(0.0))
                                .child(ui::text::label(t, format!("Tier {}", p.tier)).shrink(0.0))
                                .child(
                                    ui::text::label(t, risk_label(p.risk))
                                        .color(tone_ink(t, risk_tone(p.risk)))
                                        .shrink(0.0),
                                )
                                .child(
                                    ui::text::label(t, state)
                                        .color(tone_ink(t, tone))
                                        .shrink(0.0),
                                ),
                        )
                        .child(
                            ui::text::data_muted(t, path.as_str())
                                .min_w(0.0)
                                .tooltip(path),
                        ),
                );
            }
            let tools_section = if tool_rows.is_empty() {
                col()
                    .key("workflows-suite-no-tools")
                    .w_full()
                    .gap(tk.gap)
                    .child(ui::text::title(t, "Tools"))
                    .child(
                        ui::text::body(t, "No plugin in the registry belongs to this suite.")
                            .color(t.colors.text_muted),
                    )
            } else {
                form::section(
                    cx,
                    "workflows-suite-tools",
                    "Tools",
                    Some(&format!("{on_path} of {} on PATH.", tool_rows.len())),
                    tool_rows,
                )
            };
            col()
                .key("workflows-suite-detail")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "workflows-suite-detail-scroll", ui::Surface::Island)
                .pad_xy(tk.inset, tk.inset)
                .gap(space::XL)
                .child(
                    col()
                        .w_full()
                        .gap(space::XS)
                        .child(ui::text::title(t, suite.name.as_str()))
                        .child(
                            ui::text::body(t, suite.summary.as_str()).color(t.colors.text_muted),
                        ),
                )
                .child(tools_section)
                .child(form::section(
                    cx,
                    "workflows-suite-facts",
                    "Suite",
                    None,
                    facts,
                ))
        }
        None => ui::empty_state(
            cx,
            "workflows-suite-detail-empty",
            "No suite chosen",
            Some("Choose a suite to see its tools."),
            None,
        ),
    };

    split
        .build(cx, master, detail, |s| {
            s.workflows.splits.at("workflows-suites-split")
        })
        .grow(1.0)
        .h(0.0)
}

fn view_bench(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;

    let error = st.bench_error.as_ref().map(|err| {
        row()
            .key("workflows-bench-error")
            .w_full()
            .pad_xy(tk.inset, tk.gap)
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::text::body(t, err.clone())
                    .color(t.colors.danger)
                    .min_w(0.0)
                    .grow(1.0),
            )
            .child(
                ui::button(cx, "workflows-bench-retry", "Retry", Kind::Quiet)
                    .on_press(|s: &mut App, _| trigger_benchmark(s))
                    .build(cx),
            )
    });

    let Some(report) = &st.bench_report else {
        let body = if st.bench_running {
            ui::empty_state(
                cx,
                "workflows-bench-empty",
                "Running penta-bench…",
                Some("The regression checks run in-process."),
                None,
            )
        } else {
            ui::empty_state(
                cx,
                "workflows-bench-empty",
                "No benchmark run yet",
                Some(
                    "Run penta-bench to check scope guardrails, vault hygiene and the regression assertions.",
                ),
                Some(
                    ui::button(cx, "workflows-bench-start", "Run penta-bench", Kind::Quiet)
                        .icon(Builtin::Play)
                        .on_press(|s: &mut App, _| trigger_benchmark(s))
                        .build(cx),
                ),
            )
        };
        return col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .children(error.map(|e| col().w_full().child(e).child(ui::divider(t))))
            .child(body);
    };

    let yes_no = |b: bool| if b { "Yes" } else { "No" };
    let mut summary = vec![
        form::row(
            cx,
            "workflows-bench-passed",
            size,
            "Passed",
            "",
            ui::text::figure(
                t,
                format!("{} of {}", report.passed_checks, report.total_checks),
            )
            .color(tone_ink(
                t,
                if report.all_passed {
                    Tone::Success
                } else {
                    Tone::Danger
                },
            )),
        ),
        form::row(
            cx,
            "workflows-bench-failed",
            size,
            "Failed",
            "",
            ui::text::figure(t, report.failed_checks.to_string()),
        ),
        form::row(
            cx,
            "workflows-bench-time",
            size,
            "Total time",
            "",
            ui::text::figure(t, format!("{} ms", report.total_duration_ms)),
        ),
        form::row(
            cx,
            "workflows-bench-det",
            size,
            "Deterministic",
            "",
            value(t, yes_no(report.all_deterministic)),
        ),
        form::row(
            cx,
            "workflows-bench-budget",
            size,
            "Within budgets",
            "Latency and context caps.",
            value(t, yes_no(report.budget_satisfied)),
        ),
    ];
    if let Some(f1) = report.macro_f1 {
        summary.push(form::row(
            cx,
            "workflows-bench-f1",
            size,
            "Macro F1",
            "",
            ui::text::figure(t, format!("{f1:.3}")),
        ));
    }

    let checks: Vec<El<App>> = report
        .checks
        .iter()
        .map(|c| view_bench_check(cx, c))
        .collect();

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .children(error.map(|e| col().w_full().child(e).child(ui::divider(t))))
        .child(
            col()
                .key("workflows-bench-report")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "workflows-bench-scroll", ui::Surface::Island)
                .pad_xy(tk.inset, tk.inset)
                .gap(space::XL)
                .child(form::section(cx, "workflows-bench-summary", "Summary", None, summary))
                .child(form::section(
                    cx,
                    "workflows-bench-checks",
                    "Checks",
                    Some("Guardrails, zero-leak vault, precision and recall, latency and context caps."),
                    checks,
                )),
        )
}

fn view_bench_check(cx: &Cx, check: &BenchmarkCheckResult) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (result, tone) = if check.passed {
        ("Pass", Tone::Success)
    } else {
        ("Fail", Tone::Danger)
    };
    let mut extras = Vec::new();
    if !check.deterministic {
        extras.push("Not deterministic".to_string());
    }
    if !check.within_latency_budget {
        extras.push(format!("Over the {} ms budget", check.max_latency_ms));
    }
    if let (Some(bytes), Some(cap)) = (check.context_bytes, check.max_context_bytes) {
        extras.push(format!("Context {bytes} of {cap} B"));
    }
    if let Some(m) = &check.metrics {
        extras.push(format!(
            "TP {} FP {} TN {} FN {}  P {:.2} R {:.2} F1 {:.3}",
            m.true_positives,
            m.false_positives,
            m.true_negatives,
            m.false_negatives,
            m.precision,
            m.recall,
            m.f1_score
        ));
    }
    col()
        .key(format!("workflows-bench-check-{}", check.id))
        .w_full()
        .pad_xy(0.0, tk.gap)
        .gap(space::XXS)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::text::body_strong(t, check.name.as_str())
                        .min_w(0.0)
                        .grow(1.0)
                        .tooltip(check.id.clone()),
                )
                .child(
                    ui::text::label(t, result)
                        .color(tone_ink(t, tone))
                        .shrink(0.0),
                )
                .child(
                    ui::text::figure(t, format!("{} ms", check.duration_ms))
                        .w(72.0)
                        .shrink(0.0),
                ),
        )
        .child(ui::text::body(t, check.detail.as_str()).color(t.colors.text_muted))
        .children((!extras.is_empty()).then(|| {
            let line = extras.join("  ");
            ui::text::data_muted(t, line.as_str())
                .min_w(0.0)
                .tooltip(line)
        }))
}

fn view_cbom(app: &App, cx: &Cx, size: Size, pane_w: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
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
    let mut bar = ui::toolbar("workflows-cbom-toolbar", pane_w)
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
    if st.cbom_report.is_some() {
        let views = ["Report", "CycloneDX JSON"];
        let seg_w: f32 = views
            .iter()
            .map(|v| ui::text_w(tk.text.label.size, v) + 2.0 * tk.block)
            .sum();
        bar = bar.end(Item::new(
            ui::segmented("workflows-cbom-view", "Report view", views)
                .selected(Some(usize::from(st.cbom_show_json)))
                .on_select(|s, _, i| s.workflows.cbom_show_json = i == 1)
                .build(cx),
            seg_w,
        ));
    }

    let input = col().key("workflows-cbom-input-pane").child(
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
    );

    let report = match &st.cbom_report {
        None => ui::empty_state(
            cx,
            "workflows-cbom-empty",
            "No CBOM report yet",
            Some(
                "Paste configuration on the left, then analyze it to rate its post-quantum readiness.",
            ),
            Some(
                ui::button(cx, "workflows-cbom-analyze", "Analyze", Kind::Quiet)
                    .icon(Builtin::Play)
                    .disabled(st.cbom_input.trim().is_empty())
                    .on_press(|s: &mut App, _| run_cbom_analysis(s))
                    .build(cx),
            ),
        ),
        Some(r) if st.cbom_show_json => {
            let json = cbom_json(r);
            let version = ui::text_version(&json);
            col()
                .key("workflows-cbom-json")
                .child(ui::code_view("workflows-cbom-json-view", json, version).build(cx))
        }
        Some(r) => view_cbom_report(cx, size, r),
    };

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
        .child(ui::divider(t))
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

fn cbom_json(report: &CbomReadinessReport) -> String {
    serde_json::to_string_pretty(&report.cyclonedx_json)
        .unwrap_or_else(|e| format!("CycloneDX JSON could not be written: {e}"))
}

/// Copies the report shown now, written at the press rather than on every frame.
fn copy_cbom_json(app: &mut App, act: &mut Act) {
    let Some(report) = &app.workflows.cbom_report else {
        return;
    };
    match serde_json::to_string_pretty(&report.cyclonedx_json) {
        Ok(json) => {
            act.copy(json);
            app.toast(Tone::Success, "Copied CycloneDX 1.6 CBOM JSON.");
        }
        Err(e) => app.toast(Tone::Danger, format!("Could not copy the CBOM JSON: {e}")),
    }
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
