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
use weft::kit::{Banner, CodeEditor, MenuOption, Textarea, Tone};
use weft::{Act, Align, Builtin, Cx, El, Role, col, el, row, wrap_row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, space};

const DEFAULT_CBOM_INPUT: &str = "ssl_ecdh_curve X25519MLKEM768;\n\
legacy_cert RSA-2048;\n\
legacy_hash MD5;\n\
cipher AES-256-GCM;";

const TAB_LABELS: [&str; 4] = [
    "Canonical Workflows",
    "Domain Suites",
    "Regression Bench",
    "PQC CBOM",
];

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
    tab_menu_open: bool,
    workflows: Vec<WorkflowSpec>,
    suite_filter: Option<SuiteId>,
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
            tab_menu_open: false,
            workflows,
            suite_filter: None,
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
        WorkflowMode::PassiveOnly => "Passive Only",
        WorkflowMode::AssumeBreach => "Assume Breach",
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
        WorkflowNodeKind::PolicyLock => "Policy Lock",
        WorkflowNodeKind::Tier0Probe => "Tier-0 Probe",
        WorkflowNodeKind::WhiteBoxCorrelate => "White-Box Correlate",
        WorkflowNodeKind::BaselineDiff => "Baseline Diff",
        WorkflowNodeKind::ProtectScan => "Protect Scan",
        WorkflowNodeKind::AgentIntent => "Agent Intent",
        WorkflowNodeKind::ApprovalGate => "Approval Gate",
        WorkflowNodeKind::VerifyPoc => "Verify PoC",
        WorkflowNodeKind::ExportReport => "Export Report",
    }
}

fn posture_label_tone(posture: QuantumPosture) -> (&'static str, Tone) {
    match posture {
        QuantumPosture::QuantumSafePqc => ("PQC Ready", Tone::Success),
        QuantumPosture::SymmetricStrong => ("Symmetric Strong", Tone::Accent),
        QuantumPosture::QuantumVulnerableAsymmetric => ("Quantum Vulnerable", Tone::Warning),
        QuantumPosture::DeprecatedWeak => ("Deprecated / Weak", Tone::Danger),
    }
}

// ---- View ---------------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let pane_w = app.pane_width(cx, Pane::Workflows);
    let size = app.pane_size(cx, Pane::Workflows);
    let tab_fold_size = if pane_w > 0.0 && pane_w < 680.0 {
        Size::Compact
    } else {
        size
    };

    let tabs = ui::segmented("workflows-tabs", "Workflows sections", TAB_LABELS)
        .selected(Some(app.workflows.tab.index()))
        .on_select(|s, _, idx| {
            s.workflows.tab = WorkflowsTab::from_index(idx);
            s.workflows.tab_menu_open = false;
        })
        .fold(tab_fold_size, app.workflows.tab_menu_open, |s, open| {
            s.workflows.tab_menu_open = open;
        })
        .build(cx);

    let tabs_w = if tab_fold_size == Size::Compact {
        196.0
    } else {
        510.0
    };

    let mut tb = ui::toolbar("workflows-toolbar", pane_w).start(Item::new(tabs, tabs_w));

    match app.workflows.tab {
        WorkflowsTab::Canonical => {
            let count_tag = ui::tag(
                cx,
                format!("{} Canonical", app.workflows.workflows.len()),
                Tone::Neutral,
            );
            tb = tb.end(Item::new(count_tag, 96.0));
        }
        WorkflowsTab::Suites => {
            let refresh_btn = ui::button(cx, "workflows-suites-refresh", "Refresh", Kind::Quiet)
                .icon(Builtin::Refresh)
                .on_press(|s: &mut App, _| reload_registry(s))
                .build(cx);
            tb = tb.end(Item::new(refresh_btn, 96.0).fold(
                1,
                MenuOption::new("Refresh registry").on_press(|s: &mut App, _| reload_registry(s)),
            ));
        }
        WorkflowsTab::Bench => {
            let label = if app.workflows.bench_running {
                "Running…"
            } else {
                "Run penta-bench"
            };
            let run_btn = ui::button(cx, "workflows-bench-run", label, Kind::Primary)
                .icon(Builtin::Play)
                .disabled(app.workflows.bench_running)
                .on_press(|s: &mut App, _| trigger_benchmark(s))
                .build(cx);
            tb = tb.end(Item::new(run_btn, 148.0));
        }
        WorkflowsTab::Cbom => {
            let analyze_btn =
                ui::button(cx, "workflows-cbom-run", "Analyze PQC CBOM", Kind::Primary)
                    .icon(Builtin::Play)
                    .disabled(app.workflows.cbom_input.trim().is_empty())
                    .on_press(|s: &mut App, _| run_cbom_analysis(s))
                    .build(cx);
            tb = tb.end(Item::new(analyze_btn, 160.0));
        }
    }

    let body = match app.workflows.tab {
        WorkflowsTab::Canonical => view_canonical(app, cx, size),
        WorkflowsTab::Suites => view_suites(app, cx, size),
        WorkflowsTab::Bench => view_bench(app, cx),
        WorkflowsTab::Cbom => view_cbom(app, cx, size),
    };

    col()
        .key("workflows-root")
        .w_full()
        .h_full()
        .child(tb.build(app, cx))
        .child(ui::divider(t))
        .child(body)
}

fn view_canonical(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;

    // Suite filter strip: one row; the chips that do not fit leave for "More".
    let mut filter_bar = ui::toolbar(
        "workflows-suite-filters",
        app.pane_width(cx, Pane::Workflows),
    )
    .start(suite_chip(
        cx,
        "workflows-filter-all",
        "All 6 Suites",
        None,
        st,
    ));
    for (at, suite) in ALL_SUITES.into_iter().enumerate() {
        let key = format!("workflows-filter-{}", suite.as_str());
        let priority = u8::try_from(ALL_SUITES.len() - at).unwrap_or(u8::MAX);
        filter_bar = filter_bar.start(suite_chip(
            cx,
            &key,
            suite_short_name(suite),
            Some((suite, priority)),
            st,
        ));
    }

    let filtered: Vec<&WorkflowSpec> = st
        .workflows
        .iter()
        .filter(|w| st.suite_filter.is_none_or(|f| w.suite == f))
        .collect();

    let selected = st
        .selected_workflow_id
        .as_deref()
        .and_then(|id| filtered.iter().copied().find(|w| w.id == id))
        .or_else(|| filtered.first().copied());

    // Left list of canonical workflows
    let mut list_col = col()
        .key("workflows-list-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if filtered.is_empty() {
        list_col = list_col.child(ui::empty_state(
            cx,
            "workflows-list-empty",
            "No workflows match",
            Some("Clear the suite filter to view all canonical DAG workflows."),
            None,
        ));
    } else {
        for wf in &filtered {
            let is_selected = selected.is_some_and(|s| s.id == wf.id);
            let wf_id = wf.id.clone();
            let row_bg = if is_selected {
                ui::color::selection(t)
            } else {
                weft::Color::TRANSPARENT
            };
            let item = col()
                .key(format!("workflows-item-{}", wf.id))
                .role(Role::Option)
                .label(wf.name.clone())
                .selected(is_selected)
                .focusable()
                .focus_ring(t.colors.focus_ring)
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .gap(space::XS)
                .fill(row_bg)
                .hover_fill(if is_selected {
                    ui::color::selection(t)
                } else {
                    ui::color::hover(t)
                })
                .on_press(move |s: &mut App| {
                    s.workflows.selected_workflow_id = Some(wf_id.clone());
                    s.workflows.dry_run = None;
                })
                .child(
                    row()
                        .w_full()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(
                            ui::text::body_strong(t, wf.name.as_str())
                                .min_w(0.0)
                                .grow(1.0)
                                .tooltip(wf.name.clone()),
                        )
                        .child(ui::tag(
                            cx,
                            risk_label(wf.safety.max_risk),
                            risk_tone(wf.safety.max_risk),
                        )),
                )
                .child(
                    wrap_row()
                        .gap(space::XS)
                        .align(Align::Center)
                        .child(ui::tag(cx, suite_short_name(wf.suite), Tone::Accent))
                        .child(ui::tag(cx, mode_label(wf.mode), Tone::Neutral))
                        .child(ui::tag(
                            cx,
                            format!("{} stages", wf.nodes.len()),
                            Tone::Neutral,
                        ))
                        .children(
                            wf.safety
                                .passive_only_lock
                                .then(|| ui::tag(cx, "Passive-Lock", Tone::Warning)),
                        ),
                )
                .child(
                    ui::text::caption(t, wf.summary.as_str())
                        .min_w(0.0)
                        .tooltip(wf.summary.clone()),
                );
            list_col = list_col.child(item).child(ui::divider(t));
        }
    }

    let list_pane = col()
        .key("workflows-list-pane")
        .child(ui::section_header(
            cx,
            "workflows-list-head",
            "Canonical DAG Specs",
            [ui::text::caption(t, format!("{} shown", filtered.len()))],
        ))
        .child(list_col);

    // Right detail pane
    let detail_pane = match selected {
        Some(wf) => view_workflow_detail(app, cx, wf),
        None => ui::empty_state(
            cx,
            "workflows-detail-empty",
            "Select a workflow",
            Some(
                "Choose a canonical DAG workflow to inspect its stages, safety policy, and CLI command.",
            ),
            None,
        ),
    };

    let split = if size == Size::Compact {
        col()
            .key("workflows-canonical-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(list_pane.w_full().h(220.0).shrink(0.0))
            .child(ui::divider(t))
            .child(detail_pane.w_full().grow(1.0).h(0.0))
    } else {
        let list_w = if size == Size::Wide { 380.0 } else { 300.0 };
        row()
            .key("workflows-canonical-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(list_pane.w(list_w).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(detail_pane.grow(1.0).w(0.0).h_full())
    };

    col()
        .key("workflows-canonical-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(filter_bar.build(app, cx))
        .child(ui::divider(t))
        .child(split)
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
        st.dry_run = None;
    }
}

/// A suite filter chip; `fold` is the suite and how late it leaves for "More" (the chip that
/// is on and "All" never leave).
fn suite_chip(cx: &Cx, key: &str, label: &str, fold: Option<(SuiteId, u8)>, st: &State) -> Item {
    let tk = Tokens::of(cx.theme());
    let suite = fold.map(|(s, _)| s);
    let on = st.suite_filter == suite;
    let el = ui::chip_toggle(cx, key, label, on)
        .on_change(move |s: &mut App, _, _| filter_suite(s, suite))
        .build(cx);
    let item = Item::new(el, ui::text_w(tk.text.body.size, label) + 2.0 * tk.block);
    match fold {
        Some((_, priority)) if !on => item.fold(
            priority,
            MenuOption::new(label).on_press(move |s: &mut App, _| filter_suite(s, suite)),
        ),
        _ => item,
    }
}

fn view_workflow_detail(app: &App, cx: &Cx, wf: &WorkflowSpec) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ws_dir = app
        .host
        .as_ref()
        .map(|h| h.workspace_dir.display().to_string())
        .unwrap_or_else(|| "~/.penta/workspace".to_string());
    let cli_cmd = build_workflow_cli_command(&ws_dir, &wf.id);
    let cli_for_copy = cli_cmd.clone();
    let wf_id_for_dry = wf.id.clone();

    let header = ui::section_header(
        cx,
        "workflows-detail-head",
        &wf.name,
        [
            ui::button(cx, "workflows-copy-cli", "Copy CLI", Kind::Quiet)
                .icon(Builtin::Copy)
                .on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(cli_for_copy.clone());
                    s.toast(Tone::Success, "Copied workflow CLI command.");
                })
                .build(cx),
            ui::button(cx, "workflows-dry-run", "Dry-Run Preview", Kind::Primary)
                .icon(Builtin::Play)
                .on_press(move |s: &mut App, _| trigger_dry_run(s, wf_id_for_dry.clone()))
                .build(cx),
        ],
    );

    let mut content = col()
        .key("workflows-detail-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    // Summary & metadata
    let mut meta_tags = wrap_row()
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::tag(cx, wf.id.clone(), Tone::Neutral))
        .child(ui::tag(cx, suite_short_name(wf.suite), Tone::Accent))
        .child(ui::tag(cx, mode_label(wf.mode), Tone::Neutral))
        .child(ui::tag(
            cx,
            format!("Max risk: {}", risk_label(wf.safety.max_risk)),
            risk_tone(wf.safety.max_risk),
        ))
        .child(ui::tag(
            cx,
            format!("Noise: {}", wf.safety.noise_profile),
            Tone::Neutral,
        ))
        .child(ui::tag(
            cx,
            format!("Budget: {} tok", wf.safety.token_budget),
            Tone::Neutral,
        ));
    if wf.safety.passive_only_lock {
        meta_tags = meta_tags.child(ui::tag(cx, "Passive-Lock (NIST 800-82)", Tone::Warning));
    }

    content = content
        .child(ui::text::body(t, wf.summary.as_str()))
        .child(meta_tags);

    if !wf.standards.is_empty() {
        let mut stds = wrap_row().gap(space::XS).align(Align::Center);
        for st_ref in &wf.standards {
            stds = stds.child(ui::tag(cx, st_ref.clone(), Tone::Neutral));
        }
        content = content.child(stds);
    }

    // CLI command well
    content = content.child(
        col()
            .w_full()
            .gap(space::XS)
            .child(ui::text::label(t, "CLI Command"))
            .child(
                row().w_full().child(
                    ui::text::data(t, cli_cmd.as_str())
                        .min_w(0.0)
                        .grow(1.0)
                        .tooltip(cli_cmd),
                ),
            ),
    );

    // Dry-run banner if present for this workflow
    if let Some(preview) = app
        .workflows
        .dry_run
        .as_ref()
        .filter(|d| d.workflow_id == wf.id)
    {
        let tone = if preview.dag_valid {
            Tone::Success
        } else {
            Tone::Danger
        };
        content = content.child(
            Banner::callout("workflows-dry-run-banner", tone, preview.summary.clone()).build(cx),
        );
    }

    // Visual DAG stages / nodes in topological order
    let order = wf
        .validate()
        .unwrap_or_else(|_| wf.nodes.iter().map(|n| n.id.clone()).collect());
    let mut stages_col = col().w_full().gap(space::SM).child(ui::text::body_strong(
        t,
        format!("Execution DAG Stages ({})", order.len()),
    ));

    for (idx, node_id) in order.iter().enumerate() {
        let Some(node) = wf.nodes.iter().find(|n| &n.id == node_id) else {
            continue;
        };
        let dry_stage = app
            .workflows
            .dry_run
            .as_ref()
            .filter(|d| d.workflow_id == wf.id)
            .and_then(|d| d.stages.iter().find(|s| s.node_id == node.id));

        let node_title = if node.title.is_empty() {
            node.id.as_str()
        } else {
            node.title.as_str()
        };

        let mut head = wrap_row()
            .gap(space::SM)
            .align(Align::Center)
            .child(ui::tag(cx, format!("Stage {}", idx + 1), Tone::Accent))
            .child(ui::text::body_strong(t, node_title).tooltip(node_title.to_string()))
            .child(ui::tag(cx, node_kind_label(node.kind), Tone::Neutral))
            .child(ui::tag(cx, risk_label(node.risk), risk_tone(node.risk)));

        if let Some(ds) = dry_stage {
            let st_tone = match ds.status_label {
                "Ready" => Tone::Success,
                "Approval Required" => Tone::Warning,
                _ => Tone::Danger,
            };
            head = head.child(ui::tag(cx, ds.status_label, st_tone));
        }

        let mut meta_parts = vec![format!("id: {}", node.id)];
        if !node.next.is_empty() {
            meta_parts.push(format!("next -> {}", node.next.join(", ")));
        } else {
            meta_parts.push("terminal".to_string());
        }
        if !node.skills.is_empty() {
            meta_parts.push(format!("skills: {}", node.skills.join(", ")));
        }
        let meta_line = meta_parts.join(" · ");

        let mut stage_row = col()
            .key(format!("workflows-stage-{}-{}", wf.id, node.id))
            .w_full()
            .shrink(0.0)
            .gap(space::XS)
            .child(head)
            .child(
                ui::text::data_muted(t, meta_line.as_str())
                    .max_lines(1)
                    .min_w(0.0)
                    .tooltip(meta_line),
            );

        if let Some(ds) = dry_stage {
            stage_row =
                stage_row.child(ui::text::caption(t, ds.note.as_str()).tooltip(ds.note.clone()));
        }

        stages_col = stages_col.child(ui::divider(t)).child(stage_row);
    }

    content = content.child(stages_col);

    col()
        .key("workflows-detail-pane")
        .child(header)
        .child(content)
}

fn view_suites(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;

    let selected_suite = st
        .selected_suite_id
        .as_deref()
        .and_then(|id| st.registry.suites.iter().find(|s| s.id == id))
        .or_else(|| st.registry.suites.first());

    let mut left_list = col()
        .key("workflows-suites-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    for suite in &st.registry.suites {
        let tool_count = st
            .tool_availability
            .iter()
            .filter(|a| a.entry.suite == suite.id)
            .count();
        let avail_count = st
            .tool_availability
            .iter()
            .filter(|a| a.entry.suite == suite.id && a.in_path)
            .count();
        let wf_count = st
            .workflows
            .iter()
            .filter(|w| w.suite.as_str() == suite.id)
            .count();
        let is_selected = selected_suite.is_some_and(|s| s.id == suite.id);
        let sid = suite.id.clone();

        let item = col()
            .key(format!("workflows-suite-{}", suite.id))
            .role(Role::Option)
            .label(suite.name.clone())
            .selected(is_selected)
            .focusable()
            .focus_ring(t.colors.focus_ring)
            .w_full()
            .align(Align::Start)
            .pad_xy(tk.inset, space::SM)
            .gap(space::XS)
            .fill(if is_selected {
                ui::color::selection(t)
            } else {
                weft::Color::TRANSPARENT
            })
            .hover_fill(if is_selected {
                ui::color::selection(t)
            } else {
                ui::color::hover(t)
            })
            .on_press(move |s: &mut App| {
                s.workflows.selected_suite_id = Some(sid.clone());
            })
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(
                        ui::text::body_strong(t, suite.name.as_str())
                            .min_w(0.0)
                            .grow(1.0)
                            .tooltip(suite.name.clone()),
                    )
                    .child(ui::tag(cx, format!("{tool_count} tools"), Tone::Neutral)),
            )
            .child(
                wrap_row()
                    .w_full()
                    .gap(space::XS)
                    .align(Align::Center)
                    .child(ui::tag(cx, format!("{wf_count} workflows"), Tone::Accent))
                    .child(ui::tag(
                        cx,
                        format!("{avail_count}/{tool_count} on PATH"),
                        if avail_count > 0 {
                            Tone::Success
                        } else {
                            Tone::Neutral
                        },
                    ))
                    .children(
                        suite
                            .default_passive_only
                            .then(|| ui::tag(cx, "Passive-Lock", Tone::Warning)),
                    ),
            )
            .child(
                ui::text::caption(t, suite.summary.as_str())
                    .min_w(0.0)
                    .tooltip(suite.summary.clone()),
            );

        left_list = left_list.child(item).child(ui::divider(t));
    }

    let left_pane = col()
        .key("workflows-suites-left")
        .child(ui::section_header(
            cx,
            "workflows-suites-head",
            "Domain Suites",
            [ui::text::caption(
                t,
                format!(
                    "v{} · {} tools",
                    st.registry.registry_version,
                    st.registry.plugins.len()
                ),
            )],
        ))
        .child(left_list);

    let right_pane = match selected_suite {
        Some(suite) => {
            let suite_tools: Vec<&ToolAvailability> = st
                .tool_availability
                .iter()
                .filter(|a| a.entry.suite == suite.id)
                .collect();

            let mut detail = col()
                .key("workflows-suite-detail-scroll")
                .w_full()
                .align(Align::Start)
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .pad_xy(tk.inset, tk.block)
                .gap(tk.block)
                .child(ui::text::body(t, suite.summary.as_str()))
                .child(
                    ui::text::caption(t, format!("Registry source: {}", st.registry_source))
                        .min_w(0.0)
                        .tooltip(st.registry_source.clone()),
                );

            if !suite.standards.is_empty() {
                let mut stds = wrap_row().w_full().gap(space::XS).align(Align::Center);
                for sref in &suite.standards {
                    stds = stds.child(ui::tag(cx, sref.clone(), Tone::Neutral));
                }
                detail = detail.child(stds);
            }

            if suite_tools.is_empty() {
                detail = detail.child(
                    Banner::callout(
                        "workflows-suite-no-tools",
                        Tone::Neutral,
                        "No external plugin manifests are registered in this suite yet (loaded fallback or empty plugin list).",
                    )
                    .build(cx)
                    .w_full(),
                );
            } else {
                let mut tools_list =
                    col()
                        .w_full()
                        .align(Align::Start)
                        .gap(space::SM)
                        .child(ui::text::body_strong(
                            t,
                            format!("Registered Tools ({})", suite_tools.len()),
                        ));
                for avail in suite_tools {
                    let p = &avail.entry;
                    let tier_label = format!("Tier {}", p.tier);
                    let status_tag = if avail.in_path {
                        ui::tag(cx, "Available", Tone::Success)
                    } else {
                        ui::tag(cx, "Not on PATH", Tone::Warning)
                    };
                    let caps = if p.capabilities.is_empty() {
                        "No capabilities declared".to_string()
                    } else {
                        p.capabilities.join(" · ")
                    };
                    let path_info = avail
                        .resolved_path
                        .as_deref()
                        .unwrap_or("Install via Tools & Guides or add binary to PATH");

                    let tool_row = col()
                        .key(format!("workflows-suite-tool-{}", p.id))
                        .w_full()
                        .align(Align::Start)
                        .gap(space::XS)
                        .child(
                            wrap_row()
                                .w_full()
                                .gap(space::SM)
                                .align(Align::Center)
                                .child(
                                    ui::text::body_strong(t, p.name.as_str())
                                        .tooltip(p.name.clone()),
                                )
                                .child(ui::text::data_muted(t, format!("v{}", p.version)))
                                .child(ui::tag(cx, tier_label, Tone::Accent))
                                .child(ui::tag(cx, risk_label(p.risk), risk_tone(p.risk)))
                                .child(status_tag)
                                .children(
                                    p.ephemeral_supported
                                        .then(|| ui::tag(cx, "Ephemeral", Tone::Neutral)),
                                ),
                        )
                        .child(ui::text::body(t, p.summary.as_str()))
                        .child(
                            ui::text::data_muted(t, caps.as_str())
                                .min_w(0.0)
                                .tooltip(caps),
                        )
                        .child(
                            ui::text::caption(t, path_info)
                                .min_w(0.0)
                                .tooltip(path_info.to_string()),
                        );
                    tools_list = tools_list.child(ui::divider(t)).child(tool_row);
                }
                detail = detail.child(tools_list);
            }

            col()
                .key("workflows-suite-detail")
                .child(ui::section_header(
                    cx,
                    "workflows-suite-detail-head",
                    &suite.name,
                    [ui::tag(cx, suite.id.clone(), Tone::Neutral)],
                ))
                .child(detail)
        }
        None => ui::empty_state(
            cx,
            "workflows-suites-empty",
            "No domain suites loaded",
            Some("Refresh the plugin registry to inspect suite coverage."),
            None,
        ),
    };

    if size == Size::Compact {
        col()
            .key("workflows-suites-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.w_full().h(220.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_pane.w_full().grow(1.0).h(0.0))
    } else {
        let left_w = if size == Size::Wide { 360.0 } else { 290.0 };
        row()
            .key("workflows-suites-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.w(left_w).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_pane.grow(1.0).w(0.0).h_full())
    }
}

fn view_bench(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;

    let mut body = col()
        .key("workflows-bench-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(ui::text::body(
            t,
            "Deterministic guardrail, zero-leak vault, precision/recall, latency, and distilled context-cap regression harness (penta-bench).",
        ));

    if let Some(err) = &st.bench_error {
        body = body
            .child(Banner::callout("workflows-bench-error", Tone::Danger, err.clone()).build(cx));
    }

    let Some(report) = &st.bench_report else {
        let msg = if st.bench_running {
            "Running deterministic regression assertions in-process…"
        } else {
            "Click Run penta-bench to verify scope guardrails, zero-leak vault hygiene, and deterministic regression assertions."
        };
        return body.child(ui::empty_state(
            cx,
            "workflows-bench-empty",
            if st.bench_running {
                "Running penta-bench…"
            } else {
                "No benchmark run recorded yet"
            },
            Some(msg),
            None,
        ));
    };

    let mut summary_tags = wrap_row()
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::tag(
            cx,
            format!("{}/{} Passed", report.passed_checks, report.total_checks),
            if report.all_passed {
                Tone::Success
            } else {
                Tone::Danger
            },
        ))
        .child(ui::tag(
            cx,
            format!("{} Failed", report.failed_checks),
            if report.failed_checks == 0 {
                Tone::Neutral
            } else {
                Tone::Danger
            },
        ))
        .child(ui::tag(
            cx,
            format!("Total: {}ms", report.total_duration_ms),
            Tone::Neutral,
        ))
        .child(ui::tag(
            cx,
            if report.all_deterministic {
                "Deterministic"
            } else {
                "Non-Deterministic"
            },
            if report.all_deterministic {
                Tone::Success
            } else {
                Tone::Warning
            },
        ))
        .child(ui::tag(
            cx,
            if report.budget_satisfied {
                "Within Budgets"
            } else {
                "Budget Exceeded"
            },
            if report.budget_satisfied {
                Tone::Success
            } else {
                Tone::Warning
            },
        ));

    if let Some(f1) = report.macro_f1 {
        summary_tags = summary_tags.child(ui::tag(cx, format!("Macro F1: {f1:.3}"), Tone::Accent));
    }

    let mut checks = col().w_full().gap(space::SM);
    for (at, check) in report.checks.iter().enumerate() {
        if at > 0 {
            checks = checks.child(ui::divider(t));
        }
        checks = checks.child(view_bench_check(cx, check));
    }

    body.child(summary_tags).child(checks)
}

fn view_bench_check(cx: &Cx, check: &BenchmarkCheckResult) -> El<App> {
    let t = cx.theme();
    let badge_text = format!(
        "{} ({}ms)",
        if check.passed { "Pass" } else { "Fail" },
        check.duration_ms
    );

    let mut card = col()
        .key(format!("workflows-bench-check-{}", check.id))
        .w_full()
        .gap(space::XS)
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(ui::text::data_muted(t, check.id.as_str()).tooltip(check.id.clone()))
                .child(
                    ui::text::body_strong(t, check.name.as_str())
                        .min_w(0.0)
                        .grow(1.0)
                        .tooltip(check.name.clone()),
                )
                .child(ui::tag(
                    cx,
                    badge_text,
                    if check.passed {
                        Tone::Success
                    } else {
                        Tone::Danger
                    },
                )),
        )
        .child(ui::text::body(t, check.detail.as_str()));

    let mut extras = Vec::new();
    if !check.deterministic {
        extras.push("non-deterministic".to_string());
    }
    if !check.within_latency_budget {
        extras.push(format!("exceeded {}ms budget", check.max_latency_ms));
    }
    if let (Some(bytes), Some(cap)) = (check.context_bytes, check.max_context_bytes) {
        extras.push(format!("context: {bytes}/{cap} B"));
    }
    if let Some(m) = &check.metrics {
        extras.push(format!(
            "TP={} FP={} TN={} FN={} · P={:.2} R={:.2} F1={:.3}",
            m.true_positives,
            m.false_positives,
            m.true_negatives,
            m.false_negatives,
            m.precision,
            m.recall,
            m.f1_score
        ));
    }
    if !extras.is_empty() {
        let line = extras.join(" · ");
        card = card.child(
            ui::text::data_muted(t, line.as_str())
                .min_w(0.0)
                .tooltip(line),
        );
    }

    card
}

fn view_cbom(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;

    let loc_field = ui::labeled_field(
        cx,
        "Source",
        ui::field(
            cx,
            "workflows-cbom-location",
            "Source location",
            st.cbom_location.clone(),
        )
        .on_change(|s: &mut App, _, v| {
            s.workflows.cbom_location = v;
        })
        .build(cx)
        .w(180.0),
    );

    let input_area = Textarea::new(
        "workflows-cbom-input",
        "TLS / cryptographic configuration or CBOM text",
        st.cbom_input.clone(),
    )
    .min_height(140.0)
    .on_change(|s: &mut App, _, v| {
        s.workflows.cbom_input = v;
    })
    .build(cx);

    let input_col = col()
        .key("workflows-cbom-input-pane")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(loc_field)
                .child(el().grow(1.0))
                .child(
                    ui::button(cx, "workflows-cbom-sample", "Load Sample", Kind::Quiet)
                        .on_press(|s: &mut App, _| {
                            s.workflows.cbom_input = DEFAULT_CBOM_INPUT.to_string();
                            s.workflows.cbom_location = "editor".to_string();
                            run_cbom_analysis(s);
                        })
                        .build(cx),
                ),
        )
        .child(input_area);

    let mut report_col = col()
        .key("workflows-cbom-report-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    if let Some(report) = &st.cbom_report {
        let score = compute_quantum_readiness_score(report);
        let score_tone = if score >= 80 {
            Tone::Success
        } else if score >= 45 {
            Tone::Warning
        } else {
            Tone::Danger
        };

        report_col = report_col.child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    format!("Quantum Readiness: {score}%"),
                    score_tone,
                ))
                .child(ui::tag(
                    cx,
                    format!("PQC-Ready: {}", report.pqc_ready_count),
                    Tone::Success,
                ))
                .child(ui::tag(
                    cx,
                    format!("Quantum-Vulnerable: {}", report.quantum_vulnerable_count),
                    Tone::Warning,
                ))
                .child(ui::tag(
                    cx,
                    format!("Deprecated/Weak: {}", report.deprecated_weak_count),
                    Tone::Danger,
                ))
                .child(
                    ui::chip_toggle(
                        cx,
                        "workflows-cbom-json-toggle",
                        "CycloneDX JSON",
                        st.cbom_show_json,
                    )
                    .on_change(|s: &mut App, _, on| {
                        s.workflows.cbom_show_json = on;
                    })
                    .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        "workflows-cbom-copy-json",
                        "Copy CycloneDX",
                        Kind::Quiet,
                    )
                    .icon(Builtin::Copy)
                    .on_press(copy_cbom_json)
                    .build(cx),
                ),
        );

        // Migration recommendations
        let recs = cbom_migration_recommendations(report);
        for (idx, rec) in recs.iter().enumerate() {
            let tone = if report.deprecated_weak_count > 0 && idx == 0 {
                Tone::Danger
            } else if report.quantum_vulnerable_count > 0 {
                Tone::Warning
            } else {
                Tone::Success
            };
            report_col = report_col.child(
                Banner::callout(format!("workflows-cbom-rec-{idx}"), tone, rec.clone()).build(cx),
            );
        }

        // Detected assets
        if report.assets.is_empty() {
            report_col = report_col.child(ui::empty_state(
                cx,
                "workflows-cbom-no-assets",
                "No cryptographic primitives detected",
                Some("Paste TLS cipher suites, SSH config, certificate key algorithms, or hash names and click Analyze PQC CBOM."),
                None,
            ));
        } else {
            let mut assets_box = col().w_full().gap(space::SM).child(ui::text::body_strong(
                t,
                format!("Detected Cryptographic Assets ({})", report.assets.len()),
            ));
            for (idx, asset) in report.assets.iter().enumerate() {
                assets_box = assets_box
                    .child(ui::divider(t))
                    .child(view_cbom_asset(cx, idx, asset));
            }
            report_col = report_col.child(assets_box);
        }

        if st.cbom_show_json {
            let editor = CodeEditor::new(
                "workflows-cbom-json-view",
                "CycloneDX 1.6 CBOM JSON",
                cbom_json(report),
            )
            .language("json")
            .read_only(true)
            .min_height(200.0);
            report_col = report_col.child(col().w_full().h(240.0).child(ui::code_editor(
                cx,
                "workflows-cbom-json",
                editor,
            )));
        }
    } else {
        report_col = report_col.child(ui::empty_state(
            cx,
            "workflows-cbom-empty",
            "No CBOM report generated yet",
            Some("Paste TLS, SSH, or cryptographic config snippets and click Analyze PQC CBOM to classify post-quantum readiness."),
            None,
        ));
    }

    if size == Size::Wide {
        row()
            .key("workflows-cbom-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(input_col.w(420.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(report_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("workflows-cbom-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(input_col.shrink(0.0))
            .child(ui::divider(t))
            .child(report_col)
    }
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
    let (posture_label, tone) = posture_label_tone(asset.posture);
    let detail = format!("{} · {}", asset.fips_target, asset.location);
    col()
        .key(format!("workflows-cbom-asset-{idx}"))
        .w_full()
        .gap(space::XS)
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::text::body_strong(t, asset.algorithm.as_str())
                        .min_w(0.0)
                        .grow(1.0)
                        .tooltip(asset.algorithm.clone()),
                )
                .child(ui::tag(cx, posture_label, tone)),
        )
        .child(
            ui::text::data_muted(t, detail.as_str())
                .min_w(0.0)
                .tooltip(detail),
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
