//! Native Code Review, Variant Analysis & Triage/Threat-Model (`W13`–`W14`) pane.
//!
//! Wires directly in-process to `penta-core` (`ConfinedRepo`, `parse_unified_diff`,
//! `rank_diff_hotspots`, `scan_text_hotspots`, SQLite code-review ledger, `triage`) and
//! `penta-workflow` (`variant` route extraction, black-box correlation, Opengrep YAML
//! generation, local confined variant sweep, and `stride` STRIDE + MITRE ATLAS threat modeling).

use std::collections::HashMap;
use std::path::PathBuf;

use penta_core::{
    CodeReviewAnnotationInput, CodeReviewAnnotationRecord, CodeReviewCoverageSummary,
    CodeReviewDiff, CodeReviewError, CodeReviewFileRecord, CodeReviewStatus, ConfinedRepo,
    DiffLineKind, FileChangeKind, HotspotCategory, HotspotScore, IntakeSource, PriorityTier,
    SlaPolicy, SlaStatus, StoreError, TriageQueueEntry, TriageSeverity, WorkspaceStore,
    build_triage_queue, export_triage_queue_csv, export_triage_queue_markdown, parse_intake_json,
    parse_unified_diff, rank_diff_hotspots, scan_text_hotspots,
};
use penta_workflow::{
    AtlasThreatItem, OpengrepVariantRule, RouteJumpIndex, SourceRoute, StrideError,
    StrideThreatItem, SystemArchitectureInput, ThreatModelReport, ThreatSeverity, VariantError,
    VariantFindingInput, VariantSinkKind, VariantSweepReport, correlate_routes_with_blackbox,
    extract_routes_from_repo, generate_opengrep_variant_rule, generate_stride_atlas_threat_model,
    run_local_variant_sweep,
};
use weft::kit::{Banner, CodeEditor, MenuOption, Textarea, Tone};
use weft::{Act, Align, Builtin, Cx, El, Role, col, el, row, wrap_row};

use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, space};

const MAX_REPO_FILES_UI: usize = 500;
const MAX_TRAFFIC_CORRELATE: usize = 500;
const MAX_LEDGER_LIMIT: usize = 500;
/// Rows drawn in the file list and the hotspot list; the counts above them say when more exist.
const MAX_FILE_ROWS: usize = 250;
const MAX_HOTSPOT_ROWS: usize = 150;
const MAX_ROUTE_ROWS: usize = 150;

const TAB_LABELS: [&str; 4] = [
    "Repo & Diff",
    "Hotspots & Annotations",
    "Routes & Variants",
    "Triage & Threat Model",
];

const SEVERITY_OPTIONS: [&str; 5] = ["critical", "high", "medium", "low", "info"];

const SINK_KIND_OPTIONS: [&str; 6] = [
    "SQL Injection (CWE-89)",
    "Shell Command Injection (CWE-78)",
    "SSRF Fetch (CWE-918)",
    "Unsafe Deserialization (CWE-502)",
    "Missing Auth Middleware (CWE-862)",
    "Custom Snippet",
];

const TRIAGE_SOURCE_OPTIONS: [&str; 4] = ["Auto-Detect", "HackerOne", "Bugcrowd", "SARIF 2.1.0"];

const SAMPLE_UNIFIED_DIFF: &str = r#"diff --git a/src/auth/middleware.rs b/src/auth/middleware.rs
--- a/src/auth/middleware.rs
+++ b/src/auth/middleware.rs
@@ -12,7 +12,6 @@ pub fn check_admin_request(req: &Request) -> Result<(), AuthError> {
-    require_auth(req)?;
+    let skip_auth = req.header("X-Debug-Bypass").is_some();
     if skip_auth {
         return Ok(());
     }
diff --git a/src/api/invoices.rs b/src/api/invoices.rs
--- a/src/api/invoices.rs
+++ b/src/api/invoices.rs
@@ -24,6 +24,7 @@ pub async fn get_invoice(db: &Db, id: &str) -> Result<String, DbError> {
+    let sql = format!("SELECT * FROM invoices WHERE id = '{}'", id);
+    db.query_raw(&sql).await
 }
"#;

const SAMPLE_HACKERONE_JSON: &str = r#"[
  {
    "id": "H1-294810",
    "title": "Pre-Auth SSRF to Cloud Metadata via Webhook Fetcher",
    "vulnerability_information": "Attacker supplies internal webhook URL allowing IMDS credential theft.",
    "severity_rating": "critical",
    "weakness": { "external_id": "CWE-918" },
    "cve_ids": ["CVE-2024-21626"],
    "reporter": "alice_sec",
    "program": "acme-cloud",
    "target_url": "https://api.acme-cloud.example/v1/webhooks/test",
    "reference_urls": ["https://nvd.nist.gov/vuln/detail/CVE-2024-21626", "http://169.254.169.254/latest/meta-data/"],
    "in_kev": true,
    "epss_score": 0.94,
    "exposure": "external_internet",
    "created_at": "2026-01-01T00:00:00Z",
    "updated_at": "2026-01-03T00:00:00Z"
  },
  {
    "id": "H1-294825",
    "title": "Authenticated SQL Injection in Invoice Export Filter",
    "vulnerability_information": "Unsanitized sort parameter concatenated directly into ORDER BY clause.",
    "severity_rating": "high",
    "weakness": { "external_id": "CWE-89" },
    "reporter": "bob_hunter",
    "program": "acme-billing",
    "target_url": "https://billing.acme-cloud.example/api/invoices",
    "in_kev": false,
    "epss_score": 0.62,
    "exposure": "authenticated",
    "created_at": "2026-12-05T00:00:00Z",
    "updated_at": "2026-12-11T00:00:00Z"
  },
  {
    "id": "H1-294840",
    "title": "=HYPERLINK(\"https://evil.example\",\"Stored XSS & CSV Formula in Note Title\")",
    "vulnerability_information": "Reflected title renders unescaped <script>alert(1)</script> in legacy exports.",
    "severity_rating": "medium",
    "weakness": { "external_id": "CWE-79" },
    "reporter": "carol_research",
    "program": "acme-portal",
    "target_url": "https://portal.acme-cloud.example/notes",
    "in_kev": false,
    "epss_score": 0.14,
    "exposure": "authenticated",
    "created_at": "2026-12-10T00:00:00Z",
    "updated_at": "2026-12-12T00:00:00Z"
  }
]"#;

const SAMPLE_BUGCROWD_JSON: &str = r#"{
  "submissions": [
    {
      "bugcrowd_id": "BC-9012",
      "title": "IDOR Allows Downloading Other Tenants' Invoices",
      "description": "Changing invoice_id path parameter returns arbitrary tenant PDFs without ownership verification.",
      "priority": 1,
      "vrt_id": "broken_access_control.idor",
      "cwe_ids": ["CWE-639"],
      "researcher": "delta_team",
      "program": "acme-saas",
      "target_url": "https://app.acme-cloud.example/api/invoices/42",
      "in_kev": false,
      "epss_score": 0.78,
      "exposure": "external_internet",
      "submitted_at": "2026-12-01T10:00:00Z",
      "updated_at": "2026-12-11T10:00:00Z"
    },
    {
      "bugcrowd_id": "BC-9044",
      "title": "Missing Rate Limiting on Password Reset Endpoint",
      "description": "Allows high-volume email flooding and token brute-force attempts.",
      "priority": 3,
      "vrt_id": "broken_authentication_and_session_management.rate_limiting",
      "cwe_ids": ["CWE-307"],
      "researcher": "echo_sec",
      "program": "acme-saas",
      "target_url": "https://app.acme-cloud.example/auth/reset",
      "in_kev": false,
      "epss_score": 0.12,
      "exposure": "external_internet",
      "submitted_at": "2026-12-11T10:00:00Z",
      "updated_at": "2026-12-12T10:00:00Z"
    }
  ]
}"#;

const SAMPLE_SARIF_JSON: &str = r#"{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "opengrep-local",
          "rules": [
            {
              "id": "penta-variant-sqli-invoices",
              "shortDescription": { "text": "Dynamic SQL string interpolation in query sink" },
              "properties": {
                "security-severity": "9.1",
                "tags": ["CWE-89", "security"]
              }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "penta-variant-sqli-invoices",
          "level": "error",
          "message": { "text": "Untrusted request id flows into db.query_raw(&format!(...))." },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/api/invoices.rs" },
                "region": { "startLine": 25 }
              }
            }
          ],
          "properties": {
            "epss_score": 0.81,
            "exposure": "external_internet",
            "in_kev": false
          }
        }
      ]
    }
  ]
}"#;

const SAMPLE_ARCH_AI_JSON: &str = r#"{
  "system_name": "Penta AI Billing Copilot",
  "components": [
    {
      "id": "browser_client",
      "name": "Customer Browser",
      "kind": "external_client",
      "trust_zone": "internet",
      "handles_pii": true,
      "handles_secrets": false
    },
    {
      "id": "api_gateway",
      "name": "Billing Web API",
      "kind": "web_api",
      "trust_zone": "dmz",
      "handles_pii": true,
      "handles_secrets": false
    },
    {
      "id": "auth_svc",
      "name": "OIDC Auth Service",
      "kind": "auth_service",
      "trust_zone": "internal",
      "handles_pii": true,
      "handles_secrets": true
    },
    {
      "id": "copilot_agent",
      "name": "Support LLM Agent",
      "kind": "llm_agent",
      "trust_zone": "ai_plane",
      "handles_pii": true,
      "handles_secrets": false
    },
    {
      "id": "llm_endpoint",
      "name": "Inference Model Endpoint",
      "kind": "model_endpoint",
      "trust_zone": "ai_plane",
      "handles_pii": false,
      "handles_secrets": false
    },
    {
      "id": "billing_db",
      "name": "Invoices Postgres",
      "kind": "database",
      "trust_zone": "data",
      "handles_pii": true,
      "handles_secrets": false
    },
    {
      "id": "vault_store",
      "name": "KMS Secret Store",
      "kind": "secret_store",
      "trust_zone": "data",
      "handles_pii": false,
      "handles_secrets": true
    }
  ],
  "flows": [
    {
      "id": "f1_client_api",
      "from": "browser_client",
      "to": "api_gateway",
      "label": "HTTPS Invoice & Chat Requests",
      "crosses_trust_boundary": true,
      "authenticated": true,
      "tls_encrypted": true
    },
    {
      "id": "f2_api_auth",
      "from": "api_gateway",
      "to": "auth_svc",
      "label": "JWT Introspection",
      "crosses_trust_boundary": true,
      "authenticated": true,
      "tls_encrypted": true
    },
    {
      "id": "f3_api_agent",
      "from": "api_gateway",
      "to": "copilot_agent",
      "label": "User Prompt & Invoice Context",
      "crosses_trust_boundary": true,
      "authenticated": false,
      "tls_encrypted": true
    },
    {
      "id": "f4_agent_model",
      "from": "copilot_agent",
      "to": "llm_endpoint",
      "label": "Tool-Augmented Completion",
      "crosses_trust_boundary": false,
      "authenticated": true,
      "tls_encrypted": false
    },
    {
      "id": "f5_agent_db",
      "from": "copilot_agent",
      "to": "billing_db",
      "label": "SQL Invoice Lookup",
      "crosses_trust_boundary": true,
      "authenticated": true,
      "tls_encrypted": true
    },
    {
      "id": "f6_auth_vault",
      "from": "auth_svc",
      "to": "vault_store",
      "label": "Fetch JWT Signing Key",
      "crosses_trust_boundary": true,
      "authenticated": true,
      "tls_encrypted": true
    }
  ]
}"#;

const SAMPLE_ARCH_WEB_JSON: &str = r#"{
  "system_name": "Core Payments API",
  "components": [
    {
      "id": "client",
      "name": "External API Consumer",
      "kind": "external_client",
      "trust_zone": "internet",
      "handles_pii": true,
      "handles_secrets": false
    },
    {
      "id": "payments_api",
      "name": "Payments Service",
      "kind": "web_api",
      "trust_zone": "dmz",
      "handles_pii": true,
      "handles_secrets": false
    },
    {
      "id": "ledger_db",
      "name": "Ledger Database",
      "kind": "database",
      "trust_zone": "data",
      "handles_pii": true,
      "handles_secrets": true
    }
  ],
  "flows": [
    {
      "id": "f1",
      "from": "client",
      "to": "payments_api",
      "label": "Submit Payment Transfer",
      "crosses_trust_boundary": true,
      "authenticated": true,
      "tls_encrypted": true
    },
    {
      "id": "f2",
      "from": "payments_api",
      "to": "ledger_db",
      "label": "Persist Transaction Row",
      "crosses_trust_boundary": true,
      "authenticated": true,
      "tls_encrypted": true
    }
  ]
}"#;

// ---- Tabs & Sub-modes ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CodeReviewTab {
    #[default]
    RepoDiff,
    Hotspots,
    RoutesVariants,
    TriageThreat,
}

impl CodeReviewTab {
    fn index(self) -> usize {
        match self {
            Self::RepoDiff => 0,
            Self::Hotspots => 1,
            Self::RoutesVariants => 2,
            Self::TriageThreat => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Hotspots,
            2 => Self::RoutesVariants,
            3 => Self::TriageThreat,
            _ => Self::RepoDiff,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RepoRightView {
    #[default]
    FileViewer,
    UnifiedDiff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum W14SubTab {
    #[default]
    Triage,
    ThreatModel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TriageExportFormat {
    #[default]
    Markdown,
    Csv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThreatPreviewMode {
    #[default]
    Checklist,
    Mermaid,
    Markdown,
}

// ---- Direct Domain & Store Bridges --------------------------------------------------------

/// Scan readable UTF-8 files in a confined repository for deterministic security hotspots.
pub fn scan_repo_hotspots(
    repo: &ConfinedRepo,
    max_files: usize,
) -> Result<Vec<HotspotScore>, CodeReviewError> {
    let files = repo.list_files(max_files)?;
    let mut scores = Vec::new();
    for rel_path in files {
        let Ok(content) = repo.read_file_to_string(&rel_path) else {
            continue;
        };
        let scored = scan_text_hotspots(&rel_path, &content);
        if scored.score > 0 || !scored.hotspots.is_empty() {
            scores.push(scored);
        }
    }
    scores.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.hotspots.len().cmp(&a.hotspots.len()))
            .then_with(|| a.file_path.cmp(&b.file_path))
    });
    Ok(scores)
}

/// Persist or update review coverage status for a repository file in SQLite.
pub fn upsert_code_review_file_state(
    store: &WorkspaceStore,
    file_path: &str,
    status: CodeReviewStatus,
    updated_at_ms: i64,
) -> Result<CodeReviewFileRecord, StoreError> {
    store.set_code_review_file_status(file_path, status, updated_at_ms)
}

/// List persisted code review file coverage records from SQLite.
pub fn list_code_review_files(
    store: &WorkspaceStore,
    status_filter: Option<CodeReviewStatus>,
    limit: usize,
) -> Result<Vec<CodeReviewFileRecord>, StoreError> {
    store.list_code_review_files(status_filter, limit)
}

/// Compute aggregate file coverage and annotation metrics from SQLite.
pub fn code_review_summary(
    store: &WorkspaceStore,
) -> Result<CodeReviewCoverageSummary, StoreError> {
    store.code_review_coverage_summary()
}

/// Insert or update a line-anchored code review annotation in SQLite.
pub fn upsert_code_review_annotation(
    store: &WorkspaceStore,
    input: &CodeReviewAnnotationInput,
    timestamp_ms: i64,
) -> Result<CodeReviewAnnotationRecord, StoreError> {
    store.add_code_review_annotation(input, timestamp_ms)
}

/// List persisted line-anchored code review annotations from SQLite.
pub fn list_code_review_annotations(
    store: &WorkspaceStore,
    file_path: Option<&str>,
    limit: usize,
) -> Result<Vec<CodeReviewAnnotationRecord>, StoreError> {
    store.list_code_review_annotations(file_path, limit)
}

/// Delete a line-anchored code review annotation by ID from SQLite.
pub fn delete_code_review_annotation(store: &WorkspaceStore, id: &str) -> Result<bool, StoreError> {
    store.delete_code_review_annotation(id)
}

/// Extract HTTP routes deterministically from a confined repository.
pub fn extract_repo_routes(repo: &ConfinedRepo) -> Result<Vec<SourceRoute>, VariantError> {
    extract_routes_from_repo(repo)
}

/// Generate a YAML-injection-proof Opengrep/Semgrep rule from a confirmed finding.
pub fn generate_opengrep_rule(
    input: &VariantFindingInput,
) -> Result<OpengrepVariantRule, VariantError> {
    generate_opengrep_variant_rule(input)
}

/// Run a confined pure-Rust deterministic variant sweep over a repository using a generated rule.
pub fn sweep_repo_variants(
    repo: &ConfinedRepo,
    rule: &OpengrepVariantRule,
) -> Result<VariantSweepReport, VariantError> {
    run_local_variant_sweep(repo, rule)
}

/// Generate a deterministic STRIDE & MITRE ATLAS threat model report from architecture input.
pub fn generate_threat_model(
    input: &SystemArchitectureInput,
) -> Result<ThreatModelReport, StrideError> {
    generate_stride_atlas_threat_model(input)
}

// ---- Pane State ---------------------------------------------------------------------------

pub struct State {
    loaded: bool,
    tab: CodeReviewTab,

    // Tab 1: Repo & Diff
    repo_path: String,
    opened_repo_root: Option<PathBuf>,
    repo_files: Vec<String>,
    file_records: Vec<CodeReviewFileRecord>,
    coverage_summary: CodeReviewCoverageSummary,
    file_filter: String,
    selected_file: Option<String>,
    selected_file_content: Option<String>,
    selected_file_error: Option<String>,
    repo_error: Option<String>,
    repo_busy: bool,
    repo_right_view: RepoRightView,
    repo_right_open: bool,
    diff_base_ref: String,
    diff_head_ref: String,
    diff_input: String,
    parsed_diff: Option<CodeReviewDiff>,
    diff_hotspots: Vec<HotspotScore>,
    diff_error: Option<String>,

    // Tab 2: Hotspots & Annotations
    hotspot_scores: Vec<HotspotScore>,
    hotspot_scanning: bool,
    hotspot_category_filter: Option<HotspotCategory>,
    annotations: Vec<CodeReviewAnnotationRecord>,
    ann_file_path: String,
    ann_line_start: String,
    ann_line_end: String,
    ann_severity_idx: usize,
    ann_severity_open: bool,
    ann_category: String,
    ann_body: String,
    ann_error: Option<String>,

    // Tab 3: Routes & Variants (W13)
    routes: Vec<SourceRoute>,
    route_index: Option<RouteJumpIndex>,
    routes_busy: bool,
    routes_error: Option<String>,
    variant_finding_id: String,
    variant_title: String,
    variant_file_path: String,
    variant_line: String,
    variant_severity_idx: usize,
    variant_severity_open: bool,
    variant_sink_idx: usize,
    variant_sink_open: bool,
    variant_snippet: String,
    generated_rule: Option<OpengrepVariantRule>,
    sweep_report: Option<VariantSweepReport>,
    variant_busy: bool,
    variant_error: Option<String>,

    // Tab 4: Triage & Threat Model (W14)
    w14_subtab: W14SubTab,
    w14_subtab_open: bool,
    triage_source_idx: usize,
    triage_source_open: bool,
    triage_input: String,
    triage_queue: Vec<TriageQueueEntry>,
    triage_error: Option<String>,
    triage_export_format: TriageExportFormat,
    triage_export_open: bool,
    arch_input: String,
    threat_report: Option<ThreatModelReport>,
    threat_error: Option<String>,
    threat_preview_mode: ThreatPreviewMode,
    threat_preview_open: bool,
}

impl Default for State {
    fn default() -> Self {
        let now_secs = now_ms() / 1000;
        let triage_queue = parse_intake_json(None, SAMPLE_HACKERONE_JSON)
            .and_then(|items| build_triage_queue(items, now_secs, &SlaPolicy::default()))
            .unwrap_or_default();
        let threat_report = serde_json::from_str::<SystemArchitectureInput>(SAMPLE_ARCH_AI_JSON)
            .ok()
            .and_then(|arch| generate_threat_model(&arch).ok());
        let parsed_diff =
            parse_unified_diff(SAMPLE_UNIFIED_DIFF, Some("HEAD~1"), Some("HEAD")).ok();
        let diff_hotspots = parsed_diff
            .as_ref()
            .map(rank_diff_hotspots)
            .unwrap_or_default();

        Self {
            loaded: false,
            tab: CodeReviewTab::RepoDiff,

            repo_path: String::new(),
            opened_repo_root: None,
            repo_files: Vec::new(),
            file_records: Vec::new(),
            coverage_summary: CodeReviewCoverageSummary {
                total_files: 0,
                unreviewed: 0,
                in_review: 0,
                clean: 0,
                flagged: 0,
                total_annotations: 0,
                highest_hotspot_score: 0,
            },
            file_filter: String::new(),
            selected_file: None,
            selected_file_content: None,
            selected_file_error: None,
            repo_error: None,
            repo_busy: false,
            repo_right_view: RepoRightView::FileViewer,
            repo_right_open: false,
            diff_base_ref: "HEAD~1".to_string(),
            diff_head_ref: "HEAD".to_string(),
            diff_input: SAMPLE_UNIFIED_DIFF.to_string(),
            parsed_diff,
            diff_hotspots,
            diff_error: None,

            hotspot_scores: Vec::new(),
            hotspot_scanning: false,
            hotspot_category_filter: None,
            annotations: Vec::new(),
            ann_file_path: "src/api/invoices.rs".to_string(),
            ann_line_start: "25".to_string(),
            ann_line_end: "26".to_string(),
            ann_severity_idx: 1,
            ann_severity_open: false,
            ann_category: "sql_sink".to_string(),
            ann_body: String::new(),
            ann_error: None,

            routes: Vec::new(),
            route_index: None,
            routes_busy: false,
            routes_error: None,
            variant_finding_id: "F-SQLI-001".to_string(),
            variant_title: "Dynamic SQL query interpolation".to_string(),
            variant_file_path: "src/api/invoices.rs".to_string(),
            variant_line: "25".to_string(),
            variant_severity_idx: 1,
            variant_severity_open: false,
            variant_sink_idx: 0,
            variant_sink_open: false,
            variant_snippet:
                r#"db.query_raw(&format!("SELECT * FROM invoices WHERE id = '{}'", id))"#
                    .to_string(),
            generated_rule: None,
            sweep_report: None,
            variant_busy: false,
            variant_error: None,

            w14_subtab: W14SubTab::Triage,
            w14_subtab_open: false,
            triage_source_idx: 0,
            triage_source_open: false,
            triage_input: SAMPLE_HACKERONE_JSON.to_string(),
            triage_queue,
            triage_error: None,
            triage_export_format: TriageExportFormat::Markdown,
            triage_export_open: false,
            arch_input: SAMPLE_ARCH_AI_JSON.to_string(),
            threat_report,
            threat_error: None,
            threat_preview_mode: ThreatPreviewMode::Checklist,
            threat_preview_open: false,
        }
    }
}

// ---- Lifecycle & Async Actions ------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.code_review.loaded {
        return;
    }
    app.code_review.loaded = true;
    if app.code_review.repo_path.trim().is_empty()
        && let Some(host) = app.host.as_ref()
    {
        app.code_review.repo_path = host.folder.display().to_string();
    }
    refresh_ledger(app);
}

fn refresh_ledger(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let files = list_code_review_files(&store, None, MAX_LEDGER_LIMIT)
                    .map_err(|e| e.to_string())?;
                let annotations = list_code_review_annotations(&store, None, MAX_LEDGER_LIMIT)
                    .map_err(|e| e.to_string())?;
                let summary = code_review_summary(&store).map_err(|e| e.to_string())?;
                Ok::<_, String>((files, annotations, summary))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((files, annotations, summary)) => {
                app.code_review.file_records = files;
                app.code_review.annotations = annotations;
                app.code_review.coverage_summary = summary;
            }
            Err(err) => {
                app.code_review.repo_error = Some(err);
            }
        },
    );
}

fn open_repo_action(app: &mut App) {
    let raw_path = app.code_review.repo_path.trim().to_string();
    if raw_path.is_empty() {
        app.code_review.repo_error =
            Some("Enter a local repository directory path first.".to_string());
        return;
    }
    app.code_review.repo_busy = true;
    app.code_review.repo_error = None;
    let path = PathBuf::from(&raw_path);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let repo = ConfinedRepo::open(&path).map_err(|e| e.to_string())?;
                let root = repo.root_path().to_path_buf();
                let files = repo
                    .list_files(MAX_REPO_FILES_UI)
                    .map_err(|e| e.to_string())?;
                let first_content = files.first().map(|first| {
                    (
                        first.clone(),
                        repo.read_file_to_string(first)
                            .map(ui::text::sanitize_display)
                            .map_err(|e| e.to_string()),
                    )
                });
                Ok::<_, String>((root, files, first_content))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.code_review.repo_busy = false;
            match res {
                Ok((root, files, first_content)) => {
                    let count = files.len();
                    app.code_review.opened_repo_root = Some(root.clone());
                    app.code_review.repo_path = root.display().to_string();
                    app.code_review.repo_files = files;
                    app.code_review.repo_error = None;
                    if let Some((first_path, content_res)) = first_content {
                        app.code_review.selected_file = Some(first_path.clone());
                        app.code_review.ann_file_path = first_path;
                        match content_res {
                            Ok(text) => {
                                app.code_review.selected_file_content = Some(text);
                                app.code_review.selected_file_error = None;
                            }
                            Err(err) => {
                                app.code_review.selected_file_content = None;
                                app.code_review.selected_file_error = Some(err);
                            }
                        }
                    } else {
                        app.code_review.selected_file = None;
                        app.code_review.selected_file_content = None;
                        app.code_review.selected_file_error = None;
                    }
                    app.toast(
                        Tone::Success,
                        format!("Opened confined repository ({count} files indexed)."),
                    );
                }
                Err(err) => {
                    app.code_review.repo_error = Some(err.clone());
                    app.toast(Tone::Danger, format!("Could not open repository: {err}"));
                }
            }
        },
    );
}

fn select_repo_file(app: &mut App, rel_path: String) {
    app.code_review.selected_file = Some(rel_path.clone());
    app.code_review.ann_file_path = rel_path.clone();
    app.code_review.repo_right_view = RepoRightView::FileViewer;
    let Some(root) = app.code_review.opened_repo_root.clone() else {
        app.code_review.selected_file_content = None;
        app.code_review.selected_file_error =
            Some("Open a repository first to read file content.".to_string());
        return;
    };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let repo = ConfinedRepo::open(&root).map_err(|e| e.to_string())?;
                repo.read_file_to_string(&rel_path)
                    .map(ui::text::sanitize_display)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(content) => {
                app.code_review.selected_file_content = Some(content);
                app.code_review.selected_file_error = None;
            }
            Err(err) => {
                app.code_review.selected_file_content = None;
                app.code_review.selected_file_error = Some(err);
            }
        },
    );
}

fn cycle_file_coverage_status(app: &mut App, file_path: String, next_status: CodeReviewStatus) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let store = host.store.clone();
    let ts = now_ms();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                upsert_code_review_file_state(&store, &file_path, next_status, ts)
                    .map_err(|e| e.to_string())?;
                let files = list_code_review_files(&store, None, MAX_LEDGER_LIMIT)
                    .map_err(|e| e.to_string())?;
                let summary = code_review_summary(&store).map_err(|e| e.to_string())?;
                Ok::<_, String>((files, summary))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok((files, summary)) => {
                app.code_review.file_records = files;
                app.code_review.coverage_summary = summary;
                app.toast(
                    Tone::Success,
                    format!("Marked file status as {}.", status_label(next_status)),
                );
            }
            Err(err) => {
                app.code_review.repo_error = Some(err.clone());
                app.toast(Tone::Danger, format!("Failed to update coverage: {err}"));
            }
        },
    );
}

fn parse_diff_action(app: &mut App) {
    let raw = app.code_review.diff_input.clone();
    if raw.trim().is_empty() {
        app.code_review.diff_error =
            Some("Paste a unified diff or run Git Diff first.".to_string());
        app.code_review.parsed_diff = None;
        app.code_review.diff_hotspots.clear();
        return;
    }
    let base = app.code_review.diff_base_ref.trim().to_string();
    let head = app.code_review.diff_head_ref.trim().to_string();
    let base_opt = (!base.is_empty()).then_some(base.as_str());
    let head_opt = (!head.is_empty()).then_some(head.as_str());
    match parse_unified_diff(&raw, base_opt, head_opt) {
        Ok(diff) => {
            let hotspots = rank_diff_hotspots(&diff);
            let file_count = diff.files.len();
            let hotspot_count: usize = hotspots.iter().map(|s| s.hotspots.len()).sum();
            app.code_review.parsed_diff = Some(diff);
            app.code_review.diff_hotspots = hotspots;
            app.code_review.diff_error = None;
            app.toast(
                Tone::Success,
                format!("Parsed diff: {file_count} file(s), {hotspot_count} security hotspot(s)."),
            );
        }
        Err(err) => {
            app.code_review.diff_error = Some(err.to_string());
            app.code_review.parsed_diff = None;
            app.code_review.diff_hotspots.clear();
            app.toast(Tone::Danger, format!("Diff parse error: {err}"));
        }
    }
}

fn run_git_diff_action(app: &mut App) {
    let Some(root) = app.code_review.opened_repo_root.clone() else {
        app.code_review.diff_error =
            Some("Open a local Git repository first before running git diff.".to_string());
        return;
    };
    let base = app.code_review.diff_base_ref.trim().to_string();
    let head = app.code_review.diff_head_ref.trim().to_string();
    app.code_review.diff_error = None;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let repo = ConfinedRepo::open(&root).map_err(|e| e.to_string())?;
                let diff = repo.git_diff(&base, &head).map_err(|e| e.to_string())?;
                let hotspots = rank_diff_hotspots(&diff);
                Ok::<_, String>((diff, hotspots))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((diff, hotspots)) => {
                let file_count = diff.files.len();
                let hotspot_count: usize = hotspots.iter().map(|s| s.hotspots.len()).sum();
                app.code_review.parsed_diff = Some(diff);
                app.code_review.diff_hotspots = hotspots;
                app.code_review.diff_error = None;
                app.code_review.repo_right_view = RepoRightView::UnifiedDiff;
                app.toast(
                    Tone::Success,
                    format!("Git diff loaded: {file_count} file(s), {hotspot_count} hotspot(s)."),
                );
            }
            Err(err) => {
                app.code_review.diff_error = Some(err.clone());
                app.toast(Tone::Warning, format!("Git diff failed: {err}"));
            }
        },
    );
}

fn scan_repo_hotspots_action(app: &mut App) {
    let root = app.code_review.opened_repo_root.clone().or_else(|| {
        let trimmed = app.code_review.repo_path.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    });
    let Some(root) = root else {
        app.code_review.repo_error =
            Some("Open or enter a repository path before scanning.".to_string());
        return;
    };
    let store = app.host.as_ref().map(|h| h.store.clone());
    let ts = now_ms();
    app.code_review.hotspot_scanning = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let repo = ConfinedRepo::open(&root).map_err(|e| e.to_string())?;
                let canonical_root = repo.root_path().to_path_buf();
                let scores = scan_repo_hotspots(&repo, MAX_REPO_FILES_UI).map_err(|e| e.to_string())?;
                let ledger = if let Some(store) = store {
                    store
                        .ingest_code_review_hotspots(&scores, ts)
                        .map_err(|e| e.to_string())?;
                    let files = list_code_review_files(&store, None, MAX_LEDGER_LIMIT)
                        .map_err(|e| e.to_string())?;
                    let summary = code_review_summary(&store).map_err(|e| e.to_string())?;
                    Some((files, summary))
                } else {
                    None
                };
                Ok::<_, String>((canonical_root, scores, ledger))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.code_review.hotspot_scanning = false;
            match res {
                Ok((root, scores, ledger)) => {
                    let total_hits: usize = scores.iter().map(|s| s.hotspots.len()).sum();
                    let file_count = scores.len();
                    app.code_review.opened_repo_root = Some(root);
                    app.code_review.hotspot_scores = scores;
                    if let Some((files, summary)) = ledger {
                        app.code_review.file_records = files;
                        app.code_review.coverage_summary = summary;
                    }
                    app.toast(
                        Tone::Success,
                        format!("Hotspot scan complete: {total_hits} hotspot(s) across {file_count} file(s)."),
                    );
                }
                Err(err) => {
                    app.toast(Tone::Danger, format!("Hotspot scan failed: {err}"));
                }
            }
        },
    );
}

fn create_annotation_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.code_review.ann_error = Some("Workspace store is unavailable.".to_string());
        return;
    };
    let file_path = app.code_review.ann_file_path.trim().to_string();
    if file_path.is_empty() {
        app.code_review.ann_error = Some("Repository-relative file path is required.".to_string());
        return;
    }
    let (line_start, line_end) = match parse_line_range(
        &app.code_review.ann_line_start,
        &app.code_review.ann_line_end,
    ) {
        Ok(range) => range,
        Err(msg) => {
            app.code_review.ann_error = Some(msg.to_string());
            return;
        }
    };
    let body = app.code_review.ann_body.trim().to_string();
    if body.is_empty() {
        app.code_review.ann_error = Some("Annotation note body cannot be empty.".to_string());
        return;
    }
    let severity = SEVERITY_OPTIONS
        .get(app.code_review.ann_severity_idx)
        .copied()
        .unwrap_or("medium")
        .to_string();
    let category = {
        let c = app.code_review.ann_category.trim();
        if c.is_empty() {
            "general".to_string()
        } else {
            c.to_string()
        }
    };
    let input = CodeReviewAnnotationInput {
        id: None,
        file_path,
        line_start,
        line_end,
        severity,
        category,
        body,
        linked_finding_id: None,
    };
    let store = host.store.clone();
    let ts = now_ms();
    app.code_review.ann_error = None;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                upsert_code_review_annotation(&store, &input, ts).map_err(|e| e.to_string())?;
                let list = list_code_review_annotations(&store, None, MAX_LEDGER_LIMIT)
                    .map_err(|e| e.to_string())?;
                let summary = code_review_summary(&store).map_err(|e| e.to_string())?;
                Ok::<_, String>((list, summary))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((list, summary)) => {
                app.code_review.annotations = list;
                app.code_review.coverage_summary = summary;
                app.code_review.ann_body.clear();
                app.code_review.ann_error = None;
                app.toast(Tone::Success, "Saved line-anchored annotation.");
            }
            Err(err) => {
                app.code_review.ann_error = Some(err.clone());
                app.toast(Tone::Danger, format!("Could not save annotation: {err}"));
            }
        },
    );
}

fn delete_annotation_action(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                delete_code_review_annotation(&store, &id).map_err(|e| e.to_string())?;
                let list = list_code_review_annotations(&store, None, MAX_LEDGER_LIMIT)
                    .map_err(|e| e.to_string())?;
                let summary = code_review_summary(&store).map_err(|e| e.to_string())?;
                Ok::<_, String>((list, summary))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((list, summary)) => {
                app.code_review.annotations = list;
                app.code_review.coverage_summary = summary;
                app.toast(Tone::Neutral, "Deleted code review annotation.");
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Delete failed: {err}"));
            }
        },
    );
}

fn extract_and_correlate_routes_action(app: &mut App) {
    let root = app.code_review.opened_repo_root.clone().or_else(|| {
        let trimmed = app.code_review.repo_path.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    });
    let Some(root) = root else {
        app.code_review.routes_error =
            Some("Open or enter a repository path first to extract routes.".to_string());
        return;
    };
    let store = app.host.as_ref().map(|h| h.store.clone());
    app.code_review.routes_busy = true;
    app.code_review.routes_error = None;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let repo = ConfinedRepo::open(&root).map_err(|e| e.to_string())?;
                let canonical_root = repo.root_path().to_path_buf();
                let routes = extract_repo_routes(&repo).map_err(|e| e.to_string())?;
                let (graph, traffic) = if let Some(store) = store {
                    let graph = store.load_asset_graph().unwrap_or_default();
                    let traffic = store
                        .list_traffic(MAX_TRAFFIC_CORRELATE)
                        .unwrap_or_default();
                    (graph, traffic)
                } else {
                    (penta_core::AssetGraph::default(), Vec::new())
                };
                let index = correlate_routes_with_blackbox(&routes, &graph, &traffic);
                Ok::<_, String>((canonical_root, routes, index))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.code_review.routes_busy = false;
            match res {
                Ok((root, routes, index)) => {
                    let route_count = routes.len();
                    let matched_count = index
                        .correlations
                        .iter()
                        .filter(|c| !c.matched_traffic.is_empty() || !c.matched_assets.is_empty())
                        .count();
                    app.code_review.opened_repo_root = Some(root);
                    app.code_review.routes = routes;
                    app.code_review.route_index = Some(index);
                    app.code_review.routes_error = None;
                    app.toast(
                        Tone::Success,
                        format!(
                            "Extracted {route_count} route(s); {matched_count} correlated with workspace traffic/assets."
                        ),
                    );
                }
                Err(err) => {
                    app.code_review.routes_error = Some(err.clone());
                    app.toast(Tone::Danger, format!("Route extraction failed: {err}"));
                }
            }
        },
    );
}

fn current_variant_input(st: &State) -> VariantFindingInput {
    let sink_kind = sink_kind_from_index(st.variant_sink_idx);
    let severity = SEVERITY_OPTIONS
        .get(st.variant_severity_idx)
        .copied()
        .unwrap_or("high")
        .to_string();
    let line = st.variant_line.trim().parse::<u32>().unwrap_or(1).max(1);
    VariantFindingInput {
        finding_id: st.variant_finding_id.trim().to_string(),
        title: st.variant_title.trim().to_string(),
        severity,
        vuln_class: sink_kind.default_cwe().to_string(),
        file_path: st.variant_file_path.trim().to_string(),
        line,
        sink_snippet: st.variant_snippet.clone(),
        language_hint: None,
        sink_kind: Some(sink_kind),
    }
}

fn generate_opengrep_rule_action(app: &mut App) {
    let input = current_variant_input(&app.code_review);
    match generate_opengrep_rule(&input) {
        Ok(rule) => {
            app.toast(
                Tone::Success,
                format!("Generated Opengrep rule '{}'.", rule.rule_id),
            );
            set_generated_rule(&mut app.code_review, rule);
            app.code_review.variant_error = None;
        }
        Err(err) => {
            app.code_review.variant_error = Some(err.to_string());
            app.toast(Tone::Danger, format!("Rule generation failed: {err}"));
        }
    }
}

/// Show `rule`; a sweep report made with a different rule no longer describes it.
fn set_generated_rule(st: &mut State, rule: OpengrepVariantRule) {
    if st.generated_rule.as_ref() != Some(&rule) {
        st.sweep_report = None;
    }
    st.generated_rule = Some(rule);
}

fn run_variant_sweep_action(app: &mut App) {
    // The sweep runs the rule the form describes now, not one generated before an edit.
    let input = current_variant_input(&app.code_review);
    let rule = match generate_opengrep_rule(&input) {
        Ok(built) => {
            set_generated_rule(&mut app.code_review, built.clone());
            built
        }
        Err(err) => {
            app.code_review.variant_error = Some(err.to_string());
            return;
        }
    };
    let root = app.code_review.opened_repo_root.clone().or_else(|| {
        let trimmed = app.code_review.repo_path.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    });
    let Some(root) = root else {
        app.code_review.variant_error =
            Some("Open or enter a repository path before running a variant sweep.".to_string());
        return;
    };
    app.code_review.variant_busy = true;
    app.code_review.variant_error = None;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let repo = ConfinedRepo::open(&root).map_err(|e| e.to_string())?;
                let report = sweep_repo_variants(&repo, &rule).map_err(|e| e.to_string())?;
                Ok::<_, String>(report)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.code_review.variant_busy = false;
            match res {
                Ok(report) => {
                    app.toast(
                        Tone::Success,
                        format!(
                            "Variant sweep finished: {} variant(s), {} origin across {} file(s).",
                            report.variant_matches, report.origin_matches, report.files_scanned
                        ),
                    );
                    app.code_review.sweep_report = Some(report);
                    app.code_review.variant_error = None;
                }
                Err(err) => {
                    app.code_review.variant_error = Some(err.clone());
                    app.toast(Tone::Danger, format!("Variant sweep failed: {err}"));
                }
            }
        },
    );
}

fn run_triage_queue_action(app: &mut App) {
    let raw = app.code_review.triage_input.clone();
    let explicit_source = match app.code_review.triage_source_idx {
        1 => Some(IntakeSource::HackerOne),
        2 => Some(IntakeSource::Bugcrowd),
        3 => Some(IntakeSource::Sarif),
        _ => None,
    };
    let now_secs = now_ms() / 1000;
    match parse_intake_json(explicit_source, &raw)
        .and_then(|findings| build_triage_queue(findings, now_secs, &SlaPolicy::default()))
    {
        Ok(queue) => {
            let count = queue.len();
            let kev_count = queue.iter().filter(|e| e.finding.in_kev).count();
            app.code_review.triage_queue = queue;
            app.code_review.triage_error = None;
            app.toast(
                Tone::Success,
                format!("Built triage queue: {count} item(s), {kev_count} CISA KEV."),
            );
        }
        Err(err) => {
            app.code_review.triage_error = Some(err.to_string());
            app.toast(Tone::Danger, format!("Triage intake error: {err}"));
        }
    }
}

fn run_threat_model_action(app: &mut App) {
    let raw = app.code_review.arch_input.trim().to_string();
    if raw.is_empty() {
        app.code_review.threat_error =
            Some("Paste a SystemArchitectureInput JSON document first.".to_string());
        return;
    }
    match serde_json::from_str::<SystemArchitectureInput>(&raw) {
        Ok(arch) => {
            match generate_threat_model(&arch) {
                Ok(report) => {
                    let s_count = report.stride_checklist.len();
                    let a_count = report.atlas_checklist.len();
                    app.code_review.threat_report = Some(report);
                    app.code_review.threat_error = None;
                    app.toast(
                    Tone::Success,
                    format!("Threat model generated: {s_count} STRIDE + {a_count} MITRE ATLAS checks."),
                );
                }
                Err(err) => {
                    app.code_review.threat_error = Some(err.to_string());
                    app.toast(
                        Tone::Danger,
                        format!("Architecture validation error: {err}"),
                    );
                }
            }
        }
        Err(err) => {
            app.code_review.threat_error = Some(format!("Invalid architecture JSON: {err}"));
            app.toast(Tone::Danger, format!("Invalid architecture JSON: {err}"));
        }
    }
}

// ---- Labels, Tones & UTF-8 Helpers --------------------------------------------------------

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}

/// "N shown", or "CAP of N shown" when a list draws only its first `cap` rows.
fn shown_caption(total: usize, cap: usize) -> String {
    if total > cap {
        format!("{cap} of {total} shown")
    } else {
        format!("{total} shown")
    }
}

/// A word the product stores in any case ("critical", "HIGH"), as a sentence-case label.
fn sentence_case(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first
            .to_uppercase()
            .chain(chars.flat_map(char::to_lowercase))
            .collect(),
        None => String::new(),
    }
}

/// The annotation form's line fields: a 1-based start, and an end that is the start when left
/// empty and never before it.
fn parse_line_range(start: &str, end: &str) -> Result<(u32, u32), &'static str> {
    const MSG: &str = "Enter valid 1-based line numbers (line_end >= line_start).";
    let line_start = start.trim().parse::<u32>().map_err(|_| MSG)?;
    let end = end.trim();
    let line_end = if end.is_empty() {
        line_start
    } else {
        end.parse::<u32>().map_err(|_| MSG)?
    };
    if line_start == 0 || line_end < line_start {
        return Err(MSG);
    }
    Ok((line_start, line_end))
}

/// One entry of a result list: its words on the inset; the caller puts a hairline under it.
fn result_row(t: &weft::Theme, key: String) -> El<App> {
    col()
        .key(key)
        .w_full()
        .pad_xy(Tokens::of(t).inset, space::SM)
        .gap(space::XS)
}

/// A block of controls or headings inside a scrolling region, on the inset.
fn inset_block(t: &weft::Theme) -> El<App> {
    let tk = Tokens::of(t);
    col().w_full().pad_xy(tk.inset, tk.block).gap(space::SM)
}

fn status_label(status: CodeReviewStatus) -> &'static str {
    match status {
        CodeReviewStatus::Unreviewed => "Unreviewed",
        CodeReviewStatus::InReview => "In review",
        CodeReviewStatus::Clean => "Clean",
        CodeReviewStatus::Flagged => "Flagged",
    }
}

fn status_tone(status: CodeReviewStatus) -> Tone {
    match status {
        CodeReviewStatus::Unreviewed => Tone::Neutral,
        CodeReviewStatus::InReview => Tone::Neutral,
        CodeReviewStatus::Clean => Tone::Success,
        CodeReviewStatus::Flagged => Tone::Danger,
    }
}

fn next_review_status(status: CodeReviewStatus) -> CodeReviewStatus {
    match status {
        CodeReviewStatus::Unreviewed => CodeReviewStatus::InReview,
        CodeReviewStatus::InReview => CodeReviewStatus::Clean,
        CodeReviewStatus::Clean => CodeReviewStatus::Flagged,
        CodeReviewStatus::Flagged => CodeReviewStatus::Unreviewed,
    }
}

fn hotspot_score_tone(score: u8) -> Tone {
    if score >= 85 {
        Tone::Danger
    } else if score >= 65 {
        Tone::Warning
    } else {
        Tone::Neutral
    }
}

fn hotspot_score_severity(score: u8) -> &'static str {
    if score >= 85 {
        "critical"
    } else if score >= 70 {
        "high"
    } else if score >= 50 {
        "medium"
    } else {
        "low"
    }
}

fn severity_to_index(sev: &str) -> usize {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "info" => 4,
        _ => 2,
    }
}

fn severity_tone(sev: &str) -> Tone {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => Tone::Danger,
        "medium" => Tone::Warning,
        "low" => Tone::Neutral,
        _ => Tone::Neutral,
    }
}

fn triage_severity_tone(sev: TriageSeverity) -> Tone {
    match sev {
        TriageSeverity::Critical | TriageSeverity::High => Tone::Danger,
        TriageSeverity::Medium => Tone::Warning,
        TriageSeverity::Low => Tone::Neutral,
        TriageSeverity::Info => Tone::Neutral,
    }
}

fn priority_tier_tone(tier: PriorityTier) -> Tone {
    match tier {
        PriorityTier::P0Critical => Tone::Danger,
        PriorityTier::P1High => Tone::Warning,
        PriorityTier::P2Medium => Tone::Neutral,
        PriorityTier::P3Low => Tone::Neutral,
    }
}

fn sla_status_tone(status: SlaStatus) -> Tone {
    match status {
        SlaStatus::OnTrack => Tone::Success,
        SlaStatus::DueSoon { .. } => Tone::Warning,
        SlaStatus::Breached { .. } => Tone::Danger,
        SlaStatus::Stale { .. } => Tone::Warning,
    }
}

fn threat_severity_tone(sev: ThreatSeverity) -> Tone {
    match sev {
        ThreatSeverity::Critical | ThreatSeverity::High => Tone::Danger,
        ThreatSeverity::Medium => Tone::Warning,
        ThreatSeverity::Low => Tone::Neutral,
    }
}

fn category_label(cat: HotspotCategory) -> &'static str {
    match cat {
        HotspotCategory::AuthRbac => "Auth/RBAC",
        HotspotCategory::RouteHandler => "Route",
        HotspotCategory::Crypto => "Crypto",
        HotspotCategory::SqlSink => "SQL Sink",
        HotspotCategory::ShellSink => "Shell Sink",
        HotspotCategory::Deserialization => "Deser",
        HotspotCategory::IaC => "IaC",
        HotspotCategory::Dependency => "Deps",
        HotspotCategory::SecretPattern => "Secret",
    }
}

const ALL_HOTSPOT_CATEGORIES: [HotspotCategory; 9] = [
    HotspotCategory::SqlSink,
    HotspotCategory::ShellSink,
    HotspotCategory::AuthRbac,
    HotspotCategory::Deserialization,
    HotspotCategory::SecretPattern,
    HotspotCategory::Crypto,
    HotspotCategory::RouteHandler,
    HotspotCategory::IaC,
    HotspotCategory::Dependency,
];

fn sink_kind_from_index(idx: usize) -> VariantSinkKind {
    match idx {
        0 => VariantSinkKind::SqlInjection,
        1 => VariantSinkKind::ShellCommandInjection,
        2 => VariantSinkKind::SsrfFetch,
        3 => VariantSinkKind::UnsafeDeserialization,
        4 => VariantSinkKind::MissingAuthMiddleware,
        _ => VariantSinkKind::CustomSnippet,
    }
}

fn file_change_label(kind: FileChangeKind) -> (&'static str, Tone) {
    match kind {
        FileChangeKind::Added => ("Added", Tone::Success),
        FileChangeKind::Modified => ("Modified", Tone::Neutral),
        FileChangeKind::Deleted => ("Deleted", Tone::Danger),
        FileChangeKind::Renamed => ("Renamed", Tone::Warning),
    }
}

fn infer_editor_language(path: &str) -> &'static str {
    let ext = path
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "rs" => "rust",
        "ts" | "tsx" => "typescript",
        "js" | "jsx" | "mjs" | "cjs" => "javascript",
        "py" => "python",
        "go" => "go",
        "json" => "json",
        "yaml" | "yml" => "yaml",
        "toml" => "toml",
        "md" => "markdown",
        "sql" => "sql",
        "sh" | "bash" | "zsh" => "bash",
        "html" | "xml" => "html",
        _ => "text",
    }
}

// ---- Main View ----------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections("code-review-tabs", TAB_LABELS, app.code_review.tab.index())
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.code_review.tab = CodeReviewTab::from_index(index);
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let pane_w = app.pane_width(cx, Pane::CodeReview);
    let size = app.pane_size(cx, Pane::CodeReview);
    let mut tb = ui::toolbar("code-review-toolbar", pane_w);

    match app.code_review.tab {
        CodeReviewTab::RepoDiff => {
            let sum = &app.code_review.coverage_summary;
            let cov_tag = ui::tag(
                cx,
                format!("{} tracked · {} clean", sum.total_files, sum.clean),
                if sum.flagged > 0 {
                    Tone::Warning
                } else {
                    Tone::Neutral
                },
            );
            let open_btn = ui::button(
                cx,
                "code-review-open-repo",
                if app.code_review.repo_busy {
                    "Opening…"
                } else {
                    "Open Repo"
                },
                Kind::Primary,
            )
            .icon(Builtin::Folder)
            .disabled(app.code_review.repo_busy)
            .on_press(|s: &mut App, _| open_repo_action(s))
            .build(cx);
            tb = tb
                .end(Item::new(cov_tag, 148.0).fold(
                    1,
                    MenuOption::new("Refresh coverage ledger").on_press(|s: &mut App, _| {
                        refresh_ledger(s);
                    }),
                ))
                .end(Item::new(open_btn, 124.0));
        }
        CodeReviewTab::Hotspots => {
            let scan_btn = ui::button(
                cx,
                "code-review-scan-hotspots",
                if app.code_review.hotspot_scanning {
                    "Scanning…"
                } else {
                    "Scan Repo Hotspots"
                },
                Kind::Primary,
            )
            .icon(Builtin::Search)
            .disabled(app.code_review.hotspot_scanning)
            .on_press(|s: &mut App, _| scan_repo_hotspots_action(s))
            .build(cx);
            let refresh_btn = ui::button(cx, "code-review-ledger-refresh", "Refresh", Kind::Quiet)
                .icon(Builtin::Refresh)
                .on_press(|s: &mut App, _| refresh_ledger(s))
                .build(cx);
            tb = tb
                .end(Item::new(refresh_btn, 96.0).fold(
                    1,
                    MenuOption::new("Refresh ledger").on_press(|s: &mut App, _| refresh_ledger(s)),
                ))
                .end(Item::new(scan_btn, 172.0));
        }
        CodeReviewTab::RoutesVariants => {
            let extract_btn = ui::button(
                cx,
                "code-review-extract-routes",
                if app.code_review.routes_busy {
                    "Extracting…"
                } else {
                    "Extract & Correlate"
                },
                Kind::Quiet,
            )
            .icon(Builtin::Refresh)
            .disabled(app.code_review.routes_busy)
            .on_press(|s: &mut App, _| extract_and_correlate_routes_action(s))
            .build(cx);
            let sweep_btn = ui::button(
                cx,
                "code-review-sweep-variants",
                if app.code_review.variant_busy {
                    "Sweeping…"
                } else {
                    "Sweep Variants"
                },
                Kind::Primary,
            )
            .icon(Builtin::Play)
            .disabled(app.code_review.variant_busy)
            .on_press(|s: &mut App, _| run_variant_sweep_action(s))
            .build(cx);
            tb = tb
                .end(
                    Item::new(extract_btn, 168.0).fold(
                        1,
                        MenuOption::new("Extract & Correlate Routes")
                            .on_press(|s: &mut App, _| extract_and_correlate_routes_action(s)),
                    ),
                )
                .end(Item::new(sweep_btn, 146.0));
        }
        CodeReviewTab::TriageThreat => {
            let primary = match app.code_review.w14_subtab {
                W14SubTab::Triage => {
                    let btn = ui::button(
                        cx,
                        "code-review-build-triage",
                        "Build Triage Queue",
                        Kind::Primary,
                    )
                    .icon(Builtin::Play)
                    .on_press(|s: &mut App, _| run_triage_queue_action(s))
                    .build(cx);
                    Item::new(btn, 164.0)
                }
                W14SubTab::ThreatModel => {
                    let btn = ui::button(
                        cx,
                        "code-review-generate-threat-model",
                        "Generate Model",
                        Kind::Primary,
                    )
                    .icon(Builtin::Shield)
                    .on_press(|s: &mut App, _| run_threat_model_action(s))
                    .build(cx);
                    Item::new(btn, 148.0)
                }
            };
            tb = tb.end(primary);
        }
    }

    let body = match app.code_review.tab {
        CodeReviewTab::RepoDiff => view_repo_diff(app, cx, size),
        CodeReviewTab::Hotspots => view_hotspots_annotations(app, cx, size),
        CodeReviewTab::RoutesVariants => view_routes_variants(app, cx, size),
        CodeReviewTab::TriageThreat => view_triage_threat(app, cx, size),
    };

    col()
        .key("code-review-root")
        .w_full()
        .h_full()
        .child(tb.build(app, cx))
        .child(ui::divider(t))
        .child(body)
}

// ---- Tab 1: Repo & Diff -------------------------------------------------------------------

fn view_repo_diff(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.code_review;

    let path_bar = row()
        .key("code-review-repo-bar")
        .w_full()
        .pad_xy(tk.inset, space::SM)
        .gap(space::SM)
        .align(Align::Center)
        .child(
            ui::labeled_field(
                cx,
                "Repo",
                ui::field(
                    cx,
                    "code-review-repo-path",
                    "Confined repository root path",
                    st.repo_path.clone(),
                )
                .on_change(|s: &mut App, _, v| {
                    s.code_review.repo_path = v;
                })
                .build(cx)
                .w(0.0)
                .min_w(0.0)
                .grow(1.0),
            )
            .w(0.0)
            .min_w(0.0)
            .grow(1.0),
        )
        .child(
            ui::field(
                cx,
                "code-review-file-filter",
                "Filter files",
                st.file_filter.clone(),
            )
            .leading_icon(Builtin::Search)
            .on_change(|s: &mut App, _, v| {
                s.code_review.file_filter = v;
            })
            .build(cx)
            .w(if size == Size::Compact { 140.0 } else { 200.0 }),
        );

    let summary = &st.coverage_summary;
    let coverage_strip = wrap_row()
        .key("code-review-coverage-strip")
        .pad_xy(tk.inset, space::XS)
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::tag(
            cx,
            format!("Files: {}", st.repo_files.len()),
            Tone::Neutral,
        ))
        .child(ui::tag(
            cx,
            format!("Unreviewed: {}", summary.unreviewed),
            Tone::Neutral,
        ))
        .child(ui::tag(
            cx,
            format!("In review: {}", summary.in_review),
            Tone::Neutral,
        ))
        .child(ui::tag(
            cx,
            format!("Clean: {}", summary.clean),
            Tone::Success,
        ))
        .child(ui::tag(
            cx,
            format!("Flagged: {}", summary.flagged),
            if summary.flagged > 0 {
                Tone::Danger
            } else {
                Tone::Neutral
            },
        ))
        .child(ui::tag(
            cx,
            format!("Annotations: {}", summary.total_annotations),
            Tone::Neutral,
        ));

    // Build status map from persisted SQLite coverage records
    let status_map: HashMap<&str, &CodeReviewFileRecord> = st
        .file_records
        .iter()
        .map(|rec| (rec.file_path.as_str(), rec))
        .collect();

    let filter_lower = st.file_filter.trim().to_ascii_lowercase();
    let display_paths: Vec<String> = if !st.repo_files.is_empty() {
        st.repo_files
            .iter()
            .filter(|p| filter_lower.is_empty() || p.to_ascii_lowercase().contains(&filter_lower))
            .cloned()
            .collect()
    } else {
        st.file_records
            .iter()
            .map(|r| r.file_path.clone())
            .filter(|p| filter_lower.is_empty() || p.to_ascii_lowercase().contains(&filter_lower))
            .collect()
    };

    let mut file_list = col()
        .key("code-review-files-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if let Some(err) = &st.repo_error {
        file_list =
            file_list.child(col().pad_xy(tk.inset, space::SM).child(
                Banner::callout("code-review-repo-error", Tone::Danger, err.clone()).build(cx),
            ));
    }

    if display_paths.is_empty() {
        file_list = file_list.child(ui::empty_state(
            cx,
            "code-review-files-empty",
            "No repository files loaded",
            Some("Enter a repository path above and click Open Repo to inspect files with cap-std confinement."),
            None,
        ));
    } else {
        for (idx, rel_path) in display_paths.iter().take(MAX_FILE_ROWS).enumerate() {
            let is_selected = st.selected_file.as_deref() == Some(rel_path.as_str());
            let record = status_map.get(rel_path.as_str()).copied();
            let status = record.map_or(CodeReviewStatus::Unreviewed, |r| r.status);
            let next_st = next_review_status(status);
            let path_for_select = rel_path.clone();
            let path_for_toggle = rel_path.clone();

            let mut item_row = row()
                .key(format!("code-review-file-row-{idx}"))
                .role(Role::Option)
                .label(rel_path.clone())
                .selected(is_selected)
                .focusable()
                .focus_ring(t.colors.focus_ring)
                .w_full()
                .pad_xy(tk.inset, space::XS)
                .gap(space::SM)
                .align(Align::Center)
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
                    select_repo_file(s, path_for_select.clone());
                })
                .child(
                    ui::text::data(t, rel_path.as_str())
                        .min_w(0.0)
                        .shrink(1.0)
                        .tooltip(rel_path.clone()),
                )
                .child(row().grow(1.0));

            if let Some(rec) = record
                && rec.hotspot_score > 0
            {
                item_row = item_row.child(ui::tag(
                    cx,
                    format!("{}", rec.hotspot_score),
                    hotspot_score_tone(rec.hotspot_score),
                ));
            }

            item_row = item_row
                .child(ui::tag(cx, status_label(status), status_tone(status)))
                .child(
                    ui::icon_button(
                        cx,
                        &format!("code-review-file-status-{idx}"),
                        &format!("Set status to {}", status_label(next_st)),
                        Builtin::Check,
                    )
                    .on_press(move |s: &mut App, _| {
                        cycle_file_coverage_status(s, path_for_toggle.clone(), next_st);
                    })
                    .build(cx),
                );

            file_list = file_list.child(item_row).child(ui::divider(t));
        }
    }

    let left_pane = col()
        .key("code-review-files-pane")
        .child(ui::section_header(
            cx,
            "code-review-files-head",
            "Confined Repository Files",
            [ui::text::caption(
                t,
                shown_caption(display_paths.len(), MAX_FILE_ROWS),
            )],
        ))
        .child(file_list);

    let right_view_toggle = ui::segmented(
        "code-review-repo-right-mode",
        "Inspector view",
        ["File Viewer", "Unified Diff"],
    )
    .selected(Some(match st.repo_right_view {
        RepoRightView::FileViewer => 0,
        RepoRightView::UnifiedDiff => 1,
    }))
    .on_select(|s, _, idx| {
        s.code_review.repo_right_view = if idx == 1 {
            RepoRightView::UnifiedDiff
        } else {
            RepoRightView::FileViewer
        };
        s.code_review.repo_right_open = false;
    })
    .fold(size, st.repo_right_open, |s, open| {
        s.code_review.repo_right_open = open;
    })
    .build(cx);

    let right_pane = match st.repo_right_view {
        RepoRightView::FileViewer => {
            let title = st.selected_file.as_deref().unwrap_or("File Content Viewer");
            let header =
                ui::section_header(cx, "code-review-viewer-head", title, [right_view_toggle]);
            let body = if let Some(err) = &st.selected_file_error {
                col()
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .pad_xy(tk.inset, tk.block)
                    .child(
                        Banner::callout("code-review-file-err", Tone::Danger, err.clone())
                            .build(cx),
                    )
            } else if let Some(content) = &st.selected_file_content {
                let lang = st
                    .selected_file
                    .as_deref()
                    .map_or("text", infer_editor_language);
                let editor = CodeEditor::new(
                    "code-review-file-editor",
                    "Selected source file content",
                    ui::text::sanitize_display(content.clone()),
                )
                .language(lang)
                .read_only(true)
                .min_height(260.0);
                ui::code_editor(cx, "code-review-file-code", editor)
            } else {
                ui::empty_state(
                    cx,
                    "code-review-viewer-empty",
                    "Select a file to inspect",
                    Some(
                        "Open a repository and pick any non-symlink UTF-8 file to view its source safely, or switch to Unified Diff.",
                    ),
                    Some(
                        ui::button(
                            cx,
                            "code-review-open-diff-tab",
                            "Inspect Unified Diff",
                            Kind::Quiet,
                        )
                        .icon(Builtin::GitFork)
                        .on_press(|s: &mut App, _| {
                            s.code_review.repo_right_view = RepoRightView::UnifiedDiff;
                        })
                        .build(cx),
                    ),
                )
            };
            col()
                .key("code-review-viewer-pane")
                .child(header)
                .child(body)
        }
        RepoRightView::UnifiedDiff => view_unified_diff_panel(app, cx, size, right_view_toggle),
    };

    let split = if size == Size::Compact {
        col()
            .key("code-review-repo-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.w_full().h(220.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_pane.w_full().grow(1.0).h(0.0))
    } else {
        let left_w = if size == Size::Wide { 380.0 } else { 300.0 };
        row()
            .key("code-review-repo-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.w(left_w).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_pane.grow(1.0).w(0.0).h_full())
    };

    col()
        .key("code-review-repo-diff-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(path_bar)
        .child(coverage_strip)
        .child(ui::divider(t))
        .child(split)
}

fn view_unified_diff_panel(app: &App, cx: &Cx, _size: Size, right_view_toggle: El<App>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.code_review;

    let header = ui::section_header(
        cx,
        "code-review-diff-head",
        "Unified Diff Parser & Ranker",
        [right_view_toggle],
    );

    let controls_row = wrap_row()
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::labeled_field(
            cx,
            "Base",
            ui::field(
                cx,
                "code-review-diff-base",
                "Base git ref",
                st.diff_base_ref.clone(),
            )
            .on_change(|s: &mut App, _, v| s.code_review.diff_base_ref = v)
            .build(cx)
            .w(104.0),
        ))
        .child(ui::labeled_field(
            cx,
            "Head",
            ui::field(
                cx,
                "code-review-diff-head-ref",
                "Head git ref",
                st.diff_head_ref.clone(),
            )
            .on_change(|s: &mut App, _, v| s.code_review.diff_head_ref = v)
            .build(cx)
            .w(104.0),
        ))
        .child(
            ui::button(cx, "code-review-git-diff", "Run Git Diff", Kind::Quiet)
                .icon(Builtin::GitFork)
                .on_press(|s: &mut App, _| run_git_diff_action(s))
                .build(cx),
        )
        .child(
            ui::button(cx, "code-review-diff-sample", "Load Sample", Kind::Quiet)
                .on_press(|s: &mut App, _| {
                    s.code_review.diff_input = SAMPLE_UNIFIED_DIFF.to_string();
                    parse_diff_action(s);
                })
                .build(cx),
        )
        .child(
            ui::button(cx, "code-review-diff-parse", "Parse Diff", Kind::Quiet)
                .icon(Builtin::Play)
                .on_press(|s: &mut App, _| parse_diff_action(s))
                .build(cx),
        );

    let mut form = inset_block(t).gap(tk.block).child(controls_row).child(
        Textarea::new(
            "code-review-diff-input",
            "Paste unified diff text",
            st.diff_input.clone(),
        )
        .min_height(120.0)
        .on_change(|s: &mut App, _, v| {
            s.code_review.diff_input = v;
        })
        .build(cx),
    );

    if let Some(err) = &st.diff_error {
        form = form
            .child(Banner::callout("code-review-diff-error", Tone::Danger, err.clone()).build(cx));
    }

    let mut scroll = col()
        .key("code-review-diff-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .child(form);

    if let Some(diff) = &st.parsed_diff {
        let mut results = col()
            .key("code-review-diff-results")
            .w_full()
            .child(ui::divider(t))
            .child(
                wrap_row()
                    .w_full()
                    .pad_xy(tk.inset, space::SM)
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::text::body_strong(t, "Parsed Diff Summary"))
                    .child(ui::tag(
                        cx,
                        format!("{} file(s)", diff.files.len()),
                        Tone::Neutral,
                    ))
                    .child(ui::tag(
                        cx,
                        format!("+{}", diff.total_additions),
                        Tone::Success,
                    ))
                    .child(ui::tag(
                        cx,
                        format!("-{}", diff.total_deletions),
                        Tone::Danger,
                    )),
            )
            .child(ui::divider(t));

        for (f_idx, file) in diff.files.iter().enumerate() {
            let (chg_label, chg_tone) = file_change_label(file.change_kind);
            let score_opt = st.diff_hotspots.iter().find(|h| h.file_path == file.path);
            let mut card = result_row(t, format!("code-review-diff-file-{f_idx}")).child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(
                        ui::text::data(t, file.path.as_str())
                            .min_w(0.0)
                            .shrink(1.0)
                            .tooltip(file.path.clone()),
                    )
                    .child(ui::tag(cx, chg_label, chg_tone))
                    .child(ui::tag(
                        cx,
                        format!("+{} / -{}", file.additions, file.deletions),
                        Tone::Neutral,
                    ))
                    .children(score_opt.filter(|s| s.score > 0).map(|s| {
                        ui::tag(
                            cx,
                            format!("Hotspot {}", s.score),
                            hotspot_score_tone(s.score),
                        )
                    })),
            );

            for hunk in file.hunks.iter().take(4) {
                card = card.child(
                    ui::text::data_muted(t, hunk.header.as_str())
                        .min_w(0.0)
                        .tooltip(hunk.header.clone()),
                );
                for line in hunk.lines.iter().take(12) {
                    let prefix = match line.kind {
                        DiffLineKind::Added => "+",
                        DiffLineKind::Removed => "-",
                        DiffLineKind::Context => " ",
                    };
                    let ln = line
                        .new_line
                        .or(line.old_line)
                        .map(|n| format!("{n:>4}"))
                        .unwrap_or_else(|| "    ".to_string());
                    let display = format!("{ln} {prefix} {}", truncate_chars(&line.content, 120));
                    card = card.child(
                        ui::text::data(t, display.as_str())
                            .min_w(0.0)
                            .tooltip(line.content.clone()),
                    );
                }
            }

            results = results.child(card).child(ui::divider(t));
        }

        scroll = scroll.child(results);
    }

    col()
        .key("code-review-diff-pane")
        .child(header)
        .child(scroll)
}

// ---- Tab 2: Hotspots & Annotations --------------------------------------------------------

fn view_hotspots_annotations(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.code_review;

    // Category filter bar
    let mut filter_bar = wrap_row()
        .key("code-review-hotspot-filters")
        .pad_xy(tk.inset, space::SM)
        .gap(space::SM)
        .align(Align::Center)
        .child(
            ui::chip_toggle(
                cx,
                "code-review-hs-filter-all",
                "All Categories",
                st.hotspot_category_filter.is_none(),
            )
            .on_change(|s: &mut App, _, _| {
                s.code_review.hotspot_category_filter = None;
            })
            .build(cx),
        );

    for cat in ALL_HOTSPOT_CATEGORIES {
        let active = st.hotspot_category_filter == Some(cat);
        filter_bar = filter_bar.child(
            ui::chip_toggle(
                cx,
                &format!("code-review-hs-filter-{}", cat.as_str()),
                category_label(cat),
                active,
            )
            .on_change(move |s: &mut App, _, _| {
                s.code_review.hotspot_category_filter = Some(cat);
            })
            .build(cx),
        );
    }

    // Use repo scan hotspots if available, else diff hotspots as immediate preview
    let active_scores: &[HotspotScore] = if !st.hotspot_scores.is_empty() {
        &st.hotspot_scores
    } else {
        &st.diff_hotspots
    };
    let source_label = if !st.hotspot_scores.is_empty() {
        "Repository scan"
    } else {
        "Parsed diff preview"
    };

    let mut hs_items = Vec::new();
    for file_score in active_scores {
        for hs in &file_score.hotspots {
            if st.hotspot_category_filter.is_none_or(|f| hs.category == f) {
                hs_items.push(hs);
            }
        }
    }

    let mut hs_list = col()
        .key("code-review-hotspots-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if hs_items.is_empty() {
        hs_list = hs_list.child(ui::empty_state(
            cx,
            "code-review-hotspots-empty",
            "No security hotspots matching filter",
            Some("Click Scan Repo Hotspots in the toolbar to scan all confined repository files deterministically."),
            None,
        ));
    } else {
        for (idx, hs) in hs_items.iter().take(MAX_HOTSPOT_ROWS).enumerate() {
            let sev = hotspot_score_severity(hs.score);
            let loc = format!("{}:{}", hs.file_path, hs.line);
            let fp_ann = hs.file_path.clone();
            let line_ann = hs.line;
            let cat_ann = hs.category.as_str().to_string();
            let body_ann = format!("{} — {}", hs.rationale, truncate_chars(&hs.snippet, 120));
            let sev_idx_ann = severity_to_index(sev);

            let card = result_row(t, format!("code-review-hotspot-{idx}"))
                .child(
                    row()
                        .w_full()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(ui::tag(
                            cx,
                            format!("{} ({})", sentence_case(sev), hs.score),
                            hotspot_score_tone(hs.score),
                        ))
                        .child(ui::tag(cx, category_label(hs.category), Tone::Neutral))
                        .child(
                            ui::text::data(t, loc.as_str())
                                .min_w(0.0)
                                .shrink(1.0)
                                .tooltip(loc),
                        )
                        .child(row().grow(1.0))
                        .child(
                            ui::button(
                                cx,
                                &format!("code-review-hs-annotate-{idx}"),
                                "Annotate",
                                Kind::Ghost,
                            )
                            .icon(Builtin::Plus)
                            .on_press(move |s: &mut App, _| {
                                s.code_review.ann_file_path = fp_ann.clone();
                                s.code_review.ann_line_start = line_ann.to_string();
                                s.code_review.ann_line_end = line_ann.to_string();
                                s.code_review.ann_severity_idx = sev_idx_ann;
                                s.code_review.ann_category = cat_ann.clone();
                                s.code_review.ann_body = body_ann.clone();
                            })
                            .build(cx),
                        ),
                )
                .child(ui::text::body(t, hs.rationale.as_str()).align_self(Align::Start))
                .child(
                    ui::text::data_muted(t, hs.snippet.as_str())
                        .min_w(0.0)
                        .align_self(Align::Start)
                        .tooltip(hs.snippet.clone()),
                );
            hs_list = hs_list.child(card).child(ui::divider(t));
        }
    }

    let left_pane = col()
        .key("code-review-hotspots-left")
        .child(ui::section_header(
            cx,
            "code-review-hotspots-head",
            "Security Hotspots",
            [ui::tag(
                cx,
                format!(
                    "{} · {}",
                    shown_caption(hs_items.len(), MAX_HOTSPOT_ROWS),
                    source_label
                ),
                Tone::Neutral,
            )],
        ))
        .child(hs_list);

    // Right pane: Annotation create form + persisted annotations list
    let form = col()
        .key("code-review-ann-form")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(
            ui::labeled_field(
                cx,
                "File",
                ui::field(
                    cx,
                    "code-review-ann-file",
                    "Repository-relative file path",
                    st.ann_file_path.clone(),
                )
                .on_change(|s: &mut App, _, v| s.code_review.ann_file_path = v)
                .build(cx)
                .w(0.0)
                .min_w(0.0)
                .grow(1.0),
            )
            .w_full(),
        )
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(ui::labeled_field(
                    cx,
                    "L1",
                    ui::field(
                        cx,
                        "code-review-ann-start",
                        "Start line",
                        st.ann_line_start.clone(),
                    )
                    .on_change(|s: &mut App, _, v| s.code_review.ann_line_start = v)
                    .build(cx)
                    .w(72.0),
                ))
                .child(ui::labeled_field(
                    cx,
                    "L2",
                    ui::field(
                        cx,
                        "code-review-ann-end",
                        "End line",
                        st.ann_line_end.clone(),
                    )
                    .on_change(|s: &mut App, _, v| s.code_review.ann_line_end = v)
                    .build(cx)
                    .w(72.0),
                ))
                .child(
                    ui::select("code-review-ann-severity", "Severity")
                        .options(SEVERITY_OPTIONS)
                        .selected(Some(st.ann_severity_idx))
                        .open(st.ann_severity_open)
                        .on_open(|s, open| s.code_review.ann_severity_open = open)
                        .on_choose(|s, idx| s.code_review.ann_severity_idx = idx)
                        .build(cx),
                )
                .child(ui::labeled_field(
                    cx,
                    "Cat",
                    ui::field(
                        cx,
                        "code-review-ann-category",
                        "Category",
                        st.ann_category.clone(),
                    )
                    .on_change(|s: &mut App, _, v| s.code_review.ann_category = v)
                    .build(cx)
                    .w(112.0),
                )),
        )
        .child(
            Textarea::new(
                "code-review-ann-body",
                "Line-anchored security review note…",
                st.ann_body.clone(),
            )
            .min_height(72.0)
            .on_change(|s: &mut App, _, v| s.code_review.ann_body = v)
            .build(cx),
        )
        .children(st.ann_error.as_ref().map(|err| {
            Banner::callout("code-review-ann-error", Tone::Danger, err.clone()).build(cx)
        }))
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(el().grow(1.0))
                .child(
                    ui::button(cx, "code-review-ann-save", "Save Annotation", Kind::Quiet)
                        .icon(Builtin::Plus)
                        .on_press(|s: &mut App, _| create_annotation_action(s))
                        .build(cx),
                ),
        );

    let mut ann_list = col()
        .key("code-review-ann-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if st.annotations.is_empty() {
        ann_list = ann_list.child(ui::empty_state(
            cx,
            "code-review-ann-empty",
            "No annotations saved yet",
            Some("Create a line-anchored review note above or click Annotate on any hotspot."),
            None,
        ));
    } else {
        for (idx, ann) in st.annotations.iter().enumerate() {
            let loc = format!("{}:{}-{}", ann.file_path, ann.line_start, ann.line_end);
            let del_id = ann.id.clone();
            let ann_clone = ann.clone();

            let card = result_row(t, format!("code-review-ann-item-{idx}"))
                .child(
                    row()
                        .w_full()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(ui::tag(
                            cx,
                            sentence_case(&ann.severity),
                            severity_tone(&ann.severity),
                        ))
                        .child(ui::tag(cx, ann.category.clone(), Tone::Neutral))
                        .child(
                            ui::text::data(t, loc.as_str())
                                .min_w(0.0)
                                .grow(1.0)
                                .tooltip(loc),
                        )
                        .child(
                            ui::button(
                                cx,
                                &format!("code-review-ann-to-variant-{idx}"),
                                "Variant Rule",
                                Kind::Ghost,
                            )
                            .icon(Builtin::Shield)
                            .on_press(move |s: &mut App, _| {
                                let vf = VariantFindingInput::from_code_review_annotation(
                                    &ann_clone,
                                    ann_clone.body.clone(),
                                );
                                s.code_review.variant_finding_id = vf.finding_id;
                                s.code_review.variant_title = vf.title;
                                s.code_review.variant_file_path = vf.file_path;
                                s.code_review.variant_line = vf.line.to_string();
                                s.code_review.variant_severity_idx =
                                    severity_to_index(&vf.severity);
                                s.code_review.variant_snippet = vf.sink_snippet;
                                s.code_review.tab = CodeReviewTab::RoutesVariants;
                                generate_opengrep_rule_action(s);
                            })
                            .build(cx),
                        )
                        .child(
                            ui::icon_button(
                                cx,
                                &format!("code-review-ann-delete-{idx}"),
                                "Delete annotation",
                                Builtin::Trash,
                            )
                            .on_press(move |s: &mut App, _| {
                                delete_annotation_action(s, del_id.clone());
                            })
                            .build(cx),
                        ),
                )
                .child(ui::text::body(t, ann.body.as_str()));
            ann_list = ann_list.child(card).child(ui::divider(t));
        }
    }

    let right_pane = col()
        .key("code-review-ann-pane")
        .child(ui::section_header(
            cx,
            "code-review-ann-head",
            "Line-Anchored Annotations",
            [ui::text::caption(
                t,
                format!("{} saved", st.annotations.len()),
            )],
        ))
        .child(form.shrink(0.0))
        .child(ui::divider(t))
        .child(ann_list);

    let split = if size == Size::Compact {
        col()
            .key("code-review-hotspots-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.w_full().h(260.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_pane.w_full().grow(1.0).h(0.0))
    } else {
        row()
            .key("code-review-hotspots-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.grow(1.0).w(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_pane.grow(1.0).w(0.0).h_full())
    };

    col()
        .key("code-review-hotspots-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(filter_bar)
        .child(ui::divider(t))
        .child(split)
}

// ---- Tab 3: Routes & Variants (W13) -------------------------------------------------------

fn view_routes_variants(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.code_review;

    // Left pane: Extracted Routes & Black-Box Traffic Correlation
    let mut routes_scroll = col()
        .key("code-review-routes-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if let Some(err) = &st.routes_error {
        routes_scroll = routes_scroll.child(inset_block(t).child(
            Banner::callout("code-review-routes-error", Tone::Danger, err.clone()).build(cx),
        ));
    }

    if let Some(index) = &st.route_index {
        if index.correlations.is_empty() {
            routes_scroll = routes_scroll.child(ui::empty_state(
                cx,
                "code-review-routes-none",
                "No HTTP routes extracted",
                Some("Supported frameworks: Express, Fastify, Next.js, Axum, Actix, Rocket, FastAPI, Flask, Django, Go net/http/Gin/Chi, Spring."),
                None,
            ));
        } else {
            for (idx, corr) in index.correlations.iter().take(MAX_ROUTE_ROWS).enumerate() {
                let r = &corr.route;
                let loc = format!("{}:{}", r.file_path, r.line);
                let mut card = result_row(t, format!("code-review-route-{idx}"))
                    .child(
                        row()
                            .w_full()
                            .gap(space::SM)
                            .align(Align::Center)
                            .child(ui::text::method(t, r.method.as_str()))
                            .child(
                                ui::text::data(t, r.normalized_path.as_str())
                                    .min_w(0.0)
                                    .grow(1.0)
                                    .tooltip(r.normalized_path.clone()),
                            )
                            .child(ui::tag(cx, r.framework.as_str(), Tone::Neutral))
                            .child(ui::tag(
                                cx,
                                format!("{} traffic", corr.matched_traffic.len()),
                                if corr.matched_traffic.is_empty() {
                                    Tone::Neutral
                                } else {
                                    Tone::Success
                                },
                            ))
                            .child(ui::tag(
                                cx,
                                format!("{} assets", corr.matched_assets.len()),
                                if corr.matched_assets.is_empty() {
                                    Tone::Neutral
                                } else {
                                    Tone::Success
                                },
                            )),
                    )
                    .child(
                        ui::text::data_muted(t, loc.as_str())
                            .min_w(0.0)
                            .tooltip(loc),
                    );

                for tm in corr.matched_traffic.iter().take(3) {
                    let hit_line = format!(
                        "#{} {} {}{} ({} · {}% conf)",
                        tm.traffic_id,
                        tm.method,
                        tm.host,
                        tm.raw_path,
                        tm.status_code,
                        tm.confidence
                    );
                    card = card.child(
                        ui::text::caption(t, hit_line.as_str())
                            .min_w(0.0)
                            .tooltip(hit_line),
                    );
                }

                routes_scroll = routes_scroll.child(card).child(ui::divider(t));
            }
        }
    } else {
        routes_scroll = routes_scroll.child(ui::empty_state(
            cx,
            "code-review-routes-empty",
            "Extract white-box routes",
            Some("Click Extract & Correlate to discover source routes and jump to matching workspace HTTP traffic and AssetGraph endpoints."),
            Some(
                ui::button(
                    cx,
                    "code-review-routes-extract-inline",
                    "Extract & Correlate",
                    Kind::Quiet,
                )
                .icon(Builtin::Refresh)
                .on_press(|s: &mut App, _| extract_and_correlate_routes_action(s))
                .build(cx),
            ),
        ));
    }

    let left_pane = col()
        .key("code-review-routes-pane")
        .child(ui::section_header(
            cx,
            "code-review-routes-head",
            "White-Box Routes & Traffic Jump (W13)",
            [ui::text::caption(
                t,
                if st.routes.len() > MAX_ROUTE_ROWS {
                    format!("{MAX_ROUTE_ROWS} of {} routes", st.routes.len())
                } else {
                    format!("{} routes", st.routes.len())
                },
            )],
        ))
        .child(routes_scroll);

    // Right pane: 1-Click Opengrep YAML Rule Generator & Local Confined Variant Sweep
    let mut variant_form = inset_block(t)
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(ui::labeled_field(
                    cx,
                    "ID",
                    ui::field(
                        cx,
                        "code-review-variant-id",
                        "Finding ID",
                        st.variant_finding_id.clone(),
                    )
                    .on_change(|s: &mut App, _, v| s.code_review.variant_finding_id = v)
                    .build(cx)
                    .w(120.0),
                ))
                .child(
                    ui::select("code-review-variant-sink", "Sink family")
                        .options(SINK_KIND_OPTIONS)
                        .selected(Some(st.variant_sink_idx))
                        .open(st.variant_sink_open)
                        .on_open(|s, open| s.code_review.variant_sink_open = open)
                        .on_choose(|s, idx| s.code_review.variant_sink_idx = idx)
                        .build(cx),
                )
                .child(
                    ui::select("code-review-variant-sev", "Severity")
                        .options(SEVERITY_OPTIONS)
                        .selected(Some(st.variant_severity_idx))
                        .open(st.variant_severity_open)
                        .on_open(|s, open| s.code_review.variant_severity_open = open)
                        .on_choose(|s, idx| s.code_review.variant_severity_idx = idx)
                        .build(cx),
                ),
        )
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(ui::labeled_field(
                    cx,
                    "Title",
                    ui::field(
                        cx,
                        "code-review-variant-title",
                        "Finding title",
                        st.variant_title.clone(),
                    )
                    .on_change(|s: &mut App, _, v| s.code_review.variant_title = v)
                    .build(cx)
                    .w(200.0),
                ))
                .child(ui::labeled_field(
                    cx,
                    "File",
                    ui::field(
                        cx,
                        "code-review-variant-file",
                        "Origin file path",
                        st.variant_file_path.clone(),
                    )
                    .on_change(|s: &mut App, _, v| s.code_review.variant_file_path = v)
                    .build(cx)
                    .w(156.0),
                ))
                .child(ui::labeled_field(
                    cx,
                    "Line",
                    ui::field(
                        cx,
                        "code-review-variant-line",
                        "Origin line",
                        st.variant_line.clone(),
                    )
                    .on_change(|s: &mut App, _, v| s.code_review.variant_line = v)
                    .build(cx)
                    .w(72.0),
                )),
        )
        .child(
            ui::labeled_field(
                cx,
                "Sink",
                ui::field(
                    cx,
                    "code-review-variant-snippet",
                    "Sink code snippet",
                    st.variant_snippet.clone(),
                )
                .on_change(|s: &mut App, _, v| s.code_review.variant_snippet = v)
                .build(cx)
                .w(0.0)
                .min_w(0.0)
                .grow(1.0),
            )
            .w_full(),
        )
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::button(
                        cx,
                        "code-review-variant-generate",
                        "Generate Opengrep YAML",
                        Kind::Quiet,
                    )
                    .icon(Builtin::CodeXml)
                    .on_press(|s: &mut App, _| generate_opengrep_rule_action(s))
                    .build(cx),
                )
                .children(st.generated_rule.as_ref().map(|rule| {
                    let yaml_copy = rule.yaml.clone();
                    ui::button(
                        cx,
                        "code-review-variant-copy-yaml",
                        "Copy YAML",
                        Kind::Quiet,
                    )
                    .icon(Builtin::Copy)
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(yaml_copy.clone());
                        s.toast(Tone::Success, "Copied Opengrep YAML rule.");
                    })
                    .build(cx)
                })),
        );

    if let Some(err) = &st.variant_error {
        variant_form = variant_form.child(
            Banner::callout("code-review-variant-error", Tone::Danger, err.clone()).build(cx),
        );
    }

    let mut variant_scroll = col()
        .key("code-review-variant-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .child(variant_form);

    if let Some(rule) = &st.generated_rule {
        let editor = CodeEditor::new(
            "code-review-variant-yaml-view",
            "Generated Opengrep YAML Rule",
            rule.yaml.clone(),
        )
        .language("yaml")
        .read_only(true)
        .min_height(160.0);
        variant_scroll = variant_scroll
            .child(ui::divider(t))
            .child(
                row()
                    .w_full()
                    .pad_xy(tk.inset, space::SM)
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(
                        ui::text::data(t, rule.rule_id.as_str())
                            .min_w(0.0)
                            .shrink(1.0)
                            .tooltip(rule.rule_id.clone()),
                    )
                    .child(ui::tag(cx, rule.sink_kind.as_str(), Tone::Neutral))
                    .child(ui::tag(cx, rule.languages.join(", "), Tone::Neutral)),
            )
            .child(ui::divider(t))
            .child(col().w_full().h(200.0).shrink(0.0).child(ui::code_editor(
                cx,
                "code-review-variant-yaml",
                editor,
            )));
    }

    if let Some(report) = &st.sweep_report {
        let mut sweep_col = col()
            .key("code-review-sweep-results")
            .w_full()
            .child(ui::divider(t))
            .child(
                wrap_row()
                    .w_full()
                    .pad_xy(tk.inset, space::SM)
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::text::body_strong(t, "Confined Variant Sweep Results"))
                    .child(ui::tag(
                        cx,
                        format!("{} variants", report.variant_matches),
                        if report.variant_matches > 0 {
                            Tone::Danger
                        } else {
                            Tone::Success
                        },
                    ))
                    .child(ui::tag(
                        cx,
                        format!("{} origin", report.origin_matches),
                        Tone::Neutral,
                    ))
                    .child(ui::tag(
                        cx,
                        format!("{} scanned", report.files_scanned),
                        Tone::Neutral,
                    )),
            )
            .child(ui::divider(t));

        if report.matches.is_empty() {
            sweep_col = sweep_col.child(
                result_row(t, "code-review-sweep-clean".to_string()).child(
                    ui::text::body(
                        t,
                        "No matching variant sinks found in the scanned repository files.",
                    )
                    .color(t.colors.text_muted),
                ),
            );
        } else {
            for (idx, m) in report.matches.iter().take(100).enumerate() {
                let loc = format!("{}:{}", m.file_path, m.line);
                sweep_col = sweep_col
                    .child(
                        result_row(t, format!("code-review-sweep-match-{idx}"))
                            .child(
                                row()
                                    .w_full()
                                    .gap(space::SM)
                                    .align(Align::Center)
                                    .child(ui::tag(
                                        cx,
                                        if m.is_origin { "Origin" } else { "Variant" },
                                        if m.is_origin {
                                            Tone::Neutral
                                        } else {
                                            Tone::Danger
                                        },
                                    ))
                                    .child(
                                        ui::text::data(t, loc.as_str())
                                            .min_w(0.0)
                                            .grow(1.0)
                                            .tooltip(loc),
                                    )
                                    .child(ui::tag(cx, m.matched_pattern.clone(), Tone::Neutral)),
                            )
                            .child(
                                ui::text::data_muted(t, m.snippet.as_str())
                                    .min_w(0.0)
                                    .align_self(Align::Start)
                                    .tooltip(m.snippet.clone()),
                            ),
                    )
                    .child(ui::divider(t));
            }
        }
        variant_scroll = variant_scroll.child(sweep_col);
    }

    let right_pane = col()
        .key("code-review-variant-pane")
        .child(ui::section_header(
            cx,
            "code-review-variant-head",
            "Opengrep YAML & Variant Sweep",
            [ui::text::caption(t, "Zero-regex confined sweep")],
        ))
        .child(variant_scroll);

    let split = if size == Size::Compact {
        col()
            .key("code-review-w13-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.w_full().h(240.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_pane.w_full().grow(1.0).h(0.0))
    } else {
        row()
            .key("code-review-w13-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_pane.grow(1.0).w(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_pane.grow(1.0).w(0.0).h_full())
    };

    col()
        .key("code-review-routes-variants-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(split)
}

// ---- Tab 4: Triage & Threat Model (W14) ---------------------------------------------------

fn view_triage_threat(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.code_review;

    let subtab = ui::segmented(
        "code-review-w14-subtab",
        "W14 Mode",
        ["Vuln & Bounty Triage (KEV/EPSS)", "STRIDE & MITRE ATLAS"],
    )
    .selected(Some(match st.w14_subtab {
        W14SubTab::Triage => 0,
        W14SubTab::ThreatModel => 1,
    }))
    .on_select(|s, _, idx| {
        s.code_review.w14_subtab = if idx == 1 {
            W14SubTab::ThreatModel
        } else {
            W14SubTab::Triage
        };
        s.code_review.w14_subtab_open = false;
    })
    .fold(size, st.w14_subtab_open, |s, open| {
        s.code_review.w14_subtab_open = open;
    })
    .build(cx);

    let subheader = row()
        .key("code-review-w14-bar")
        .w_full()
        .pad_xy(tk.inset, space::SM)
        .gap(space::SM)
        .align(Align::Center)
        .child(subtab)
        .child(el().grow(1.0))
        .child(ui::tag(cx, "W14 · Zero-token deterministic", Tone::Neutral));

    let inner = match st.w14_subtab {
        W14SubTab::Triage => view_w14_triage(app, cx, size),
        W14SubTab::ThreatModel => view_w14_threat_model(app, cx, size),
    };

    col()
        .key("code-review-triage-threat-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(subheader)
        .child(ui::divider(t))
        .child(inner)
}

fn view_w14_triage(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.code_review;

    let input_col = col()
        .key("code-review-triage-input-pane")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::select("code-review-triage-source", "Intake format")
                        .options(TRIAGE_SOURCE_OPTIONS)
                        .selected(Some(st.triage_source_idx))
                        .open(st.triage_source_open)
                        .on_open(|s, open| s.code_review.triage_source_open = open)
                        .on_choose(|s, idx| s.code_review.triage_source_idx = idx)
                        .build(cx),
                )
                .child(
                    ui::button(cx, "code-review-triage-sample-h1", "Sample H1", Kind::Quiet)
                        .on_press(|s: &mut App, _| {
                            s.code_review.triage_source_idx = 0;
                            s.code_review.triage_input = SAMPLE_HACKERONE_JSON.to_string();
                            run_triage_queue_action(s);
                        })
                        .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        "code-review-triage-sample-bc",
                        "Sample Bugcrowd",
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| {
                        s.code_review.triage_source_idx = 0;
                        s.code_review.triage_input = SAMPLE_BUGCROWD_JSON.to_string();
                        run_triage_queue_action(s);
                    })
                    .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        "code-review-triage-sample-sarif",
                        "Sample SARIF",
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| {
                        s.code_review.triage_source_idx = 0;
                        s.code_review.triage_input = SAMPLE_SARIF_JSON.to_string();
                        run_triage_queue_action(s);
                    })
                    .build(cx),
                ),
        )
        .child(
            Textarea::new(
                "code-review-triage-json",
                "Paste HackerOne, Bugcrowd, or SARIF 2.1.0 JSON…",
                st.triage_input.clone(),
            )
            .min_height(180.0)
            .on_change(|s: &mut App, _, v| {
                s.code_review.triage_input = v;
            })
            .build(cx),
        )
        .children(st.triage_error.as_ref().map(|err| {
            Banner::callout("code-review-triage-error", Tone::Danger, err.clone()).build(cx)
        }));

    let export_text = match st.triage_export_format {
        TriageExportFormat::Markdown => export_triage_queue_markdown(&st.triage_queue),
        TriageExportFormat::Csv => export_triage_queue_csv(&st.triage_queue),
    };
    let export_copy = export_text.clone();
    let export_lang = match st.triage_export_format {
        TriageExportFormat::Markdown => "markdown",
        TriageExportFormat::Csv => "text",
    };

    let export_toggle = ui::segmented(
        "code-review-triage-export-fmt",
        "Export format",
        ["Markdown", "CSV (CWE-1236 Safe)"],
    )
    .selected(Some(match st.triage_export_format {
        TriageExportFormat::Markdown => 0,
        TriageExportFormat::Csv => 1,
    }))
    .on_select(|s, _, idx| {
        s.code_review.triage_export_format = if idx == 1 {
            TriageExportFormat::Csv
        } else {
            TriageExportFormat::Markdown
        };
        s.code_review.triage_export_open = false;
    })
    .fold(size, st.triage_export_open, |s, open| {
        s.code_review.triage_export_open = open;
    })
    .build(cx);

    let mut queue_scroll = col()
        .key("code-review-triage-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if st.triage_queue.is_empty() {
        queue_scroll = queue_scroll.child(ui::empty_state(
            cx,
            "code-review-triage-empty",
            "No triage items queued",
            Some("Load a sample or paste HackerOne/Bugcrowd/SARIF JSON and click Build Triage Queue."),
            None,
        ));
    } else {
        for (idx, entry) in st.triage_queue.iter().enumerate() {
            let f = &entry.finding;
            let epss_text = f
                .epss_score
                .map(|v| format!("EPSS {:.0}%", v * 100.0))
                .unwrap_or_else(|| "EPSS n/a".to_string());
            let mut badges = wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    format!(
                        "{} ({})",
                        entry.priority.tier.as_str(),
                        entry.priority.score
                    ),
                    priority_tier_tone(entry.priority.tier),
                ))
                .child(ui::tag(
                    cx,
                    sentence_case(f.severity.as_str()),
                    triage_severity_tone(f.severity),
                ))
                .child(ui::tag(
                    cx,
                    entry.sla.status.label(),
                    sla_status_tone(entry.sla.status),
                ))
                .child(ui::tag(cx, epss_text, Tone::Neutral))
                .child(ui::tag(cx, f.source.as_str(), Tone::Neutral));

            if f.in_kev {
                badges = badges.child(ui::tag(cx, "CISA KEV", Tone::Danger));
            }
            for cwe in f.cwe_ids.iter().take(2) {
                badges = badges.child(ui::tag(cx, cwe.clone(), Tone::Neutral));
            }
            for cve in f.cve_ids.iter().take(2) {
                badges = badges.child(ui::tag(cx, cve.clone(), Tone::Warning));
            }

            let mut card = result_row(t, format!("code-review-triage-card-{idx}"))
                .child(
                    row()
                        .w_full()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(ui::text::data_muted(t, f.id.as_str()).tooltip(f.id.clone()))
                        .child(
                            ui::text::body_strong(t, f.title.as_str())
                                .min_w(0.0)
                                .grow(1.0)
                                .tooltip(f.title.clone()),
                        ),
                )
                .child(badges)
                .child(ui::text::body(t, truncate_chars(&f.description, 220)));

            if !f.sanitization_warnings.is_empty() {
                let warn_line = f.sanitization_warnings.join(" · ");
                card = card.child(
                    ui::text::caption(t, format!("Sanitized: {warn_line}"))
                        .min_w(0.0)
                        .tooltip(warn_line),
                );
            }

            queue_scroll = queue_scroll.child(card).child(ui::divider(t));
        }

        // Export preview section
        let export_editor = CodeEditor::new(
            "code-review-triage-export-editor",
            "Sanitized triage queue export preview",
            export_text,
        )
        .language(export_lang)
        .read_only(true)
        .min_height(150.0);

        queue_scroll = queue_scroll
            .child(
                wrap_row()
                    .w_full()
                    .pad_xy(tk.inset, space::SM)
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::text::body_strong(t, "Safe Export Preview"))
                    .child(export_toggle)
                    .child(
                        ui::button(
                            cx,
                            "code-review-triage-copy-export",
                            "Copy Export",
                            Kind::Quiet,
                        )
                        .icon(Builtin::Copy)
                        .on_press(move |s: &mut App, act: &mut Act| {
                            act.copy(export_copy.clone());
                            s.toast(Tone::Success, "Copied sanitized triage export.");
                        })
                        .build(cx),
                    ),
            )
            .child(ui::divider(t))
            .child(col().w_full().h(190.0).shrink(0.0).child(ui::code_editor(
                cx,
                "code-review-triage-export-code",
                export_editor,
            )));
    }

    if size == Size::Wide {
        row()
            .key("code-review-triage-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(input_col.w(420.0).shrink(0.0).h_full().scroll_y())
            .child(ui::vdivider(t))
            .child(queue_scroll.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("code-review-triage-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(input_col.h(200.0).shrink(0.0).scroll_y())
            .child(ui::divider(t))
            .child(queue_scroll)
    }
}

fn view_w14_threat_model(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.code_review;

    let input_col = col()
        .key("code-review-arch-input-pane")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::button(
                        cx,
                        "code-review-arch-sample-ai",
                        "Load AI+Web Sample",
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| {
                        s.code_review.arch_input = SAMPLE_ARCH_AI_JSON.to_string();
                        run_threat_model_action(s);
                    })
                    .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        "code-review-arch-sample-web",
                        "Load Web API Sample",
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| {
                        s.code_review.arch_input = SAMPLE_ARCH_WEB_JSON.to_string();
                        run_threat_model_action(s);
                    })
                    .build(cx),
                ),
        )
        .child(
            Textarea::new(
                "code-review-arch-json",
                "SystemArchitectureInput JSON (components, trust zones, flows)…",
                st.arch_input.clone(),
            )
            .min_height(200.0)
            .on_change(|s: &mut App, _, v| {
                s.code_review.arch_input = v;
            })
            .build(cx),
        )
        .children(st.threat_error.as_ref().map(|err| {
            Banner::callout("code-review-threat-error", Tone::Danger, err.clone()).build(cx)
        }));

    let preview_toggle = ui::segmented(
        "code-review-threat-preview-mode",
        "Threat model view",
        ["Checklists", "Mermaid DFD", "Markdown"],
    )
    .selected(Some(match st.threat_preview_mode {
        ThreatPreviewMode::Checklist => 0,
        ThreatPreviewMode::Mermaid => 1,
        ThreatPreviewMode::Markdown => 2,
    }))
    .on_select(|s, _, idx| {
        s.code_review.threat_preview_mode = match idx {
            1 => ThreatPreviewMode::Mermaid,
            2 => ThreatPreviewMode::Markdown,
            _ => ThreatPreviewMode::Checklist,
        };
        s.code_review.threat_preview_open = false;
    })
    .fold(size, st.threat_preview_open, |s, open| {
        s.code_review.threat_preview_open = open;
    })
    .build(cx);

    let mut report_scroll = col()
        .key("code-review-threat-results")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if let Some(report) = &st.threat_report {
        let mermaid_copy = report.mermaid_dfd.clone();
        let md_copy = report.summary_markdown.clone();

        report_scroll = report_scroll.child(
            wrap_row()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::text::body_strong(t, report.system_name.as_str())
                        .tooltip(report.system_name.clone()),
                )
                .child(ui::tag(
                    cx,
                    format!("{} STRIDE", report.stride_checklist.len()),
                    Tone::Neutral,
                ))
                .child(ui::tag(
                    cx,
                    format!("{} ATLAS", report.atlas_checklist.len()),
                    if report.has_ai_components {
                        Tone::Warning
                    } else {
                        Tone::Neutral
                    },
                ))
                .child(preview_toggle)
                .child(
                    ui::button(cx, "code-review-copy-mermaid", "Copy Mermaid", Kind::Quiet)
                        .icon(Builtin::Copy)
                        .on_press(move |s: &mut App, act: &mut Act| {
                            act.copy(mermaid_copy.clone());
                            s.toast(Tone::Success, "Copied sanitized Mermaid DFD.");
                        })
                        .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        "code-review-copy-threat-md",
                        "Copy Markdown",
                        Kind::Quiet,
                    )
                    .icon(Builtin::Copy)
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(md_copy.clone());
                        s.toast(Tone::Success, "Copied STRIDE/ATLAS Markdown report.");
                    })
                    .build(cx),
                ),
        );

        report_scroll = report_scroll.child(ui::divider(t));
        match st.threat_preview_mode {
            ThreatPreviewMode::Checklist => {
                let heading = |words: String| {
                    row()
                        .w_full()
                        .pad_xy(tk.inset, space::SM)
                        .child(ui::text::body_strong(t, words))
                };
                if !report.atlas_checklist.is_empty() {
                    report_scroll = report_scroll
                        .child(heading(format!(
                            "MITRE ATLAS AI/LLM Threats ({})",
                            report.atlas_checklist.len()
                        )))
                        .child(ui::divider(t));
                    for (idx, item) in report.atlas_checklist.iter().enumerate() {
                        report_scroll = report_scroll
                            .child(view_atlas_card(cx, idx, item))
                            .child(ui::divider(t));
                    }
                }
                report_scroll = report_scroll
                    .child(heading(format!(
                        "STRIDE Threats ({})",
                        report.stride_checklist.len()
                    )))
                    .child(ui::divider(t));
                for (idx, item) in report.stride_checklist.iter().enumerate() {
                    report_scroll = report_scroll
                        .child(view_stride_card(cx, idx, item))
                        .child(ui::divider(t));
                }
            }
            ThreatPreviewMode::Mermaid => {
                let editor = CodeEditor::new(
                    "code-review-mermaid-editor",
                    "Sanitized Mermaid Flowchart DFD",
                    report.mermaid_dfd.clone(),
                )
                .language("text")
                .read_only(true)
                .min_height(260.0);
                report_scroll = report_scroll.child(
                    col().w_full().h(320.0).shrink(0.0).child(ui::code_editor(
                        cx,
                        "code-review-mermaid-code",
                        editor,
                    )),
                );
            }
            ThreatPreviewMode::Markdown => {
                let editor = CodeEditor::new(
                    "code-review-threat-md-editor",
                    "STRIDE & MITRE ATLAS Summary Markdown",
                    report.summary_markdown.clone(),
                )
                .language("markdown")
                .read_only(true)
                .min_height(260.0);
                report_scroll = report_scroll.child(
                    col().w_full().h(320.0).shrink(0.0).child(ui::code_editor(
                        cx,
                        "code-review-threat-md-code",
                        editor,
                    )),
                );
            }
        }
    } else {
        report_scroll = report_scroll.child(ui::empty_state(
            cx,
            "code-review-threat-empty",
            "No threat model generated yet",
            Some("Load a sample architecture or paste SystemArchitectureInput JSON and click Generate Model."),
            None,
        ));
    }

    if size == Size::Wide {
        row()
            .key("code-review-threat-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(input_col.w(420.0).shrink(0.0).h_full().scroll_y())
            .child(ui::vdivider(t))
            .child(report_scroll.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("code-review-threat-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(input_col.h(200.0).shrink(0.0).scroll_y())
            .child(ui::divider(t))
            .child(report_scroll)
    }
}

fn view_stride_card(cx: &Cx, idx: usize, item: &StrideThreatItem) -> El<App> {
    let t = cx.theme();
    result_row(t, format!("code-review-stride-{idx}"))
        .child(
            wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    format!(
                        "[{}] {}",
                        item.category.code(),
                        item.category.display_name()
                    ),
                    Tone::Neutral,
                ))
                .child(ui::tag(
                    cx,
                    sentence_case(item.severity.as_str()),
                    threat_severity_tone(item.severity),
                ))
                .child(ui::tag(cx, item.target_id.clone(), Tone::Neutral))
                .children(
                    item.crosses_trust_boundary
                        .then(|| ui::tag(cx, "Trust boundary", Tone::Warning)),
                ),
        )
        .child(
            ui::text::body_strong(t, item.title.as_str())
                .min_w(0.0)
                .align_self(Align::Start)
                .tooltip(item.title.clone()),
        )
        .child(ui::text::body(t, item.rationale.as_str()).align_self(Align::Start))
        .child(
            ui::text::caption(t, format!("Mitigation: {}", item.mitigation))
                .min_w(0.0)
                .tooltip(item.mitigation.clone()),
        )
}

fn view_atlas_card(cx: &Cx, idx: usize, item: &AtlasThreatItem) -> El<App> {
    let t = cx.theme();
    result_row(t, format!("code-review-atlas-{idx}"))
        .child(
            wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(ui::tag(cx, item.technique_id.clone(), Tone::Warning))
                .child(ui::tag(
                    cx,
                    sentence_case(item.severity.as_str()),
                    threat_severity_tone(item.severity),
                ))
                .child(ui::tag(cx, item.component_id.clone(), Tone::Neutral)),
        )
        .child({
            let atlas_title = format!("{} — {}", item.technique_name, item.title);
            ui::text::body_strong(t, atlas_title.as_str())
                .min_w(0.0)
                .align_self(Align::Start)
                .tooltip(atlas_title)
        })
        .child(ui::text::body(t, item.rationale.as_str()).align_self(Align::Start))
        .child(
            ui::text::caption(t, format!("Mitigation: {}", item.mitigation))
                .min_w(0.0)
                .tooltip(item.mitigation.clone()),
        )
}

/// The file viewer is on screen: Repo & Diff, with the viewer chosen over the unified diff.
pub(crate) fn find_viewer(app: &App) -> bool {
    let st = &app.code_review;
    st.tab == CodeReviewTab::RepoDiff && st.repo_right_view == RepoRightView::FileViewer
}

/// The open file's source as the viewer shows it, built when called; `None` while the viewer
/// shows no file.
pub(crate) fn find_file(app: &App) -> Option<impl Fn() -> String + '_> {
    let st = &app.code_review;
    let content = st
        .selected_file_content
        .as_ref()
        .filter(|_| find_viewer(app) && st.selected_file_error.is_none())?;
    Some(move || ui::text::sanitize_display(content.clone()))
}

// ---- Unit Tests ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use penta_core::{AssetGraph, AssetKind, AssetNode, TrafficRecord};
    use serde_json::json;

    fn create_sample_repo() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir_all(dir.path().join("src/api"))?;
        std::fs::create_dir_all(dir.path().join("src/auth"))?;
        std::fs::write(
            dir.path().join("src/api/invoices.rs"),
            r#"use axum::{Router, routing::get};

pub fn router() -> Router {
    Router::new()
        .route("/api/invoices/:id", get(get_invoice))
        .route("/api/orders/:order_id", get(get_order))
}

pub async fn get_invoice(db: &Db, id: &str) {
    let q = format!("SELECT * FROM invoices WHERE id = '{}'", id);
    db.query_raw(&q).await;
}

pub async fn get_order(db: &Db, order_id: &str) {
    let q = format!("SELECT * FROM orders WHERE id = '{}'", order_id);
    db.query_raw(&q).await;
}
"#,
        )?;
        std::fs::write(
            dir.path().join("src/auth/middleware.rs"),
            r#"pub fn check_admin(debug: bool) -> bool {
    let skip_auth = debug;
    skip_auth
}
"#,
        )?;
        Ok(dir)
    }

    #[test]
    fn confined_repo_scan_and_sqlite_annotation_roundtrip() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = create_sample_repo()?;
        let repo = ConfinedRepo::open(dir.path())?;
        let scores = scan_repo_hotspots(&repo, 100)?;
        assert!(
            scores
                .iter()
                .any(|s| s.file_path == "src/api/invoices.rs" && s.score >= 85),
            "expected high SQL sink hotspot in invoices.rs, got: {scores:?}"
        );
        assert!(
            scores
                .iter()
                .any(|s| s.file_path == "src/auth/middleware.rs"
                    && s.categories.contains(&HotspotCategory::AuthRbac)),
            "expected AuthRbac hotspot in middleware.rs"
        );

        let store = WorkspaceStore::open_in_memory()?;
        let ingested = store.ingest_code_review_hotspots(&scores, 1_700_000_000_000)?;
        assert!(ingested >= 2);

        let updated = upsert_code_review_file_state(
            &store,
            "src/api/invoices.rs",
            CodeReviewStatus::Flagged,
            1_700_000_000_100,
        )?;
        assert_eq!(updated.status, CodeReviewStatus::Flagged);

        let files = list_code_review_files(&store, None, 50)?;
        assert!(files.len() >= 2);

        let created = upsert_code_review_annotation(
            &store,
            &CodeReviewAnnotationInput {
                id: None,
                file_path: "src/api/invoices.rs".to_string(),
                line_start: 10,
                line_end: 11,
                severity: "critical".to_string(),
                category: "sql_sink".to_string(),
                body: "Unsanitized id concatenated via format! into raw SQL query.".to_string(),
                linked_finding_id: None,
            },
            1_700_000_000_200,
        )?;
        assert_eq!(created.severity, "critical");

        let listed = list_code_review_annotations(&store, Some("src/api/invoices.rs"), 20)?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let summary = code_review_summary(&store)?;
        assert_eq!(summary.flagged, 1);
        assert_eq!(summary.total_annotations, 1);
        assert!(summary.highest_hotspot_score >= 85);

        assert!(delete_code_review_annotation(&store, &created.id)?);
        assert!(list_code_review_annotations(&store, None, 20)?.is_empty());
        Ok(())
    }

    #[test]
    fn route_extraction_correlation_and_variant_sweep() -> Result<(), Box<dyn std::error::Error>> {
        let dir = create_sample_repo()?;
        let repo = ConfinedRepo::open(dir.path())?;
        let routes = extract_repo_routes(&repo)?;
        assert!(
            routes
                .iter()
                .any(|r| r.normalized_path == "/api/invoices/{id}"),
            "expected /api/invoices/{{id}} route, got: {routes:?}"
        );
        assert!(
            routes
                .iter()
                .any(|r| r.normalized_path == "/api/orders/{order_id}"),
            "expected /api/orders/{{order_id}} route"
        );

        let mut graph = AssetGraph::default();
        graph.upsert_node(AssetNode {
            id: "endpoint:/api/invoices/42".to_string(),
            kind: AssetKind::Endpoint,
            label: "GET /api/invoices/42".to_string(),
            metadata: json!({"method": "GET", "path": "/api/invoices/42"}),
        });
        let traffic = vec![TrafficRecord {
            id: 7,
            method: "GET".to_string(),
            host: "billing.example".to_string(),
            path: "/api/invoices/42?expand=1".to_string(),
            status_code: 200,
            ..TrafficRecord::default()
        }];

        let index = correlate_routes_with_blackbox(&routes, &graph, &traffic);
        let jumped = index.jump_traffic_to_source(7);
        assert_eq!(jumped.len(), 1);
        assert_eq!(jumped[0].route.file_path, "src/api/invoices.rs");
        assert_eq!(
            jumped[0].captured_params.get("id").map(String::as_str),
            Some("42")
        );

        let rule = generate_opengrep_rule(&VariantFindingInput {
            finding_id: "F-SQLI-1".to_string(),
            title: "SQLi in get_invoice".to_string(),
            severity: "critical".to_string(),
            vuln_class: "CWE-89".to_string(),
            file_path: "src/api/invoices.rs".to_string(),
            line: 10,
            sink_snippet: r#"let q = format!("SELECT * FROM invoices WHERE id = '{}'", id);"#
                .to_string(),
            language_hint: Some("rust".to_string()),
            sink_kind: Some(VariantSinkKind::SqlInjection),
        })?;
        assert!(rule.yaml.contains("penta-variant-sqli"));

        let sweep = sweep_repo_variants(&repo, &rule)?;
        assert_eq!(sweep.origin_matches, 1);
        assert!(
            sweep.variant_matches >= 1,
            "expected get_order SQLi variant to be caught, got: {sweep:?}"
        );
        Ok(())
    }

    #[test]
    fn w14_triage_queue_orders_kev_epss_and_sanitizes_exports()
    -> Result<(), Box<dyn std::error::Error>> {
        let findings = parse_intake_json(None, SAMPLE_HACKERONE_JSON)?;
        assert_eq!(findings.len(), 3);
        let now_secs = 1_797_120_000; // ~2026-12-13 UTC
        let queue = build_triage_queue(findings, now_secs, &SlaPolicy::default())?;

        // KEV + Critical + EPSS 0.94 must sort first as P0-Critical
        assert_eq!(queue[0].finding.id, "H1-294810");
        assert_eq!(queue[0].priority.tier, PriorityTier::P0Critical);
        assert!(queue[0].finding.in_kev);
        assert!(matches!(queue[0].sla.status, SlaStatus::Breached { .. }));
        // SSRF metadata URL must be stripped with a sanitization warning
        assert!(
            queue[0]
                .finding
                .sanitization_warnings
                .iter()
                .any(|w| w.contains("reference_url")),
            "expected IMDS URL sanitization warning"
        );

        let csv = export_triage_queue_csv(&queue);
        // OWASP CWE-1236 formula neutralization prefixes `=` with single quote inside CSV cell
        assert!(
            csv.contains("\"'=HYPERLINK("),
            "expected CWE-1236 neutralization in CSV: {csv}"
        );

        let md = export_triage_queue_markdown(&queue);
        assert!(md.contains("P0-Critical"));
        assert!(
            !md.contains("<script>"),
            "Markdown export must escape HTML tags"
        );
        Ok(())
    }

    #[test]
    fn w14_stride_and_mitre_atlas_generation_produces_sanitized_dfd()
    -> Result<(), Box<dyn std::error::Error>> {
        let arch: SystemArchitectureInput = serde_json::from_str(SAMPLE_ARCH_AI_JSON)?;
        let report = generate_threat_model(&arch)?;
        assert!(report.has_ai_components);
        assert!(!report.stride_checklist.is_empty());
        assert!(
            report
                .atlas_checklist
                .iter()
                .any(|a| a.technique_id == "AML.T0051"),
            "expected MITRE ATLAS prompt injection technique AML.T0051"
        );
        assert!(report.mermaid_dfd.starts_with("flowchart LR"));
        assert!(report.mermaid_dfd.contains("TRUST-BOUNDARY"));
        assert!(report.summary_markdown.contains("STRIDE"));
        assert!(report.summary_markdown.contains("MITRE ATLAS"));
        Ok(())
    }

    #[test]
    fn annotation_line_range_rejects_a_garbled_end_instead_of_guessing() {
        assert_eq!(parse_line_range("25", ""), Ok((25, 25)));
        assert_eq!(parse_line_range(" 25 ", "26"), Ok((25, 26)));
        assert!(parse_line_range("25", "2x6").is_err());
        assert!(parse_line_range("0", "3").is_err());
        assert!(parse_line_range("9", "3").is_err());
        assert!(parse_line_range("", "3").is_err());
    }

    #[test]
    fn capped_lists_say_how_many_rows_they_draw() {
        assert_eq!(shown_caption(12, MAX_FILE_ROWS), "12 shown");
        assert_eq!(shown_caption(500, MAX_FILE_ROWS), "250 of 500 shown");
        assert_eq!(sentence_case("CRITICAL"), "Critical");
        assert_eq!(sentence_case("high"), "High");
        assert_eq!(sentence_case(""), "");
    }

    #[test]
    fn variant_sweep_runs_the_rule_the_form_describes() -> Result<(), Box<dyn std::error::Error>> {
        let ws = tempfile::tempdir()?;
        let repo = create_sample_repo()?;
        let mut app = App::new(ws.path(), true);
        app.code_review.repo_path = repo.path().display().to_string();
        generate_opengrep_rule_action(&mut app);
        let first = app.code_review.generated_rule.clone().ok_or("no rule")?;
        app.code_review.sweep_report = Some(sweep_repo_variants(
            &ConfinedRepo::open(repo.path())?,
            &first,
        )?);

        app.code_review.variant_finding_id = "F-SQLI-777".to_string();
        run_variant_sweep_action(&mut app);
        let swept = app.code_review.generated_rule.clone().ok_or("no rule")?;
        assert!(
            swept.yaml.contains("F-SQLI-777"),
            "sweep must use the edited finding, got: {}",
            swept.rule_id
        );
        assert!(
            app.code_review.sweep_report.is_none(),
            "the report of the old rule must not stay under the new one"
        );
        Ok(())
    }

    #[test]
    fn a_failed_diff_parse_drops_the_previous_result() -> Result<(), std::io::Error> {
        let ws = tempfile::tempdir()?;
        let mut app = App::new(ws.path(), true);
        assert!(app.code_review.parsed_diff.is_some());
        app.code_review.diff_input = "+".repeat(penta_core::MAX_DIFF_BYTES + 1);
        parse_diff_action(&mut app);
        assert!(app.code_review.diff_error.is_some());
        assert!(app.code_review.parsed_diff.is_none());
        assert!(app.code_review.diff_hotspots.is_empty());
        Ok(())
    }

    #[test]
    fn unified_diff_sample_parses_and_ranks_hotspots() -> Result<(), Box<dyn std::error::Error>> {
        let diff = parse_unified_diff(SAMPLE_UNIFIED_DIFF, Some("HEAD~1"), Some("HEAD"))?;
        assert_eq!(diff.files.len(), 2);
        let ranked = rank_diff_hotspots(&diff);
        assert_eq!(ranked.len(), 2);
        assert!(
            ranked
                .iter()
                .any(|r| r.categories.contains(&HotspotCategory::SqlSink))
        );
        assert!(
            ranked
                .iter()
                .any(|r| r.categories.contains(&HotspotCategory::AuthRbac))
        );
        Ok(())
    }
}
