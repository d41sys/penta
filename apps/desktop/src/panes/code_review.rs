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
    OpengrepVariantRule, RouteJumpIndex, SourceRoute, StrideError, SystemArchitectureInput,
    ThreatModelReport, ThreatSeverity, VariantError, VariantFindingInput, VariantSinkKind,
    VariantSweepReport, correlate_routes_with_blackbox, extract_routes_from_repo,
    generate_opengrep_variant_rule, generate_stride_atlas_threat_model, run_local_variant_sweep,
};
use weft::kit::{Banner, CodeEditor, Dialog, MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col, el};

use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, grid};

const MAX_REPO_FILES_UI: usize = 500;
const MAX_TRAFFIC_CORRELATE: usize = 500;
const MAX_LEDGER_LIMIT: usize = 500;
/// Rows drawn in the file list and the hotspot list; the counts above them say when more exist.
const MAX_FILE_ROWS: usize = 250;
const MAX_HOTSPOT_ROWS: usize = 150;
const MAX_ROUTE_ROWS: usize = 150;

const TAB_LABELS: [&str; 6] = [
    "Review",
    "Diff",
    "Hotspots",
    "Variants",
    "Triage",
    "Threat model",
];

/// The kit editor that shows the open file, in Review and beside a hotspot.
const FILE_EDITOR: &str = "code-review-file-editor";
/// The dialogs' width.
const DIALOG_W: f32 = 560.0;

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
    Review,
    Diff,
    Hotspots,
    Variants,
    Triage,
    ThreatModel,
}

impl CodeReviewTab {
    fn index(self) -> usize {
        match self {
            Self::Review => 0,
            Self::Diff => 1,
            Self::Hotspots => 2,
            Self::Variants => 3,
            Self::Triage => 4,
            Self::ThreatModel => 5,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Diff,
            2 => Self::Hotspots,
            3 => Self::Variants,
            4 => Self::Triage,
            5 => Self::ThreatModel,
            _ => Self::Review,
        }
    }
}

/// What the Hotspots section lists on its left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FindingList {
    #[default]
    Hotspots,
    Annotations,
}

/// What the Triage section shows beside the intake: the queue, or its export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TriageView {
    #[default]
    Queue,
    Markdown,
    Csv,
}

/// A row of the threat checklist: MITRE ATLAS items come first, then STRIDE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatRow {
    Atlas(usize),
    Stride(usize),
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
    file_loading: bool,
    /// The line to bring into view once the file being read arrives.
    pending_line: Option<u32>,
    /// A file to show once the repository being opened has been read (Files' "Send to Code review").
    pending_file: Option<String>,
    repo_error: Option<String>,
    repo_busy: bool,

    // Diff
    diff_base_ref: String,
    diff_head_ref: String,
    diff_input: String,
    diff_paste_open: bool,
    diff_busy: bool,
    parsed_diff: Option<CodeReviewDiff>,
    selected_diff_file: Option<usize>,
    diff_hotspots: Vec<HotspotScore>,
    diff_error: Option<String>,

    // Hotspots & annotations
    finding_list: FindingList,
    finding_list_open: bool,
    hotspot_scores: Vec<HotspotScore>,
    hotspot_scanning: bool,
    hotspot_error: Option<String>,
    hotspot_category_filter: Option<HotspotCategory>,
    category_open: bool,
    selected_hotspot: Option<(String, u32)>,
    selected_annotation: Option<String>,
    ann_dialog_open: bool,
    annotations: Vec<CodeReviewAnnotationRecord>,
    ann_file_path: String,
    ann_line_start: String,
    ann_line_end: String,
    ann_severity_idx: usize,
    ann_severity_open: bool,
    ann_category: String,
    ann_body: String,
    ann_error: Option<String>,

    // Variants (W13)
    routes: Vec<SourceRoute>,
    route_index: Option<RouteJumpIndex>,
    routes_busy: bool,
    routes_error: Option<String>,
    selected_route: Option<usize>,
    rule_dialog_open: bool,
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

    // Triage & threat model (W14)
    triage_source_idx: usize,
    triage_source_open: bool,
    triage_input: String,
    triage_queue: Vec<TriageQueueEntry>,
    triage_error: Option<String>,
    selected_triage: Option<usize>,
    triage_view: TriageView,
    triage_view_open: bool,
    arch_input: String,
    threat_report: Option<ThreatModelReport>,
    threat_error: Option<String>,
    selected_threat: Option<ThreatRow>,
    /// Where each split's divider was left.
    splits: ui::Splits,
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

        let selected_diff_file = parsed_diff
            .as_ref()
            .filter(|d| !d.files.is_empty())
            .map(|_| 0);
        let selected_triage = (!triage_queue.is_empty()).then_some(0);

        Self {
            loaded: false,
            tab: CodeReviewTab::Review,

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
            file_loading: false,
            pending_line: None,
            pending_file: None,
            repo_error: None,
            repo_busy: false,

            diff_base_ref: "HEAD~1".to_string(),
            diff_head_ref: "HEAD".to_string(),
            diff_input: SAMPLE_UNIFIED_DIFF.to_string(),
            diff_paste_open: false,
            diff_busy: false,
            parsed_diff,
            selected_diff_file,
            diff_hotspots,
            diff_error: None,

            finding_list: FindingList::Hotspots,
            finding_list_open: false,
            hotspot_scores: Vec::new(),
            hotspot_scanning: false,
            hotspot_error: None,
            hotspot_category_filter: None,
            category_open: false,
            selected_hotspot: None,
            selected_annotation: None,
            ann_dialog_open: false,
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
            selected_route: None,
            rule_dialog_open: false,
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

            triage_source_idx: 0,
            triage_source_open: false,
            triage_input: SAMPLE_HACKERONE_JSON.to_string(),
            triage_queue,
            triage_error: None,
            selected_triage,
            triage_view: TriageView::Queue,
            triage_view_open: false,
            arch_input: SAMPLE_ARCH_AI_JSON.to_string(),
            threat_report,
            threat_error: None,
            selected_threat: None,
            splits: ui::Splits::default(),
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
                    if let Some(path) = app.code_review.pending_file.take() {
                        select_repo_file(app, path);
                    }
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
    let Some(root) = app.code_review.opened_repo_root.clone() else {
        app.code_review.selected_file_content = None;
        app.code_review.pending_line = None;
        app.code_review.selected_file_error =
            Some("Open a repository first to read file content.".to_string());
        return;
    };
    app.code_review.file_loading = true;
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
        |app, act, res| {
            app.code_review.file_loading = false;
            match res {
                Ok(content) => {
                    app.code_review.selected_file_content = Some(content);
                    app.code_review.selected_file_error = None;
                    if let Some(line) = app.code_review.pending_line.take() {
                        act.scroll_center(line_key(line));
                    }
                }
                Err(err) => {
                    app.code_review.selected_file_content = None;
                    app.code_review.selected_file_error = Some(err);
                    app.code_review.pending_line = None;
                }
            }
        },
    );
}

/// Files' "Send to Code review": shows `rel`, a file under `root`, in the viewer, opening
/// `root` as the repository first when another one is open.
pub(crate) fn review_file(app: &mut App, act: &mut Act, root: PathBuf, rel: String) {
    app.open_pane(act, Pane::CodeReview);
    let open = app
        .code_review
        .opened_repo_root
        .as_deref()
        .is_some_and(|r| r == root.as_path() || root.canonicalize().is_ok_and(|c| c == r));
    if open {
        select_repo_file(app, rel);
    } else {
        app.code_review.repo_path = root.display().to_string();
        app.code_review.pending_file = Some(rel);
        open_repo_action(app);
    }
}

/// The key of 1-based `line` in the file editor (the kit numbers its lines from 0).
fn line_key(line: u32) -> String {
    format!("{FILE_EDITOR}:line:{}", line.saturating_sub(1))
}

/// Open `path` in the viewer with `line` in view: at once when the file is already shown,
/// else once it has been read.
fn open_at_line(app: &mut App, act: &mut Act, path: String, line: u32) {
    let st = &app.code_review;
    let shown = st.selected_file.as_deref() == Some(path.as_str())
        && st.selected_file_content.is_some()
        && !st.file_loading;
    if shown {
        act.scroll_center(line_key(line));
    } else {
        app.code_review.pending_line = Some(line);
        select_repo_file(app, path);
    }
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
            app.code_review.selected_diff_file = (file_count > 0).then_some(0);
            app.code_review.parsed_diff = Some(diff);
            app.code_review.diff_hotspots = hotspots;
            app.code_review.diff_error = None;
            app.code_review.diff_paste_open = false;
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
    app.code_review.diff_busy = true;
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
        |app, _, res| {
            app.code_review.diff_busy = false;
            match res {
                Ok((diff, hotspots)) => {
                    let file_count = diff.files.len();
                    let hotspot_count: usize = hotspots.iter().map(|s| s.hotspots.len()).sum();
                    app.code_review.selected_diff_file = (file_count > 0).then_some(0);
                    app.code_review.parsed_diff = Some(diff);
                    app.code_review.diff_hotspots = hotspots;
                    app.code_review.diff_error = None;
                    app.toast(
                        Tone::Success,
                        format!(
                            "Git diff loaded: {file_count} file(s), {hotspot_count} hotspot(s)."
                        ),
                    );
                }
                Err(err) => {
                    app.code_review.diff_error = Some(err.clone());
                    app.toast(Tone::Warning, format!("Git diff failed: {err}"));
                }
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
        app.code_review.hotspot_error =
            Some("Open or enter a repository path before scanning.".to_string());
        return;
    };
    let store = app.host.as_ref().map(|h| h.store.clone());
    let ts = now_ms();
    app.code_review.hotspot_scanning = true;
    app.code_review.hotspot_error = None;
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
                    app.code_review.hotspot_error = Some(err.clone());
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
                app.code_review.ann_dialog_open = false;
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
                    app.code_review.selected_route =
                        (!index.correlations.is_empty()).then_some(0);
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
            app.code_review.rule_dialog_open = false;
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
            app.code_review.selected_triage = (count > 0).then_some(0);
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
                    app.code_review.selected_threat = None;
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

/// An SLA status in words, sentence case and short enough for its tag.
fn sla_words(status: SlaStatus) -> String {
    match status {
        SlaStatus::OnTrack => "On track".to_string(),
        SlaStatus::DueSoon { days_remaining } => format!("Due in {days_remaining}d"),
        SlaStatus::Breached { overdue_days } => format!("{overdue_days}d overdue"),
        SlaStatus::Stale { days_since_update } => format!("Stale {days_since_update}d"),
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

/// One header action: `label` as its name and tooltip, or `busy` (disabled) while it runs.
fn run_action(
    cx: &Cx,
    key: &str,
    label: &str,
    busy: Option<&str>,
    glyph: Builtin,
    run: fn(&mut App),
) -> El<App> {
    let words = busy.unwrap_or(label);
    ui::chrome_button(key, words, glyph)
        .disabled(busy.is_some())
        .on_press(move |s: &mut App, _| run(s))
        .build(cx)
        .tooltip(words)
}

/// The island header's actions (`panes::header_actions`): each section's run, disabled with
/// its progress as its name while it runs.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.code_review;
    match st.tab {
        CodeReviewTab::Review => vec![run_action(
            cx,
            "code-review-ledger-refresh",
            "Refresh coverage",
            None,
            Builtin::Refresh,
            refresh_ledger,
        )],
        CodeReviewTab::Diff => vec![run_action(
            cx,
            "code-review-git-diff",
            "Run git diff",
            st.diff_busy.then_some("Running git diff…"),
            Builtin::GitFork,
            run_git_diff_action,
        )],
        CodeReviewTab::Hotspots => vec![run_action(
            cx,
            "code-review-scan-hotspots",
            "Scan repository for hotspots",
            st.hotspot_scanning.then_some("Scanning…"),
            Builtin::Search,
            scan_repo_hotspots_action,
        )],
        CodeReviewTab::Variants => vec![
            run_action(
                cx,
                "code-review-extract-routes",
                "Extract routes and correlate traffic",
                st.routes_busy.then_some("Extracting routes…"),
                Builtin::Refresh,
                extract_and_correlate_routes_action,
            ),
            run_action(
                cx,
                "code-review-variant-generate",
                "Generate Opengrep rule",
                None,
                Builtin::CodeXml,
                generate_opengrep_rule_action,
            ),
            run_action(
                cx,
                "code-review-sweep-variants",
                "Sweep for variants",
                st.variant_busy.then_some("Sweeping…"),
                Builtin::Play,
                run_variant_sweep_action,
            ),
        ],
        CodeReviewTab::Triage => vec![run_action(
            cx,
            "code-review-build-triage",
            "Build triage queue",
            None,
            Builtin::Play,
            run_triage_queue_action,
        )],
        CodeReviewTab::ThreatModel => vec![run_action(
            cx,
            "code-review-generate-threat-model",
            "Generate threat model",
            None,
            Builtin::Shield,
            run_threat_model_action,
        )],
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let pane_w = app.pane_width(cx, Pane::CodeReview);
    let size = app.pane_size(cx, Pane::CodeReview);
    let (bar, body) = match app.code_review.tab {
        CodeReviewTab::Review => (
            Some(review_toolbar(app, cx, pane_w, size)),
            view_review(app, cx),
        ),
        CodeReviewTab::Diff => (Some(diff_toolbar(app, cx, pane_w)), view_diff(app, cx)),
        CodeReviewTab::Hotspots => (
            Some(hotspots_toolbar(app, cx, pane_w)),
            view_hotspots(app, cx, size),
        ),
        CodeReviewTab::Variants => (None, view_variants(app, cx)),
        CodeReviewTab::Triage => (
            Some(triage_toolbar(app, cx, pane_w)),
            view_triage(app, cx, size),
        ),
        CodeReviewTab::ThreatModel => (
            Some(threat_toolbar(app, cx, pane_w)),
            view_threat(app, cx, size),
        ),
    };
    let mut root = col().key("code-review-root").w_full().h_full();
    if let Some(bar) = bar {
        root = root.child(bar);
    }
    root.child(body)
        .children(annotation_dialog(app, cx))
        .children(rule_dialog(app, cx))
        .children(diff_paste_dialog(app, cx))
}

// ---- Review: files and the viewer ---------------------------------------------------------

fn review_toolbar(app: &App, cx: &Cx, pane_w: f32, size: Size) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let st = &app.code_review;
    let filter_w = if size == Size::Compact { 140.0 } else { 200.0 };
    let open_w = 112.0;
    let path_w = (pane_w - 2.0 * tk.inset - 2.0 * tk.gap - filter_w - open_w).max(160.0);
    let path = ui::field(
        cx,
        "code-review-repo-path",
        "Repository folder",
        st.repo_path.clone(),
    )
    .placeholder("Repository folder")
    .leading_icon(Builtin::Folder)
    .on_change(|s: &mut App, _, v| s.code_review.repo_path = v)
    .build(cx)
    .w(path_w);
    let filter = ui::field(
        cx,
        "code-review-file-filter",
        "Filter files",
        st.file_filter.clone(),
    )
    .placeholder("Filter files")
    .leading_icon(Builtin::Search)
    .on_change(|s: &mut App, _, v| s.code_review.file_filter = v)
    .build(cx)
    .w(filter_w);
    let open = ui::button(
        cx,
        "code-review-open-repo",
        if st.repo_busy {
            "Opening…"
        } else {
            "Open repo"
        },
        Kind::Primary,
    )
    .icon(Builtin::Folder)
    .disabled(st.repo_busy)
    .on_press(|s: &mut App, _| open_repo_action(s))
    .build(cx);
    ui::toolbar("code-review-toolbar", pane_w)
        .start(Item::new(path, path_w))
        .start(Item::new(filter, filter_w))
        .end(Item::new(open, open_w))
        .build(app, cx)
}

fn view_review(app: &App, cx: &Cx) -> El<App> {
    let st = &app.code_review;
    let sum = &st.coverage_summary;
    let files = ui::region(
        cx,
        "code-review-files-pane",
        "Files",
        vec![ui::text::caption(
            cx.theme(),
            format!(
                "{} tracked, {} clean, {} flagged",
                sum.total_files, sum.clean, sum.flagged
            ),
        )],
        files_body(app, cx),
    );
    let title = st.selected_file.as_deref().unwrap_or("File");
    let viewer = ui::region(
        cx,
        "code-review-viewer-pane",
        title,
        Vec::new(),
        file_viewer(app, cx),
    );
    split(
        app,
        cx,
        "code-review-review-body",
        (grid::cols_w(&FILE_COLS) + 32.0, 0.0),
        (files, viewer),
    )
}

/// A list beside its detail in this pane (one over the other when compact or when they do
/// not fit), the list keeping `min_left` and the detail `min_right`; the divider is kept in
/// the pane's state.
fn split(
    app: &App,
    cx: &Cx,
    key: &'static str,
    (min_left, min_right): (f32, f32),
    (left, right): (El<App>, El<App>),
) -> El<App> {
    let span = (
        app.pane_width(cx, Pane::CodeReview),
        app.below_toolbar(cx, Pane::CodeReview),
    );
    ui::split(
        key,
        "Resize the two sides",
        &app.code_review.splits.get(key),
        span,
    )
    .list_detail(min_left, min_right)
    .stack(app.pane_size(cx, Pane::CodeReview) == Size::Compact)
    .build(cx, left, right, move |s| s.code_review.splits.at(key))
    .grow(1.0)
    .h(0.0)
}

/// A table over the chosen row's strip, the divider between them; the strip scrolls.
fn over(app: &App, cx: &Cx, key: &'static str, table: El<App>, strip: El<App>) -> El<App> {
    let span = (
        app.pane_width(cx, Pane::CodeReview),
        app.below_toolbar(cx, Pane::CodeReview),
    );
    ui::split(
        key,
        "Resize the two sides",
        &app.code_review.splits.get(key),
        span,
    )
    .over(0.62)
    .build(
        cx,
        table,
        col()
            .fade_scroll_y(cx, &format!("{key}-scroll"), ui::Surface::Island)
            .child(strip),
        move |s| s.code_review.splits.at(key),
    )
    .grow(1.0)
    .h(0.0)
}

const FILE_COLS: [grid::Col<'static>; 4] = [
    grid::Col::fill("Path", 120.0),
    grid::Col::num("Score", 56.0),
    grid::Col::text("Status", 96.0),
    grid::Col::text("", 48.0),
];

fn files_body(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.code_review;
    if st.repo_busy {
        return ui::loading_state(cx, "code-review-files-loading", "Opening repository…");
    }
    if let Some(err) = &st.repo_error {
        return ui::error_state(cx, "code-review-repo-error", err, |s: &mut App, _| {
            open_repo_action(s)
        });
    }
    let status_map: HashMap<&str, &CodeReviewFileRecord> = st
        .file_records
        .iter()
        .map(|rec| (rec.file_path.as_str(), rec))
        .collect();
    let filter_lower = st.file_filter.trim().to_ascii_lowercase();
    let matches =
        |p: &&String| filter_lower.is_empty() || p.to_ascii_lowercase().contains(&filter_lower);
    let display_paths: Vec<&String> = if st.repo_files.is_empty() {
        st.file_records
            .iter()
            .map(|r| &r.file_path)
            .filter(matches)
            .collect()
    } else {
        st.repo_files.iter().filter(matches).collect()
    };
    if display_paths.is_empty() {
        let (title, message) = if filter_lower.is_empty() {
            ("No files yet", "Open a repository to list its files here.")
        } else {
            ("No matching files", "Clear or change the filter.")
        };
        return ui::empty_state(cx, "code-review-files-empty", title, Some(message), None);
    }
    let rows = display_paths
        .iter()
        .take(MAX_FILE_ROWS)
        .enumerate()
        .map(|(idx, rel_path)| {
            let record = status_map.get(rel_path.as_str()).copied();
            let status = record.map_or(CodeReviewStatus::Unreviewed, |r| r.status);
            let next_st = next_review_status(status);
            let (path_for_select, path_for_toggle) = ((*rel_path).clone(), (*rel_path).clone());
            let score = record
                .filter(|r| r.hotspot_score > 0)
                .map(|r| grid::figure(&ink, r.hotspot_score.to_string()));
            let cycle = ui::icon_button(
                cx,
                &format!("code-review-file-status-{idx}"),
                &format!("Set status to {}", status_label(next_st)),
                Builtin::Check,
            )
            .on_press(move |s: &mut App, _| {
                cycle_file_coverage_status(s, path_for_toggle.clone(), next_st);
            })
            .build(cx);
            grid::Table::new(&ink, &FILE_COLS)
                .row(
                    st.selected_file.as_deref() == Some(rel_path.as_str()),
                    vec![
                        Some(grid::mono(&ink, (*rel_path).clone(), ink.body)),
                        score,
                        Some(ui::tag(
                            cx,
                            status_label(status).to_string(),
                            status_tone(status),
                        )),
                        Some(cycle),
                    ],
                )
                .key(format!("code-review-file-row-{idx}"))
                .on_press(move |s: &mut App| select_repo_file(s, path_for_select.clone()))
        })
        .collect();
    grid::Table::new(&ink, &FILE_COLS).list(
        cx,
        "code-review-files",
        "code-review-files-scroll",
        rows,
        Some(shown_caption(display_paths.len(), MAX_FILE_ROWS)),
    )
}

/// The open file in the kit editor (colours, line numbers, Copy), filling its region and
/// scrolling inside it.
fn file_viewer(app: &App, cx: &Cx) -> El<App> {
    let st = &app.code_review;
    if st.file_loading {
        return ui::loading_state(cx, "code-review-file-loading", "Reading file…");
    }
    if let Some(err) = &st.selected_file_error {
        let path = st.selected_file.clone();
        return ui::error_state(cx, "code-review-file-err", err, move |s: &mut App, _| {
            if let Some(p) = &path {
                select_repo_file(s, p.clone());
            }
        });
    }
    let Some(content) = &st.selected_file_content else {
        return ui::empty_state(
            cx,
            "code-review-viewer-empty",
            "No file open",
            Some("Pick a file in the list to read it here."),
            None,
        );
    };
    let lang = st
        .selected_file
        .as_deref()
        .map_or("text", infer_editor_language);
    let editor = CodeEditor::new(FILE_EDITOR, "Selected source file content", content.clone())
        .language(lang)
        .read_only(true);
    ui::code_editor(cx, "code-review-file-code", editor)
}

// ---- Diff ---------------------------------------------------------------------------------

fn diff_toolbar(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    let st = &app.code_review;
    let base = ui::field(
        cx,
        "code-review-diff-base",
        "Base ref",
        st.diff_base_ref.clone(),
    )
    .placeholder("Base ref")
    .on_change(|s: &mut App, _, v| s.code_review.diff_base_ref = v)
    .build(cx)
    .w(120.0);
    let head = ui::field(
        cx,
        "code-review-diff-head-ref",
        "Head ref",
        st.diff_head_ref.clone(),
    )
    .placeholder("Head ref")
    .on_change(|s: &mut App, _, v| s.code_review.diff_head_ref = v)
    .build(cx)
    .w(120.0);
    ui::toolbar("code-review-toolbar", pane_w)
        .start(Item::new(base, 120.0))
        .start(Item::new(head, 120.0))
        .more(
            MenuOption::new("Paste a diff…")
                .icon(Builtin::Clipboard)
                .on_press(|s: &mut App, _| s.code_review.diff_paste_open = true),
        )
        .more(
            MenuOption::new("Load sample diff").on_press(|s: &mut App, _| {
                s.code_review.diff_input = SAMPLE_UNIFIED_DIFF.to_string();
                parse_diff_action(s);
            }),
        )
        .build(app, cx)
}

const DIFF_COLS: [grid::Col<'static>; 5] = [
    grid::Col::fill("Path", 120.0),
    grid::Col::text("Change", 96.0),
    grid::Col::num("Added", 56.0),
    grid::Col::num("Removed", 76.0),
    grid::Col::num("Hotspot", 64.0),
];

fn view_diff(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.code_review;
    let caption = st
        .parsed_diff
        .as_ref()
        .map(|d| {
            format!(
                "{} files, {} added, {} removed",
                d.files.len(),
                d.total_additions,
                d.total_deletions
            )
        })
        .unwrap_or_default();
    let files_body = if st.diff_busy {
        ui::loading_state(cx, "code-review-diff-loading", "Running git diff…")
    } else if let Some(err) = &st.diff_error {
        ui::error_state(cx, "code-review-diff-error", err, |s: &mut App, _| {
            if s.code_review.opened_repo_root.is_some() {
                run_git_diff_action(s);
            } else {
                parse_diff_action(s);
            }
        })
    } else if let Some(diff) = st.parsed_diff.as_ref().filter(|d| !d.files.is_empty()) {
        let rows = diff
            .files
            .iter()
            .enumerate()
            .map(|(idx, file)| {
                let (chg_label, chg_tone) = file_change_label(file.change_kind);
                let score = st
                    .diff_hotspots
                    .iter()
                    .find(|h| h.file_path == file.path)
                    .filter(|h| h.score > 0)
                    .map(|h| grid::figure(&ink, h.score.to_string()));
                grid::Table::new(&ink, &DIFF_COLS)
                    .row(
                        st.selected_diff_file == Some(idx),
                        vec![
                            Some(grid::mono(&ink, file.path.clone(), ink.body)),
                            Some(ui::tag(cx, chg_label.to_string(), chg_tone)),
                            Some(grid::figure(&ink, file.additions.to_string())),
                            Some(grid::figure(&ink, file.deletions.to_string())),
                            score,
                        ],
                    )
                    .key(format!("code-review-diff-file-{idx}"))
                    .on_press(move |s: &mut App| s.code_review.selected_diff_file = Some(idx))
            })
            .collect();
        grid::Table::new(&ink, &DIFF_COLS).list(
            cx,
            "code-review-diff-results",
            "code-review-diff-scroll",
            rows,
            None,
        )
    } else {
        ui::empty_state(
            cx,
            "code-review-diff-empty",
            "No diff yet",
            Some("Run git diff from the header, or paste a diff from More."),
            None,
        )
    };
    let files = ui::region(
        cx,
        "code-review-diff-pane",
        "Changed files",
        vec![ui::text::caption(t, caption)],
        files_body,
    );

    let chosen = st
        .parsed_diff
        .as_ref()
        .zip(st.selected_diff_file)
        .and_then(|(d, i)| d.files.get(i));
    let (title, hunks_body) = match chosen {
        Some(file) => {
            let text = diff_file_text(file);
            let version = ui::text_version(&text);
            (
                file.path.as_str(),
                ui::code_view("code-review-diff-hunks", text, version).build(cx),
            )
        }
        None => (
            "Hunks",
            ui::empty_state(
                cx,
                "code-review-diff-hunks-empty",
                "No file chosen",
                Some("Pick a changed file to read its hunks."),
                None,
            ),
        ),
    };
    let hunks = ui::region(
        cx,
        "code-review-diff-hunks-pane",
        title,
        Vec::new(),
        hunks_body,
    );
    split(
        app,
        cx,
        "code-review-diff-body",
        (grid::cols_w(&DIFF_COLS), 0.0),
        (files, hunks),
    )
}

/// A changed file's hunks as text: each hunk's header, then its lines with their number and
/// `+`, `-` or a space.
fn diff_file_text(file: &penta_core::FileDiff) -> String {
    let mut out = String::new();
    for hunk in &file.hunks {
        out.push_str(&hunk.header);
        out.push('\n');
        for line in &hunk.lines {
            let prefix = match line.kind {
                DiffLineKind::Added => '+',
                DiffLineKind::Removed => '-',
                DiffLineKind::Context => ' ',
            };
            let ln = line
                .new_line
                .or(line.old_line)
                .map(|n| format!("{n:>5}"))
                .unwrap_or_else(|| " ".repeat(5));
            out.push_str(&format!("{ln} {prefix} {}\n", line.content));
        }
    }
    out.truncate(out.trim_end().len());
    out
}

fn diff_paste_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.code_review;
    if !st.diff_paste_open {
        return Vec::new();
    }
    let tk = Tokens::of(cx.theme());
    let body = col()
        .key("code-review-diff-paste-body")
        .w_full()
        .gap(tk.block)
        .child(
            ui::text_area(
                "code-review-diff-input",
                "Unified diff",
                st.diff_input.clone(),
            )
            .placeholder("Paste a unified diff…")
            .mono()
            .height(280.0)
            .on_change(|s: &mut App, _, v| s.code_review.diff_input = v)
            .build(cx),
        )
        .children(st.diff_error.as_ref().map(|err| {
            Banner::callout("code-review-diff-paste-error", Tone::Danger, err.clone()).build(cx)
        }))
        .child(ui::dialog_footer(
            cx,
            vec![
                ui::button(cx, "code-review-diff-cancel", "Cancel", Kind::Ghost)
                    .on_press(|s: &mut App, _| s.code_review.diff_paste_open = false)
                    .build(cx),
                ui::button(cx, "code-review-diff-parse", "Parse diff", Kind::Primary)
                    .on_press(|s: &mut App, _| parse_diff_action(s))
                    .build(cx),
            ],
        ));
    Dialog::new("code-review-diff-paste", "Paste a diff")
        .size(DIALOG_W)
        .close_label("Close")
        .child(body)
        .initial_focus("code-review-diff-input:area")
        .on_dismiss(|s: &mut App, _| s.code_review.diff_paste_open = false)
        .build(cx)
        .into()
}

// ---- Hotspots and annotations -------------------------------------------------------------

/// The hotspots the list shows: the repository scan's, else the parsed diff's, in the chosen
/// category.
fn shown_hotspots(st: &State) -> (Vec<&penta_core::SecurityHotspot>, &'static str) {
    let (scores, source) = if st.hotspot_scores.is_empty() {
        (&st.diff_hotspots, "from the parsed diff")
    } else {
        (&st.hotspot_scores, "from the repository scan")
    };
    let items = scores
        .iter()
        .flat_map(|s| &s.hotspots)
        .filter(|hs| st.hotspot_category_filter.is_none_or(|f| hs.category == f))
        .collect();
    (items, source)
}

fn hotspots_toolbar(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    let st = &app.code_review;
    let selected = st
        .hotspot_category_filter
        .and_then(|f| ALL_HOTSPOT_CATEGORIES.iter().position(|c| *c == f))
        .map_or(0, |i| i + 1);
    let category = ui::select("code-review-hs-category", "Category")
        .option("All categories")
        .options(ALL_HOTSPOT_CATEGORIES.map(category_label))
        .selected(Some(selected))
        .open(st.category_open)
        .on_open(|s, open| s.code_review.category_open = open)
        .on_choose(|s, idx| {
            s.code_review.hotspot_category_filter = idx
                .checked_sub(1)
                .and_then(|i| ALL_HOTSPOT_CATEGORIES.get(i).copied());
        })
        .build(cx);
    let (items, source) = shown_hotspots(st);
    let caption = match st.finding_list {
        FindingList::Hotspots => {
            format!("{} {source}", shown_caption(items.len(), MAX_HOTSPOT_ROWS))
        }
        FindingList::Annotations => format!("{} saved", st.annotations.len()),
    };
    let caption_w = ui::text_w(Tokens::of(cx.theme()).text.caption.size, &caption);
    ui::toolbar("code-review-toolbar", pane_w)
        .start(Item::new(category, 200.0))
        .end(Item::new(ui::text::caption(cx.theme(), caption), caption_w))
        .build(app, cx)
}

const HOTSPOT_COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("Severity", 88.0),
    grid::Col::text("Category", 96.0),
    grid::Col::fill("Location", 120.0),
    grid::Col::num("Score", 56.0),
];

const ANNOTATION_COLS: [grid::Col<'static>; 3] = [
    grid::Col::text("Severity", 88.0),
    grid::Col::text("Category", 112.0),
    grid::Col::fill("Location", 120.0),
];

fn view_hotspots(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.code_review;
    let list_tabs = ui::segmented("code-review-hs-view", "List", ["Hotspots", "Annotations"])
        .selected(Some(match st.finding_list {
            FindingList::Hotspots => 0,
            FindingList::Annotations => 1,
        }))
        .on_select(|s, _, idx| {
            s.code_review.finding_list = if idx == 1 {
                FindingList::Annotations
            } else {
                FindingList::Hotspots
            };
            s.code_review.finding_list_open = false;
        })
        .fold(size, st.finding_list_open, |s, open| {
            s.code_review.finding_list_open = open;
        })
        .build(cx);
    let list_body = match st.finding_list {
        FindingList::Hotspots => hotspot_list(app, cx),
        FindingList::Annotations => annotation_list(app, cx),
    };
    let list = ui::region(
        cx,
        "code-review-hotspots-left",
        "Findings",
        vec![list_tabs],
        list_body,
    );
    let detail = ui::region(
        cx,
        "code-review-ann-pane",
        st.selected_file.as_deref().unwrap_or("File"),
        Vec::new(),
        finding_detail(app, cx),
    );
    split(
        app,
        cx,
        "code-review-hotspots-body",
        (grid::cols_w(&HOTSPOT_COLS), 0.0),
        (list, detail),
    )
}

fn hotspot_list(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.code_review;
    if st.hotspot_scanning {
        return ui::loading_state(
            cx,
            "code-review-hotspots-loading",
            "Scanning the repository…",
        );
    }
    if let Some(err) = &st.hotspot_error {
        return ui::error_state(cx, "code-review-hotspots-error", err, |s: &mut App, _| {
            scan_repo_hotspots_action(s)
        });
    }
    let (items, _) = shown_hotspots(st);
    if items.is_empty() {
        return ui::empty_state(
            cx,
            "code-review-hotspots-empty",
            "No hotspots",
            Some("Scan the repository from the header to rank its security hotspots."),
            None,
        );
    }
    let rows = items
        .iter()
        .take(MAX_HOTSPOT_ROWS)
        .enumerate()
        .map(|(idx, hs)| {
            let sev = hotspot_score_severity(hs.score);
            let (path, line) = (hs.file_path.clone(), hs.line);
            let chosen = st
                .selected_hotspot
                .as_ref()
                .is_some_and(|(p, l)| *p == hs.file_path && *l == hs.line);
            grid::Table::new(&ink, &HOTSPOT_COLS)
                .row(
                    chosen,
                    vec![
                        Some(ui::tag(
                            cx,
                            sentence_case(sev),
                            hotspot_score_tone(hs.score),
                        )),
                        Some(grid::words(
                            &ink,
                            category_label(hs.category).to_string(),
                            ink.body,
                        )),
                        Some(grid::mono(
                            &ink,
                            format!("{}:{}", hs.file_path, hs.line),
                            ink.body,
                        )),
                        Some(grid::figure(&ink, hs.score.to_string())),
                    ],
                )
                .key(format!("code-review-hotspot-{idx}"))
                .on_press_with(move |s: &mut App, act| {
                    s.code_review.selected_hotspot = Some((path.clone(), line));
                    open_at_line(s, act, path.clone(), line);
                })
        })
        .collect();
    grid::Table::new(&ink, &HOTSPOT_COLS).list(
        cx,
        "code-review-hotspots",
        "code-review-hotspots-scroll",
        rows,
        None,
    )
}

fn annotation_list(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.code_review;
    if st.annotations.is_empty() {
        return ui::empty_state(
            cx,
            "code-review-ann-empty",
            "No annotations yet",
            Some("Pick a hotspot and choose Annotate to save a note on its lines."),
            None,
        );
    }
    let rows = st
        .annotations
        .iter()
        .enumerate()
        .map(|(idx, ann)| {
            let (id, path, line) = (ann.id.clone(), ann.file_path.clone(), ann.line_start);
            grid::Table::new(&ink, &ANNOTATION_COLS)
                .row(
                    st.selected_annotation.as_deref() == Some(ann.id.as_str()),
                    vec![
                        Some(ui::tag(
                            cx,
                            sentence_case(&ann.severity),
                            severity_tone(&ann.severity),
                        )),
                        Some(grid::words(&ink, ann.category.clone(), ink.body)),
                        Some(grid::mono(
                            &ink,
                            format!("{}:{}-{}", ann.file_path, ann.line_start, ann.line_end),
                            ink.body,
                        )),
                    ],
                )
                .key(format!("code-review-ann-item-{idx}"))
                .on_press_with(move |s: &mut App, act| {
                    s.code_review.selected_annotation = Some(id.clone());
                    open_at_line(s, act, path.clone(), line);
                })
        })
        .collect();
    grid::Table::new(&ink, &ANNOTATION_COLS).list(
        cx,
        "code-review-ann",
        "code-review-ann-list",
        rows,
        None,
    )
}

/// The chosen finding's words in a strip over the file it points into.
fn finding_detail(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.code_review;
    let strip = match st.finding_list {
        FindingList::Hotspots => {
            let (items, _) = shown_hotspots(st);
            st.selected_hotspot
                .as_ref()
                .and_then(|(p, l)| {
                    items
                        .into_iter()
                        .find(|h| h.file_path == *p && h.line == *l)
                })
                .map(|hs| {
                    let sev = hotspot_score_severity(hs.score);
                    let (fp, line, cat) = (
                        hs.file_path.clone(),
                        hs.line,
                        hs.category.as_str().to_string(),
                    );
                    let note = format!("{}: {}", hs.rationale, truncate_chars(&hs.snippet, 120));
                    let annotate =
                        ui::button(cx, "code-review-hs-annotate", "Annotate", Kind::Quiet)
                            .icon(Builtin::Plus)
                            .on_press(move |s: &mut App, _| {
                                let c = &mut s.code_review;
                                c.ann_file_path = fp.clone();
                                c.ann_line_start = line.to_string();
                                c.ann_line_end = line.to_string();
                                c.ann_severity_idx = severity_to_index(sev);
                                c.ann_category = cat.clone();
                                c.ann_body = note.clone();
                                c.ann_error = None;
                                c.ann_dialog_open = true;
                            })
                            .build(cx);
                    ui::strip(cx, "code-review-finding-strip")
                        .child(ui::strip_head(
                            cx,
                            vec![
                                ui::tag(cx, sentence_case(sev), hotspot_score_tone(hs.score)),
                                ui::text::data(t, format!("{}:{}", hs.file_path, hs.line))
                                    .min_w(0.0)
                                    .shrink(1.0)
                                    .tooltip(format!("{}:{}", hs.file_path, hs.line)),
                            ],
                            vec![annotate],
                        ))
                        .child(ui::text::body(t, hs.rationale.as_str()))
                        .child(
                            ui::text::data_muted(t, hs.snippet.as_str())
                                .min_w(0.0)
                                .tooltip(hs.snippet.clone()),
                        )
                })
        }
        FindingList::Annotations => st
            .selected_annotation
            .as_deref()
            .and_then(|id| st.annotations.iter().find(|a| a.id == id))
            .map(|ann| {
                let del_id = ann.id.clone();
                let ann_clone = ann.clone();
                let to_variant = ui::button(
                    cx,
                    "code-review-ann-to-variant",
                    "Variant rule",
                    Kind::Quiet,
                )
                .icon(Builtin::Shield)
                .on_press(move |s: &mut App, _| {
                    let vf = VariantFindingInput::from_code_review_annotation(
                        &ann_clone,
                        ann_clone.body.clone(),
                    );
                    let c = &mut s.code_review;
                    c.variant_finding_id = vf.finding_id;
                    c.variant_title = vf.title;
                    c.variant_file_path = vf.file_path;
                    c.variant_line = vf.line.to_string();
                    c.variant_severity_idx = severity_to_index(&vf.severity);
                    c.variant_snippet = vf.sink_snippet;
                    c.tab = CodeReviewTab::Variants;
                    generate_opengrep_rule_action(s);
                })
                .build(cx);
                let delete = ui::icon_button(
                    cx,
                    "code-review-ann-delete",
                    "Delete annotation",
                    Builtin::Trash,
                )
                .on_press(move |s: &mut App, _| {
                    s.code_review.selected_annotation = None;
                    delete_annotation_action(s, del_id.clone());
                })
                .build(cx);
                let loc = format!("{}:{}-{}", ann.file_path, ann.line_start, ann.line_end);
                ui::strip(cx, "code-review-finding-strip")
                    .child(ui::strip_head(
                        cx,
                        vec![
                            ui::tag(
                                cx,
                                sentence_case(&ann.severity),
                                severity_tone(&ann.severity),
                            ),
                            ui::text::data(t, loc.clone())
                                .min_w(0.0)
                                .shrink(1.0)
                                .tooltip(loc),
                        ],
                        vec![to_variant, delete],
                    ))
                    .child(ui::text::body(t, ann.body.as_str()))
            }),
    };
    let Some(strip) = strip else {
        return ui::empty_state(
            cx,
            "code-review-finding-none",
            "No finding chosen",
            Some("Pick a finding in the list: its file opens here with the line in view."),
            None,
        );
    };
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(strip)
        .child(file_viewer(app, cx))
}

fn annotation_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.code_review;
    if !st.ann_dialog_open {
        return Vec::new();
    }
    let tk = Tokens::of(cx.theme());
    let size = Size::Regular;
    let lines = ui::controls(
        cx,
        [
            ui::field(
                cx,
                "code-review-ann-start",
                "Start line",
                st.ann_line_start.clone(),
            )
            .on_change(|s: &mut App, _, v| s.code_review.ann_line_start = v)
            .build(cx)
            .w(80.0),
            ui::field(
                cx,
                "code-review-ann-end",
                "End line",
                st.ann_line_end.clone(),
            )
            .on_change(|s: &mut App, _, v| s.code_review.ann_line_end = v)
            .build(cx)
            .w(80.0),
        ],
    );
    let rows = ui::form::rows(
        cx,
        "code-review-ann-form",
        [
            ui::form::row(
                cx,
                "code-review-ann-file-row",
                size,
                "File",
                "The path inside the repository.",
                ui::field(
                    cx,
                    "code-review-ann-file",
                    "File path",
                    st.ann_file_path.clone(),
                )
                .on_change(|s: &mut App, _, v| s.code_review.ann_file_path = v)
                .build(cx)
                .w(240.0),
            ),
            ui::form::row(
                cx,
                "code-review-ann-lines-row",
                size,
                "Lines",
                "The first and last line; leave the last empty for one line.",
                lines,
            ),
            ui::form::row(
                cx,
                "code-review-ann-severity-row",
                size,
                "Severity",
                "",
                ui::select("code-review-ann-severity", "Severity")
                    .options(SEVERITY_OPTIONS.map(sentence_case))
                    .selected(Some(st.ann_severity_idx))
                    .open(st.ann_severity_open)
                    .on_open(|s, open| s.code_review.ann_severity_open = open)
                    .on_choose(|s, idx| s.code_review.ann_severity_idx = idx)
                    .build(cx),
            ),
            ui::form::row(
                cx,
                "code-review-ann-category-row",
                size,
                "Category",
                "",
                ui::field(
                    cx,
                    "code-review-ann-category",
                    "Category",
                    st.ann_category.clone(),
                )
                .on_change(|s: &mut App, _, v| s.code_review.ann_category = v)
                .build(cx)
                .w(240.0),
            ),
            ui::form::stacked(
                cx,
                "code-review-ann-body-row",
                "Note",
                "",
                ui::text_area("code-review-ann-body", "Note", st.ann_body.clone())
                    .placeholder("What a reviewer should know about these lines…")
                    .min_height(96.0)
                    .on_change(|s: &mut App, _, v| s.code_review.ann_body = v)
                    .build(cx),
            ),
        ],
    );
    let body = col()
        .key("code-review-ann-dialog-body")
        .w_full()
        .gap(tk.block)
        .child(rows)
        .children(st.ann_error.as_ref().map(|err| {
            Banner::callout("code-review-ann-error", Tone::Danger, err.clone()).build(cx)
        }))
        .child(ui::dialog_footer(
            cx,
            vec![
                ui::button(cx, "code-review-ann-cancel", "Cancel", Kind::Ghost)
                    .on_press(|s: &mut App, _| s.code_review.ann_dialog_open = false)
                    .build(cx),
                ui::button(cx, "code-review-ann-save", "Save annotation", Kind::Primary)
                    .on_press(|s: &mut App, _| create_annotation_action(s))
                    .build(cx),
            ],
        ));
    Dialog::new("code-review-ann-dialog", "Annotate")
        .size(DIALOG_W)
        .close_label("Close")
        .child(body)
        .initial_focus("code-review-ann-body:area")
        .on_dismiss(|s: &mut App, _| s.code_review.ann_dialog_open = false)
        .build(cx)
        .into()
}

// ---- Variants (W13): routes, the rule and its sweep ---------------------------------------

const ROUTE_COLS: [grid::Col<'static>; 5] = [
    grid::Col::text("Method", 72.0),
    grid::Col::fill("Path", 120.0),
    grid::Col::text("Framework", 88.0),
    grid::Col::num("Traffic", 64.0),
    grid::Col::num("Assets", 56.0),
];

const SWEEP_COLS: [grid::Col<'static>; 3] = [
    grid::Col::text("Kind", 88.0),
    grid::Col::fill("Location", 160.0),
    grid::Col::text("Pattern", 160.0),
];

fn view_variants(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.code_review;
    let routes_caption = if st.routes.len() > MAX_ROUTE_ROWS {
        format!("{MAX_ROUTE_ROWS} of {} routes", st.routes.len())
    } else {
        format!("{} routes", st.routes.len())
    };
    let routes = ui::region(
        cx,
        "code-review-routes-pane",
        "Routes",
        vec![ui::text::caption(t, routes_caption)],
        routes_body(app, cx),
    );

    let edit = ui::button(cx, "code-review-variant-edit", "Edit finding", Kind::Quiet)
        .icon(Builtin::Pencil)
        .on_press(|s: &mut App, _| s.code_review.rule_dialog_open = true)
        .build(cx);
    let mut trailing = Vec::new();
    if let Some(rule) = &st.generated_rule {
        trailing.push(ui::text::caption(
            t,
            format!("{}, {}", rule.sink_kind.as_str(), rule.languages.join(", ")),
        ));
    }
    trailing.push(edit);
    if let Some(rule) = &st.generated_rule {
        let yaml = rule.yaml.clone();
        trailing.push(
            ui::icon_button(
                cx,
                "code-review-variant-copy-yaml",
                "Copy YAML",
                Builtin::Copy,
            )
            .on_press(move |s: &mut App, act: &mut Act| {
                act.copy(yaml.clone());
                s.toast(Tone::Success, "Copied Opengrep YAML rule.");
            })
            .build(cx)
            .tooltip("Copy YAML"),
        );
    }
    let rule_body = if let Some(err) = &st.variant_error {
        ui::error_state(cx, "code-review-variant-error", err, |s: &mut App, _| {
            generate_opengrep_rule_action(s)
        })
    } else if let Some(rule) = &st.generated_rule {
        let editor = CodeEditor::new(
            "code-review-variant-yaml-view",
            "Generated Opengrep YAML rule",
            rule.yaml.clone(),
        )
        .language("yaml")
        .read_only(true);
        ui::code_editor(cx, "code-review-variant-yaml", editor)
    } else {
        ui::empty_state(
            cx,
            "code-review-variant-empty",
            "No rule yet",
            Some(
                "Describe the confirmed finding, then generate its Opengrep rule from the header.",
            ),
            None,
        )
    };
    let rule_title = st
        .generated_rule
        .as_ref()
        .map_or("Rule", |r| r.rule_id.as_str());
    let mut rule = col()
        .key("code-review-variant-pane")
        .min_w(0.0)
        .child(ui::section_header(
            cx,
            "code-review-variant-head",
            rule_title,
            trailing,
        ))
        .child(rule_body);
    if st.variant_busy || st.sweep_report.is_some() {
        rule = rule.child(ui::divider(t)).child(sweep_region(app, cx));
    }
    split(
        app,
        cx,
        "code-review-variants-body",
        (grid::cols_w(&ROUTE_COLS), 0.0),
        (routes, rule),
    )
}

fn routes_body(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.code_review;
    if st.routes_busy {
        return ui::loading_state(cx, "code-review-routes-loading", "Extracting routes…");
    }
    if let Some(err) = &st.routes_error {
        return ui::error_state(cx, "code-review-routes-error", err, |s: &mut App, _| {
            extract_and_correlate_routes_action(s)
        });
    }
    let Some(index) = &st.route_index else {
        return ui::empty_state(
            cx,
            "code-review-routes-empty",
            "No routes yet",
            Some("Extract the repository's routes to match them with captured traffic and assets."),
            Some(
                ui::button(
                    cx,
                    "code-review-routes-extract-inline",
                    "Extract routes",
                    Kind::Quiet,
                )
                .icon(Builtin::Refresh)
                .on_press(|s: &mut App, _| extract_and_correlate_routes_action(s))
                .build(cx),
            ),
        );
    };
    if index.correlations.is_empty() {
        return ui::empty_state(
            cx,
            "code-review-routes-none",
            "No routes found",
            Some(
                "Supported: Express, Fastify, Next.js, Axum, Actix, Rocket, FastAPI, Flask, Django, Go net/http, Gin, Chi and Spring.",
            ),
            None,
        );
    }
    let rows = index
        .correlations
        .iter()
        .take(MAX_ROUTE_ROWS)
        .enumerate()
        .map(|(idx, corr)| {
            let r = &corr.route;
            grid::Table::new(&ink, &ROUTE_COLS)
                .row(
                    st.selected_route == Some(idx),
                    vec![
                        Some(ui::text::method(t, &r.method.to_string())),
                        Some(grid::mono(&ink, r.normalized_path.clone(), ink.body)),
                        Some(grid::words(
                            &ink,
                            r.framework.as_str().to_string(),
                            ink.body,
                        )),
                        Some(grid::figure(&ink, corr.matched_traffic.len().to_string())),
                        Some(grid::figure(&ink, corr.matched_assets.len().to_string())),
                    ],
                )
                .key(format!("code-review-route-{idx}"))
                .on_press(move |s: &mut App| s.code_review.selected_route = Some(idx))
        })
        .collect();
    let table = grid::Table::new(&ink, &ROUTE_COLS).list(
        cx,
        "code-review-routes",
        "code-review-routes-scroll",
        rows,
        None,
    );
    let Some(corr) = st.selected_route.and_then(|i| index.correlations.get(i)) else {
        return table;
    };
    let loc = format!("{}:{}", corr.route.file_path, corr.route.line);
    let mut strip = ui::strip(cx, "code-review-route-detail")
        .child(ui::text::data(t, loc.clone()).min_w(0.0).tooltip(loc));
    if corr.matched_traffic.is_empty() {
        strip = strip.child(
            ui::text::body(t, "No captured traffic matches this route.").color(t.colors.text_muted),
        );
    }
    for tm in corr.matched_traffic.iter().take(3) {
        let hit = format!(
            "Request {}: {} {}{}, status {}, {}% confidence",
            tm.traffic_id, tm.method, tm.host, tm.raw_path, tm.status_code, tm.confidence
        );
        strip = strip.child(ui::text::caption(t, hit.clone()).min_w(0.0).tooltip(hit));
    }
    over(app, cx, "code-review-route-split", table, strip)
}

fn sweep_region(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.code_review;
    let (caption, body) = match &st.sweep_report {
        _ if st.variant_busy => (
            String::new(),
            ui::loading_state(cx, "code-review-sweep-loading", "Sweeping the repository…"),
        ),
        Some(report) => {
            let caption = format!(
                "{} variants, {} origin, {} files scanned",
                report.variant_matches, report.origin_matches, report.files_scanned
            );
            let body = if report.matches.is_empty() {
                ui::empty_state(
                    cx,
                    "code-review-sweep-clean",
                    "No variants",
                    Some("No sink in the scanned files matches the rule."),
                    None,
                )
            } else {
                let rows = report
                    .matches
                    .iter()
                    .take(100)
                    .enumerate()
                    .map(|(idx, m)| {
                        let (kind, tone) = if m.is_origin {
                            ("Origin", Tone::Neutral)
                        } else {
                            ("Variant", Tone::Danger)
                        };
                        grid::Table::new(&ink, &SWEEP_COLS)
                            .row(
                                false,
                                vec![
                                    Some(ui::tag(cx, kind.to_string(), tone)),
                                    Some(grid::mono(
                                        &ink,
                                        format!("{}:{}", m.file_path, m.line),
                                        ink.body,
                                    )),
                                    Some(grid::mono(&ink, m.matched_pattern.clone(), ink.body)),
                                ],
                            )
                            .key(format!("code-review-sweep-match-{idx}"))
                            .tooltip(m.snippet.clone())
                    })
                    .collect();
                grid::Table::new(&ink, &SWEEP_COLS).list(
                    cx,
                    "code-review-sweep",
                    "code-review-sweep-scroll",
                    rows,
                    None,
                )
            };
            (caption, body)
        }
        None => (String::new(), el()),
    };
    ui::region(
        cx,
        "code-review-sweep-results",
        "Sweep results",
        vec![ui::text::caption(t, caption)],
        body,
    )
    .w_full()
    .grow(1.0)
    .h(0.0)
}

fn rule_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.code_review;
    if !st.rule_dialog_open {
        return Vec::new();
    }
    let tk = Tokens::of(cx.theme());
    let size = Size::Regular;
    let text_row =
        |key: &str, label: &str, help: &str, value: &str, w: f32, set: fn(&mut State, String)| {
            ui::form::row(
                cx,
                &format!("{key}-row"),
                size,
                label,
                help,
                ui::field(cx, key, label, value.to_string())
                    .on_change(move |s: &mut App, _, v| set(&mut s.code_review, v))
                    .build(cx)
                    .w(w),
            )
        };
    let rows = ui::form::rows(
        cx,
        "code-review-variant-form",
        [
            text_row(
                "code-review-variant-id",
                "Finding ID",
                "",
                &st.variant_finding_id,
                160.0,
                |s, v| s.variant_finding_id = v,
            ),
            text_row(
                "code-review-variant-title",
                "Title",
                "",
                &st.variant_title,
                240.0,
                |s, v| s.variant_title = v,
            ),
            text_row(
                "code-review-variant-file",
                "File",
                "Where the finding was confirmed.",
                &st.variant_file_path,
                240.0,
                |s, v| s.variant_file_path = v,
            ),
            text_row(
                "code-review-variant-line",
                "Line",
                "",
                &st.variant_line,
                80.0,
                |s, v| s.variant_line = v,
            ),
            ui::form::row(
                cx,
                "code-review-variant-sev-row",
                size,
                "Severity",
                "",
                ui::select("code-review-variant-sev", "Severity")
                    .options(SEVERITY_OPTIONS.map(sentence_case))
                    .selected(Some(st.variant_severity_idx))
                    .open(st.variant_severity_open)
                    .on_open(|s, open| s.code_review.variant_severity_open = open)
                    .on_choose(|s, idx| s.code_review.variant_severity_idx = idx)
                    .build(cx),
            ),
            ui::form::row(
                cx,
                "code-review-variant-sink-row",
                size,
                "Sink family",
                "The kind of sink the rule looks for.",
                ui::select("code-review-variant-sink", "Sink family")
                    .options(SINK_KIND_OPTIONS)
                    .selected(Some(st.variant_sink_idx))
                    .open(st.variant_sink_open)
                    .on_open(|s, open| s.code_review.variant_sink_open = open)
                    .on_choose(|s, idx| s.code_review.variant_sink_idx = idx)
                    .build(cx),
            ),
            ui::form::stacked(
                cx,
                "code-review-variant-snippet-row",
                "Sink snippet",
                "The vulnerable call as it appears in the code.",
                ui::text_area(
                    "code-review-variant-snippet",
                    "Sink snippet",
                    st.variant_snippet.clone(),
                )
                .mono()
                .min_height(64.0)
                .on_change(|s: &mut App, _, v| s.code_review.variant_snippet = v)
                .build(cx),
            ),
        ],
    );
    let body = col()
        .key("code-review-variant-dialog-body")
        .w_full()
        .gap(tk.block)
        .child(rows)
        .children(st.variant_error.as_ref().map(|err| {
            Banner::callout(
                "code-review-variant-dialog-error",
                Tone::Danger,
                err.clone(),
            )
            .build(cx)
        }))
        .child(ui::dialog_footer(
            cx,
            vec![
                ui::button(cx, "code-review-variant-cancel", "Cancel", Kind::Ghost)
                    .on_press(|s: &mut App, _| s.code_review.rule_dialog_open = false)
                    .build(cx),
                ui::button(
                    cx,
                    "code-review-variant-dialog-generate",
                    "Generate rule",
                    Kind::Primary,
                )
                .on_press(|s: &mut App, _| generate_opengrep_rule_action(s))
                .build(cx),
            ],
        ));
    Dialog::new("code-review-variant-dialog", "Confirmed finding")
        .size(DIALOG_W)
        .close_label("Close")
        .child(body)
        .initial_focus("code-review-variant-title:input")
        .on_dismiss(|s: &mut App, _| s.code_review.rule_dialog_open = false)
        .build(cx)
        .into()
}

// ---- Triage (W14) -------------------------------------------------------------------------

fn load_triage_sample(app: &mut App, sample: &str) {
    app.code_review.triage_source_idx = 0;
    app.code_review.triage_input = sample.to_string();
    run_triage_queue_action(app);
}

fn triage_toolbar(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    let st = &app.code_review;
    let source = ui::select("code-review-triage-source", "Intake format")
        .options(TRIAGE_SOURCE_OPTIONS)
        .selected(Some(st.triage_source_idx))
        .open(st.triage_source_open)
        .on_open(|s, open| s.code_review.triage_source_open = open)
        .on_choose(|s, idx| s.code_review.triage_source_idx = idx)
        .build(cx);
    let markdown = export_triage_queue_markdown(&st.triage_queue);
    let csv = export_triage_queue_csv(&st.triage_queue);
    ui::toolbar("code-review-toolbar", pane_w)
        .start(Item::new(source, 160.0))
        .more(
            MenuOption::new("Load HackerOne sample")
                .on_press(|s: &mut App, _| load_triage_sample(s, SAMPLE_HACKERONE_JSON)),
        )
        .more(
            MenuOption::new("Load Bugcrowd sample")
                .on_press(|s: &mut App, _| load_triage_sample(s, SAMPLE_BUGCROWD_JSON)),
        )
        .more(
            MenuOption::new("Load SARIF sample")
                .on_press(|s: &mut App, _| load_triage_sample(s, SAMPLE_SARIF_JSON)),
        )
        .more(MenuOption::separator())
        .more(
            MenuOption::new("Copy queue as Markdown")
                .icon(Builtin::Copy)
                .on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(markdown.clone());
                    s.toast(Tone::Success, "Copied the triage queue as Markdown.");
                }),
        )
        .more(
            MenuOption::new("Copy queue as CSV")
                .icon(Builtin::Copy)
                .on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(csv.clone());
                    s.toast(Tone::Success, "Copied the triage queue as CSV.");
                }),
        )
        .build(app, cx)
}

const TRIAGE_COLS: [grid::Col<'static>; 5] = [
    grid::Col::text("Priority", 88.0),
    grid::Col::text("Severity", 88.0),
    grid::Col::text("SLA", 120.0),
    grid::Col::num("EPSS", 64.0),
    grid::Col::fill("Title", 140.0),
];

fn view_triage(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.code_review;
    let intake = ui::region(
        cx,
        "code-review-triage-input-pane",
        "Intake",
        Vec::new(),
        ui::text_area(
            "code-review-triage-json",
            "Intake JSON",
            st.triage_input.clone(),
        )
        .placeholder("Paste HackerOne, Bugcrowd or SARIF 2.1.0 JSON…")
        .mono()
        .fill()
        .on_change(|s: &mut App, _, v| s.code_review.triage_input = v)
        .build(cx),
    );
    let view_tabs = ui::segmented(
        "code-review-triage-view",
        "Queue view",
        ["Queue", "Markdown", "CSV"],
    )
    .selected(Some(match st.triage_view {
        TriageView::Queue => 0,
        TriageView::Markdown => 1,
        TriageView::Csv => 2,
    }))
    .on_select(|s, _, idx| {
        s.code_review.triage_view = match idx {
            1 => TriageView::Markdown,
            2 => TriageView::Csv,
            _ => TriageView::Queue,
        };
        s.code_review.triage_view_open = false;
    })
    .fold(size, st.triage_view_open, |s, open| {
        s.code_review.triage_view_open = open;
    })
    .build(cx);
    let queue = ui::region(
        cx,
        "code-review-triage-pane",
        "Queue",
        vec![view_tabs],
        triage_body(app, cx),
    );
    split(
        app,
        cx,
        "code-review-triage-body",
        (240.0, grid::cols_w(&TRIAGE_COLS)),
        (intake, queue),
    )
}

fn triage_body(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.code_review;
    if let Some(err) = &st.triage_error {
        return ui::error_state(cx, "code-review-triage-error", err, |s: &mut App, _| {
            run_triage_queue_action(s)
        });
    }
    if st.triage_queue.is_empty() {
        return ui::empty_state(
            cx,
            "code-review-triage-empty",
            "No reports queued",
            Some("Paste reports as JSON, then build the queue from the header."),
            None,
        );
    }
    match st.triage_view {
        TriageView::Markdown => {
            let text = export_triage_queue_markdown(&st.triage_queue);
            let version = ui::text_version(&text);
            return ui::code_view("code-review-triage-export", text, version).build(cx);
        }
        TriageView::Csv => {
            let text = export_triage_queue_csv(&st.triage_queue);
            let version = ui::text_version(&text);
            return ui::code_view("code-review-triage-export", text, version).build(cx);
        }
        TriageView::Queue => {}
    }
    let rows = st
        .triage_queue
        .iter()
        .enumerate()
        .map(|(idx, entry)| {
            let f = &entry.finding;
            grid::Table::new(&ink, &TRIAGE_COLS)
                .row(
                    st.selected_triage == Some(idx),
                    vec![
                        Some(ui::tag(
                            cx,
                            entry.priority.tier.as_str().to_string(),
                            priority_tier_tone(entry.priority.tier),
                        )),
                        Some(ui::tag(
                            cx,
                            sentence_case(f.severity.as_str()),
                            triage_severity_tone(f.severity),
                        )),
                        Some(ui::tag(
                            cx,
                            sla_words(entry.sla.status),
                            sla_status_tone(entry.sla.status),
                        )),
                        f.epss_score
                            .map(|v| grid::figure(&ink, format!("{:.0}%", v * 100.0))),
                        Some(grid::words(&ink, f.title.clone(), ink.body)),
                    ],
                )
                .key(format!("code-review-triage-card-{idx}"))
                .on_press(move |s: &mut App| s.code_review.selected_triage = Some(idx))
        })
        .collect();
    let table = grid::Table::new(&ink, &TRIAGE_COLS).list(
        cx,
        "code-review-triage",
        "code-review-triage-list",
        rows,
        None,
    );
    let Some(entry) = st.selected_triage.and_then(|i| st.triage_queue.get(i)) else {
        return table;
    };
    let f = &entry.finding;
    let mut refs: Vec<String> = Vec::new();
    if f.in_kev {
        refs.push("CISA KEV".to_string());
    }
    refs.extend(f.cwe_ids.iter().cloned());
    refs.extend(f.cve_ids.iter().cloned());
    let mut strip = ui::strip(cx, "code-review-triage-detail")
        .child(ui::strip_head(
            cx,
            vec![
                ui::text::data_muted(t, f.id.as_str()).tooltip(f.id.clone()),
                ui::text::body_strong(t, f.title.as_str())
                    .min_w(0.0)
                    .shrink(1.0)
                    .tooltip(f.title.clone()),
            ],
            Vec::new(),
        ))
        .child(ui::text::body(t, truncate_chars(&f.description, 400)));
    if !refs.is_empty() {
        let words = refs.join(", ");
        strip = strip.child(
            ui::text::caption(t, words.clone())
                .min_w(0.0)
                .tooltip(words),
        );
    }
    strip = strip.child(ui::text::caption(
        t,
        format!("Source: {}", f.source.as_str()),
    ));
    if !f.sanitization_warnings.is_empty() {
        let warn = format!("Sanitized: {}", f.sanitization_warnings.join("; "));
        strip = strip.child(ui::text::caption(t, warn.clone()).min_w(0.0).tooltip(warn));
    }
    over(app, cx, "code-review-triage-split", table, strip)
}

// ---- Threat model (W14) -------------------------------------------------------------------

fn load_arch_sample(app: &mut App, sample: &str) {
    app.code_review.arch_input = sample.to_string();
    run_threat_model_action(app);
}

fn threat_toolbar(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    let st = &app.code_review;
    let mut bar = ui::toolbar("code-review-toolbar", pane_w)
        .more(
            MenuOption::new("Load AI and web sample")
                .on_press(|s: &mut App, _| load_arch_sample(s, SAMPLE_ARCH_AI_JSON)),
        )
        .more(
            MenuOption::new("Load web API sample")
                .on_press(|s: &mut App, _| load_arch_sample(s, SAMPLE_ARCH_WEB_JSON)),
        );
    if let Some(report) = &st.threat_report {
        let (mermaid, md) = (report.mermaid_dfd.clone(), report.summary_markdown.clone());
        let summary = format!(
            "{} STRIDE and {} ATLAS threats",
            report.stride_checklist.len(),
            report.atlas_checklist.len()
        );
        let w = ui::text_w(Tokens::of(cx.theme()).text.caption.size, &summary);
        bar = bar
            .start(Item::new(ui::text::caption(cx.theme(), summary), w))
            .more(MenuOption::separator())
            .more(
                MenuOption::new("Copy Mermaid diagram")
                    .icon(Builtin::Copy)
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(mermaid.clone());
                        s.toast(Tone::Success, "Copied the Mermaid data-flow diagram.");
                    }),
            )
            .more(
                MenuOption::new("Copy Markdown report")
                    .icon(Builtin::Copy)
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(md.clone());
                        s.toast(Tone::Success, "Copied the STRIDE and ATLAS report.");
                    }),
            );
    }
    bar.build(app, cx)
}

const THREAT_COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("Threat", 120.0),
    grid::Col::text("Severity", 88.0),
    grid::Col::text("Target", 120.0),
    grid::Col::fill("Title", 140.0),
];

fn view_threat(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.code_review;
    let arch = ui::region(
        cx,
        "code-review-arch-input-pane",
        "Architecture",
        Vec::new(),
        ui::text_area(
            "code-review-arch-json",
            "Architecture JSON",
            st.arch_input.clone(),
        )
        .placeholder("Paste the components, trust zones and flows as JSON…")
        .mono()
        .fill()
        .on_change(|s: &mut App, _, v| s.code_review.arch_input = v)
        .build(cx),
    );
    let view_tabs = ui::segmented(
        "code-review-threat-preview-mode",
        "Threat model view",
        ["Checklist", "Mermaid", "Markdown"],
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
    let title = st
        .threat_report
        .as_ref()
        .map_or("Threats", |r| r.system_name.as_str());
    let threats = ui::region(
        cx,
        "code-review-threat-pane",
        title,
        vec![view_tabs],
        threat_body(app, cx),
    );
    split(
        app,
        cx,
        "code-review-threat-body",
        (240.0, grid::cols_w(&THREAT_COLS)),
        (arch, threats),
    )
}

fn threat_body(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.code_review;
    if let Some(err) = &st.threat_error {
        return ui::error_state(cx, "code-review-threat-error", err, |s: &mut App, _| {
            run_threat_model_action(s)
        });
    }
    let Some(report) = &st.threat_report else {
        return ui::empty_state(
            cx,
            "code-review-threat-empty",
            "No threat model yet",
            Some("Paste the architecture as JSON, then generate the model from the header."),
            None,
        );
    };
    match st.threat_preview_mode {
        ThreatPreviewMode::Mermaid => {
            let version = ui::text_version(&report.mermaid_dfd);
            return ui::code_view(
                "code-review-mermaid-code",
                report.mermaid_dfd.clone(),
                version,
            )
            .build(cx);
        }
        ThreatPreviewMode::Markdown => {
            let version = ui::text_version(&report.summary_markdown);
            return ui::code_view(
                "code-review-threat-md-code",
                report.summary_markdown.clone(),
                version,
            )
            .build(cx);
        }
        ThreatPreviewMode::Checklist => {}
    }
    let atlas = report
        .atlas_checklist
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let pick = ThreatRow::Atlas(idx);
            grid::Table::new(&ink, &THREAT_COLS)
                .row(
                    st.selected_threat == Some(pick),
                    vec![
                        Some(grid::mono(&ink, item.technique_id.clone(), ink.body)),
                        Some(ui::tag(
                            cx,
                            sentence_case(item.severity.as_str()),
                            threat_severity_tone(item.severity),
                        )),
                        Some(grid::mono(&ink, item.component_id.clone(), ink.body)),
                        Some(grid::words(&ink, item.title.clone(), ink.body)),
                    ],
                )
                .key(format!("code-review-atlas-{idx}"))
                .on_press(move |s: &mut App| s.code_review.selected_threat = Some(pick))
        });
    let stride = report
        .stride_checklist
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let pick = ThreatRow::Stride(idx);
            grid::Table::new(&ink, &THREAT_COLS)
                .row(
                    st.selected_threat == Some(pick),
                    vec![
                        Some(grid::words(
                            &ink,
                            item.category.display_name().to_string(),
                            ink.body,
                        )),
                        Some(ui::tag(
                            cx,
                            sentence_case(item.severity.as_str()),
                            threat_severity_tone(item.severity),
                        )),
                        Some(grid::mono(&ink, item.target_id.clone(), ink.body)),
                        Some(grid::words(&ink, item.title.clone(), ink.body)),
                    ],
                )
                .key(format!("code-review-stride-{idx}"))
                .on_press(move |s: &mut App| s.code_review.selected_threat = Some(pick))
        });
    let table = grid::Table::new(&ink, &THREAT_COLS).list(
        cx,
        "code-review-threats",
        "code-review-threat-results",
        atlas.chain(stride).collect(),
        None,
    );
    let detail = match st.selected_threat {
        Some(ThreatRow::Atlas(i)) => report.atlas_checklist.get(i).map(|item| {
            (
                format!("{}: {}", item.technique_name, item.title),
                item.rationale.as_str(),
                item.mitigation.as_str(),
                false,
            )
        }),
        Some(ThreatRow::Stride(i)) => report.stride_checklist.get(i).map(|item| {
            (
                item.title.clone(),
                item.rationale.as_str(),
                item.mitigation.as_str(),
                item.crosses_trust_boundary,
            )
        }),
        None => None,
    };
    let Some((title, rationale, mitigation, boundary)) = detail else {
        return table;
    };
    let mut strip = ui::strip(cx, "code-review-threat-detail")
        .child(
            ui::text::body_strong(t, title.clone())
                .min_w(0.0)
                .tooltip(title),
        )
        .child(ui::text::body(t, rationale));
    if boundary {
        strip = strip.child(ui::text::caption(t, "Crosses a trust boundary."));
    }
    let mitigation = format!("Mitigation: {mitigation}");
    strip = strip.child(
        ui::text::caption(t, mitigation.clone())
            .min_w(0.0)
            .tooltip(mitigation),
    );
    over(app, cx, "code-review-threat-split", table, strip)
}

/// The file viewer is on screen: Review, with a file open.
pub(crate) fn find_viewer(app: &App) -> bool {
    app.code_review.tab == CodeReviewTab::Review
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
