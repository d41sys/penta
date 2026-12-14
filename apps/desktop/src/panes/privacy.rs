//! Native Privacy & DSAR (`W18`) pane.
//!
//! Wires directly in-process to real Rust crate APIs with zero mocks:
//! - `penta_protect::privacy_lineage`: Multi-surface Shadow-PII & Data-Flow Lineage across
//!   SQL DDL, S3, BigQuery, Snowflake, source artifacts, and HTTP/LLM payloads; 7-category
//!   LINDDUN threat matrix; AI training-data governance alerts (EU AI Act Art. 10 / GDPR Art. 5 & 25);
//!   and sanitized Mermaid DFD generation.
//! - `penta_proxy::privacy_audit`: Pre-consent tracker beacon, non-essential tracking cookie,
//!   URL query & `Referer` PII leak, fingerprinting telemetry, and quasi-identifier auditor; plus
//!   live scoped DSAR Right-to-Erasure verification (`verify_dsar_erasure`) gated by the active
//!   workspace's `ScopePolicy`, `WorkspaceStore`, `BlobStore`, and `EventBus` with domain-separated
//!   BLAKE3 receipts.
//! - `penta_core::privacy_export`: Interactive ROPA (GDPR Art. 30), DPIA (GDPR Art. 35 / LINDDUN),
//!   Multi-Framework Regulatory Evidence Pack JSON, and XSS-safe standalone HTML exporters behind
//!   a mandatory redaction gate covering `GDPR`, `CCPA/CPRA`, `HIPAA`, `ISO/IEC 27701`, and `EU AI Act`.
//! - `penta_workflow::catalog`: Live `W18` (`privacy-lineage-dsar-audit`) approval-gated workflow DAG.

use std::sync::Arc;

use penta_core::{
    DpiaRiskItem, DsarSummary, HeaderList, LinddunCategory as ExportLinddunCategory,
    PrivacyEvidencePackInput, PrivacyFramework, PrivacyRiskLevel, RedactedPrivacyExport,
    RegulatoryControlMapping, RopaActivity, build_regulatory_control_mappings,
    export_dpia_markdown, export_privacy_pack_html, export_regulatory_evidence_pack_json,
    export_ropa_markdown,
};
use penta_policy::ActionRisk;
use penta_protect::{
    ConsentBasis, LinddunCategory as LineageLinddunCategory, PiiCategory, PrivacyFinding,
    PrivacyLineageInput, PrivacyLineageReport, PrivacySeverity as LineageSeverity,
    PrivacySurfaceInput, SchemaColumn, SchemaKind, SchemaTable, TrafficDirection,
    analyze_privacy_lineage, parse_privacy_lineage_input_json,
};
use penta_proxy::{
    DsarSurfaceStatus, DsarVerdict, DsarVerificationReport, DsarVerifyConfig,
    PreConsentAuditReport, PreConsentExchange, PrivacyFindingCategory,
    PrivacySeverity as AuditSeverity, audit_pre_consent_traffic, verify_dsar_erasure,
};
use penta_workflow::{WorkflowNodeKind, WorkflowSpec, find_builtin_workflow};
use weft::kit::{CodeEditor, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, TextAlign, col, row};

use crate::App;
use crate::panes::Pane;
use crate::ui::tool::{
    detail, note, option_row, preview, region, result_scroll, select_w, summary, tone_ink,
};
use crate::ui::{self, FadeScroll, Item, Kind, Tokens, grid, space};

const TAB_LABELS: [&str; 3] = [
    "Shadow PII and LINDDUN",
    "Trackers and erasure",
    "ROPA and DPIA exports",
];

const TRACKERS_VIEW_LABELS: [&str; 2] = ["Pre-consent traffic", "Erasure check"];

const DSAR_METHODS: [&str; 4] = ["DELETE", "POST", "PUT", "PATCH"];

const EXPORT_FORMAT_LABELS: [&str; 4] = [
    "ROPA Markdown",
    "DPIA Markdown",
    "Regulatory JSON",
    "Safe HTML",
];

const W18_WORKFLOW_ID: &str = "privacy-lineage-dsar-audit";

// ---- Domain Selectors ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrivacyTab {
    #[default]
    Lineage,
    TrackersDsar,
    Exports,
}

impl PrivacyTab {
    fn index(self) -> usize {
        match self {
            Self::Lineage => 0,
            Self::TrackersDsar => 1,
            Self::Exports => 2,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::TrackersDsar,
            2 => Self::Exports,
            _ => Self::Lineage,
        }
    }
}

/// What the trackers section checks: traffic sent before consent, or a subject's erasure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrackersView {
    #[default]
    PreConsent,
    Erasure,
}

impl TrackersView {
    fn index(self) -> usize {
        match self {
            Self::PreConsent => 0,
            Self::Erasure => 1,
        }
    }

    fn from_index(idx: usize) -> Self {
        if idx == 1 {
            Self::Erasure
        } else {
            Self::PreConsent
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExportPreviewFormat {
    #[default]
    RopaMarkdown,
    DpiaMarkdown,
    RegulatoryJson,
    SafeHtml,
}

impl ExportPreviewFormat {
    fn index(self) -> usize {
        match self {
            Self::RopaMarkdown => 0,
            Self::DpiaMarkdown => 1,
            Self::RegulatoryJson => 2,
            Self::SafeHtml => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::DpiaMarkdown,
            2 => Self::RegulatoryJson,
            3 => Self::SafeHtml,
            _ => Self::RopaMarkdown,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::RopaMarkdown => "ROPA Markdown",
            Self::DpiaMarkdown => "DPIA Markdown",
            Self::RegulatoryJson => "regulatory evidence pack JSON",
            Self::SafeHtml => "standalone HTML evidence pack",
        }
    }
}

// ---- Deterministic Built-in Samples & Parsers ---------------------------------------------

/// Deterministic multi-surface Shadow-PII & LINDDUN sample covering SQL DDL, S3, BigQuery
/// (with AI training-data governance alert), Snowflake, SourceArtifact, and HTTP/LLM payload.
#[must_use]
pub fn sample_privacy_lineage_json(hardened: bool) -> String {
    let input = if hardened {
        PrivacyLineageInput {
            workspace_name: Some("acme-privacy-hardened".to_string()),
            surfaces: vec![
                PrivacySurfaceInput::DataStoreSchema {
                    kind: SchemaKind::SqlDdl,
                    store_name: "vault_tokenized_pg".to_string(),
                    tables: Vec::new(),
                    raw_ddl: Some(
                        "CREATE TABLE accounts (account_id UUID, email_hash TEXT);".to_string(),
                    ),
                    tags: vec!["tokenized".to_string(), "masked".to_string()],
                    encrypted_at_rest: true,
                    retention_days: Some(90),
                    used_for_ai_training: false,
                    consent_basis: ConsentBasis::Anonymized,
                    upstream_source: Some("service:identity_vault".to_string()),
                },
                PrivacySurfaceInput::DataStoreSchema {
                    kind: SchemaKind::BigQuery,
                    store_name: "ml_clean_features".to_string(),
                    tables: vec![SchemaTable {
                        name: "cohort_aggregates".to_string(),
                        tags: vec!["anonymized".to_string()],
                        columns: vec![
                            SchemaColumn {
                                name: "cohort_id".to_string(),
                                data_type: Some("STRING".to_string()),
                                masked: true,
                                tags: vec!["masked".to_string()],
                            },
                            SchemaColumn {
                                name: "event_count".to_string(),
                                data_type: Some("INT64".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                        ],
                    }],
                    raw_ddl: None,
                    tags: vec!["anonymized".to_string()],
                    encrypted_at_rest: true,
                    retention_days: Some(180),
                    used_for_ai_training: true,
                    consent_basis: ConsentBasis::Anonymized,
                    upstream_source: Some("pipeline:dp_aggregator".to_string()),
                },
            ],
        }
    } else {
        PrivacyLineageInput {
            workspace_name: Some("acme-commerce-prod".to_string()),
            surfaces: vec![
                PrivacySurfaceInput::DataStoreSchema {
                    kind: SchemaKind::SqlDdl,
                    store_name: "orders_core_pg".to_string(),
                    tables: Vec::new(),
                    raw_ddl: Some(
                        "CREATE TABLE customers (customer_id INT, email VARCHAR(255), ssn VARCHAR(11), phone_number VARCHAR(32), date_of_birth DATE);"
                            .to_string(),
                    ),
                    tags: vec!["prod".to_string()],
                    encrypted_at_rest: false,
                    retention_days: None,
                    used_for_ai_training: false,
                    consent_basis: ConsentBasis::Unknown,
                    upstream_source: Some("service:checkout_api".to_string()),
                },
                PrivacySurfaceInput::DataStoreSchema {
                    kind: SchemaKind::S3Bucket,
                    store_name: "analytics-raw-exports-prod".to_string(),
                    tables: vec![SchemaTable {
                        name: "daily_customer_dump".to_string(),
                        tags: Vec::new(),
                        columns: vec![
                            SchemaColumn {
                                name: "customer_email".to_string(),
                                data_type: Some("string".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                            SchemaColumn {
                                name: "credit_card_number".to_string(),
                                data_type: Some("string".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                        ],
                    }],
                    raw_ddl: None,
                    tags: vec!["public-read".to_string()],
                    encrypted_at_rest: false,
                    retention_days: Some(0),
                    used_for_ai_training: false,
                    consent_basis: ConsentBasis::None,
                    upstream_source: Some("pipeline:nightly_etl".to_string()),
                },
                PrivacySurfaceInput::DataStoreSchema {
                    kind: SchemaKind::BigQuery,
                    store_name: "ai_lake.patient_support_corpus".to_string(),
                    tables: vec![SchemaTable {
                        name: "support_tickets".to_string(),
                        tags: Vec::new(),
                        columns: vec![
                            SchemaColumn {
                                name: "medical_record_id".to_string(),
                                data_type: Some("STRING".to_string()),
                                masked: false,
                                tags: vec!["phi".to_string()],
                            },
                            SchemaColumn {
                                name: "user_email".to_string(),
                                data_type: Some("STRING".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                            SchemaColumn {
                                name: "biometric_template".to_string(),
                                data_type: Some("BYTES".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                        ],
                    }],
                    raw_ddl: None,
                    tags: vec!["ml-training".to_string()],
                    encrypted_at_rest: true,
                    retention_days: Some(3650),
                    used_for_ai_training: true,
                    consent_basis: ConsentBasis::Unknown,
                    upstream_source: Some("service:support_ingest".to_string()),
                },
                PrivacySurfaceInput::DataStoreSchema {
                    kind: SchemaKind::Snowflake,
                    store_name: "finance_dw.payouts".to_string(),
                    tables: vec![SchemaTable {
                        name: "vendor_settlements".to_string(),
                        tags: Vec::new(),
                        columns: vec![
                            SchemaColumn {
                                name: "iban".to_string(),
                                data_type: Some("VARCHAR".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                            SchemaColumn {
                                name: "phone".to_string(),
                                data_type: Some("VARCHAR".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                        ],
                    }],
                    raw_ddl: None,
                    tags: Vec::new(),
                    encrypted_at_rest: true,
                    retention_days: Some(3000),
                    used_for_ai_training: false,
                    consent_basis: ConsentBasis::Contract,
                    upstream_source: Some("service:billing_worker".to_string()),
                },
                PrivacySurfaceInput::SourceArtifact {
                    path: "services/assistant/prompt_builder.py".to_string(),
                    content: "import openai\nlogger.info(f\"ticket for {user.email} ssn={user.ssn}\")\nprompt = f\"Summarize diagnosis for {customer_email} medical_record={medical_record}\"\nclient.chat.completions.create(model=\"gpt-4o\", messages=[{\"role\": \"user\", \"content\": prompt}])"
                        .to_string(),
                    service_name: Some("service:support_assistant".to_string()),
                    legal_basis: Some(ConsentBasis::Unknown),
                },
                PrivacySurfaceInput::HttpLlmPayload {
                    endpoint: "https://api.openai.com/v1/chat/completions".to_string(),
                    direction: TrafficDirection::Prompt,
                    body: "{\"messages\":[{\"role\":\"user\",\"content\":\"Draft follow-up for ada.synthetic@example.test phone +1-555-0142 ip 198.51.100.24\"}]}"
                        .to_string(),
                    source_service: Some("service:support_assistant".to_string()),
                    declared_pii_allowed: false,
                    legal_basis: Some(ConsentBasis::None),
                },
            ],
        }
    };

    serde_json::to_string_pretty(&input).unwrap_or_default()
}

/// Deterministic pre-consent traffic capture sample exercising tracker beacons, pre-consent cookies,
/// URL query & `Referer` PII leaks, browser fingerprinting telemetry, and quasi-identifier tuples.
#[must_use]
pub fn sample_pre_consent_exchanges_json(compliant: bool) -> String {
    if compliant {
        let mut req_headers = HeaderList::new();
        req_headers.push("Host", "shop.example");
        let mut resp_headers = HeaderList::new();
        resp_headers.push("Content-Type", "application/json");
        let exchanges = vec![PreConsentExchange {
            method: "GET".to_string(),
            url: "https://shop.example/api/catalog?category=security".to_string(),
            request_headers: req_headers,
            response_headers: resp_headers,
            request_body: String::new(),
            response_body: r#"{"items":["hardware-key","yubikey"]}"#.to_string(),
            first_party_origin: Some("https://shop.example".to_string()),
            consent_granted: true,
        }];
        serde_json::to_string_pretty(&exchanges).unwrap_or_default()
    } else {
        let mut tracker_req = HeaderList::new();
        tracker_req.push(
            "Referer",
            "https://shop.example/checkout?customer=ada.demo@example.test&ssn=123-45-6789",
        );
        let mut tracker_resp = HeaderList::new();
        tracker_resp.push(
            "Set-Cookie",
            "_ga=GA1.2.1048576.1700000000; Max-Age=31536000; Path=/",
        );
        tracker_resp.push(
            "Set-Cookie",
            "_fbp=fb.1.1700000000.99887766; Max-Age=7776000; Path=/",
        );

        let mut fp_req = HeaderList::new();
        fp_req.push("Content-Type", "application/json");

        let mut cohort_req = HeaderList::new();
        cohort_req.push("Content-Type", "application/json");

        let exchanges = vec![
            PreConsentExchange {
                method: "GET".to_string(),
                url: "https://www.google-analytics.com/g/collect?v=2&email=ada.demo@example.test&phone=%2B1-555-0199"
                    .to_string(),
                request_headers: tracker_req,
                response_headers: tracker_resp,
                request_body: String::new(),
                response_body: String::new(),
                first_party_origin: Some("https://shop.example".to_string()),
                consent_granted: false,
            },
            PreConsentExchange {
                method: "POST".to_string(),
                url: "https://cdn.segment.com/v1/t".to_string(),
                request_headers: fp_req,
                response_headers: HeaderList::new(),
                request_body: r#"{"canvasHash":"c4nva5fp9911","webglRenderer":"ANGLE Metal Apple M3","audioFingerprint":"aud8821","hardwareConcurrency":12,"deviceMemory":16}"#
                    .to_string(),
                response_body: r#"{"ok":true}"#.to_string(),
                first_party_origin: Some("https://shop.example".to_string()),
                consent_granted: false,
            },
            PreConsentExchange {
                method: "POST".to_string(),
                url: "https://analytics.partner.example/v1/cohort".to_string(),
                request_headers: cohort_req,
                response_headers: HeaderList::new(),
                request_body: r#"{"zip":"94107","dob":"1990-05-12","gender":"female"}"#.to_string(),
                response_body: r#"{"cohort":"west-a"}"#.to_string(),
                first_party_origin: Some("https://shop.example".to_string()),
                consent_granted: true,
            },
        ];
        serde_json::to_string_pretty(&exchanges).unwrap_or_default()
    }
}

/// Deterministic ROPA & DPIA evidence pack sample.
///
/// When `with_redaction_demo` is `true`, includes synthetic sensitive markers inside free-text notes
/// so operators can immediately observe the mandatory redaction gate scrubbing them and reporting
/// `redaction_count > 0` while guaranteeing zero raw secrets or PII appear in the emitted artifact.
#[must_use]
pub fn sample_evidence_pack_json(with_redaction_demo: bool) -> String {
    let notes = if with_redaction_demo {
        "Escalation contact dpo.demo@example.test verified deletion; rotated demo key sk-demoRedactionTestKey1234567890abcd after cache purge.".to_string()
    } else {
        "All scheduled GDPR Art. 17 and CCPA deletion runs completed within SLA with BLAKE3 receipts."
            .to_string()
    };

    let input = PrivacyEvidencePackInput {
        organization: "Acme Digital Commerce".to_string(),
        workspace: "acme-privacy-w18".to_string(),
        frameworks: PrivacyFramework::all().to_vec(),
        ropa_activities: vec![
            RopaActivity {
                activity_name: "Customer Checkout & Billing".to_string(),
                controller_or_processor: "Data Controller".to_string(),
                purpose: "Order fulfillment, invoicing, and fraud prevention".to_string(),
                legal_basis: "GDPR Art. 6(1)(b) Contract".to_string(),
                data_subject_categories: vec!["Retail customers".to_string()],
                pii_categories: vec![
                    "Email address".to_string(),
                    "Billing address".to_string(),
                    "Tokenized payment reference".to_string(),
                ],
                recipients: vec![
                    "Payment Gateway Processor".to_string(),
                    "Fulfillment Warehouse".to_string(),
                ],
                cross_border_transfers: vec!["EU -> US (SCCs + TIA)".to_string()],
                retention_period: "7 years statutory tax retention; 90 days session logs".to_string(),
                technical_safeguards: vec![
                    "AES-256-GCM KMS encryption at rest".to_string(),
                    "TLS 1.3 in transit".to_string(),
                    "Role-based vault access controls".to_string(),
                ],
            },
            RopaActivity {
                activity_name: "AI Support Triage Assistant".to_string(),
                controller_or_processor: "Data Controller".to_string(),
                purpose: "Automated ticket classification and response drafting".to_string(),
                legal_basis: "GDPR Art. 6(1)(a) Explicit Consent".to_string(),
                data_subject_categories: vec!["Support ticket submitters".to_string()],
                pii_categories: vec![
                    "Support narrative (redacted prior to inference)".to_string(),
                    "Account pseudonym".to_string(),
                ],
                recipients: vec!["Approved Inference Sub-processor (zero-retention DPA)".to_string()],
                cross_border_transfers: vec!["EU Regional Endpoint Only".to_string()],
                retention_period: "30 days redacted audit log".to_string(),
                technical_safeguards: vec![
                    "Pre-inference PII redaction gate".to_string(),
                    "Human-in-the-loop approval gate (EU AI Act Art. 14)".to_string(),
                ],
            },
        ],
        dpia_risks: vec![
            DpiaRiskItem {
                id: "DPIA-001".to_string(),
                linddun_category: ExportLinddunCategory::DataDisclosure,
                title: "Shadow-PII egress into third-party LLM inference prompts".to_string(),
                likelihood: 4,
                impact: 5,
                mitigations: vec![
                    "Enforce outbound proxy PII redaction gate".to_string(),
                    "Restrict model endpoints via penta-policy allowlist".to_string(),
                ],
                residual_risk: PrivacyRiskLevel::Medium,
            },
            DpiaRiskItem {
                id: "DPIA-002".to_string(),
                linddun_category: ExportLinddunCategory::Linking,
                title: "Pre-consent cross-site tracking cookies and quasi-identifier linkage"
                    .to_string(),
                likelihood: 4,
                impact: 4,
                mitigations: vec![
                    "Block third-party analytics SDKs until explicit opt-in consent".to_string(),
                    "Generalize postal codes and birth dates before cohort export".to_string(),
                ],
                residual_risk: PrivacyRiskLevel::Low,
            },
            DpiaRiskItem {
                id: "DPIA-003".to_string(),
                linddun_category: ExportLinddunCategory::NonCompliance,
                title: "Residual PII retained in secondary caches after DSAR erasure".to_string(),
                likelihood: 3,
                impact: 5,
                mitigations: vec![
                    "Fan-out deletion events to analytics and Redis caches".to_string(),
                    "Run automated scoped DSAR erasure verification with BLAKE3 receipts"
                        .to_string(),
                ],
                residual_risk: PrivacyRiskLevel::Low,
            },
        ],
        dsar_summary: DsarSummary {
            total_requests: 28,
            completed_within_sla: 28,
            pending_requests: 0,
            verified_erasure_count: 19,
            failed_erasure_count: 0,
            notes,
        },
        shadow_pii_count: 3,
        ai_governance_notes: vec![
            "Training datasets require verified anonymization or explicit consent under EU AI Act Art. 10."
                .to_string(),
            "Active DSAR erasure verification requires explicit operator approval per W18 Stage 3 gate."
                .to_string(),
        ],
    };

    serde_json::to_string_pretty(&input).unwrap_or_default()
}

/// Parse newline-, space- or comma-separated verification URLs into a non-empty `Vec<String>`.
///
/// A comma separates two URLs only where the text after it carries a scheme (`://`), so a comma
/// inside a URL (`?fields=email,phone`) stays part of it.
pub fn parse_verify_urls(raw: &str) -> Result<Vec<String>, String> {
    let mut urls: Vec<String> = Vec::new();
    for token in raw.split_whitespace() {
        let mut current: Option<String> = None;
        for piece in token.split(',').filter(|p| !p.is_empty()) {
            match current.as_mut() {
                Some(url) if !piece.contains("://") => {
                    url.push(',');
                    url.push_str(piece);
                }
                _ => {
                    urls.extend(current.take());
                    current = Some(piece.to_string());
                }
            }
        }
        urls.extend(current);
    }
    if urls.is_empty() {
        return Err("Provide at least one scoped verification URL (one per line).".to_string());
    }
    Ok(urls)
}

/// Parse comma- or newline-separated optional extra canary markers.
#[must_use]
pub fn parse_extra_canaries(raw: &str) -> Vec<String> {
    raw.split([',', '\n', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Borrowed form inputs for constructing a validated [`DsarVerifyConfig`].
pub struct DsarFormDraft<'a> {
    pub subject_id: &'a str,
    pub canary_marker: &'a str,
    pub extra_canaries_raw: &'a str,
    pub erasure_method: &'a str,
    pub erasure_url: &'a str,
    pub verify_urls_raw: &'a str,
    pub run_pre_check: bool,
    pub case_insensitive_match: bool,
}

/// Build a validated [`DsarVerifyConfig`] from the pane's DSAR form fields.
pub fn build_dsar_verify_config(draft: &DsarFormDraft<'_>) -> Result<DsarVerifyConfig, String> {
    let subject = draft.subject_id.trim();
    if subject.is_empty() {
        return Err("DSAR subject ID must not be empty.".to_string());
    }
    let canary = draft.canary_marker.trim();
    if canary.is_empty() {
        return Err("Synthetic canary marker must not be empty.".to_string());
    }
    let url = draft.erasure_url.trim();
    if url.is_empty() {
        return Err("Scoped erasure URL must not be empty.".to_string());
    }
    let verify_urls = parse_verify_urls(draft.verify_urls_raw)?;
    Ok(DsarVerifyConfig {
        subject_id: subject.to_string(),
        canary_marker: canary.to_string(),
        extra_canary_markers: parse_extra_canaries(draft.extra_canaries_raw),
        erasure_method: draft.erasure_method.trim().to_ascii_uppercase(),
        erasure_url: url.to_string(),
        erasure_headers: HeaderList::new(),
        erasure_body: Vec::new(),
        verify_headers: HeaderList::new(),
        verify_urls,
        run_pre_check: draft.run_pre_check,
        case_insensitive_match: draft.case_insensitive_match,
    })
}

/// Render a redacted privacy export artifact in the requested [`ExportPreviewFormat`].
pub fn render_privacy_export(
    input: &PrivacyEvidencePackInput,
    format: ExportPreviewFormat,
) -> Result<RedactedPrivacyExport, String> {
    let res = match format {
        ExportPreviewFormat::RopaMarkdown => export_ropa_markdown(input),
        ExportPreviewFormat::DpiaMarkdown => export_dpia_markdown(input),
        ExportPreviewFormat::RegulatoryJson => export_regulatory_evidence_pack_json(input),
        ExportPreviewFormat::SafeHtml => export_privacy_pack_html(input),
    };
    res.map_err(|err| err.to_string())
}

/// Filter lineage findings that represent AI training-data governance alerts
/// (EU AI Act Art. 10 / GDPR Art. 5 & 25).
#[must_use]
pub fn ai_governance_alerts(report: &PrivacyLineageReport) -> Vec<&PrivacyFinding> {
    report
        .findings
        .iter()
        .filter(|f| {
            f.id.starts_with("PRIV-AI-TRAIN-GOV")
                || f.compliance_refs.iter().any(|r| r.contains("EU AI Act"))
        })
        .collect()
}

// ---- Pane State ---------------------------------------------------------------------------

pub struct State {
    loaded: bool,
    tab: PrivacyTab,
    splits: ui::tool::Splits,

    // Tab 1: Shadow-PII & LINDDUN
    lineage_input: String,
    lineage_report: Option<PrivacyLineageReport>,
    lineage_sel: usize,
    lineage_error: Option<String>,

    // Tab 2: Pre-Consent Trackers & Live Scoped DSAR Verifier
    trackers_view: TrackersView,
    trackers_view_open: bool,
    preconsent_input: String,
    preconsent_report: Option<PreConsentAuditReport>,
    preconsent_sel: usize,
    preconsent_error: Option<String>,

    dsar_subject_id: String,
    dsar_canary_marker: String,
    dsar_extra_canaries: String,
    dsar_method_idx: usize,
    dsar_method_open: bool,
    dsar_erasure_url: String,
    dsar_verify_urls: String,
    dsar_run_pre_check: bool,
    dsar_case_insensitive: bool,
    dsar_running: bool,
    dsar_report: Option<DsarVerificationReport>,
    dsar_error: Option<String>,

    // Tab 3: Redacted ROPA / DPIA / Regulatory Exports & W18 DAG
    export_input: String,
    export_format: ExportPreviewFormat,
    export_format_open: bool,
    export_artifact: Option<RedactedPrivacyExport>,
    export_controls: Vec<RegulatoryControlMapping>,
    export_error: Option<String>,
    w18_workflow: Option<WorkflowSpec>,
}

impl Default for State {
    fn default() -> Self {
        let lineage_input = sample_privacy_lineage_json(false);
        let lineage_report = parse_privacy_lineage_input_json(&lineage_input)
            .and_then(|parsed| analyze_privacy_lineage(&parsed))
            .ok();

        let preconsent_input = sample_pre_consent_exchanges_json(false);
        let preconsent_report = serde_json::from_str::<Vec<PreConsentExchange>>(&preconsent_input)
            .ok()
            .map(|exchanges| audit_pre_consent_traffic(&exchanges));

        let export_input = sample_evidence_pack_json(true);
        let export_format = ExportPreviewFormat::RopaMarkdown;
        let (export_artifact, export_controls) =
            match serde_json::from_str::<PrivacyEvidencePackInput>(&export_input) {
                Ok(parsed) => {
                    let controls = build_regulatory_control_mappings(&parsed);
                    let artifact = render_privacy_export(&parsed, export_format).ok();
                    (artifact, controls)
                }
                Err(_) => (None, Vec::new()),
            };

        let w18_workflow = find_builtin_workflow(W18_WORKFLOW_ID);

        Self {
            loaded: false,
            tab: PrivacyTab::Lineage,
            splits: ui::tool::Splits::default(),

            lineage_input,
            lineage_report,
            lineage_sel: 0,
            lineage_error: None,

            trackers_view: TrackersView::PreConsent,
            trackers_view_open: false,
            preconsent_input,
            preconsent_report,
            preconsent_sel: 0,
            preconsent_error: None,

            dsar_subject_id: "alice-dsar".to_string(),
            dsar_canary_marker: "dsar-canary-alice@example.test".to_string(),
            dsar_extra_canaries: "+1-555-0199".to_string(),
            dsar_method_idx: 0,
            dsar_method_open: false,
            dsar_erasure_url: "http://127.0.0.1:8789/dsar/erase/alice-dsar?purge_cache=true"
                .to_string(),
            dsar_verify_urls:
                "http://127.0.0.1:8789/dsar/profile/alice-dsar\nhttp://127.0.0.1:8789/dsar/cache/alice-dsar"
                    .to_string(),
            dsar_run_pre_check: true,
            dsar_case_insensitive: true,
            dsar_running: false,
            dsar_report: None,
            dsar_error: None,

            export_input,
            export_format,
            export_format_open: false,
            export_artifact,
            export_controls,
            export_error: None,
            w18_workflow,
        }
    }
}

// ---- Lifecycle & Actions ------------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.privacy.loaded {
        return;
    }
    app.privacy.loaded = true;
    if app.privacy.lineage_report.is_none() {
        run_lineage_action(app, false);
    }
    if app.privacy.preconsent_report.is_none() {
        run_preconsent_audit_action(app, false);
    }
    if app.privacy.export_artifact.is_none() {
        run_export_preview_action(app, false);
    }
}

fn run_lineage_action(app: &mut App, notify: bool) {
    let raw = app.privacy.lineage_input.clone();
    match parse_privacy_lineage_input_json(&raw).and_then(|input| analyze_privacy_lineage(&input)) {
        Ok(report) => {
            let flows = report.shadow_pii_flow_count;
            let ai_alerts = report.ai_training_violation_count;
            let risk = report.overall_risk_score;
            app.privacy.lineage_report = Some(report);
            app.privacy.lineage_error = None;
            if notify {
                app.toast(
                    if flows > 0 || ai_alerts > 0 {
                        Tone::Warning
                    } else {
                        Tone::Success
                    },
                    format!(
                        "Shadow-PII lineage complete: {flows} shadow flow(s), {ai_alerts} AI gov alert(s), risk {risk}/100."
                    ),
                );
            }
        }
        Err(err) => {
            let msg = err.to_string();
            app.privacy.lineage_report = None;
            app.privacy.lineage_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, format!("Lineage analysis failed: {msg}"));
            }
        }
    }
}

fn sync_lineage_to_export_action(app: &mut App) {
    let Some(shadow_count) = app
        .privacy
        .lineage_report
        .as_ref()
        .map(|r| r.shadow_pii_flow_count)
    else {
        app.toast(Tone::Warning, "Run Shadow-PII lineage analysis first.");
        return;
    };

    match serde_json::from_str::<PrivacyEvidencePackInput>(&app.privacy.export_input) {
        Ok(mut pack) => {
            pack.shadow_pii_count = shadow_count;
            if let Ok(pretty) = serde_json::to_string_pretty(&pack) {
                app.privacy.export_input = pretty;
                run_export_preview_action(app, false);
                app.toast(
                    Tone::Success,
                    format!(
                        "Synced shadow_pii_count={shadow_count} into ROPA / DPIA evidence pack."
                    ),
                );
            }
        }
        Err(err) => {
            app.toast(
                Tone::Danger,
                format!("Could not sync into ROPA/DPIA JSON: {err}"),
            );
        }
    }
}

fn run_preconsent_audit_action(app: &mut App, notify: bool) {
    let raw = app.privacy.preconsent_input.clone();
    match serde_json::from_str::<Vec<PreConsentExchange>>(&raw) {
        Ok(exchanges) => {
            let report = audit_pre_consent_traffic(&exchanges);
            let total_findings = report.findings.len();
            let scanned = report.exchanges_scanned;
            app.privacy.preconsent_report = Some(report);
            app.privacy.preconsent_error = None;
            if notify {
                app.toast(
                    if total_findings > 0 {
                        Tone::Warning
                    } else {
                        Tone::Success
                    },
                    format!(
                        "Audited {scanned} exchange(s): {total_findings} redacted privacy finding(s)."
                    ),
                );
            }
        }
        Err(err) => {
            let msg = format!("Invalid PreConsentExchange JSON array: {err}");
            app.privacy.preconsent_report = None;
            app.privacy.preconsent_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, msg);
            }
        }
    }
}

fn run_dsar_verify_action(app: &mut App) {
    if app.privacy.dsar_running {
        return;
    }
    let method = DSAR_METHODS
        .get(app.privacy.dsar_method_idx)
        .copied()
        .unwrap_or("DELETE");
    let config = match build_dsar_verify_config(&DsarFormDraft {
        subject_id: &app.privacy.dsar_subject_id,
        canary_marker: &app.privacy.dsar_canary_marker,
        extra_canaries_raw: &app.privacy.dsar_extra_canaries,
        erasure_method: method,
        erasure_url: &app.privacy.dsar_erasure_url,
        verify_urls_raw: &app.privacy.dsar_verify_urls,
        run_pre_check: app.privacy.dsar_run_pre_check,
        case_insensitive_match: app.privacy.dsar_case_insensitive,
    }) {
        Ok(cfg) => cfg,
        Err(msg) => {
            app.privacy.dsar_error = Some(msg.clone());
            app.toast(Tone::Danger, msg);
            return;
        }
    };

    let Some(host) = app.host.clone() else {
        let msg = "Open a workspace before running live scoped DSAR verification.".to_string();
        app.privacy.dsar_error = Some(msg.clone());
        app.toast(Tone::Warning, msg);
        return;
    };

    app.privacy.dsar_running = true;
    app.privacy.dsar_error = None;

    let store = host.store.clone();
    let blobs = host.blobs.clone();
    let bus = host.bus.clone();
    let scope = Arc::clone(&host.scope);

    app.spawn(
        async move {
            let policy = scope.lock().await.for_operator();
            verify_dsar_erasure(&config, &policy, &store, Some(&blobs), Some(&bus))
                .await
                .map_err(|err| err.to_string())
        },
        |app, _, outcome| {
            app.privacy.dsar_running = false;
            match outcome {
                Ok(report) => {
                    let verdict = report.verdict;
                    let retained = report.retained_locations.len();
                    app.privacy.dsar_report = Some(report);
                    app.privacy.dsar_error = None;
                    let tone = dsar_verdict_tone(verdict);
                    app.toast(
                        tone,
                        format!(
                            "DSAR verification complete: {} ({retained} retained location(s)).",
                            dsar_verdict_label(verdict)
                        ),
                    );
                }
                Err(err) => {
                    app.privacy.dsar_error = Some(err.clone());
                    app.toast(Tone::Danger, format!("DSAR verification blocked: {err}"));
                }
            }
        },
    );
}

fn run_export_preview_action(app: &mut App, notify: bool) {
    let raw = app.privacy.export_input.clone();
    let format = app.privacy.export_format;
    match serde_json::from_str::<PrivacyEvidencePackInput>(&raw) {
        Ok(parsed) => {
            app.privacy.export_controls = build_regulatory_control_mappings(&parsed);
            match render_privacy_export(&parsed, format) {
                Ok(artifact) => {
                    let redactions = artifact.redaction_count;
                    let hash_short = truncate_chars(&artifact.content_blake3, 12);
                    app.privacy.export_artifact = Some(artifact);
                    app.privacy.export_error = None;
                    if notify {
                        app.toast(
                            Tone::Success,
                            format!(
                                "Generated {} ({redactions} redaction(s), BLAKE3 {hash_short}).",
                                format.title()
                            ),
                        );
                    }
                }
                Err(msg) => {
                    app.privacy.export_artifact = None;
                    app.privacy.export_error = Some(msg.clone());
                    if notify {
                        app.toast(Tone::Danger, format!("Privacy export failed: {msg}"));
                    }
                }
            }
        }
        Err(err) => {
            let msg = format!("Invalid PrivacyEvidencePackInput JSON: {err}");
            app.privacy.export_artifact = None;
            app.privacy.export_controls.clear();
            app.privacy.export_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, msg);
            }
        }
    }
}

// ---- UTF-8 Safe Formatting & Visual Helpers -----------------------------------------------

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn lineage_severity_tone(sev: LineageSeverity) -> Tone {
    match sev {
        LineageSeverity::Critical | LineageSeverity::High => Tone::Danger,
        LineageSeverity::Medium => Tone::Warning,
        LineageSeverity::Low => Tone::Neutral,
    }
}

fn lineage_severity_label(sev: LineageSeverity) -> &'static str {
    match sev {
        LineageSeverity::Critical => "Critical",
        LineageSeverity::High => "High",
        LineageSeverity::Medium => "Medium",
        LineageSeverity::Low => "Low",
    }
}

fn audit_severity_tone(sev: AuditSeverity) -> Tone {
    match sev {
        AuditSeverity::Critical | AuditSeverity::High => Tone::Danger,
        AuditSeverity::Medium => Tone::Warning,
        AuditSeverity::Low | AuditSeverity::Info => Tone::Neutral,
    }
}

fn audit_severity_label(sev: AuditSeverity) -> &'static str {
    match sev {
        AuditSeverity::Critical => "Critical",
        AuditSeverity::High => "High",
        AuditSeverity::Medium => "Medium",
        AuditSeverity::Low => "Low",
        AuditSeverity::Info => "Info",
    }
}

fn linddun_label(cat: LineageLinddunCategory) -> &'static str {
    match cat {
        LineageLinddunCategory::Linkability => "Linkability",
        LineageLinddunCategory::Identifiability => "Identifiability",
        LineageLinddunCategory::NonRepudiation => "Non-repudiation",
        LineageLinddunCategory::Detectability => "Detectability",
        LineageLinddunCategory::DisclosureOfInformation => "Disclosure of information",
        LineageLinddunCategory::Unawareness => "Unawareness",
        LineageLinddunCategory::NonCompliance => "Non-compliance",
    }
}

fn pii_category_label(cat: PiiCategory) -> &'static str {
    match cat {
        PiiCategory::Email => "Email",
        PiiCategory::Ssn => "SSN",
        PiiCategory::Phone => "Phone",
        PiiCategory::Dob => "Date of birth",
        PiiCategory::Iban => "IBAN",
        PiiCategory::CreditCard => "Card number",
        PiiCategory::MedicalRecord => "Medical record",
        PiiCategory::Biometric => "Biometric",
        PiiCategory::IpAddress => "IP address",
        PiiCategory::CredentialSecret => "Credential",
    }
}

fn consent_basis_label(basis: ConsentBasis) -> &'static str {
    match basis {
        ConsentBasis::Unknown => "Unknown",
        ConsentBasis::None => "None",
        ConsentBasis::ExplicitConsent => "Consent",
        ConsentBasis::Contract => "Contract",
        ConsentBasis::LegalObligation => "Legal obligation",
        ConsentBasis::LegitimateInterest => "Legitimate interest",
        ConsentBasis::Anonymized => "Anonymized",
    }
}

fn consent_basis_tone(basis: ConsentBasis) -> Tone {
    match basis {
        ConsentBasis::ExplicitConsent | ConsentBasis::Anonymized => Tone::Success,
        ConsentBasis::Contract | ConsentBasis::LegalObligation => Tone::Neutral,
        ConsentBasis::LegitimateInterest => Tone::Warning,
        ConsentBasis::Unknown | ConsentBasis::None => Tone::Danger,
    }
}

fn audit_category_label(cat: PrivacyFindingCategory) -> &'static str {
    match cat {
        PrivacyFindingCategory::PreConsentTrackerBeacon => "Tracker beacon",
        PrivacyFindingCategory::PreConsentTrackingCookie => "Tracking cookie",
        PrivacyFindingCategory::UrlQueryPiiLeak => "PII in URL",
        PrivacyFindingCategory::RefererPiiLeak => "PII in Referer",
        PrivacyFindingCategory::FingerprintingTelemetry => "Fingerprinting",
        PrivacyFindingCategory::QuasiIdentifierReidentification => "Quasi-identifiers",
    }
}

fn dsar_verdict_label(verdict: DsarVerdict) -> &'static str {
    match verdict {
        DsarVerdict::Erased => "Erased",
        DsarVerdict::RetainedPii => "Retained PII",
        DsarVerdict::ErasureRequestFailed => "Erasure failed",
        DsarVerdict::PreCheckNotFound => "Canary not found first",
    }
}

/// One verification URL's pre- and post-erasure result; `-` where a step did not run.
fn endpoint_status_line(ep: &DsarSurfaceStatus) -> String {
    let status = |s: Option<u16>| s.map_or_else(|| "-".to_string(), |s| s.to_string());
    let found = ep
        .pre_erasure_canary_found
        .map_or_else(|| "-".to_string(), |f| f.to_string());
    format!(
        "pre={} (found={found}), post={} (retained={})",
        status(ep.pre_erasure_status),
        status(ep.post_erasure_status),
        ep.post_erasure_canary_found
    )
}

fn dsar_verdict_tone(verdict: DsarVerdict) -> Tone {
    match verdict {
        DsarVerdict::Erased => Tone::Success,
        DsarVerdict::RetainedPii | DsarVerdict::ErasureRequestFailed => Tone::Danger,
        DsarVerdict::PreCheckNotFound => Tone::Warning,
    }
}

/// A lowercase word the product stores (`"source artifact"`), as a sentence-case label.
fn sentence_case(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

fn control_status_label(status: &str) -> &str {
    match status {
        "evidenced" => "Evidenced",
        "attention_required" => "Needs attention",
        other => other,
    }
}

fn control_status_tone(status: &str) -> Tone {
    match status {
        "evidenced" => Tone::Success,
        "attention_required" => Tone::Warning,
        _ => Tone::Neutral,
    }
}

fn workflow_kind_label(kind: WorkflowNodeKind) -> &'static str {
    match kind {
        WorkflowNodeKind::PolicyLock => "Policy lock",
        WorkflowNodeKind::WhiteBoxCorrelate => "Lineage correlation",
        WorkflowNodeKind::ProtectScan => "Redaction guard",
        WorkflowNodeKind::BaselineDiff => "Tracker audit",
        WorkflowNodeKind::ApprovalGate => "Approval gate",
        WorkflowNodeKind::VerifyPoc => "Erasure check",
        WorkflowNodeKind::ExportReport => "Export pack",
        _ => "Stage",
    }
}

fn workflow_risk_tone(risk: ActionRisk) -> Tone {
    match risk {
        ActionRisk::Passive => Tone::Success,
        ActionRisk::Active => Tone::Warning,
        ActionRisk::Intrusive => Tone::Danger,
    }
}

fn workflow_risk_label(risk: ActionRisk) -> &'static str {
    match risk {
        ActionRisk::Passive => "Passive",
        ActionRisk::Active => "Active",
        ActionRisk::Intrusive => "Intrusive",
    }
}

// ---- Main View ----------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections("privacy-tabs", TAB_LABELS, app.privacy.tab.index())
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.privacy.tab = PrivacyTab::from_index(index);
}

/// The island header's actions (`panes::header_actions`): every section is a tool whose run
/// sits on its input's bar, so the header has none.
pub fn header_actions(_app: &App, _cx: &Cx) -> Vec<El<App>> {
    Vec::new()
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Privacy);
    let body = match app.privacy.tab {
        PrivacyTab::Lineage => view_lineage_tab(app, cx, width),
        PrivacyTab::TrackersDsar => view_trackers_dsar_tab(app, cx, width),
        PrivacyTab::Exports => view_exports_tab(app, cx, width),
    };
    col().key("privacy-root").w_full().h_full().child(body)
}

/// This pane's tool split, bound to its models.
fn tool(app: &App, cx: &Cx, key: &str, width: f32, input: El<App>, result: El<App>) -> El<App> {
    let h = app.below_toolbar(cx, Pane::Privacy);
    app.privacy
        .splits
        .build(cx, key, (width, h), input, result, |s| {
            &mut s.privacy.splits
        })
}

/// The primary action on a tool's input bar, as a toolbar item.
fn run_item(
    cx: &Cx,
    key: &str,
    label: &str,
    disabled: bool,
    f: impl Fn(&mut App) + 'static,
) -> Item {
    let t = cx.theme();
    Item::new(
        ui::button(cx, key, label, Kind::Primary)
            .icon(Builtin::Play)
            .disabled(disabled)
            .on_press(move |s: &mut App, _| f(s))
            .build(cx),
        ui::control_w(t, label, true),
    )
}

/// The name of what a tool's input holds, at the start of its bar.
fn bar_title(cx: &Cx, words: &str) -> Item {
    let t = cx.theme();
    Item::new(
        ui::text::body_strong(t, words),
        ui::text_w(Tokens::of(t).text.body.size, words) + space::XXS,
    )
}

/// A result region: its header (title and trailing controls), then its scroll.
fn result_region(
    cx: &Cx,
    key: &str,
    title: &str,
    trailing: Vec<El<App>>,
    scroll: El<App>,
) -> El<App> {
    col()
        .key(key)
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            &format!("{key}-head"),
            title,
            trailing,
        ))
        .child(scroll)
}

/// A table's header inside a result's scroll.
fn table_head(cx: &Cx, key: &str, title: &str) -> El<App> {
    ui::section_header(cx, key, title, std::iter::empty::<El<App>>())
}

fn risk_tone(score: u8) -> Tone {
    if score >= 75 {
        Tone::Danger
    } else if score >= 40 {
        Tone::Warning
    } else {
        Tone::Success
    }
}

// ---- Tab 1: Shadow-PII & LINDDUN ----------------------------------------------------------

fn view_lineage_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.privacy;
    let bar = ui::toolbar("privacy-lineage-bar", st.splits.input_w(width))
        .start(bar_title(cx, "Data surfaces"))
        .end(run_item(cx, "privacy-lineage-run", "Analyze", false, |s| {
            run_lineage_action(s, true);
        }))
        .more(
            MenuOption::new("Load multi-surface sample").on_press(|s: &mut App, _| {
                s.privacy.lineage_input = sample_privacy_lineage_json(false);
                run_lineage_action(s, true);
            }),
        )
        .more(
            MenuOption::new("Load hardened sample").on_press(|s: &mut App, _| {
                s.privacy.lineage_input = sample_privacy_lineage_json(true);
                run_lineage_action(s, true);
            }),
        )
        .more(
            MenuOption::new("Send shadow PII count to exports")
                .on_press(|s: &mut App, _| sync_lineage_to_export_action(s)),
        )
        .build(app, cx);
    let input = region(
        "privacy-lineage-left",
        t,
        bar,
        [ui::code_editor(
            cx,
            "privacy-lineage-input-code",
            CodeEditor::new(
                "privacy-lineage-input",
                "Privacy lineage input JSON",
                st.lineage_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.privacy.lineage_input = v),
        )],
    );

    let rw = st.splits.result_w(width);
    let mut trailing = Vec::new();
    let mut scroll = result_scroll(cx, "privacy-lineage-right-scroll");
    if let Some(err) = &st.lineage_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "privacy-lineage-error",
            err,
            |s: &mut App, _| run_lineage_action(s, true),
        ));
    }
    match &st.lineage_report {
        Some(report) => {
            trailing.push(ui::tag(
                cx,
                format!("Risk {} of 100", report.overall_risk_score),
                risk_tone(report.overall_risk_score),
            ));
            let alarm = |n: usize| if n > 0 { Tone::Danger } else { Tone::Success };
            scroll = scroll.child(summary(
                cx,
                "privacy-lineage-metrics",
                [
                    ("Workspace", report.workspace_name.clone(), Tone::Neutral),
                    (
                        "Surfaces",
                        report.surfaces_analyzed.to_string(),
                        Tone::Neutral,
                    ),
                    ("Flows", report.flows.len().to_string(), Tone::Neutral),
                    (
                        "Shadow PII flows",
                        report.shadow_pii_flow_count.to_string(),
                        alarm(report.shadow_pii_flow_count),
                    ),
                    (
                        "AI training alerts",
                        report.ai_training_violation_count.to_string(),
                        alarm(report.ai_training_violation_count),
                    ),
                    ("Findings", report.findings.len().to_string(), Tone::Neutral),
                ],
            ));

            scroll = scroll.child(table_head(cx, "privacy-findings-head", "Findings"));
            if report.findings.is_empty() {
                scroll = scroll.child(note(
                    cx,
                    "privacy-findings-empty",
                    "No privacy threat in the analyzed surfaces.",
                    None,
                ));
            } else {
                let sel = st.lineage_sel.min(report.findings.len() - 1);
                let lines = report
                    .findings
                    .iter()
                    .enumerate()
                    .map(|(idx, f)| {
                        grid::Line::new(
                            format!("privacy-finding-{idx}"),
                            vec![
                                grid::words(
                                    &ink,
                                    lineage_severity_label(f.severity),
                                    tone_ink(t, lineage_severity_tone(f.severity)),
                                ),
                                grid::words(
                                    &ink,
                                    sentence_case(&f.surface.replace('_', " ")),
                                    ink.body,
                                ),
                                grid::words(&ink, f.title.as_str(), ink.body),
                                grid::mono(&ink, f.location.as_str(), ink.body),
                            ],
                        )
                        .chosen(idx == sel, move |s: &mut App| s.privacy.lineage_sel = idx)
                    })
                    .collect();
                scroll = scroll.child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::text("Severity", 96.0),
                            grid::Col::text("Surface", 140.0).drops(2),
                            grid::Col::fill("Finding", 160.0),
                            grid::Col::text("Location", 160.0).drops(3),
                        ],
                    )
                    .fit(rw)
                    .block("privacy-findings", lines),
                );
                if let Some(f) = report.findings.get(sel) {
                    let refs = f.compliance_refs.join(", ");
                    scroll = scroll.child(detail(
                        cx,
                        "privacy-finding-detail",
                        &f.title,
                        &[
                            ("", &f.summary),
                            ("Remediation", &f.remediation),
                            ("References", &refs),
                        ],
                    ));
                }
            }

            scroll = scroll.child(table_head(cx, "privacy-flows-head", "Data flows"));
            if report.flows.is_empty() {
                scroll = scroll.child(note(
                    cx,
                    "privacy-flows-empty",
                    "No unmasked personal data flows between the analyzed surfaces.",
                    None,
                ));
            } else {
                let lines = report
                    .flows
                    .iter()
                    .enumerate()
                    .map(|(idx, flow)| {
                        let pii = flow
                            .pii_categories
                            .iter()
                            .map(|c| pii_category_label(*c))
                            .collect::<Vec<_>>()
                            .join(", ");
                        grid::Line::new(
                            format!("privacy-flow-{idx}"),
                            vec![
                                grid::mono(
                                    &ink,
                                    format!("{} -> {}", flow.source, flow.destination),
                                    ink.body,
                                ),
                                grid::words(
                                    &ink,
                                    consent_basis_label(flow.legal_basis),
                                    tone_ink(t, consent_basis_tone(flow.legal_basis)),
                                ),
                                grid::words(&ink, pii, ink.body),
                                grid::data(
                                    &grid::Ink::of(t),
                                    flow.risk_score.to_string(),
                                    tone_ink(t, risk_tone(flow.risk_score)),
                                )
                                .text_align(TextAlign::End),
                                grid::words(
                                    &ink,
                                    if flow.shadow_pii {
                                        "Shadow"
                                    } else {
                                        "Declared"
                                    },
                                    if flow.shadow_pii {
                                        tone_ink(t, Tone::Danger)
                                    } else {
                                        ink.body
                                    },
                                ),
                            ],
                        )
                    })
                    .collect();
                scroll = scroll.child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::fill("Flow", 160.0),
                            grid::Col::text("Legal basis", 112.0),
                            grid::Col::text("Personal data", 140.0).drops(2),
                            grid::Col::num("Risk", 56.0),
                            grid::Col::text("Status", 80.0).drops(1),
                        ],
                    )
                    .fit(rw)
                    .block("privacy-flows", lines),
                );
            }

            let lines = report
                .linddun_matrix
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    let (label, tone) = item.max_severity.map_or(("None", Tone::Success), |s| {
                        (lineage_severity_label(s), lineage_severity_tone(s))
                    });
                    grid::Line::new(
                        format!("privacy-linddun-cell-{idx}"),
                        vec![
                            grid::words(&ink, linddun_label(item.category), ink.body),
                            grid::figure(&ink, item.finding_count.to_string()),
                            grid::words(&ink, label, tone_ink(t, tone)),
                        ],
                    )
                })
                .collect();
            scroll = scroll
                .child(table_head(cx, "privacy-linddun-head", "LINDDUN threats"))
                .child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::fill("Category", 160.0),
                            grid::Col::num("Findings", 80.0),
                            grid::Col::text("Highest severity", 128.0),
                        ],
                    )
                    .fit(rw)
                    .block("privacy-linddun-matrix", lines),
                );

            let ai_alerts = ai_governance_alerts(report);
            scroll = scroll.child(table_head(cx, "privacy-ai-gov-head", "AI training data"));
            if ai_alerts.is_empty() {
                scroll = scroll.child(note(
                    cx,
                    "privacy-ai-gov-clean",
                    "No unconsented or unmasked personal data reaches an AI training pipeline.",
                    None,
                ));
            } else {
                let lines = ai_alerts
                    .iter()
                    .enumerate()
                    .map(|(idx, a)| {
                        grid::Line::new(
                            format!("privacy-ai-alert-{idx}"),
                            vec![
                                grid::words(
                                    &ink,
                                    lineage_severity_label(a.severity),
                                    tone_ink(t, lineage_severity_tone(a.severity)),
                                ),
                                grid::mono(&ink, a.location.as_str(), ink.body),
                                grid::words(&ink, a.summary.as_str(), ink.body),
                            ],
                        )
                    })
                    .collect();
                scroll = scroll.child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::text("Severity", 96.0),
                            grid::Col::text("Location", 180.0).drops(1),
                            grid::Col::fill("Alert", 160.0),
                        ],
                    )
                    .fit(rw)
                    .block("privacy-ai-gov-alerts", lines),
                );
            }

            let copy = report.mermaid_dfd.clone();
            scroll = scroll
                .child(ui::section_header(
                    cx,
                    "privacy-mermaid-head",
                    "Data-flow diagram (Mermaid)",
                    [
                        ui::icon_button(cx, "privacy-copy-mermaid", "Copy diagram", Builtin::Copy)
                            .on_press(move |s: &mut App, act: &mut Act| {
                                act.copy(copy.clone());
                                s.toast(Tone::Success, "Copied the Mermaid data-flow diagram.");
                            })
                            .build(cx),
                    ],
                ))
                .child(preview(cx, "privacy-mermaid-panel", &report.mermaid_dfd));
        }
        None if st.lineage_error.is_none() => {
            scroll = scroll.child(note(
                cx,
                "privacy-lineage-empty",
                "Analyze the surfaces to map where personal data flows.",
                None,
            ));
        }
        None => {}
    }
    let result = result_region(cx, "privacy-lineage-right", "Assessment", trailing, scroll);
    tool(app, cx, "privacy-lineage-body", width, input, result)
}

// ---- Tab 2: Trackers & DSAR Verifier ------------------------------------------------------

fn view_trackers_dsar_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.privacy;
    let view_select = ui::select("privacy-trackers-view", "Check")
        .options(TRACKERS_VIEW_LABELS)
        .selected(Some(st.trackers_view.index()))
        .open(st.trackers_view_open)
        .on_open(|s, open| s.privacy.trackers_view_open = open)
        .on_choose(|s, idx| s.privacy.trackers_view = TrackersView::from_index(idx))
        .max_w(180.0)
        .build(cx);
    let bar = ui::toolbar("privacy-trackers-bar", st.splits.input_w(width)).start(Item::new(
        view_select,
        select_w(t, &TRACKERS_VIEW_LABELS, 180.0),
    ));
    let rw = st.splits.result_w(width);
    let (input, result) = match st.trackers_view {
        TrackersView::PreConsent => {
            let bar = bar
                .end(run_item(
                    cx,
                    "privacy-preconsent-run",
                    "Audit",
                    false,
                    |s| {
                        run_preconsent_audit_action(s, true);
                    },
                ))
                .more(
                    MenuOption::new("Load capture with violations").on_press(|s: &mut App, _| {
                        s.privacy.preconsent_input = sample_pre_consent_exchanges_json(false);
                        run_preconsent_audit_action(s, true);
                    }),
                )
                .more(
                    MenuOption::new("Load compliant capture").on_press(|s: &mut App, _| {
                        s.privacy.preconsent_input = sample_pre_consent_exchanges_json(true);
                        run_preconsent_audit_action(s, true);
                    }),
                )
                .build(app, cx);
            let input = region(
                "privacy-trackers-left",
                t,
                bar,
                [ui::code_editor(
                    cx,
                    "privacy-preconsent-input-code",
                    CodeEditor::new(
                        "privacy-preconsent-input",
                        "Pre-consent exchanges JSON",
                        st.preconsent_input.as_str(),
                    )
                    .language("json")
                    .on_change(|s: &mut App, _, v| s.privacy.preconsent_input = v),
                )],
            );
            (input, preconsent_report(app, cx, rw))
        }
        TrackersView::Erasure => {
            let bar = bar
                .end(run_item(
                    cx,
                    "privacy-dsar-run",
                    if st.dsar_running {
                        "Verifying…"
                    } else {
                        "Verify erasure"
                    },
                    st.dsar_running,
                    run_dsar_verify_action,
                ))
                .build(app, cx);
            (
                region("privacy-trackers-left", t, bar, [dsar_form(app, cx)]),
                dsar_report(app, cx, rw),
            )
        }
    };
    tool(app, cx, "privacy-trackers-body", width, input, result)
}

/// The erasure check's request: who, which canaries, where to erase and where to look after.
fn dsar_form(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.privacy;
    let method_select = ui::select("privacy-dsar-method", "Erasure HTTP method")
        .options(DSAR_METHODS)
        .selected(Some(st.dsar_method_idx))
        .open(st.dsar_method_open)
        .on_open(|s, open| s.privacy.dsar_method_open = open)
        .on_choose(|s, idx| s.privacy.dsar_method_idx = idx)
        .max_w(120.0)
        .build(cx);
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "privacy-trackers-left-scroll", ui::Surface::Island)
        .pad_xy(0.0, tk.gap)
        .child(option_row(
            cx,
            "privacy-dsar-subject-row",
            "Subject",
            ui::field(
                cx,
                "privacy-dsar-subject",
                "Subject ID",
                st.dsar_subject_id.clone(),
            )
            .placeholder("alice-dsar")
            .on_change(|s: &mut App, _, v| s.privacy.dsar_subject_id = v)
            .build(cx),
        ))
        .child(option_row(
            cx,
            "privacy-dsar-canary-row",
            "Canary",
            ui::field(
                cx,
                "privacy-dsar-canary",
                "Synthetic canary marker",
                st.dsar_canary_marker.clone(),
            )
            .placeholder("A marker only this subject's data holds")
            .on_change(|s: &mut App, _, v| s.privacy.dsar_canary_marker = v)
            .build(cx),
        ))
        .child(option_row(
            cx,
            "privacy-dsar-extra-row",
            "More canaries",
            ui::field(
                cx,
                "privacy-dsar-extra",
                "More canaries, comma-separated",
                st.dsar_extra_canaries.clone(),
            )
            .placeholder("Optional, comma-separated")
            .on_change(|s: &mut App, _, v| s.privacy.dsar_extra_canaries = v)
            .build(cx),
        ))
        .child(option_row(
            cx,
            "privacy-dsar-method-row",
            "Method",
            row().child(method_select),
        ))
        .child(option_row(
            cx,
            "privacy-dsar-url-row",
            "Erasure URL",
            ui::field(
                cx,
                "privacy-dsar-url",
                "Scoped erasure endpoint URL",
                st.dsar_erasure_url.clone(),
            )
            .placeholder("http://host/dsar/erase/subject")
            .on_change(|s: &mut App, _, v| s.privacy.dsar_erasure_url = v)
            .build(cx),
        ))
        .child(
            col()
                .key("privacy-dsar-verify-row")
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, tk.gap)
                .gap(space::XS)
                .child(ui::text::label(
                    t,
                    "URLs to check before and after, one per line",
                ))
                .child(
                    ui::text_area(
                        "privacy-dsar-verify-urls",
                        "URLs to check before and after erasure",
                        st.dsar_verify_urls.clone(),
                    )
                    .placeholder("URLs to check before and after erasure, one per line")
                    .mono()
                    .min_height(96.0)
                    .on_change(|s: &mut App, _, v| s.privacy.dsar_verify_urls = v)
                    .build(cx),
                ),
        )
        .child(option_row(
            cx,
            "privacy-dsar-options-row",
            "Options",
            row()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::chip_toggle(
                        cx,
                        "privacy-dsar-precheck",
                        "Check canary first",
                        st.dsar_run_pre_check,
                    )
                    .on_change(|s: &mut App, _, on| s.privacy.dsar_run_pre_check = on)
                    .build(cx),
                )
                .child(
                    ui::chip_toggle(
                        cx,
                        "privacy-dsar-nocase",
                        "Ignore case",
                        st.dsar_case_insensitive,
                    )
                    .on_change(|s: &mut App, _, on| s.privacy.dsar_case_insensitive = on)
                    .build(cx),
                ),
        ))
}

/// The pre-consent audit's result: its figures, its findings and the chosen one's evidence.
fn preconsent_report(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.privacy;
    let mut scroll = result_scroll(cx, "privacy-trackers-right-scroll");
    if let Some(err) = &st.preconsent_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "privacy-preconsent-error",
            err,
            |s: &mut App, _| run_preconsent_audit_action(s, true),
        ));
    }
    match &st.preconsent_report {
        Some(report) => {
            let alarm = |n: usize, tone: Tone| if n > 0 { tone } else { Tone::Success };
            scroll = scroll.child(summary(
                cx,
                "privacy-preconsent-metrics",
                [
                    (
                        "Exchanges",
                        report.exchanges_scanned.to_string(),
                        Tone::Neutral,
                    ),
                    (
                        "Trackers",
                        report.tracker_beacon_count.to_string(),
                        alarm(report.tracker_beacon_count, Tone::Danger),
                    ),
                    (
                        "Cookies",
                        report.tracking_cookie_count.to_string(),
                        alarm(report.tracking_cookie_count, Tone::Warning),
                    ),
                    (
                        "PII leaks",
                        report.pii_leak_count.to_string(),
                        alarm(report.pii_leak_count, Tone::Danger),
                    ),
                    (
                        "Fingerprinting",
                        report.fingerprinting_count.to_string(),
                        alarm(report.fingerprinting_count, Tone::Warning),
                    ),
                    (
                        "Re-identification",
                        report.reidentification_count.to_string(),
                        alarm(report.reidentification_count, Tone::Warning),
                    ),
                ],
            ));
            if report.findings.is_empty() {
                scroll = scroll.child(note(
                    cx,
                    "privacy-preconsent-clean",
                    "No tracker, cookie, personal data leak or fingerprinting before consent.",
                    None,
                ));
            } else {
                let sel = st.preconsent_sel.min(report.findings.len() - 1);
                let lines = report
                    .findings
                    .iter()
                    .enumerate()
                    .map(|(idx, f)| {
                        grid::Line::new(
                            format!("privacy-preconsent-finding-{idx}"),
                            vec![
                                grid::words(
                                    &ink,
                                    audit_severity_label(f.severity),
                                    tone_ink(t, audit_severity_tone(f.severity)),
                                ),
                                grid::words(&ink, audit_category_label(f.category), ink.body),
                                grid::mono(&ink, f.rule_id.as_str(), ink.body),
                                grid::words(&ink, f.title.as_str(), ink.body),
                            ],
                        )
                        .chosen(idx == sel, move |s: &mut App| {
                            s.privacy.preconsent_sel = idx
                        })
                    })
                    .collect();
                scroll = scroll.child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::text("Severity", 96.0),
                            grid::Col::text("Category", 132.0).drops(1),
                            grid::Col::text("Rule", 176.0).drops(2),
                            grid::Col::fill("Finding", 160.0),
                        ],
                    )
                    .fit(width)
                    .block("privacy-preconsent-findings", lines),
                );
                if let Some(f) = report.findings.get(sel) {
                    scroll = scroll.child(detail(
                        cx,
                        "privacy-preconsent-detail",
                        &f.title,
                        &[
                            ("", &f.detail),
                            ("Evidence, redacted", &f.evidence_redacted),
                            ("URL", &f.url),
                        ],
                    ));
                }
            }
        }
        None if st.preconsent_error.is_none() => {
            scroll = scroll.child(note(
                cx,
                "privacy-preconsent-idle",
                "Audit the capture for tracking before consent.",
                None,
            ));
        }
        None => {}
    }
    result_region(
        cx,
        "privacy-preconsent-right",
        "Findings",
        Vec::new(),
        scroll,
    )
}

/// The erasure check's result: running, failed, not run, or its receipt and what each URL
/// still held.
fn dsar_report(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.privacy;
    let mut trailing = Vec::new();
    let mut scroll = result_scroll(cx, "privacy-dsar-scroll");
    if st.dsar_running {
        scroll = scroll.child(note(
            cx,
            "privacy-dsar-running",
            "Checking erasure through the workspace scope…",
            None,
        ));
    }
    if let Some(err) = &st.dsar_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "privacy-dsar-error",
            err,
            |s: &mut App, _| run_dsar_verify_action(s),
        ));
    }
    match &st.dsar_report {
        Some(report) => {
            trailing.push(ui::tag(
                cx,
                dsar_verdict_label(report.verdict),
                dsar_verdict_tone(report.verdict),
            ));
            let receipt = report.verification_receipt.clone();
            trailing.push(
                ui::icon_button(
                    cx,
                    "privacy-dsar-copy-receipt",
                    "Copy receipt",
                    Builtin::Copy,
                )
                .on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(receipt.clone());
                    s.toast(Tone::Success, "Copied the erasure receipt.");
                })
                .build(cx),
            );
            scroll = scroll.child(summary(
                cx,
                "privacy-dsar-summary",
                [
                    ("Subject", report.subject_id.clone(), Tone::Neutral),
                    (
                        "Erasure status",
                        report
                            .erasure_status_code
                            .map_or_else(|| "Skipped".to_string(), |c| c.to_string()),
                        Tone::Neutral,
                    ),
                    (
                        "Canary first",
                        if !report.pre_check_performed {
                            "Not checked".to_string()
                        } else if report.pre_erasure_found {
                            "Found".to_string()
                        } else {
                            "Not found".to_string()
                        },
                        Tone::Neutral,
                    ),
                    (
                        "Receipt",
                        report.verification_receipt.clone(),
                        Tone::Neutral,
                    ),
                    ("Canary hash", report.canary_hash.clone(), Tone::Neutral),
                ],
            ));
            let lines = report
                .endpoint_statuses
                .iter()
                .enumerate()
                .map(|(idx, ep)| {
                    let status =
                        |s: Option<u16>| s.map_or_else(|| "-".to_string(), |s| s.to_string());
                    grid::Line::new(
                        format!("privacy-dsar-ep-{idx}"),
                        vec![
                            grid::mono(&ink, ep.url.as_str(), ink.body)
                                .tooltip(endpoint_status_line(ep)),
                            grid::figure(&ink, status(ep.pre_erasure_status)),
                            grid::figure(&ink, status(ep.post_erasure_status)),
                            grid::words(
                                &ink,
                                if ep.post_erasure_canary_found {
                                    "Retained"
                                } else {
                                    "Gone"
                                },
                                if ep.post_erasure_canary_found {
                                    tone_ink(cx.theme(), Tone::Danger)
                                } else {
                                    ink.body
                                },
                            ),
                        ],
                    )
                })
                .collect();
            scroll = scroll
                .child(table_head(
                    cx,
                    "privacy-dsar-endpoints-head",
                    "Checked URLs",
                ))
                .child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::fill("URL", 160.0),
                            grid::Col::num("Before", 64.0),
                            grid::Col::num("After", 64.0),
                            grid::Col::text("Canary", 80.0),
                        ],
                    )
                    .fit(width)
                    .block("privacy-dsar-endpoints", lines),
                );
            if !report.retained_locations.is_empty() {
                let lines = report
                    .retained_locations
                    .iter()
                    .enumerate()
                    .map(|(idx, loc)| {
                        grid::Line::new(
                            format!("privacy-dsar-retained-{idx}"),
                            vec![
                                grid::words(&ink, loc.location.to_string(), ink.body),
                                grid::figure(&ink, loc.status_code.to_string()),
                                grid::figure(&ink, format!("#{}", loc.traffic_id)),
                                grid::mono(&ink, loc.url.as_str(), ink.body),
                            ],
                        )
                    })
                    .collect();
                scroll = scroll
                    .child(table_head(
                        cx,
                        "privacy-dsar-retained-head",
                        "Personal data retained",
                    ))
                    .child(
                        grid::Table::new(
                            &grid::Ink::of(cx.theme()),
                            &[
                                grid::Col::text("Where", 112.0),
                                grid::Col::num("Status", 64.0),
                                grid::Col::num("Traffic", 72.0).drops(1),
                                grid::Col::fill("URL", 160.0),
                            ],
                        )
                        .fit(width)
                        .block("privacy-dsar-retained", lines),
                    );
            }
        }
        None if !st.dsar_running && st.dsar_error.is_none() => {
            scroll = scroll.child(note(
                cx,
                "privacy-dsar-idle",
                "Check an in-scope erasure endpoint to get a signed receipt.",
                Some(
                    ui::button(cx, "privacy-dsar-idle-run", "Verify erasure", Kind::Quiet)
                        .on_press(|s: &mut App, _| run_dsar_verify_action(s))
                        .build(cx),
                ),
            ));
        }
        None => {}
    }
    result_region(
        cx,
        "privacy-dsar-panel",
        "Erasure receipt",
        trailing,
        scroll,
    )
}

// ---- Tab 3: ROPA / DPIA Exports & W18 DAG -------------------------------------------------

fn view_exports_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.privacy;
    let bar = ui::toolbar("privacy-export-bar", st.splits.input_w(width))
        .start(bar_title(cx, "Evidence pack"))
        .end(run_item(cx, "privacy-export-run", "Generate", false, |s| {
            run_export_preview_action(s, true);
        }))
        .more(
            MenuOption::new("Load sample pack with secrets to redact").on_press(
                |s: &mut App, _| {
                    s.privacy.export_input = sample_evidence_pack_json(true);
                    run_export_preview_action(s, true);
                },
            ),
        )
        .more(
            MenuOption::new("Load clean pack").on_press(|s: &mut App, _| {
                s.privacy.export_input = sample_evidence_pack_json(false);
                run_export_preview_action(s, true);
            }),
        )
        .build(app, cx);
    let input = region(
        "privacy-export-left",
        t,
        bar,
        [ui::code_editor(
            cx,
            "privacy-export-input-code",
            CodeEditor::new(
                "privacy-export-input",
                "Privacy evidence pack JSON",
                st.export_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.privacy.export_input = v),
        )],
    );

    let rw = st.splits.result_w(width);
    let copy = st.export_artifact.as_ref().map(|a| a.content.clone());
    let copy_title = st.export_format.title();
    let trailing = vec![
        ui::select("privacy-export-fmt", "Export format")
            .options(EXPORT_FORMAT_LABELS)
            .selected(Some(st.export_format.index()))
            .open(st.export_format_open)
            .on_open(|s, open| s.privacy.export_format_open = open)
            .on_choose(|s, idx| {
                s.privacy.export_format = ExportPreviewFormat::from_index(idx);
                run_export_preview_action(s, false);
            })
            .max_w(160.0)
            .build(cx),
        ui::icon_button(cx, "privacy-export-copy", "Copy export", Builtin::Copy)
            .disabled(copy.is_none())
            .on_press(move |s: &mut App, act: &mut Act| {
                if let Some(content) = &copy {
                    act.copy(content.clone());
                    s.toast(Tone::Success, format!("Copied the redacted {copy_title}."));
                }
            })
            .build(cx),
    ];
    let mut scroll = result_scroll(cx, "privacy-export-right-scroll");
    if let Some(err) = &st.export_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "privacy-export-error",
            err,
            |s: &mut App, _| run_export_preview_action(s, true),
        ));
    }
    match &st.export_artifact {
        Some(artifact) => {
            scroll = scroll
                .child(summary(
                    cx,
                    "privacy-export-metrics",
                    [
                        (
                            "Redactions",
                            artifact.redaction_count.to_string(),
                            Tone::Neutral,
                        ),
                        ("Schema", artifact.schema_version.clone(), Tone::Neutral),
                        ("BLAKE3", artifact.content_blake3.clone(), Tone::Neutral),
                        (
                            "Frameworks",
                            artifact
                                .frameworks_covered
                                .iter()
                                .map(|f| f.display_name())
                                .collect::<Vec<_>>()
                                .join(", "),
                            Tone::Neutral,
                        ),
                    ],
                ))
                .child(preview(cx, "privacy-export-panel", &artifact.content));
        }
        None if st.export_error.is_none() => {
            scroll = scroll.child(note(
                cx,
                "privacy-export-empty",
                "Generate an export to preview it here, redacted.",
                None,
            ));
        }
        None => {}
    }

    if !st.export_controls.is_empty() {
        let lines = st
            .export_controls
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                grid::Line::new(
                    format!("privacy-ctrl-{idx}"),
                    vec![
                        grid::mono(&ink, c.citation.as_str(), ink.body),
                        grid::words(&ink, c.control_title.as_str(), ink.body),
                        grid::words(&ink, c.evidence_summary.as_str(), ink.body),
                        grid::words(
                            &ink,
                            control_status_label(&c.status),
                            tone_ink(t, control_status_tone(&c.status)),
                        ),
                    ],
                )
            })
            .collect();
        scroll = scroll
            .child(table_head(
                cx,
                "privacy-export-controls-head",
                "Control coverage",
            ))
            .child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text("Citation", 140.0),
                        grid::Col::fill("Control", 160.0),
                        grid::Col::fill("Evidence", 160.0).drops(1),
                        grid::Col::text("Status", 120.0),
                    ],
                )
                .fit(rw)
                .block("privacy-export-controls", lines),
            );
    }

    if let Some(wf) = &st.w18_workflow {
        let lines = wf
            .nodes
            .iter()
            .enumerate()
            .map(|(idx, node)| {
                grid::Line::new(
                    format!("privacy-w18-node-{idx}"),
                    vec![
                        grid::mono(&ink, node.id.as_str(), ink.body),
                        grid::words(&ink, workflow_kind_label(node.kind), ink.body),
                        grid::words(
                            &ink,
                            workflow_risk_label(node.risk),
                            tone_ink(t, workflow_risk_tone(node.risk)),
                        ),
                        grid::words(&ink, node.title.as_str(), ink.body),
                        grid::mono(
                            &ink,
                            if node.next.is_empty() {
                                "End".to_string()
                            } else {
                                node.next.join(", ")
                            },
                            ink.body,
                        ),
                    ],
                )
            })
            .collect();
        scroll = scroll
            .child(table_head(cx, "privacy-w18-head", &wf.name))
            .child(summary(
                cx,
                "privacy-w18-facts",
                [
                    ("Workflow", wf.id.clone(), Tone::Neutral),
                    ("Stages", wf.nodes.len().to_string(), Tone::Neutral),
                    ("Standards", wf.standards.join(", "), Tone::Neutral),
                ],
            ))
            .child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text("Stage", 140.0),
                        grid::Col::text("Kind", 132.0).drops(2),
                        grid::Col::text("Risk", 80.0),
                        grid::Col::fill("Step", 160.0),
                        grid::Col::text("Next", 140.0).drops(1),
                    ],
                )
                .fit(rw)
                .block("privacy-w18-dag", lines),
            );
    }

    let result = result_region(cx, "privacy-export-right", "Export", trailing, scroll);
    tool(app, cx, "privacy-export-body", width, input, result)
}

// ---- Unit Tests ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use penta_core::{EventBus, WorkspaceStore};
    use penta_lab::start_practice_lab;
    use penta_policy::ScopePolicy;

    #[test]
    fn shadow_pii_lineage_sample_covers_all_surfaces_linddun_ai_gov_and_mermaid()
    -> Result<(), Box<dyn std::error::Error>> {
        let raw = sample_privacy_lineage_json(false);
        let parsed = parse_privacy_lineage_input_json(&raw)?;
        let report = analyze_privacy_lineage(&parsed)?;

        assert_eq!(report.surfaces_analyzed, 6);
        assert!(report.shadow_pii_flow_count >= 3);
        assert!(report.ai_training_violation_count >= 1);
        assert_eq!(report.linddun_matrix.len(), 7);
        assert!(!ai_governance_alerts(&report).is_empty());
        assert!(report.mermaid_dfd.contains("flowchart"));
        // Raw synthetic PII values must never leak into the sanitized Mermaid DFD or report summaries
        assert!(!report.mermaid_dfd.contains("ada.synthetic@example.test"));
        assert!(!report.mermaid_dfd.contains("+1-555-0142"));

        // Hardened sample must produce zero shadow flows and zero AI training violations
        let clean_parsed = parse_privacy_lineage_input_json(&sample_privacy_lineage_json(true))?;
        let clean_report = analyze_privacy_lineage(&clean_parsed)?;
        assert_eq!(clean_report.shadow_pii_flow_count, 0);
        assert_eq!(clean_report.ai_training_violation_count, 0);
        assert!(ai_governance_alerts(&clean_report).is_empty());
        Ok(())
    }

    #[test]
    fn pre_consent_tracker_auditor_flags_all_categories_with_redacted_evidence()
    -> Result<(), Box<dyn std::error::Error>> {
        let exchanges: Vec<PreConsentExchange> =
            serde_json::from_str(&sample_pre_consent_exchanges_json(false))?;
        let report = audit_pre_consent_traffic(&exchanges);

        assert_eq!(report.exchanges_scanned, 3);
        assert!(report.tracker_beacon_count >= 1);
        assert!(report.tracking_cookie_count >= 1);
        assert!(report.pii_leak_count >= 2);
        assert!(report.fingerprinting_count >= 1);
        assert!(report.reidentification_count >= 1);

        let serialized = serde_json::to_string(&report)?;
        assert!(!serialized.contains("123-45-6789"));
        assert!(!serialized.contains("ada.demo@example.test"));

        let compliant: Vec<PreConsentExchange> =
            serde_json::from_str(&sample_pre_consent_exchanges_json(true))?;
        let compliant_report = audit_pre_consent_traffic(&compliant);
        assert!(compliant_report.findings.is_empty());
        Ok(())
    }

    #[test]
    fn ropa_dpia_json_html_exports_enforce_redaction_gate_and_w18_dag_loads()
    -> Result<(), Box<dyn std::error::Error>> {
        let demo_input: PrivacyEvidencePackInput =
            serde_json::from_str(&sample_evidence_pack_json(true))?;

        for fmt in [
            ExportPreviewFormat::RopaMarkdown,
            ExportPreviewFormat::DpiaMarkdown,
            ExportPreviewFormat::RegulatoryJson,
            ExportPreviewFormat::SafeHtml,
        ] {
            let export = render_privacy_export(&demo_input, fmt)?;
            assert!(
                export.redaction_count >= 2,
                "{fmt:?} must scrub synthetic demo email and sk- key"
            );
            assert_eq!(export.content_blake3.len(), 64);
            assert_eq!(export.frameworks_covered.len(), 5);
            assert!(!export.content.contains("dpo.demo@example.test"));
            assert!(
                !export
                    .content
                    .contains("sk-demoRedactionTestKey1234567890abcd")
            );
        }

        let controls = build_regulatory_control_mappings(&demo_input);
        assert!(
            controls
                .iter()
                .any(|c| c.framework == PrivacyFramework::Gdpr)
        );
        assert!(
            controls
                .iter()
                .any(|c| c.framework == PrivacyFramework::CcpaCpra)
        );
        assert!(
            controls
                .iter()
                .any(|c| c.framework == PrivacyFramework::Hipaa)
        );
        assert!(
            controls
                .iter()
                .any(|c| c.framework == PrivacyFramework::Iso27701)
        );
        assert!(
            controls
                .iter()
                .any(|c| c.framework == PrivacyFramework::EuAiAct)
        );

        let w18 = find_builtin_workflow(W18_WORKFLOW_ID).ok_or("W18 workflow missing")?;
        assert!(w18.name.starts_with("W18"));
        assert!(w18.nodes.len() >= 6);
        Ok(())
    }

    #[test]
    fn dsar_config_builder_live_lab_erasure_and_state_defaults_work()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(parse_verify_urls("   \n  ").is_err());
        assert_eq!(
            parse_verify_urls("http://127.0.0.1:8789/a\nhttp://127.0.0.1:8789/b")?,
            vec![
                "http://127.0.0.1:8789/a".to_string(),
                "http://127.0.0.1:8789/b".to_string()
            ]
        );
        assert_eq!(truncate_chars("αβγδεζηθ", 4), "αβγδ…");

        // Verify live scoped DSAR erasure against bundled practice lab (`lab-05-privacy-dsar`)
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let lab = start_practice_lab(0).await?;
            let base = lab.base_url();
            let policy = ScopePolicy::new(vec![lab.addr.to_string()], vec![], true).for_operator();
            let store = WorkspaceStore::open_in_memory()?;
            let bus = EventBus::new();

            let cfg = build_dsar_verify_config(&DsarFormDraft {
                subject_id: "alice-dsar",
                canary_marker: "dsar-canary-alice@example.test",
                extra_canaries_raw: "+1-555-0199",
                erasure_method: "DELETE",
                erasure_url: &format!("{base}/dsar/erase/alice-dsar?purge_cache=true"),
                verify_urls_raw: &format!(
                    "{base}/dsar/profile/alice-dsar\n{base}/dsar/cache/alice-dsar"
                ),
                run_pre_check: true,
                case_insensitive_match: true,
            })?;

            let report = verify_dsar_erasure(&cfg, &policy, &store, None, Some(&bus)).await?;
            assert_eq!(report.verdict, DsarVerdict::Erased);
            assert!(report.retained_locations.is_empty());
            assert_eq!(report.verification_receipt.len(), 64);

            // Fail-closed under passive_only_lock
            let locked = policy.with_passive_only_lock(true);
            let denied = verify_dsar_erasure(&cfg, &locked, &store, None, Some(&bus)).await;
            assert!(denied.is_err());

            lab.shutdown();
            Ok::<(), Box<dyn std::error::Error>>(())
        })?;

        let st = State::default();
        assert!(st.lineage_report.is_some());
        assert!(st.preconsent_report.is_some());
        assert!(st.export_artifact.is_some());
        assert!(!st.export_controls.is_empty());
        assert!(st.w18_workflow.is_some());
        Ok(())
    }

    #[test]
    fn verify_urls_keep_commas_inside_a_url_and_split_between_urls()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            parse_verify_urls("http://127.0.0.1:8789/p?fields=email,phone")?,
            vec!["http://127.0.0.1:8789/p?fields=email,phone"]
        );
        assert_eq!(
            parse_verify_urls("http://h/a,http://h/b, https://h/c,\nhttp://h/d")?,
            vec!["http://h/a", "http://h/b", "https://h/c", "http://h/d"]
        );
        assert!(parse_verify_urls(" , ,\n").is_err());
        Ok(())
    }

    #[test]
    fn endpoint_status_line_shows_values_not_debug_options() {
        let ep = DsarSurfaceStatus {
            url: "http://h/p".to_string(),
            pre_erasure_status: Some(200),
            pre_erasure_canary_found: Some(true),
            post_erasure_status: None,
            post_erasure_canary_found: false,
            traffic_ids: Vec::new(),
        };
        assert_eq!(
            endpoint_status_line(&ep),
            "pre=200 (found=true), post=- (retained=false)"
        );
        let skipped = DsarSurfaceStatus {
            pre_erasure_canary_found: None,
            ..ep
        };
        assert!(endpoint_status_line(&skipped).contains("(found=-)"));
    }
}
