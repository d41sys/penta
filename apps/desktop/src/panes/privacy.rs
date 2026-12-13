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
use weft::kit::{Banner, CodeEditor, MenuOption, Textarea, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, row, wrap_row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, space};

const TAB_LABELS: [&str; 3] = [
    "Shadow-PII & LINDDUN",
    "Trackers & DSAR Verifier",
    "ROPA / DPIA Exports",
];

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

    fn language(self) -> &'static str {
        match self {
            Self::RopaMarkdown | Self::DpiaMarkdown => "markdown",
            Self::RegulatoryJson => "json",
            Self::SafeHtml => "html",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::RopaMarkdown => "ROPA Markdown (GDPR Art. 30)",
            Self::DpiaMarkdown => "DPIA Markdown (GDPR Art. 35 / LINDDUN)",
            Self::RegulatoryJson => "Multi-Framework Regulatory Evidence Pack (JSON)",
            Self::SafeHtml => "Standalone XSS-Safe Privacy Evidence Pack (HTML)",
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
    tab_menu_open: bool,

    // Tab 1: Shadow-PII & LINDDUN
    lineage_input: String,
    lineage_report: Option<PrivacyLineageReport>,
    lineage_error: Option<String>,

    // Tab 2: Pre-Consent Trackers & Live Scoped DSAR Verifier
    preconsent_input: String,
    preconsent_report: Option<PreConsentAuditReport>,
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
            tab_menu_open: false,

            lineage_input,
            lineage_report,
            lineage_error: None,

            preconsent_input,
            preconsent_report,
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
        LineageLinddunCategory::Linkability => "L — Linkability",
        LineageLinddunCategory::Identifiability => "I — Identifiability",
        LineageLinddunCategory::NonRepudiation => "N — Non-Repudiation",
        LineageLinddunCategory::Detectability => "D — Detectability",
        LineageLinddunCategory::DisclosureOfInformation => "D — Disclosure",
        LineageLinddunCategory::Unawareness => "U — Unawareness",
        LineageLinddunCategory::NonCompliance => "N — Non-Compliance",
    }
}

fn pii_category_label(cat: PiiCategory) -> &'static str {
    match cat {
        PiiCategory::Email => "email",
        PiiCategory::Ssn => "ssn",
        PiiCategory::Phone => "phone",
        PiiCategory::Dob => "dob",
        PiiCategory::Iban => "iban",
        PiiCategory::CreditCard => "credit_card",
        PiiCategory::MedicalRecord => "medical_record",
        PiiCategory::Biometric => "biometric",
        PiiCategory::IpAddress => "ip_address",
        PiiCategory::CredentialSecret => "credential_secret",
    }
}

fn consent_basis_label(basis: ConsentBasis) -> &'static str {
    match basis {
        ConsentBasis::Unknown => "unknown",
        ConsentBasis::None => "none",
        ConsentBasis::ExplicitConsent => "explicit_consent",
        ConsentBasis::Contract => "contract",
        ConsentBasis::LegalObligation => "legal_obligation",
        ConsentBasis::LegitimateInterest => "legitimate_interest",
        ConsentBasis::Anonymized => "anonymized",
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
        PrivacyFindingCategory::PreConsentTrackerBeacon => "tracker-beacon",
        PrivacyFindingCategory::PreConsentTrackingCookie => "tracking-cookie",
        PrivacyFindingCategory::UrlQueryPiiLeak => "url-query-pii",
        PrivacyFindingCategory::RefererPiiLeak => "referer-pii",
        PrivacyFindingCategory::FingerprintingTelemetry => "fingerprinting",
        PrivacyFindingCategory::QuasiIdentifierReidentification => "quasi-id",
    }
}

fn dsar_verdict_label(verdict: DsarVerdict) -> &'static str {
    match verdict {
        DsarVerdict::Erased => "Erased",
        DsarVerdict::RetainedPii => "Retained PII",
        DsarVerdict::ErasureRequestFailed => "Erasure failed",
        DsarVerdict::PreCheckNotFound => "Pre-check not found",
    }
}

/// One verification URL's pre- and post-erasure result; `-` where a step did not run.
fn endpoint_status_line(ep: &DsarSurfaceStatus) -> String {
    let status = |s: Option<u16>| s.map_or_else(|| "-".to_string(), |s| s.to_string());
    let found = ep
        .pre_erasure_canary_found
        .map_or_else(|| "-".to_string(), |f| f.to_string());
    format!(
        "pre={} (found={found}) · post={} (retained={})",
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

fn control_status_tone(status: &str) -> Tone {
    match status {
        "evidenced" => Tone::Success,
        "attention_required" => Tone::Warning,
        _ => Tone::Neutral,
    }
}

fn workflow_kind_label(kind: WorkflowNodeKind) -> &'static str {
    match kind {
        WorkflowNodeKind::PolicyLock => "policy-lock",
        WorkflowNodeKind::WhiteBoxCorrelate => "lineage-correlate",
        WorkflowNodeKind::ProtectScan => "redaction-guard",
        WorkflowNodeKind::BaselineDiff => "tracker-audit",
        WorkflowNodeKind::ApprovalGate => "approval-gate",
        WorkflowNodeKind::VerifyPoc => "dsar-verify",
        WorkflowNodeKind::ExportReport => "export-pack",
        _ => "stage",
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

/// A stat on the island: its label, the figure in the tone's ink, the figure's context under it.
/// No box: stats sit side by side in a [`stats`] row.
fn metric_tile(
    cx: &Cx,
    key: &str,
    title: &str,
    value: String,
    caption: String,
    tone: Tone,
) -> El<App> {
    let t = cx.theme();
    let ink = match tone {
        Tone::Danger => t.colors.danger,
        Tone::Warning => t.colors.warning,
        Tone::Success => t.colors.success,
        _ => t.colors.text_strong,
    };
    col()
        .key(key)
        .min_w(0.0)
        .max_w(STAT_MAX_W)
        .align(Align::Start)
        .gap(space::XXS)
        .child(
            ui::text::label(t, title)
                .min_w(0.0)
                .tooltip(title.to_string()),
        )
        .child(
            ui::text::title(t, value.clone())
                .tabular_nums()
                .color(ink)
                .min_w(0.0)
                .tooltip(value),
        )
        .child(
            ui::text::caption(t, caption.clone())
                .min_w(0.0)
                .tooltip(caption),
        )
}

/// The widest a stat grows: a long figure (a digest) truncates under its tooltip.
const STAT_MAX_W: f32 = 320.0;

/// A row of [`metric_tile`] stats, 24 apart, wrapping when the region is narrow.
fn stats(key: &str, tiles: impl IntoIterator<Item = El<App>>) -> El<App> {
    wrap_row().key(key).w_full().gap(space::XL).children(tiles)
}

/// The rows of a list on the island: a hairline between each two, no box round any.
fn hairline_rows(cx: &Cx, key: &str, rows: impl IntoIterator<Item = El<App>>) -> El<App> {
    let t = cx.theme();
    let mut list = col().key(key).w_full();
    for (idx, r) in rows.into_iter().enumerate() {
        if idx > 0 {
            list = list.child(ui::divider(t));
        }
        list = list.child(r.pad_xy(0.0, space::SM));
    }
    list
}

// ---- Main View ----------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let pane_w = app.pane_width(cx, Pane::Privacy);
    let size = app.pane_size(cx, Pane::Privacy);
    let tab_fold_size = if pane_w > 0.0 && pane_w < 860.0 {
        Size::Compact
    } else {
        size
    };

    let tabs = ui::segmented("privacy-tabs", "Privacy & DSAR sections", TAB_LABELS)
        .selected(Some(app.privacy.tab.index()))
        .on_select(|s, _, idx| {
            s.privacy.tab = PrivacyTab::from_index(idx);
            s.privacy.tab_menu_open = false;
        })
        .fold(tab_fold_size, app.privacy.tab_menu_open, |s, open| {
            s.privacy.tab_menu_open = open;
        })
        .build(cx);

    let tabs_w = if tab_fold_size == Size::Compact {
        212.0
    } else {
        504.0
    };

    let mut tb = ui::toolbar("privacy-toolbar", pane_w).start(Item::new(tabs, tabs_w));

    match app.privacy.tab {
        PrivacyTab::Lineage => {
            tb = tb
                .end(
                    Item::new(
                        ui::button(cx, "privacy-sync-export", "Sync to ROPA/DPIA", Kind::Quiet)
                            .icon(Builtin::Refresh)
                            .on_press(|s: &mut App, _| sync_lineage_to_export_action(s))
                            .build(cx),
                        162.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Sync to ROPA/DPIA").on_press(|s: &mut App, _| {
                            sync_lineage_to_export_action(s);
                        }),
                    ),
                )
                .end(Item::new(
                    ui::button(cx, "privacy-lineage-run", "Analyze Lineage", Kind::Primary)
                        .icon(Builtin::Play)
                        .on_press(|s: &mut App, _| run_lineage_action(s, true))
                        .build(cx),
                    148.0,
                ));
        }
        PrivacyTab::TrackersDsar => {
            tb = tb
                .end(
                    Item::new(
                        ui::button(cx, "privacy-preconsent-run", "Audit Traffic", Kind::Quiet)
                            .icon(Builtin::Shield)
                            .on_press(|s: &mut App, _| run_preconsent_audit_action(s, true))
                            .build(cx),
                        126.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Audit Pre-Consent Traffic").on_press(|s: &mut App, _| {
                            run_preconsent_audit_action(s, true);
                        }),
                    ),
                )
                .end(Item::new(
                    ui::button(
                        cx,
                        "privacy-dsar-run",
                        if app.privacy.dsar_running {
                            "Verifying…"
                        } else {
                            "Verify DSAR Erasure"
                        },
                        Kind::Primary,
                    )
                    .icon(Builtin::Play)
                    .disabled(app.privacy.dsar_running)
                    .on_press(|s: &mut App, _| run_dsar_verify_action(s))
                    .build(cx),
                    168.0,
                ));
        }
        PrivacyTab::Exports => {
            let copy_payload = app
                .privacy
                .export_artifact
                .as_ref()
                .map(|a| a.content.clone());
            let copy_title = app.privacy.export_format.title();
            tb = tb
                .end(
                    Item::new(
                        ui::button(cx, "privacy-export-copy", "Copy Export", Kind::Quiet)
                            .icon(Builtin::Copy)
                            .disabled(copy_payload.is_none())
                            .on_press(move |s: &mut App, act: &mut Act| {
                                if let Some(content) = &copy_payload {
                                    act.copy(content.clone());
                                    s.toast(
                                        Tone::Success,
                                        format!("Copied redacted {copy_title}."),
                                    );
                                }
                            })
                            .build(cx),
                        126.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Copy Redacted Export").on_press(|s: &mut App, act| {
                            if let Some(art) = &s.privacy.export_artifact {
                                act.copy(art.content.clone());
                                s.toast(Tone::Success, "Copied redacted privacy export.");
                            }
                        }),
                    ),
                )
                .end(Item::new(
                    ui::button(cx, "privacy-export-run", "Generate Export", Kind::Primary)
                        .icon(Builtin::Download)
                        .on_press(|s: &mut App, _| run_export_preview_action(s, true))
                        .build(cx),
                    148.0,
                ));
        }
    }

    let body = match app.privacy.tab {
        PrivacyTab::Lineage => view_lineage_tab(app, cx, size),
        PrivacyTab::TrackersDsar => view_trackers_dsar_tab(app, cx, size),
        PrivacyTab::Exports => view_exports_tab(app, cx, size),
    };

    col()
        .key("privacy-root")
        .w_full()
        .h_full()
        .child(tb.build(app, cx))
        .child(ui::divider(t))
        .child(body)
}

// ---- Tab 1: Shadow-PII & LINDDUN ----------------------------------------------------------

fn view_lineage_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.privacy;

    let mut left_scroll = col()
        .key("privacy-lineage-left-scroll")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(
                    ui::button(
                        cx,
                        "privacy-lineage-sample-full",
                        "Load Multi-Surface Sample",
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| {
                        s.privacy.lineage_input = sample_privacy_lineage_json(false);
                        run_lineage_action(s, true);
                    })
                    .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        "privacy-lineage-sample-clean",
                        "Load Hardened Sample",
                        Kind::Ghost,
                    )
                    .on_press(|s: &mut App, _| {
                        s.privacy.lineage_input = sample_privacy_lineage_json(true);
                        run_lineage_action(s, true);
                    })
                    .build(cx),
                ),
        )
        .child(
            ui::text::body(
                t,
                "Multi-surface JSON covering SQL DDL, S3, BigQuery, Snowflake, AI training datasets, SourceArtifact, and HTTP/LLM payloads (raw PII values are never echoed).",
            )
            .color(t.colors.text_muted),
        );

    if let Some(err) = &st.lineage_error {
        left_scroll = left_scroll
            .child(Banner::callout("privacy-lineage-error", Tone::Danger, err.clone()).build(cx));
    }

    let left_col = col()
        .key("privacy-lineage-left")
        .child(ui::section_header(
            cx,
            "privacy-lineage-left-head",
            "Multi-Surface Lineage Input",
            std::iter::empty::<El<App>>(),
        ))
        .child(left_scroll)
        .child(ui::divider(t))
        .child(ui::code_editor(
            cx,
            "privacy-lineage-input-code",
            CodeEditor::new(
                "privacy-lineage-input",
                "PrivacyLineageInput JSON",
                st.lineage_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.privacy.lineage_input = v),
        ));

    let mut right_scroll = col()
        .key("privacy-lineage-right-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    if let Some(report) = &st.lineage_report {
        let risk_tone = if report.overall_risk_score >= 75 {
            Tone::Danger
        } else if report.overall_risk_score >= 40 {
            Tone::Warning
        } else {
            Tone::Success
        };

        right_scroll = right_scroll.child(stats(
            "privacy-lineage-metrics",
            [
                metric_tile(
                    cx,
                    "privacy-metric-surfaces",
                    "Surfaces",
                    report.surfaces_analyzed.to_string(),
                    report.workspace_name.clone(),
                    Tone::Neutral,
                ),
                metric_tile(
                    cx,
                    "privacy-metric-shadow",
                    "Shadow-PII Flows",
                    report.shadow_pii_flow_count.to_string(),
                    format!("{} total edge(s)", report.flows.len()),
                    if report.shadow_pii_flow_count > 0 {
                        Tone::Danger
                    } else {
                        Tone::Success
                    },
                ),
                metric_tile(
                    cx,
                    "privacy-metric-aigov",
                    "AI Training Alerts",
                    report.ai_training_violation_count.to_string(),
                    "EU AI Act Art. 10 / GDPR Art. 5".to_string(),
                    if report.ai_training_violation_count > 0 {
                        Tone::Danger
                    } else {
                        Tone::Success
                    },
                ),
                metric_tile(
                    cx,
                    "privacy-metric-risk",
                    "Overall Risk",
                    format!("{}/100", report.overall_risk_score),
                    format!("{} threat finding(s)", report.findings.len()),
                    risk_tone,
                ),
            ],
        ));

        // 7-Category LINDDUN Threat Matrix
        let mut matrix_col = col().key("privacy-linddun-matrix").w_full();
        for (idx, item) in report.linddun_matrix.iter().enumerate() {
            let tone = item
                .max_severity
                .map_or(Tone::Success, lineage_severity_tone);
            let sev_suffix = item.max_severity.map_or("clean", lineage_severity_label);
            let label = linddun_label(item.category);
            if idx > 0 {
                matrix_col = matrix_col.child(ui::divider(t));
            }
            matrix_col = matrix_col.child(
                row()
                    .key(format!("privacy-linddun-cell-{idx}"))
                    .w_full()
                    .pad_xy(0.0, space::XS)
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(
                        ui::text::label(t, label)
                            .grow(1.0)
                            .min_w(0.0)
                            .tooltip(label.to_string()),
                    )
                    .child(ui::tag(cx, format!("{} hit(s)", item.finding_count), tone))
                    .child(ui::text::caption(t, sev_suffix).shrink(0.0)),
            );
        }
        right_scroll = right_scroll
            .child(ui::text::body_strong(t, "7-Category LINDDUN Threat Matrix"))
            .child(matrix_col);

        // AI Training-Data Governance Alerts
        let ai_alerts = ai_governance_alerts(report);
        let mut ai_col = col()
            .key("privacy-ai-gov-alerts")
            .w_full()
            .gap(space::XS)
            .child(ui::text::body_strong(
                t,
                format!("AI Training-Data Governance Alerts ({})", ai_alerts.len()),
            ));
        if ai_alerts.is_empty() {
            ai_col = ai_col.child(
                Banner::callout(
                    "privacy-ai-gov-clean",
                    Tone::Success,
                    "No unconsented or unmasked PII detected in AI training pipelines (EU AI Act Art. 10 / GDPR Art. 5 & 25).",
                )
                .build(cx),
            );
        } else {
            let mut rows = Vec::with_capacity(ai_alerts.len());
            for (idx, alert) in ai_alerts.iter().enumerate() {
                rows.push(
                    col()
                        .key(format!("privacy-ai-alert-{idx}"))
                        .w_full()
                        .align(Align::Start)
                        .gap(space::XS)
                        .child(
                            wrap_row()
                                .gap(space::XS)
                                .align(Align::Center)
                                .child(ui::tag(
                                    cx,
                                    lineage_severity_label(alert.severity),
                                    lineage_severity_tone(alert.severity),
                                ))
                                .child(ui::tag(cx, "EU AI Act Art. 10", Tone::Danger))
                                .child(
                                    ui::text::body_strong(t, alert.location.as_str())
                                        .min_w(0.0)
                                        .tooltip(alert.location.clone()),
                                ),
                        )
                        .child(ui::text::body(t, alert.summary.as_str()))
                        .child(
                            ui::text::body(t, format!("Remediation: {}", alert.remediation))
                                .color(t.colors.text_muted),
                        ),
                );
            }
            ai_col = ai_col.child(hairline_rows(cx, "privacy-ai-alert-rows", rows));
        }
        right_scroll = right_scroll.child(ui::divider(t)).child(ai_col);

        // Shadow-PII Data-Flow Edges
        right_scroll = right_scroll
            .child(ui::divider(t))
            .child(ui::text::body_strong(
                t,
                format!("PII Data-Flow Lineage Edges ({})", report.flows.len()),
            ));
        if report.flows.is_empty() {
            right_scroll = right_scroll.child(
                ui::text::body(
                    t,
                    "No unmasked PII data-flow edges detected across the analyzed surfaces.",
                )
                .color(t.colors.text_muted),
            );
        } else {
            let mut rows = Vec::with_capacity(report.flows.len());
            for (idx, flow) in report.flows.iter().enumerate() {
                let mut flow_tags = wrap_row()
                    .gap(space::XS)
                    .align(Align::Center)
                    .child(ui::tag(
                        cx,
                        if flow.shadow_pii {
                            "Shadow PII"
                        } else {
                            "Declared"
                        },
                        if flow.shadow_pii {
                            Tone::Danger
                        } else {
                            Tone::Neutral
                        },
                    ))
                    .child(ui::tag(
                        cx,
                        format!("basis: {}", consent_basis_label(flow.legal_basis)),
                        consent_basis_tone(flow.legal_basis),
                    ))
                    .child(ui::tag(
                        cx,
                        format!("risk {}/100", flow.risk_score),
                        if flow.risk_score >= 75 {
                            Tone::Danger
                        } else if flow.risk_score >= 40 {
                            Tone::Warning
                        } else {
                            Tone::Success
                        },
                    ));
                for cat in &flow.pii_categories {
                    flow_tags =
                        flow_tags.child(ui::tag(cx, pii_category_label(*cat), Tone::Neutral));
                }
                let edge_text = format!("{} -> {}", flow.source, flow.destination);
                rows.push(
                    col()
                        .key(format!("privacy-flow-{idx}"))
                        .w_full()
                        .align(Align::Start)
                        .gap(space::XS)
                        .child(
                            ui::text::data(t, edge_text.clone())
                                .min_w(0.0)
                                .tooltip(edge_text),
                        )
                        .child(flow_tags),
                );
            }
            right_scroll = right_scroll.child(hairline_rows(cx, "privacy-flows", rows));
        }

        // Privacy Findings
        if !report.findings.is_empty() {
            right_scroll = right_scroll
                .child(ui::divider(t))
                .child(ui::text::body_strong(
                    t,
                    format!("Privacy Threat Findings ({})", report.findings.len()),
                ));
            let mut rows = Vec::with_capacity(report.findings.len());
            for (idx, finding) in report.findings.iter().enumerate() {
                let mut ref_tags = wrap_row()
                    .gap(space::XS)
                    .align(Align::Center)
                    .child(ui::tag(
                        cx,
                        lineage_severity_label(finding.severity),
                        lineage_severity_tone(finding.severity),
                    ))
                    .child(ui::tag(cx, finding.surface.as_str(), Tone::Neutral));
                for cref in finding.compliance_refs.iter().take(4) {
                    ref_tags = ref_tags.child(ui::tag(cx, cref.as_str(), Tone::Neutral));
                }
                rows.push(
                    col()
                        .key(format!("privacy-finding-{idx}"))
                        .w_full()
                        .align(Align::Start)
                        .gap(space::XS)
                        .child(ref_tags)
                        .child(
                            ui::text::body_strong(t, finding.title.as_str())
                                .min_w(0.0)
                                .tooltip(finding.title.clone()),
                        )
                        .child(ui::text::body(t, finding.summary.as_str()))
                        .child(
                            ui::text::data_muted(t, finding.location.as_str())
                                .min_w(0.0)
                                .tooltip(finding.location.clone()),
                        )
                        .child(
                            ui::text::body(t, format!("Remediation: {}", finding.remediation))
                                .color(t.colors.text_muted),
                        ),
                );
            }
            right_scroll = right_scroll.child(hairline_rows(cx, "privacy-findings", rows));
        }

        // Copyable Sanitized Mermaid DFD
        let mermaid_copy = report.mermaid_dfd.clone();
        let mermaid_editor = CodeEditor::new(
            "privacy-mermaid-editor",
            "Sanitized Mermaid DFD",
            report.mermaid_dfd.clone(),
        )
        .language("text")
        .read_only(true)
        .min_height(180.0);

        right_scroll = right_scroll.child(ui::divider(t)).child(
            col()
                .key("privacy-mermaid-panel")
                .w_full()
                .gap(space::SM)
                .child(
                    wrap_row()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(ui::text::body_strong(t, "Sanitized Mermaid DFD"))
                        .child(
                            ui::button(cx, "privacy-copy-mermaid", "Copy Mermaid DFD", Kind::Quiet)
                                .icon(Builtin::Copy)
                                .on_press(move |s: &mut App, act: &mut Act| {
                                    act.copy(mermaid_copy.clone());
                                    s.toast(Tone::Success, "Copied sanitized Mermaid DFD.");
                                })
                                .build(cx),
                        ),
                )
                .child(col().w_full().h(200.0).child(ui::code_editor(
                    cx,
                    "privacy-mermaid-code",
                    mermaid_editor,
                ))),
        );
    } else {
        right_scroll = right_scroll.child(ui::empty_state(
            cx,
            "privacy-lineage-empty",
            "No privacy lineage report yet",
            Some("Load a sample or paste multi-surface JSON and run Analyze Lineage."),
            None,
        ));
    }

    let right_col = col()
        .key("privacy-lineage-right")
        .child(ui::section_header(
            cx,
            "privacy-lineage-right-head",
            "Shadow-PII Lineage, LINDDUN Matrix & Mermaid DFD",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("privacy-lineage-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(450.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("privacy-lineage-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(320.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
}

// ---- Tab 2: Trackers & DSAR Verifier ------------------------------------------------------

fn view_trackers_dsar_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.privacy;

    let method_select = ui::select("privacy-dsar-method", "Erasure HTTP method")
        .options(DSAR_METHODS)
        .selected(Some(st.dsar_method_idx))
        .open(st.dsar_method_open)
        .on_open(|s, open| s.privacy.dsar_method_open = open)
        .on_choose(|s, idx| {
            s.privacy.dsar_method_idx = idx;
            s.privacy.dsar_method_open = false;
        })
        .max_w(132.0)
        .build(cx);

    let mut capture = col()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            ui::text::body_strong(t, "Pre-Consent Tracker, Cookie & Cross-Context PII Auditor")
                .min_w(0.0)
                .tooltip("Pre-Consent Tracker, Cookie & Cross-Context PII Auditor"),
        )
        .child(
            wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(
                    ui::button(
                        cx,
                        "privacy-preconsent-sample-vuln",
                        "Load Violation Capture",
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| {
                        s.privacy.preconsent_input = sample_pre_consent_exchanges_json(false);
                        run_preconsent_audit_action(s, true);
                    })
                    .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        "privacy-preconsent-sample-clean",
                        "Load Compliant Capture",
                        Kind::Ghost,
                    )
                    .on_press(|s: &mut App, _| {
                        s.privacy.preconsent_input = sample_pre_consent_exchanges_json(true);
                        run_preconsent_audit_action(s, true);
                    })
                    .build(cx),
                ),
        );

    if let Some(err) = &st.preconsent_error {
        capture = capture.child(
            Banner::callout("privacy-preconsent-error", Tone::Danger, err.clone()).build(cx),
        );
    }

    let left_scroll = col()
        .key("privacy-trackers-left-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            ui::text::body_strong(t, "Live Scoped DSAR Right-to-Erasure Verifier")
                .min_w(0.0)
                .tooltip("Live Scoped DSAR Right-to-Erasure Verifier"),
        )
        .child(
            ui::text::body(
                t,
                "Strictly enforces workspace ScopePolicy + PinnedResolver SSRF pinning and passive_only_lock fail-closed before any network I/O.",
            )
            .color(t.colors.text_muted),
        )
        .child(
            ui::labeled_field(
                cx,
                "Subject",
                ui::field(
                    cx,
                    "privacy-dsar-subject",
                    "Subject ID",
                    st.dsar_subject_id.clone(),
                )
                .on_change(|s: &mut App, _, v| s.privacy.dsar_subject_id = v)
                .build(cx)
                .grow(1.0)
                .min_w(0.0),
            )
            .w_full(),
        )
        .child(
            ui::labeled_field(
                cx,
                "Canary",
                ui::field(
                    cx,
                    "privacy-dsar-canary",
                    "Synthetic canary marker",
                    st.dsar_canary_marker.clone(),
                )
                .on_change(|s: &mut App, _, v| s.privacy.dsar_canary_marker = v)
                .build(cx)
                .grow(1.0)
                .min_w(0.0),
            )
            .w_full(),
        )
        .child(
            ui::labeled_field(
                cx,
                "Extra",
                ui::field(
                    cx,
                    "privacy-dsar-extra",
                    "Extra canaries (CSV, optional)",
                    st.dsar_extra_canaries.clone(),
                )
                .on_change(|s: &mut App, _, v| s.privacy.dsar_extra_canaries = v)
                .build(cx)
                .grow(1.0)
                .min_w(0.0),
            )
            .w_full(),
        )
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(method_select)
                .child(
                    ui::labeled_field(
                        cx,
                        "Erase URL",
                        ui::field(
                            cx,
                            "privacy-dsar-url",
                            "Scoped erasure endpoint URL",
                            st.dsar_erasure_url.clone(),
                        )
                        .on_change(|s: &mut App, _, v| s.privacy.dsar_erasure_url = v)
                        .build(cx)
                        .grow(1.0)
                        .min_w(0.0),
                    )
                    .grow(1.0)
                    .min_w(0.0),
                ),
        )
        .child(
            ui::text::body(
                t,
                "Verification URLs (one scoped URL per line, queried before & after erasure):",
            )
            .color(t.colors.text_muted),
        )
        .child(
            Textarea::new(
                "privacy-dsar-verify-urls",
                "Verification URLs",
                st.dsar_verify_urls.clone(),
            )
            .min_height(84.0)
            .on_change(|s: &mut App, _, v| s.privacy.dsar_verify_urls = v)
            .build(cx),
        )
        .child(
            wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(
                    ui::chip_toggle(
                        cx,
                        "privacy-dsar-precheck",
                        "Pre-check canary",
                        st.dsar_run_pre_check,
                    )
                    .on_change(|s: &mut App, _, on| s.privacy.dsar_run_pre_check = on)
                    .build(cx),
                )
                .child(
                    ui::chip_toggle(
                        cx,
                        "privacy-dsar-nocase",
                        "Case-insensitive match",
                        st.dsar_case_insensitive,
                    )
                    .on_change(|s: &mut App, _, on| s.privacy.dsar_case_insensitive = on)
                    .build(cx),
                ),
        );

    let left_col = col()
        .key("privacy-trackers-left")
        .child(ui::section_header(
            cx,
            "privacy-trackers-left-head",
            "Pre-Consent Capture & DSAR Erasure Config",
            std::iter::empty::<El<App>>(),
        ))
        .child(capture)
        .child(ui::divider(t))
        .child(ui::code_editor(
            cx,
            "privacy-preconsent-input-code",
            CodeEditor::new(
                "privacy-preconsent-input",
                "PreConsentExchange JSON array",
                st.preconsent_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.privacy.preconsent_input = v),
        ))
        .child(ui::divider(t))
        .child(left_scroll);

    let mut right_scroll = col()
        .key("privacy-trackers-right-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    // Pre-Consent Audit Results
    if let Some(report) = &st.preconsent_report {
        right_scroll = right_scroll
            .child(ui::text::body_strong(
                t,
                format!(
                    "Pre-Consent & Tracker Audit Results ({} finding(s))",
                    report.findings.len()
                ),
            ))
            .child(stats(
                "privacy-preconsent-metrics",
                [
                    metric_tile(
                        cx,
                        "privacy-pc-beacons",
                        "Trackers",
                        report.tracker_beacon_count.to_string(),
                        format!("{} exchange(s)", report.exchanges_scanned),
                        if report.tracker_beacon_count > 0 {
                            Tone::Danger
                        } else {
                            Tone::Success
                        },
                    ),
                    metric_tile(
                        cx,
                        "privacy-pc-cookies",
                        "Cookies",
                        report.tracking_cookie_count.to_string(),
                        "Pre-consent Set-Cookie".to_string(),
                        if report.tracking_cookie_count > 0 {
                            Tone::Warning
                        } else {
                            Tone::Success
                        },
                    ),
                    metric_tile(
                        cx,
                        "privacy-pc-pii",
                        "PII Leaks",
                        report.pii_leak_count.to_string(),
                        "Query & Referer (redacted)".to_string(),
                        if report.pii_leak_count > 0 {
                            Tone::Danger
                        } else {
                            Tone::Success
                        },
                    ),
                    metric_tile(
                        cx,
                        "privacy-pc-fp",
                        "Fingerprint / QID",
                        format!(
                            "{} / {}",
                            report.fingerprinting_count, report.reidentification_count
                        ),
                        "Canvas/WebGL + zip/dob/gender".to_string(),
                        if report.fingerprinting_count + report.reidentification_count > 0 {
                            Tone::Warning
                        } else {
                            Tone::Success
                        },
                    ),
                ],
            ));

        if report.findings.is_empty() {
            right_scroll = right_scroll.child(
                Banner::callout(
                    "privacy-preconsent-clean",
                    Tone::Success,
                    "No pre-consent trackers, non-essential cookies, PII leaks, or fingerprinting beacons detected.",
                )
                .build(cx),
            );
        } else {
            let mut rows = Vec::with_capacity(report.findings.len());
            for (idx, finding) in report.findings.iter().enumerate() {
                rows.push(
                    col()
                        .key(format!("privacy-preconsent-finding-{idx}"))
                        .w_full()
                        .align(Align::Start)
                        .gap(space::XS)
                        .child(
                            wrap_row()
                                .gap(space::XS)
                                .align(Align::Center)
                                .child(ui::tag(
                                    cx,
                                    audit_severity_label(finding.severity),
                                    audit_severity_tone(finding.severity),
                                ))
                                .child(ui::tag(
                                    cx,
                                    audit_category_label(finding.category),
                                    Tone::Neutral,
                                ))
                                .child(ui::tag(cx, finding.rule_id.as_str(), Tone::Neutral)),
                        )
                        .child(
                            ui::text::body_strong(t, finding.title.as_str())
                                .min_w(0.0)
                                .tooltip(finding.title.clone()),
                        )
                        .child(
                            ui::text::data(t, finding.evidence_redacted.as_str())
                                .min_w(0.0)
                                .tooltip(finding.evidence_redacted.clone()),
                        )
                        .child(ui::text::body(t, finding.detail.as_str()).align_self(Align::Start))
                        .child(
                            ui::text::caption(t, finding.url.as_str())
                                .min_w(0.0)
                                .tooltip(finding.url.clone()),
                        ),
                );
            }
            right_scroll =
                right_scroll.child(hairline_rows(cx, "privacy-preconsent-findings", rows));
        }
    }

    // Live DSAR Erasure Verification Report Panel
    let mut dsar_col = col()
        .key("privacy-dsar-panel")
        .w_full()
        .gap(space::SM)
        .child(ui::text::body_strong(
            t,
            "DSAR Right-to-Erasure Verification Receipt",
        ));

    if st.dsar_running {
        dsar_col = dsar_col.child(
            Banner::callout(
                "privacy-dsar-running",
                Tone::Neutral,
                "Running scoped DSAR verification through workspace ScopePolicy and PinnedResolver…",
            )
            .build(cx),
        );
    }
    if let Some(err) = &st.dsar_error {
        dsar_col = dsar_col
            .child(Banner::callout("privacy-dsar-error", Tone::Danger, err.clone()).build(cx));
    }

    if let Some(report) = &st.dsar_report {
        let receipt_copy = report.verification_receipt.clone();
        let receipt_short = truncate_chars(&report.verification_receipt, 24);
        let canary_short = truncate_chars(&report.canary_hash, 20);
        dsar_col = dsar_col
            .child(
                wrap_row()
                    .key("privacy-dsar-summary")
                    .gap(space::XS)
                    .align(Align::Center)
                    .child(ui::tag(
                        cx,
                        dsar_verdict_label(report.verdict),
                        dsar_verdict_tone(report.verdict),
                    ))
                    .child(ui::tag(
                        cx,
                        format!("subject: {}", report.subject_id),
                        Tone::Neutral,
                    ))
                    .child(ui::tag(
                        cx,
                        format!(
                            "erasure HTTP: {}",
                            report
                                .erasure_status_code
                                .map_or_else(|| "skipped".to_string(), |c| c.to_string())
                        ),
                        Tone::Neutral,
                    ))
                    .child(
                        ui::button(
                            cx,
                            "privacy-dsar-copy-receipt",
                            "Copy BLAKE3 Receipt",
                            Kind::Quiet,
                        )
                        .icon(Builtin::Copy)
                        .on_press(move |s: &mut App, act: &mut Act| {
                            act.copy(receipt_copy.clone());
                            s.toast(Tone::Success, "Copied DSAR BLAKE3 verification receipt.");
                        })
                        .build(cx),
                    ),
            )
            .child(
                col()
                    .w_full()
                    .align(Align::Start)
                    .gap(space::XXS)
                    .child(
                        ui::text::data(t, format!("BLAKE3 receipt: {receipt_short}"))
                            .min_w(0.0)
                            .tooltip(report.verification_receipt.clone()),
                    )
                    .child(
                        ui::text::caption(
                            t,
                            format!(
                                "Canary hash: {canary_short} (raw canary never stored) · pre-check: {} (found={})",
                                report.pre_check_performed, report.pre_erasure_found
                            ),
                        )
                        .min_w(0.0)
                        .tooltip(report.canary_hash.clone()),
                    ),
            );

        if !report.retained_locations.is_empty() {
            dsar_col = dsar_col.child(ui::text::body_strong(
                t,
                format!(
                    "Retained PII Locations ({})",
                    report.retained_locations.len()
                ),
            ));
            let mut rows = Vec::with_capacity(report.retained_locations.len());
            for (idx, loc) in report.retained_locations.iter().enumerate() {
                rows.push(
                    col()
                        .key(format!("privacy-dsar-retained-{idx}"))
                        .w_full()
                        .align(Align::Start)
                        .gap(space::XS)
                        .child(
                            wrap_row()
                                .gap(space::XS)
                                .align(Align::Center)
                                .child(ui::tag(cx, "Retained", Tone::Danger))
                                .child(ui::tag(
                                    cx,
                                    format!("HTTP {}", loc.status_code),
                                    Tone::Warning,
                                ))
                                .child(ui::tag(cx, format!("in {}", loc.location), Tone::Neutral))
                                .child(ui::tag(
                                    cx,
                                    format!("traffic #{}", loc.traffic_id),
                                    Tone::Neutral,
                                )),
                        )
                        .child(
                            ui::text::data(t, loc.url.as_str())
                                .min_w(0.0)
                                .tooltip(loc.url.clone()),
                        ),
                );
            }
            dsar_col = dsar_col.child(hairline_rows(cx, "privacy-dsar-retained", rows));
        }

        let mut endpoints = Vec::with_capacity(report.endpoint_statuses.len());
        for (idx, ep) in report.endpoint_statuses.iter().enumerate() {
            let status_line = endpoint_status_line(ep);
            endpoints.push(
                col()
                    .key(format!("privacy-dsar-ep-{idx}"))
                    .w_full()
                    .align(Align::Start)
                    .gap(space::XXS)
                    .child(
                        ui::text::data(t, ep.url.as_str())
                            .min_w(0.0)
                            .tooltip(ep.url.clone()),
                    )
                    .child(
                        ui::text::caption(t, status_line.clone())
                            .min_w(0.0)
                            .tooltip(status_line),
                    ),
            );
        }
        dsar_col = dsar_col.child(hairline_rows(cx, "privacy-dsar-endpoints", endpoints));
    } else if !st.dsar_running && st.dsar_error.is_none() {
        dsar_col = dsar_col.child(
            ui::text::body(
                t,
                "Configure a scoped erasure URL + verification URLs (e.g. bundled lab-05-privacy-dsar) and click Verify DSAR Erasure to produce a BLAKE3 verification receipt.",
            )
            .color(t.colors.text_muted)
            .align_self(Align::Start),
        );
    }

    right_scroll = right_scroll.child(ui::divider(t)).child(dsar_col);

    let right_col = col()
        .key("privacy-trackers-right")
        .child(ui::section_header(
            cx,
            "privacy-trackers-right-head",
            "Pre-Consent Audit Findings & DSAR Verification Receipt",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("privacy-trackers-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(470.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("privacy-trackers-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(340.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
}

// ---- Tab 3: ROPA / DPIA Exports & W18 DAG -------------------------------------------------

fn view_exports_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.privacy;

    let mut left_scroll = col()
        .key("privacy-export-left-scroll")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(
                    ui::button(
                        cx,
                        "privacy-export-sample-demo",
                        "Load Sample Pack (Redaction Demo)",
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| {
                        s.privacy.export_input = sample_evidence_pack_json(true);
                        run_export_preview_action(s, true);
                    })
                    .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        "privacy-export-sample-clean",
                        "Load Clean Pack",
                        Kind::Ghost,
                    )
                    .on_press(|s: &mut App, _| {
                        s.privacy.export_input = sample_evidence_pack_json(false);
                        run_export_preview_action(s, true);
                    })
                    .build(cx),
                ),
        )
        .child(
            ui::text::body(
                t,
                "Interactive GDPR Art. 30 ROPA & GDPR Art. 35 / LINDDUN DPIA JSON. Every export runs through Penta's mandatory redaction gate before emission.",
            )
            .color(t.colors.text_muted),
        );

    if let Some(err) = &st.export_error {
        left_scroll = left_scroll
            .child(Banner::callout("privacy-export-error", Tone::Danger, err.clone()).build(cx));
    }

    let left_col = col()
        .key("privacy-export-left")
        .child(ui::section_header(
            cx,
            "privacy-export-left-head",
            "ROPA & DPIA Evidence Pack Input",
            std::iter::empty::<El<App>>(),
        ))
        .child(left_scroll)
        .child(ui::divider(t))
        .child(ui::code_editor(
            cx,
            "privacy-export-input-code",
            CodeEditor::new(
                "privacy-export-input",
                "PrivacyEvidencePackInput JSON",
                st.export_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.privacy.export_input = v),
        ));

    let fmt_fold = if size == Size::Compact {
        Size::Compact
    } else {
        Size::Wide
    };
    let format_switcher = ui::segmented(
        "privacy-export-fmt",
        "Privacy export format",
        EXPORT_FORMAT_LABELS,
    )
    .selected(Some(st.export_format.index()))
    .on_select(|s, _, idx| {
        s.privacy.export_format = ExportPreviewFormat::from_index(idx);
        s.privacy.export_format_open = false;
        run_export_preview_action(s, false);
    })
    .fold(fmt_fold, st.export_format_open, |s, open| {
        s.privacy.export_format_open = open;
    })
    .build(cx);

    let mut right_scroll = col()
        .key("privacy-export-right-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(format_switcher);

    if let Some(artifact) = &st.export_artifact {
        let hash_short = truncate_chars(&artifact.content_blake3, 18);
        right_scroll = right_scroll.child(stats(
            "privacy-export-metrics",
            [
                metric_tile(
                    cx,
                    "privacy-exp-redactions",
                    "Redaction Gate",
                    format!("{} scrubbed", artifact.redaction_count),
                    "Zero raw PII/secrets verified".to_string(),
                    Tone::Success,
                ),
                metric_tile(
                    cx,
                    "privacy-exp-hash",
                    "BLAKE3 Digest",
                    hash_short,
                    artifact.content_blake3.clone(),
                    Tone::Neutral,
                ),
                metric_tile(
                    cx,
                    "privacy-exp-schema",
                    "Schema",
                    artifact.format.as_str().to_string(),
                    artifact.schema_version.clone(),
                    Tone::Neutral,
                ),
            ],
        ));

        let mut fw_row = wrap_row()
            .key("privacy-export-frameworks")
            .gap(space::XS)
            .align(Align::Center)
            .child(ui::text::label(t, "Covered Frameworks:"));
        for fw in &artifact.frameworks_covered {
            fw_row = fw_row.child(ui::tag(cx, fw.display_name(), Tone::Neutral));
        }
        right_scroll = right_scroll.child(fw_row);

        let preview_editor = CodeEditor::new(
            "privacy-export-preview-editor",
            st.export_format.title(),
            artifact.content.clone(),
        )
        .language(st.export_format.language())
        .read_only(true)
        .line_numbers(false)
        .min_height(220.0);

        right_scroll = right_scroll.child(
            col()
                .key("privacy-export-panel")
                .w_full()
                .gap(space::XS)
                .child(
                    ui::text::body_strong(t, st.export_format.title())
                        .min_w(0.0)
                        .tooltip(st.export_format.title().to_string()),
                )
                .child(col().w_full().h(240.0).child(ui::code_editor(
                    cx,
                    "privacy-export-preview-code",
                    preview_editor,
                ))),
        );
    } else {
        right_scroll = right_scroll.child(ui::empty_state(
            cx,
            "privacy-export-empty",
            "No privacy export generated",
            Some(
                "Fix any JSON error and click Generate Export to preview redacted ROPA, DPIA, JSON, or HTML.",
            ),
            None,
        ));
    }

    // Regulatory Control Mappings
    if !st.export_controls.is_empty() {
        let mut ctrl_col = col()
            .key("privacy-export-controls")
            .w_full()
            .gap(space::SM)
            .child(ui::text::body_strong(
                t,
                format!("Regulatory Control Mappings ({})", st.export_controls.len()),
            ));
        for (idx, ctrl) in st.export_controls.iter().enumerate() {
            if idx > 0 {
                ctrl_col = ctrl_col.child(ui::divider(t));
            }
            ctrl_col = ctrl_col.child(
                col()
                    .key(format!("privacy-ctrl-{idx}"))
                    .w_full()
                    .gap(space::XXS)
                    .child(
                        wrap_row()
                            .gap(space::XS)
                            .align(Align::Center)
                            .child(ui::tag(cx, ctrl.citation.as_str(), Tone::Neutral))
                            .child(ui::tag(
                                cx,
                                ctrl.status.as_str(),
                                control_status_tone(&ctrl.status),
                            ))
                            .child(
                                ui::text::body_strong(t, ctrl.control_title.as_str())
                                    .min_w(0.0)
                                    .tooltip(ctrl.control_title.clone()),
                            ),
                    )
                    .child(
                        ui::text::body(t, ctrl.evidence_summary.as_str())
                            .color(t.colors.text_muted)
                            .align_self(Align::Start),
                    ),
            );
        }
        right_scroll = right_scroll.child(ui::divider(t)).child(ctrl_col);
    }

    // W18 Workflow DAG Summary
    if let Some(wf) = &st.w18_workflow {
        let mut wf_col = col()
            .key("privacy-w18-dag")
            .w_full()
            .gap(space::SM)
            .child(
                ui::text::body_strong(t, wf.name.as_str())
                    .min_w(0.0)
                    .tooltip(wf.name.clone()),
            )
            .child(
                ui::text::body(
                    t,
                    format!(
                        "Workflow ID: {} — {} DAG stages (Approval-gated Active DSAR Erasure Verification)",
                        wf.id,
                        wf.nodes.len()
                    ),
                )
                .color(t.colors.text_muted)
                .align_self(Align::Start),
            );

        if !wf.standards.is_empty() {
            let mut std_row = wrap_row().gap(space::XS).align(Align::Center);
            for std_name in &wf.standards {
                std_row = std_row.child(ui::tag(cx, std_name.as_str(), Tone::Neutral));
            }
            wf_col = wf_col.child(std_row);
        }

        for (idx, node) in wf.nodes.iter().enumerate() {
            if idx > 0 {
                wf_col = wf_col.child(ui::divider(t));
            }
            let next_str = if node.next.is_empty() {
                "terminal".to_string()
            } else {
                format!("next -> {}", node.next.join(", "))
            };
            wf_col = wf_col.child(
                col()
                    .key(format!("privacy-w18-node-{idx}"))
                    .w_full()
                    .gap(space::XXS)
                    .child(
                        wrap_row()
                            .gap(space::XS)
                            .align(Align::Center)
                            .child(ui::tag(cx, node.id.as_str(), Tone::Neutral))
                            .child(ui::tag(cx, workflow_kind_label(node.kind), Tone::Neutral))
                            .child(ui::tag(
                                cx,
                                workflow_risk_label(node.risk),
                                workflow_risk_tone(node.risk),
                            )),
                    )
                    .child(
                        ui::text::body(t, node.title.as_str())
                            .min_w(0.0)
                            .align_self(Align::Start)
                            .tooltip(node.title.clone()),
                    )
                    .child(
                        ui::text::caption(t, next_str.clone())
                            .min_w(0.0)
                            .tooltip(next_str),
                    ),
            );
        }

        right_scroll = right_scroll.child(ui::divider(t)).child(wf_col);
    }

    let right_col = col()
        .key("privacy-export-right")
        .child(ui::section_header(
            cx,
            "privacy-export-right-head",
            "Redacted Export Preview, Controls & W18 DAG",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("privacy-export-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(450.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("privacy-export-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(320.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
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
            "pre=200 (found=true) · post=- (retained=false)"
        );
        let skipped = DsarSurfaceStatus {
            pre_erasure_canary_found: None,
            ..ep
        };
        assert!(endpoint_status_line(&skipped).contains("(found=-)"));
    }
}
