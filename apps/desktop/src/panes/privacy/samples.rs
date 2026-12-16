//! The demo data of the Privacy pane: sample inputs for each tool, loaded by "Load demo data".
//! Nothing here is read at start-up; every value is synthetic.

use super::model::{Date, Dir, Extension, Group, Kind, Part, Regime, Request, Step};
use penta_core::{
    DpiaRiskItem, DsarSummary, HeaderList, LinddunCategory as ExportLinddunCategory,
    PrivacyEvidencePackInput, PrivacyFramework, PrivacyRiskLevel, RopaActivity,
};
use penta_protect::{
    ConsentBasis, PiiCategory, PrivacyLineageInput, PrivacySurfaceInput, SchemaColumn, SchemaKind,
    SchemaTable, TrafficDirection,
};
use penta_proxy::PreConsentExchange;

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

// ---- Demo data for the scan results and the requests --------------------------------------

/// A masked sample as the scan writes one: stars, then the last characters.
fn masked(stars: usize, tail: &str) -> String {
    format!("{}{tail}", "*".repeat(stars))
}

/// Scan results to show while demo data is on: invented hosts, paths and masked samples.
pub fn demo_groups(now_ms: i64) -> Vec<Group> {
    const HOUR: i64 = 3_600_000;
    let group = |category,
                 host: &str,
                 path: &str,
                 dir,
                 part,
                 count,
                 validated,
                 ago_h: i64,
                 sample: String| Group {
        category,
        host: host.to_string(),
        path: path.to_string(),
        dir,
        part,
        count,
        validated,
        first_ms: now_ms - ago_h * HOUR,
        last_ms: now_ms - HOUR,
        sample,
        exchange: None,
    };
    vec![
        group(
            PiiCategory::CreditCard,
            "pay.shop.example:443",
            "/api/checkout",
            Dir::Request,
            Part::Body,
            14,
            true,
            30,
            masked(12, "0004"),
        ),
        group(
            PiiCategory::Email,
            "shop.example:443",
            "/api/account",
            Dir::Response,
            Part::Body,
            96,
            false,
            48,
            masked(12, "e.test"),
        ),
        group(
            PiiCategory::Email,
            "shop.example:443",
            "/login",
            Dir::Request,
            Part::Body,
            31,
            false,
            48,
            masked(12, "e.test"),
        ),
        group(
            PiiCategory::Iban,
            "bank.shop.example:443",
            "/api/payout",
            Dir::Request,
            Part::Body,
            5,
            true,
            20,
            masked(12, "0000"),
        ),
        group(
            PiiCategory::Phone,
            "shop.example:443",
            "/api/profile",
            Dir::Response,
            Part::Body,
            12,
            false,
            12,
            masked(10, "1234"),
        ),
        group(
            PiiCategory::IpAddress,
            "metrics.tracker.example:443",
            "/collect",
            Dir::Request,
            Part::Query,
            240,
            false,
            72,
            masked(9, "4.17"),
        ),
        group(
            PiiCategory::Email,
            "metrics.tracker.example:443",
            "/collect",
            Dir::Request,
            Part::Cookie,
            18,
            false,
            72,
            masked(12, "e.test"),
        ),
        group(
            PiiCategory::Ssn,
            "hr.shop.example:443",
            "/api/employee",
            Dir::Response,
            Part::Body,
            3,
            true,
            6,
            masked(7, "6789"),
        ),
    ]
}

/// Requests to show while demo data is on, dated from `today`: one open and near its
/// deadline, one past it, one extended, one closed.
pub fn demo_requests(today: Date) -> Vec<Request> {
    let request = |id, kind, regime, reference: &str, ago: i64, step, verified| Request {
        id,
        kind,
        regime,
        subject_ref: reference.to_string(),
        received: today.add_days(-ago),
        step,
        identity_verified: verified,
        extension: None,
        closed_on: None,
        notes: String::new(),
        erasure: None,
    };
    let mut extended = request(
        3,
        Kind::Portability,
        Regime::Gdpr,
        "CASE-2043",
        20,
        Step::Locating,
        true,
    );
    extended.extension = Some(Extension {
        recorded_on: today.add_days(-5),
        reason: "Large volume of records to export".to_string(),
    });
    let mut closed = request(
        4,
        Kind::Objection,
        Regime::Gdpr,
        "CASE-2012",
        40,
        Step::Closed,
        true,
    );
    closed.closed_on = Some(today.add_days(-12));
    vec![
        request(
            1,
            Kind::Access,
            Regime::Gdpr,
            "CASE-2051",
            24,
            Step::Verifying,
            false,
        ),
        request(
            2,
            Kind::Erasure,
            Regime::Ccpa,
            "CASE-2008",
            52,
            Step::Acting,
            true,
        ),
        extended,
        closed,
    ]
}
