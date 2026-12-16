//! Multi-Surface Shadow-PII & Data-Flow Lineage + Deterministic LINDDUN DFD Engine.
//!
//! Pure-Rust, bounded (`MAX_LINEAGE_JSON_BYTES` / `MAX_SURFACE_ITEMS`), linear-time (`O(N)`)
//! privacy threat modeling across:
//! - [`PrivacySurfaceInput::SourceArtifact`]: source code & config scanning for unmasked PII
//!   literals, unredacted PII logging sinks, and raw prompt construction forwarding user PII to
//!   external LLM APIs.
//! - [`PrivacySurfaceInput::HttpLlmPayload`]: outbound/inbound HTTP API and LLM prompt/response
//!   Shadow-PII flow detection without ever echoing raw PII values.
//! - [`PrivacySurfaceInput::DataStoreSchema`]: SQL DDL, S3 Bucket, BigQuery, and Snowflake schema
//!   analysis for unmasked PII columns, missing encryption at rest, missing retention TTLs, and
//!   EU AI Act Art. 10 / GDPR Art. 5 & 25 AI training-data governance violations.
//!
//! Reuses [`SecretScanner`] for validated payment card (Luhn), US SSN, IBAN (ISO 13616 Mod-97),
//! and secret detection, maps findings across all 7 [`LinddunCategory`] threat classes, and
//! generates a strictly sanitized Mermaid Data Flow Diagram (`mermaid_dfd`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::scanner::{FindingCategory, ScanSurface, SecretScanner, iban_mod97_valid, luhn_valid};

/// Maximum accepted JSON or aggregate in-memory input payload size (4 MiB).
pub const MAX_LINEAGE_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of multi-surface items accepted in a single lineage analysis run.
pub const MAX_SURFACE_ITEMS: usize = 5_000;

/// Maximum number of Mermaid label characters retained after sanitization.
const MAX_MERMAID_LABEL_CHARS: usize = 64;

/// Maximum safe retention period (days) before flagging excessive PII retention (~7 years).
const MAX_RECOMMENDED_RETENTION_DAYS: u32 = 2_555;

/// Errors returned by the multi-surface privacy lineage and LINDDUN DFD analyzer.
///
/// Error display messages never echo raw PII or secret plaintext.
#[derive(Debug, Error)]
pub enum PrivacyLineageError {
    #[error("privacy lineage payload too large: {bytes} bytes exceeds maximum {max_bytes} bytes")]
    PayloadTooLarge { bytes: usize, max_bytes: usize },
    #[error("too many surface items: {count} exceeds maximum {max_items}")]
    TooManySurfaceItems { count: usize, max_items: usize },
    #[error("invalid privacy lineage JSON payload: {0}")]
    InvalidJson(String),
    #[error("invalid privacy lineage input: {0}")]
    InvalidInput(String),
}

/// Supported data store schema surface kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaKind {
    SqlDdl,
    S3Bucket,
    BigQuery,
    Snowflake,
}

impl SchemaKind {
    const fn as_label(self) -> &'static str {
        match self {
            Self::SqlDdl => "sql_ddl",
            Self::S3Bucket => "s3_bucket",
            Self::BigQuery => "bigquery",
            Self::Snowflake => "snowflake",
        }
    }
}

/// Direction of an HTTP or LLM traffic payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficDirection {
    Outbound,
    Inbound,
    Prompt,
    Response,
}

impl TrafficDirection {
    const fn is_egress(self) -> bool {
        matches!(self, Self::Outbound | Self::Prompt)
    }

    const fn is_llm_channel(self) -> bool {
        matches!(self, Self::Prompt | Self::Response)
    }
}

/// Canonical PII and sensitive data categories tracked across lineage edges and findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiCategory {
    Email,
    Ssn,
    Phone,
    #[serde(alias = "date_of_birth")]
    Dob,
    Iban,
    CreditCard,
    MedicalRecord,
    Biometric,
    IpAddress,
    CredentialSecret,
}

impl PiiCategory {
    const fn as_code(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Ssn => "ssn",
            Self::Phone => "phone",
            Self::Dob => "dob",
            Self::Iban => "iban",
            Self::CreditCard => "credit_card",
            Self::MedicalRecord => "medical_record",
            Self::Biometric => "biometric",
            Self::IpAddress => "ip_address",
            Self::CredentialSecret => "credential_secret",
        }
    }

    const fn is_special_category(self) -> bool {
        matches!(self, Self::MedicalRecord | Self::Biometric)
    }

    const fn is_high_sensitivity(self) -> bool {
        matches!(
            self,
            Self::Ssn
                | Self::CreditCard
                | Self::Iban
                | Self::MedicalRecord
                | Self::Biometric
                | Self::CredentialSecret
        )
    }
}

/// Lawful processing / consent basis attached to a surface or data store.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ConsentBasis {
    #[default]
    Unknown,
    None,
    ExplicitConsent,
    Contract,
    LegalObligation,
    LegitimateInterest,
    Anonymized,
}

impl ConsentBasis {
    const fn permits_ai_training_with_pii(self) -> bool {
        matches!(self, Self::ExplicitConsent | Self::Anonymized)
    }

    const fn is_missing_or_unverified(self) -> bool {
        matches!(self, Self::Unknown | Self::None)
    }

    /// When merging flows along the same edge, retain the stricter (less permissive) basis so
    /// unconsented shadow flows are never masked by a consented sibling flow.
    const fn merge_strict(self, other: Self) -> Self {
        const fn rank(basis: ConsentBasis) -> u8 {
            match basis {
                ConsentBasis::None => 0,
                ConsentBasis::Unknown => 1,
                ConsentBasis::LegitimateInterest => 2,
                ConsentBasis::Contract => 3,
                ConsentBasis::LegalObligation => 4,
                ConsentBasis::ExplicitConsent => 5,
                ConsentBasis::Anonymized => 6,
            }
        }
        if rank(self) <= rank(other) {
            self
        } else {
            other
        }
    }
}

/// All 7 LINDDUN privacy threat modeling categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinddunCategory {
    Linkability,
    Identifiability,
    NonRepudiation,
    Detectability,
    DisclosureOfInformation,
    Unawareness,
    NonCompliance,
}

impl LinddunCategory {
    const ALL: [Self; 7] = [
        Self::Linkability,
        Self::Identifiability,
        Self::NonRepudiation,
        Self::Detectability,
        Self::DisclosureOfInformation,
        Self::Unawareness,
        Self::NonCompliance,
    ];
}

/// Severity rating assigned to privacy lineage and LINDDUN findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacySeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl PrivacySeverity {
    const fn base_score(self) -> u8 {
        match self {
            Self::Low => 25,
            Self::Medium => 50,
            Self::High => 75,
            Self::Critical => 95,
        }
    }
}

/// Column definition inside a structured [`SchemaTable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaColumn {
    pub name: String,
    #[serde(default)]
    pub data_type: Option<String>,
    #[serde(default)]
    pub masked: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Table, bucket prefix, or dataset collection inside a [`PrivacySurfaceInput::DataStoreSchema`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaTable {
    pub name: String,
    #[serde(default)]
    pub columns: Vec<SchemaColumn>,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Multi-surface input item inspected for Shadow-PII flows and LINDDUN privacy threats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "surface_kind", rename_all = "snake_case")]
pub enum PrivacySurfaceInput {
    SourceArtifact {
        path: String,
        content: String,
        #[serde(default)]
        service_name: Option<String>,
        #[serde(default)]
        legal_basis: Option<ConsentBasis>,
    },
    HttpLlmPayload {
        endpoint: String,
        direction: TrafficDirection,
        #[serde(alias = "prompt")]
        body: String,
        #[serde(default)]
        source_service: Option<String>,
        #[serde(default)]
        declared_pii_allowed: bool,
        #[serde(default)]
        legal_basis: Option<ConsentBasis>,
    },
    DataStoreSchema {
        kind: SchemaKind,
        store_name: String,
        #[serde(default)]
        tables: Vec<SchemaTable>,
        #[serde(default)]
        raw_ddl: Option<String>,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        encrypted_at_rest: bool,
        #[serde(default)]
        retention_days: Option<u32>,
        #[serde(default)]
        used_for_ai_training: bool,
        #[serde(default)]
        consent_basis: ConsentBasis,
        #[serde(default)]
        upstream_source: Option<String>,
    },
}

/// Root input document for [`analyze_privacy_lineage`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyLineageInput {
    #[serde(default)]
    pub workspace_name: Option<String>,
    pub surfaces: Vec<PrivacySurfaceInput>,
}

/// Deduplicated directed PII data-flow edge between a source and destination node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiLineageFlow {
    pub source: String,
    pub destination: String,
    pub pii_categories: Vec<PiiCategory>,
    pub legal_basis: ConsentBasis,
    pub shadow_pii: bool,
    pub risk_score: u8,
}

/// Redacted, non-echoing privacy threat finding mapped to LINDDUN categories and regulations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyFinding {
    pub id: String,
    pub title: String,
    pub severity: PrivacySeverity,
    pub linddun_categories: Vec<LinddunCategory>,
    pub pii_categories: Vec<PiiCategory>,
    pub surface: String,
    pub location: String,
    pub shadow_pii: bool,
    pub compliance_refs: Vec<String>,
    pub summary: String,
    pub remediation: String,
}

/// Per-category LINDDUN rollup in canonical LINDDUN order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinddunCategorySummary {
    pub category: LinddunCategory,
    pub finding_count: usize,
    pub max_severity: Option<PrivacySeverity>,
    pub finding_ids: Vec<String>,
}

/// Complete deterministic Shadow-PII lineage, LINDDUN threat model, and sanitized Mermaid DFD report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyLineageReport {
    pub workspace_name: String,
    pub surfaces_analyzed: usize,
    pub shadow_pii_flow_count: usize,
    pub ai_training_violation_count: usize,
    pub overall_risk_score: u8,
    pub flows: Vec<PiiLineageFlow>,
    pub findings: Vec<PrivacyFinding>,
    pub linddun_matrix: Vec<LinddunCategorySummary>,
    pub mermaid_dfd: String,
}

#[derive(Debug, Clone)]
struct FlowAccumulator {
    pii_categories: BTreeSet<PiiCategory>,
    legal_basis: ConsentBasis,
    shadow_pii: bool,
    risk_score: u8,
}

impl FlowAccumulator {
    fn merge(
        &mut self,
        categories: &BTreeSet<PiiCategory>,
        legal_basis: ConsentBasis,
        shadow_pii: bool,
        risk_score: u8,
    ) {
        self.pii_categories.extend(categories.iter().copied());
        self.legal_basis = self.legal_basis.merge_strict(legal_basis);
        self.shadow_pii |= shadow_pii;
        self.risk_score = self.risk_score.max(risk_score);
    }
}

/// Parse a bounded JSON payload (<= [`MAX_LINEAGE_JSON_BYTES`]) into a [`PrivacyLineageInput`].
pub fn parse_privacy_lineage_input_json(
    raw: &str,
) -> Result<PrivacyLineageInput, PrivacyLineageError> {
    if raw.len() > MAX_LINEAGE_JSON_BYTES {
        return Err(PrivacyLineageError::PayloadTooLarge {
            bytes: raw.len(),
            max_bytes: MAX_LINEAGE_JSON_BYTES,
        });
    }
    let parsed: PrivacyLineageInput = serde_json::from_str(raw).map_err(|err| {
        PrivacyLineageError::InvalidJson(format!(
            "line {}, column {}: syntax or schema mismatch",
            err.line(),
            err.column()
        ))
    })?;
    validate_bounds(&parsed)?;
    Ok(parsed)
}

/// Parse and analyze a bounded JSON privacy lineage payload in one step.
pub fn analyze_privacy_lineage_json(
    raw: &str,
) -> Result<PrivacyLineageReport, PrivacyLineageError> {
    let input = parse_privacy_lineage_input_json(raw)?;
    analyze_privacy_lineage(&input)
}

/// Execution accumulator passed across surface analyzers.
struct LineageAccumulator {
    scanner: SecretScanner,
    flow_map: BTreeMap<(String, String), FlowAccumulator>,
    findings: Vec<PrivacyFinding>,
    seen_finding_ids: BTreeSet<String>,
    ai_training_violation_count: usize,
}

impl LineageAccumulator {
    fn new() -> Self {
        Self {
            scanner: SecretScanner::new(),
            flow_map: BTreeMap::new(),
            findings: Vec::new(),
            seen_finding_ids: BTreeSet::new(),
            ai_training_violation_count: 0,
        }
    }

    fn record_flow(
        &mut self,
        source: &str,
        destination: &str,
        categories: &BTreeSet<PiiCategory>,
        legal_basis: ConsentBasis,
        shadow_pii: bool,
        risk_score: u8,
    ) {
        let key = (source.to_string(), destination.to_string());
        self.flow_map
            .entry(key)
            .and_modify(|acc| acc.merge(categories, legal_basis, shadow_pii, risk_score))
            .or_insert_with(|| FlowAccumulator {
                pii_categories: categories.clone(),
                legal_basis,
                shadow_pii,
                risk_score,
            });
    }

    fn push_finding(&mut self, finding: PrivacyFinding) {
        if self.seen_finding_ids.insert(finding.id.clone()) {
            self.findings.push(finding);
        }
    }
}

/// Execute deterministic multi-surface Shadow-PII & Data-Flow Lineage + LINDDUN DFD analysis.
pub fn analyze_privacy_lineage(
    input: &PrivacyLineageInput,
) -> Result<PrivacyLineageReport, PrivacyLineageError> {
    validate_bounds(input)?;

    let mut acc = LineageAccumulator::new();

    for surface in &input.surfaces {
        match surface {
            PrivacySurfaceInput::SourceArtifact {
                path,
                content,
                service_name,
                legal_basis,
            } => {
                analyze_source_artifact(
                    &mut acc,
                    path,
                    content,
                    service_name.as_deref(),
                    legal_basis.unwrap_or(ConsentBasis::Unknown),
                );
            }
            PrivacySurfaceInput::HttpLlmPayload {
                endpoint,
                direction,
                body,
                source_service,
                declared_pii_allowed,
                legal_basis,
            } => {
                let payload_ctx = HttpPayloadContext {
                    endpoint,
                    direction: *direction,
                    body,
                    source_service: source_service.as_deref(),
                    declared_pii_allowed: *declared_pii_allowed,
                    legal_basis: legal_basis.unwrap_or(ConsentBasis::Unknown),
                };
                analyze_http_llm_payload(&mut acc, &payload_ctx);
            }
            PrivacySurfaceInput::DataStoreSchema {
                kind,
                store_name,
                tables,
                raw_ddl,
                tags,
                encrypted_at_rest,
                retention_days,
                used_for_ai_training,
                consent_basis,
                upstream_source,
            } => {
                let ctx = DataStoreContext {
                    kind: *kind,
                    store_name,
                    tables,
                    raw_ddl: raw_ddl.as_deref(),
                    tags,
                    encrypted_at_rest: *encrypted_at_rest,
                    retention_days: *retention_days,
                    used_for_ai_training: *used_for_ai_training,
                    consent_basis: *consent_basis,
                    upstream_source: upstream_source.as_deref(),
                };
                analyze_data_store_schema(&mut acc, &ctx);
            }
        }
    }

    let mut findings = acc.findings;
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.location.cmp(&b.location))
    });

    let flows: Vec<PiiLineageFlow> = acc
        .flow_map
        .into_iter()
        .map(|((source, destination), flow)| PiiLineageFlow {
            source,
            destination,
            pii_categories: flow.pii_categories.into_iter().collect(),
            legal_basis: flow.legal_basis,
            shadow_pii: flow.shadow_pii,
            risk_score: flow.risk_score,
        })
        .collect();
    let ai_training_violation_count = acc.ai_training_violation_count;

    let shadow_pii_flow_count = flows.iter().filter(|f| f.shadow_pii).count();

    let mut linddun_buckets: BTreeMap<LinddunCategory, (Option<PrivacySeverity>, Vec<String>)> =
        BTreeMap::new();
    for cat in LinddunCategory::ALL {
        linddun_buckets.insert(cat, (None, Vec::new()));
    }
    for finding in &findings {
        for cat in &finding.linddun_categories {
            if let Some((max_sev, ids)) = linddun_buckets.get_mut(cat) {
                ids.push(finding.id.clone());
                *max_sev = Some(match *max_sev {
                    Some(prev) => prev.max(finding.severity),
                    None => finding.severity,
                });
            }
        }
    }
    let linddun_matrix: Vec<LinddunCategorySummary> = LinddunCategory::ALL
        .into_iter()
        .map(|category| {
            let (max_severity, finding_ids) = linddun_buckets
                .remove(&category)
                .unwrap_or((None, Vec::new()));
            LinddunCategorySummary {
                category,
                finding_count: finding_ids.len(),
                max_severity,
                finding_ids,
            }
        })
        .collect();

    let max_flow_risk = flows.iter().map(|f| f.risk_score).max().unwrap_or(0);
    let max_finding_risk = findings
        .iter()
        .map(|f| f.severity.base_score())
        .max()
        .unwrap_or(0);
    let overall_risk_score = max_flow_risk.max(max_finding_risk);

    let mermaid_dfd = build_sanitized_mermaid_dfd(&flows);

    let workspace_name = input
        .workspace_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_utf8(s, 128))
        .unwrap_or_else(|| "default_workspace".to_string());

    Ok(PrivacyLineageReport {
        workspace_name,
        surfaces_analyzed: input.surfaces.len(),
        shadow_pii_flow_count,
        ai_training_violation_count,
        overall_risk_score,
        flows,
        findings,
        linddun_matrix,
        mermaid_dfd,
    })
}

fn validate_bounds(input: &PrivacyLineageInput) -> Result<(), PrivacyLineageError> {
    if input.surfaces.len() > MAX_SURFACE_ITEMS {
        return Err(PrivacyLineageError::TooManySurfaceItems {
            count: input.surfaces.len(),
            max_items: MAX_SURFACE_ITEMS,
        });
    }

    let mut total_bytes: usize = input.workspace_name.as_deref().map_or(0, str::len);
    for surface in &input.surfaces {
        let item_bytes = estimate_surface_bytes(surface);
        total_bytes = total_bytes.saturating_add(item_bytes);
        if total_bytes > MAX_LINEAGE_JSON_BYTES {
            return Err(PrivacyLineageError::PayloadTooLarge {
                bytes: total_bytes,
                max_bytes: MAX_LINEAGE_JSON_BYTES,
            });
        }
    }
    Ok(())
}

fn estimate_surface_bytes(surface: &PrivacySurfaceInput) -> usize {
    match surface {
        PrivacySurfaceInput::SourceArtifact {
            path,
            content,
            service_name,
            ..
        } => 32usize
            .saturating_add(path.len())
            .saturating_add(content.len())
            .saturating_add(service_name.as_deref().map_or(0, str::len)),
        PrivacySurfaceInput::HttpLlmPayload {
            endpoint,
            body,
            source_service,
            ..
        } => 32usize
            .saturating_add(endpoint.len())
            .saturating_add(body.len())
            .saturating_add(source_service.as_deref().map_or(0, str::len)),
        PrivacySurfaceInput::DataStoreSchema {
            store_name,
            tables,
            raw_ddl,
            tags,
            upstream_source,
            ..
        } => {
            let mut sum = 64usize
                .saturating_add(store_name.len())
                .saturating_add(raw_ddl.as_deref().map_or(0, str::len))
                .saturating_add(upstream_source.as_deref().map_or(0, str::len));
            for tag in tags {
                sum = sum.saturating_add(tag.len().saturating_add(4));
            }
            for table in tables {
                sum = sum.saturating_add(table.name.len().saturating_add(16));
                for tag in &table.tags {
                    sum = sum.saturating_add(tag.len().saturating_add(4));
                }
                for col in &table.columns {
                    sum = sum
                        .saturating_add(col.name.len().saturating_add(16))
                        .saturating_add(col.data_type.as_deref().map_or(0, str::len));
                    for tag in &col.tags {
                        sum = sum.saturating_add(tag.len().saturating_add(4));
                    }
                }
            }
            sum
        }
    }
}

// ---------------------------------------------------------------------------
// Surface 1: SourceArtifact analysis
// ---------------------------------------------------------------------------

fn analyze_source_artifact(
    acc: &mut LineageAccumulator,
    path: &str,
    content: &str,
    service_name: Option<&str>,
    legal_basis: ConsentBasis,
) {
    let clean_path = sanitize_location_label(path, "source_artifact");
    let source_node = service_name
        .map(|s| sanitize_location_label(s, "source_service"))
        .unwrap_or_else(|| format!("code:{clean_path}"));

    // 1. Reuse penta-protect's SecretScanner + supplementary linear PII detectors for unmasked literals
    let literal_categories = detect_pii_categories_in_text(
        &acc.scanner,
        content,
        ScanSurface::RepositoryFile,
        &clean_path,
    );
    if !literal_categories.is_empty() {
        let mut linddun = vec![
            LinddunCategory::Identifiability,
            LinddunCategory::DisclosureOfInformation,
        ];
        if literal_categories.len() >= 2 {
            linddun.push(LinddunCategory::Linkability);
        }
        if literal_categories.iter().any(|c| c.is_special_category()) {
            linddun.push(LinddunCategory::Detectability);
            linddun.push(LinddunCategory::NonCompliance);
        }
        if legal_basis.is_missing_or_unverified() {
            linddun.push(LinddunCategory::Unawareness);
        }

        let severity = if literal_categories.iter().any(|c| c.is_high_sensitivity()) {
            PrivacySeverity::High
        } else {
            PrivacySeverity::Medium
        };
        let risk = compute_flow_risk(&literal_categories, true, false, false, false, legal_basis);
        acc.record_flow(
            &source_node,
            &format!("repo:{clean_path}"),
            &literal_categories,
            legal_basis,
            true,
            risk,
        );

        let cat_list = format_categories(&literal_categories);
        acc.push_finding(PrivacyFinding {
            id: deterministic_finding_id("PRIV-SRC-LITERAL", &clean_path, &cat_list),
            title: "Unmasked PII Literal Embedded in Source Artifact".to_string(),
            severity,
            linddun_categories: dedup_linddun(linddun),
            pii_categories: literal_categories.iter().copied().collect(),
            surface: "source_artifact".to_string(),
            location: clean_path.clone(),
            shadow_pii: true,
            compliance_refs: compliance_refs_for_categories(&literal_categories, false, false, false),
            summary: format!(
                "Detected unmasked PII categories [{cat_list}] embedded directly in source/config artifact '{clean_path}' (raw values omitted)."
            ),
            remediation: "Remove raw PII fixtures/literals from source and config files; replace with synthetic anonymized fixtures or Vault-managed references.".to_string(),
        });
    }

    // 2. Linear single-pass line analysis for PII logging sinks and raw LLM prompt construction
    let mut logged_categories: BTreeSet<PiiCategory> = BTreeSet::new();
    let mut prompt_pii_categories: BTreeSet<PiiCategory> = BTreeSet::new();
    let mut detected_llm_host: Option<String> = None;
    let mut file_has_llm_client = false;

    for line in content.lines() {
        let lower = line.to_ascii_lowercase();
        let has_redaction_guard = line_has_redaction_guard(&lower);

        if detected_llm_host.is_none() {
            detected_llm_host = infer_llm_host_from_line(&lower);
        }
        if line_mentions_llm_api(&lower) {
            file_has_llm_client = true;
        }

        let line_pii_fields = detect_pii_field_mentions_in_code_line(&lower);
        if !line_pii_fields.is_empty() && !has_redaction_guard {
            if line_is_logging_sink(&lower) {
                logged_categories.extend(line_pii_fields.iter().copied());
            }
            if line_is_prompt_construction(&lower) {
                prompt_pii_categories.extend(line_pii_fields.iter().copied());
            }
        }
    }

    if !logged_categories.is_empty() {
        let mut linddun = vec![
            LinddunCategory::DisclosureOfInformation,
            LinddunCategory::NonRepudiation,
            LinddunCategory::Identifiability,
        ];
        if logged_categories.len() >= 2 {
            linddun.push(LinddunCategory::Linkability);
        }
        let risk = compute_flow_risk(&logged_categories, true, false, false, false, legal_basis);
        acc.record_flow(
            &source_node,
            "telemetry:application_logs",
            &logged_categories,
            legal_basis,
            true,
            risk,
        );
        let cat_list = format_categories(&logged_categories);
        let severity = if logged_categories.iter().any(|c| c.is_high_sensitivity()) {
            PrivacySeverity::High
        } else {
            PrivacySeverity::Medium
        };
        acc.push_finding(PrivacyFinding {
            id: deterministic_finding_id("PRIV-SRC-LOG", &clean_path, &cat_list),
            title: "Unredacted PII Fields Written to Application Logs".to_string(),
            severity,
            linddun_categories: dedup_linddun(linddun),
            pii_categories: logged_categories.iter().copied().collect(),
            surface: "source_artifact".to_string(),
            location: clean_path.clone(),
            shadow_pii: true,
            compliance_refs: vec![
                "GDPR Art. 5(1)(c)".to_string(),
                "GDPR Art. 25".to_string(),
                "OWASP Logging Cheat Sheet".to_string(),
            ],
            summary: format!(
                "Source artifact '{clean_path}' logs unmasked PII field categories [{cat_list}] without an inline redaction or tokenization guard."
            ),
            remediation: "Scrub or tokenize PII fields prior to structured logging using penta-protect's export redaction gate or field-level masking.".to_string(),
        });
    }

    // Raw prompt construction passing user PII to external LLM APIs
    if file_has_llm_client && (!prompt_pii_categories.is_empty() || !literal_categories.is_empty())
    {
        let mut combined = prompt_pii_categories;
        if combined.is_empty() {
            combined.extend(literal_categories.iter().copied());
        }
        let destination = detected_llm_host
            .map(|h| format!("llm:{h}"))
            .unwrap_or_else(|| "llm:external_llm_api".to_string());
        let mut linddun = vec![
            LinddunCategory::DisclosureOfInformation,
            LinddunCategory::Unawareness,
            LinddunCategory::NonRepudiation,
            LinddunCategory::Identifiability,
            LinddunCategory::NonCompliance,
        ];
        if combined.len() >= 2 {
            linddun.push(LinddunCategory::Linkability);
        }
        if combined.iter().any(|c| c.is_special_category()) {
            linddun.push(LinddunCategory::Detectability);
        }
        let risk = compute_flow_risk(&combined, true, false, false, false, legal_basis);
        acc.record_flow(
            &source_node,
            &destination,
            &combined,
            legal_basis,
            true,
            risk,
        );
        let cat_list = format_categories(&combined);
        acc.push_finding(PrivacyFinding {
            id: deterministic_finding_id("PRIV-SRC-LLM-PROMPT", &clean_path, &cat_list),
            title: "Raw Prompt Construction Passing User PII to External LLM API".to_string(),
            severity: PrivacySeverity::Critical,
            linddun_categories: dedup_linddun(linddun),
            pii_categories: combined.iter().copied().collect(),
            surface: "source_artifact".to_string(),
            location: clean_path,
            shadow_pii: true,
            compliance_refs: vec![
                "GDPR Art. 5".to_string(),
                "GDPR Art. 25".to_string(),
                "GDPR Art. 44".to_string(),
                "OWASP LLM02: Sensitive Information Disclosure".to_string(),
            ],
            summary: format!(
                "Detected unredacted prompt interpolation forwarding PII categories [{cat_list}] toward external LLM destination '{destination}'."
            ),
            remediation: "Apply deterministic PII redaction or vault-backed pseudonymization before constructing LLM prompts and enforce egress allowlists via penta-policy.".to_string(),
        });
    }
}

// ---------------------------------------------------------------------------
// Surface 2: HttpLlmPayload analysis
// ---------------------------------------------------------------------------

struct HttpPayloadContext<'a> {
    endpoint: &'a str,
    direction: TrafficDirection,
    body: &'a str,
    source_service: Option<&'a str>,
    declared_pii_allowed: bool,
    legal_basis: ConsentBasis,
}

fn analyze_http_llm_payload(acc: &mut LineageAccumulator, ctx: &HttpPayloadContext<'_>) {
    let clean_endpoint = sanitize_endpoint(ctx.endpoint);
    let app_node = ctx
        .source_service
        .map(|s| sanitize_location_label(s, "application"))
        .unwrap_or_else(|| "service:application".to_string());

    let categories = detect_pii_categories_in_text(
        &acc.scanner,
        ctx.body,
        ScanSurface::HttpProxyTraffic,
        &clean_endpoint,
    );
    if categories.is_empty() {
        return;
    }

    let is_llm_endpoint =
        ctx.direction.is_llm_channel() || endpoint_is_llm_provider(&clean_endpoint);
    let is_third_party = endpoint_is_external_third_party(&clean_endpoint);
    let shadow_pii = !ctx.declared_pii_allowed
        || (is_llm_endpoint && !ctx.legal_basis.permits_ai_training_with_pii());

    let (source, destination) = if ctx.direction.is_egress() {
        (app_node, clean_endpoint.clone())
    } else {
        (clean_endpoint.clone(), app_node)
    };

    let risk = compute_flow_risk(
        &categories,
        shadow_pii,
        false,
        false,
        false,
        ctx.legal_basis,
    );
    acc.record_flow(
        &source,
        &destination,
        &categories,
        ctx.legal_basis,
        shadow_pii,
        risk,
    );

    let mut linddun = vec![
        LinddunCategory::Identifiability,
        LinddunCategory::DisclosureOfInformation,
    ];
    if categories.len() >= 2 {
        linddun.push(LinddunCategory::Linkability);
    }
    if shadow_pii || ctx.legal_basis.is_missing_or_unverified() {
        linddun.push(LinddunCategory::Unawareness);
    }
    if is_llm_endpoint || is_third_party {
        linddun.push(LinddunCategory::NonRepudiation);
        linddun.push(LinddunCategory::Detectability);
    }
    if shadow_pii
        && (is_llm_endpoint || is_third_party || categories.iter().any(|c| c.is_high_sensitivity()))
    {
        linddun.push(LinddunCategory::NonCompliance);
    }

    let severity =
        if shadow_pii && (is_llm_endpoint || categories.iter().any(|c| c.is_high_sensitivity())) {
            PrivacySeverity::Critical
        } else if shadow_pii || is_third_party {
            PrivacySeverity::High
        } else {
            PrivacySeverity::Medium
        };

    let cat_list = format_categories(&categories);
    let title = if is_llm_endpoint {
        "Shadow-PII Detected in LLM Prompt/Response Traffic"
    } else if shadow_pii {
        "Undeclared Shadow-PII Flowing to Third-Party HTTP Endpoint"
    } else {
        "Unmasked PII Observed in HTTP Payload"
    };

    let mut compliance_refs = compliance_refs_for_categories(&categories, false, false, false);
    if is_llm_endpoint {
        compliance_refs.push("OWASP LLM02: Sensitive Information Disclosure".to_string());
    }
    if is_third_party && shadow_pii {
        compliance_refs.push("GDPR Art. 44".to_string());
    }
    dedup_strings(&mut compliance_refs);

    acc.push_finding(PrivacyFinding {
        id: deterministic_finding_id(
            if is_llm_endpoint {
                "PRIV-LLM-FLOW"
            } else {
                "PRIV-HTTP-FLOW"
            },
            &clean_endpoint,
            &cat_list,
        ),
        title: title.to_string(),
        severity,
        linddun_categories: dedup_linddun(linddun),
        pii_categories: categories.iter().copied().collect(),
        surface: "http_llm_payload".to_string(),
        location: clean_endpoint,
        shadow_pii,
        compliance_refs,
        summary: format!(
            "Observed PII categories [{cat_list}] on {:?} traffic between '{source}' and '{destination}' (shadow_pii={shadow_pii}; raw payload values redacted).",
            ctx.direction
        ),
        remediation: "Block or redact PII at the proxy/broker boundary before third-party or LLM transmission and register approved data processors with explicit legal basis.".to_string(),
    });
}

// ---------------------------------------------------------------------------
// Surface 3: DataStoreSchema analysis (SQL DDL, S3, BigQuery, Snowflake)
// ---------------------------------------------------------------------------

struct DataStoreContext<'a> {
    kind: SchemaKind,
    store_name: &'a str,
    tables: &'a [SchemaTable],
    raw_ddl: Option<&'a str>,
    tags: &'a [String],
    encrypted_at_rest: bool,
    retention_days: Option<u32>,
    used_for_ai_training: bool,
    consent_basis: ConsentBasis,
    upstream_source: Option<&'a str>,
}

fn analyze_data_store_schema(acc: &mut LineageAccumulator, ctx: &DataStoreContext<'_>) {
    let clean_store = sanitize_location_label(ctx.store_name, "data_store");
    let store_node = format!("{}:{clean_store}", ctx.kind.as_label());
    let upstream_node = ctx
        .upstream_source
        .map(|s| sanitize_location_label(s, "data_ingest"))
        .unwrap_or_else(|| "pipeline:application_ingest".to_string());

    let mut all_tables: Vec<SchemaTable> = ctx.tables.to_vec();
    if let Some(ddl) = ctx.raw_ddl {
        all_tables.extend(parse_sql_ddl_tables(ddl));
    }

    let store_is_public = tags_indicate_public_exposure(ctx.tags);
    let store_is_anonymized =
        ctx.consent_basis == ConsentBasis::Anonymized || tags_indicate_masked(ctx.tags);

    let mut unmasked_store_pii: BTreeSet<PiiCategory> = BTreeSet::new();
    let mut unmasked_column_locations: Vec<String> = Vec::new();
    let mut special_category_columns: Vec<String> = Vec::new();

    for table in &all_tables {
        let clean_table = sanitize_location_label(&table.name, "table");
        let table_masked = store_is_anonymized || tags_indicate_masked(&table.tags);
        let mut table_unmasked_pii: BTreeSet<PiiCategory> = BTreeSet::new();

        for col in &table.columns {
            let detected = classify_schema_column(&col.name, &col.tags);
            if detected.is_empty() {
                continue;
            }
            let col_masked = table_masked || col.masked || tags_indicate_masked(&col.tags);
            if col_masked {
                continue;
            }
            let clean_col = sanitize_location_label(&col.name, "column");
            let col_loc = format!("{clean_store}.{clean_table}.{clean_col}");
            for cat in &detected {
                unmasked_store_pii.insert(*cat);
                table_unmasked_pii.insert(*cat);
                if cat.is_special_category() {
                    special_category_columns.push(col_loc.clone());
                }
            }
            unmasked_column_locations.push(col_loc);
        }

        // Multi-identifier linkability inside a single table
        if table_unmasked_pii.len() >= 2 {
            let cat_list = format_categories(&table_unmasked_pii);
            acc.push_finding(PrivacyFinding {
                id: deterministic_finding_id(
                    "PRIV-STORE-LINKABLE",
                    &format!("{clean_store}.{clean_table}"),
                    &cat_list,
                ),
                title: "Multiple Unmasked PII Identifiers Co-Located in Data Store Table"
                    .to_string(),
                severity: PrivacySeverity::Medium,
                linddun_categories: vec![
                    LinddunCategory::Linkability,
                    LinddunCategory::Identifiability,
                ],
                pii_categories: table_unmasked_pii.iter().copied().collect(),
                surface: "data_store_schema".to_string(),
                location: format!("{clean_store}.{clean_table}"),
                shadow_pii: false,
                compliance_refs: vec![
                    "GDPR Art. 5(1)(c)".to_string(),
                    "GDPR Art. 25".to_string(),
                ],
                summary: format!(
                    "Table '{clean_store}.{clean_table}' ({}) co-locates {} unmasked PII categories [{cat_list}], enabling direct cross-record linkage.",
                    ctx.kind.as_label(),
                    table_unmasked_pii.len()
                ),
                remediation: "Separate direct identifiers into a tokenized identity vault and replace analytical columns with keyed pseudonyms.".to_string(),
            });
        }
    }

    if unmasked_store_pii.is_empty() {
        return;
    }

    let missing_retention = ctx.retention_days.is_none()
        || ctx.retention_days == Some(0)
        || ctx
            .retention_days
            .is_some_and(|d| d > MAX_RECOMMENDED_RETENTION_DAYS);
    let ai_training_violation =
        ctx.used_for_ai_training && !ctx.consent_basis.permits_ai_training_with_pii();

    let shadow_store = store_is_public || ctx.consent_basis.is_missing_or_unverified();
    let ingest_risk = compute_flow_risk(
        &unmasked_store_pii,
        shadow_store,
        ai_training_violation,
        !ctx.encrypted_at_rest,
        missing_retention,
        ctx.consent_basis,
    );
    acc.record_flow(
        &upstream_node,
        &store_node,
        &unmasked_store_pii,
        ctx.consent_basis,
        shadow_store,
        ingest_risk,
    );

    let cat_list = format_categories(&unmasked_store_pii);
    let col_preview = format_location_sample(&unmasked_column_locations, 6);

    // 1. Unmasked PII columns in store
    let mut base_linddun = vec![LinddunCategory::Identifiability];
    if ctx.consent_basis.is_missing_or_unverified() {
        base_linddun.push(LinddunCategory::Unawareness);
    }
    if store_is_public {
        base_linddun.push(LinddunCategory::Detectability);
        base_linddun.push(LinddunCategory::DisclosureOfInformation);
        base_linddun.push(LinddunCategory::NonCompliance);
    }
    if !special_category_columns.is_empty() && ctx.consent_basis != ConsentBasis::ExplicitConsent {
        base_linddun.push(LinddunCategory::Detectability);
        base_linddun.push(LinddunCategory::NonCompliance);
    }
    let col_severity = if store_is_public
        || (!special_category_columns.is_empty()
            && ctx.consent_basis != ConsentBasis::ExplicitConsent)
    {
        PrivacySeverity::Critical
    } else if unmasked_store_pii.iter().any(|c| c.is_high_sensitivity()) {
        PrivacySeverity::High
    } else {
        PrivacySeverity::Medium
    };
    acc.push_finding(PrivacyFinding {
        id: deterministic_finding_id("PRIV-STORE-UNMASKED", &store_node, &cat_list),
        title: if store_is_public {
            "Publicly Exposed Data Store Contains Unmasked PII Columns".to_string()
        } else {
            "Unmasked PII Columns Detected in Data Store Schema".to_string()
        },
        severity: col_severity,
        linddun_categories: dedup_linddun(base_linddun),
        pii_categories: unmasked_store_pii.iter().copied().collect(),
        surface: "data_store_schema".to_string(),
        location: store_node.clone(),
        shadow_pii: shadow_store,
        compliance_refs: compliance_refs_for_categories(
            &unmasked_store_pii,
            false,
            !ctx.encrypted_at_rest,
            missing_retention,
        ),
        summary: format!(
            "Data store '{store_node}' contains {} unmasked PII column(s) ({col_preview}) spanning categories [{cat_list}] (public_exposure={store_is_public}).",
            unmasked_column_locations.len()
        ),
        remediation: "Apply column-level masking/tokenization, restrict store access controls, and record an explicit lawful processing basis.".to_string(),
    });

    // 2. Missing encryption at rest
    if !ctx.encrypted_at_rest {
        acc.push_finding(PrivacyFinding {
            id: deterministic_finding_id("PRIV-STORE-NO-ENC", &store_node, &cat_list),
            title: "PII Data Store Missing Encryption at Rest".to_string(),
            severity: PrivacySeverity::High,
            linddun_categories: vec![
                LinddunCategory::DisclosureOfInformation,
                LinddunCategory::NonCompliance,
            ],
            pii_categories: unmasked_store_pii.iter().copied().collect(),
            surface: "data_store_schema".to_string(),
            location: store_node.clone(),
            shadow_pii: false,
            compliance_refs: vec!["GDPR Art. 32".to_string(), "NIST SP 800-53 SC-28".to_string()],
            summary: format!(
                "Data store '{store_node}' persists unmasked PII categories [{cat_list}] with encrypted_at_rest=false."
            ),
            remediation: "Enable KMS-managed encryption at rest (AES-256-GCM / customer-managed keys) for all tables/buckets storing PII.".to_string(),
        });
    }

    // 3. Missing or unbounded retention TTL
    if missing_retention {
        let retention_desc = match ctx.retention_days {
            None => "no retention TTL configured".to_string(),
            Some(0) => "retention TTL set to 0 (unbounded)".to_string(),
            Some(days) => format!("excessive retention TTL of {days} days"),
        };
        acc.push_finding(PrivacyFinding {
            id: deterministic_finding_id("PRIV-STORE-RETENTION", &store_node, &cat_list),
            title: "PII Data Store Missing Valid Retention TTL".to_string(),
            severity: PrivacySeverity::Medium,
            linddun_categories: vec![
                LinddunCategory::NonCompliance,
                LinddunCategory::Linkability,
            ],
            pii_categories: unmasked_store_pii.iter().copied().collect(),
            surface: "data_store_schema".to_string(),
            location: store_node.clone(),
            shadow_pii: false,
            compliance_refs: vec!["GDPR Art. 5(1)(e)".to_string()],
            summary: format!(
                "Data store '{store_node}' holds PII categories [{cat_list}] with {retention_desc}."
            ),
            remediation: "Configure an automated lifecycle expiration/deletion policy aligned to minimum lawful retention schedules.".to_string(),
        });
    }

    // 4. AI Training-Data Governance Violation (EU AI Act Art. 10 / GDPR Art. 5 & 25)
    if ai_training_violation {
        acc.ai_training_violation_count = acc.ai_training_violation_count.saturating_add(1);
        let training_risk = compute_flow_risk(
            &unmasked_store_pii,
            true,
            true,
            !ctx.encrypted_at_rest,
            missing_retention,
            ctx.consent_basis,
        );
        acc.record_flow(
            &store_node,
            "ai:model_training_pipeline",
            &unmasked_store_pii,
            ctx.consent_basis,
            true,
            training_risk,
        );
        acc.push_finding(PrivacyFinding {
            id: deterministic_finding_id("PRIV-AI-TRAIN-GOV", &store_node, &cat_list),
            title: "AI Training-Data Governance Violation: Unmasked PII Without Consent or Anonymization".to_string(),
            severity: PrivacySeverity::Critical,
            linddun_categories: vec![
                LinddunCategory::NonCompliance,
                LinddunCategory::Unawareness,
                LinddunCategory::Identifiability,
                LinddunCategory::DisclosureOfInformation,
                LinddunCategory::Detectability,
            ],
            pii_categories: unmasked_store_pii.iter().copied().collect(),
            surface: "data_store_schema".to_string(),
            location: store_node,
            shadow_pii: true,
            compliance_refs: vec![
                "EU AI Act Art. 10".to_string(),
                "GDPR Art. 5".to_string(),
                "GDPR Art. 25".to_string(),
            ],
            summary: format!(
                "Store '{clean_store}' ({}) feeds unmasked PII categories [{cat_list}] ({col_preview}) into AI model training (used_for_ai_training=true) under insufficient consent_basis={:?}.",
                ctx.kind.as_label(),
                ctx.consent_basis
            ),
            remediation: "Halt AI training ingestion from this dataset until all PII columns are irreversibly anonymized/differential-privacy scrubbed or explicit, auditable data-subject consent is verified per EU AI Act Art. 10 and GDPR Art. 5/25.".to_string(),
        });
    }
}

// ---------------------------------------------------------------------------
// Text PII Detection (reusing SecretScanner + supplementary linear detectors)
// ---------------------------------------------------------------------------

fn email_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+\b").ok()
    })
    .as_ref()
}

fn phone_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:\+[1-9][0-9]{0,2}[\s.\-](?:\([0-9]{2,4}\)|[0-9]{2,4})[\s.\-][0-9]{3,4}[\s.\-][0-9]{3,4}\b|\([2-9][0-9]{2}\)\s*[2-9][0-9]{2}[\-.][0-9]{4}\b|\b[2-9][0-9]{2}[\-.][2-9][0-9]{2}[\-.][0-9]{4}\b)",
        )
        .ok()
    })
    .as_ref()
}

fn ipv4_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\b",
        )
        .ok()
    })
    .as_ref()
}

fn dob_context_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:dob|date_of_birth|date-of-birth|birth_?date|born_on)\b\s*[:=]\s*['"]?(?:(?:19|20)[0-9]{2}[-/](?:0[1-9]|1[0-2])[-/](?:0[1-9]|[12][0-9]|3[01])|(?:0[1-9]|1[0-2])[-/](?:0[1-9]|[12][0-9]|3[01])[-/](?:19|20)[0-9]{2})['"]?"#,
        )
        .ok()
    })
    .as_ref()
}

fn medical_context_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:mrn|medical_record(?:_number|_id)?|patient_id|diagnosis|icd_?10)\b\s*[:=]\s*['"]?[A-Za-z0-9_\-]{3,64}"#,
        )
        .ok()
    })
    .as_ref()
}

fn biometric_context_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:biometric(?:_template|_hash|_id)?|fingerprint_template|face_embedding|voiceprint|retina_scan)\b\s*[:=]\s*['"]?[A-Za-z0-9_\-+/=]{4,128}"#,
        )
        .ok()
    })
    .as_ref()
}

/// Detect PII categories in arbitrary text without returning or storing any raw PII values.
///
/// Reuses [`SecretScanner::scan_text`] for Luhn-validated payment cards, US SSNs, Mod-97 IBANs,
/// and leaked credentials, plus linear-time regex checks for email, phone, IPv4, DOB, medical,
/// and biometric values.
fn detect_pii_categories_in_text(
    scanner: &SecretScanner,
    text: &str,
    surface: ScanSurface,
    location: &str,
) -> BTreeSet<PiiCategory> {
    let mut categories = BTreeSet::new();

    // 1. Existing penta-protect SecretScanner (SSN, Luhn PAN, Mod-97 IBAN, credentials)
    for hit in scanner.scan_text(text, surface, location, None, None) {
        match hit.detector_id.as_str() {
            "PII-US-SSN" => {
                categories.insert(PiiCategory::Ssn);
            }
            "PII-PAYMENT-CARD" => {
                categories.insert(PiiCategory::CreditCard);
            }
            "PII-IBAN" => {
                categories.insert(PiiCategory::Iban);
            }
            _ if hit.category != FindingCategory::PiiLeak => {
                categories.insert(PiiCategory::CredentialSecret);
            }
            _ => {}
        }
    }

    // 2. Supplementary linear-time PII detectors not covered by SecretScanner
    if let Some(re) = email_regex() {
        for m in re.find_iter(text) {
            if !is_placeholder_email(m.as_str()) {
                categories.insert(PiiCategory::Email);
                break;
            }
        }
    }

    if let Some(re) = phone_regex()
        && re.is_match(text)
    {
        categories.insert(PiiCategory::Phone);
    }

    if let Some(re) = ipv4_regex() {
        for m in re.find_iter(text) {
            if !is_non_pii_ipv4(m.as_str()) {
                categories.insert(PiiCategory::IpAddress);
                break;
            }
        }
    }

    if let Some(re) = dob_context_regex()
        && re.is_match(text)
    {
        categories.insert(PiiCategory::Dob);
    }

    if let Some(re) = medical_context_regex()
        && re.is_match(text)
    {
        categories.insert(PiiCategory::MedicalRecord);
    }

    if let Some(re) = biometric_context_regex()
        && re.is_match(text)
    {
        categories.insert(PiiCategory::Biometric);
    }

    categories
}

/// One personal-data value found in text: what it is and where it sits (byte offsets into the
/// text searched), never the value itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PiiMatch {
    pub category: PiiCategory,
    pub start: usize,
    pub end: usize,
    /// A checksum (Luhn for a card, ISO 13616 mod-97 for an IBAN) or a value range (a US SSN's
    /// area number) held; other matches rest on their shape or on a context word alone.
    pub validated: bool,
}

fn card_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3[47][0-9]{2}[ -][0-9]{6}[ -][0-9]{5}|[3-6][0-9]{3}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{1,4})\b",
        )
        .ok()
    })
    .as_ref()
}

fn ssn_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:[0-8][0-9]{2}|9[0-8][0-9])-[0-9]{2}-[0-9]{4}\b").ok())
        .as_ref()
}

fn iban_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b").ok())
        .as_ref()
}

/// Where personal data sits in `text`, by the detectors of this module's categories (the
/// ones [`analyze_privacy_lineage`] uses, with the same checksums and placeholder rules), as
/// at most `limit` matches in text order that do not overlap. `enabled` picks the categories
/// looked for. Credentials are not personal data and are not searched.
pub fn find_pii_matches(
    text: &str,
    enabled: impl Fn(PiiCategory) -> bool,
    limit: usize,
) -> Vec<PiiMatch> {
    // Most texts hold no digit, '@' or key separator: skip the detectors that need one.
    let has_digit = text.bytes().any(|b| b.is_ascii_digit());
    let has_at = text.contains('@');
    let has_context = text.contains([':', '=']);
    let mut found: Vec<PiiMatch> = Vec::new();
    let mut push = |category: PiiCategory, m: regex::Match<'_>, validated: bool| {
        found.push(PiiMatch {
            category,
            start: m.start(),
            end: m.end(),
            validated,
        });
    };
    if has_digit
        && enabled(PiiCategory::CreditCard)
        && let Some(re) = card_regex()
    {
        for m in re.find_iter(text) {
            let digits: String = m.as_str().chars().filter(char::is_ascii_digit).collect();
            if luhn_valid(&digits) {
                push(PiiCategory::CreditCard, m, true);
            }
        }
    }
    if has_digit
        && enabled(PiiCategory::Iban)
        && let Some(re) = iban_regex()
    {
        for m in re.find_iter(text) {
            if iban_mod97_valid(m.as_str()) {
                push(PiiCategory::Iban, m, true);
            }
        }
    }
    if has_digit
        && enabled(PiiCategory::Ssn)
        && let Some(re) = ssn_regex()
    {
        for m in re.find_iter(text) {
            let v = m.as_str();
            if !(v.starts_with("000-")
                || v.starts_with("666-")
                || v.contains("-00-")
                || v.ends_with("-0000"))
            {
                push(PiiCategory::Ssn, m, true);
            }
        }
    }
    if has_at
        && enabled(PiiCategory::Email)
        && let Some(re) = email_regex()
    {
        for m in re.find_iter(text) {
            if !is_placeholder_email(m.as_str()) {
                push(PiiCategory::Email, m, false);
            }
        }
    }
    if has_digit
        && enabled(PiiCategory::Phone)
        && let Some(re) = phone_regex()
    {
        for m in re.find_iter(text) {
            push(PiiCategory::Phone, m, false);
        }
    }
    if has_digit
        && enabled(PiiCategory::IpAddress)
        && let Some(re) = ipv4_regex()
    {
        for m in re.find_iter(text) {
            if !is_non_pii_ipv4(m.as_str()) {
                push(PiiCategory::IpAddress, m, false);
            }
        }
    }
    for (category, re) in [
        (PiiCategory::Dob, dob_context_regex()),
        (PiiCategory::MedicalRecord, medical_context_regex()),
        (PiiCategory::Biometric, biometric_context_regex()),
    ] {
        if has_context
            && enabled(category)
            && let Some(re) = re
        {
            for m in re.find_iter(text) {
                push(category, m, false);
            }
        }
    }
    // A checksummed match wins an overlap; then the earlier one.
    found.sort_by_key(|m| (!m.validated, m.start));
    let mut kept: Vec<PiiMatch> = Vec::new();
    for m in found {
        if kept.len() >= limit {
            break;
        }
        if !kept.iter().any(|k| m.start < k.end && k.start < m.end) {
            kept.push(m);
        }
    }
    kept.sort_by_key(|m| m.start);
    kept
}

fn is_placeholder_email(email: &str) -> bool {
    let lower = email.to_ascii_lowercase();
    lower.ends_with("@example.com")
        || lower.ends_with("@example.org")
        || lower.ends_with("@example.net")
        || lower.ends_with(".example")
        || lower.ends_with(".invalid")
        || lower.ends_with(".localhost")
        || lower.contains("placeholder")
        || lower.contains("dummy")
}

fn is_non_pii_ipv4(ip: &str) -> bool {
    ip == "0.0.0.0" || ip == "255.255.255.255" || ip.starts_with("127.")
}

// ---------------------------------------------------------------------------
// SourceArtifact line-level heuristics (strictly O(line_len))
// ---------------------------------------------------------------------------

fn line_has_redaction_guard(lower: &str) -> bool {
    lower.contains("redact")
        || lower.contains("mask_")
        || lower.contains("masked")
        || lower.contains("anonymize")
        || lower.contains("tokenize")
        || lower.contains("pseudonym")
        || lower.contains("scrub")
}

fn line_is_logging_sink(lower: &str) -> bool {
    lower.contains("logger.")
        || lower.contains("logging.")
        || lower.contains("log::")
        || lower.contains("tracing::")
        || lower.contains("console.log(")
        || lower.contains("console.info(")
        || lower.contains("console.debug(")
        || lower.contains("console.warn(")
        || lower.contains("console.error(")
        || lower.contains("println!(")
        || lower.contains("eprintln!(")
        || lower.contains("info!(")
        || lower.contains("debug!(")
        || lower.contains("warn!(")
        || lower.contains("error!(")
        || lower.contains("log.info(")
        || lower.contains("log.debug(")
        || lower.contains("log.warn(")
        || lower.contains("log.error(")
}

fn line_is_prompt_construction(lower: &str) -> bool {
    lower.contains("prompt")
        || lower.contains("messages")
        || lower.contains("chat.completions")
        || lower.contains("messages.create")
        || lower.contains("generate_content")
        || lower.contains("system_instruction")
}

fn line_mentions_llm_api(lower: &str) -> bool {
    lower.contains("api.openai.com")
        || lower.contains("api.anthropic.com")
        || lower.contains("generativelanguage.googleapis.com")
        || lower.contains("api.mistral.ai")
        || lower.contains("api.cohere.")
        || lower.contains("api.groq.com")
        || lower.contains("api.perplexity.ai")
        || lower.contains("chat.completions")
        || lower.contains("messages.create")
        || lower.contains("openai::")
        || lower.contains("anthropic::")
        || lower.contains("openai(")
        || lower.contains("anthropic(")
        || lower.contains("/v1/chat/completions")
        || lower.contains("/v1/responses")
        || lower.contains("/v1/messages")
}

fn infer_llm_host_from_line(lower: &str) -> Option<String> {
    const KNOWN_HOSTS: &[&str] = &[
        "api.openai.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
        "api.mistral.ai",
        "api.cohere.ai",
        "api.cohere.com",
        "api.groq.com",
        "api.perplexity.ai",
    ];
    for host in KNOWN_HOSTS {
        if lower.contains(host) {
            return Some((*host).to_string());
        }
    }
    None
}

fn detect_pii_field_mentions_in_code_line(lower: &str) -> BTreeSet<PiiCategory> {
    let mut found = BTreeSet::new();
    for token in split_identifier_tokens(lower) {
        if let Some(cat) = classify_token_as_pii(token) {
            found.insert(cat);
        }
    }
    found
}

fn split_identifier_tokens(input: &str) -> impl Iterator<Item = &str> {
    input
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
}

// ---------------------------------------------------------------------------
// Schema & SQL DDL Parsing (strictly O(N))
// ---------------------------------------------------------------------------

/// Linear-time parser extracting table and column names from SQL `CREATE TABLE` DDL statements.
fn parse_sql_ddl_tables(ddl: &str) -> Vec<SchemaTable> {
    let mut tables = Vec::new();
    let lower = ddl.to_ascii_lowercase();
    let bytes = ddl.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut cursor = 0usize;

    while let Some(rel_idx) = lower[cursor..].find("create") {
        let start = cursor + rel_idx;
        let after_create = start + "create".len();
        // Only allow short qualifiers between CREATE and TABLE (e.g., OR REPLACE / TEMPORARY).
        // Bound the byte search window to 32 + "table".len() so repeated "create" tokens
        // without a nearby "table" stay strictly O(N).
        let search_end = (after_create + 32 + b"table".len()).min(lower_bytes.len());
        let Some(table_rel) = lower_bytes[after_create..search_end]
            .windows(b"table".len())
            .position(|w| w == b"table")
        else {
            cursor = after_create;
            continue;
        };
        let table_pos = after_create + table_rel;
        let after_table = table_pos + "table".len();
        let Some(open_rel) = lower[after_table..].find('(') else {
            break;
        };
        let open_paren = after_table + open_rel;
        let header_slice = ddl[after_table..open_paren].trim();
        let table_name = extract_ddl_table_name(header_slice);

        // Scan forward linearly to find the matching closing parenthesis
        let mut depth = 0usize;
        let mut in_single = false;
        let mut in_double = false;
        let mut close_paren = None;
        let mut idx = open_paren;
        while idx < bytes.len() {
            let b = bytes[idx];
            if b == b'\'' && !in_double {
                in_single = !in_single;
            } else if b == b'"' && !in_single {
                in_double = !in_double;
            } else if !in_single && !in_double {
                if b == b'(' {
                    depth += 1;
                } else if b == b')' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        close_paren = Some(idx);
                        break;
                    }
                }
            }
            idx += 1;
        }

        let Some(close_idx) = close_paren else {
            break;
        };

        let body = &ddl[open_paren + 1..close_idx];
        let columns = parse_ddl_columns(body);
        if !table_name.is_empty() && !columns.is_empty() {
            tables.push(SchemaTable {
                name: table_name,
                columns,
                tags: Vec::new(),
            });
        }

        cursor = close_idx + 1;
        if cursor >= lower_bytes.len() {
            break;
        }
    }

    tables
}

fn extract_ddl_table_name(header: &str) -> String {
    let mut parts: Vec<&str> = header.split_whitespace().collect();
    // Strip leading IF NOT EXISTS
    if parts.len() >= 3
        && parts[0].eq_ignore_ascii_case("if")
        && parts[1].eq_ignore_ascii_case("not")
        && parts[2].eq_ignore_ascii_case("exists")
    {
        parts.drain(0..3);
    }
    let raw_name = parts.first().copied().unwrap_or("");
    raw_name
        .trim_matches(|c| matches!(c, '`' | '"' | '[' | ']'))
        .to_string()
}

fn parse_ddl_columns(body: &str) -> Vec<SchemaColumn> {
    let mut columns = Vec::new();
    let bytes = body.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut seg_start = 0usize;

    let mut push_segment = |segment: &str| {
        let trimmed = segment.trim();
        if trimmed.is_empty() || trimmed.starts_with("--") {
            return;
        }
        let mut tokens = trimmed.split_whitespace();
        let Some(first) = tokens.next() else {
            return;
        };
        let first_upper = first.to_ascii_uppercase();
        if matches!(
            first_upper.as_str(),
            "PRIMARY" | "FOREIGN" | "UNIQUE" | "CONSTRAINT" | "CHECK" | "INDEX" | "KEY"
        ) {
            return;
        }
        let col_name = first
            .trim_matches(|c| matches!(c, '`' | '"' | '[' | ']'))
            .to_string();
        if col_name.is_empty() {
            return;
        }
        let data_type = tokens.next().map(ToString::to_string);
        columns.push(SchemaColumn {
            name: col_name,
            data_type,
            masked: false,
            tags: Vec::new(),
        });
    };

    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth = depth.saturating_sub(1);
            } else if b == b',' && depth == 0 {
                push_segment(&body[seg_start..i]);
                seg_start = i + 1;
            }
        }
    }
    if seg_start <= body.len() {
        push_segment(&body[seg_start..]);
    }
    columns
}

fn classify_schema_column(name: &str, tags: &[String]) -> BTreeSet<PiiCategory> {
    let mut out = BTreeSet::new();
    let normalized = normalize_camel_and_snake(name);
    if let Some(cat) = classify_token_as_pii(&normalized) {
        out.insert(cat);
    }
    for part in normalized.split('_').filter(|s| !s.is_empty()) {
        if let Some(cat) = classify_token_as_pii(part) {
            out.insert(cat);
        }
    }
    for tag in tags {
        let norm_tag = normalize_camel_and_snake(tag);
        if let Some(cat) = classify_token_as_pii(&norm_tag) {
            out.insert(cat);
        }
    }
    out
}

fn normalize_camel_and_snake(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    let mut prev_lower_or_digit = false;
    for ch in raw.chars() {
        if ch.is_ascii_uppercase() {
            if prev_lower_or_digit && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = false;
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else if !out.ends_with('_') && !out.is_empty() {
            out.push('_');
            prev_lower_or_digit = false;
        }
    }
    out.trim_matches('_').to_string()
}

fn classify_token_as_pii(norm: &str) -> Option<PiiCategory> {
    if norm.is_empty() {
        return None;
    }
    // Order from most specific compound matches to single-token matches
    if norm == "email"
        || norm == "e_mail"
        || norm.ends_with("_email")
        || norm.starts_with("email_")
        || norm.contains("email_addr")
    {
        return Some(PiiCategory::Email);
    }
    if norm == "ssn"
        || norm.ends_with("_ssn")
        || norm.starts_with("ssn_")
        || norm.contains("social_security")
        || norm == "national_id"
        || norm == "tax_id"
    {
        return Some(PiiCategory::Ssn);
    }
    if norm == "phone"
        || norm.ends_with("_phone")
        || norm.starts_with("phone_")
        || norm == "mobile"
        || norm == "mobile_number"
        || norm == "telephone"
        || norm == "msisdn"
    {
        return Some(PiiCategory::Phone);
    }
    if norm == "dob"
        || norm.ends_with("_dob")
        || norm.starts_with("dob_")
        || norm.contains("date_of_birth")
        || norm.contains("birth_date")
        || norm == "birthdate"
    {
        return Some(PiiCategory::Dob);
    }
    if norm == "iban"
        || norm.ends_with("_iban")
        || norm.starts_with("iban_")
        || norm == "bank_account_number"
    {
        return Some(PiiCategory::Iban);
    }
    if norm == "credit_card"
        || norm.contains("credit_card")
        || norm == "card_number"
        || norm == "card_pan"
        || norm == "cc_number"
        || norm == "payment_card"
    {
        return Some(PiiCategory::CreditCard);
    }
    if norm.contains("medical_record")
        || norm == "mrn"
        || norm == "patient_id"
        || norm == "diagnosis"
        || norm == "health_record"
        || norm == "clinical_notes"
        || norm == "prescription"
    {
        return Some(PiiCategory::MedicalRecord);
    }
    if norm.contains("biometric")
        || norm.contains("fingerprint")
        || norm.contains("face_embedding")
        || norm.contains("facial_template")
        || norm.contains("retina_scan")
        || norm.contains("voiceprint")
    {
        return Some(PiiCategory::Biometric);
    }
    if norm == "ip_address"
        || norm.ends_with("_ip_address")
        || norm == "client_ip"
        || norm == "remote_ip"
        || norm == "source_ip"
        || norm == "user_ip"
        || norm == "ipv4"
        || norm == "ipv6"
    {
        return Some(PiiCategory::IpAddress);
    }
    None
}

fn tags_indicate_masked(tags: &[String]) -> bool {
    tags.iter().any(|t| {
        let low = t.to_ascii_lowercase();
        matches!(
            low.as_str(),
            "masked" | "tokenized" | "anonymized" | "redacted" | "pseudonymized" | "hashed"
        )
    })
}

fn tags_indicate_public_exposure(tags: &[String]) -> bool {
    tags.iter().any(|t| {
        let low = t.to_ascii_lowercase().replace('-', "_");
        low == "public"
            || low == "public_read"
            || low == "world_readable"
            || low == "internet_exposed"
            || low == "unrestricted"
    })
}

// ---------------------------------------------------------------------------
// Endpoint & Location Sanitization (NEVER echo raw PII or credentials)
// ---------------------------------------------------------------------------

fn sanitize_endpoint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "endpoint:unknown".to_string();
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        let scheme = parsed.scheme();
        let host = parsed.host_str().unwrap_or("unknown");
        let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
        let clean_path = scrub_path_segments(parsed.path());
        return truncate_utf8(&format!("{scheme}://{host}{port}{clean_path}"), 160);
    }
    let without_query = trimmed.split(['?', '#']).next().unwrap_or("");
    let scrubbed = scrub_path_segments(without_query);
    if scrubbed.is_empty() {
        "endpoint:unknown".to_string()
    } else {
        truncate_utf8(&scrubbed, 160)
    }
}

fn scrub_path_segments(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return String::new();
    }
    let mut out = String::with_capacity(path.len());
    let leading_slash = path.starts_with('/');
    for (idx, seg) in path.split('/').enumerate() {
        if idx == 0 && leading_slash {
            continue;
        }
        if leading_slash || idx > 0 {
            out.push('/');
        }
        if segment_looks_like_pii(seg) {
            out.push_str("{redacted}");
        } else {
            out.push_str(seg);
        }
    }
    out
}

fn segment_looks_like_pii(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.contains('@') {
        return true;
    }
    if let Some(re) = phone_regex()
        && re.is_match(seg)
    {
        return true;
    }
    if let Some(re) = ipv4_regex()
        && re.is_match(seg)
        && !is_non_pii_ipv4(seg)
    {
        return true;
    }
    // Check SSN-like 3-2-4 digits or long payment-card/IBAN tokens in path segments
    if seg.len() >= 11 && crate::scanner::luhn_valid(seg) {
        return true;
    }
    if seg.len() >= 15 && crate::scanner::iban_mod97_valid(seg) {
        return true;
    }
    let bytes = seg.as_bytes();
    bytes.len() == 11
        && bytes[3] == b'-'
        && bytes[6] == b'-'
        && bytes[0..3].iter().all(u8::is_ascii_digit)
        && bytes[4..6].iter().all(u8::is_ascii_digit)
        && bytes[7..11].iter().all(u8::is_ascii_digit)
}

fn endpoint_is_llm_provider(clean_endpoint: &str) -> bool {
    let low = clean_endpoint.to_ascii_lowercase();
    low.contains("openai.com")
        || low.contains("anthropic.com")
        || low.contains("generativelanguage.googleapis.com")
        || low.contains("mistral.ai")
        || low.contains("cohere.")
        || low.contains("groq.com")
        || low.contains("perplexity.ai")
        || low.contains("together.xyz")
        || low.contains("huggingface.co")
        || low.contains("bedrock")
        || low.contains("/v1/chat/completions")
        || low.contains("/v1/messages")
        || low.contains("/v1/responses")
        || low.contains("/v1/embeddings")
}

fn endpoint_is_external_third_party(clean_endpoint: &str) -> bool {
    let low = clean_endpoint.to_ascii_lowercase();
    if let Ok(parsed) = Url::parse(&low)
        && let Some(host) = parsed.host_str()
    {
        return !(host == "localhost"
            || host == "127.0.0.1"
            || host == "::1"
            || host.ends_with(".internal")
            || host.ends_with(".local")
            || host.ends_with(".svc.cluster.local"));
    }
    endpoint_is_llm_provider(&low)
}

fn sanitize_location_label(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

// ---------------------------------------------------------------------------
// Sanitized Mermaid Data Flow Diagram Generator (Zero XSS / Injection)
// ---------------------------------------------------------------------------

/// Sanitize arbitrary node or edge text for safe inclusion inside a Mermaid DFD diagram.
///
/// Strips HTML tags, dangerous URI schemes (`javascript:`, `vbscript:`, `data:`), Mermaid
/// interaction directives (`click`, `href`, `%%`), brackets, pipes, quotes, semicolons, and
/// newlines in linear time with UTF-8-safe truncation.
#[must_use]
pub fn sanitize_mermaid_label(raw: &str) -> String {
    let mut s = strip_html_tags(raw);

    // Iteratively neutralize obfuscated tokens (e.g., `cl<b>ick` -> `click`) in bounded passes
    const FORBIDDEN_CI: &[&str] = &[
        "javascript:",
        "vbscript:",
        "data:",
        "href",
        "click",
        "onerror",
        "onload",
        "style ",
        "classdef",
    ];
    for _ in 0..4 {
        let before_len = s.len();
        s = strip_case_insensitive_tokens(&s, FORBIDDEN_CI);
        s = s
            .replace("%%", " ")
            .replace("-->", " ")
            .replace("---", " ")
            .replace("-.->", " ")
            .replace("==>", " ")
            .replace(":::", " ");
        if s.len() == before_len {
            break;
        }
    }

    let mut cleaned = String::with_capacity(s.len().min(MAX_MERMAID_LABEL_CHARS));
    let mut last_was_space = false;
    let mut count = 0usize;

    for ch in s.chars() {
        if count >= MAX_MERMAID_LABEL_CHARS {
            break;
        }
        let forbidden_char = ch.is_control()
            || matches!(
                ch,
                '[' | ']'
                    | '{'
                    | '}'
                    | '('
                    | ')'
                    | '|'
                    | '"'
                    | '\''
                    | '`'
                    | '<'
                    | '>'
                    | ';'
                    | '\\'
                    | '#'
                    | '&'
                    | '='
            );
        if forbidden_char || ch.is_whitespace() {
            if !cleaned.is_empty() && !last_was_space {
                cleaned.push(' ');
                last_was_space = true;
                count += 1;
            }
        } else {
            cleaned.push(ch);
            last_was_space = false;
            count += 1;
        }
    }

    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "unnamed".to_string()
    } else {
        trimmed.to_string()
    }
}

fn strip_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        if ch == '<' {
            in_tag = true;
        } else if ch == '>' {
            in_tag = false;
        } else if !in_tag {
            out.push(ch);
        }
    }
    out
}

fn strip_case_insensitive_tokens(input: &str, tokens: &[&str]) -> String {
    let mut current = input.to_string();
    for token in tokens {
        let lower = current.to_ascii_lowercase();
        if !lower.contains(token) {
            continue;
        }
        // Only ASCII tokens are matched; map byte ranges on lower back to `current` safely
        // because ASCII lowercase preserves UTF-8 byte offsets for ASCII spans while non-ASCII
        // chars keep identical byte lengths under `to_ascii_lowercase()`.
        let mut rebuilt = String::with_capacity(current.len());
        let mut cursor = 0usize;
        while let Some(rel) = lower[cursor..].find(token) {
            let start = cursor + rel;
            let end = start + token.len();
            if current.is_char_boundary(start) && current.is_char_boundary(end) {
                rebuilt.push_str(&current[cursor..start]);
                rebuilt.push(' ');
            }
            cursor = end;
        }
        if current.is_char_boundary(cursor) {
            rebuilt.push_str(&current[cursor..]);
        }
        current = rebuilt;
    }
    current
}

fn build_sanitized_mermaid_dfd(flows: &[PiiLineageFlow]) -> String {
    let mut out = String::from("flowchart LR\n");
    if flows.is_empty() {
        out.push_str("    N0[\"No PII Flows Detected\"]\n");
        return out;
    }

    let mut node_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut ordered_nodes: Vec<(String, String)> = Vec::new();

    for flow in flows {
        for raw_name in [&flow.source, &flow.destination] {
            if !node_ids.contains_key(raw_name) {
                let id = format!("N{}", ordered_nodes.len());
                let safe_label = sanitize_mermaid_label(raw_name);
                node_ids.insert(raw_name.clone(), id.clone());
                ordered_nodes.push((id, safe_label));
            }
        }
    }

    for (id, label) in &ordered_nodes {
        out.push_str(&format!("    {id}[\"{label}\"]\n"));
    }

    for flow in flows {
        let Some(src_id) = node_ids.get(&flow.source) else {
            continue;
        };
        let Some(dst_id) = node_ids.get(&flow.destination) else {
            continue;
        };
        let cats: String = flow
            .pii_categories
            .iter()
            .map(|c| c.as_code())
            .collect::<Vec<_>>()
            .join(", ");
        let tag = if flow.shadow_pii { "SHADOW " } else { "" };
        let edge_label = sanitize_mermaid_label(&format!("{tag}{cats} risk {}", flow.risk_score));
        out.push_str(&format!("    {src_id} -->|{edge_label}| {dst_id}\n"));
    }

    out
}

// ---------------------------------------------------------------------------
// Scoring, Deduplication, and Formatting Helpers
// ---------------------------------------------------------------------------

fn compute_flow_risk(
    categories: &BTreeSet<PiiCategory>,
    shadow_pii: bool,
    ai_training_violation: bool,
    unencrypted_at_rest: bool,
    missing_retention: bool,
    legal_basis: ConsentBasis,
) -> u8 {
    let base: u8 = if categories.contains(&PiiCategory::CredentialSecret) {
        60
    } else if categories.iter().any(|c| c.is_high_sensitivity()) {
        55
    } else {
        35
    };
    let mut score = base;
    if shadow_pii {
        score = score.saturating_add(20);
    }
    if ai_training_violation {
        score = score.saturating_add(20);
    }
    if unencrypted_at_rest {
        score = score.saturating_add(15);
    }
    if missing_retention {
        score = score.saturating_add(10);
    }
    if legal_basis.is_missing_or_unverified() {
        score = score.saturating_add(10);
    }
    let linkability_bonus = categories.len().saturating_sub(1).saturating_mul(5).min(15) as u8;
    score = score.saturating_add(linkability_bonus);
    score.min(100)
}

fn deterministic_finding_id(prefix: &str, location: &str, discriminator: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"penta-privacy-lineage-v1\0");
    hasher.update(prefix.as_bytes());
    hasher.update(b"\0");
    hasher.update(location.as_bytes());
    hasher.update(b"\0");
    hasher.update(discriminator.as_bytes());
    let hex = hasher.finalize().to_hex();
    let short: String = hex.as_str().chars().take(10).collect();
    format!("{prefix}-{short}")
}

fn dedup_linddun(mut cats: Vec<LinddunCategory>) -> Vec<LinddunCategory> {
    cats.sort();
    cats.dedup();
    cats
}

fn dedup_strings(values: &mut Vec<String>) {
    values.sort();
    values.dedup();
}

fn format_categories(categories: &BTreeSet<PiiCategory>) -> String {
    categories
        .iter()
        .map(|c| c.as_code())
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_location_sample(locations: &[String], limit: usize) -> String {
    if locations.len() <= limit {
        return locations.join(", ");
    }
    let head = locations[..limit].join(", ");
    format!("{head}, +{} more", locations.len() - limit)
}

fn compliance_refs_for_categories(
    categories: &BTreeSet<PiiCategory>,
    ai_training_violation: bool,
    unencrypted_at_rest: bool,
    missing_retention: bool,
) -> Vec<String> {
    let mut refs = vec!["GDPR Art. 5".to_string(), "GDPR Art. 25".to_string()];
    if categories.iter().any(|c| c.is_special_category()) {
        refs.push("GDPR Art. 9".to_string());
    }
    if categories.contains(&PiiCategory::CreditCard) {
        refs.push("PCI-DSS Req. 3".to_string());
    }
    if ai_training_violation {
        refs.push("EU AI Act Art. 10".to_string());
    }
    if unencrypted_at_rest {
        refs.push("GDPR Art. 32".to_string());
    }
    if missing_retention {
        refs.push("GDPR Art. 5(1)(e)".to_string());
    }
    dedup_strings(&mut refs);
    refs
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_multi_surface_data_stores_and_ai_training_governance()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = PrivacyLineageInput {
            workspace_name: Some("clinical-ai-platform".to_string()),
            surfaces: vec![
                PrivacySurfaceInput::DataStoreSchema {
                    kind: SchemaKind::SqlDdl,
                    store_name: "postgres_ehr".to_string(),
                    tables: Vec::new(),
                    raw_ddl: Some(
                        "CREATE TABLE patients (\
                            id BIGINT PRIMARY KEY, \
                            patient_email VARCHAR(255), \
                            ssn VARCHAR(16), \
                            dob DATE, \
                            medical_record_number VARCHAR(64), \
                            biometric_template BYTEA\
                        );"
                        .to_string(),
                    ),
                    tags: Vec::new(),
                    encrypted_at_rest: false,
                    retention_days: None,
                    used_for_ai_training: true,
                    consent_basis: ConsentBasis::LegitimateInterest,
                    upstream_source: Some("api:ehr_gateway".to_string()),
                },
                PrivacySurfaceInput::DataStoreSchema {
                    kind: SchemaKind::S3Bucket,
                    store_name: "raw-customer-exports".to_string(),
                    tables: vec![SchemaTable {
                        name: "billing_parquet".to_string(),
                        columns: vec![
                            SchemaColumn {
                                name: "credit_card".to_string(),
                                data_type: Some("string".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                            SchemaColumn {
                                name: "iban".to_string(),
                                data_type: Some("string".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                            SchemaColumn {
                                name: "masked_email".to_string(),
                                data_type: Some("string".to_string()),
                                masked: true,
                                tags: vec!["tokenized".to_string()],
                            },
                        ],
                        tags: Vec::new(),
                    }],
                    raw_ddl: None,
                    tags: vec!["public_read".to_string()],
                    encrypted_at_rest: true,
                    retention_days: Some(365),
                    used_for_ai_training: false,
                    consent_basis: ConsentBasis::Contract,
                    upstream_source: Some("etl:billing_export".to_string()),
                },
                PrivacySurfaceInput::DataStoreSchema {
                    kind: SchemaKind::BigQuery,
                    store_name: "analytics_warehouse".to_string(),
                    tables: vec![SchemaTable {
                        name: "clickstream_users".to_string(),
                        columns: vec![
                            SchemaColumn {
                                name: "phone_number".to_string(),
                                data_type: Some("STRING".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                            SchemaColumn {
                                name: "client_ip".to_string(),
                                data_type: Some("STRING".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                        ],
                        tags: Vec::new(),
                    }],
                    raw_ddl: None,
                    tags: Vec::new(),
                    encrypted_at_rest: true,
                    retention_days: Some(0),
                    used_for_ai_training: true,
                    consent_basis: ConsentBasis::Unknown,
                    upstream_source: None,
                },
                PrivacySurfaceInput::DataStoreSchema {
                    kind: SchemaKind::Snowflake,
                    store_name: "ml_feature_store".to_string(),
                    tables: vec![SchemaTable {
                        name: "consented_features".to_string(),
                        columns: vec![SchemaColumn {
                            name: "user_email".to_string(),
                            data_type: Some("VARCHAR".to_string()),
                            masked: false,
                            tags: Vec::new(),
                        }],
                        tags: Vec::new(),
                    }],
                    raw_ddl: None,
                    tags: Vec::new(),
                    encrypted_at_rest: true,
                    retention_days: Some(90),
                    used_for_ai_training: true,
                    consent_basis: ConsentBasis::ExplicitConsent,
                    upstream_source: Some("etl:feature_builder".to_string()),
                },
            ],
        };

        let report = analyze_privacy_lineage(&input)?;
        assert_eq!(report.surfaces_analyzed, 4);
        // postgres_ehr + analytics_warehouse violate AI training governance; ml_feature_store has ExplicitConsent
        assert_eq!(report.ai_training_violation_count, 2);

        let ai_findings: Vec<&PrivacyFinding> = report
            .findings
            .iter()
            .filter(|f| f.id.starts_with("PRIV-AI-TRAIN-GOV-"))
            .collect();
        assert_eq!(ai_findings.len(), 2);
        for f in &ai_findings {
            assert_eq!(f.severity, PrivacySeverity::Critical);
            assert!(f.compliance_refs.contains(&"EU AI Act Art. 10".to_string()));
            assert!(f.compliance_refs.contains(&"GDPR Art. 5".to_string()));
            assert!(f.compliance_refs.contains(&"GDPR Art. 25".to_string()));
        }

        // Verify masked column in S3 was NOT flagged as unmasked Email
        let s3_flow = report
            .flows
            .iter()
            .find(|f| f.destination == "s3_bucket:raw-customer-exports")
            .ok_or("missing expected s3_bucket flow")?;
        assert!(s3_flow.pii_categories.contains(&PiiCategory::CreditCard));
        assert!(s3_flow.pii_categories.contains(&PiiCategory::Iban));
        assert!(!s3_flow.pii_categories.contains(&PiiCategory::Email));
        assert!(s3_flow.shadow_pii);

        // Verify encryption and retention findings fired
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.id.starts_with("PRIV-STORE-NO-ENC-"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.id.starts_with("PRIV-STORE-RETENTION-"))
        );

        // Verify AI training lineage edge exists
        assert!(
            report
                .flows
                .iter()
                .any(|f| f.source == "sql_ddl:postgres_ehr"
                    && f.destination == "ai:model_training_pipeline"
                    && f.shadow_pii)
        );
        Ok(())
    }

    #[test]
    fn detects_shadow_pii_in_http_llm_and_source_without_echoing_raw_values()
    -> Result<(), Box<dyn std::error::Error>> {
        let raw_ssn = format!("{}-{}-{}", "123", "45", "6789");
        let raw_card = format!("4111{}", "111111111111");
        let raw_iban = "DE89370400440532013000";
        let raw_email = "sarah.connor@cyberdyne-labs.io";
        let raw_phone = "(415) 890-4321";

        let payload = format!(
            "Summarize support ticket for {raw_email}, phone {raw_phone}, SSN {raw_ssn}, card {raw_card}, iban {raw_iban}."
        );
        let source_code = format!(
            "use reqwest::Client;\n\
             fn handle_user(email: &str, ssn: &str) {{\n\
                 tracing::info!(\"processing user email={{}} ssn={{}}\", email, ssn);\n\
                 let prompt = format!(\"Analyze customer email={{}} ssn={{}}\", email, ssn);\n\
                 let _url = \"https://api.openai.com/v1/chat/completions\";\n\
                 let _fixture = \"{raw_email}\";\n\
             }}\n"
        );

        let input = PrivacyLineageInput {
            workspace_name: Some("support-copilot".to_string()),
            surfaces: vec![
                PrivacySurfaceInput::HttpLlmPayload {
                    endpoint: format!(
                        "https://user:secret@api.openai.com/v1/chat/completions/{raw_email}?ssn={raw_ssn}"
                    ),
                    direction: TrafficDirection::Prompt,
                    body: payload,
                    source_service: Some("support-bot".to_string()),
                    declared_pii_allowed: false,
                    legal_basis: Some(ConsentBasis::Unknown),
                },
                PrivacySurfaceInput::SourceArtifact {
                    path: "src/support_bot.rs".to_string(),
                    content: source_code,
                    service_name: Some("support-bot".to_string()),
                    legal_basis: Some(ConsentBasis::None),
                },
            ],
        };

        let report = analyze_privacy_lineage(&input)?;
        assert!(report.shadow_pii_flow_count >= 2);
        assert!(report.overall_risk_score >= 90);

        let llm_flow = report
            .flows
            .iter()
            .find(|f| f.destination.contains("api.openai.com/v1/chat/completions"))
            .ok_or("missing expected OpenAI shadow flow")?;
        assert!(llm_flow.shadow_pii);
        assert!(llm_flow.pii_categories.contains(&PiiCategory::Ssn));
        assert!(llm_flow.pii_categories.contains(&PiiCategory::CreditCard));
        assert!(llm_flow.pii_categories.contains(&PiiCategory::Iban));
        assert!(llm_flow.pii_categories.contains(&PiiCategory::Email));
        assert!(llm_flow.pii_categories.contains(&PiiCategory::Phone));

        // Serialize the entire report and prove ZERO raw PII or URL credentials leaked anywhere
        let serialized = serde_json::to_string(&report)?;
        for secret in [
            raw_ssn.as_str(),
            raw_card.as_str(),
            raw_iban,
            raw_email,
            raw_phone,
            "user:secret",
        ] {
            assert!(
                !serialized.contains(secret),
                "report leaked raw sensitive value: {secret}"
            );
            assert!(
                !report.mermaid_dfd.contains(secret),
                "mermaid DFD leaked raw sensitive value: {secret}"
            );
        }

        // Verify source artifact logging + raw LLM prompt findings fired
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.id.starts_with("PRIV-SRC-LOG-"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.id.starts_with("PRIV-SRC-LLM-PROMPT-"))
        );
        Ok(())
    }

    #[test]
    fn maps_findings_across_all_seven_linddun_categories_deterministically()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = PrivacyLineageInput {
            workspace_name: Some("full-linddun-check".to_string()),
            surfaces: vec![
                PrivacySurfaceInput::SourceArtifact {
                    path: "src/billing.rs".to_string(),
                    content: "fn log_tx(email: &str, credit_card: &str) {\n\
                        logger.info(email, credit_card);\n\
                        let prompt = format!(\"classify {email}\");\n\
                        let _ep = \"https://api.anthropic.com/v1/messages\";\n\
                    }"
                    .to_string(),
                    service_name: Some("billing-svc".to_string()),
                    legal_basis: Some(ConsentBasis::None),
                },
                PrivacySurfaceInput::DataStoreSchema {
                    kind: SchemaKind::SqlDdl,
                    store_name: "health_db".to_string(),
                    tables: vec![SchemaTable {
                        name: "records".to_string(),
                        columns: vec![
                            SchemaColumn {
                                name: "medical_record_id".to_string(),
                                data_type: Some("TEXT".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                            SchemaColumn {
                                name: "email".to_string(),
                                data_type: Some("TEXT".to_string()),
                                masked: false,
                                tags: Vec::new(),
                            },
                        ],
                        tags: Vec::new(),
                    }],
                    raw_ddl: None,
                    tags: vec!["public".to_string()],
                    encrypted_at_rest: false,
                    retention_days: None,
                    used_for_ai_training: true,
                    consent_basis: ConsentBasis::Unknown,
                    upstream_source: Some("billing-svc".to_string()),
                },
            ],
        };

        let first = analyze_privacy_lineage(&input)?;
        let second = analyze_privacy_lineage(&input)?;
        assert_eq!(
            first, second,
            "LINDDUN analysis and DFD must be deterministic"
        );
        assert_eq!(first.linddun_matrix.len(), 7);

        for entry in &first.linddun_matrix {
            assert!(
                entry.finding_count > 0,
                "expected LINDDUN category {:?} to have at least one finding",
                entry.category
            );
            assert!(entry.max_severity.is_some());
        }
        Ok(())
    }

    #[test]
    fn sanitizes_mermaid_dfd_against_xss_and_directive_injection()
    -> Result<(), Box<dyn std::error::Error>> {
        let hostile_source = "svc\"];\nclick N0 \"javascript:alert(1)\" href=\"https://evil.test\"<script>alert(9)</script>|pipe|";
        let hostile_dest = "https://api.openai.com/v1/chat/completions";

        let input = PrivacyLineageInput {
            workspace_name: Some("mermaid-xss-test".to_string()),
            surfaces: vec![PrivacySurfaceInput::HttpLlmPayload {
                endpoint: hostile_dest.to_string(),
                direction: TrafficDirection::Prompt,
                body: "Contact patient@clinic-test.org from 203.0.113.42".to_string(),
                source_service: Some(hostile_source.to_string()),
                declared_pii_allowed: false,
                legal_basis: Some(ConsentBasis::None),
            }],
        };

        let report = analyze_privacy_lineage(&input)?;
        let dfd = &report.mermaid_dfd;
        let dfd_lower = dfd.to_ascii_lowercase();

        assert!(dfd.starts_with("flowchart LR\n"));
        assert!(!dfd_lower.contains("javascript:"));
        assert!(!dfd_lower.contains("click"));
        assert!(!dfd_lower.contains("href"));
        assert!(!dfd_lower.contains("<script"));
        assert!(!dfd.contains('<'));
        assert!(!dfd.contains(';'));

        // Every line after header must be a single well-formed Mermaid node or edge statement,
        // and node labels must never contain '>' or raw injection punctuation.
        for line in dfd.lines().skip(1) {
            let trimmed = line.trim();
            assert!(
                trimmed.starts_with('N'),
                "unexpected injected Mermaid line: {trimmed}"
            );
            if !trimmed.contains("-->|") {
                assert!(
                    !trimmed.contains('>'),
                    "node line must not contain '>': {trimmed}"
                );
            }
        }

        // Direct unit check on obfuscated tag-split injection and UTF-8 multi-byte safety
        let obfuscated =
            "cl<b>ick ja<img>vascript:alert('x') [bad] |pipe| 日本語データ🌟".repeat(4);
        let sanitized = sanitize_mermaid_label(&obfuscated);
        let sanitized_low = sanitized.to_ascii_lowercase();
        assert!(!sanitized_low.contains("click"));
        assert!(!sanitized_low.contains("javascript:"));
        assert!(!sanitized.contains('['));
        assert!(!sanitized.contains(']'));
        assert!(!sanitized.contains('|'));
        assert!(!sanitized.contains('\''));
        assert!(!sanitized.contains('<'));
        assert!(sanitized.chars().count() <= MAX_MERMAID_LABEL_CHARS);
        Ok(())
    }

    #[test]
    fn enforces_json_byte_size_and_surface_item_bounds() -> Result<(), Box<dyn std::error::Error>> {
        // 1. Oversized raw JSON string rejected before deserialization
        let oversized_json = " ".repeat(MAX_LINEAGE_JSON_BYTES + 1);
        let err = parse_privacy_lineage_input_json(&oversized_json)
            .err()
            .ok_or("expected PayloadTooLarge error for oversized JSON")?;
        assert!(matches!(
            err,
            PrivacyLineageError::PayloadTooLarge {
                max_bytes: MAX_LINEAGE_JSON_BYTES,
                ..
            }
        ));

        // 2. Too many surface items rejected
        let mut too_many = Vec::with_capacity(MAX_SURFACE_ITEMS + 1);
        for i in 0..=MAX_SURFACE_ITEMS {
            too_many.push(PrivacySurfaceInput::SourceArtifact {
                path: format!("f{i}.rs"),
                content: String::new(),
                service_name: None,
                legal_basis: None,
            });
        }
        let err_items = analyze_privacy_lineage(&PrivacyLineageInput {
            workspace_name: None,
            surfaces: too_many,
        })
        .err()
        .ok_or("expected TooManySurfaceItems error")?;
        assert!(matches!(
            err_items,
            PrivacyLineageError::TooManySurfaceItems {
                max_items: MAX_SURFACE_ITEMS,
                ..
            }
        ));

        // 3. Oversized in-memory single surface item rejected
        let err_mem = analyze_privacy_lineage(&PrivacyLineageInput {
            workspace_name: None,
            surfaces: vec![PrivacySurfaceInput::SourceArtifact {
                path: "huge.txt".to_string(),
                content: "a".repeat(MAX_LINEAGE_JSON_BYTES + 64),
                service_name: None,
                legal_basis: None,
            }],
        })
        .err()
        .ok_or("expected PayloadTooLarge error for oversized in-memory artifact")?;
        assert!(matches!(
            err_mem,
            PrivacyLineageError::PayloadTooLarge { .. }
        ));

        // 4. Deduplicates identical source -> destination flows cleanly
        let dedup_report = analyze_privacy_lineage(&PrivacyLineageInput {
            workspace_name: Some("dedup-check".to_string()),
            surfaces: vec![
                PrivacySurfaceInput::HttpLlmPayload {
                    endpoint: "https://api.openai.com/v1/responses".to_string(),
                    direction: TrafficDirection::Prompt,
                    body: "email alice@corp-test.io".to_string(),
                    source_service: Some("agent-a".to_string()),
                    declared_pii_allowed: false,
                    legal_basis: Some(ConsentBasis::ExplicitConsent),
                },
                PrivacySurfaceInput::HttpLlmPayload {
                    endpoint: "https://api.openai.com/v1/responses".to_string(),
                    direction: TrafficDirection::Prompt,
                    body: "phone (415) 890-4321".to_string(),
                    source_service: Some("agent-a".to_string()),
                    declared_pii_allowed: false,
                    legal_basis: Some(ConsentBasis::None),
                },
            ],
        })?;
        assert_eq!(dedup_report.flows.len(), 1);
        assert_eq!(dedup_report.flows[0].legal_basis, ConsentBasis::None);
        assert!(
            dedup_report.flows[0]
                .pii_categories
                .contains(&PiiCategory::Email)
        );
        assert!(
            dedup_report.flows[0]
                .pii_categories
                .contains(&PiiCategory::Phone)
        );
        Ok(())
    }

    #[test]
    fn json_entrypoint_parses_surfaces_and_never_echoes_raw_pii_on_error()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid_json = r#"{
            "workspace_name": "json-lineage-demo",
            "surfaces": [
                {
                    "surface_kind": "http_llm_payload",
                    "endpoint": "https://api.anthropic.com/v1/messages",
                    "direction": "prompt",
                    "prompt": "Patient dob=1988-07-14 mrn=MRN-998120 email alice@hospital-demo.org",
                    "source_service": "triage-agent"
                }
            ]
        }"#;
        let report = analyze_privacy_lineage_json(valid_json)?;
        assert_eq!(report.workspace_name, "json-lineage-demo");
        assert_eq!(report.surfaces_analyzed, 1);
        assert_eq!(report.shadow_pii_flow_count, 1);
        assert!(report.flows[0].pii_categories.contains(&PiiCategory::Dob));
        assert!(
            report.flows[0]
                .pii_categories
                .contains(&PiiCategory::MedicalRecord)
        );
        assert!(report.flows[0].pii_categories.contains(&PiiCategory::Email));

        let raw_ssn = format!("{}-{}-{}", "123", "45", "6789");
        let malformed = format!("{{\"surfaces\": [\"broken {raw_ssn}\"]}}");
        let err = analyze_privacy_lineage_json(&malformed)
            .err()
            .ok_or("expected InvalidJson error")?;
        assert!(matches!(err, PrivacyLineageError::InvalidJson(_)));
        assert!(
            !err.to_string().contains(&raw_ssn),
            "JSON parse error must never echo raw PII"
        );
        Ok(())
    }

    #[test]
    fn sql_ddl_parser_is_linear_on_repeated_create_and_hyphenated_public_tags_are_critical()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut pathological = "create ".repeat(40_000);
        pathological.push_str("create table customers (email text);");
        let start = std::time::Instant::now();
        let tables = parse_sql_ddl_tables(&pathological);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "parse_sql_ddl_tables must stay strictly linear on repeated CREATE tokens"
        );
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].name, "customers");
        assert!(tags_indicate_public_exposure(&["public-read".to_string()]));
        assert!(tags_indicate_public_exposure(&[
            "world-readable".to_string()
        ]));
        Ok(())
    }

    #[test]
    fn pii_matches_carry_places_and_validation_and_skip_lookalikes() {
        // Built here so no literal in the source looks like a real card or account.
        let card = format!("{}{}", "411111111111", "1111");
        let bad_card = format!("{}{}", "411111111111", "1112");
        let iban = format!("{}{}", "GB82WEST12345", "698765432");
        let bad_iban = format!("{}{}", "GB82WEST12345", "698765433");
        let text = format!(
            "card={card} other={bad_card} iban={iban} bad={bad_iban} mail=ada@corp.test \
             skip=a@example.com"
        );
        let found = find_pii_matches(&text, |_| true, 50);
        let kinds: Vec<(PiiCategory, bool)> =
            found.iter().map(|m| (m.category, m.validated)).collect();
        assert_eq!(
            kinds,
            vec![
                (PiiCategory::CreditCard, true),
                (PiiCategory::Iban, true),
                (PiiCategory::Email, false)
            ]
        );
        assert_eq!(&text[found[0].start..found[0].end], card);
        assert_eq!(&text[found[1].start..found[1].end], iban);
        // A disabled category and the limit both hold.
        assert!(find_pii_matches(&text, |c| c == PiiCategory::Email, 50).len() == 1);
        assert_eq!(find_pii_matches(&text, |_| true, 2).len(), 2);
        // A card with spaces is read through its separators.
        let spaced = format!("pay {} {} {} {}", "4111", "1111", "1111", "1111");
        assert_eq!(find_pii_matches(&spaced, |_| true, 5).len(), 1);
    }
}
