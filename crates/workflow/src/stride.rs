//! Deterministic zero-token STRIDE & MITRE ATLAS threat-model checklist generator (`W14`).
//!
//! Accepts a structured [`SystemArchitectureInput`] describing components, trust zones,
//! and data flows, then deterministically produces:
//! - A strictly sanitized Mermaid flowchart Data Flow Diagram (DFD) + plain-text DFD
//! - A STRIDE threat checklist mapped to trust-boundary crossings and component kinds
//! - A MITRE ATLAS checklist (`AML.T0051`, `AML.T0043`, `AML.T0048`, `AML.T0024`,
//!   Tool Hijacking / Excessive Agency) whenever AI/LLM components are present
//! - Canonical `W14` workflow specification metadata via [`w14_workflow_spec`]
//!   (registered in [`crate::catalog::builtin_workflows`])

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use domain::triage::escape_html;
use policy::ActionRisk;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::spec::{
    SuiteId, WorkflowMode, WorkflowNodeKind, WorkflowNodeSpec, WorkflowSafety, WorkflowSpec,
};

/// Canonical Penta workflow code for Threat Modeling & Vuln/Bounty Triage.
pub const W14_WORKFLOW_ID: &str = "W14";
/// Lowercase DAG manifest slug satisfying [`WorkflowSpec::validate`].
pub const W14_WORKFLOW_SLUG: &str = "threat-model-bounty-triage";
/// Maximum architecture components accepted in a single threat-model input.
pub const MAX_ARCHITECTURE_COMPONENTS: usize = 256;
/// Maximum data flows accepted in a single threat-model input.
pub const MAX_ARCHITECTURE_FLOWS: usize = 1_024;
/// Maximum length retained for sanitized Mermaid labels.
pub const MAX_MERMAID_LABEL_CHARS: usize = 120;

/// Component archetypes modeled by the deterministic STRIDE/ATLAS generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    WebApi,
    Database,
    AuthService,
    LlmAgent,
    ModelEndpoint,
    MessageQueue,
    ExternalClient,
    SecretStore,
}

impl ComponentKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WebApi => "web_api",
            Self::Database => "database",
            Self::AuthService => "auth_service",
            Self::LlmAgent => "llm_agent",
            Self::ModelEndpoint => "model_endpoint",
            Self::MessageQueue => "message_queue",
            Self::ExternalClient => "external_client",
            Self::SecretStore => "secret_store",
        }
    }

    #[must_use]
    pub const fn is_ai_component(self) -> bool {
        matches!(self, Self::LlmAgent | Self::ModelEndpoint)
    }
}

impl fmt::Display for ComponentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A system component/node participating in the threat-model DFD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureComponent {
    pub id: String,
    pub name: String,
    pub kind: ComponentKind,
    #[serde(default = "default_trust_zone")]
    pub trust_zone: String,
    #[serde(default)]
    pub handles_pii: bool,
    #[serde(default)]
    pub handles_secrets: bool,
}

fn default_trust_zone() -> String {
    "internal".to_string()
}

/// Directed data flow between two architecture components.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataFlow {
    pub id: String,
    pub from: String,
    pub to: String,
    pub label: String,
    #[serde(default)]
    pub crosses_trust_boundary: bool,
    #[serde(default)]
    pub authenticated: bool,
    #[serde(default)]
    pub tls_encrypted: bool,
}

/// Structured system architecture input for deterministic STRIDE/ATLAS threat modeling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemArchitectureInput {
    pub system_name: String,
    pub components: Vec<ArchitectureComponent>,
    #[serde(default)]
    pub flows: Vec<DataFlow>,
}

/// STRIDE threat taxonomy categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrideCategory {
    Spoofing,
    Tampering,
    Repudiation,
    InformationDisclosure,
    DenialOfService,
    ElevationOfPrivilege,
}

impl StrideCategory {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Spoofing => "S",
            Self::Tampering => "T",
            Self::Repudiation => "R",
            Self::InformationDisclosure => "I",
            Self::DenialOfService => "D",
            Self::ElevationOfPrivilege => "E",
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Spoofing => "Spoofing",
            Self::Tampering => "Tampering",
            Self::Repudiation => "Repudiation",
            Self::InformationDisclosure => "Information Disclosure",
            Self::DenialOfService => "Denial of Service",
            Self::ElevationOfPrivilege => "Elevation of Privilege",
        }
    }
}

/// Deterministic severity classification for generated threat-model checklist items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl ThreatSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// A deterministic STRIDE threat item tied to a component or boundary-crossing flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrideThreatItem {
    pub id: String,
    pub category: StrideCategory,
    pub severity: ThreatSeverity,
    pub target_id: String,
    pub title: String,
    pub rationale: String,
    pub mitigation: String,
    pub crosses_trust_boundary: bool,
}

/// A deterministic MITRE ATLAS AI/LLM threat item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtlasThreatItem {
    pub id: String,
    pub technique_id: String,
    pub technique_name: String,
    pub severity: ThreatSeverity,
    pub component_id: String,
    pub title: String,
    pub rationale: String,
    pub mitigation: String,
}

/// Complete deterministic output of the `W14` STRIDE/ATLAS threat-model generator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatModelReport {
    pub workflow_id: String,
    pub system_name: String,
    pub has_ai_components: bool,
    pub mermaid_dfd: String,
    pub text_dfd: String,
    pub stride_checklist: Vec<StrideThreatItem>,
    pub atlas_checklist: Vec<AtlasThreatItem>,
    pub summary_markdown: String,
}

/// Validation errors returned when architecture inputs violate structural bounds.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StrideError {
    #[error("system_name must not be empty")]
    EmptySystemName,
    #[error("architecture must include at least one component")]
    EmptyComponents,
    #[error("architecture has {count} components, exceeding limit of {max}")]
    TooManyComponents { count: usize, max: usize },
    #[error("architecture has {count} flows, exceeding limit of {max}")]
    TooManyFlows { count: usize, max: usize },
    #[error("component id '{0}' is invalid or empty")]
    InvalidComponentId(String),
    #[error("duplicate component id '{0}'")]
    DuplicateComponentId(String),
    #[error("duplicate flow id '{0}'")]
    DuplicateFlowId(String),
    #[error("flow '{flow_id}' references unknown component '{component_id}'")]
    UnknownComponentRef {
        flow_id: String,
        component_id: String,
    },
}

/// Construct the canonical `W14` zero-token deterministic workflow specification.
#[must_use]
pub fn w14_workflow_spec() -> WorkflowSpec {
    let params = |entries: &[(&str, &str)]| -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    };

    WorkflowSpec {
        api_version: "penta/workflow/v1".to_string(),
        id: W14_WORKFLOW_SLUG.to_string(),
        name: "W14 · Threat Model (STRIDE/ATLAS) & Vuln/Bounty Triage".to_string(),
        suite: SuiteId::AppsecSupplyChain,
        mode: WorkflowMode::Deterministic,
        standards: vec![
            "STRIDE".to_string(),
            "MITRE ATLAS".to_string(),
            "CISA KEV".to_string(),
            "FIRST EPSS".to_string(),
            "OASIS SARIF 2.1.0".to_string(),
            "OWASP CWE-1236".to_string(),
        ],
        summary: "Zero-token deterministic HackerOne/Bugcrowd/SARIF triage with KEV/EPSS/SLA scoring and STRIDE/MITRE ATLAS DFD threat-model generation.".to_string(),
        safety: WorkflowSafety {
            noise_profile: "quiet".to_string(),
            max_risk: ActionRisk::Passive,
            passive_only_lock: true,
            token_budget: 0,
            wall_clock_timeout_sec: 900,
        },
        cleanup_hook: "revoke_leases_and_prune_temp".to_string(),
        nodes: vec![
            WorkflowNodeSpec {
                id: "stage0_policy_lock".to_string(),
                kind: WorkflowNodeKind::PolicyLock,
                title: "Stage 0 · Passive-Locked Scope & Intake Bounds Check".to_string(),
                risk: ActionRisk::Passive,
                skills: Vec::new(),
                next: vec![
                    "stage1_bounty_sarif_intake".to_string(),
                    "stage1_stride_atlas_model".to_string(),
                ],
                params: params(&[("workflow_code", W14_WORKFLOW_ID), ("zero_token", "true")]),
            },
            WorkflowNodeSpec {
                id: "stage1_bounty_sarif_intake".to_string(),
                kind: WorkflowNodeKind::WhiteBoxCorrelate,
                title: "Stage 1 · Bounded HackerOne / Bugcrowd / SARIF Intake & KEV/EPSS/SLA Scoring".to_string(),
                risk: ActionRisk::Passive,
                skills: Vec::new(),
                next: vec!["stage2_export_triage_threat_pack".to_string()],
                params: params(&[("engine", "domain::triage")]),
            },
            WorkflowNodeSpec {
                id: "stage1_stride_atlas_model".to_string(),
                kind: WorkflowNodeKind::WhiteBoxCorrelate,
                title: "Stage 1 · Deterministic STRIDE & MITRE ATLAS DFD + Checklist".to_string(),
                risk: ActionRisk::Passive,
                skills: Vec::new(),
                next: vec!["stage2_export_triage_threat_pack".to_string()],
                params: params(&[("engine", "workflow::stride")]),
            },
            WorkflowNodeSpec {
                id: "stage2_export_triage_threat_pack".to_string(),
                kind: WorkflowNodeKind::ExportReport,
                title: "Stage 2 · Export Sanitized CSV/Markdown Queue & Threat-Model Pack".to_string(),
                risk: ActionRisk::Passive,
                skills: Vec::new(),
                next: Vec::new(),
                params: params(&[("workflow_code", W14_WORKFLOW_ID)]),
            },
        ],
    }
}

/// Convert an untrusted identifier into a safe, deterministic Mermaid node identifier.
#[must_use]
pub fn sanitize_mermaid_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    for ch in raw.chars().take(64) {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        return "n_node".to_string();
    }
    let lower = out.to_ascii_lowercase();
    let starts_with_digit = out.as_bytes().first().is_some_and(u8::is_ascii_digit);
    let is_reserved = matches!(
        lower.as_str(),
        "end"
            | "subgraph"
            | "graph"
            | "flowchart"
            | "click"
            | "class"
            | "classdef"
            | "style"
            | "linkstyle"
            | "direction"
    );
    if starts_with_digit || is_reserved {
        format!("n_{out}")
    } else {
        out
    }
}

/// Strictly sanitize an untrusted label for Mermaid diagram syntax and HTML/XSS safety.
///
/// Neutralizes HTML tags (`<script>`), quotes (`"`, `'`, `` ` ``), Mermaid brackets/pipes
/// (`[`, `]`, `{`, `}`, `(`, `)`, `|`, `;`), directives (`%%`, `-->`, `click`, `javascript:`),
/// and newlines/control characters.
#[must_use]
pub fn sanitize_mermaid_label(raw: &str) -> String {
    escape_html(&label_text(raw))
}

/// [`sanitize_mermaid_label`] before HTML escaping: the words a checklist item holds. The
/// diagrams and the Markdown report escape them where they are written.
fn label_text(raw: &str) -> String {
    let mut stripped = String::with_capacity(raw.len().min(MAX_MERMAID_LABEL_CHARS));
    for ch in raw.trim().chars() {
        if stripped.chars().count() >= MAX_MERMAID_LABEL_CHARS {
            break;
        }
        if ch == '\r' || ch == '\n' || ch == '\t' {
            stripped.push(' ');
            continue;
        }
        if ch.is_control() {
            continue;
        }
        match ch {
            '[' | ']' | '{' | '}' | '(' | ')' | '|' | ';' | '`' | '#' | '\\' => {
                stripped.push(' ');
            }
            _ => stripped.push(ch),
        }
    }

    let collapsed = collapse_spaces(&stripped)
        .replace("%%", " ")
        .replace("-->", " to ")
        .replace("-.->", " to ")
        .replace("==>", " to ");

    let neutral_directives = neutralize_case_insensitive(&collapsed, "javascript:", "blocked:");
    let neutral_directives = neutralize_case_insensitive(&neutral_directives, "click ", "action ");
    let neutral_directives = neutralize_case_insensitive(&neutral_directives, "href ", "ref ");

    collapse_spaces(&neutral_directives)
}

fn collapse_spaces(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out.trim().to_string()
}

fn neutralize_case_insensitive(input: &str, needle_lower: &str, replacement: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(needle_lower) {
        let abs = cursor + rel;
        out.push_str(&input[cursor..abs]);
        out.push_str(replacement);
        cursor = abs + needle_lower.len();
    }
    out.push_str(&input[cursor..]);
    out
}

/// Deterministically generate a zero-token STRIDE & MITRE ATLAS threat model, Mermaid DFD,
/// text DFD, and summary Markdown report from a structured system architecture.
pub fn generate_stride_atlas_threat_model(
    input: &SystemArchitectureInput,
) -> Result<ThreatModelReport, StrideError> {
    if input.system_name.trim().is_empty() {
        return Err(StrideError::EmptySystemName);
    }
    if input.components.is_empty() {
        return Err(StrideError::EmptyComponents);
    }
    if input.components.len() > MAX_ARCHITECTURE_COMPONENTS {
        return Err(StrideError::TooManyComponents {
            count: input.components.len(),
            max: MAX_ARCHITECTURE_COMPONENTS,
        });
    }
    if input.flows.len() > MAX_ARCHITECTURE_FLOWS {
        return Err(StrideError::TooManyFlows {
            count: input.flows.len(),
            max: MAX_ARCHITECTURE_FLOWS,
        });
    }

    let mut comp_by_id: BTreeMap<&str, &ArchitectureComponent> = BTreeMap::new();
    for comp in &input.components {
        if comp.id.trim().is_empty() {
            return Err(StrideError::InvalidComponentId(comp.id.clone()));
        }
        if comp_by_id.insert(comp.id.as_str(), comp).is_some() {
            return Err(StrideError::DuplicateComponentId(comp.id.clone()));
        }
    }

    let mut seen_flows = BTreeSet::new();
    for flow in &input.flows {
        if !seen_flows.insert(flow.id.as_str()) {
            return Err(StrideError::DuplicateFlowId(flow.id.clone()));
        }
        if !comp_by_id.contains_key(flow.from.as_str()) {
            return Err(StrideError::UnknownComponentRef {
                flow_id: flow.id.clone(),
                component_id: flow.from.clone(),
            });
        }
        if !comp_by_id.contains_key(flow.to.as_str()) {
            return Err(StrideError::UnknownComponentRef {
                flow_id: flow.id.clone(),
                component_id: flow.to.clone(),
            });
        }
    }

    let has_ai_components = input.components.iter().any(|c| c.kind.is_ai_component());
    let mermaid_dfd = render_mermaid_dfd(input, &comp_by_id);
    let text_dfd = render_text_dfd(input, &comp_by_id);
    let stride_checklist = build_stride_checklist(input, &comp_by_id);
    let atlas_checklist = if has_ai_components {
        build_atlas_checklist(input, &comp_by_id)
    } else {
        Vec::new()
    };

    let safe_system_name = sanitize_mermaid_label(&input.system_name);
    let summary_markdown = render_summary_markdown(
        &safe_system_name,
        has_ai_components,
        &mermaid_dfd,
        &stride_checklist,
        &atlas_checklist,
    );

    Ok(ThreatModelReport {
        workflow_id: W14_WORKFLOW_ID.to_string(),
        system_name: safe_system_name,
        has_ai_components,
        mermaid_dfd,
        text_dfd,
        stride_checklist,
        atlas_checklist,
        summary_markdown,
    })
}

fn render_mermaid_dfd(
    input: &SystemArchitectureInput,
    comp_by_id: &BTreeMap<&str, &ArchitectureComponent>,
) -> String {
    let mut out = String::from("flowchart LR\n");

    let mut zones: BTreeMap<String, Vec<&ArchitectureComponent>> = BTreeMap::new();
    for comp in comp_by_id.values() {
        let zone_key = if comp.trust_zone.trim().is_empty() {
            "internal".to_string()
        } else {
            comp.trust_zone.trim().to_string()
        };
        zones.entry(zone_key).or_default().push(*comp);
    }

    let mut node_id_map: BTreeMap<&str, String> = BTreeMap::new();
    let mut used_node_ids: BTreeSet<String> = BTreeSet::new();
    for (idx, (zone, comps)) in zones.iter().enumerate() {
        let sg_id = format!("zone_{idx}_{}", sanitize_mermaid_id(zone));
        let zone_label = sanitize_mermaid_label(zone);
        out.push_str(&format!(
            "  subgraph {sg_id}[\"Trust Zone: {zone_label}\"]\n"
        ));
        for comp in comps {
            let base = sanitize_mermaid_id(&comp.id);
            let mut unique_id = base.clone();
            let mut suffix = 1usize;
            while !used_node_ids.insert(unique_id.clone()) {
                unique_id = format!("{base}_{suffix}");
                suffix += 1;
            }
            node_id_map.insert(comp.id.as_str(), unique_id.clone());
            let label = sanitize_mermaid_label(&comp.name);
            out.push_str(&format!(
                "    {unique_id}[\"{label} :: {}\"]\n",
                comp.kind.as_str()
            ));
        }
        out.push_str("  end\n");
    }

    let mut sorted_flows: Vec<&DataFlow> = input.flows.iter().collect();
    sorted_flows.sort_by(|a, b| a.id.cmp(&b.id));
    for flow in sorted_flows {
        let Some(from_id) = node_id_map.get(flow.from.as_str()) else {
            continue;
        };
        let Some(to_id) = node_id_map.get(flow.to.as_str()) else {
            continue;
        };
        let crosses = flow_crosses_boundary(flow, comp_by_id);
        let mut tags = Vec::new();
        if crosses {
            tags.push("TRUST-BOUNDARY");
        }
        if !flow.tls_encrypted {
            tags.push("NO-TLS");
        }
        if !flow.authenticated {
            tags.push("UNAUTH");
        }
        let clean_label = sanitize_mermaid_label(&flow.label);
        let edge_label = if tags.is_empty() {
            clean_label
        } else {
            format!("{clean_label} - {}", tags.join(" "))
        };
        if crosses {
            out.push_str(&format!("  {from_id} -. \"{edge_label}\" .-> {to_id}\n"));
        } else {
            out.push_str(&format!("  {from_id} -- \"{edge_label}\" --> {to_id}\n"));
        }
    }

    out
}

fn render_text_dfd(
    input: &SystemArchitectureInput,
    comp_by_id: &BTreeMap<&str, &ArchitectureComponent>,
) -> String {
    let mut out = format!("DFD: {}\n", sanitize_mermaid_label(&input.system_name));
    out.push_str("Components:\n");
    for comp in comp_by_id.values() {
        out.push_str(&format!(
            "  - [{}] {} (kind={}, zone={}, pii={}, secrets={})\n",
            sanitize_mermaid_id(&comp.id),
            sanitize_mermaid_label(&comp.name),
            comp.kind.as_str(),
            sanitize_mermaid_label(&comp.trust_zone),
            comp.handles_pii,
            comp.handles_secrets
        ));
    }
    out.push_str("Flows:\n");
    let mut sorted_flows: Vec<&DataFlow> = input.flows.iter().collect();
    sorted_flows.sort_by(|a, b| a.id.cmp(&b.id));
    for flow in sorted_flows {
        let crosses = flow_crosses_boundary(flow, comp_by_id);
        out.push_str(&format!(
            "  - [{}] {} -> {} : {} (boundary={}, auth={}, tls={})\n",
            sanitize_mermaid_id(&flow.id),
            sanitize_mermaid_id(&flow.from),
            sanitize_mermaid_id(&flow.to),
            sanitize_mermaid_label(&flow.label),
            crosses,
            flow.authenticated,
            flow.tls_encrypted
        ));
    }
    out
}

fn flow_crosses_boundary(
    flow: &DataFlow,
    comp_by_id: &BTreeMap<&str, &ArchitectureComponent>,
) -> bool {
    if flow.crosses_trust_boundary {
        return true;
    }
    match (
        comp_by_id.get(flow.from.as_str()),
        comp_by_id.get(flow.to.as_str()),
    ) {
        (Some(a), Some(b)) => !a.trust_zone.eq_ignore_ascii_case(&b.trust_zone),
        _ => false,
    }
}

struct DraftStride {
    category: StrideCategory,
    severity: ThreatSeverity,
    target_id: String,
    title: String,
    rationale: String,
    mitigation: String,
    crosses_trust_boundary: bool,
}

fn build_stride_checklist(
    input: &SystemArchitectureInput,
    comp_by_id: &BTreeMap<&str, &ArchitectureComponent>,
) -> Vec<StrideThreatItem> {
    let mut drafts: Vec<DraftStride> = Vec::new();
    let mut seen_keys: BTreeSet<(StrideCategory, String, String)> = BTreeSet::new();

    let mut push_unique = |item: DraftStride| {
        let key = (item.category, item.target_id.clone(), item.title.clone());
        if seen_keys.insert(key) {
            drafts.push(item);
        }
    };

    // 1. Trust-boundary & flow-level STRIDE checks
    let mut sorted_flows: Vec<&DataFlow> = input.flows.iter().collect();
    sorted_flows.sort_by(|a, b| a.id.cmp(&b.id));

    for flow in sorted_flows {
        let Some(src) = comp_by_id.get(flow.from.as_str()) else {
            continue;
        };
        let Some(dst) = comp_by_id.get(flow.to.as_str()) else {
            continue;
        };
        let crosses = flow_crosses_boundary(flow, comp_by_id);
        let flow_name = label_text(&flow.label);
        let src_name = label_text(&src.name);
        let dst_name = label_text(&dst.name);

        if crosses || !flow.authenticated {
            let sev =
                if !flow.authenticated && (crosses || src.kind == ComponentKind::ExternalClient) {
                    ThreatSeverity::Critical
                } else {
                    ThreatSeverity::High
                };
            push_unique(DraftStride {
                category: StrideCategory::Spoofing,
                severity: sev,
                target_id: flow.id.clone(),
                title: format!("Caller identity spoofing on flow '{flow_name}'"),
                rationale: format!(
                    "Flow from {src_name} to {dst_name} crosses a trust boundary or lacks authentication (auth={}).",
                    flow.authenticated
                ),
                mitigation: "Enforce strong caller authentication (mTLS, signed JWT/OAuth2 with audience/issuer binding) and reject unverified identity headers.".to_string(),
                crosses_trust_boundary: crosses,
            });
        }

        if crosses || !flow.tls_encrypted {
            let sev = if !flow.tls_encrypted {
                ThreatSeverity::Critical
            } else {
                ThreatSeverity::High
            };
            push_unique(DraftStride {
                category: StrideCategory::Tampering,
                severity: sev,
                target_id: flow.id.clone(),
                title: format!("In-transit or payload tampering on flow '{flow_name}'"),
                rationale: format!(
                    "Data traversing {src_name} -> {dst_name} (tls={}) may be intercepted or modified across boundary.",
                    flow.tls_encrypted
                ),
                mitigation: "Mandate TLS 1.3 with strict certificate verification, request integrity signatures/HMACs, and strict server-side schema validation.".to_string(),
                crosses_trust_boundary: crosses,
            });
        }

        if crosses {
            push_unique(DraftStride {
                category: StrideCategory::Repudiation,
                severity: ThreatSeverity::Medium,
                target_id: flow.id.clone(),
                title: format!("Insufficient audit trail across boundary flow '{flow_name}'"),
                rationale: format!(
                    "Trust-boundary action from {src_name} to {dst_name} requires tamper-evident attribution."
                ),
                mitigation: "Record immutable structured audit logs (actor, correlation ID, timestamp, action outcome) into an append-only ledger.".to_string(),
                crosses_trust_boundary: true,
            });
        }

        let sensitive_endpoint = src.handles_pii
            || dst.handles_pii
            || src.handles_secrets
            || dst.handles_secrets
            || matches!(
                dst.kind,
                ComponentKind::Database | ComponentKind::SecretStore | ComponentKind::AuthService
            );
        if crosses || !flow.tls_encrypted || sensitive_endpoint {
            let sev = if !flow.tls_encrypted && sensitive_endpoint {
                ThreatSeverity::Critical
            } else if sensitive_endpoint {
                ThreatSeverity::High
            } else {
                ThreatSeverity::Medium
            };
            push_unique(DraftStride {
                category: StrideCategory::InformationDisclosure,
                severity: sev,
                target_id: flow.id.clone(),
                title: format!("Sensitive data disclosure on flow '{flow_name}'"),
                rationale: format!(
                    "Flow {src_name} -> {dst_name} touches sensitive data or crosses a trust boundary (tls={}, sensitive={sensitive_endpoint}).",
                    flow.tls_encrypted
                ),
                mitigation: "Encrypt payloads in transit (TLS 1.3), enforce field-level projection, scrub secrets/PII from logs and error responses.".to_string(),
                crosses_trust_boundary: crosses,
            });
        }

        if crosses
            && (src.kind == ComponentKind::ExternalClient
                || matches!(
                    dst.kind,
                    ComponentKind::WebApi
                        | ComponentKind::AuthService
                        | ComponentKind::MessageQueue
                        | ComponentKind::LlmAgent
                        | ComponentKind::ModelEndpoint
                ))
        {
            push_unique(DraftStride {
                category: StrideCategory::DenialOfService,
                severity: ThreatSeverity::High,
                target_id: flow.id.clone(),
                title: format!("Resource exhaustion via boundary flow '{flow_name}'"),
                rationale: format!(
                    "{dst_name} receives trust-boundary traffic from {src_name} exposed to flooding or expensive payload amplification."
                ),
                mitigation: "Enforce per-identity rate limits, payload/token caps, bounded queues, timeouts, and backpressure.".to_string(),
                crosses_trust_boundary: true,
            });
        }

        if crosses
            && matches!(
                dst.kind,
                ComponentKind::WebApi
                    | ComponentKind::AuthService
                    | ComponentKind::Database
                    | ComponentKind::SecretStore
                    | ComponentKind::LlmAgent
            )
        {
            let sev = if matches!(
                dst.kind,
                ComponentKind::AuthService | ComponentKind::SecretStore | ComponentKind::LlmAgent
            ) || !flow.authenticated
            {
                ThreatSeverity::Critical
            } else {
                ThreatSeverity::High
            };
            push_unique(DraftStride {
                category: StrideCategory::ElevationOfPrivilege,
                severity: sev,
                target_id: flow.id.clone(),
                title: format!("Authorization bypass / confused deputy on flow '{flow_name}'"),
                rationale: format!(
                    "Boundary calls into {dst_name} ({}) can escalate privileges if authorization is enforced only upstream.",
                    dst.kind.as_str()
                ),
                mitigation: "Enforce least-privilege RBAC/ABAC on every handler, scope credentials per tenant/operation, and verify object ownership (BOLA/IDOR checks).".to_string(),
                crosses_trust_boundary: true,
            });
        }
    }

    // 2. Component-level STRIDE baseline checks
    for comp in comp_by_id.values() {
        let name = label_text(&comp.name);
        match comp.kind {
            ComponentKind::AuthService => {
                push_unique(DraftStride {
                    category: StrideCategory::Spoofing,
                    severity: ThreatSeverity::Critical,
                    target_id: comp.id.clone(),
                    title: format!("Token/session forgery in AuthService '{name}'"),
                    rationale: "Authentication services are primary targets for JWT alg-confusion, replay, and credential stuffing.".to_string(),
                    mitigation: "Pin signature algorithms, enforce short-lived tokens with rotation, MFA/WebAuthn, and brute-force throttling.".to_string(),
                    crosses_trust_boundary: false,
                });
                push_unique(DraftStride {
                    category: StrideCategory::ElevationOfPrivilege,
                    severity: ThreatSeverity::Critical,
                    target_id: comp.id.clone(),
                    title: format!("Role/claim escalation in AuthService '{name}'"),
                    rationale: "Flawed claim issuance or tenant scoping grants cross-account administrative access.".to_string(),
                    mitigation: "Separate admin/user scopes, bind tokens to tenant/audience, and verify policy changes with dual control.".to_string(),
                    crosses_trust_boundary: false,
                });
            }
            ComponentKind::Database => {
                push_unique(DraftStride {
                    category: StrideCategory::Tampering,
                    severity: ThreatSeverity::High,
                    target_id: comp.id.clone(),
                    title: format!("Query injection / unauthorized write in Database '{name}'"),
                    rationale: "Unsanitized inputs reaching data stores risk SQL/NoSQL injection and unauthorized record modification.".to_string(),
                    mitigation: "Use parameterized queries exclusively, least-privilege DB roles, and row-level security.".to_string(),
                    crosses_trust_boundary: false,
                });
                push_unique(DraftStride {
                    category: StrideCategory::InformationDisclosure,
                    severity: if comp.handles_pii || comp.handles_secrets {
                        ThreatSeverity::Critical
                    } else {
                        ThreatSeverity::High
                    },
                    target_id: comp.id.clone(),
                    title: format!("Data at-rest or over-query exposure in Database '{name}'"),
                    rationale: "Broad read credentials or unencrypted snapshots expose stored records.".to_string(),
                    mitigation: "Encrypt storage and backups with KMS-managed keys, minimize query projections, and audit bulk reads.".to_string(),
                    crosses_trust_boundary: false,
                });
            }
            ComponentKind::SecretStore => {
                push_unique(DraftStride {
                    category: StrideCategory::InformationDisclosure,
                    severity: ThreatSeverity::Critical,
                    target_id: comp.id.clone(),
                    title: format!("Credential exfiltration from SecretStore '{name}'"),
                    rationale: "Over-broad read policies or secret echo in logs compromise downstream services.".to_string(),
                    mitigation: "Issue short-lived dynamic leases, inject secrets at proxy boundaries, and enable honeytoken alerts.".to_string(),
                    crosses_trust_boundary: false,
                });
                push_unique(DraftStride {
                    category: StrideCategory::Repudiation,
                    severity: ThreatSeverity::High,
                    target_id: comp.id.clone(),
                    title: format!("Unaudited secret access in SecretStore '{name}'"),
                    rationale: "Secret retrievals without cryptographic audit logs impede incident forensics.".to_string(),
                    mitigation: "Log every lease issuance, rotation, and revocation to a tamper-evident audit chain.".to_string(),
                    crosses_trust_boundary: false,
                });
            }
            ComponentKind::WebApi => {
                push_unique(DraftStride {
                    category: StrideCategory::DenialOfService,
                    severity: ThreatSeverity::Medium,
                    target_id: comp.id.clone(),
                    title: format!("Request flooding or parser DoS on WebApi '{name}'"),
                    rationale: "Public or internal APIs without strict body/depth/rate caps are vulnerable to availability degradation.".to_string(),
                    mitigation: "Apply strict request body limits, JSON nesting caps, timeouts, and per-client rate limiting.".to_string(),
                    crosses_trust_boundary: false,
                });
            }
            ComponentKind::MessageQueue => {
                push_unique(DraftStride {
                    category: StrideCategory::Tampering,
                    severity: ThreatSeverity::High,
                    target_id: comp.id.clone(),
                    title: format!("Unsigned or poisoned messages in MessageQueue '{name}'"),
                    rationale: "Consumers trusting unauthenticated queue payloads face deserialization and workflow tampering.".to_string(),
                    mitigation: "Authenticate publishers/consumers, sign or schema-validate messages, and isolate poison messages into dead-letter queues.".to_string(),
                    crosses_trust_boundary: false,
                });
            }
            ComponentKind::ExternalClient => {
                push_unique(DraftStride {
                    category: StrideCategory::Spoofing,
                    severity: ThreatSeverity::Medium,
                    target_id: comp.id.clone(),
                    title: format!("Untrusted client origin from ExternalClient '{name}'"),
                    rationale: "Client-side state, cookies, and headers are fully attacker-controlled.".to_string(),
                    mitigation: "Never trust client-supplied identity or pricing/role flags; validate all state transitions server-side.".to_string(),
                    crosses_trust_boundary: false,
                });
            }
            ComponentKind::LlmAgent => {
                push_unique(DraftStride {
                    category: StrideCategory::ElevationOfPrivilege,
                    severity: ThreatSeverity::Critical,
                    target_id: comp.id.clone(),
                    title: format!("Excessive agency / tool privilege abuse in LlmAgent '{name}'"),
                    rationale: "An agent holding broad tool credentials can be hijacked via indirect prompt injection into privileged actions.".to_string(),
                    mitigation: "Enforce explicit tool allowlists, parameter schema checks, Vault proxy isolation, and human approval for high-risk actions.".to_string(),
                    crosses_trust_boundary: false,
                });
            }
            ComponentKind::ModelEndpoint => {
                push_unique(DraftStride {
                    category: StrideCategory::DenialOfService,
                    severity: ThreatSeverity::High,
                    target_id: comp.id.clone(),
                    title: format!("Inference compute / token exhaustion on ModelEndpoint '{name}'"),
                    rationale: "Adversarial long-context or recursive prompts can exhaust GPU/token quotas.".to_string(),
                    mitigation: "Enforce hard max-token/context caps, per-tenant spend budgets, and request concurrency limits.".to_string(),
                    crosses_trust_boundary: false,
                });
            }
        }
    }

    // Assign deterministic sequential IDs per STRIDE category after deterministic sort.
    drafts.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.target_id.cmp(&b.target_id))
            .then_with(|| a.title.cmp(&b.title))
    });

    let mut counters: BTreeMap<StrideCategory, usize> = BTreeMap::new();
    drafts
        .into_iter()
        .map(|d| {
            let count = counters.entry(d.category).or_insert(0);
            *count += 1;
            let id = format!("STRIDE-{}-{:03}", d.category.code(), *count);
            StrideThreatItem {
                id,
                category: d.category,
                severity: d.severity,
                target_id: d.target_id,
                title: d.title,
                rationale: d.rationale,
                mitigation: d.mitigation,
                crosses_trust_boundary: d.crosses_trust_boundary,
            }
        })
        .collect()
}

fn build_atlas_checklist(
    input: &SystemArchitectureInput,
    comp_by_id: &BTreeMap<&str, &ArchitectureComponent>,
) -> Vec<AtlasThreatItem> {
    let mut items = Vec::new();
    let mut seq = 0usize;
    let mut next_id = || -> String {
        seq += 1;
        format!("ATLAS-{seq:03}")
    };

    for comp in comp_by_id.values() {
        if !comp.kind.is_ai_component() {
            continue;
        }
        let name = label_text(&comp.name);

        let receives_boundary_flow = input.flows.iter().any(|f| {
            f.to == comp.id
                && (flow_crosses_boundary(f, comp_by_id)
                    || comp_by_id
                        .get(f.from.as_str())
                        .is_some_and(|s| s.kind == ComponentKind::ExternalClient))
        });

        let connected_to_sensitive = input.flows.iter().any(|f| {
            (f.from == comp.id || f.to == comp.id)
                && comp_by_id
                    .get(if f.from == comp.id {
                        f.to.as_str()
                    } else {
                        f.from.as_str()
                    })
                    .is_some_and(|peer| {
                        peer.handles_pii
                            || peer.handles_secrets
                            || matches!(
                                peer.kind,
                                ComponentKind::Database | ComponentKind::SecretStore
                            )
                    })
        });

        let connected_to_tools = input.flows.iter().any(|f| {
            f.from == comp.id
                && comp_by_id.get(f.to.as_str()).is_some_and(|peer| {
                    matches!(
                        peer.kind,
                        ComponentKind::WebApi
                            | ComponentKind::Database
                            | ComponentKind::SecretStore
                            | ComponentKind::MessageQueue
                    )
                })
        });

        // AML.T0051 — LLM Prompt Injection
        items.push(AtlasThreatItem {
            id: next_id(),
            technique_id: "AML.T0051".to_string(),
            technique_name: "LLM Prompt Injection".to_string(),
            severity: if receives_boundary_flow {
                ThreatSeverity::Critical
            } else {
                ThreatSeverity::High
            },
            component_id: comp.id.clone(),
            title: format!("Direct & indirect prompt injection against '{name}'"),
            rationale: format!(
                "{} '{}' ingests untrusted text or retrieved data that can override system instructions.",
                comp.kind.as_str(),
                name
            ),
            mitigation: "Isolate untrusted data inside cryptographic nonce delimiters, enforce strict output schemas, and never execute unvalidated instructions from retrieved content.".to_string(),
        });

        // AML.T0043 — Craft Adversarial Data
        items.push(AtlasThreatItem {
            id: next_id(),
            technique_id: "AML.T0043".to_string(),
            technique_name: "Craft Adversarial Data".to_string(),
            severity: ThreatSeverity::High,
            component_id: comp.id.clone(),
            title: format!("Adversarial inputs / retrieval poisoning targeting '{name}'"),
            rationale: format!(
                "Crafted inputs or poisoned RAG/context corpora can manipulate decisions or evade classifiers in '{name}'."
            ),
            mitigation: "Validate provenance of ingested corpora, enforce input length/encoding bounds, and test continuously against adversarial red-team suites.".to_string(),
        });

        // AML.T0048 / AML.T0024 — Model & Data Exfiltration
        items.push(AtlasThreatItem {
            id: next_id(),
            technique_id: "AML.T0048 / AML.T0024".to_string(),
            technique_name: "Model & Sensitive Data Exfiltration".to_string(),
            severity: if connected_to_sensitive || comp.handles_pii || comp.handles_secrets {
                ThreatSeverity::Critical
            } else {
                ThreatSeverity::High
            },
            component_id: comp.id.clone(),
            title: format!("System prompt, model, or secret/PII exfiltration via '{name}'"),
            rationale: format!(
                "Adversaries can coerce '{name}' into leaking system prompts, credentials, or sensitive context over responses or outbound calls."
            ),
            mitigation: "Keep raw secrets out of LLM context via a vault proxy, enforce outbound egress allowlists with OAST canary monitoring, and scrub PII/secrets on egress.".to_string(),
        });

        // Tool Hijacking & Excessive Agency (LlmAgent)
        if comp.kind == ComponentKind::LlmAgent {
            items.push(AtlasThreatItem {
                id: next_id(),
                technique_id: "AML.T0051.001 / OWASP-LLM06".to_string(),
                technique_name: "Tool Hijacking & Excessive Agency".to_string(),
                severity: if connected_to_tools || connected_to_sensitive {
                    ThreatSeverity::Critical
                } else {
                    ThreatSeverity::High
                },
                component_id: comp.id.clone(),
                title: format!("Tool hijacking & excessive agency in LlmAgent '{name}'"),
                rationale: format!(
                    "Prompt-injected tool calls from '{name}' can trigger unauthorized mutations, SSRF, or data deletion on downstream services."
                ),
                mitigation: "Restrict tool registry to least-privilege read/write scopes, validate tool arguments at a fail-closed policy engine, and require human approval gates for destructive actions.".to_string(),
            });
        }
    }

    items
}

/// A title as one cell of the report's Markdown table, HTML-escaped here and only here.
fn markdown_cell(words: &str) -> String {
    let escaped = escape_html(words);
    let mut out = String::with_capacity(escaped.len());
    for ch in escaped.chars() {
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            '|' => out.push_str("\\|"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn render_summary_markdown(
    safe_system_name: &str,
    has_ai_components: bool,
    mermaid_dfd: &str,
    stride: &[StrideThreatItem],
    atlas: &[AtlasThreatItem],
) -> String {
    let mut out = format!(
        "# {W14_WORKFLOW_ID} Threat Model: {safe_system_name}\n\n- **AI/LLM Surfaces Detected:** {}\n- **STRIDE Checks:** {}\n- **MITRE ATLAS Checks:** {}\n\n## Data Flow Diagram (Mermaid)\n\n```mermaid\n{mermaid_dfd}```\n\n## STRIDE Checklist\n\n| ID | Category | Severity | Target | Boundary | Title |\n| :--- | :--- | :--- | :--- | :---: | :--- |\n",
        if has_ai_components { "yes" } else { "no" },
        stride.len(),
        atlas.len(),
    );
    for item in stride {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            item.id,
            item.category.display_name(),
            item.severity.as_str(),
            sanitize_mermaid_label(&item.target_id),
            if item.crosses_trust_boundary {
                "yes"
            } else {
                "no"
            },
            markdown_cell(&item.title),
        ));
    }

    if !atlas.is_empty() {
        out.push_str(
            "\n## MITRE ATLAS Checklist\n\n| ID | Technique | Severity | Component | Title |\n| :--- | :--- | :--- | :--- | :--- |\n",
        );
        for item in atlas {
            out.push_str(&format!(
                "| {} | {} ({}) | {} | {} | {} |\n",
                item.id,
                item.technique_id,
                item.technique_name,
                item.severity.as_str(),
                sanitize_mermaid_label(&item.component_id),
                markdown_cell(&item.title),
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ai_architecture() -> SystemArchitectureInput {
        SystemArchitectureInput {
            system_name: "Penta AI Workbench".to_string(),
            components: vec![
                ArchitectureComponent {
                    id: "browser".to_string(),
                    name: "External User Browser".to_string(),
                    kind: ComponentKind::ExternalClient,
                    trust_zone: "internet".to_string(),
                    handles_pii: false,
                    handles_secrets: false,
                },
                ArchitectureComponent {
                    id: "api".to_string(),
                    name: "Public Web API".to_string(),
                    kind: ComponentKind::WebApi,
                    trust_zone: "dmz".to_string(),
                    handles_pii: true,
                    handles_secrets: false,
                },
                ArchitectureComponent {
                    id: "auth".to_string(),
                    name: "OIDC Auth Service".to_string(),
                    kind: ComponentKind::AuthService,
                    trust_zone: "internal".to_string(),
                    handles_pii: true,
                    handles_secrets: true,
                },
                ArchitectureComponent {
                    id: "agent".to_string(),
                    name: "Security Triage Agent".to_string(),
                    kind: ComponentKind::LlmAgent,
                    trust_zone: "ai-runtime".to_string(),
                    handles_pii: true,
                    handles_secrets: false,
                },
                ArchitectureComponent {
                    id: "llm".to_string(),
                    name: "Inference Model Endpoint".to_string(),
                    kind: ComponentKind::ModelEndpoint,
                    trust_zone: "ai-runtime".to_string(),
                    handles_pii: false,
                    handles_secrets: false,
                },
                ArchitectureComponent {
                    id: "db".to_string(),
                    name: "Findings Postgres DB".to_string(),
                    kind: ComponentKind::Database,
                    trust_zone: "data".to_string(),
                    handles_pii: true,
                    handles_secrets: false,
                },
                ArchitectureComponent {
                    id: "vault".to_string(),
                    name: "KMS Secret Store".to_string(),
                    kind: ComponentKind::SecretStore,
                    trust_zone: "vault".to_string(),
                    handles_pii: false,
                    handles_secrets: true,
                },
                ArchitectureComponent {
                    id: "mq".to_string(),
                    name: "Async Job Queue".to_string(),
                    kind: ComponentKind::MessageQueue,
                    trust_zone: "internal".to_string(),
                    handles_pii: false,
                    handles_secrets: false,
                },
            ],
            flows: vec![
                DataFlow {
                    id: "f1".to_string(),
                    from: "browser".to_string(),
                    to: "api".to_string(),
                    label: "HTTPS REST Request".to_string(),
                    crosses_trust_boundary: true,
                    authenticated: false,
                    tls_encrypted: true,
                },
                DataFlow {
                    id: "f2".to_string(),
                    from: "api".to_string(),
                    to: "agent".to_string(),
                    label: "Prompt & Ticket Context".to_string(),
                    crosses_trust_boundary: true,
                    authenticated: true,
                    tls_encrypted: true,
                },
                DataFlow {
                    id: "f3".to_string(),
                    from: "agent".to_string(),
                    to: "llm".to_string(),
                    label: "Inference Completion".to_string(),
                    crosses_trust_boundary: false,
                    authenticated: true,
                    tls_encrypted: true,
                },
                DataFlow {
                    id: "f4".to_string(),
                    from: "agent".to_string(),
                    to: "db".to_string(),
                    label: "SQL Query Tool".to_string(),
                    crosses_trust_boundary: true,
                    authenticated: true,
                    tls_encrypted: false,
                },
                DataFlow {
                    id: "f5".to_string(),
                    from: "agent".to_string(),
                    to: "vault".to_string(),
                    label: "Secret Lease Request".to_string(),
                    crosses_trust_boundary: true,
                    authenticated: true,
                    tls_encrypted: true,
                },
            ],
        }
    }

    #[test]
    fn generates_full_stride_and_atlas_checklists_deterministically()
    -> Result<(), Box<dyn std::error::Error>> {
        let arch = sample_ai_architecture();
        let report_a = generate_stride_atlas_threat_model(&arch)?;
        let report_b = generate_stride_atlas_threat_model(&arch)?;
        assert_eq!(report_a, report_b);
        assert_eq!(report_a.workflow_id, W14_WORKFLOW_ID);
        assert!(report_a.has_ai_components);

        // Verify all 6 STRIDE categories are present.
        let stride_cats: BTreeSet<StrideCategory> = report_a
            .stride_checklist
            .iter()
            .map(|i| i.category)
            .collect();
        assert!(stride_cats.contains(&StrideCategory::Spoofing));
        assert!(stride_cats.contains(&StrideCategory::Tampering));
        assert!(stride_cats.contains(&StrideCategory::Repudiation));
        assert!(stride_cats.contains(&StrideCategory::InformationDisclosure));
        assert!(stride_cats.contains(&StrideCategory::DenialOfService));
        assert!(stride_cats.contains(&StrideCategory::ElevationOfPrivilege));

        // Verify MITRE ATLAS techniques for LLM Agent + Model Endpoint.
        let techniques: Vec<&str> = report_a
            .atlas_checklist
            .iter()
            .map(|i| i.technique_id.as_str())
            .collect();
        assert!(techniques.iter().any(|t| t.contains("AML.T0051")));
        assert!(techniques.iter().any(|t| t.contains("AML.T0043")));
        assert!(
            techniques
                .iter()
                .any(|t| t.contains("AML.T0048") && t.contains("AML.T0024"))
        );
        assert!(
            report_a
                .atlas_checklist
                .iter()
                .any(|i| i.technique_name.contains("Tool Hijacking"))
        );

        // Verify Mermaid DFD flags unencrypted + trust-boundary flows.
        assert!(report_a.mermaid_dfd.starts_with("flowchart LR\n"));
        assert!(report_a.mermaid_dfd.contains("TRUST-BOUNDARY"));
        assert!(report_a.mermaid_dfd.contains("NO-TLS"));
        assert!(report_a.mermaid_dfd.contains("UNAUTH"));
        Ok(())
    }

    #[test]
    fn omits_atlas_checklist_when_no_ai_components_exist() -> Result<(), Box<dyn std::error::Error>>
    {
        let arch = SystemArchitectureInput {
            system_name: "Classic Web App".to_string(),
            components: vec![
                ArchitectureComponent {
                    id: "client".to_string(),
                    name: "Browser".to_string(),
                    kind: ComponentKind::ExternalClient,
                    trust_zone: "internet".to_string(),
                    handles_pii: false,
                    handles_secrets: false,
                },
                ArchitectureComponent {
                    id: "api".to_string(),
                    name: "API Server".to_string(),
                    kind: ComponentKind::WebApi,
                    trust_zone: "internal".to_string(),
                    handles_pii: false,
                    handles_secrets: false,
                },
            ],
            flows: vec![DataFlow {
                id: "f1".to_string(),
                from: "client".to_string(),
                to: "api".to_string(),
                label: "GET /items".to_string(),
                crosses_trust_boundary: true,
                authenticated: true,
                tls_encrypted: true,
            }],
        };
        let report = generate_stride_atlas_threat_model(&arch)?;
        assert!(!report.has_ai_components);
        assert!(report.atlas_checklist.is_empty());
        assert!(!report.stride_checklist.is_empty());
        Ok(())
    }

    #[test]
    fn sanitizes_mermaid_injection_and_xss_in_component_and_flow_labels()
    -> Result<(), Box<dyn std::error::Error>> {
        let arch = SystemArchitectureInput {
            system_name: "App <script>alert(1)</script>".to_string(),
            components: vec![
                ArchitectureComponent {
                    id: "end".to_string(),
                    name: "Client\"]\nclick evil javascript:alert(1)\n<img src=x onerror=alert(1)>"
                        .to_string(),
                    kind: ComponentKind::ExternalClient,
                    trust_zone: "zone\"]\n%%{init: {'theme':'dark'}}%%".to_string(),
                    handles_pii: false,
                    handles_secrets: false,
                },
                ArchitectureComponent {
                    id: "123api".to_string(),
                    name: "API --> Pwned".to_string(),
                    kind: ComponentKind::WebApi,
                    trust_zone: "internal".to_string(),
                    handles_pii: false,
                    handles_secrets: false,
                },
            ],
            flows: vec![DataFlow {
                id: "f1".to_string(),
                from: "end".to_string(),
                to: "123api".to_string(),
                label: "payload\" --> evil[hack] <script>alert(2)</script>".to_string(),
                crosses_trust_boundary: true,
                authenticated: false,
                tls_encrypted: false,
            }],
        };

        let report = generate_stride_atlas_threat_model(&arch)?;
        assert!(!report.mermaid_dfd.contains("<script>"));
        assert!(!report.mermaid_dfd.contains("<img"));
        assert!(
            !report
                .mermaid_dfd
                .to_ascii_lowercase()
                .contains("javascript:")
        );
        assert!(!report.mermaid_dfd.contains("%%{"));
        assert!(!report.mermaid_dfd.contains("click evil"));
        assert!(report.mermaid_dfd.contains("n_end["));
        assert!(report.mermaid_dfd.contains("n_123api["));
        assert!(!report.summary_markdown.contains("<script>"));
        assert!(report.summary_markdown.contains("&lt;script&gt;"));
        assert!(!report.summary_markdown.contains("&amp;lt"));
        assert!(!report.summary_markdown.contains("&amp;amp"));
        Ok(())
    }

    #[test]
    fn summary_markdown_does_not_double_escape_stride_or_atlas_titles()
    -> Result<(), Box<dyn std::error::Error>> {
        let arch = SystemArchitectureInput {
            system_name: "R&D <Portal>".to_string(),
            components: vec![
                ArchitectureComponent {
                    id: "api".to_string(),
                    name: "Auth & Billing <API>".to_string(),
                    kind: ComponentKind::WebApi,
                    trust_zone: "dmz".to_string(),
                    handles_pii: false,
                    handles_secrets: false,
                },
                ArchitectureComponent {
                    id: "agent".to_string(),
                    name: "Triage & Search <Agent>".to_string(),
                    kind: ComponentKind::LlmAgent,
                    trust_zone: "ai".to_string(),
                    handles_pii: false,
                    handles_secrets: false,
                },
            ],
            flows: vec![DataFlow {
                id: "f1".to_string(),
                from: "api".to_string(),
                to: "agent".to_string(),
                label: "Prompt & Context <xml>".to_string(),
                crosses_trust_boundary: true,
                authenticated: true,
                tls_encrypted: true,
            }],
        };

        let report = generate_stride_atlas_threat_model(&arch)?;
        assert!(
            report
                .summary_markdown
                .contains("Prompt &amp; Context &lt;xml&gt;")
        );
        assert!(
            report
                .summary_markdown
                .contains("Triage &amp; Search &lt;Agent&gt;")
        );
        assert!(!report.summary_markdown.contains("&amp;amp"));
        assert!(!report.summary_markdown.contains("&amp;lt"));
        assert!(!report.summary_markdown.contains("<xml>"));
        assert!(!report.summary_markdown.contains("<Agent>"));
        // The checklist holds the words as written: a screen shows no entities.
        let titles: Vec<&str> = report
            .stride_checklist
            .iter()
            .map(|i| i.title.as_str())
            .chain(report.atlas_checklist.iter().map(|i| i.title.as_str()))
            .collect();
        assert!(titles.iter().any(|t| t.contains("Prompt & Context <xml>")));
        assert!(titles.iter().any(|t| t.contains("Triage & Search <Agent>")));
        assert!(
            titles
                .iter()
                .all(|t| !t.contains("&amp;") && !t.contains("&lt;"))
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_architecture_inputs_and_validates_w14_spec()
    -> Result<(), Box<dyn std::error::Error>> {
        let bad = SystemArchitectureInput {
            system_name: "Broken".to_string(),
            components: vec![ArchitectureComponent {
                id: "a".to_string(),
                name: "A".to_string(),
                kind: ComponentKind::WebApi,
                trust_zone: "dmz".to_string(),
                handles_pii: false,
                handles_secrets: false,
            }],
            flows: vec![DataFlow {
                id: "f1".to_string(),
                from: "a".to_string(),
                to: "missing".to_string(),
                label: "broken".to_string(),
                crosses_trust_boundary: false,
                authenticated: true,
                tls_encrypted: true,
            }],
        };
        assert!(matches!(
            generate_stride_atlas_threat_model(&bad),
            Err(StrideError::UnknownComponentRef { .. })
        ));

        let spec = w14_workflow_spec();
        let topo = spec.validate()?;
        assert_eq!(spec.id, W14_WORKFLOW_SLUG);
        assert_eq!(spec.safety.token_budget, 0);
        assert!(spec.safety.passive_only_lock);
        assert_eq!(topo.len(), 4);
        assert_eq!(topo[0], "stage0_policy_lock");
        assert_eq!(topo[3], "stage2_export_triage_threat_pack");
        Ok(())
    }
}
