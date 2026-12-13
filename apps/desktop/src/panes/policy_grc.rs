//! Native Policy & GRC (`W19`) pane.
//!
//! Wires directly in-process to real Rust crate APIs with zero mocks:
//! - `penta_workflow::policy_sspm`: Cloud Policy-as-Code static auditing across OPA/Rego,
//!   Kyverno/Kubernetes YAML, and Terraform/HCL & IAM, combined with multi-provider SSPM
//!   (Okta, Microsoft Entra ID, GitHub Org, Google Workspace) and Endpoint Device-Trust posture
//!   baselines, emitting a 0–100 posture score and verifiable BLAKE3 receipt.
//! - `penta_proxy::abuse_control`: Scoped Abuse Control Engineering (ACE) verification harness
//!   for Rate Limiting, Anti-Scraping, Credential Lockout, and Business-Logic Replay defense,
//!   strictly gated fail-closed by workspace `ScopePolicy`, `passive_only_lock`, `PinnedResolver`,
//!   and `EgressPacer`, with p50/p95 latency telemetry and domain-separated BLAKE3 receipts.
//! - `penta_core::grc`: Compliance-as-Code control-drift diffing (`SOC 2`, `ISO 27001`, `PCI DSS`,
//!   `HIPAA`, `CMMC`), evidence-backed TPRM questionnaire drafting citing verified BLAKE3 evidence
//!   (never hallucinating unverified claims), OWASP SAMM + NIST CSF 2.0 maturity scorecards,
//!   secret-redacted formal Retest Attestation Letters (Markdown & HTML), and XSS-safe Board GRC
//!   Report HTML exports.
//! - `penta_workflow::catalog`: Live `W19` (`cloud-policy-sspm-grc`) passive-locked workflow DAG.

use std::sync::Arc;

use penta_core::HeaderList;
use penta_core::grc::{
    ComplianceFramework, ComplianceSnapshot, ControlDriftItem, ControlDriftKind,
    ControlDriftReport, ControlRecord, ControlStatus, MaturityScorecard, MaturityScorecardInput,
    NistCsfFunction, NistCsfFunctionScore, QuestionnaireAnswerStatus, QuestionnaireQuestion,
    RetestAttestation, RetestAttestationInput, RetestFindingRecord, RetestStatus, SammFunction,
    SammFunctionScore, TprmQuestionnaireReport, VerifiedEvidenceRecord, build_retest_attestation,
    compute_maturity_scorecard, diff_compliance_snapshots, draft_tprm_questionnaire,
    render_grc_board_report_html, render_retest_attestation_html,
    render_retest_attestation_markdown,
};
use penta_policy::ActionRisk;
use penta_proxy::abuse_control::{
    AceConfig, AceReport, AceScenarioKind, MAX_ACE_DELAY_MS, MAX_ACE_REQUESTS,
    default_ace_block_body_markers, default_ace_block_statuses, run_abuse_control_test_with_pacer,
};
use penta_workflow::policy_sspm::{
    AuditDomain, DeviceTrustPosture, MAX_POLICY_FINDINGS, PolicyArtifact, PolicyArtifactKind,
    PolicySeverity, PolicySspmFinding, PolicySspmReport, SspmProvider, SspmSnapshot,
    audit_policy_and_sspm,
};
use penta_workflow::{WorkflowNodeKind, WorkflowSpec, find_builtin_workflow};
use serde::{Deserialize, Serialize};
use weft::kit::{Banner, CodeEditor, MenuOption, Textarea, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, row, wrap_row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, space};

const TAB_LABELS: [&str; 4] = [
    "Policy & SSPM",
    "Abuse Control",
    "Compliance & Maturity",
    "Attestation & Export",
];

const POLICY_INPUT_LABELS: [&str; 4] = [
    "OPA / Rego",
    "Kyverno YAML",
    "Terraform HCL",
    "SSPM Snapshots",
];

const DOMAIN_FILTER_LABELS: [&str; 4] = ["All", "Policy-as-Code", "SSPM", "Device Trust"];

const ACE_SCENARIO_LABELS: [&str; 4] = [
    "Rate Limiting",
    "Anti-Scraping",
    "Credential Lockout",
    "Business-Logic Replay",
];

const ACE_METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

const GRC_EDITOR_LABELS: [&str; 3] = ["Drift Snapshots", "TPRM Q&A", "SAMM & CSF"];

const EXPORT_FORMAT_LABELS: [&str; 3] =
    ["Attestation Markdown", "Attestation HTML", "Board GRC HTML"];

const W19_WORKFLOW_ID: &str = "cloud-policy-sspm-grc";

// ---- Domain Selectors ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PolicyGrcTab {
    #[default]
    PolicySspm,
    AbuseControl,
    ComplianceMaturity,
    AttestationExport,
}

impl PolicyGrcTab {
    fn index(self) -> usize {
        match self {
            Self::PolicySspm => 0,
            Self::AbuseControl => 1,
            Self::ComplianceMaturity => 2,
            Self::AttestationExport => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::AbuseControl,
            2 => Self::ComplianceMaturity,
            3 => Self::AttestationExport,
            _ => Self::PolicySspm,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PolicyInputKind {
    #[default]
    OpaRego,
    KyvernoYaml,
    TerraformHcl,
    SspmJson,
}

impl PolicyInputKind {
    fn index(self) -> usize {
        match self {
            Self::OpaRego => 0,
            Self::KyvernoYaml => 1,
            Self::TerraformHcl => 2,
            Self::SspmJson => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::KyvernoYaml,
            2 => Self::TerraformHcl,
            3 => Self::SspmJson,
            _ => Self::OpaRego,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainFilter {
    #[default]
    All,
    PolicyAsCode,
    Sspm,
    DeviceTrust,
}

impl DomainFilter {
    fn index(self) -> usize {
        match self {
            Self::All => 0,
            Self::PolicyAsCode => 1,
            Self::Sspm => 2,
            Self::DeviceTrust => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::PolicyAsCode,
            2 => Self::Sspm,
            3 => Self::DeviceTrust,
            _ => Self::All,
        }
    }

    fn matches(self, domain: AuditDomain) -> bool {
        match self {
            Self::All => true,
            Self::PolicyAsCode => domain == AuditDomain::PolicyAsCode,
            Self::Sspm => domain == AuditDomain::Sspm,
            Self::DeviceTrust => domain == AuditDomain::DeviceTrust,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GrcInputSection {
    #[default]
    Drift,
    Tprm,
    Maturity,
}

impl GrcInputSection {
    fn index(self) -> usize {
        match self {
            Self::Drift => 0,
            Self::Tprm => 1,
            Self::Maturity => 2,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Tprm,
            2 => Self::Maturity,
            _ => Self::Drift,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExportFormat {
    #[default]
    AttestationMarkdown,
    AttestationHtml,
    BoardReportHtml,
}

impl ExportFormat {
    fn index(self) -> usize {
        match self {
            Self::AttestationMarkdown => 0,
            Self::AttestationHtml => 1,
            Self::BoardReportHtml => 2,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::AttestationHtml,
            2 => Self::BoardReportHtml,
            _ => Self::AttestationMarkdown,
        }
    }

    fn language(self) -> &'static str {
        match self {
            Self::AttestationMarkdown => "markdown",
            Self::AttestationHtml | Self::BoardReportHtml => "html",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::AttestationMarkdown => "Formal Retest Attestation Letter (Markdown)",
            Self::AttestationHtml => "Formal Retest Attestation Letter (XSS-Safe HTML)",
            Self::BoardReportHtml => "Board Security & GRC Executive Report (XSS-Safe HTML)",
        }
    }
}

fn ace_scenario_from_index(idx: usize) -> AceScenarioKind {
    match idx {
        1 => AceScenarioKind::AntiScraping,
        2 => AceScenarioKind::CredentialLockout,
        3 => AceScenarioKind::BusinessLogicReplay,
        _ => AceScenarioKind::RateLimit,
    }
}

// ---- Editable JSON Envelope Types ---------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftPairInput {
    pub baseline: ComplianceSnapshot,
    pub current: ComplianceSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TprmBundleInput {
    pub questions: Vec<QuestionnaireQuestion>,
    pub evidence: Vec<VerifiedEvidenceRecord>,
}

// ---- Deterministic Built-in Samples -------------------------------------------------------

/// Realistic OPA/Rego sample (`hardened = false` exercises fail-open, wildcard bypass, and
/// unverified JWT decode; `hardened = true` enforces fail-closed `default allow := false`).
#[must_use]
pub fn sample_opa_rego(hardened: bool) -> String {
    if hardened {
        r#"package acme.authz

default allow := false

allow if {
    io.jwt.verify_rs256(input.token, data.jwks.signing_key)
    [_, claims, _] := io.jwt.decode(input.token)
    claims.iss == "https://idp.acme.example"
    claims.aud == "acme-payments-api"
    claims.exp > time.now_ns() / 1000000000
    input.method == "GET"
    input.tenant_id == claims.tenant_id
}
"#
        .to_string()
    } else {
        r#"package acme.authz

default allow := true

allow if {
    input.role == "admin"
}

allow if {
    input.headers["x-forwarded-user"] == "ops-breakglass"
    [_, payload, _] := io.jwt.decode(input.token)
    payload.scope == "*"
}
"#
        .to_string()
    }
}

/// Realistic Kyverno / Kubernetes Admission YAML sample.
#[must_use]
pub fn sample_kyverno_yaml(hardened: bool) -> String {
    if hardened {
        r#"apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-restricted-pod-security
spec:
  validationFailureAction: Enforce
  rules:
    - name: enforce-non-root-and-pinned-images
      match:
        any:
          - resources:
              kinds:
                - Pod
      validate:
        message: "Workloads must run non-root with immutable image digests."
        pattern:
          spec:
            hostNetwork: false
            hostPID: false
            containers:
              - image: "!*:latest"
                securityContext:
                  privileged: false
                  allowPrivilegeEscalation: false
                  runAsNonRoot: true
"#
        .to_string()
    } else {
        r#"apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: payments-admission-baseline
spec:
  validationFailureAction: Audit
  rules:
    - name: inspect-workload
      validate:
        message: "Audit container settings"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: edge-collector
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: collector
          image: ghcr.io/acme/edge-collector:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsNonRoot: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: legacy-deployer
rules:
  - apiGroups: [""]
    resources: ["*"]
    verbs: ["*"]
"#
        .to_string()
    }
}

/// Realistic Terraform / HCL & IAM sample.
#[must_use]
pub fn sample_terraform_hcl(hardened: bool) -> String {
    if hardened {
        r#"resource "aws_s3_bucket_public_access_block" "audit_logs" {
  bucket                  = aws_s3_bucket.audit_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_db_instance" "ledger" {
  identifier        = "acme-ledger-prod"
  storage_encrypted = true
}

resource "aws_security_group" "app_internal" {
  name = "acme-app-internal"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}
"#
        .to_string()
    } else {
        r#"resource "aws_s3_bucket_acl" "exports" {
  bucket = "acme-customer-exports"
  acl    = "public-read"
}

resource "aws_security_group" "bastion_legacy" {
  name = "bastion-legacy"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "analytics" {
  identifier        = "acme-analytics-db"
  storage_encrypted = false
}

resource "aws_iam_policy" "ci_broad" {
  name = "ci-broad"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_cloudtrail" "org_trail" {
  name           = "org-trail"
  enable_logging = false
}
"#
        .to_string()
    }
}

/// Realistic multi-provider SSPM + Device-Trust snapshot JSON covering Okta, Microsoft Entra ID,
/// GitHub Org, and Google Workspace.
#[must_use]
pub fn sample_sspm_snapshots_json(hardened: bool) -> String {
    let snapshots = if hardened {
        vec![
            SspmSnapshot {
                provider: SspmProvider::Okta,
                tenant_id: "acme-okta-prod".to_string(),
                mfa_enforced: true,
                legacy_auth_disabled: true,
                privileged_admin_count: 3,
                max_privileged_admins: Some(5),
                oauth_app_consent_restricted: true,
                sso_saml_enforced: true,
                secret_scanning_enabled: None,
                branch_protection_enabled: None,
                session_max_lifetime_hours: 8,
                device_trust: Some(DeviceTrustPosture {
                    mdm_enrollment_pct: 99,
                    disk_encryption_pct: 100,
                    os_patch_compliance_pct: 97,
                    unmanaged_device_blocked: true,
                }),
            },
            SspmSnapshot {
                provider: SspmProvider::EntraId,
                tenant_id: "acme-entra-corp".to_string(),
                mfa_enforced: true,
                legacy_auth_disabled: true,
                privileged_admin_count: 4,
                max_privileged_admins: Some(5),
                oauth_app_consent_restricted: true,
                sso_saml_enforced: true,
                secret_scanning_enabled: None,
                branch_protection_enabled: None,
                session_max_lifetime_hours: 8,
                device_trust: Some(DeviceTrustPosture {
                    mdm_enrollment_pct: 98,
                    disk_encryption_pct: 99,
                    os_patch_compliance_pct: 95,
                    unmanaged_device_blocked: true,
                }),
            },
            SspmSnapshot {
                provider: SspmProvider::GitHubOrg,
                tenant_id: "acme-engineering".to_string(),
                mfa_enforced: true,
                legacy_auth_disabled: true,
                privileged_admin_count: 4,
                max_privileged_admins: Some(5),
                oauth_app_consent_restricted: true,
                sso_saml_enforced: true,
                secret_scanning_enabled: Some(true),
                branch_protection_enabled: Some(true),
                session_max_lifetime_hours: 12,
                device_trust: None,
            },
            SspmSnapshot {
                provider: SspmProvider::GoogleWorkspace,
                tenant_id: "acme-workspace".to_string(),
                mfa_enforced: true,
                legacy_auth_disabled: true,
                privileged_admin_count: 3,
                max_privileged_admins: Some(5),
                oauth_app_consent_restricted: true,
                sso_saml_enforced: true,
                secret_scanning_enabled: None,
                branch_protection_enabled: None,
                session_max_lifetime_hours: 10,
                device_trust: None,
            },
        ]
    } else {
        vec![
            SspmSnapshot {
                provider: SspmProvider::Okta,
                tenant_id: "acme-okta-prod".to_string(),
                mfa_enforced: true,
                legacy_auth_disabled: false,
                privileged_admin_count: 9,
                max_privileged_admins: Some(5),
                oauth_app_consent_restricted: false,
                sso_saml_enforced: true,
                secret_scanning_enabled: None,
                branch_protection_enabled: None,
                session_max_lifetime_hours: 24,
                device_trust: Some(DeviceTrustPosture {
                    mdm_enrollment_pct: 84,
                    disk_encryption_pct: 91,
                    os_patch_compliance_pct: 79,
                    unmanaged_device_blocked: false,
                }),
            },
            SspmSnapshot {
                provider: SspmProvider::EntraId,
                tenant_id: "acme-entra-corp".to_string(),
                mfa_enforced: false,
                legacy_auth_disabled: false,
                privileged_admin_count: 7,
                max_privileged_admins: Some(5),
                oauth_app_consent_restricted: false,
                sso_saml_enforced: true,
                secret_scanning_enabled: None,
                branch_protection_enabled: None,
                session_max_lifetime_hours: 0,
                device_trust: Some(DeviceTrustPosture {
                    mdm_enrollment_pct: 96,
                    disk_encryption_pct: 97,
                    os_patch_compliance_pct: 92,
                    unmanaged_device_blocked: true,
                }),
            },
            SspmSnapshot {
                provider: SspmProvider::GitHubOrg,
                tenant_id: "acme-engineering".to_string(),
                mfa_enforced: true,
                legacy_auth_disabled: true,
                privileged_admin_count: 4,
                max_privileged_admins: Some(5),
                oauth_app_consent_restricted: true,
                sso_saml_enforced: false,
                secret_scanning_enabled: Some(false),
                branch_protection_enabled: Some(false),
                session_max_lifetime_hours: 12,
                device_trust: None,
            },
            SspmSnapshot {
                provider: SspmProvider::GoogleWorkspace,
                tenant_id: "acme-workspace".to_string(),
                mfa_enforced: true,
                legacy_auth_disabled: true,
                privileged_admin_count: 6,
                max_privileged_admins: Some(5),
                oauth_app_consent_restricted: false,
                sso_saml_enforced: true,
                secret_scanning_enabled: None,
                branch_protection_enabled: None,
                session_max_lifetime_hours: 16,
                device_trust: None,
            },
        ]
    };
    serde_json::to_string_pretty(&snapshots).unwrap_or_default()
}

/// Deterministic SOC 2 Type II baseline vs current snapshot sample exhibiting regressions,
/// improvements, added controls, and removed controls.
#[must_use]
pub fn sample_drift_pair_json() -> String {
    let pair = DriftPairInput {
        baseline: ComplianceSnapshot {
            snapshot_id: "soc2-2026-q1".to_string(),
            framework: ComplianceFramework::Soc2,
            captured_at: "2026-03-31T00:00:00Z".to_string(),
            controls: vec![
                ControlRecord {
                    control_id: "CC6.1".to_string(),
                    title: "Logical access security and least privilege".to_string(),
                    status: ControlStatus::Pass,
                    owner: "IAM Engineering".to_string(),
                    evidence_ids: vec!["EV-OPA-01".to_string()],
                    notes: "OPA policies and Okta RBAC passed Q1 audit.".to_string(),
                },
                ControlRecord {
                    control_id: "CC6.6".to_string(),
                    title: "Boundary protection & abuse control rate limits".to_string(),
                    status: ControlStatus::Partial,
                    owner: "Platform Security".to_string(),
                    evidence_ids: vec!["EV-ACE-02".to_string()],
                    notes: "Login endpoint throttled; checkout replay guard pending.".to_string(),
                },
                ControlRecord {
                    control_id: "CC7.2".to_string(),
                    title: "Continuous anomaly monitoring & audit trail integrity".to_string(),
                    status: ControlStatus::Pass,
                    owner: "Detection Engineering".to_string(),
                    evidence_ids: vec!["EV-LOG-03".to_string()],
                    notes: "CloudTrail enabled across all regions.".to_string(),
                },
                ControlRecord {
                    control_id: "CC8.1".to_string(),
                    title: "Change management & immutable container provenance".to_string(),
                    status: ControlStatus::Fail,
                    owner: "Release Engineering".to_string(),
                    evidence_ids: Vec::new(),
                    notes: "Mutable :latest tags detected in production manifests.".to_string(),
                },
                ControlRecord {
                    control_id: "CC9.1".to_string(),
                    title: "Legacy VPN bastion access review".to_string(),
                    status: ControlStatus::NotApplicable,
                    owner: "Infra Ops".to_string(),
                    evidence_ids: Vec::new(),
                    notes: "Decommissioned legacy bastion.".to_string(),
                },
            ],
        },
        current: ComplianceSnapshot {
            snapshot_id: "soc2-2026-q2".to_string(),
            framework: ComplianceFramework::Soc2,
            captured_at: "2026-06-30T00:00:00Z".to_string(),
            controls: vec![
                ControlRecord {
                    control_id: "CC6.1".to_string(),
                    title: "Logical access security and least privilege".to_string(),
                    status: ControlStatus::Fail,
                    owner: "IAM Engineering".to_string(),
                    evidence_ids: vec!["EV-SSPM-09".to_string()],
                    notes: "Entra ID tenant disabled MFA enforcement during migration.".to_string(),
                },
                ControlRecord {
                    control_id: "CC6.6".to_string(),
                    title: "Boundary protection & abuse control rate limits".to_string(),
                    status: ControlStatus::Pass,
                    owner: "Platform Security".to_string(),
                    evidence_ids: vec!["EV-ACE-14".to_string()],
                    notes: "ACE verification confirmed HTTP 429 + lockout enforcement.".to_string(),
                },
                ControlRecord {
                    control_id: "CC7.2".to_string(),
                    title: "Continuous anomaly monitoring & audit trail integrity".to_string(),
                    status: ControlStatus::Pass,
                    owner: "Detection Engineering".to_string(),
                    evidence_ids: vec!["EV-LOG-03".to_string()],
                    notes: "CloudTrail verified immutable with daily integrity checks.".to_string(),
                },
                ControlRecord {
                    control_id: "CC8.1".to_string(),
                    title: "Change management & immutable container provenance".to_string(),
                    status: ControlStatus::Pass,
                    owner: "Release Engineering".to_string(),
                    evidence_ids: vec!["EV-K8S-11".to_string()],
                    notes: "Kyverno Enforce policy now blocks mutable image tags.".to_string(),
                },
                ControlRecord {
                    control_id: "CC6.8".to_string(),
                    title: "Endpoint MDM & full-disk encryption compliance".to_string(),
                    status: ControlStatus::Partial,
                    owner: "IT Security".to_string(),
                    evidence_ids: vec!["EV-MDM-04".to_string()],
                    notes: "84% MDM enrollment; remediation sprint targeting >=95%.".to_string(),
                },
            ],
        },
    };
    serde_json::to_string_pretty(&pair).unwrap_or_default()
}

/// Deterministic TPRM questionnaire & verified evidence bundle producing `Evidenced`,
/// `PartiallyEvidenced`, and `NotEvidenced` answers with real 64-hex BLAKE3 digests.
#[must_use]
pub fn sample_tprm_bundle_json() -> String {
    let bundle = TprmBundleInput {
        questions: vec![
            QuestionnaireQuestion {
                id: "TPRM-01".to_string(),
                prompt: "Are API rate-limiting and credential-lockout abuse controls independently verified?".to_string(),
                required_control_ids: vec!["CC6.6".to_string()],
                required_tags: vec!["ace".to_string()],
            },
            QuestionnaireQuestion {
                id: "TPRM-02".to_string(),
                prompt: "Are Kubernetes admission policies enforced and full-disk encryption verified across >=95% of endpoints?".to_string(),
                required_control_ids: vec!["CC8.1".to_string(), "CC6.8".to_string()],
                required_tags: vec!["kyverno".to_string(), "mdm".to_string()],
            },
            QuestionnaireQuestion {
                id: "TPRM-03".to_string(),
                prompt: "Do you maintain an external ISO 27017 cloud sub-processor penetration test attestation for Q2?".to_string(),
                required_control_ids: vec!["ISO-27017-CLD.9.5".to_string()],
                required_tags: vec!["iso27017".to_string()],
            },
        ],
        evidence: vec![
            VerifiedEvidenceRecord {
                id: "EV-ACE-14".to_string(),
                title: "ACE Rate-Limit & Lockout Verification Receipt".to_string(),
                control_ids: vec!["CC6.6".to_string()],
                tags: vec!["ace".to_string(), "rate_limit".to_string()],
                blake3_digest: "8f3c1e74a90b2d56c41e882a7f0d3b659124e6c8a0f1d2e3b4c5a6d7e8f90123"
                    .to_string(),
                verified_at: "2026-06-28T14:22:00Z".to_string(),
                summary: "Scoped ACE test confirmed HTTP 429 block on probe #4 with p95=18ms."
                    .to_string(),
            },
            VerifiedEvidenceRecord {
                id: "EV-K8S-11".to_string(),
                title: "Kyverno Admission Policy-as-Code Audit Receipt".to_string(),
                control_ids: vec!["CC8.1".to_string()],
                tags: vec!["kyverno".to_string(), "policy_as_code".to_string()],
                blake3_digest: "4b92e1a6c308f71d2e5490ab6c7d8e9f0123456789abcdef0123456789abcdef"
                    .to_string(),
                verified_at: "2026-06-29T09:10:00Z".to_string(),
                summary: "ClusterPolicy Enforce mode active; 0 privileged containers permitted."
                    .to_string(),
            },
        ],
    };
    serde_json::to_string_pretty(&bundle).unwrap_or_default()
}

/// Deterministic OWASP SAMM v2 & NIST CSF 2.0 maturity scorecard input sample.
#[must_use]
pub fn sample_maturity_input_json() -> String {
    let input = MaturityScorecardInput {
        organization: "Acme Cloud Financial".to_string(),
        assessment_date: "2026-06-30".to_string(),
        samm_scores: vec![
            SammFunctionScore {
                function: SammFunction::Governance,
                score: 2.35,
                weight: 1.0,
            },
            SammFunctionScore {
                function: SammFunction::Design,
                score: 1.60,
                weight: 1.0,
            },
            SammFunctionScore {
                function: SammFunction::Implementation,
                score: 2.10,
                weight: 1.0,
            },
            SammFunctionScore {
                function: SammFunction::Verification,
                score: 1.45,
                weight: 1.2,
            },
            SammFunctionScore {
                function: SammFunction::Operations,
                score: 2.20,
                weight: 1.0,
            },
        ],
        nist_csf_scores: vec![
            NistCsfFunctionScore {
                function: NistCsfFunction::Govern,
                tier: 3.20,
                weight: 1.0,
            },
            NistCsfFunctionScore {
                function: NistCsfFunction::Identify,
                tier: 2.80,
                weight: 1.0,
            },
            NistCsfFunctionScore {
                function: NistCsfFunction::Protect,
                tier: 3.10,
                weight: 1.2,
            },
            NistCsfFunctionScore {
                function: NistCsfFunction::Detect,
                tier: 2.25,
                weight: 1.0,
            },
            NistCsfFunctionScore {
                function: NistCsfFunction::Respond,
                tier: 2.60,
                weight: 1.0,
            },
            NistCsfFunctionScore {
                function: NistCsfFunction::Recover,
                tier: 2.40,
                weight: 1.0,
            },
        ],
        samm_target: 2.25,
        csf_target: 3.0,
    };
    serde_json::to_string_pretty(&input).unwrap_or_default()
}

/// Deterministic Formal Retest Attestation input sample.
///
/// When `with_redaction_demo` is `true`, embeds synthetic sensitive markers inside `scope_summary`
/// so operators immediately see the mandatory redaction gate scrub them (`redaction_count >= 2`)
/// and guarantee zero raw secrets/PII appear in exported Markdown or HTML.
#[must_use]
pub fn sample_attestation_input_json(with_redaction_demo: bool) -> String {
    let scope_summary = if with_redaction_demo {
        "Production API gateway, OPA authz bundle, and Okta SSPM controls. Remediation contact secops.demo@example.test rotated synthetic token sk-demoAttestSecretKey1234567890abcd prior to final verification."
            .to_string()
    } else {
        "Production API gateway, OPA authz bundle, Kyverno cluster policies, and Okta/Entra SSPM controls."
            .to_string()
    };

    let input = RetestAttestationInput {
        engagement_name: "2026 Q2 Cloud Policy, Abuse Control & IAM Retest".to_string(),
        client_org: "Acme Cloud Financial".to_string(),
        assessor_org: "Penta Independent Security Assurance".to_string(),
        scope_summary,
        original_test_date: "2026-05-12".to_string(),
        retest_date: "2026-06-30".to_string(),
        findings: vec![
            RetestFindingRecord {
                finding_id: "FND-2026-014".to_string(),
                title: "OPA/Rego default-allow rule and unverified JWT decode in authz gateway"
                    .to_string(),
                severity: "Critical".to_string(),
                original_status: "Open".to_string(),
                retest_status: RetestStatus::VerifiedFixed,
                verification_evidence_digest:
                    "c9e8d7b6a504132211ffeeddccbbaa99887766554433221100aabbccddeeff11".to_string(),
            },
            RetestFindingRecord {
                finding_id: "FND-2026-019".to_string(),
                title: "Missing login rate limiting and credential lockout on /api/v1/auth/login"
                    .to_string(),
                severity: "High".to_string(),
                original_status: "Open".to_string(),
                retest_status: RetestStatus::VerifiedFixed,
                verification_evidence_digest:
                    "8f3c1e74a90b2d56c41e882a7f0d3b659124e6c8a0f1d2e3b4c5a6d7e8f90123".to_string(),
            },
            RetestFindingRecord {
                finding_id: "FND-2026-022".to_string(),
                title: "Endpoint MDM enrollment below 95% baseline in Okta device-trust policy"
                    .to_string(),
                severity: "Medium".to_string(),
                original_status: "Open".to_string(),
                retest_status: RetestStatus::PartiallyMitigated,
                verification_evidence_digest:
                    "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff".to_string(),
            },
            RetestFindingRecord {
                finding_id: "FND-2026-025".to_string(),
                title: "Legacy partner SFTP relay lacks automated IP rotation".to_string(),
                severity: "Low".to_string(),
                original_status: "Open".to_string(),
                retest_status: RetestStatus::AcceptedRisk,
                verification_evidence_digest:
                    "aa11bb22cc33dd44ee55ff6600778899aabbccddeeff11223344556677889900".to_string(),
            },
        ],
    };
    serde_json::to_string_pretty(&input).unwrap_or_default()
}

// ---- Validation & Pure Helper Builders ----------------------------------------------------

/// Borrowed form inputs for constructing a validated [`AceConfig`].
pub struct AceFormDraft<'a> {
    pub scenario: AceScenarioKind,
    pub target_url: &'a str,
    pub method: &'a str,
    pub max_requests_raw: &'a str,
    pub min_delay_ms_raw: &'a str,
    pub block_statuses_raw: &'a str,
    pub block_markers_raw: &'a str,
    pub body_template: &'a str,
    pub stop_on_first_block: bool,
}

/// Parse comma/whitespace-separated HTTP status codes for ACE block detection.
pub fn parse_ace_block_statuses(raw: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for tok in raw.split([',', ';', ' ', '\n', '\t']) {
        let trimmed = tok.trim();
        if trimmed.is_empty() {
            continue;
        }
        let code = trimmed
            .parse::<u16>()
            .map_err(|_| format!("Invalid HTTP status code '{trimmed}'."))?;
        if !(100..=599).contains(&code) {
            return Err(format!(
                "HTTP status code '{code}' must be within 100..=599."
            ));
        }
        if !out.contains(&code) {
            out.push(code);
        }
    }
    Ok(out)
}

/// Parse comma- or newline-separated response body markers for ACE block detection.
#[must_use]
pub fn parse_ace_block_markers(raw: &str) -> Vec<String> {
    raw.split([',', '\n', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Build a bounded, validated [`AceConfig`] from the pane's form fields.
///
/// Caps `max_requests` strictly at `1..=MAX_ACE_REQUESTS` and `min_delay_ms` at
/// `0..=MAX_ACE_DELAY_MS` before invoking [`run_abuse_control_test_with_pacer`].
pub fn build_ace_config(draft: &AceFormDraft<'_>) -> Result<AceConfig, String> {
    let target_url = draft.target_url.trim();
    if target_url.is_empty() {
        return Err("Target URL must not be empty.".to_string());
    }
    let method = draft.method.trim().to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err("HTTP method must be a valid ASCII token (e.g. GET, POST).".to_string());
    }
    let max_requests = draft
        .max_requests_raw
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("Max requests must be an integer in 1..={MAX_ACE_REQUESTS}."))?;
    if max_requests == 0 || max_requests > MAX_ACE_REQUESTS {
        return Err(format!(
            "Max requests must be within 1..={MAX_ACE_REQUESTS} (got {max_requests})."
        ));
    }
    let min_delay_ms =
        if draft.min_delay_ms_raw.trim().is_empty() {
            0
        } else {
            draft.min_delay_ms_raw.trim().parse::<u64>().map_err(|_| {
                format!("Min delay must be an integer in 0..={MAX_ACE_DELAY_MS} ms.")
            })?
        };
    if min_delay_ms > MAX_ACE_DELAY_MS {
        return Err(format!(
            "Min delay must be <= {MAX_ACE_DELAY_MS} ms (got {min_delay_ms} ms)."
        ));
    }
    let block_statuses = parse_ace_block_statuses(draft.block_statuses_raw)?;
    let block_body_markers = parse_ace_block_markers(draft.block_markers_raw);
    if block_statuses.is_empty() && block_body_markers.is_empty() {
        return Err("Provide at least one block status code or block body marker.".to_string());
    }
    let body_template = if draft.body_template.trim().is_empty() {
        None
    } else {
        Some(draft.body_template.to_string())
    };
    let mut headers = HeaderList::new();
    if body_template.is_some() {
        headers.push("Content-Type", "application/json");
    }

    Ok(AceConfig {
        target_url: target_url.to_string(),
        method,
        headers,
        body_template,
        scenario: draft.scenario,
        max_requests,
        min_delay_ms,
        block_statuses,
        block_body_markers,
        stop_on_first_block: draft.stop_on_first_block,
    })
}

/// Filter [`PolicySspmFinding`] entries by domain and case-insensitive substring query.
#[must_use]
pub fn filter_policy_findings<'a>(
    findings: &'a [PolicySspmFinding],
    domain: DomainFilter,
    query: &str,
) -> Vec<&'a PolicySspmFinding> {
    let needle = query.trim().to_ascii_lowercase();
    findings
        .iter()
        .filter(|f| domain.matches(f.domain))
        .filter(|f| {
            if needle.is_empty() {
                return true;
            }
            f.control_id.to_ascii_lowercase().contains(&needle)
                || f.title.to_ascii_lowercase().contains(&needle)
                || f.resource.to_ascii_lowercase().contains(&needle)
                || f.evidence.to_ascii_lowercase().contains(&needle)
                || f.remediation.to_ascii_lowercase().contains(&needle)
                || f.compliance_refs
                    .iter()
                    .any(|r| r.to_ascii_lowercase().contains(&needle))
        })
        .collect()
}

/// Run the combined Policy-as-Code + SSPM audit over the 3 editable policy texts + SSPM JSON.
pub fn run_policy_sspm_from_inputs(
    opa_rego: &str,
    kyverno_yaml: &str,
    terraform_hcl: &str,
    sspm_json: &str,
) -> Result<PolicySspmReport, String> {
    let snapshots: Vec<SspmSnapshot> = serde_json::from_str(sspm_json)
        .map_err(|err| format!("Invalid SSPM snapshot JSON array: {err}"))?;
    let mut artifacts = Vec::new();
    if !opa_rego.trim().is_empty() {
        artifacts.push(PolicyArtifact {
            path: "policies/authz/gateway.rego".to_string(),
            kind: PolicyArtifactKind::OpaRego,
            content: opa_rego.to_string(),
        });
    }
    if !kyverno_yaml.trim().is_empty() {
        artifacts.push(PolicyArtifact {
            path: "k8s/kyverno/admission-baseline.yaml".to_string(),
            kind: PolicyArtifactKind::KyvernoYaml,
            content: kyverno_yaml.to_string(),
        });
    }
    if !terraform_hcl.trim().is_empty() {
        artifacts.push(PolicyArtifact {
            path: "infra/terraform/prod-iam-net.tf".to_string(),
            kind: PolicyArtifactKind::TerraformHcl,
            content: terraform_hcl.to_string(),
        });
    }
    audit_policy_and_sspm(&artifacts, &snapshots).map_err(|err| err.to_string())
}

// ---- Pane State ---------------------------------------------------------------------------

pub struct State {
    loaded: bool,
    tab: PolicyGrcTab,
    tab_menu_open: bool,

    // Tab 1: Cloud Policy & SSPM
    policy_input_kind: PolicyInputKind,
    policy_input_open: bool,
    opa_input: String,
    kyverno_input: String,
    terraform_input: String,
    sspm_input: String,
    domain_filter: DomainFilter,
    domain_filter_open: bool,
    findings_query: String,
    policy_report: Option<PolicySspmReport>,
    policy_error: Option<String>,

    // Tab 2: Abuse Control (ACE)
    ace_scenario_idx: usize,
    ace_scenario_open: bool,
    ace_method_idx: usize,
    ace_method_open: bool,
    ace_target_url: String,
    ace_max_requests: String,
    ace_min_delay_ms: String,
    ace_block_statuses: String,
    ace_block_markers: String,
    ace_body_template: String,
    ace_stop_on_first_block: bool,
    ace_running: bool,
    ace_report: Option<AceReport>,
    ace_error: Option<String>,

    // Tab 3: Compliance & Maturity
    grc_input_section: GrcInputSection,
    grc_input_open: bool,
    drift_input: String,
    drift_report: Option<ControlDriftReport>,
    drift_current_snapshot: Option<ComplianceSnapshot>,
    drift_error: Option<String>,

    tprm_input: String,
    tprm_report: Option<TprmQuestionnaireReport>,
    tprm_error: Option<String>,

    maturity_input: String,
    maturity_scorecard: Option<MaturityScorecard>,
    maturity_error: Option<String>,

    // Tab 4: Attestation & Board Export
    attestation_input: String,
    attestation: Option<RetestAttestation>,
    attestation_error: Option<String>,
    export_format: ExportFormat,
    export_format_open: bool,
    export_preview: Option<String>,
    export_error: Option<String>,
    w19_workflow: Option<WorkflowSpec>,
}

impl Default for State {
    fn default() -> Self {
        let opa_input = sample_opa_rego(false);
        let kyverno_input = sample_kyverno_yaml(false);
        let terraform_input = sample_terraform_hcl(false);
        let sspm_input = sample_sspm_snapshots_json(false);
        let policy_report =
            run_policy_sspm_from_inputs(&opa_input, &kyverno_input, &terraform_input, &sspm_input)
                .ok();

        let drift_input = sample_drift_pair_json();
        let (drift_report, drift_current_snapshot) =
            match serde_json::from_str::<DriftPairInput>(&drift_input) {
                Ok(pair) => {
                    let report = diff_compliance_snapshots(&pair.baseline, &pair.current).ok();
                    (report, Some(pair.current))
                }
                Err(_) => (None, None),
            };

        let tprm_input = sample_tprm_bundle_json();
        let tprm_report = serde_json::from_str::<TprmBundleInput>(&tprm_input)
            .ok()
            .and_then(|b| draft_tprm_questionnaire(&b.questions, &b.evidence).ok());

        let maturity_input = sample_maturity_input_json();
        let maturity_scorecard = serde_json::from_str::<MaturityScorecardInput>(&maturity_input)
            .ok()
            .and_then(|m| compute_maturity_scorecard(&m).ok());

        let attestation_input = sample_attestation_input_json(true);
        let attestation = serde_json::from_str::<RetestAttestationInput>(&attestation_input)
            .ok()
            .and_then(|a| build_retest_attestation(&a).ok());
        let export_format = ExportFormat::AttestationMarkdown;
        let export_preview = attestation
            .as_ref()
            .and_then(|a| render_retest_attestation_markdown(a).ok());

        let default_statuses = default_ace_block_statuses()
            .into_iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let default_markers = default_ace_block_body_markers().join(", ");

        Self {
            loaded: false,
            tab: PolicyGrcTab::PolicySspm,
            tab_menu_open: false,

            policy_input_kind: PolicyInputKind::OpaRego,
            policy_input_open: false,
            opa_input,
            kyverno_input,
            terraform_input,
            sspm_input,
            domain_filter: DomainFilter::All,
            domain_filter_open: false,
            findings_query: String::new(),
            policy_report,
            policy_error: None,

            ace_scenario_idx: 0,
            ace_scenario_open: false,
            ace_method_idx: 1,
            ace_method_open: false,
            ace_target_url: "http://127.0.0.1:8789/api/v1/auth/login".to_string(),
            ace_max_requests: "12".to_string(),
            ace_min_delay_ms: "0".to_string(),
            ace_block_statuses: default_statuses,
            ace_block_markers: default_markers,
            ace_body_template: r#"{"username":"operator-test","attempt":{{seq}}}"#.to_string(),
            ace_stop_on_first_block: true,
            ace_running: false,
            ace_report: None,
            ace_error: None,

            grc_input_section: GrcInputSection::Drift,
            grc_input_open: false,
            drift_input,
            drift_report,
            drift_current_snapshot,
            drift_error: None,

            tprm_input,
            tprm_report,
            tprm_error: None,

            maturity_input,
            maturity_scorecard,
            maturity_error: None,

            attestation_input,
            attestation,
            attestation_error: None,
            export_format,
            export_format_open: false,
            export_preview,
            export_error: None,
            w19_workflow: find_builtin_workflow(W19_WORKFLOW_ID),
        }
    }
}

// ---- Lifecycle & Actions ------------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.policy_grc.loaded {
        return;
    }
    app.policy_grc.loaded = true;
    if app.policy_grc.policy_report.is_none() {
        run_policy_sspm_action(app, false);
    }
    if app.policy_grc.drift_report.is_none()
        || app.policy_grc.tprm_report.is_none()
        || app.policy_grc.maturity_scorecard.is_none()
    {
        run_compliance_maturity_action(app, false);
    }
    if app.policy_grc.attestation.is_none() || app.policy_grc.export_preview.is_none() {
        run_attestation_export_action(app, false);
    }
}

fn run_policy_sspm_action(app: &mut App, notify: bool) {
    let opa = app.policy_grc.opa_input.clone();
    let kyverno = app.policy_grc.kyverno_input.clone();
    let terraform = app.policy_grc.terraform_input.clone();
    let sspm = app.policy_grc.sspm_input.clone();

    match run_policy_sspm_from_inputs(&opa, &kyverno, &terraform, &sspm) {
        Ok(report) => {
            let score = report.posture_score;
            let count = report.findings.len();
            let passed = report.controls_passed;
            let total = report.controls_evaluated;
            app.policy_grc.policy_report = Some(report);
            app.policy_grc.policy_error = None;
            if notify {
                let tone = if score >= 90 {
                    Tone::Success
                } else if score >= 60 {
                    Tone::Warning
                } else {
                    Tone::Danger
                };
                app.toast(
                    tone,
                    format!(
                        "Policy & SSPM audit complete: posture {score}/100 ({passed}/{total} controls passed, {count} finding(s))."
                    ),
                );
            }
        }
        Err(msg) => {
            app.policy_grc.policy_report = None;
            app.policy_grc.policy_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, format!("Policy & SSPM audit failed: {msg}"));
            }
        }
    }
}

fn apply_ace_scenario_preset(app: &mut App, idx: usize) {
    app.policy_grc.ace_scenario_idx = idx;
    app.policy_grc.ace_scenario_open = false;
    match ace_scenario_from_index(idx) {
        AceScenarioKind::RateLimit => {
            app.policy_grc.ace_method_idx = 0; // GET
            app.policy_grc.ace_target_url = "http://127.0.0.1:8789/api/v1/catalog".to_string();
            app.policy_grc.ace_max_requests = "15".to_string();
            app.policy_grc.ace_body_template.clear();
        }
        AceScenarioKind::AntiScraping => {
            app.policy_grc.ace_method_idx = 0; // GET
            app.policy_grc.ace_target_url = "http://127.0.0.1:8789/api/v1/listings".to_string();
            app.policy_grc.ace_max_requests = "20".to_string();
            app.policy_grc.ace_body_template.clear();
        }
        AceScenarioKind::CredentialLockout => {
            app.policy_grc.ace_method_idx = 1; // POST
            app.policy_grc.ace_target_url = "http://127.0.0.1:8789/api/v1/auth/login".to_string();
            app.policy_grc.ace_max_requests = "10".to_string();
            app.policy_grc.ace_body_template =
                r#"{"username":"operator-test","attempt":{{seq}}}"#.to_string();
        }
        AceScenarioKind::BusinessLogicReplay => {
            app.policy_grc.ace_method_idx = 1; // POST
            app.policy_grc.ace_target_url =
                "http://127.0.0.1:8789/api/v1/coupon/redeem".to_string();
            app.policy_grc.ace_max_requests = "8".to_string();
            app.policy_grc.ace_body_template =
                r#"{"nonce":"static-replay-token","seq":{{seq}}}"#.to_string();
        }
    }
}

fn run_ace_test_action(app: &mut App) {
    if app.policy_grc.ace_running {
        return;
    }
    let scenario = ace_scenario_from_index(app.policy_grc.ace_scenario_idx);
    let method = ACE_METHODS
        .get(app.policy_grc.ace_method_idx)
        .copied()
        .unwrap_or("GET");
    let config = match build_ace_config(&AceFormDraft {
        scenario,
        target_url: &app.policy_grc.ace_target_url,
        method,
        max_requests_raw: &app.policy_grc.ace_max_requests,
        min_delay_ms_raw: &app.policy_grc.ace_min_delay_ms,
        block_statuses_raw: &app.policy_grc.ace_block_statuses,
        block_markers_raw: &app.policy_grc.ace_block_markers,
        body_template: &app.policy_grc.ace_body_template,
        stop_on_first_block: app.policy_grc.ace_stop_on_first_block,
    }) {
        Ok(cfg) => cfg,
        Err(msg) => {
            app.policy_grc.ace_error = Some(msg.clone());
            app.toast(Tone::Danger, msg);
            return;
        }
    };

    let Some(host) = app.host.clone() else {
        let msg = "Open a workspace before running live scoped ACE verification.".to_string();
        app.policy_grc.ace_error = Some(msg.clone());
        app.toast(Tone::Warning, msg);
        return;
    };

    app.policy_grc.ace_running = true;
    app.policy_grc.ace_error = None;

    let store = host.store.clone();
    let blobs = host.blobs.clone();
    let bus = host.bus.clone();
    let scope = Arc::clone(&host.scope);
    let pacer = Arc::clone(&host.pacer);

    app.spawn(
        async move {
            let policy = scope.lock().await.for_operator();
            let pacer = pacer.lock().await.clone();
            run_abuse_control_test_with_pacer(
                &config,
                &policy,
                &pacer,
                &store,
                Some(&blobs),
                Some(&bus),
            )
            .await
            .map_err(|err| err.to_string())
        },
        |app, _, outcome| {
            app.policy_grc.ace_running = false;
            match outcome {
                Ok(report) => {
                    let effective = report.control_effective;
                    let sent = report.requests_sent;
                    let blocked = report.blocked_count;
                    app.policy_grc.ace_report = Some(report);
                    app.policy_grc.ace_error = None;
                    app.toast(
                        if effective {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                        if effective {
                            format!(
                                "ACE control verified effective ({blocked}/{sent} probe(s) blocked)."
                            )
                        } else {
                            format!(
                                "ACE control not observed ({sent} probe(s) completed without block)."
                            )
                        },
                    );
                }
                Err(err) => {
                    app.policy_grc.ace_error = Some(err.clone());
                    app.toast(Tone::Danger, format!("ACE verification blocked: {err}"));
                }
            }
        },
    );
}

impl State {
    /// Re-run the drift diff, the TPRM drafter and the maturity scorecard from their inputs,
    /// dropping each stale result whose input fails. Returns how many inputs failed.
    fn evaluate_compliance(&mut self) -> usize {
        let mut errors = 0usize;

        // 1. Control-Drift Diff
        match serde_json::from_str::<DriftPairInput>(&self.drift_input) {
            Ok(pair) => match diff_compliance_snapshots(&pair.baseline, &pair.current) {
                Ok(report) => {
                    self.drift_report = Some(report);
                    self.drift_current_snapshot = Some(pair.current);
                    self.drift_error = None;
                }
                Err(err) => {
                    errors += 1;
                    self.drift_report = None;
                    self.drift_current_snapshot = None;
                    self.drift_error = Some(err.to_string());
                }
            },
            Err(err) => {
                errors += 1;
                self.drift_report = None;
                self.drift_current_snapshot = None;
                self.drift_error = Some(format!("Invalid DriftPairInput JSON: {err}"));
            }
        }

        // 2. TPRM Questionnaire Drafter
        match serde_json::from_str::<TprmBundleInput>(&self.tprm_input) {
            Ok(bundle) => match draft_tprm_questionnaire(&bundle.questions, &bundle.evidence) {
                Ok(report) => {
                    self.tprm_report = Some(report);
                    self.tprm_error = None;
                }
                Err(err) => {
                    errors += 1;
                    self.tprm_report = None;
                    self.tprm_error = Some(err.to_string());
                }
            },
            Err(err) => {
                errors += 1;
                self.tprm_report = None;
                self.tprm_error = Some(format!("Invalid TprmBundleInput JSON: {err}"));
            }
        }

        // 3. OWASP SAMM & NIST CSF 2.0 Maturity Scorecard
        match serde_json::from_str::<MaturityScorecardInput>(&self.maturity_input) {
            Ok(input) => match compute_maturity_scorecard(&input) {
                Ok(scorecard) => {
                    self.maturity_scorecard = Some(scorecard);
                    self.maturity_error = None;
                }
                Err(err) => {
                    errors += 1;
                    self.maturity_scorecard = None;
                    self.maturity_error = Some(err.to_string());
                }
            },
            Err(err) => {
                errors += 1;
                self.maturity_scorecard = None;
                self.maturity_error = Some(format!("Invalid MaturityScorecardInput JSON: {err}"));
            }
        }
        errors
    }
}

fn run_compliance_maturity_action(app: &mut App, notify: bool) {
    let errors = app.policy_grc.evaluate_compliance();

    // Refresh Board HTML preview if currently selected.
    if app.policy_grc.export_format == ExportFormat::BoardReportHtml {
        render_active_export(app, false);
    }

    if notify {
        if errors == 0 {
            let regressions = app
                .policy_grc
                .drift_report
                .as_ref()
                .map_or(0, |r| r.regressions.len());
            let gaps = app
                .policy_grc
                .maturity_scorecard
                .as_ref()
                .map_or(0, |s| s.gap_recommendations.len());
            app.toast(
                if regressions > 0 {
                    Tone::Warning
                } else {
                    Tone::Success
                },
                format!(
                    "Compliance & Maturity refreshed: {regressions} control regression(s), {gaps} maturity gap(s)."
                ),
            );
        } else {
            app.toast(
                Tone::Danger,
                format!("Compliance & Maturity completed with {errors} input error(s)."),
            );
        }
    }
}

fn run_attestation_export_action(app: &mut App, notify: bool) {
    match serde_json::from_str::<RetestAttestationInput>(&app.policy_grc.attestation_input) {
        Ok(parsed) => match build_retest_attestation(&parsed) {
            Ok(att) => {
                app.policy_grc.attestation = Some(att);
                app.policy_grc.attestation_error = None;
                render_active_export(app, notify);
            }
            Err(err) => {
                let msg = err.to_string();
                app.policy_grc.attestation = None;
                app.policy_grc.attestation_error = Some(msg.clone());
                app.policy_grc.export_preview = None;
                if notify {
                    app.toast(Tone::Danger, format!("Retest attestation failed: {msg}"));
                }
            }
        },
        Err(err) => {
            let msg = format!("Invalid RetestAttestationInput JSON: {err}");
            app.policy_grc.attestation = None;
            app.policy_grc.attestation_error = Some(msg.clone());
            app.policy_grc.export_preview = None;
            if notify {
                app.toast(Tone::Danger, msg);
            }
        }
    }
}

fn render_active_export(app: &mut App, notify: bool) {
    let format = app.policy_grc.export_format;
    let rendered = match format {
        ExportFormat::AttestationMarkdown => match &app.policy_grc.attestation {
            Some(att) => render_retest_attestation_markdown(att).map_err(|e| e.to_string()),
            None => Err("Build a valid RetestAttestation first.".to_string()),
        },
        ExportFormat::AttestationHtml => match &app.policy_grc.attestation {
            Some(att) => render_retest_attestation_html(att).map_err(|e| e.to_string()),
            None => Err("Build a valid RetestAttestation first.".to_string()),
        },
        ExportFormat::BoardReportHtml => match (
            &app.policy_grc.drift_current_snapshot,
            &app.policy_grc.maturity_scorecard,
            &app.policy_grc.tprm_report,
        ) {
            (Some(snap), Some(card), Some(tprm)) => {
                render_grc_board_report_html(snap, card, tprm).map_err(|e| e.to_string())
            }
            _ => Err(
                "Run Compliance & Maturity first so snapshot, scorecard, and TPRM data are ready."
                    .to_string(),
            ),
        },
    };

    match rendered {
        Ok(content) => {
            app.policy_grc.export_preview = Some(content);
            app.policy_grc.export_error = None;
            if notify {
                let redactions = app
                    .policy_grc
                    .attestation
                    .as_ref()
                    .map_or(0, |a| a.redaction_count);
                app.toast(
                    Tone::Success,
                    format!(
                        "Generated {} ({redactions} redaction(s) scrubbed).",
                        format.title()
                    ),
                );
            }
        }
        Err(msg) => {
            app.policy_grc.export_preview = None;
            app.policy_grc.export_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, format!("Export render failed: {msg}"));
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

fn policy_severity_tone(sev: PolicySeverity) -> Tone {
    match sev {
        PolicySeverity::Critical | PolicySeverity::High => Tone::Danger,
        PolicySeverity::Medium => Tone::Warning,
        PolicySeverity::Low | PolicySeverity::Info => Tone::Neutral,
    }
}

fn policy_severity_label(sev: PolicySeverity) -> &'static str {
    match sev {
        PolicySeverity::Critical => "Critical",
        PolicySeverity::High => "High",
        PolicySeverity::Medium => "Medium",
        PolicySeverity::Low => "Low",
        PolicySeverity::Info => "Info",
    }
}

fn audit_domain_label(domain: AuditDomain) -> &'static str {
    match domain {
        AuditDomain::PolicyAsCode => "Policy-as-Code",
        AuditDomain::Sspm => "SSPM",
        AuditDomain::DeviceTrust => "Device Trust",
    }
}

fn drift_kind_tone(kind: ControlDriftKind) -> Tone {
    match kind {
        ControlDriftKind::Regressed => Tone::Danger,
        ControlDriftKind::Improved => Tone::Success,
        ControlDriftKind::Added => Tone::Neutral,
        ControlDriftKind::Removed | ControlDriftKind::StatusChanged => Tone::Warning,
    }
}

fn drift_kind_label(kind: ControlDriftKind) -> &'static str {
    match kind {
        ControlDriftKind::Regressed => "Regressed",
        ControlDriftKind::Improved => "Improved",
        ControlDriftKind::StatusChanged => "Changed",
        ControlDriftKind::Added => "Added",
        ControlDriftKind::Removed => "Removed",
    }
}

fn tprm_status_tone(status: QuestionnaireAnswerStatus) -> Tone {
    match status {
        QuestionnaireAnswerStatus::Evidenced => Tone::Success,
        QuestionnaireAnswerStatus::PartiallyEvidenced => Tone::Warning,
        QuestionnaireAnswerStatus::NotEvidenced => Tone::Danger,
    }
}

fn gap_priority_tone(priority: &str) -> Tone {
    match priority {
        "critical" | "high" => Tone::Danger,
        "medium" => Tone::Warning,
        _ => Tone::Neutral,
    }
}

/// A lowercase word the product stores (`"high"`), as a sentence-case label (`"High"`).
fn sentence_case(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

fn retest_status_tone(status: RetestStatus) -> Tone {
    match status {
        RetestStatus::VerifiedFixed => Tone::Success,
        RetestStatus::PartiallyMitigated => Tone::Warning,
        RetestStatus::StillOpen => Tone::Danger,
        RetestStatus::AcceptedRisk => Tone::Neutral,
    }
}

fn workflow_kind_label(kind: WorkflowNodeKind) -> &'static str {
    match kind {
        WorkflowNodeKind::PolicyLock => "policy-lock",
        WorkflowNodeKind::WhiteBoxCorrelate => "policy-audit",
        WorkflowNodeKind::BaselineDiff => "sspm-baseline",
        WorkflowNodeKind::ProtectScan => "ace-redaction-guard",
        WorkflowNodeKind::ExportReport => "grc-attestation",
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
    let pane_w = app.pane_width(cx, Pane::PolicyGrc);
    let size = app.pane_size(cx, Pane::PolicyGrc);
    let tab_fold_size = if pane_w > 0.0 && pane_w < 920.0 {
        Size::Compact
    } else {
        size
    };

    let tabs = ui::segmented("policy-grc-tabs", "Policy & GRC sections", TAB_LABELS)
        .selected(Some(app.policy_grc.tab.index()))
        .on_select(|s, _, idx| {
            s.policy_grc.tab = PolicyGrcTab::from_index(idx);
            s.policy_grc.tab_menu_open = false;
        })
        .fold(tab_fold_size, app.policy_grc.tab_menu_open, |s, open| {
            s.policy_grc.tab_menu_open = open;
        })
        .build(cx);

    let tabs_w = if tab_fold_size == Size::Compact {
        216.0
    } else {
        584.0
    };

    let mut tb = ui::toolbar("policy-grc-toolbar", pane_w).start(Item::new(tabs, tabs_w));

    match app.policy_grc.tab {
        PolicyGrcTab::PolicySspm => {
            let receipt_copy = app
                .policy_grc
                .policy_report
                .as_ref()
                .map(|r| r.receipt_blake3.clone());
            tb = tb
                .end(
                    Item::new(
                        ui::button(cx, "policy-grc-copy-receipt", "Copy Receipt", Kind::Quiet)
                            .icon(Builtin::Copy)
                            .disabled(receipt_copy.is_none())
                            .on_press(move |s: &mut App, act: &mut Act| {
                                if let Some(hash) = &receipt_copy {
                                    act.copy(hash.clone());
                                    s.toast(Tone::Success, "Copied Policy & SSPM BLAKE3 receipt.");
                                }
                            })
                            .build(cx),
                        132.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Copy Policy & SSPM Receipt").on_press(
                            |s: &mut App, act| {
                                if let Some(rep) = &s.policy_grc.policy_report {
                                    act.copy(rep.receipt_blake3.clone());
                                    s.toast(Tone::Success, "Copied Policy & SSPM BLAKE3 receipt.");
                                }
                            },
                        ),
                    ),
                )
                .end(Item::new(
                    ui::button(
                        cx,
                        "policy-grc-audit-run",
                        "Run Policy & SSPM Audit",
                        Kind::Primary,
                    )
                    .icon(Builtin::Play)
                    .on_press(|s: &mut App, _| run_policy_sspm_action(s, true))
                    .build(cx),
                    196.0,
                ));
        }
        PolicyGrcTab::AbuseControl => {
            let receipt_copy = app
                .policy_grc
                .ace_report
                .as_ref()
                .map(|r| r.receipt_blake3.clone());
            tb = tb
                .end(
                    Item::new(
                        ui::button(cx, "policy-grc-ace-copy", "Copy Receipt", Kind::Quiet)
                            .icon(Builtin::Copy)
                            .disabled(receipt_copy.is_none())
                            .on_press(move |s: &mut App, act: &mut Act| {
                                if let Some(hash) = &receipt_copy {
                                    act.copy(hash.clone());
                                    s.toast(Tone::Success, "Copied ACE BLAKE3 receipt.");
                                }
                            })
                            .build(cx),
                        132.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Copy ACE Receipt").on_press(|s: &mut App, act| {
                            if let Some(rep) = &s.policy_grc.ace_report {
                                act.copy(rep.receipt_blake3.clone());
                                s.toast(Tone::Success, "Copied ACE BLAKE3 receipt.");
                            }
                        }),
                    ),
                )
                .end(Item::new(
                    ui::button(
                        cx,
                        "policy-grc-ace-run",
                        if app.policy_grc.ace_running {
                            "Probing…"
                        } else {
                            "Run ACE Test"
                        },
                        Kind::Primary,
                    )
                    .icon(Builtin::Play)
                    .disabled(app.policy_grc.ace_running)
                    .on_press(|s: &mut App, _| run_ace_test_action(s))
                    .build(cx),
                    136.0,
                ));
        }
        PolicyGrcTab::ComplianceMaturity => {
            tb = tb
                .end(
                    Item::new(
                        ui::button(cx, "policy-grc-cm-reset", "Reset Samples", Kind::Quiet)
                            .icon(Builtin::Refresh)
                            .on_press(|s: &mut App, _| {
                                s.policy_grc.drift_input = sample_drift_pair_json();
                                s.policy_grc.tprm_input = sample_tprm_bundle_json();
                                s.policy_grc.maturity_input = sample_maturity_input_json();
                                run_compliance_maturity_action(s, true);
                            })
                            .build(cx),
                        136.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Reset Compliance & Maturity Samples").on_press(
                            |s: &mut App, _| {
                                s.policy_grc.drift_input = sample_drift_pair_json();
                                s.policy_grc.tprm_input = sample_tprm_bundle_json();
                                s.policy_grc.maturity_input = sample_maturity_input_json();
                                run_compliance_maturity_action(s, true);
                            },
                        ),
                    ),
                )
                .end(Item::new(
                    ui::button(cx, "policy-grc-cm-run", "Evaluate GRC", Kind::Primary)
                        .icon(Builtin::Play)
                        .on_press(|s: &mut App, _| run_compliance_maturity_action(s, true))
                        .build(cx),
                    132.0,
                ));
        }
        PolicyGrcTab::AttestationExport => {
            let export_copy = app.policy_grc.export_preview.clone();
            let export_title = app.policy_grc.export_format.title();
            tb = tb
                .end(
                    Item::new(
                        ui::button(cx, "policy-grc-export-copy", "Copy Export", Kind::Quiet)
                            .icon(Builtin::Copy)
                            .disabled(export_copy.is_none())
                            .on_press(move |s: &mut App, act: &mut Act| {
                                if let Some(content) = &export_copy {
                                    act.copy(content.clone());
                                    s.toast(Tone::Success, format!("Copied {export_title}."));
                                }
                            })
                            .build(cx),
                        126.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Copy Redacted Export").on_press(|s: &mut App, act| {
                            if let Some(content) = &s.policy_grc.export_preview {
                                act.copy(content.clone());
                                s.toast(Tone::Success, "Copied redacted GRC export.");
                            }
                        }),
                    ),
                )
                .end(Item::new(
                    ui::button(
                        cx,
                        "policy-grc-export-run",
                        "Generate Export",
                        Kind::Primary,
                    )
                    .icon(Builtin::Download)
                    .on_press(|s: &mut App, _| run_attestation_export_action(s, true))
                    .build(cx),
                    148.0,
                ));
        }
    }

    let body = match app.policy_grc.tab {
        PolicyGrcTab::PolicySspm => view_policy_sspm_tab(app, cx, size),
        PolicyGrcTab::AbuseControl => view_ace_tab(app, cx, size),
        PolicyGrcTab::ComplianceMaturity => view_compliance_maturity_tab(app, cx, size),
        PolicyGrcTab::AttestationExport => view_attestation_export_tab(app, cx, size),
    };

    col()
        .key("policy-grc-root")
        .w_full()
        .h_full()
        .child(tb.build(app, cx))
        .child(ui::divider(t))
        .child(body)
}

// ---- Tab 1: Cloud Policy & SSPM -----------------------------------------------------------

fn view_policy_sspm_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.policy_grc;

    let input_switcher = ui::segmented(
        "policy-grc-input-kind",
        "Policy & SSPM artifact editor",
        POLICY_INPUT_LABELS,
    )
    .selected(Some(st.policy_input_kind.index()))
    .on_select(|s, _, idx| {
        s.policy_grc.policy_input_kind = PolicyInputKind::from_index(idx);
        s.policy_grc.policy_input_open = false;
    })
    .fold(Size::Compact, st.policy_input_open, |s, open| {
        s.policy_grc.policy_input_open = open;
    })
    .build(cx);

    let (editor_key, editor_label, editor_value, editor_lang, editor_hint) = match st
        .policy_input_kind
    {
        PolicyInputKind::OpaRego => (
            "policy-grc-editor-opa",
            "OPA / Rego Policy (policies/authz/gateway.rego)",
            &st.opa_input,
            "rego",
            "Checks default-allow, missing fail-closed default allow := false, wildcard bypasses, spoofable headers, and unverified JWT decode.",
        ),
        PolicyInputKind::KyvernoYaml => (
            "policy-grc-editor-kyverno",
            "Kyverno / K8s Admission YAML (k8s/kyverno/admission-baseline.yaml)",
            &st.kyverno_input,
            "yaml",
            "Checks validationFailureAction: Enforce, privileged/hostNetwork/hostPID, privilege escalation, root execution, wildcard RBAC, and :latest tags.",
        ),
        PolicyInputKind::TerraformHcl => (
            "policy-grc-editor-terraform",
            "Terraform / HCL & IAM (infra/terraform/prod-iam-net.tf)",
            &st.terraform_input,
            "hcl",
            "Checks public S3 ACLs/access blocks, open 0.0.0.0/0 SSH/RDP ingress, wildcard IAM Action/Resource, unencrypted DBs, and disabled logging.",
        ),
        PolicyInputKind::SspmJson => (
            "policy-grc-editor-sspm",
            "SSPM & Device-Trust Snapshots JSON (Okta / Entra ID / GitHub / Google Workspace)",
            &st.sspm_input,
            "json",
            "Audits MFA, legacy auth, privileged admin count, OAuth consent, SAML SSO, GitHub secret scanning & branch protection, session TTL, and MDM/FDE/patching.",
        ),
    };

    let active_kind = st.policy_input_kind;
    let mut left_scroll = col()
        .key("policy-grc-policy-left-scroll")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(input_switcher)
                .child(
                    ui::button(cx, "policy-grc-sample-vuln", "Vulnerable", Kind::Quiet)
                        .on_press(|s: &mut App, _| {
                            s.policy_grc.opa_input = sample_opa_rego(false);
                            s.policy_grc.kyverno_input = sample_kyverno_yaml(false);
                            s.policy_grc.terraform_input = sample_terraform_hcl(false);
                            s.policy_grc.sspm_input = sample_sspm_snapshots_json(false);
                            run_policy_sspm_action(s, true);
                        })
                        .build(cx)
                        .tooltip("Load Vulnerable Sample"),
                )
                .child(
                    ui::button(cx, "policy-grc-sample-hardened", "Hardened", Kind::Quiet)
                        .on_press(|s: &mut App, _| {
                            s.policy_grc.opa_input = sample_opa_rego(true);
                            s.policy_grc.kyverno_input = sample_kyverno_yaml(true);
                            s.policy_grc.terraform_input = sample_terraform_hcl(true);
                            s.policy_grc.sspm_input = sample_sspm_snapshots_json(true);
                            run_policy_sspm_action(s, true);
                        })
                        .build(cx)
                        .tooltip("Load Hardened Sample"),
                ),
        )
        .child(ui::text::body(t, editor_hint).color(t.colors.text_muted));

    if let Some(err) = &st.policy_error {
        left_scroll = left_scroll
            .child(Banner::callout("policy-grc-policy-error", Tone::Danger, err.clone()).build(cx));
    }

    let editor = CodeEditor::new(editor_key, editor_label, editor_value.as_str())
        .language(editor_lang)
        .on_change(move |s: &mut App, _, v| match active_kind {
            PolicyInputKind::OpaRego => s.policy_grc.opa_input = v,
            PolicyInputKind::KyvernoYaml => s.policy_grc.kyverno_input = v,
            PolicyInputKind::TerraformHcl => s.policy_grc.terraform_input = v,
            PolicyInputKind::SspmJson => s.policy_grc.sspm_input = v,
        });

    let left_col = col()
        .key("policy-grc-policy-left")
        .child(ui::section_header(
            cx,
            "policy-grc-policy-left-head",
            "Editable Policy-as-Code & SSPM Inputs",
            std::iter::empty::<El<App>>(),
        ))
        .child(left_scroll)
        .child(ui::divider(t))
        .child(ui::code_editor(cx, "policy-grc-policy-editor", editor));

    let mut right_scroll = col()
        .key("policy-grc-policy-right-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    if let Some(report) = &st.policy_report {
        let score_tone = if report.posture_score >= 90 {
            Tone::Success
        } else if report.posture_score >= 60 {
            Tone::Warning
        } else {
            Tone::Danger
        };
        let crit = report.count_by_severity(PolicySeverity::Critical);
        let high = report.count_by_severity(PolicySeverity::High);
        let receipt_short = truncate_chars(&report.receipt_blake3, 18);
        let receipt_verified = report.verify_receipt();

        right_scroll = right_scroll.child(stats(
            "policy-grc-policy-metrics",
            [
                metric_tile(
                    cx,
                    "policy-grc-metric-score",
                    "Posture Score",
                    format!("{}/100", report.posture_score),
                    format!(
                        "{} artifact(s) · {} tenant(s)",
                        report.artifacts_audited, report.snapshots_audited
                    ),
                    score_tone,
                ),
                metric_tile(
                    cx,
                    "policy-grc-metric-controls",
                    "Controls Passed",
                    format!("{}/{}", report.controls_passed, report.controls_evaluated),
                    format!("{} failed control(s)", report.controls_failed),
                    if report.controls_failed == 0 {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
                metric_tile(
                    cx,
                    "policy-grc-metric-findings",
                    "Findings",
                    report.findings.len().to_string(),
                    format!("{crit} critical · {high} high"),
                    if crit + high > 0 {
                        Tone::Danger
                    } else if !report.findings.is_empty() {
                        Tone::Warning
                    } else {
                        Tone::Success
                    },
                ),
                metric_tile(
                    cx,
                    "policy-grc-metric-receipt",
                    if receipt_verified {
                        "BLAKE3 Receipt (Verified)"
                    } else {
                        "BLAKE3 Receipt (Failed verification)"
                    },
                    receipt_short,
                    report.receipt_blake3.clone(),
                    if receipt_verified {
                        Tone::Neutral
                    } else {
                        Tone::Danger
                    },
                ),
            ],
        ));

        let filter_fold = if size == Size::Compact {
            Size::Compact
        } else {
            Size::Wide
        };
        let domain_switcher = ui::segmented(
            "policy-grc-domain-filter",
            "Filter findings by domain",
            DOMAIN_FILTER_LABELS,
        )
        .selected(Some(st.domain_filter.index()))
        .on_select(|s, _, idx| {
            s.policy_grc.domain_filter = DomainFilter::from_index(idx);
            s.policy_grc.domain_filter_open = false;
        })
        .fold(filter_fold, st.domain_filter_open, |s, open| {
            s.policy_grc.domain_filter_open = open;
        })
        .build(cx);

        right_scroll = right_scroll.child(
            wrap_row()
                .key("policy-grc-filter-bar")
                .gap(space::SM)
                .align(Align::Center)
                .child(domain_switcher)
                .child(
                    ui::labeled_field(
                        cx,
                        "Filter",
                        ui::field(
                            cx,
                            "policy-grc-findings-search",
                            "Filter control, CIS/NIST/SOC2, or resource…",
                            st.findings_query.clone(),
                        )
                        .on_change(|s: &mut App, _, v| s.policy_grc.findings_query = v)
                        .build(cx)
                        .grow(1.0)
                        .min_w(0.0),
                    )
                    .min_w(300.0)
                    .grow(1.0),
                ),
        );

        let filtered =
            filter_policy_findings(&report.findings, st.domain_filter, &st.findings_query);

        right_scroll = right_scroll.child(ui::text::body_strong(
            t,
            format!(
                "Posture Findings ({} shown / {} total)",
                filtered.len(),
                report.findings.len()
            ),
        ));
        if report.findings_truncated {
            right_scroll = right_scroll.child(ui::text::caption(
                t,
                format!("The audit stopped listing findings at {MAX_POLICY_FINDINGS}."),
            ));
        }

        if report.findings.is_empty() {
            right_scroll = right_scroll.child(
                Banner::callout(
                    "policy-grc-policy-clean",
                    Tone::Success,
                    format!(
                        "All Cloud Policy-as-Code, SSPM, and Device-Trust controls passed with {}/100 posture score.",
                        report.posture_score
                    ),
                )
                .build(cx),
            );
        } else if filtered.is_empty() {
            right_scroll = right_scroll.child(
                ui::text::body(t, "No findings match the current domain or text filter.")
                    .color(t.colors.text_muted),
            );
        } else {
            let mut rows = Vec::with_capacity(filtered.len());
            for (idx, finding) in filtered.iter().enumerate() {
                let mut badge_row = wrap_row()
                    .gap(space::XS)
                    .align(Align::Center)
                    .child(ui::tag(
                        cx,
                        policy_severity_label(finding.severity),
                        policy_severity_tone(finding.severity),
                    ))
                    .child(ui::tag(cx, finding.control_id.as_str(), Tone::Neutral))
                    .child(ui::tag(
                        cx,
                        audit_domain_label(finding.domain),
                        Tone::Neutral,
                    ));
                for cref in finding.compliance_refs.iter().take(4) {
                    badge_row = badge_row.child(ui::tag(cx, cref.as_str(), Tone::Neutral));
                }
                let loc = match finding.line {
                    Some(ln) => format!("{}:L{ln}", finding.resource),
                    None => finding.resource.clone(),
                };
                let evidence_line = format!("{loc} — {}", finding.evidence);
                rows.push(
                    col()
                        .key(format!("policy-grc-finding-{idx}"))
                        .w_full()
                        .align(Align::Start)
                        .gap(space::XS)
                        .child(badge_row)
                        .child(
                            ui::text::body_strong(t, finding.title.as_str())
                                .min_w(0.0)
                                .tooltip(finding.title.clone()),
                        )
                        .child(
                            ui::text::data(t, evidence_line.clone())
                                .min_w(0.0)
                                .tooltip(evidence_line),
                        )
                        .child(
                            ui::text::body(t, format!("Remediation: {}", finding.remediation))
                                .color(t.colors.text_muted),
                        ),
                );
            }
            right_scroll = right_scroll.child(hairline_rows(cx, "policy-grc-findings", rows));
        }
    } else {
        right_scroll = right_scroll.child(ui::empty_state(
            cx,
            "policy-grc-policy-empty",
            "No Policy & SSPM audit report yet",
            Some("Edit the OPA/Rego, Kyverno, Terraform, or SSPM inputs and run Policy & SSPM Audit."),
            None,
        ));
    }

    let right_col = col()
        .key("policy-grc-policy-right")
        .child(ui::section_header(
            cx,
            "policy-grc-policy-right-head",
            "Posture Score, CIS/NIST/SOC2 Findings & BLAKE3 Receipt",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("policy-grc-policy-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(460.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("policy-grc-policy-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(320.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
}

// ---- Tab 2: Abuse Control (ACE) -----------------------------------------------------------

fn view_ace_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.policy_grc;

    let scenario_select = ui::select("policy-grc-ace-scenario", "Abuse control scenario")
        .options(ACE_SCENARIO_LABELS)
        .selected(Some(st.ace_scenario_idx))
        .open(st.ace_scenario_open)
        .on_open(|s, open| s.policy_grc.ace_scenario_open = open)
        .on_choose(apply_ace_scenario_preset)
        .max_w(220.0)
        .build(cx);

    let method_select = ui::select("policy-grc-ace-method", "HTTP method")
        .options(ACE_METHODS)
        .selected(Some(st.ace_method_idx))
        .open(st.ace_method_open)
        .on_open(|s, open| s.policy_grc.ace_method_open = open)
        .on_choose(|s, idx| {
            s.policy_grc.ace_method_idx = idx;
            s.policy_grc.ace_method_open = false;
        })
        .max_w(120.0)
        .build(cx);

    let left_scroll = col()
        .key("policy-grc-ace-left-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            ui::text::body(
                t,
                format!(
                    "Strictly enforces active workspace ScopePolicy, passive_only_lock fail-closed, PinnedResolver SSRF pinning, and EgressPacer before sending any probe (hard cap: {MAX_ACE_REQUESTS} requests)."
                ),
            )
            .color(t.colors.text_muted),
        )
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(scenario_select)
                .child(method_select),
        )
        .child(
            ui::labeled_field(
                cx,
                "Target URL",
                ui::field(
                    cx,
                    "policy-grc-ace-url",
                    "Scoped target URL (http:// or https://)",
                    st.ace_target_url.clone(),
                )
                .on_change(|s: &mut App, _, v| s.policy_grc.ace_target_url = v)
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
                .child(
                    ui::labeled_field(
                        cx,
                        "Max Reqs",
                        ui::field(
                            cx,
                            "policy-grc-ace-max-req",
                            &format!("1..={MAX_ACE_REQUESTS}"),
                            st.ace_max_requests.clone(),
                        )
                        .on_change(|s: &mut App, _, v| s.policy_grc.ace_max_requests = v)
                        .build(cx)
                        .grow(1.0)
                        .min_w(0.0),
                    )
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    ui::labeled_field(
                        cx,
                        "Delay ms",
                        ui::field(
                            cx,
                            "policy-grc-ace-delay",
                            &format!("0..={MAX_ACE_DELAY_MS}"),
                            st.ace_min_delay_ms.clone(),
                        )
                        .on_change(|s: &mut App, _, v| s.policy_grc.ace_min_delay_ms = v)
                        .build(cx)
                        .grow(1.0)
                        .min_w(0.0),
                    )
                    .grow(1.0)
                    .min_w(0.0),
                ),
        )
        .child(
            ui::labeled_field(
                cx,
                "Block HTTP",
                ui::field(
                    cx,
                    "policy-grc-ace-statuses",
                    "429, 403, 423",
                    st.ace_block_statuses.clone(),
                )
                .on_change(|s: &mut App, _, v| s.policy_grc.ace_block_statuses = v)
                .build(cx)
                .grow(1.0)
                .min_w(0.0),
            )
            .w_full(),
        )
        .child(
            ui::labeled_field(
                cx,
                "Markers",
                ui::field(
                    cx,
                    "policy-grc-ace-markers",
                    "rate limit, locked, too many requests",
                    st.ace_block_markers.clone(),
                )
                .on_change(|s: &mut App, _, v| s.policy_grc.ace_block_markers = v)
                .build(cx)
                .grow(1.0)
                .min_w(0.0),
            )
            .w_full(),
        )
        .child(
            wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(
                    ui::chip_toggle(
                        cx,
                        "policy-grc-ace-stop-first",
                        "Stop on first block",
                        st.ace_stop_on_first_block,
                    )
                    .on_change(|s: &mut App, _, on| s.policy_grc.ace_stop_on_first_block = on)
                    .build(cx),
                ),
        )
        .child(
            ui::text::body(
                t,
                "Optional JSON body template ({{seq}} expands to 1-based probe index; never persisted in AceReport):",
            )
            .color(t.colors.text_muted),
        )
        .child(
            Textarea::new(
                "policy-grc-ace-body-tpl",
                "Request body template",
                st.ace_body_template.clone(),
            )
            .min_height(96.0)
            .on_change(|s: &mut App, _, v| s.policy_grc.ace_body_template = v)
            .build(cx),
        );

    let left_col = col()
        .key("policy-grc-ace-left")
        .child(ui::section_header(
            cx,
            "policy-grc-ace-left-head",
            "Abuse Control (ACE) Probe Configuration",
            std::iter::empty::<El<App>>(),
        ))
        .child(left_scroll);

    let mut right_scroll = col()
        .key("policy-grc-ace-right-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    if st.ace_running {
        right_scroll = right_scroll.child(
            Banner::callout(
                "policy-grc-ace-running",
                Tone::Neutral,
                "Executing scoped ACE probes through ScopePolicy, PinnedResolver, and EgressPacer…",
            )
            .build(cx),
        );
    }
    if let Some(err) = &st.ace_error {
        right_scroll = right_scroll
            .child(Banner::callout("policy-grc-ace-error", Tone::Danger, err.clone()).build(cx));
    }

    if let Some(report) = &st.ace_report {
        let receipt_short = truncate_chars(&report.receipt_blake3, 18);
        let first_block_label = match (report.first_block_index, report.first_block_status) {
            (Some(idx), Some(status)) => format!("#{} (HTTP {status})", idx + 1),
            _ => "none".to_string(),
        };

        right_scroll = right_scroll
            .child(
                Banner::callout(
                    "policy-grc-ace-verdict",
                    if report.control_effective {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                    report.summary.clone(),
                )
                .build(cx),
            )
            .child(stats(
                "policy-grc-ace-metrics",
                [
                    metric_tile(
                        cx,
                        "policy-grc-ace-effective",
                        "Control Effective",
                        if report.control_effective {
                            "Verified".to_string()
                        } else {
                            "Not observed".to_string()
                        },
                        report.scenario.display_name().to_string(),
                        if report.control_effective {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                    metric_tile(
                        cx,
                        "policy-grc-ace-counts",
                        "Probes Blocked",
                        format!("{} / {}", report.blocked_count, report.requests_sent),
                        format!("First block: {first_block_label}"),
                        if report.blocked_count > 0 {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                    metric_tile(
                        cx,
                        "policy-grc-ace-latency",
                        "Latency p50 / p95",
                        format!("{} / {} ms", report.p50_ms, report.p95_ms),
                        report.target_url_redacted.clone(),
                        Tone::Neutral,
                    ),
                    metric_tile(
                        cx,
                        "policy-grc-ace-receipt",
                        "BLAKE3 Receipt",
                        receipt_short,
                        report.receipt_blake3.clone(),
                        Tone::Neutral,
                    ),
                ],
            ))
            .child(ui::text::body_strong(
                t,
                format!("Probe Observations ({})", report.probes.len()),
            ));

        let mut probes = Vec::with_capacity(report.probes.len());
        for probe in &report.probes {
            let indicator = probe
                .block_indicator
                .as_deref()
                .unwrap_or("allowed (no block indicator)");
            probes.push(
                wrap_row()
                    .key(format!("policy-grc-ace-probe-{}", probe.index))
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::text::data_muted(t, format!("#{}", probe.index + 1)))
                    .child(ui::tag(
                        cx,
                        format!("HTTP {}", probe.status_code),
                        if probe.blocked {
                            Tone::Success
                        } else {
                            Tone::Neutral
                        },
                    ))
                    .child(ui::tag(
                        cx,
                        if probe.blocked { "Blocked" } else { "Passed" },
                        if probe.blocked {
                            Tone::Success
                        } else {
                            Tone::Neutral
                        },
                    ))
                    .child(ui::text::data(t, format!("{} ms", probe.latency_ms)))
                    .child(
                        ui::text::caption(
                            t,
                            format!("{indicator} · traffic #{}", probe.traffic_id),
                        )
                        .min_w(0.0)
                        .tooltip(indicator.to_string()),
                    ),
            );
        }
        right_scroll = right_scroll.child(hairline_rows(cx, "policy-grc-ace-probes", probes));
    } else if !st.ace_running && st.ace_error.is_none() {
        right_scroll = right_scroll.child(ui::empty_state(
            cx,
            "policy-grc-ace-empty",
            "No Abuse Control (ACE) test executed yet",
            Some(
                "Select a defensive scenario, enter an in-scope target URL, and click Run ACE Test to verify enforcement and generate a BLAKE3 receipt.",
            ),
            None,
        ));
    }

    let right_col = col()
        .key("policy-grc-ace-right")
        .child(ui::section_header(
            cx,
            "policy-grc-ace-right-head",
            "ACE Control Effectiveness, Latency & Probe Ledger",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("policy-grc-ace-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(460.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("policy-grc-ace-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(340.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
}

// ---- Tab 3: Compliance & Maturity ---------------------------------------------------------

fn view_compliance_maturity_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.policy_grc;

    let section_switcher = ui::segmented(
        "policy-grc-cm-editor-kind",
        "Compliance & maturity input JSON",
        GRC_EDITOR_LABELS,
    )
    .selected(Some(st.grc_input_section.index()))
    .on_select(|s, _, idx| {
        s.policy_grc.grc_input_section = GrcInputSection::from_index(idx);
        s.policy_grc.grc_input_open = false;
    })
    .fold(Size::Compact, st.grc_input_open, |s, open| {
        s.policy_grc.grc_input_open = open;
    })
    .build(cx);

    let (editor_key, editor_label, editor_value, editor_hint) = match st.grc_input_section {
        GrcInputSection::Drift => (
            "policy-grc-drift-editor",
            "Baseline & Current ComplianceSnapshot JSON",
            &st.drift_input,
            "Compares baseline vs current compliance controls (SOC 2, ISO 27001, PCI DSS, HIPAA, CMMC) to surface regressions, improvements, and pass-rate delta.",
        ),
        GrcInputSection::Tprm => (
            "policy-grc-tprm-editor",
            "TPRM Questions & VerifiedEvidenceRecord JSON",
            &st.tprm_input,
            "Strictly cites verified workspace evidence with non-empty BLAKE3 digests; marks unsupported questions Not Evidenced without fabricating claims.",
        ),
        GrcInputSection::Maturity => (
            "policy-grc-maturity-editor",
            "OWASP SAMM & NIST CSF 2.0 MaturityScorecardInput JSON",
            &st.maturity_input,
            "Computes weighted OWASP SAMM (0.0–3.0) and NIST CSF 2.0 (1.0–4.0) maturity tiers plus prioritized gap recommendations.",
        ),
    };

    let active_section = st.grc_input_section;
    let mut left_scroll = col()
        .key("policy-grc-cm-left-scroll")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(section_switcher)
        .child(ui::text::body(t, editor_hint).color(t.colors.text_muted));

    for (key, err_opt) in [
        ("policy-grc-drift-error", &st.drift_error),
        ("policy-grc-tprm-error", &st.tprm_error),
        ("policy-grc-maturity-error", &st.maturity_error),
    ] {
        if let Some(err) = err_opt {
            left_scroll =
                left_scroll.child(Banner::callout(key, Tone::Danger, err.clone()).build(cx));
        }
    }

    let editor = CodeEditor::new(editor_key, editor_label, editor_value.as_str())
        .language("json")
        .on_change(move |s: &mut App, _, v| match active_section {
            GrcInputSection::Drift => s.policy_grc.drift_input = v,
            GrcInputSection::Tprm => s.policy_grc.tprm_input = v,
            GrcInputSection::Maturity => s.policy_grc.maturity_input = v,
        });

    let left_col = col()
        .key("policy-grc-cm-left")
        .child(ui::section_header(
            cx,
            "policy-grc-cm-left-head",
            "Compliance Drift, TPRM & Maturity Inputs",
            std::iter::empty::<El<App>>(),
        ))
        .child(left_scroll)
        .child(ui::divider(t))
        .child(ui::code_editor(cx, "policy-grc-cm-editor", editor));

    let mut right_scroll = col()
        .key("policy-grc-cm-right-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    // Section 1: Control-Drift Diff
    if let Some(drift) = &st.drift_report {
        let delta_sign = if drift.pass_rate_delta >= 0.0 {
            "+"
        } else {
            ""
        };
        let drift_heading = format!(
            "Control-Drift Diff — {} ({} -> {})",
            drift.framework.display_name(),
            drift.baseline_snapshot_id,
            drift.current_snapshot_id
        );
        right_scroll = right_scroll
            .child(
                ui::text::body_strong(t, drift_heading.clone())
                    .min_w(0.0)
                    .tooltip(drift_heading),
            )
            .child(stats(
                "policy-grc-drift-metrics",
                [
                    metric_tile(
                        cx,
                        "policy-grc-drift-passrate",
                        "Pass Rate",
                        format!("{:.1}%", drift.current_pass_rate),
                        format!(
                            "Baseline {:.1}% ({delta_sign}{:.1}%)",
                            drift.baseline_pass_rate, drift.pass_rate_delta
                        ),
                        if drift.pass_rate_delta >= 0.0 {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                    metric_tile(
                        cx,
                        "policy-grc-drift-regressions",
                        "Regressions",
                        drift.regressions.len().to_string(),
                        format!("{} unchanged", drift.unchanged_count),
                        if drift.regressions.is_empty() {
                            Tone::Success
                        } else {
                            Tone::Danger
                        },
                    ),
                    metric_tile(
                        cx,
                        "policy-grc-drift-improvements",
                        "Improvements",
                        drift.improvements.len().to_string(),
                        format!(
                            "{} added · {} removed",
                            drift.added_controls.len(),
                            drift.removed_controls.len()
                        ),
                        Tone::Neutral,
                    ),
                ],
            ))
            .child(hairline_rows(
                cx,
                "policy-grc-drift-items",
                drift
                    .drift_items
                    .iter()
                    .enumerate()
                    .map(|(idx, item)| drift_item_row(cx, idx, item)),
            ));
    }

    // Section 2: TPRM Questionnaire Drafter
    if let Some(tprm) = &st.tprm_report {
        right_scroll = right_scroll
            .child(ui::divider(t))
            .child(ui::text::body_strong(
                t,
                format!(
                    "Evidence-Backed TPRM Questionnaire ({} question(s))",
                    tprm.total_questions
                ),
            ))
            .child(stats(
                "policy-grc-tprm-metrics",
                [
                    metric_tile(
                        cx,
                        "policy-grc-tprm-evidenced",
                        "Evidenced",
                        tprm.evidenced_count.to_string(),
                        "Verified BLAKE3 citations".to_string(),
                        Tone::Success,
                    ),
                    metric_tile(
                        cx,
                        "policy-grc-tprm-partial",
                        "Partially Evidenced",
                        tprm.partially_evidenced_count.to_string(),
                        "Needs supplemental evidence".to_string(),
                        Tone::Warning,
                    ),
                    metric_tile(
                        cx,
                        "policy-grc-tprm-missing",
                        "Not Evidenced",
                        tprm.not_evidenced_count.to_string(),
                        "Non-hallucination disclosure".to_string(),
                        if tprm.not_evidenced_count > 0 {
                            Tone::Danger
                        } else {
                            Tone::Success
                        },
                    ),
                ],
            ));

        let mut answers = Vec::with_capacity(tprm.answers.len());
        for (idx, ans) in tprm.answers.iter().enumerate() {
            let mut tags = wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(ui::tag(cx, ans.question_id.as_str(), Tone::Neutral))
                .child(ui::tag(
                    cx,
                    ans.status.label(),
                    tprm_status_tone(ans.status),
                ));
            for (ev_id, digest) in ans
                .matched_evidence_ids
                .iter()
                .zip(ans.evidence_digests.iter())
            {
                let cite = format!("{ev_id} · {}", truncate_chars(digest, 10));
                tags = tags.child(ui::tag(cx, cite, Tone::Neutral));
            }
            answers.push(
                col()
                    .key(format!("policy-grc-tprm-ans-{idx}"))
                    .w_full()
                    .align(Align::Start)
                    .gap(space::XS)
                    .child(tags)
                    .child(
                        ui::text::body_strong(t, ans.prompt.as_str())
                            .min_w(0.0)
                            .tooltip(ans.prompt.clone()),
                    )
                    .child(ui::text::body(t, ans.draft_response.as_str())),
            );
        }
        right_scroll = right_scroll.child(hairline_rows(cx, "policy-grc-tprm-answers", answers));
    }

    // Section 3: OWASP SAMM & NIST CSF 2.0 Maturity Scorecard
    if let Some(card) = &st.maturity_scorecard {
        let maturity_heading = format!(
            "OWASP SAMM & NIST CSF 2.0 Maturity Scorecard — {}",
            card.organization
        );
        right_scroll = right_scroll
            .child(ui::divider(t))
            .child(
                ui::text::body_strong(t, maturity_heading.clone())
                    .min_w(0.0)
                    .tooltip(maturity_heading),
            )
            .child(stats(
                "policy-grc-maturity-metrics",
                [
                    metric_tile(
                        cx,
                        "policy-grc-samm-overall",
                        "OWASP SAMM",
                        format!("{:.2} / 3.00", card.overall_samm_score),
                        card.samm_maturity_tier.clone(),
                        Tone::Neutral,
                    ),
                    metric_tile(
                        cx,
                        "policy-grc-csf-overall",
                        "NIST CSF 2.0",
                        format!("Tier {:.2} / 4.00", card.overall_csf_tier),
                        card.csf_maturity_tier.clone(),
                        Tone::Neutral,
                    ),
                    metric_tile(
                        cx,
                        "policy-grc-gaps-count",
                        "Prioritized Gaps",
                        card.gap_recommendations.len().to_string(),
                        format!("Assessed {}", card.assessment_date),
                        if card.gap_recommendations.is_empty() {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                ],
            ));

        let mut fn_grid = wrap_row()
            .key("policy-grc-maturity-functions")
            .gap(space::XS)
            .align(Align::Center);
        for (&func, &score) in &card.samm_per_function {
            fn_grid = fn_grid.child(ui::tag(
                cx,
                format!("SAMM {}: {score:.2}", func.display_name()),
                Tone::Neutral,
            ));
        }
        for (&func, &tier) in &card.csf_per_function {
            fn_grid = fn_grid.child(ui::tag(
                cx,
                format!("CSF {}: {tier:.2}", func.display_name()),
                Tone::Neutral,
            ));
        }
        right_scroll = right_scroll.child(fn_grid);

        let mut gaps = Vec::with_capacity(card.gap_recommendations.len());
        for (idx, gap) in card.gap_recommendations.iter().enumerate() {
            gaps.push(
                col()
                    .key(format!("policy-grc-maturity-gap-{idx}"))
                    .w_full()
                    .align(Align::Start)
                    .gap(space::XS)
                    .child(
                        wrap_row()
                            .gap(space::XS)
                            .align(Align::Center)
                            .child(ui::tag(
                                cx,
                                sentence_case(&gap.priority),
                                gap_priority_tone(&gap.priority),
                            ))
                            .child(ui::tag(cx, gap.framework.as_str(), Tone::Neutral))
                            .child(ui::tag(
                                cx,
                                format!(
                                    "{:.2} -> {:.2} (gap {:.2})",
                                    gap.current_score, gap.target_score, gap.gap
                                ),
                                Tone::Neutral,
                            ))
                            .child(
                                ui::text::body_strong(t, gap.function.as_str())
                                    .min_w(0.0)
                                    .tooltip(gap.function.clone()),
                            ),
                    )
                    .child(
                        ui::text::body(t, gap.recommendation.as_str()).color(t.colors.text_muted),
                    ),
            );
        }
        right_scroll = right_scroll.child(hairline_rows(cx, "policy-grc-maturity-gaps", gaps));
    }

    if st.drift_report.is_none() && st.tprm_report.is_none() && st.maturity_scorecard.is_none() {
        right_scroll = right_scroll.child(ui::empty_state(
            cx,
            "policy-grc-cm-empty",
            "No compliance results",
            Some("Fix the input JSON errors and click Evaluate GRC."),
            None,
        ));
    }

    let right_col = col()
        .key("policy-grc-cm-right")
        .child(ui::section_header(
            cx,
            "policy-grc-cm-right-head",
            "Control-Drift Diff, TPRM Drafts & Maturity Scorecard",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("policy-grc-cm-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(450.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("policy-grc-cm-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(320.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
}

fn drift_item_row(cx: &Cx, idx: usize, item: &ControlDriftItem) -> El<App> {
    let t = cx.theme();
    let from = item.baseline_status.map_or("—", ControlStatus::label);
    let to = item.current_status.map_or("—", ControlStatus::label);
    col()
        .key(format!("policy-grc-drift-item-{idx}"))
        .w_full()
        .align(Align::Start)
        .gap(space::XS)
        .child(
            wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    drift_kind_label(item.drift_kind),
                    drift_kind_tone(item.drift_kind),
                ))
                .child(ui::tag(cx, item.control_id.as_str(), Tone::Neutral))
                .child(ui::tag(cx, format!("{from} -> {to}"), Tone::Neutral))
                .child(
                    ui::text::body_strong(t, item.title.as_str())
                        .min_w(0.0)
                        .tooltip(item.title.clone()),
                ),
        )
        .child(ui::text::body(t, item.detail.as_str()).color(t.colors.text_muted))
}

// ---- Tab 4: Attestation & Board Export ----------------------------------------------------

fn view_attestation_export_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.policy_grc;

    let mut left_scroll = col()
        .key("policy-grc-export-left-scroll")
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
                        "policy-grc-attest-sample-demo",
                        "Load Redaction Demo",
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| {
                        s.policy_grc.attestation_input = sample_attestation_input_json(true);
                        run_attestation_export_action(s, true);
                    })
                    .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        "policy-grc-attest-sample-clean",
                        "Load Clean Sample",
                        Kind::Ghost,
                    )
                    .on_press(|s: &mut App, _| {
                        s.policy_grc.attestation_input = sample_attestation_input_json(false);
                        run_attestation_export_action(s, true);
                    })
                    .build(cx),
                ),
        )
        .child(
            ui::text::body(
                t,
                "Formal RetestAttestationInput JSON. Mandatory redaction gate scrubs API keys, credentials, and emails before computing the deterministic BLAKE3 attestation digest.",
            )
            .color(t.colors.text_muted),
        );

    if let Some(err) = &st.attestation_error {
        left_scroll = left_scroll
            .child(Banner::callout("policy-grc-attest-error", Tone::Danger, err.clone()).build(cx));
    }
    if let Some(err) = &st.export_error {
        left_scroll = left_scroll
            .child(Banner::callout("policy-grc-export-error", Tone::Danger, err.clone()).build(cx));
    }

    let left_col = col()
        .key("policy-grc-export-left")
        .child(ui::section_header(
            cx,
            "policy-grc-export-left-head",
            "Retest Attestation Input",
            std::iter::empty::<El<App>>(),
        ))
        .child(left_scroll)
        .child(ui::divider(t))
        .child(ui::code_editor(
            cx,
            "policy-grc-attest-input-code",
            CodeEditor::new(
                "policy-grc-attest-input",
                "RetestAttestationInput JSON",
                st.attestation_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.policy_grc.attestation_input = v),
        ));

    let fmt_fold = if size == Size::Compact {
        Size::Compact
    } else {
        Size::Wide
    };
    let format_switcher = ui::segmented(
        "policy-grc-export-fmt",
        "Export artifact format",
        EXPORT_FORMAT_LABELS,
    )
    .selected(Some(st.export_format.index()))
    .on_select(|s, _, idx| {
        s.policy_grc.export_format = ExportFormat::from_index(idx);
        s.policy_grc.export_format_open = false;
        render_active_export(s, false);
    })
    .fold(fmt_fold, st.export_format_open, |s, open| {
        s.policy_grc.export_format_open = open;
    })
    .build(cx);

    let mut right_scroll = col()
        .key("policy-grc-export-right-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(format_switcher);

    if let Some(att) = &st.attestation {
        let digest_short = truncate_chars(&att.attestation_digest_blake3, 18);
        let digest_copy = att.attestation_digest_blake3.clone();
        right_scroll = right_scroll
            .child(stats(
                "policy-grc-export-metrics",
                [
                    metric_tile(
                        cx,
                        "policy-grc-exp-redactions",
                        "Redaction Gate",
                        format!("{} scrubbed", att.redaction_count),
                        "Zero raw secrets/PII verified".to_string(),
                        Tone::Success,
                    ),
                    metric_tile(
                        cx,
                        "policy-grc-exp-digest",
                        "BLAKE3 Digest",
                        digest_short,
                        att.attestation_digest_blake3.clone(),
                        Tone::Neutral,
                    ),
                    metric_tile(
                        cx,
                        "policy-grc-exp-fixed",
                        "Verified Fixed",
                        format!("{} / {}", att.verified_fixed_count, att.total_findings),
                        format!(
                            "{} partial · {} open · {} accepted",
                            att.partially_mitigated_count,
                            att.still_open_count,
                            att.accepted_risk_count
                        ),
                        if att.still_open_count == 0 {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                ],
            ))
            .child(
                wrap_row()
                    .gap(space::XS)
                    .align(Align::Center)
                    .child(
                        ui::button(
                            cx,
                            "policy-grc-copy-digest",
                            "Copy Attestation Digest",
                            Kind::Quiet,
                        )
                        .icon(Builtin::Copy)
                        .on_press(move |s: &mut App, act: &mut Act| {
                            act.copy(digest_copy.clone());
                            s.toast(Tone::Success, "Copied BLAKE3 attestation digest.");
                        })
                        .build(cx),
                    )
                    .child(ui::tag(cx, att.client_org.as_str(), Tone::Neutral))
                    .child(ui::tag(
                        cx,
                        format!("{} -> {}", att.original_test_date, att.retest_date),
                        Tone::Neutral,
                    )),
            );
    }

    if let Some(preview) = &st.export_preview {
        let preview_editor = CodeEditor::new(
            "policy-grc-export-preview-editor",
            st.export_format.title(),
            preview.clone(),
        )
        .language(st.export_format.language())
        .read_only(true)
        .line_numbers(false)
        .min_height(220.0);

        right_scroll = right_scroll.child(
            col()
                .key("policy-grc-export-panel")
                .w_full()
                .gap(space::XS)
                .child(
                    ui::text::body_strong(t, st.export_format.title())
                        .min_w(0.0)
                        .tooltip(st.export_format.title().to_string()),
                )
                .child(col().w_full().h(240.0).child(ui::code_editor(
                    cx,
                    "policy-grc-export-preview-code",
                    preview_editor,
                ))),
        );
    } else {
        right_scroll = right_scroll.child(ui::empty_state(
            cx,
            "policy-grc-export-empty",
            "No redacted export rendered",
            Some("Fix any input JSON error and click Generate Export."),
            None,
        ));
    }

    if let Some(att) = &st.attestation
        && !att.findings.is_empty()
    {
        let mut reg_col = col()
            .key("policy-grc-retest-register")
            .w_full()
            .gap(space::SM)
            .child(ui::text::body_strong(
                t,
                format!("Retested Findings Register ({})", att.findings.len()),
            ));
        for (idx, f) in att.findings.iter().enumerate() {
            if idx > 0 {
                reg_col = reg_col.child(ui::divider(t));
            }
            let digest_short = truncate_chars(&f.verification_evidence_digest, 16);
            reg_col = reg_col.child(
                col()
                    .key(format!("policy-grc-retest-finding-{idx}"))
                    .w_full()
                    .gap(space::XXS)
                    .child(
                        wrap_row()
                            .gap(space::XS)
                            .align(Align::Center)
                            .child(ui::tag(cx, f.finding_id.as_str(), Tone::Neutral))
                            .child(ui::tag(cx, f.severity.as_str(), Tone::Neutral))
                            .child(ui::tag(
                                cx,
                                f.retest_status.label(),
                                retest_status_tone(f.retest_status),
                            )),
                    )
                    .child(
                        ui::text::body_strong(t, f.title.as_str())
                            .min_w(0.0)
                            .tooltip(f.title.clone()),
                    )
                    .child(
                        ui::text::caption(t, format!("Evidence digest: {digest_short}"))
                            .min_w(0.0)
                            .tooltip(f.verification_evidence_digest.clone()),
                    ),
            );
        }
        right_scroll = right_scroll.child(ui::divider(t)).child(reg_col);
    }

    // W19 Deterministic Workflow DAG Summary
    if let Some(wf) = &st.w19_workflow {
        let mut wf_col = col()
            .key("policy-grc-w19-dag")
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
                        "Workflow ID: {} — {} deterministic passive-locked DAG stages",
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
                    .key(format!("policy-grc-w19-node-{idx}"))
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
        .key("policy-grc-export-right")
        .child(ui::section_header(
            cx,
            "policy-grc-export-right-head",
            "Redacted Attestation, Board HTML & W19 DAG",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("policy-grc-export-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(450.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("policy-grc-export-body")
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use penta_core::{EventBus, WorkspaceStore};
    use penta_policy::ScopePolicy;
    use penta_proxy::abuse_control::run_abuse_control_test;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn tab1_policy_sspm_audits_vulnerable_and_hardened_samples_with_verified_receipt()
    -> Result<(), Box<dyn std::error::Error>> {
        let vuln_report = run_policy_sspm_from_inputs(
            &sample_opa_rego(false),
            &sample_kyverno_yaml(false),
            &sample_terraform_hcl(false),
            &sample_sspm_snapshots_json(false),
        )?;

        assert_eq!(vuln_report.artifacts_audited, 3);
        assert_eq!(vuln_report.snapshots_audited, 4);
        assert!(vuln_report.controls_failed >= 10);
        assert!(vuln_report.posture_score < 50);
        assert!(vuln_report.verify_receipt());
        assert_eq!(vuln_report.receipt_blake3.len(), 64);

        let pac_only =
            filter_policy_findings(&vuln_report.findings, DomainFilter::PolicyAsCode, "");
        let sspm_only = filter_policy_findings(&vuln_report.findings, DomainFilter::Sspm, "");
        let dt_only = filter_policy_findings(&vuln_report.findings, DomainFilter::DeviceTrust, "");
        assert!(!pac_only.is_empty());
        assert!(!sspm_only.is_empty());
        assert!(!dt_only.is_empty());

        let soc2_filtered =
            filter_policy_findings(&vuln_report.findings, DomainFilter::All, "soc2");
        assert!(!soc2_filtered.is_empty());

        let clean_report = run_policy_sspm_from_inputs(
            &sample_opa_rego(true),
            &sample_kyverno_yaml(true),
            &sample_terraform_hcl(true),
            &sample_sspm_snapshots_json(true),
        )?;
        assert_eq!(clean_report.posture_score, 100);
        assert_eq!(clean_report.controls_failed, 0);
        assert!(clean_report.findings.is_empty());
        assert!(clean_report.verify_receipt());
        Ok(())
    }

    #[test]
    fn tab2_ace_config_bounds_and_live_loopback_rate_limit_verification()
    -> Result<(), Box<dyn std::error::Error>> {
        // Reject max_requests exceeding MAX_ACE_REQUESTS
        let over_cap = build_ace_config(&AceFormDraft {
            scenario: AceScenarioKind::RateLimit,
            target_url: "http://127.0.0.1:8789/api",
            method: "GET",
            max_requests_raw: &(MAX_ACE_REQUESTS + 1).to_string(),
            min_delay_ms_raw: "0",
            block_statuses_raw: "429",
            block_markers_raw: "rate limit",
            body_template: "",
            stop_on_first_block: true,
        });
        assert!(over_cap.is_err());

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let counter = Arc::new(AtomicUsize::new(0));
            let server_counter = Arc::clone(&counter);

            let server = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let c = Arc::clone(&server_counter);
                    tokio::spawn(async move {
                        let mut buf = [0_u8; 2048];
                        let _ = stream.read(&mut buf).await;
                        let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                        let (status_line, body) = if n >= 3 {
                            ("HTTP/1.1 429 Too Many Requests", r#"{"error":"rate limit hit"}"#)
                        } else {
                            ("HTTP/1.1 200 OK", r#"{"ok":true}"#)
                        };
                        let resp = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });

            let target_url = format!("http://{addr}/api/v1/auth/login");
            let cfg = build_ace_config(&AceFormDraft {
                scenario: AceScenarioKind::RateLimit,
                target_url: &target_url,
                method: "POST",
                max_requests_raw: "6",
                min_delay_ms_raw: "0",
                block_statuses_raw: "429, 403, 423",
                block_markers_raw: "rate limit, locked",
                body_template: r#"{"attempt":{{seq}}}"#,
                stop_on_first_block: true,
            })?;

            let store = WorkspaceStore::open_in_memory()?;
            let bus = EventBus::new();

            // Fail-closed under passive_only_lock
            let allowed_policy =
                ScopePolicy::new(vec![addr.to_string()], vec![], true).for_operator();
            let locked_policy = allowed_policy.clone().with_passive_only_lock(true);
            let denied = run_abuse_control_test(&cfg, &locked_policy, &store, None, Some(&bus)).await;
            assert!(denied.is_err());

            // Fail-closed when out-of-scope
            let out_of_scope_policy =
                ScopePolicy::new(vec!["allowed.example".to_string()], vec![], false).for_operator();
            let oos =
                run_abuse_control_test(&cfg, &out_of_scope_policy, &store, None, Some(&bus)).await;
            assert!(oos.is_err());

            // In-scope live loopback run stops on probe #3 (HTTP 429)
            let report =
                run_abuse_control_test(&cfg, &allowed_policy, &store, None, Some(&bus)).await?;
            assert!(report.control_effective);
            assert_eq!(report.requests_sent, 3);
            assert_eq!(report.blocked_count, 1);
            assert_eq!(report.first_block_index, Some(2));
            assert_eq!(report.first_block_status, Some(429));
            assert_eq!(report.receipt_blake3.len(), 64);

            server.abort();
            Ok::<(), Box<dyn std::error::Error>>(())
        })?;
        Ok(())
    }

    #[test]
    fn tab3_compliance_drift_tprm_and_maturity_scorecard_compute_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let pair: DriftPairInput = serde_json::from_str(&sample_drift_pair_json())?;
        let drift = diff_compliance_snapshots(&pair.baseline, &pair.current)?;
        assert_eq!(drift.framework, ComplianceFramework::Soc2);
        assert_eq!(drift.regressions.len(), 1);
        assert_eq!(drift.improvements.len(), 2);
        assert_eq!(drift.added_controls.len(), 1);
        assert_eq!(drift.removed_controls.len(), 1);

        let bundle: TprmBundleInput = serde_json::from_str(&sample_tprm_bundle_json())?;
        let tprm = draft_tprm_questionnaire(&bundle.questions, &bundle.evidence)?;
        assert_eq!(tprm.total_questions, 3);
        assert_eq!(tprm.evidenced_count, 1);
        assert_eq!(tprm.partially_evidenced_count, 1);
        assert_eq!(tprm.not_evidenced_count, 1);
        assert!(!tprm.answers[0].evidence_digests.is_empty());

        let mat_in: MaturityScorecardInput = serde_json::from_str(&sample_maturity_input_json())?;
        let card = compute_maturity_scorecard(&mat_in)?;
        assert_eq!(card.samm_per_function.len(), 5);
        assert_eq!(card.csf_per_function.len(), 6);
        assert!(!card.gap_recommendations.is_empty());
        assert!(card.overall_samm_score > 0.0 && card.overall_samm_score <= 3.0);
        assert!(card.overall_csf_tier >= 1.0 && card.overall_csf_tier <= 4.0);
        Ok(())
    }

    #[test]
    fn tab4_retest_attestation_redacts_secrets_and_renders_markdown_html_and_board_report()
    -> Result<(), Box<dyn std::error::Error>> {
        let att_in: RetestAttestationInput =
            serde_json::from_str(&sample_attestation_input_json(true))?;
        let att = build_retest_attestation(&att_in)?;
        assert!(att.redaction_count >= 2);
        assert_eq!(att.attestation_digest_blake3.len(), 64);
        assert_eq!(att.verified_fixed_count, 2);
        assert_eq!(att.partially_mitigated_count, 1);
        assert_eq!(att.accepted_risk_count, 1);
        assert!(!att.scope_summary.contains("secops.demo@example.test"));
        assert!(
            !att.scope_summary
                .contains("sk-demoAttestSecretKey1234567890abcd")
        );

        let md = render_retest_attestation_markdown(&att)?;
        assert!(md.contains("# Formal Security Retest Attestation Letter"));
        assert!(md.contains(&att.attestation_digest_blake3));
        assert!(!md.contains("secops.demo@example.test"));
        assert!(!md.contains("sk-demoAttestSecretKey1234567890abcd"));

        let html = render_retest_attestation_html(&att)?;
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains(&att.attestation_digest_blake3));
        assert!(!html.contains("secops.demo@example.test"));
        assert!(!html.contains("sk-demoAttestSecretKey1234567890abcd"));

        let pair: DriftPairInput = serde_json::from_str(&sample_drift_pair_json())?;
        let mat_in: MaturityScorecardInput = serde_json::from_str(&sample_maturity_input_json())?;
        let card = compute_maturity_scorecard(&mat_in)?;
        let bundle: TprmBundleInput = serde_json::from_str(&sample_tprm_bundle_json())?;
        let tprm = draft_tprm_questionnaire(&bundle.questions, &bundle.evidence)?;
        let board_html = render_grc_board_report_html(&pair.current, &card, &tprm)?;
        assert!(board_html.contains("Board Security &amp; GRC Posture Report"));
        assert!(board_html.contains("OWASP SAMM"));
        assert!(board_html.contains("NIST CSF 2.0"));

        let w19 = find_builtin_workflow(W19_WORKFLOW_ID).ok_or("W19 workflow missing")?;
        assert!(w19.name.starts_with("W19"));
        assert!(w19.safety.passive_only_lock);

        let st = State::default();
        assert!(st.policy_report.is_some());
        assert!(st.drift_report.is_some());
        assert!(st.tprm_report.is_some());
        assert!(st.maturity_scorecard.is_some());
        assert!(st.attestation.is_some());
        assert!(st.export_preview.is_some());
        assert!(st.w19_workflow.is_some());
        assert_eq!(truncate_chars("αβγδεζηθ", 4), "αβγδ…");
        Ok(())
    }

    /// The Board report renders from the drift's current snapshot: a drift input that stops
    /// parsing must not leave the previous snapshot behind for the Board export to use.
    #[test]
    fn failed_drift_input_drops_the_snapshot_the_board_report_reads() {
        let mut st = State::default();
        assert!(st.drift_current_snapshot.is_some());
        st.drift_input = "{".to_string();
        assert_eq!(st.evaluate_compliance(), 1);
        assert!(st.drift_report.is_none());
        assert!(st.drift_current_snapshot.is_none());
        assert!(st.drift_error.is_some());
        assert!(st.tprm_report.is_some());
    }

    #[test]
    fn sentence_case_keeps_the_stored_word_and_capitalises_it() {
        assert_eq!(sentence_case("high"), "High");
        assert_eq!(sentence_case(""), "");
        assert_eq!(sentence_case("élevé"), "Élevé");
    }
}
