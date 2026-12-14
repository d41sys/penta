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
    ComplianceFramework, ComplianceSnapshot, ControlDriftKind, ControlDriftReport, ControlRecord,
    ControlStatus, MaturityScorecard, MaturityScorecardInput, NistCsfFunction,
    NistCsfFunctionScore, QuestionnaireAnswerStatus, QuestionnaireQuestion, RetestAttestation,
    RetestAttestationInput, RetestFindingRecord, RetestStatus, SammFunction, SammFunctionScore,
    TprmQuestionnaireReport, VerifiedEvidenceRecord, build_retest_attestation,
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
use weft::kit::{CodeEditor, MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col, row};

use crate::App;
use crate::panes::Pane;
use crate::ui::tool::{
    detail, note, option_row, preview, region, result_scroll, select_w, summary, tone_ink,
};
use crate::ui::{self, FadeScroll, Item, Kind, Tokens, grid, space};

const TAB_LABELS: [&str; 4] = [
    "Policy and SSPM",
    "Abuse control",
    "Compliance and maturity",
    "Attestation and export",
];

const POLICY_INPUT_LABELS: [&str; 4] = [
    "OPA Rego",
    "Kyverno YAML",
    "Terraform HCL",
    "SSPM snapshots",
];

const DOMAIN_FILTER_LABELS: [&str; 4] = ["All domains", "Policy as code", "SSPM", "Device trust"];

const ACE_SCENARIO_LABELS: [&str; 4] = [
    "Rate limiting",
    "Anti-scraping",
    "Credential lockout",
    "Business-logic replay",
];

const ACE_METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

const GRC_EDITOR_LABELS: [&str; 3] = ["Drift snapshots", "Vendor questionnaire", "SAMM and CSF"];

const EXPORT_FORMAT_LABELS: [&str; 3] = [
    "Attestation Markdown",
    "Attestation HTML",
    "Board report HTML",
];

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

    fn title(self) -> &'static str {
        match self {
            Self::AttestationMarkdown => "retest attestation letter, Markdown",
            Self::AttestationHtml => "retest attestation letter, HTML",
            Self::BoardReportHtml => "board security and GRC report, HTML",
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
    splits: ui::tool::Splits,
    policy_sel: usize,
    tprm_sel: usize,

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

            splits: ui::tool::Splits::default(),
            policy_sel: 0,
            tprm_sel: 0,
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
        AuditDomain::PolicyAsCode => "Policy as code",
        AuditDomain::Sspm => "SSPM",
        AuditDomain::DeviceTrust => "Device trust",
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

/// A title-case label the product returns (`"Partially Evidenced"`), in sentence case.
fn words(label: &str) -> String {
    sentence_case(&label.to_lowercase())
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
        WorkflowNodeKind::PolicyLock => "Policy lock",
        WorkflowNodeKind::WhiteBoxCorrelate => "Policy audit",
        WorkflowNodeKind::BaselineDiff => "SSPM baseline",
        WorkflowNodeKind::ProtectScan => "Redaction guard",
        WorkflowNodeKind::ExportReport => "GRC attestation",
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
    super::sections("policy-grc-tabs", TAB_LABELS, app.policy_grc.tab.index())
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.policy_grc.tab = PolicyGrcTab::from_index(index);
}

fn reset_compliance_samples(s: &mut App) {
    s.policy_grc.drift_input = sample_drift_pair_json();
    s.policy_grc.tprm_input = sample_tprm_bundle_json();
    s.policy_grc.maturity_input = sample_maturity_input_json();
    run_compliance_maturity_action(s, true);
}

/// Shows the board report built from the compliance results in the export section.
fn export_board_report_action(s: &mut App) {
    s.policy_grc.export_format = ExportFormat::BoardReportHtml;
    s.policy_grc.tab = PolicyGrcTab::AttestationExport;
    render_active_export(s, true);
}

/// The island header's actions (`panes::header_actions`). Compliance and maturity is a report,
/// so its evaluate, reset and export live here; the other sections are tools whose run sits on
/// their input's bar.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    if app.policy_grc.tab != PolicyGrcTab::ComplianceMaturity {
        return Vec::new();
    }
    vec![
        ui::chrome_button("policy-grc-cm-run", "Evaluate", Builtin::Play)
            .on_press(|s: &mut App, _| run_compliance_maturity_action(s, true))
            .build(cx)
            .tooltip("Evaluate the drift, questionnaire and maturity inputs"),
        ui::chrome_button("policy-grc-cm-reset", "Reset samples", Builtin::Refresh)
            .on_press(|s: &mut App, _| reset_compliance_samples(s))
            .build(cx)
            .tooltip("Reset the inputs to the samples"),
        ui::chrome_button(
            "policy-grc-cm-export",
            "Export board report",
            Builtin::Download,
        )
        .on_press(|s: &mut App, _| export_board_report_action(s))
        .build(cx)
        .tooltip("Export the board report as HTML"),
    ]
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::PolicyGrc);
    let body = match app.policy_grc.tab {
        PolicyGrcTab::PolicySspm => view_policy_sspm_tab(app, cx, width),
        PolicyGrcTab::AbuseControl => view_ace_tab(app, cx, width),
        PolicyGrcTab::ComplianceMaturity => view_compliance_maturity_tab(app, cx, width),
        PolicyGrcTab::AttestationExport => view_attestation_export_tab(app, cx, width),
    };
    col().key("policy-grc-root").w_full().h_full().child(body)
}

/// This pane's tool split, bound to its models.
fn tool(app: &App, cx: &Cx, key: &str, width: f32, input: El<App>, result: El<App>) -> El<App> {
    let h = app.below_toolbar(cx, Pane::PolicyGrc);
    app.policy_grc
        .splits
        .build(cx, key, (width, h), input, result, |s| {
            &mut s.policy_grc.splits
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

/// A copy button for a receipt or digest in a result header.
fn copy_button(
    cx: &Cx,
    key: &str,
    label: &str,
    text: Option<String>,
    done: &'static str,
) -> El<App> {
    ui::icon_button(cx, key, label, Builtin::Copy)
        .disabled(text.is_none())
        .on_press(move |s: &mut App, act: &mut Act| {
            if let Some(text) = &text {
                act.copy(text.clone());
                s.toast(Tone::Success, done);
            }
        })
        .build(cx)
}

// ---- Tab 1: Cloud Policy & SSPM -----------------------------------------------------------

fn load_policy_samples(s: &mut App, hardened: bool) {
    s.policy_grc.opa_input = sample_opa_rego(hardened);
    s.policy_grc.kyverno_input = sample_kyverno_yaml(hardened);
    s.policy_grc.terraform_input = sample_terraform_hcl(hardened);
    s.policy_grc.sspm_input = sample_sspm_snapshots_json(hardened);
    run_policy_sspm_action(s, true);
}

fn view_policy_sspm_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.policy_grc;

    let kind_select = ui::select("policy-grc-input-kind", "Artifact")
        .options(POLICY_INPUT_LABELS)
        .selected(Some(st.policy_input_kind.index()))
        .open(st.policy_input_open)
        .on_open(|s, open| s.policy_grc.policy_input_open = open)
        .on_choose(|s, idx| s.policy_grc.policy_input_kind = PolicyInputKind::from_index(idx))
        .max_w(180.0)
        .build(cx);
    let bar = ui::toolbar("policy-grc-policy-bar", st.splits.input_w(width))
        .start(Item::new(
            kind_select,
            select_w(t, &POLICY_INPUT_LABELS, 180.0),
        ))
        .end(run_item(cx, "policy-grc-audit-run", "Audit", false, |s| {
            run_policy_sspm_action(s, true);
        }))
        .more(
            MenuOption::new("Load vulnerable samples")
                .on_press(|s: &mut App, _| load_policy_samples(s, false)),
        )
        .more(
            MenuOption::new("Load hardened samples")
                .on_press(|s: &mut App, _| load_policy_samples(s, true)),
        )
        .build(app, cx);

    let (editor_key, editor_label, editor_value, editor_lang) = match st.policy_input_kind {
        PolicyInputKind::OpaRego => (
            "policy-grc-editor-opa",
            "OPA Rego policy",
            &st.opa_input,
            "rego",
        ),
        PolicyInputKind::KyvernoYaml => (
            "policy-grc-editor-kyverno",
            "Kyverno admission YAML",
            &st.kyverno_input,
            "yaml",
        ),
        PolicyInputKind::TerraformHcl => (
            "policy-grc-editor-terraform",
            "Terraform HCL and IAM",
            &st.terraform_input,
            "hcl",
        ),
        PolicyInputKind::SspmJson => (
            "policy-grc-editor-sspm",
            "SSPM and device-trust snapshots JSON",
            &st.sspm_input,
            "json",
        ),
    };
    let active_kind = st.policy_input_kind;
    let editor = CodeEditor::new(editor_key, editor_label, editor_value.as_str())
        .language(editor_lang)
        .on_change(move |s: &mut App, _, v| match active_kind {
            PolicyInputKind::OpaRego => s.policy_grc.opa_input = v,
            PolicyInputKind::KyvernoYaml => s.policy_grc.kyverno_input = v,
            PolicyInputKind::TerraformHcl => s.policy_grc.terraform_input = v,
            PolicyInputKind::SspmJson => s.policy_grc.sspm_input = v,
        });
    let input = region(
        "policy-grc-policy-left",
        t,
        bar,
        [ui::code_editor(cx, "policy-grc-policy-editor", editor)],
    );

    let rw = st.splits.result_w(width);
    let receipt = st.policy_report.as_ref().map(|r| r.receipt_blake3.clone());
    let trailing = vec![copy_button(
        cx,
        "policy-grc-copy-receipt",
        "Copy BLAKE3 receipt",
        receipt,
        "Copied the policy and SSPM receipt.",
    )];
    let mut scroll = result_scroll(cx, "policy-grc-policy-right-scroll");
    if let Some(err) = &st.policy_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-policy-error",
            err,
            |s: &mut App, _| run_policy_sspm_action(s, true),
        ));
    }
    match &st.policy_report {
        Some(report) => {
            let score_tone = if report.posture_score >= 90 {
                Tone::Success
            } else if report.posture_score >= 60 {
                Tone::Warning
            } else {
                Tone::Danger
            };
            let crit = report.count_by_severity(PolicySeverity::Critical);
            let high = report.count_by_severity(PolicySeverity::High);
            let verified = report.verify_receipt();
            scroll = scroll.child(summary(
                cx,
                "policy-grc-policy-metrics",
                [
                    (
                        "Posture",
                        format!("{} of 100", report.posture_score),
                        score_tone,
                    ),
                    (
                        "Controls passed",
                        format!(
                            "{} of {}",
                            report.controls_passed, report.controls_evaluated
                        ),
                        if report.controls_failed == 0 {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                    (
                        "Critical and high",
                        (crit + high).to_string(),
                        if crit + high > 0 {
                            Tone::Danger
                        } else {
                            Tone::Success
                        },
                    ),
                    (
                        "Artifacts",
                        report.artifacts_audited.to_string(),
                        Tone::Neutral,
                    ),
                    (
                        "Tenants",
                        report.snapshots_audited.to_string(),
                        Tone::Neutral,
                    ),
                    (
                        if verified {
                            "Receipt, verified"
                        } else {
                            "Receipt, failed verification"
                        },
                        report.receipt_blake3.clone(),
                        if verified {
                            Tone::Neutral
                        } else {
                            Tone::Danger
                        },
                    ),
                ],
            ));

            if report.findings.is_empty() {
                scroll = scroll.child(note(
                    cx,
                    "policy-grc-policy-clean",
                    &format!(
                        "Every policy-as-code, SSPM and device-trust control passed, posture {} of 100.",
                        report.posture_score
                    ),
                    None,
                ));
            } else {
                let domain_select = ui::select("policy-grc-domain-filter", "Domain")
                    .options(DOMAIN_FILTER_LABELS)
                    .selected(Some(st.domain_filter.index()))
                    .open(st.domain_filter_open)
                    .on_open(|s, open| s.policy_grc.domain_filter_open = open)
                    .on_choose(|s, idx| {
                        s.policy_grc.domain_filter = DomainFilter::from_index(idx);
                        s.policy_grc.policy_sel = 0;
                    })
                    .max_w(160.0)
                    .build(cx);
                let search_w = (rw
                    - 2.0 * Tokens::of(t).inset
                    - select_w(t, &DOMAIN_FILTER_LABELS, 160.0)
                    - Tokens::of(t).gap)
                    .clamp(160.0, 360.0);
                scroll = scroll.child(
                    ui::toolbar("policy-grc-filter-bar", rw)
                        .start(Item::new(
                            ui::field(
                                cx,
                                "policy-grc-findings-search",
                                "Filter by control, framework or resource",
                                st.findings_query.clone(),
                            )
                            .placeholder("Filter by control, framework or resource")
                            .on_change(|s: &mut App, _, v| {
                                s.policy_grc.findings_query = v;
                                s.policy_grc.policy_sel = 0;
                            })
                            .build(cx)
                            .w(search_w),
                            search_w,
                        ))
                        .end(Item::new(
                            domain_select,
                            select_w(t, &DOMAIN_FILTER_LABELS, 160.0),
                        ))
                        .build(app, cx),
                );
                let filtered =
                    filter_policy_findings(&report.findings, st.domain_filter, &st.findings_query);
                if filtered.is_empty() {
                    scroll = scroll.child(note(
                        cx,
                        "policy-grc-findings-none",
                        "No finding matches the domain or the filter.",
                        None,
                    ));
                } else {
                    let sel = st.policy_sel.min(filtered.len() - 1);
                    let lines = filtered
                        .iter()
                        .enumerate()
                        .map(|(idx, f)| {
                            let loc = match f.line {
                                Some(ln) => format!("{}:{ln}", f.resource),
                                None => f.resource.clone(),
                            };
                            grid::Line::new(
                                format!("policy-grc-finding-{idx}"),
                                vec![
                                    grid::words(
                                        &ink,
                                        policy_severity_label(f.severity),
                                        tone_ink(t, policy_severity_tone(f.severity)),
                                    ),
                                    grid::mono(&ink, f.control_id.as_str(), ink.body),
                                    grid::words(&ink, audit_domain_label(f.domain), ink.body),
                                    grid::words(&ink, f.title.as_str(), ink.body),
                                    grid::mono(&ink, loc, ink.body),
                                ],
                            )
                            .chosen(idx == sel, move |s: &mut App| s.policy_grc.policy_sel = idx)
                        })
                        .collect();
                    scroll = scroll.child(
                        grid::Table::new(
                            &grid::Ink::of(cx.theme()),
                            &[
                                grid::Col::text("Severity", 96.0),
                                grid::Col::text("Control", 120.0).drops(2),
                                grid::Col::text("Domain", 112.0).drops(1),
                                grid::Col::fill("Finding", 160.0),
                                grid::Col::text("Resource", 160.0).drops(3),
                            ],
                        )
                        .fit(rw)
                        .block("policy-grc-findings", lines),
                    );
                    if report.findings_truncated {
                        scroll = scroll.child(note(
                            cx,
                            "policy-grc-findings-truncated",
                            &format!(
                                "The audit stopped listing findings at {MAX_POLICY_FINDINGS}."
                            ),
                            None,
                        ));
                    }
                    if let Some(f) = filtered.get(sel) {
                        let refs = f.compliance_refs.join(", ");
                        scroll = scroll.child(detail(
                            cx,
                            "policy-grc-finding-detail",
                            &f.title,
                            &[
                                ("Evidence", &f.evidence),
                                ("Remediation", &f.remediation),
                                ("References", &refs),
                            ],
                        ));
                    }
                }
            }
        }
        None if st.policy_error.is_none() => {
            scroll = scroll.child(note(
                cx,
                "policy-grc-policy-empty",
                "Audit the policy, admission, Terraform and SSPM inputs to score the posture.",
                None,
            ));
        }
        None => {}
    }
    let result = result_region(cx, "policy-grc-policy-right", "Findings", trailing, scroll);
    tool(app, cx, "policy-grc-policy-body", width, input, result)
}

// ---- Tab 2: Abuse Control (ACE) -----------------------------------------------------------

fn view_ace_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.policy_grc;

    let scenario_select = ui::select("policy-grc-ace-scenario", "Scenario")
        .options(ACE_SCENARIO_LABELS)
        .selected(Some(st.ace_scenario_idx))
        .open(st.ace_scenario_open)
        .on_open(|s, open| s.policy_grc.ace_scenario_open = open)
        .on_choose(apply_ace_scenario_preset)
        .max_w(200.0)
        .build(cx);
    let bar = ui::toolbar("policy-grc-ace-bar", st.splits.input_w(width))
        .start(Item::new(
            scenario_select,
            select_w(t, &ACE_SCENARIO_LABELS, 200.0),
        ))
        .end(run_item(
            cx,
            "policy-grc-ace-run",
            if st.ace_running {
                "Probing…"
            } else {
                "Probe"
            },
            st.ace_running,
            run_ace_test_action,
        ))
        .build(app, cx);

    let method_select = ui::select("policy-grc-ace-method", "HTTP method")
        .options(ACE_METHODS)
        .selected(Some(st.ace_method_idx))
        .open(st.ace_method_open)
        .on_open(|s, open| s.policy_grc.ace_method_open = open)
        .on_choose(|s, idx| s.policy_grc.ace_method_idx = idx)
        .max_w(120.0)
        .build(cx);
    let form = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "policy-grc-ace-left-scroll", ui::Surface::Island)
        .pad_xy(0.0, tk.gap)
        .child(option_row(
            cx,
            "policy-grc-ace-method-row",
            "Method",
            row().child(method_select),
        ))
        .child(option_row(
            cx,
            "policy-grc-ace-url-row",
            "Target URL",
            ui::field(
                cx,
                "policy-grc-ace-url",
                "Scoped target URL",
                st.ace_target_url.clone(),
            )
            .placeholder("http:// or https:// inside the scope")
            .on_change(|s: &mut App, a, v| {
                s.policy_grc.ace_target_url = v;
                // Only an action reads the text: the view has nothing to redraw.
                a.view_unchanged();
            })
            .build(cx),
        ))
        .child(option_row(
            cx,
            "policy-grc-ace-max-req-row",
            "Requests",
            ui::field(
                cx,
                "policy-grc-ace-max-req",
                "Most requests to send",
                st.ace_max_requests.clone(),
            )
            .placeholder(format!("1 to {MAX_ACE_REQUESTS}"))
            .on_change(|s: &mut App, a, v| {
                s.policy_grc.ace_max_requests = v;
                // Only an action reads the text: the view has nothing to redraw.
                a.view_unchanged();
            })
            .build(cx),
        ))
        .child(option_row(
            cx,
            "policy-grc-ace-delay-row",
            "Delay ms",
            ui::field(
                cx,
                "policy-grc-ace-delay",
                "Delay between requests in ms",
                st.ace_min_delay_ms.clone(),
            )
            .placeholder(format!("0 to {MAX_ACE_DELAY_MS}"))
            .on_change(|s: &mut App, a, v| {
                s.policy_grc.ace_min_delay_ms = v;
                // Only an action reads the text: the view has nothing to redraw.
                a.view_unchanged();
            })
            .build(cx),
        ))
        .child(option_row(
            cx,
            "policy-grc-ace-statuses-row",
            "Block status",
            ui::field(
                cx,
                "policy-grc-ace-statuses",
                "HTTP statuses that mean blocked",
                st.ace_block_statuses.clone(),
            )
            .placeholder("429, 403, 423")
            .on_change(|s: &mut App, a, v| {
                s.policy_grc.ace_block_statuses = v;
                // Only an action reads the text: the view has nothing to redraw.
                a.view_unchanged();
            })
            .build(cx),
        ))
        .child(option_row(
            cx,
            "policy-grc-ace-markers-row",
            "Block words",
            ui::field(
                cx,
                "policy-grc-ace-markers",
                "Response words that mean blocked",
                st.ace_block_markers.clone(),
            )
            .placeholder("rate limit, locked, too many requests")
            .on_change(|s: &mut App, a, v| {
                s.policy_grc.ace_block_markers = v;
                // Only an action reads the text: the view has nothing to redraw.
                a.view_unchanged();
            })
            .build(cx),
        ))
        .child(option_row(
            cx,
            "policy-grc-ace-options-row",
            "Options",
            row().child(
                ui::chip_toggle(
                    cx,
                    "policy-grc-ace-stop-first",
                    "Stop on first block",
                    st.ace_stop_on_first_block,
                )
                .on_change(|s: &mut App, _, on| s.policy_grc.ace_stop_on_first_block = on)
                .build(cx),
            ),
        ))
        .child(
            col()
                .key("policy-grc-ace-body-row")
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, tk.gap)
                .child(
                    ui::text_area(
                        "policy-grc-ace-body-tpl",
                        "Request body template",
                        st.ace_body_template.clone(),
                    )
                    .placeholder("Optional JSON body; {{seq}} becomes the probe number")
                    .mono()
                    .min_height(96.0)
                    .on_change(|s: &mut App, a, v| {
                        s.policy_grc.ace_body_template = v;
                        // Only an action reads the text: the view has nothing to redraw.
                        a.view_unchanged();
                    })
                    .build(cx),
                ),
        );
    let input = region("policy-grc-ace-left", t, bar, [form]);

    let rw = st.splits.result_w(width);
    let mut trailing = Vec::new();
    let mut scroll = result_scroll(cx, "policy-grc-ace-right-scroll");
    if st.ace_running {
        scroll = scroll.child(note(
            cx,
            "policy-grc-ace-running",
            "Sending the probes through the scope, the pinned resolver and the pacer…",
            None,
        ));
    }
    if let Some(err) = &st.ace_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-ace-error",
            err,
            |s: &mut App, _| run_ace_test_action(s),
        ));
    }
    match &st.ace_report {
        Some(report) => {
            trailing.push(ui::tag(
                cx,
                if report.control_effective {
                    "Control effective"
                } else {
                    "Control not observed"
                },
                if report.control_effective {
                    Tone::Success
                } else {
                    Tone::Warning
                },
            ));
            let first_block = match (report.first_block_index, report.first_block_status) {
                (Some(idx), Some(status)) => format!("Probe {} (HTTP {status})", idx + 1),
                _ => "None".to_string(),
            };
            scroll = scroll
                .child(summary(
                    cx,
                    "policy-grc-ace-metrics",
                    [
                        (
                            "Scenario",
                            report.scenario.display_name().to_string(),
                            Tone::Neutral,
                        ),
                        (
                            "Blocked",
                            format!("{} of {}", report.blocked_count, report.requests_sent),
                            if report.blocked_count > 0 {
                                Tone::Success
                            } else {
                                Tone::Warning
                            },
                        ),
                        ("First block", first_block, Tone::Neutral),
                        ("p50", format!("{} ms", report.p50_ms), Tone::Neutral),
                        ("p95", format!("{} ms", report.p95_ms), Tone::Neutral),
                        ("Target", report.target_url_redacted.clone(), Tone::Neutral),
                        ("Receipt", report.receipt_blake3.clone(), Tone::Neutral),
                    ],
                ))
                .child(note(cx, "policy-grc-ace-verdict", &report.summary, None));
            let lines = report
                .probes
                .iter()
                .map(|probe| {
                    let tone = if probe.blocked {
                        Tone::Success
                    } else {
                        Tone::Neutral
                    };
                    grid::Line::new(
                        format!("policy-grc-ace-probe-{}", probe.index),
                        vec![
                            grid::figure(&ink, (probe.index + 1).to_string()),
                            grid::figure(&ink, probe.status_code.to_string()),
                            grid::words(
                                &ink,
                                if probe.blocked { "Blocked" } else { "Passed" },
                                tone_ink(t, tone),
                            ),
                            grid::figure(&ink, format!("{} ms", probe.latency_ms)),
                            grid::words(
                                &ink,
                                probe
                                    .block_indicator
                                    .as_deref()
                                    .unwrap_or("No block indicator"),
                                ink.body,
                            ),
                            grid::figure(&ink, format!("#{}", probe.traffic_id)),
                        ],
                    )
                })
                .collect();
            scroll = scroll
                .child(table_head(cx, "policy-grc-ace-probes-head", "Probes"))
                .child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::num("Probe", 56.0),
                            grid::Col::num("Status", 64.0),
                            grid::Col::text("Result", 80.0),
                            grid::Col::num("Latency", 80.0).drops(2),
                            grid::Col::fill("Indicator", 160.0),
                            grid::Col::num("Traffic", 72.0).drops(1),
                        ],
                    )
                    .fit(rw)
                    .block("policy-grc-ace-probes", lines),
                );
        }
        None if !st.ace_running && st.ace_error.is_none() => {
            scroll = scroll.child(note(
                cx,
                "policy-grc-ace-empty",
                &format!(
                    "Probe an in-scope endpoint to check that the control blocks abuse. At most {MAX_ACE_REQUESTS} requests go out, through the workspace scope and pacer."
                ),
                Some(
                    ui::button(cx, "policy-grc-ace-empty-run", "Probe", Kind::Quiet)
                        .on_press(|s: &mut App, _| run_ace_test_action(s))
                        .build(cx),
                ),
            ));
        }
        None => {}
    }
    let receipt = st.ace_report.as_ref().map(|r| r.receipt_blake3.clone());
    trailing.push(copy_button(
        cx,
        "policy-grc-ace-copy",
        "Copy BLAKE3 receipt",
        receipt,
        "Copied the abuse control receipt.",
    ));
    let result = result_region(
        cx,
        "policy-grc-ace-right",
        "Control check",
        trailing,
        scroll,
    );
    tool(app, cx, "policy-grc-ace-body", width, input, result)
}

// ---- Tab 3: Compliance & Maturity ---------------------------------------------------------

fn view_compliance_maturity_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.policy_grc;

    let section_select = ui::select("policy-grc-cm-editor-kind", "Input")
        .options(GRC_EDITOR_LABELS)
        .selected(Some(st.grc_input_section.index()))
        .open(st.grc_input_open)
        .on_open(|s, open| s.policy_grc.grc_input_open = open)
        .on_choose(|s, idx| s.policy_grc.grc_input_section = GrcInputSection::from_index(idx))
        .max_w(180.0)
        .build(cx);
    let bar = ui::toolbar("policy-grc-cm-bar", st.splits.input_w(width))
        .start(Item::new(
            section_select,
            select_w(t, &GRC_EDITOR_LABELS, 180.0),
        ))
        .build(app, cx);
    let (editor_key, editor_label, editor_value) = match st.grc_input_section {
        GrcInputSection::Drift => (
            "policy-grc-drift-editor",
            "Baseline and current compliance snapshot JSON",
            &st.drift_input,
        ),
        GrcInputSection::Tprm => (
            "policy-grc-tprm-editor",
            "Questionnaire and verified evidence JSON",
            &st.tprm_input,
        ),
        GrcInputSection::Maturity => (
            "policy-grc-maturity-editor",
            "OWASP SAMM and NIST CSF 2.0 scorecard input JSON",
            &st.maturity_input,
        ),
    };
    let active_section = st.grc_input_section;
    let editor = CodeEditor::new(editor_key, editor_label, editor_value.as_str())
        .language("json")
        .on_change(move |s: &mut App, _, v| match active_section {
            GrcInputSection::Drift => s.policy_grc.drift_input = v,
            GrcInputSection::Tprm => s.policy_grc.tprm_input = v,
            GrcInputSection::Maturity => s.policy_grc.maturity_input = v,
        });
    let input = region(
        "policy-grc-cm-left",
        t,
        bar,
        [ui::code_editor(cx, "policy-grc-cm-editor", editor)],
    );

    let rw = st.splits.result_w(width);
    let mut scroll = result_scroll(cx, "policy-grc-cm-right-scroll");
    // Control drift.
    scroll = scroll.child(table_head(cx, "policy-grc-drift-head", "Control drift"));
    if let Some(err) = &st.drift_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-drift-error",
            err,
            |s: &mut App, _| run_compliance_maturity_action(s, true),
        ));
    }
    if let Some(drift) = &st.drift_report {
        scroll = scroll.child(summary(
            cx,
            "policy-grc-drift-metrics",
            [
                (
                    "Framework",
                    drift.framework.display_name().to_string(),
                    Tone::Neutral,
                ),
                (
                    "Snapshots",
                    format!(
                        "{} to {}",
                        drift.baseline_snapshot_id, drift.current_snapshot_id
                    ),
                    Tone::Neutral,
                ),
                (
                    "Pass rate",
                    format!(
                        "{:.1}% ({:+.1})",
                        drift.current_pass_rate, drift.pass_rate_delta
                    ),
                    if drift.pass_rate_delta >= 0.0 {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
                (
                    "Regressions",
                    drift.regressions.len().to_string(),
                    if drift.regressions.is_empty() {
                        Tone::Success
                    } else {
                        Tone::Danger
                    },
                ),
                (
                    "Improvements",
                    drift.improvements.len().to_string(),
                    Tone::Neutral,
                ),
                (
                    "Unchanged",
                    drift.unchanged_count.to_string(),
                    Tone::Neutral,
                ),
            ],
        ));
        if drift.drift_items.is_empty() {
            scroll = scroll.child(note(
                cx,
                "policy-grc-drift-none",
                "No control changed between the snapshots.",
                None,
            ));
        } else {
            let lines = drift
                .drift_items
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    let from = item
                        .baseline_status
                        .map_or_else(|| "None".to_string(), |s| words(s.label()));
                    let to = item
                        .current_status
                        .map_or_else(|| "none".to_string(), |s| s.label().to_lowercase());
                    grid::Line::new(
                        format!("policy-grc-drift-item-{idx}"),
                        vec![
                            grid::words(
                                &ink,
                                drift_kind_label(item.drift_kind),
                                tone_ink(t, drift_kind_tone(item.drift_kind)),
                            ),
                            grid::mono(&ink, item.control_id.as_str(), ink.body),
                            grid::words(&ink, format!("{from} to {to}"), ink.body),
                            grid::words(&ink, item.title.as_str(), ink.body),
                            grid::words(&ink, item.detail.as_str(), ink.body),
                        ],
                    )
                })
                .collect();
            scroll = scroll.child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text("Change", 96.0),
                        grid::Col::text("Control", 112.0).drops(2),
                        grid::Col::text("Status", 160.0).drops(3),
                        grid::Col::fill("Control title", 160.0),
                        grid::Col::fill("Detail", 160.0).drops(1),
                    ],
                )
                .fit(rw)
                .block("policy-grc-drift-items", lines),
            );
        }
    }

    // Vendor questionnaire.
    scroll = scroll.child(table_head(
        cx,
        "policy-grc-tprm-head",
        "Vendor questionnaire",
    ));
    if let Some(err) = &st.tprm_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-tprm-error",
            err,
            |s: &mut App, _| run_compliance_maturity_action(s, true),
        ));
    }
    if let Some(tprm) = &st.tprm_report {
        scroll = scroll.child(summary(
            cx,
            "policy-grc-tprm-metrics",
            [
                ("Questions", tprm.total_questions.to_string(), Tone::Neutral),
                ("Evidenced", tprm.evidenced_count.to_string(), Tone::Success),
                (
                    "Partly evidenced",
                    tprm.partially_evidenced_count.to_string(),
                    if tprm.partially_evidenced_count > 0 {
                        Tone::Warning
                    } else {
                        Tone::Neutral
                    },
                ),
                (
                    "Not evidenced",
                    tprm.not_evidenced_count.to_string(),
                    if tprm.not_evidenced_count > 0 {
                        Tone::Danger
                    } else {
                        Tone::Success
                    },
                ),
            ],
        ));
        if !tprm.answers.is_empty() {
            let sel = st.tprm_sel.min(tprm.answers.len() - 1);
            let lines = tprm
                .answers
                .iter()
                .enumerate()
                .map(|(idx, ans)| {
                    grid::Line::new(
                        format!("policy-grc-tprm-ans-{idx}"),
                        vec![
                            grid::mono(&ink, ans.question_id.as_str(), ink.body),
                            grid::words(
                                &ink,
                                words(ans.status.label()),
                                tone_ink(t, tprm_status_tone(ans.status)),
                            ),
                            grid::words(&ink, ans.prompt.as_str(), ink.body),
                            grid::figure(&ink, ans.matched_evidence_ids.len().to_string()),
                        ],
                    )
                    .chosen(idx == sel, move |s: &mut App| s.policy_grc.tprm_sel = idx)
                })
                .collect();
            scroll = scroll.child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text("Question", 96.0).drops(1),
                        grid::Col::text("Status", 136.0),
                        grid::Col::fill("Prompt", 160.0),
                        grid::Col::num("Evidence", 80.0).drops(2),
                    ],
                )
                .fit(rw)
                .block("policy-grc-tprm-answers", lines),
            );
            if let Some(ans) = tprm.answers.get(sel) {
                let cites = ans
                    .matched_evidence_ids
                    .iter()
                    .zip(ans.evidence_digests.iter())
                    .map(|(id, digest)| format!("{id} ({digest})"))
                    .collect::<Vec<_>>()
                    .join("\n");
                scroll = scroll.child(detail(
                    cx,
                    "policy-grc-tprm-detail",
                    &ans.prompt,
                    &[("Draft answer", &ans.draft_response), ("Evidence", &cites)],
                ));
            }
        }
    }

    // Maturity.
    scroll = scroll.child(table_head(cx, "policy-grc-maturity-head", "Maturity"));
    if let Some(err) = &st.maturity_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-maturity-error",
            err,
            |s: &mut App, _| run_compliance_maturity_action(s, true),
        ));
    }
    if let Some(card) = &st.maturity_scorecard {
        scroll = scroll.child(summary(
            cx,
            "policy-grc-maturity-metrics",
            [
                ("Organization", card.organization.clone(), Tone::Neutral),
                (
                    "OWASP SAMM",
                    format!(
                        "{:.2} of 3, {}",
                        card.overall_samm_score, card.samm_maturity_tier
                    ),
                    Tone::Neutral,
                ),
                (
                    "NIST CSF 2.0",
                    format!(
                        "Tier {:.2} of 4, {}",
                        card.overall_csf_tier, card.csf_maturity_tier
                    ),
                    Tone::Neutral,
                ),
                (
                    "Gaps",
                    card.gap_recommendations.len().to_string(),
                    if card.gap_recommendations.is_empty() {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
                ("Assessed", card.assessment_date.to_string(), Tone::Neutral),
            ],
        ));
        let samm = card.samm_per_function.iter().map(|(func, score)| {
            (
                "SAMM",
                func.display_name().to_string(),
                format!("{score:.2} of 3"),
            )
        });
        let csf = card.csf_per_function.iter().map(|(func, tier)| {
            (
                "CSF 2.0",
                func.display_name().to_string(),
                format!("{tier:.2} of 4"),
            )
        });
        let lines = samm
            .chain(csf)
            .enumerate()
            .map(|(idx, (framework, func, score))| {
                grid::Line::new(
                    format!("policy-grc-maturity-fn-{idx}"),
                    vec![
                        grid::words(&ink, framework, ink.body),
                        grid::words(&ink, func, ink.body),
                        grid::figure(&ink, score),
                    ],
                )
            })
            .collect();
        scroll = scroll.child(
            grid::Table::new(
                &grid::Ink::of(cx.theme()),
                &[
                    grid::Col::text("Framework", 96.0),
                    grid::Col::fill("Function", 160.0),
                    grid::Col::num("Score", 96.0),
                ],
            )
            .fit(rw)
            .block("policy-grc-maturity-functions", lines),
        );
        if !card.gap_recommendations.is_empty() {
            let lines = card
                .gap_recommendations
                .iter()
                .enumerate()
                .map(|(idx, gap)| {
                    grid::Line::new(
                        format!("policy-grc-maturity-gap-{idx}"),
                        vec![
                            grid::words(
                                &ink,
                                sentence_case(&gap.priority),
                                tone_ink(t, gap_priority_tone(&gap.priority)),
                            ),
                            grid::words(&ink, gap.framework.as_str(), ink.body),
                            grid::words(&ink, gap.function.as_str(), ink.body),
                            grid::figure(
                                &ink,
                                format!("{:.2} to {:.2}", gap.current_score, gap.target_score),
                            ),
                            grid::words(&ink, gap.recommendation.as_str(), ink.body),
                        ],
                    )
                })
                .collect();
            scroll = scroll
                .child(table_head(
                    cx,
                    "policy-grc-maturity-gaps-head",
                    "Maturity gaps",
                ))
                .child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::text("Priority", 80.0),
                            grid::Col::text("Framework", 96.0).drops(2),
                            grid::Col::text("Function", 120.0).drops(1),
                            grid::Col::num("Score", 112.0).drops(3),
                            grid::Col::fill("Recommendation", 160.0),
                        ],
                    )
                    .fit(rw)
                    .block("policy-grc-maturity-gaps", lines),
                );
        }
    }

    if st.drift_report.is_none()
        && st.tprm_report.is_none()
        && st.maturity_scorecard.is_none()
        && st.drift_error.is_none()
        && st.tprm_error.is_none()
        && st.maturity_error.is_none()
    {
        scroll = scroll.child(note(
            cx,
            "policy-grc-cm-empty",
            "Evaluate the inputs to build the compliance report.",
            None,
        ));
    }

    let result = result_region(
        cx,
        "policy-grc-cm-right",
        "Compliance report",
        Vec::new(),
        scroll,
    );
    tool(app, cx, "policy-grc-cm-body", width, input, result)
}

// ---- Tab 4: Attestation & Board Export ----------------------------------------------------

fn view_attestation_export_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.policy_grc;

    let bar = ui::toolbar("policy-grc-export-bar", st.splits.input_w(width))
        .start(bar_title(cx, "Retest attestation"))
        .end(run_item(
            cx,
            "policy-grc-export-run",
            "Generate",
            false,
            |s| {
                run_attestation_export_action(s, true);
            },
        ))
        .more(
            MenuOption::new("Load sample with secrets to redact").on_press(|s: &mut App, _| {
                s.policy_grc.attestation_input = sample_attestation_input_json(true);
                run_attestation_export_action(s, true);
            }),
        )
        .more(
            MenuOption::new("Load clean sample").on_press(|s: &mut App, _| {
                s.policy_grc.attestation_input = sample_attestation_input_json(false);
                run_attestation_export_action(s, true);
            }),
        )
        .build(app, cx);
    let input = region(
        "policy-grc-export-left",
        t,
        bar,
        [ui::code_editor(
            cx,
            "policy-grc-attest-input-code",
            CodeEditor::new(
                "policy-grc-attest-input",
                "Retest attestation input JSON",
                st.attestation_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.policy_grc.attestation_input = v),
        )],
    );

    let rw = st.splits.result_w(width);
    let export_title = st.export_format.title();
    let trailing = vec![
        ui::select("policy-grc-export-fmt", "Export format")
            .options(EXPORT_FORMAT_LABELS)
            .selected(Some(st.export_format.index()))
            .open(st.export_format_open)
            .on_open(|s, open| s.policy_grc.export_format_open = open)
            .on_choose(|s, idx| {
                s.policy_grc.export_format = ExportFormat::from_index(idx);
                render_active_export(s, false);
            })
            .max_w(180.0)
            .build(cx),
        ui::icon_button(cx, "policy-grc-export-copy", "Copy export", Builtin::Copy)
            .disabled(st.export_preview.is_none())
            .on_press(move |s: &mut App, act: &mut Act| {
                if let Some(content) = &s.policy_grc.export_preview {
                    act.copy(content.clone());
                    s.toast(Tone::Success, format!("Copied the {export_title}."));
                }
            })
            .build(cx),
    ];

    let mut scroll = result_scroll(cx, "policy-grc-export-right-scroll");
    if let Some(err) = &st.attestation_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-attest-error",
            err,
            |s: &mut App, _| run_attestation_export_action(s, true),
        ));
    }
    if let Some(err) = &st.export_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-export-error",
            err,
            |s: &mut App, _| render_active_export(s, true),
        ));
    }
    if let Some(att) = &st.attestation {
        scroll = scroll.child(ui::section_header(
            cx,
            "policy-grc-attestation-head",
            "Attestation",
            [copy_button(
                cx,
                "policy-grc-copy-digest",
                "Copy BLAKE3 digest",
                Some(att.attestation_digest_blake3.clone()),
                "Copied the attestation digest.",
            )],
        ));
        scroll = scroll.child(summary(
            cx,
            "policy-grc-export-metrics",
            [
                ("Client", att.client_org.clone(), Tone::Neutral),
                (
                    "Retest",
                    format!("{} to {}", att.original_test_date, att.retest_date),
                    Tone::Neutral,
                ),
                ("Redactions", att.redaction_count.to_string(), Tone::Neutral),
                (
                    "Verified fixed",
                    format!("{} of {}", att.verified_fixed_count, att.total_findings),
                    if att.still_open_count == 0 {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
                (
                    "Partly mitigated",
                    att.partially_mitigated_count.to_string(),
                    Tone::Neutral,
                ),
                (
                    "Still open",
                    att.still_open_count.to_string(),
                    if att.still_open_count > 0 {
                        Tone::Danger
                    } else {
                        Tone::Neutral
                    },
                ),
                (
                    "Accepted risk",
                    att.accepted_risk_count.to_string(),
                    Tone::Neutral,
                ),
                (
                    "BLAKE3",
                    att.attestation_digest_blake3.clone(),
                    Tone::Neutral,
                ),
            ],
        ));
    }
    match &st.export_preview {
        Some(text) => {
            scroll = scroll
                .child(table_head(cx, "policy-grc-export-panel-head", "Preview"))
                .child(preview(cx, "policy-grc-export-panel", text));
        }
        None if st.export_error.is_none() && st.attestation_error.is_none() => {
            scroll = scroll.child(note(
                cx,
                "policy-grc-export-empty",
                "Generate the export to preview it here, redacted.",
                None,
            ));
        }
        None => {}
    }

    if let Some(att) = &st.attestation
        && !att.findings.is_empty()
    {
        let lines = att
            .findings
            .iter()
            .enumerate()
            .map(|(idx, f)| {
                grid::Line::new(
                    format!("policy-grc-retest-finding-{idx}"),
                    vec![
                        grid::mono(&ink, f.finding_id.as_str(), ink.body),
                        grid::words(&ink, sentence_case(&f.severity), ink.body),
                        grid::words(
                            &ink,
                            words(f.retest_status.label()),
                            tone_ink(t, retest_status_tone(f.retest_status)),
                        ),
                        grid::words(&ink, f.title.as_str(), ink.body),
                        grid::mono(&ink, f.verification_evidence_digest.as_str(), ink.body),
                    ],
                )
            })
            .collect();
        scroll = scroll
            .child(table_head(
                cx,
                "policy-grc-retest-head",
                "Retested findings",
            ))
            .child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text("Finding", 112.0).drops(2),
                        grid::Col::text("Severity", 88.0),
                        grid::Col::text("Status", 136.0),
                        grid::Col::fill("Title", 160.0),
                        grid::Col::text("Evidence digest", 140.0).drops(1),
                    ],
                )
                .fit(rw)
                .block("policy-grc-retest-register", lines),
            );
    }

    if let Some(wf) = &st.w19_workflow {
        let lines = wf
            .nodes
            .iter()
            .enumerate()
            .map(|(idx, node)| {
                grid::Line::new(
                    format!("policy-grc-w19-node-{idx}"),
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
            .child(table_head(cx, "policy-grc-w19-head", &wf.name))
            .child(summary(
                cx,
                "policy-grc-w19-facts",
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
                .block("policy-grc-w19-dag", lines),
            );
    }

    let result = result_region(cx, "policy-grc-export-right", "Export", trailing, scroll);
    tool(app, cx, "policy-grc-export-body", width, input, result)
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
