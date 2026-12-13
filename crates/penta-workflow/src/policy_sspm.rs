//! Bounded Linear-Time Cloud Policy-as-Code & SSPM / Device-Trust Auditor (`W19`).
//!
//! Pure Rust, deterministic, zero-regex-backtracking security posture auditors:
//! - **Cloud Policy-as-Code Static Auditor** ([`audit_policy_as_code`]):
//!   - **OPA / Rego** ([`PolicyArtifactKind::OpaRego`]): default-allow policies, missing
//!     fail-closed `default allow := false`, wildcard/unconditional admin bypasses, and
//!     unguarded JWT/header/input claims.
//!   - **Kyverno / Kubernetes Admission YAML** ([`PolicyArtifactKind::KyvernoYaml`]):
//!     `privileged: true`, `hostNetwork: true`, `hostPID: true`,
//!     `allowPrivilegeEscalation: true`, `runAsNonRoot: false`, missing
//!     `validationFailureAction: Enforce` (audit-only mode), wildcard RBAC verbs/resources
//!     (`"*"`), and mutable `:latest` container image tags.
//!   - **Terraform / HCL & IAM** ([`PolicyArtifactKind::TerraformHcl`]): public storage
//!     ACLs / disabled public access blocks, open `0.0.0.0/0` or `::/0` SSH (`22`) / RDP
//!     (`3389`) ingress, wildcard IAM `"Action": "*"` + `"Resource": "*"`, unencrypted
//!     storage (`storage_encrypted = false` / `encrypted = false`), and disabled logging /
//!     audit trails.
//! - **SSPM & Device-Trust Baseline Auditor** ([`audit_sspm_posture`]):
//!   - Evaluates typed snapshots ([`SspmSnapshot`]) across [`SspmProvider::Okta`],
//!     [`SspmProvider::EntraId`], [`SspmProvider::GitHubOrg`], and
//!     [`SspmProvider::GoogleWorkspace`], plus [`DeviceTrustPosture`] (MDM enrollment %,
//!     disk encryption %, OS patch compliance %, and unmanaged device blocking).
//!   - Emits [`PolicySspmReport`] with CIS / NIST / SOC 2 references, compliance pass/fail
//!     counts, posture score `0..=100`, and a verifiable deterministic BLAKE3 receipt.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Schema version tag embedded in [`PolicySspmReport`] and its BLAKE3 receipt.
pub const POLICY_SSPM_REPORT_SCHEMA_VERSION: &str = "penta/policy-sspm-report/v1";

/// Maximum policy artifacts accepted in a single [`audit_policy_as_code`] invocation.
pub const MAX_POLICY_ARTIFACTS: usize = 256;

/// Maximum single policy artifact size in bytes (`256 KiB`).
pub const MAX_POLICY_BYTES: usize = 256 * 1024;

/// Maximum findings emitted in a single [`PolicySspmReport`].
pub const MAX_POLICY_FINDINGS: usize = 512;

/// Maximum SSPM tenant snapshots accepted in a single [`audit_sspm_posture`] invocation.
pub const MAX_SSPM_SNAPSHOTS: usize = 64;

/// Maximum characters preserved in a single finding's `evidence` excerpt.
pub const MAX_EVIDENCE_CHARS: usize = 200;

/// Default maximum privileged administrators allowed per identity/SaaS tenant.
pub const DEFAULT_MAX_PRIVILEGED_ADMINS: u32 = 5;

/// Default maximum interactive session lifetime in hours.
pub const DEFAULT_MAX_SESSION_LIFETIME_HOURS: u32 = 12;

/// Default minimum MDM enrollment percentage (`0..=100`).
pub const DEFAULT_MIN_MDM_ENROLLMENT_PCT: u8 = 95;

/// Default minimum full-disk encryption coverage percentage (`0..=100`).
pub const DEFAULT_MIN_DISK_ENCRYPTION_PCT: u8 = 95;

/// Default minimum OS patch compliance percentage (`0..=100`).
pub const DEFAULT_MIN_OS_PATCH_COMPLIANCE_PCT: u8 = 90;

/// Errors emitted while validating input bounds for Cloud Policy-as-Code or SSPM audits.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicySspmError {
    #[error("too many policy artifacts ({count} > {max})")]
    TooManyArtifacts { count: usize, max: usize },
    #[error("policy artifact '{path}' exceeds maximum byte size ({size} > {max})")]
    ArtifactTooLarge {
        path: String,
        size: usize,
        max: usize,
    },
    #[error("policy artifact path must not be empty")]
    EmptyArtifactPath,
    #[error("too many SSPM snapshots ({count} > {max})")]
    TooManySnapshots { count: usize, max: usize },
    #[error("SSPM snapshot tenant_id must not be empty")]
    EmptyTenantId,
    #[error("invalid percentage for '{field}': {value} (expected 0..=100)")]
    InvalidPercentage { field: &'static str, value: u8 },
}

/// Supported Cloud Policy-as-Code artifact formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyArtifactKind {
    OpaRego,
    KyvernoYaml,
    TerraformHcl,
}

impl PolicyArtifactKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpaRego => "opa_rego",
            Self::KyvernoYaml => "kyverno_yaml",
            Self::TerraformHcl => "terraform_hcl",
        }
    }
}

/// Single Cloud Policy-as-Code artifact submitted for static auditing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyArtifact {
    pub path: String,
    pub kind: PolicyArtifactKind,
    pub content: String,
}

/// Supported SaaS & Identity providers for SSPM baseline auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SspmProvider {
    Okta,
    EntraId,
    GitHubOrg,
    GoogleWorkspace,
}

impl SspmProvider {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Okta => "okta",
            Self::EntraId => "entra_id",
            Self::GitHubOrg => "github_org",
            Self::GoogleWorkspace => "google_workspace",
        }
    }
}

/// Endpoint / Device-Trust posture telemetry attached to a SaaS or IdP tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTrustPosture {
    /// Percentage of fleet endpoints enrolled in MDM (`0..=100`).
    pub mdm_enrollment_pct: u8,
    /// Percentage of endpoints with verified full-disk encryption (`0..=100`).
    pub disk_encryption_pct: u8,
    /// Percentage of endpoints compliant with OS security patch SLA (`0..=100`).
    pub os_patch_compliance_pct: u8,
    /// Whether unmanaged or non-compliant devices are blocked at the IdP boundary.
    pub unmanaged_device_blocked: bool,
}

/// Configurable baseline thresholds for SSPM and Device-Trust auditing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SspmBaselinePolicy {
    pub max_privileged_admins: u32,
    pub max_session_lifetime_hours: u32,
    pub min_mdm_enrollment_pct: u8,
    pub min_disk_encryption_pct: u8,
    pub min_os_patch_compliance_pct: u8,
}

impl Default for SspmBaselinePolicy {
    fn default() -> Self {
        Self {
            max_privileged_admins: DEFAULT_MAX_PRIVILEGED_ADMINS,
            max_session_lifetime_hours: DEFAULT_MAX_SESSION_LIFETIME_HOURS,
            min_mdm_enrollment_pct: DEFAULT_MIN_MDM_ENROLLMENT_PCT,
            min_disk_encryption_pct: DEFAULT_MIN_DISK_ENCRYPTION_PCT,
            min_os_patch_compliance_pct: DEFAULT_MIN_OS_PATCH_COMPLIANCE_PCT,
        }
    }
}

/// Typed posture snapshot for one SaaS / Identity tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SspmSnapshot {
    pub provider: SspmProvider,
    pub tenant_id: String,
    pub mfa_enforced: bool,
    pub legacy_auth_disabled: bool,
    pub privileged_admin_count: u32,
    /// Optional per-tenant override for maximum privileged admin count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_privileged_admins: Option<u32>,
    pub oauth_app_consent_restricted: bool,
    pub sso_saml_enforced: bool,
    /// Secret scanning / push protection status (required for [`SspmProvider::GitHubOrg`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_scanning_enabled: Option<bool>,
    /// Default-branch protection status (required for [`SspmProvider::GitHubOrg`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_protection_enabled: Option<bool>,
    /// Maximum interactive session lifetime in hours (`0` denotes unlimited / unconfigured).
    pub session_max_lifetime_hours: u32,
    /// Optional endpoint / device-trust baseline metrics for this tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_trust: Option<DeviceTrustPosture>,
}

/// Security control domain for a [`PolicySspmFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDomain {
    PolicyAsCode,
    Sspm,
    DeviceTrust,
}

impl AuditDomain {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyAsCode => "policy_as_code",
            Self::Sspm => "sspm",
            Self::DeviceTrust => "device_trust",
        }
    }
}

/// Severity levels ordered from highest (`Critical`) to lowest (`Info`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl PolicySeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }

    const fn score_penalty(self) -> u32 {
        match self {
            Self::Critical => 25,
            Self::High => 15,
            Self::Medium => 8,
            Self::Low => 3,
            Self::Info => 0,
        }
    }
}

/// Structured security posture finding with standards mappings and concrete remediation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySspmFinding {
    pub control_id: String,
    pub domain: AuditDomain,
    pub title: String,
    pub severity: PolicySeverity,
    pub resource: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub evidence: String,
    pub compliance_refs: Vec<String>,
    pub remediation: String,
}

/// Unified, deterministic posture audit report with verifiable BLAKE3 attestation receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySspmReport {
    pub schema_version: String,
    pub artifacts_audited: usize,
    pub snapshots_audited: usize,
    pub controls_evaluated: usize,
    pub controls_passed: usize,
    pub controls_failed: usize,
    pub posture_score: u8,
    pub findings_truncated: bool,
    pub findings: Vec<PolicySspmFinding>,
    pub receipt_blake3: String,
}

impl PolicySspmReport {
    /// Recompute the canonical BLAKE3 receipt from the report's fields and verify integrity.
    #[must_use]
    pub fn verify_receipt(&self) -> bool {
        if self.receipt_blake3.len() != 64
            || !self
                .receipt_blake3
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return false;
        }
        compute_report_receipt(self) == self.receipt_blake3
    }

    /// Count findings matching a specific severity.
    #[must_use]
    pub fn count_by_severity(&self, severity: PolicySeverity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }
}

// ============================================================================
// Public Entrypoints
// ============================================================================

/// Audit a bounded batch of Cloud Policy-as-Code artifacts (OPA/Rego, Kyverno/K8s YAML,
/// and Terraform/HCL & IAM) in deterministic `O(N)` linear time.
pub fn audit_policy_as_code(
    artifacts: &[PolicyArtifact],
) -> Result<PolicySspmReport, PolicySspmError> {
    audit_policy_and_sspm_with_policy(artifacts, &[], &SspmBaselinePolicy::default())
}

/// Audit a bounded batch of SaaS / Identity SSPM and Device-Trust snapshots using the
/// default baseline thresholds ([`SspmBaselinePolicy::default`]).
pub fn audit_sspm_posture(snapshots: &[SspmSnapshot]) -> Result<PolicySspmReport, PolicySspmError> {
    audit_policy_and_sspm_with_policy(&[], snapshots, &SspmBaselinePolicy::default())
}

/// Audit a bounded batch of SSPM snapshots with custom baseline thresholds.
pub fn audit_sspm_posture_with_policy(
    snapshots: &[SspmSnapshot],
    policy: &SspmBaselinePolicy,
) -> Result<PolicySspmReport, PolicySspmError> {
    audit_policy_and_sspm_with_policy(&[], snapshots, policy)
}

/// Run both Cloud Policy-as-Code and SSPM / Device-Trust auditors into a single unified
/// [`PolicySspmReport`] with one posture score and BLAKE3 receipt.
pub fn audit_policy_and_sspm(
    artifacts: &[PolicyArtifact],
    snapshots: &[SspmSnapshot],
) -> Result<PolicySspmReport, PolicySspmError> {
    audit_policy_and_sspm_with_policy(artifacts, snapshots, &SspmBaselinePolicy::default())
}

/// Unified auditor accepting custom [`SspmBaselinePolicy`] thresholds.
pub fn audit_policy_and_sspm_with_policy(
    artifacts: &[PolicyArtifact],
    snapshots: &[SspmSnapshot],
    policy: &SspmBaselinePolicy,
) -> Result<PolicySspmReport, PolicySspmError> {
    validate_policy_bounds(artifacts)?;
    validate_sspm_bounds(snapshots, policy)?;

    let mut state = AuditAccumulator::default();

    for artifact in artifacts {
        match artifact.kind {
            PolicyArtifactKind::OpaRego => audit_opa_rego(artifact, &mut state),
            PolicyArtifactKind::KyvernoYaml => audit_kyverno_yaml(artifact, &mut state),
            PolicyArtifactKind::TerraformHcl => audit_terraform_hcl(artifact, &mut state),
        }
    }

    for snapshot in snapshots {
        audit_single_sspm_snapshot(snapshot, policy, &mut state);
    }

    // Sort deterministically by severity (Critical first), control_id, resource, line, evidence.
    state.findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.control_id.cmp(&b.control_id))
            .then_with(|| a.resource.cmp(&b.resource))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.evidence.cmp(&b.evidence))
    });

    let posture_score = compute_posture_score(&state.findings, state.controls_failed);

    let mut report = PolicySspmReport {
        schema_version: POLICY_SSPM_REPORT_SCHEMA_VERSION.to_string(),
        artifacts_audited: artifacts.len(),
        snapshots_audited: snapshots.len(),
        controls_evaluated: state.controls_passed + state.controls_failed,
        controls_passed: state.controls_passed,
        controls_failed: state.controls_failed,
        posture_score,
        findings_truncated: state.findings_truncated,
        findings: state.findings,
        receipt_blake3: String::new(),
    };
    report.receipt_blake3 = compute_report_receipt(&report);
    Ok(report)
}

// ============================================================================
// Bounds & Accumulator
// ============================================================================

fn validate_policy_bounds(artifacts: &[PolicyArtifact]) -> Result<(), PolicySspmError> {
    if artifacts.len() > MAX_POLICY_ARTIFACTS {
        return Err(PolicySspmError::TooManyArtifacts {
            count: artifacts.len(),
            max: MAX_POLICY_ARTIFACTS,
        });
    }
    for artifact in artifacts {
        if artifact.path.trim().is_empty() {
            return Err(PolicySspmError::EmptyArtifactPath);
        }
        if artifact.content.len() > MAX_POLICY_BYTES {
            return Err(PolicySspmError::ArtifactTooLarge {
                path: artifact.path.clone(),
                size: artifact.content.len(),
                max: MAX_POLICY_BYTES,
            });
        }
    }
    Ok(())
}

fn validate_sspm_bounds(
    snapshots: &[SspmSnapshot],
    policy: &SspmBaselinePolicy,
) -> Result<(), PolicySspmError> {
    if snapshots.len() > MAX_SSPM_SNAPSHOTS {
        return Err(PolicySspmError::TooManySnapshots {
            count: snapshots.len(),
            max: MAX_SSPM_SNAPSHOTS,
        });
    }
    validate_pct(
        "policy.min_mdm_enrollment_pct",
        policy.min_mdm_enrollment_pct,
    )?;
    validate_pct(
        "policy.min_disk_encryption_pct",
        policy.min_disk_encryption_pct,
    )?;
    validate_pct(
        "policy.min_os_patch_compliance_pct",
        policy.min_os_patch_compliance_pct,
    )?;

    for snapshot in snapshots {
        if snapshot.tenant_id.trim().is_empty() {
            return Err(PolicySspmError::EmptyTenantId);
        }
        if let Some(dt) = &snapshot.device_trust {
            validate_pct("device_trust.mdm_enrollment_pct", dt.mdm_enrollment_pct)?;
            validate_pct("device_trust.disk_encryption_pct", dt.disk_encryption_pct)?;
            validate_pct(
                "device_trust.os_patch_compliance_pct",
                dt.os_patch_compliance_pct,
            )?;
        }
    }
    Ok(())
}

fn validate_pct(field: &'static str, value: u8) -> Result<(), PolicySspmError> {
    if value > 100 {
        return Err(PolicySspmError::InvalidPercentage { field, value });
    }
    Ok(())
}

#[derive(Default)]
struct AuditAccumulator {
    findings: Vec<PolicySspmFinding>,
    findings_truncated: bool,
    controls_passed: usize,
    controls_failed: usize,
}

impl AuditAccumulator {
    fn push_finding(&mut self, mut finding: PolicySspmFinding) {
        if self.findings.len() >= MAX_POLICY_FINDINGS {
            self.findings_truncated = true;
            return;
        }
        finding.evidence = truncate_evidence(&finding.evidence);
        self.findings.push(finding);
    }

    fn record_control_set(&mut self, all_controls: &[&str], failed_controls: &BTreeSet<&str>) {
        for control in all_controls {
            if failed_controls.contains(control) {
                self.controls_failed += 1;
            } else {
                self.controls_passed += 1;
            }
        }
    }
}

fn truncate_evidence(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= MAX_EVIDENCE_CHARS {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(MAX_EVIDENCE_CHARS - 3).collect();
    out.push_str("...");
    out
}

fn compute_posture_score(findings: &[PolicySspmFinding], controls_failed: usize) -> u8 {
    let mut penalty: u32 = 0;
    for finding in findings {
        penalty = penalty.saturating_add(finding.severity.score_penalty());
    }
    if controls_failed > 0 && penalty == 0 {
        penalty = 1;
    }
    let raw = 100u32.saturating_sub(penalty);
    u8::try_from(raw).unwrap_or(0)
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn compute_report_receipt(report: &PolicySspmReport) -> String {
    let mut hasher = blake3::Hasher::new();
    update_len_prefixed(&mut hasher, b"penta-policy-sspm-receipt-v1");
    update_len_prefixed(&mut hasher, report.schema_version.as_bytes());
    hasher.update(&(report.artifacts_audited as u64).to_le_bytes());
    hasher.update(&(report.snapshots_audited as u64).to_le_bytes());
    hasher.update(&(report.controls_evaluated as u64).to_le_bytes());
    hasher.update(&(report.controls_passed as u64).to_le_bytes());
    hasher.update(&(report.controls_failed as u64).to_le_bytes());
    hasher.update(&[report.posture_score, u8::from(report.findings_truncated)]);
    hasher.update(&(report.findings.len() as u64).to_le_bytes());

    for finding in &report.findings {
        update_len_prefixed(&mut hasher, finding.control_id.as_bytes());
        update_len_prefixed(&mut hasher, finding.domain.as_str().as_bytes());
        update_len_prefixed(&mut hasher, finding.severity.as_str().as_bytes());
        update_len_prefixed(&mut hasher, finding.resource.as_bytes());
        match finding.line {
            Some(line) => {
                hasher.update(&[1u8]);
                hasher.update(&(line as u64).to_le_bytes());
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
        update_len_prefixed(&mut hasher, finding.title.as_bytes());
        update_len_prefixed(&mut hasher, finding.evidence.as_bytes());
        hasher.update(&(finding.compliance_refs.len() as u64).to_le_bytes());
        for cref in &finding.compliance_refs {
            update_len_prefixed(&mut hasher, cref.as_bytes());
        }
        update_len_prefixed(&mut hasher, finding.remediation.as_bytes());
    }

    hasher.finalize().to_hex().to_string()
}

// ============================================================================
// 1. OPA / Rego Linear-Time Static Auditor
// ============================================================================

const OPA_CONTROLS: &[&str] = &["PAC-OPA-001", "PAC-OPA-002", "PAC-OPA-003", "PAC-OPA-004"];

const SPOOFABLE_HEADER_NAMES: &[&str] = &[
    "x-forwarded-user",
    "x-forwarded-email",
    "x-forwarded-groups",
    "x-user",
    "x-user-id",
    "x-user-role",
    "x-role",
    "x-roles",
    "x-admin",
    "x-tenant",
    "x-auth-user",
    "x-authenticated-user",
];

const AUTHZ_WILDCARD_CONTEXTS: &[&str] = &[
    "role",
    "roles",
    "admin",
    "action",
    "resource",
    "permission",
    "scope",
    "user",
    "subject",
    "group",
    "tenant",
    "method",
    "path",
    "glob.match",
];

fn audit_opa_rego(artifact: &PolicyArtifact, acc: &mut AuditAccumulator) {
    let mut failed: BTreeSet<&str> = BTreeSet::new();

    // Pass 1 (O(N)): strip comments, collect document-level safety markers.
    let mut cleaned_lines: Vec<(usize, String)> = Vec::new();
    let mut has_default_allow_true = false;
    let mut has_default_allow_false = false;
    let mut has_allow_rule = false;
    let mut has_deny_rule = false;
    let mut has_jwt_verify = false;
    let mut has_claim_guard = false;

    for (idx, raw_line) in artifact.content.lines().enumerate() {
        let line_no = idx + 1;
        let code = strip_hash_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        let norm = normalize_ascii_spaces(code);
        let lower = norm.to_ascii_lowercase();

        if lower.contains("io.jwt.verify_") || lower.contains("io.jwt.decode_verify(") {
            has_jwt_verify = true;
            has_claim_guard = true;
        }
        if lower.contains(".verified")
            || lower.contains("claims.iss")
            || lower.contains("claims.aud")
            || lower.contains("claims.exp")
            || lower.contains("[\"iss\"]")
            || lower.contains("[\"aud\"]")
            || lower.contains("[\"exp\"]")
        {
            has_claim_guard = true;
        }

        if is_rego_default_allow_value(&lower, "true") {
            has_default_allow_true = true;
            failed.insert("PAC-OPA-001");
            acc.push_finding(PolicySspmFinding {
                control_id: "PAC-OPA-001".to_string(),
                domain: AuditDomain::PolicyAsCode,
                title: "OPA/Rego policy uses fail-open default-allow rule".to_string(),
                severity: PolicySeverity::Critical,
                resource: artifact.path.clone(),
                line: Some(line_no),
                evidence: norm.clone(),
                compliance_refs: vec![
                    "CIS Controls v8 6.8".to_string(),
                    "NIST SP 800-53 AC-3".to_string(),
                    "SOC2 CC6.1".to_string(),
                ],
                remediation: "Replace `default allow := true` with fail-closed `default allow := false` and explicitly grant least-privilege allow conditions.".to_string(),
            });
        } else if is_rego_default_allow_value(&lower, "false") {
            has_default_allow_false = true;
        }

        if is_rego_rule_head(&lower, &["allow", "permit", "authorized"]) {
            has_allow_rule = true;
        }
        if is_rego_rule_head(&lower, &["deny", "violation", "warn"]) {
            has_deny_rule = true;
        }

        cleaned_lines.push((line_no, norm));
    }

    // Control PAC-OPA-002: Missing default-deny (`default allow := false`).
    if !has_default_allow_true && !has_default_allow_false && (has_allow_rule || !has_deny_rule) {
        let first_line = cleaned_lines.first().map(|(l, _)| *l).unwrap_or(1);
        failed.insert("PAC-OPA-002");
        acc.push_finding(PolicySspmFinding {
            control_id: "PAC-OPA-002".to_string(),
            domain: AuditDomain::PolicyAsCode,
            title: "OPA/Rego policy missing explicit fail-closed `default allow := false`"
                .to_string(),
            severity: PolicySeverity::High,
            resource: artifact.path.clone(),
            line: Some(first_line),
            evidence: "No `default allow := false` or `default allow = false` declaration found"
                .to_string(),
            compliance_refs: vec![
                "CIS Controls v8 6.8".to_string(),
                "NIST SP 800-53 AC-3".to_string(),
                "NIST SP 800-207 (ZTA)".to_string(),
                "SOC2 CC6.1".to_string(),
            ],
            remediation: "Declare `default allow := false` at package top level so undefined evaluations always fail closed.".to_string(),
        });
    }

    // Pass 2 (O(N)): detect wildcard/admin bypasses (PAC-OPA-003) and unguarded input claims (PAC-OPA-004).
    let mut in_allow_block = false;
    let mut allow_block_start_line: usize = 0;
    let mut allow_body_lines: Vec<(usize, String)> = Vec::new();
    let mut brace_depth: usize = 0;

    for (line_no, norm) in &cleaned_lines {
        let lower = norm.to_ascii_lowercase();

        // Unconditional allow without condition body (e.g., `allow := true` or `allow = true`).
        if is_unconditional_rego_allow(&lower) {
            failed.insert("PAC-OPA-003");
            acc.push_finding(PolicySspmFinding {
                control_id: "PAC-OPA-003".to_string(),
                domain: AuditDomain::PolicyAsCode,
                title: "OPA/Rego unconditional allow or wildcard admin bypass".to_string(),
                severity: PolicySeverity::Critical,
                resource: artifact.path.clone(),
                line: Some(*line_no),
                evidence: norm.clone(),
                compliance_refs: vec![
                    "CIS Controls v8 5.4".to_string(),
                    "NIST SP 800-53 AC-6".to_string(),
                    "SOC2 CC6.1".to_string(),
                ],
                remediation: "Remove unconditional allow rules and wildcard bypasses; bind every allow rule to verified subject, tenant, and action constraints.".to_string(),
            });
        } else if is_rego_wildcard_bypass(&lower) {
            failed.insert("PAC-OPA-003");
            acc.push_finding(PolicySspmFinding {
                control_id: "PAC-OPA-003".to_string(),
                domain: AuditDomain::PolicyAsCode,
                title: "OPA/Rego wildcard authorization or admin bypass detected".to_string(),
                severity: PolicySeverity::Critical,
                resource: artifact.path.clone(),
                line: Some(*line_no),
                evidence: norm.clone(),
                compliance_refs: vec![
                    "CIS Controls v8 5.4".to_string(),
                    "NIST SP 800-53 AC-6".to_string(),
                    "SOC2 CC6.1".to_string(),
                ],
                remediation: "Replace wildcard (`*`) and implicit admin bypass clauses with explicit least-privilege role, resource, and verified identity checks.".to_string(),
            });
        }

        // Track allow block body to catch single-predicate admin bypasses like `allow if { input.role == "admin" }`.
        let opens = count_char_outside_quotes(norm, '{');
        let closes = count_char_outside_quotes(norm, '}');

        if !in_allow_block
            && is_rego_rule_head(&lower, &["allow", "permit", "authorized"])
            && opens > 0
        {
            if opens == closes {
                // Single-line allow block: extract content inside `{ ... }`.
                if let Some(inner) = extract_first_brace_body(norm)
                    && is_bare_admin_bypass_body(&inner.to_ascii_lowercase())
                {
                    failed.insert("PAC-OPA-003");
                    acc.push_finding(PolicySspmFinding {
                        control_id: "PAC-OPA-003".to_string(),
                        domain: AuditDomain::PolicyAsCode,
                        title: "OPA/Rego unguarded single-predicate admin bypass".to_string(),
                        severity: PolicySeverity::High,
                        resource: artifact.path.clone(),
                        line: Some(*line_no),
                        evidence: norm.clone(),
                        compliance_refs: vec![
                            "CIS Controls v8 5.4".to_string(),
                            "NIST SP 800-53 AC-6".to_string(),
                            "SOC2 CC6.1".to_string(),
                        ],
                        remediation: "Require verified identity, MFA/session assurance, and tenant/resource scoping alongside any administrative role check.".to_string(),
                    });
                }
            } else {
                in_allow_block = true;
                allow_block_start_line = *line_no;
                allow_body_lines.clear();
                brace_depth = opens.saturating_sub(closes);
            }
        } else if in_allow_block {
            let prev_depth = brace_depth;
            brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
            if prev_depth > 0 && norm != "}" {
                allow_body_lines.push((*line_no, norm.clone()));
            }
            if brace_depth == 0 {
                if allow_body_lines.len() == 1 {
                    let (body_line, body_text) = &allow_body_lines[0];
                    if is_bare_admin_bypass_body(&body_text.to_ascii_lowercase()) {
                        failed.insert("PAC-OPA-003");
                        acc.push_finding(PolicySspmFinding {
                            control_id: "PAC-OPA-003".to_string(),
                            domain: AuditDomain::PolicyAsCode,
                            title: "OPA/Rego unguarded single-predicate admin bypass".to_string(),
                            severity: PolicySeverity::High,
                            resource: artifact.path.clone(),
                            line: Some((*body_line).max(allow_block_start_line)),
                            evidence: body_text.clone(),
                            compliance_refs: vec![
                                "CIS Controls v8 5.4".to_string(),
                                "NIST SP 800-53 AC-6".to_string(),
                                "SOC2 CC6.1".to_string(),
                            ],
                            remediation: "Require verified identity, MFA/session assurance, and tenant/resource scoping alongside any administrative role check.".to_string(),
                        });
                    }
                }
                in_allow_block = false;
                allow_body_lines.clear();
            }
        }

        // Control PAC-OPA-004: Unguarded input claims (unverified JWT decode, spoofable headers, raw input.claims).
        if lower.contains("io.jwt.decode(") && !has_jwt_verify {
            failed.insert("PAC-OPA-004");
            acc.push_finding(PolicySspmFinding {
                control_id: "PAC-OPA-004".to_string(),
                domain: AuditDomain::PolicyAsCode,
                title: "OPA/Rego decodes JWT without cryptographic signature verification"
                    .to_string(),
                severity: PolicySeverity::Critical,
                resource: artifact.path.clone(),
                line: Some(*line_no),
                evidence: norm.clone(),
                compliance_refs: vec![
                    "OWASP ASVS v5.0 V3".to_string(),
                    "NIST SP 800-53 IA-5".to_string(),
                    "SOC2 CC6.1".to_string(),
                ],
                remediation: "Verify token signature, issuer (`iss`), audience (`aud`), and expiry (`exp`) via `io.jwt.verify_*` or `io.jwt.decode_verify` before trusting claims.".to_string(),
            });
        } else if uses_spoofable_header(&lower) {
            failed.insert("PAC-OPA-004");
            acc.push_finding(PolicySspmFinding {
                control_id: "PAC-OPA-004".to_string(),
                domain: AuditDomain::PolicyAsCode,
                title: "OPA/Rego trusts spoofable HTTP identity header in authorization logic"
                    .to_string(),
                severity: PolicySeverity::High,
                resource: artifact.path.clone(),
                line: Some(*line_no),
                evidence: norm.clone(),
                compliance_refs: vec![
                    "NIST SP 800-207 (ZTA)".to_string(),
                    "NIST SP 800-53 IA-2".to_string(),
                    "SOC2 CC6.1".to_string(),
                ],
                remediation: "Do not authorize on raw HTTP headers (`x-forwarded-user`, `x-role`, `x-admin`); derive identity from cryptographically verified tokens or mTLS SPIFFE IDs.".to_string(),
            });
        } else if (lower.contains("input.claims")
            || lower.contains("input.token.claims")
            || lower.contains("input.jwt.claims"))
            && !has_claim_guard
        {
            failed.insert("PAC-OPA-004");
            acc.push_finding(PolicySspmFinding {
                control_id: "PAC-OPA-004".to_string(),
                domain: AuditDomain::PolicyAsCode,
                title: "OPA/Rego evaluates unguarded `input.claims` without verification checks"
                    .to_string(),
                severity: PolicySeverity::High,
                resource: artifact.path.clone(),
                line: Some(*line_no),
                evidence: norm.clone(),
                compliance_refs: vec![
                    "NIST SP 800-207 (ZTA)".to_string(),
                    "NIST SP 800-53 AC-3".to_string(),
                    "SOC2 CC6.1".to_string(),
                ],
                remediation: "Validate cryptographic signature (`io.jwt.verify_*`) or assert `iss`/`aud`/`exp`/`verified` before evaluating token claims.".to_string(),
            });
        }
    }

    acc.record_control_set(OPA_CONTROLS, &failed);
}

fn is_rego_default_allow_value(lower_norm: &str, expected: &str) -> bool {
    for decision in ["allow", "permit", "authorized"] {
        let assign_eq = format!("default {decision} = {expected}");
        let assign_walrus = format!("default {decision} := {expected}");
        if lower_norm == assign_eq || lower_norm == assign_walrus {
            return true;
        }
    }
    false
}

fn is_rego_rule_head(lower_norm: &str, heads: &[&str]) -> bool {
    if lower_norm.starts_with("default ") {
        return false;
    }
    for head in heads {
        if let Some(rest) = lower_norm.strip_prefix(head)
            && (rest.is_empty()
                || rest.starts_with(' ')
                || rest.starts_with('{')
                || rest.starts_with('[')
                || rest.starts_with('=')
                || rest.starts_with(':'))
        {
            return true;
        }
    }
    false
}

fn is_unconditional_rego_allow(lower_norm: &str) -> bool {
    if lower_norm.starts_with("default ") {
        return false;
    }
    matches!(
        lower_norm,
        "allow := true"
            | "allow = true"
            | "allow { true }"
            | "allow if { true }"
            | "allow := true if { true }"
            | "allow = true { true }"
            | "permit := true"
            | "permit = true"
            | "authorized := true"
            | "authorized = true"
    )
}

fn is_rego_wildcard_bypass(lower_norm: &str) -> bool {
    if lower_norm.contains("bypass_auth")
        || lower_norm.contains("skip_auth")
        || lower_norm.contains("super_admin")
        || lower_norm.contains("superadmin")
    {
        return true;
    }
    let has_star_literal = lower_norm.contains("\"*\"") || lower_norm.contains("'*'");
    if !has_star_literal {
        return false;
    }
    let has_context = AUTHZ_WILDCARD_CONTEXTS
        .iter()
        .any(|kw| lower_norm.contains(kw));
    let has_op = lower_norm.contains("==")
        || lower_norm.contains(" in ")
        || lower_norm.contains("contains")
        || lower_norm.contains("match")
        || lower_norm.contains(" = ");
    has_context && has_op
}

fn is_bare_admin_bypass_body(lower_body: &str) -> bool {
    let trimmed = lower_body.trim();
    if trimmed.contains(';') {
        return false;
    }
    trimmed == "true"
        || trimmed.contains("is_admin")
        || (trimmed.contains("input.")
            && (trimmed.contains("\"admin\"") || trimmed.contains("'admin'"))
            && (trimmed.contains("role") || trimmed.contains("user") || trimmed.contains("group")))
}

fn uses_spoofable_header(lower_norm: &str) -> bool {
    if !lower_norm.contains("header") {
        return false;
    }
    SPOOFABLE_HEADER_NAMES
        .iter()
        .any(|hdr| lower_norm.contains(hdr))
}

fn extract_first_brace_body(line: &str) -> Option<&str> {
    let start = line.find('{')?;
    let end = line.rfind('}')?;
    if end > start + 1 {
        Some(line[start + 1..end].trim())
    } else {
        None
    }
}

// ============================================================================
// 2. Kyverno / Kubernetes Admission YAML Linear-Time Auditor
// ============================================================================

const K8S_CONTROLS: &[&str] = &[
    "PAC-K8S-001",
    "PAC-K8S-002",
    "PAC-K8S-003",
    "PAC-K8S-004",
    "PAC-K8S-005",
    "PAC-K8S-006",
    "PAC-K8S-007",
    "PAC-K8S-008",
];

#[derive(Default)]
struct KyvernoDocState {
    start_line: usize,
    is_kyverno_api: bool,
    kind_cluster_policy: bool,
    kind_policy: bool,
    has_validate_section: bool,
    has_enforce_action: bool,
    audit_action_line: Option<usize>,
    audit_action_evidence: String,
    active_rbac_list: Option<(&'static str, usize)>,
}

impl KyvernoDocState {
    fn is_kyverno_policy(&self) -> bool {
        self.is_kyverno_api
            || self.kind_cluster_policy
            || (self.kind_policy && self.has_validate_section)
    }

    fn finalize_doc(
        &self,
        artifact_path: &str,
        failed: &mut BTreeSet<&'static str>,
        acc: &mut AuditAccumulator,
    ) {
        if let Some(audit_line) = self.audit_action_line {
            failed.insert("PAC-K8S-006");
            acc.push_finding(PolicySspmFinding {
                control_id: "PAC-K8S-006".to_string(),
                domain: AuditDomain::PolicyAsCode,
                title: "Kyverno admission policy configured in Audit-only mode".to_string(),
                severity: PolicySeverity::High,
                resource: artifact_path.to_string(),
                line: Some(audit_line),
                evidence: self.audit_action_evidence.clone(),
                compliance_refs: vec![
                    "CIS Kubernetes Benchmark 5.2".to_string(),
                    "NIST SP 800-53 CM-7".to_string(),
                    "SOC2 CC6.6".to_string(),
                ],
                remediation: "Set `validationFailureAction: Enforce` so non-compliant workloads are blocked at admission time rather than only audited.".to_string(),
            });
        } else if self.is_kyverno_policy() && !self.has_enforce_action {
            failed.insert("PAC-K8S-006");
            acc.push_finding(PolicySspmFinding {
                control_id: "PAC-K8S-006".to_string(),
                domain: AuditDomain::PolicyAsCode,
                title: "Kyverno admission policy missing `validationFailureAction: Enforce`"
                    .to_string(),
                severity: PolicySeverity::High,
                resource: artifact_path.to_string(),
                line: Some(self.start_line.max(1)),
                evidence: "Kyverno policy document omits `validationFailureAction: Enforce` (defaults to Audit)".to_string(),
                compliance_refs: vec![
                    "CIS Kubernetes Benchmark 5.2".to_string(),
                    "NIST SP 800-53 CM-7".to_string(),
                    "SOC2 CC6.6".to_string(),
                ],
                remediation: "Explicitly configure `validationFailureAction: Enforce` under `spec:` to prevent silent audit-only admission drift.".to_string(),
            });
        }
    }
}

fn audit_kyverno_yaml(artifact: &PolicyArtifact, acc: &mut AuditAccumulator) {
    let mut failed: BTreeSet<&'static str> = BTreeSet::new();
    let mut doc = KyvernoDocState::default();

    for (idx, raw_line) in artifact.content.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = strip_hash_comment(raw_line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "---" || trimmed == "..." {
            if doc.start_line > 0 {
                doc.finalize_doc(&artifact.path, &mut failed, acc);
            }
            doc = KyvernoDocState::default();
            continue;
        }
        if doc.start_line == 0 {
            doc.start_line = line_no;
        }

        let indent = leading_spaces(stripped);

        // Close active RBAC block sequence when indentation returns to or above key indent.
        if let Some((rbac_kind, list_indent)) = doc.active_rbac_list {
            if indent < list_indent || (indent == list_indent && !trimmed.starts_with('-')) {
                doc.active_rbac_list = None;
            } else if let Some(item_raw) = trimmed.strip_prefix('-') {
                let item = unquote_scalar(item_raw.trim());
                if item == "*" {
                    failed.insert("PAC-K8S-007");
                    acc.push_finding(PolicySspmFinding {
                        control_id: "PAC-K8S-007".to_string(),
                        domain: AuditDomain::PolicyAsCode,
                        title: format!("Kubernetes RBAC grants wildcard `{rbac_kind}` (`*`)"),
                        severity: PolicySeverity::Critical,
                        resource: artifact.path.clone(),
                        line: Some(line_no),
                        evidence: format!("{rbac_kind}: {trimmed}"),
                        compliance_refs: vec![
                            "CIS Kubernetes Benchmark 5.1.3".to_string(),
                            "NIST SP 800-53 AC-6".to_string(),
                            "SOC2 CC6.1".to_string(),
                        ],
                        remediation: "Replace wildcard (`*`) RBAC verbs and resources with explicit least-privilege API verbs and resource names.".to_string(),
                    });
                }
            }
        }

        // Parse YAML `key: value` (supporting list-item prefix `- key: value`).
        let (effective_indent, entry) = if let Some(rest) = trimmed.strip_prefix("- ") {
            (indent + 2, rest.trim_start())
        } else {
            (indent, trimmed)
        };

        let Some((raw_key, raw_val)) = split_yaml_key_value(entry) else {
            continue;
        };
        let key = unquote_scalar(raw_key.trim());
        let val_trimmed = raw_val.trim();
        let val_unquoted = unquote_scalar(val_trimmed);
        let val_lower = val_unquoted.to_ascii_lowercase();

        match key {
            "apiVersion" => {
                if val_lower.starts_with("kyverno.io/") {
                    doc.is_kyverno_api = true;
                }
            }
            "kind" => match val_unquoted {
                "ClusterPolicy" => doc.kind_cluster_policy = true,
                "Policy" => doc.kind_policy = true,
                _ => {}
            },
            "validate" => {
                doc.has_validate_section = true;
            }
            "validationFailureAction" => {
                if val_lower == "enforce" {
                    doc.has_enforce_action = true;
                } else if val_lower == "audit" {
                    doc.audit_action_line = Some(line_no);
                    doc.audit_action_evidence = trimmed.to_string();
                }
            }
            "privileged" if val_lower == "true" => {
                failed.insert("PAC-K8S-001");
                acc.push_finding(PolicySspmFinding {
                    control_id: "PAC-K8S-001".to_string(),
                    domain: AuditDomain::PolicyAsCode,
                    title: "Container runs in privileged mode (`privileged: true`)".to_string(),
                    severity: PolicySeverity::Critical,
                    resource: artifact.path.clone(),
                    line: Some(line_no),
                    evidence: trimmed.to_string(),
                    compliance_refs: vec![
                        "CIS Kubernetes Benchmark 5.2.1".to_string(),
                        "NIST SP 800-53 AC-6".to_string(),
                        "SOC2 CC6.1".to_string(),
                    ],
                    remediation: "Set `securityContext.privileged: false` and drop all Linux capabilities unless strictly required and isolated.".to_string(),
                });
            }
            "hostNetwork" if val_lower == "true" => {
                failed.insert("PAC-K8S-002");
                acc.push_finding(PolicySspmFinding {
                    control_id: "PAC-K8S-002".to_string(),
                    domain: AuditDomain::PolicyAsCode,
                    title: "Pod shares host network namespace (`hostNetwork: true`)".to_string(),
                    severity: PolicySeverity::High,
                    resource: artifact.path.clone(),
                    line: Some(line_no),
                    evidence: trimmed.to_string(),
                    compliance_refs: vec![
                        "CIS Kubernetes Benchmark 5.2.4".to_string(),
                        "NIST SP 800-53 SC-7".to_string(),
                        "SOC2 CC6.6".to_string(),
                    ],
                    remediation: "Set `spec.hostNetwork: false` so workloads remain isolated behind Kubernetes NetworkPolicies.".to_string(),
                });
            }
            "hostPID" if val_lower == "true" => {
                failed.insert("PAC-K8S-003");
                acc.push_finding(PolicySspmFinding {
                    control_id: "PAC-K8S-003".to_string(),
                    domain: AuditDomain::PolicyAsCode,
                    title: "Pod shares host PID namespace (`hostPID: true`)".to_string(),
                    severity: PolicySeverity::High,
                    resource: artifact.path.clone(),
                    line: Some(line_no),
                    evidence: trimmed.to_string(),
                    compliance_refs: vec![
                        "CIS Kubernetes Benchmark 5.2.2".to_string(),
                        "NIST SP 800-53 SC-39".to_string(),
                        "SOC2 CC6.6".to_string(),
                    ],
                    remediation: "Set `spec.hostPID: false` to prevent containers from inspecting or signaling host processes.".to_string(),
                });
            }
            "allowPrivilegeEscalation" if val_lower == "true" => {
                failed.insert("PAC-K8S-004");
                acc.push_finding(PolicySspmFinding {
                    control_id: "PAC-K8S-004".to_string(),
                    domain: AuditDomain::PolicyAsCode,
                    title: "Container allows privilege escalation (`allowPrivilegeEscalation: true`)"
                        .to_string(),
                    severity: PolicySeverity::High,
                    resource: artifact.path.clone(),
                    line: Some(line_no),
                    evidence: trimmed.to_string(),
                    compliance_refs: vec![
                        "CIS Kubernetes Benchmark 5.2.5".to_string(),
                        "NIST SP 800-53 AC-6".to_string(),
                        "SOC2 CC6.1".to_string(),
                    ],
                    remediation: "Set `securityContext.allowPrivilegeEscalation: false` to enforce `no_new_privs` on container processes.".to_string(),
                });
            }
            "runAsNonRoot" if val_lower == "false" => {
                failed.insert("PAC-K8S-005");
                acc.push_finding(PolicySspmFinding {
                    control_id: "PAC-K8S-005".to_string(),
                    domain: AuditDomain::PolicyAsCode,
                    title: "Workload permits running as root (`runAsNonRoot: false`)".to_string(),
                    severity: PolicySeverity::High,
                    resource: artifact.path.clone(),
                    line: Some(line_no),
                    evidence: trimmed.to_string(),
                    compliance_refs: vec![
                        "CIS Kubernetes Benchmark 5.2.6".to_string(),
                        "NIST SP 800-53 AC-6(1)".to_string(),
                        "SOC2 CC6.1".to_string(),
                    ],
                    remediation: "Set `securityContext.runAsNonRoot: true` and specify a non-zero `runAsUser` UID.".to_string(),
                });
            }
            "verbs" | "resources" => {
                let rbac_kind = if key == "verbs" { "verbs" } else { "resources" };
                if val_trimmed.is_empty() {
                    doc.active_rbac_list = Some((rbac_kind, effective_indent));
                } else if yaml_inline_contains_wildcard(val_trimmed) {
                    failed.insert("PAC-K8S-007");
                    acc.push_finding(PolicySspmFinding {
                        control_id: "PAC-K8S-007".to_string(),
                        domain: AuditDomain::PolicyAsCode,
                        title: format!("Kubernetes RBAC grants wildcard `{rbac_kind}` (`*`)"),
                        severity: PolicySeverity::Critical,
                        resource: artifact.path.clone(),
                        line: Some(line_no),
                        evidence: trimmed.to_string(),
                        compliance_refs: vec![
                            "CIS Kubernetes Benchmark 5.1.3".to_string(),
                            "NIST SP 800-53 AC-6".to_string(),
                            "SOC2 CC6.1".to_string(),
                        ],
                        remediation: "Replace wildcard (`*`) RBAC verbs and resources with explicit least-privilege API verbs and resource names.".to_string(),
                    });
                }
            }
            // Skip Kyverno negative validation patterns such as `image: "!*:latest"`.
            "image"
                if !val_unquoted.starts_with('!')
                    && (val_lower.ends_with(":latest") || val_lower.contains(":latest@")) =>
            {
                failed.insert("PAC-K8S-008");
                acc.push_finding(PolicySspmFinding {
                    control_id: "PAC-K8S-008".to_string(),
                    domain: AuditDomain::PolicyAsCode,
                    title: "Container image uses mutable `:latest` tag".to_string(),
                    severity: PolicySeverity::Medium,
                    resource: artifact.path.clone(),
                    line: Some(line_no),
                    evidence: trimmed.to_string(),
                    compliance_refs: vec![
                        "CIS Kubernetes Benchmark 5.5.1".to_string(),
                        "NIST SP 800-218 (SSDF)".to_string(),
                        "SOC2 CC8.1".to_string(),
                    ],
                    remediation: "Pin container images to immutable release tags and SHA-256 digests (`@sha256:...`).".to_string(),
                });
            }
            _ => {}
        }
    }

    if doc.start_line > 0 {
        doc.finalize_doc(&artifact.path, &mut failed, acc);
    }

    acc.record_control_set(K8S_CONTROLS, &failed);
}

fn split_yaml_key_value(line: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b':' if !in_single && !in_double => {
                // YAML key separator requires end-of-line or whitespace after `:`.
                let next_is_sep = bytes.get(i + 1).is_none_or(|&n| n.is_ascii_whitespace());
                if next_is_sep {
                    return Some((&line[..i], &line[i + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}

fn yaml_inline_contains_wildcard(val: &str) -> bool {
    let trimmed = val.trim();
    if unquote_scalar(trimmed) == "*" {
        return true;
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        for item in inner.split(',') {
            if unquote_scalar(item.trim()) == "*" {
                return true;
            }
        }
    }
    false
}

// ============================================================================
// 3. Terraform / HCL & IAM Linear-Time Auditor
// ============================================================================

const TF_CONTROLS: &[&str] = &[
    "PAC-TF-001",
    "PAC-TF-002",
    "PAC-TF-003",
    "PAC-TF-004",
    "PAC-TF-005",
];

#[derive(Default)]
struct HclBlockFrame {
    start_line: usize,
    is_egress: bool,
    is_logging_block: bool,
    is_firewall_block: bool,
    has_open_cidr: bool,
    open_cidr_line: Option<usize>,
    open_cidr_evidence: String,
    from_port: Option<i64>,
    to_port: Option<i64>,
    exposes_ssh: bool,
    exposes_rdp: bool,
    has_wildcard_port: bool,
    has_iam_action_wildcard: bool,
    iam_action_line: Option<usize>,
    iam_action_evidence: String,
    has_iam_resource_wildcard: bool,
    iam_effect_deny: bool,
}

impl HclBlockFrame {
    fn new(header_lower: &str, start_line: usize) -> Self {
        let is_egress = header_lower.starts_with("egress")
            || header_lower.contains("egress_rule")
            || header_lower.contains("outbound");
        let is_logging_block = header_lower.contains("logging")
            || header_lower.contains("access_logs")
            || header_lower.contains("audit_log")
            || header_lower.contains("cloudtrail")
            || header_lower.contains("flow_log");
        let is_firewall_block = header_lower.contains("security_group")
            || header_lower.contains("firewall")
            || header_lower.contains("network_security")
            || header_lower.starts_with("ingress");
        Self {
            start_line,
            is_egress,
            is_logging_block,
            is_firewall_block,
            ..Self::default()
        }
    }

    fn record_port(&mut self, port: u16) {
        if port == 22 {
            self.exposes_ssh = true;
        } else if port == 3389 {
            self.exposes_rdp = true;
        }
    }

    fn covers_port(&self, port: u16) -> bool {
        let port_i64 = i64::from(port);
        if self.has_wildcard_port
            || (port == 22 && self.exposes_ssh)
            || (port == 3389 && self.exposes_rdp)
        {
            return true;
        }
        match (self.from_port, self.to_port) {
            (Some(from), Some(to)) => from <= port_i64 && port_i64 <= to,
            (Some(from), None) => from == port_i64,
            (None, Some(to)) => to == port_i64,
            (None, None) => false,
        }
    }

    fn finalize_frame(
        &self,
        artifact_path: &str,
        failed: &mut BTreeSet<&'static str>,
        acc: &mut AuditAccumulator,
    ) {
        if self.has_open_cidr && !self.is_egress {
            let ssh = self.covers_port(22);
            let rdp = self.covers_port(3389);
            if ssh || rdp {
                let exposed = match (ssh, rdp) {
                    (true, true) => "SSH (22) and RDP (3389)",
                    (true, false) => "SSH (22)",
                    (false, true) => "RDP (3389)",
                    (false, false) => "",
                };
                failed.insert("PAC-TF-002");
                acc.push_finding(PolicySspmFinding {
                    control_id: "PAC-TF-002".to_string(),
                    domain: AuditDomain::PolicyAsCode,
                    title: format!("Open internet ingress (`0.0.0.0/0` / `::/0`) exposes {exposed}"),
                    severity: PolicySeverity::Critical,
                    resource: artifact_path.to_string(),
                    line: Some(self.open_cidr_line.unwrap_or(self.start_line.max(1))),
                    evidence: if self.open_cidr_evidence.is_empty() {
                        format!("Open CIDR block exposing {exposed}")
                    } else {
                        self.open_cidr_evidence.clone()
                    },
                    compliance_refs: vec![
                        "CIS AWS Foundations 5.2 / 5.3".to_string(),
                        "NIST SP 800-53 SC-7".to_string(),
                        "SOC2 CC6.6".to_string(),
                    ],
                    remediation: "Restrict SSH/RDP ingress to corporate bastion/VPN CIDRs or replace direct port exposure with SSM Session Manager / zero-trust identity proxies.".to_string(),
                });
            }
        }

        if self.has_iam_action_wildcard && self.has_iam_resource_wildcard && !self.iam_effect_deny {
            failed.insert("PAC-TF-003");
            acc.push_finding(PolicySspmFinding {
                control_id: "PAC-TF-003".to_string(),
                domain: AuditDomain::PolicyAsCode,
                title: "Wildcard IAM policy grants full `*` actions on `*` resources".to_string(),
                severity: PolicySeverity::Critical,
                resource: artifact_path.to_string(),
                line: Some(self.iam_action_line.unwrap_or(self.start_line.max(1))),
                evidence: if self.iam_action_evidence.is_empty() {
                    "Action = \"*\" with Resource = \"*\"".to_string()
                } else {
                    self.iam_action_evidence.clone()
                },
                compliance_refs: vec![
                    "CIS AWS Foundations 1.16".to_string(),
                    "NIST SP 800-53 AC-6".to_string(),
                    "SOC2 CC6.1".to_string(),
                ],
                remediation: "Scope IAM policy statements to explicit service actions, least-privilege resource ARNs, and condition keys.".to_string(),
            });
        }
    }
}

fn audit_terraform_hcl(artifact: &PolicyArtifact, acc: &mut AuditAccumulator) {
    let mut failed: BTreeSet<&'static str> = BTreeSet::new();
    let mut stack: Vec<HclBlockFrame> = vec![HclBlockFrame {
        start_line: 1,
        ..HclBlockFrame::default()
    }];
    let mut in_block_comment = false;

    for (idx, raw_line) in artifact.content.lines().enumerate() {
        let line_no = idx + 1;
        let code = strip_hcl_comments(raw_line, &mut in_block_comment);
        if code.trim().is_empty() {
            continue;
        }

        // Split line around `{` and `}` outside quotes so both multi-line HCL and single-line
        // JSON IAM statements are parsed accurately in O(N).
        let mut segment_start = 0usize;
        let mut in_double = false;
        let mut in_single = false;
        let mut escaped = false;
        let bytes = code.as_bytes();

        for (i, &b) in bytes.iter().enumerate() {
            if escaped {
                escaped = false;
                continue;
            }
            match b {
                b'\\' if in_double => escaped = true,
                b'"' if !in_single => in_double = !in_double,
                b'\'' if !in_double => in_single = !in_single,
                b'{' if !in_double && !in_single => {
                    let seg = code[segment_start..i].trim();
                    if !seg.is_empty() {
                        inspect_hcl_segment(
                            seg,
                            line_no,
                            &artifact.path,
                            &mut stack,
                            &mut failed,
                            acc,
                        );
                    }
                    let header_lower = seg.to_ascii_lowercase();
                    stack.push(HclBlockFrame::new(&header_lower, line_no));
                    segment_start = i + 1;
                }
                b'}' if !in_double && !in_single => {
                    let seg = code[segment_start..i].trim();
                    if !seg.is_empty() {
                        inspect_hcl_segment(
                            seg,
                            line_no,
                            &artifact.path,
                            &mut stack,
                            &mut failed,
                            acc,
                        );
                    }
                    if stack.len() > 1
                        && let Some(closed) = stack.pop()
                    {
                        // Propagate nested `allow { ports = ["22"] }` into parent firewall resource.
                        if let Some(parent) = stack.last_mut()
                            && parent.is_firewall_block
                            && !closed.has_open_cidr
                        {
                            parent.exposes_ssh |= closed.exposes_ssh;
                            parent.exposes_rdp |= closed.exposes_rdp;
                            if closed.has_wildcard_port {
                                parent.has_wildcard_port = true;
                            }
                            if parent.from_port.is_none() {
                                parent.from_port = closed.from_port;
                            }
                            if parent.to_port.is_none() {
                                parent.to_port = closed.to_port;
                            }
                        }
                        closed.finalize_frame(&artifact.path, &mut failed, acc);
                    }
                    segment_start = i + 1;
                }
                _ => {}
            }
        }

        let tail = code[segment_start..].trim();
        if !tail.is_empty() {
            inspect_hcl_segment(tail, line_no, &artifact.path, &mut stack, &mut failed, acc);
        }
    }

    // Finalize any remaining open/root frames.
    while let Some(frame) = stack.pop() {
        frame.finalize_frame(&artifact.path, &mut failed, acc);
    }

    acc.record_control_set(TF_CONTROLS, &failed);
}

fn inspect_hcl_segment(
    segment: &str,
    line_no: usize,
    artifact_path: &str,
    stack: &mut [HclBlockFrame],
    failed: &mut BTreeSet<&'static str>,
    acc: &mut AuditAccumulator,
) {
    // Support comma-separated JSON fields on the same line (e.g. `"Effect": "Allow", "Action": "*", "Resource": "*"`).
    for stmt in split_top_level_commas(segment) {
        let trimmed = stmt.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        if let Some(frame) = stack.last_mut()
            && (lower.contains("0.0.0.0/0") || lower.contains("::/0"))
        {
            frame.has_open_cidr = true;
            frame.open_cidr_line.get_or_insert(line_no);
            if frame.open_cidr_evidence.is_empty() {
                frame.open_cidr_evidence = trimmed.to_string();
            }
        }

        let Some((raw_key, raw_val)) = split_hcl_or_json_kv(trimmed) else {
            continue;
        };
        let key = unquote_scalar(raw_key.trim()).to_ascii_lowercase();
        let val_trimmed = raw_val.trim().trim_end_matches(',').trim();
        let val_unquoted = unquote_scalar(val_trimmed);
        let val_lower = val_unquoted.to_ascii_lowercase();

        // 1. Public storage checks (`PAC-TF-001`).
        let is_public_storage = matches!(
            (key.as_str(), val_lower.as_str()),
            (
                "acl",
                "public-read" | "public-read-write" | "authenticated-read"
            ) | ("block_public_acls", "false")
                | ("block_public_policy", "false")
                | ("ignore_public_acls", "false")
                | ("restrict_public_buckets", "false")
                | ("allow_blob_public_access", "true")
                | ("allow_nested_items_to_be_public", "true")
                | ("public_access_prevention", "inherited")
        );
        if is_public_storage {
            failed.insert("PAC-TF-001");
            acc.push_finding(PolicySspmFinding {
                control_id: "PAC-TF-001".to_string(),
                domain: AuditDomain::PolicyAsCode,
                title: "Cloud storage resource permits public access".to_string(),
                severity: PolicySeverity::Critical,
                resource: artifact_path.to_string(),
                line: Some(line_no),
                evidence: trimmed.to_string(),
                compliance_refs: vec![
                    "CIS AWS Foundations 2.1.4".to_string(),
                    "NIST SP 800-53 AC-3".to_string(),
                    "SOC2 CC6.1".to_string(),
                ],
                remediation: "Set bucket ACL to `private` and enable all four Public Access Block settings (`block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets = true`).".to_string(),
            });
        }

        // 2. Network / Firewall port & direction tracking (`PAC-TF-002`).
        if let Some(frame) = stack.last_mut() {
            match key.as_str() {
                "type" | "direction" if matches!(val_lower.as_str(), "egress" | "outbound") => {
                    frame.is_egress = true;
                }
                "from_port" | "source_port_range" => {
                    if val_unquoted == "*" {
                        frame.has_wildcard_port = true;
                    } else if let Ok(p) = val_unquoted.parse::<i64>() {
                        frame.from_port = Some(p);
                    }
                }
                "to_port" | "destination_port_range" => {
                    if val_unquoted == "*" {
                        frame.has_wildcard_port = true;
                    } else if let Ok(p) = val_unquoted.parse::<i64>() {
                        frame.to_port = Some(p);
                    } else if let Some((lo, hi)) = parse_port_range_str(val_unquoted) {
                        frame.from_port = Some(lo);
                        frame.to_port = Some(hi);
                    }
                }
                "port" => {
                    if let Ok(p) = val_unquoted.parse::<u16>() {
                        frame.record_port(p);
                    }
                }
                "ports" | "destination_port_ranges" => {
                    parse_port_list_into(val_trimmed, frame);
                }
                "protocol" | "ip_protocol" if matches!(val_lower.as_str(), "-1" | "all" | "*") => {
                    frame.has_wildcard_port = true;
                }
                _ => {}
            }

            // 3. IAM wildcard action/resource tracking (`PAC-TF-003`).
            match key.as_str() {
                "effect" if val_lower == "deny" => {
                    frame.iam_effect_deny = true;
                }
                "action" | "actions" if yaml_inline_contains_wildcard(val_trimmed) => {
                    frame.has_iam_action_wildcard = true;
                    frame.iam_action_line.get_or_insert(line_no);
                    if frame.iam_action_evidence.is_empty() {
                        frame.iam_action_evidence = trimmed.to_string();
                    }
                }
                "resource" | "resources" if yaml_inline_contains_wildcard(val_trimmed) => {
                    frame.has_iam_resource_wildcard = true;
                }
                _ => {}
            }
        }

        // 4. Unencrypted storage checks (`PAC-TF-004`).
        let is_unencrypted = matches!(
            (key.as_str(), val_lower.as_str()),
            ("storage_encrypted", "false")
                | ("encrypted", "false")
                | ("enable_encryption", "false")
                | ("at_rest_encryption_enabled", "false")
                | ("encrypt_at_rest", "false")
        );
        if is_unencrypted {
            failed.insert("PAC-TF-004");
            acc.push_finding(PolicySspmFinding {
                control_id: "PAC-TF-004".to_string(),
                domain: AuditDomain::PolicyAsCode,
                title: "Storage or database resource disables encryption at rest".to_string(),
                severity: PolicySeverity::High,
                resource: artifact_path.to_string(),
                line: Some(line_no),
                evidence: trimmed.to_string(),
                compliance_refs: vec![
                    "CIS AWS Foundations 2.2.1 / 2.3.1".to_string(),
                    "NIST SP 800-53 SC-28".to_string(),
                    "SOC2 CC6.1".to_string(),
                ],
                remediation: "Enable encryption at rest (`storage_encrypted = true` / `encrypted = true`) backed by a customer-managed KMS key.".to_string(),
            });
        }

        // 5. Disabled logging / audit trail checks (`PAC-TF-005`).
        let in_logging_block = stack.last().is_some_and(|f| f.is_logging_block);
        let is_logging_disabled =
            matches!(
                (key.as_str(), val_lower.as_str()),
                ("enable_logging", "false")
                    | ("logging_enabled", "false")
                    | ("enable_log_file_validation", "false")
                    | ("is_multi_region_trail", "false")
                    | ("include_global_service_events", "false")
                    | ("audit_log_enabled", "false")
                    | ("enable_audit_logs", "false")
            ) || (in_logging_block && key == "enabled" && val_lower == "false");

        if is_logging_disabled {
            failed.insert("PAC-TF-005");
            acc.push_finding(PolicySspmFinding {
                control_id: "PAC-TF-005".to_string(),
                domain: AuditDomain::PolicyAsCode,
                title: "Cloud audit logging or log integrity validation is disabled".to_string(),
                severity: PolicySeverity::High,
                resource: artifact_path.to_string(),
                line: Some(line_no),
                evidence: trimmed.to_string(),
                compliance_refs: vec![
                    "CIS AWS Foundations 3.1 / 3.2".to_string(),
                    "NIST SP 800-53 AU-2 / AU-9".to_string(),
                    "SOC2 CC7.2".to_string(),
                ],
                remediation: "Enable multi-region audit logging, access logs, and cryptographic log file validation on cloud control-plane and storage resources.".to_string(),
            });
        }
    }
}

fn split_hcl_or_json_kv(line: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'=' if !in_single && !in_double => {
                // Skip `==`, `!=`, `<=`, `>=`, `=>`.
                let prev = i.checked_sub(1).and_then(|p| bytes.get(p)).copied();
                let next = bytes.get(i + 1).copied();
                if matches!(prev, Some(b'=' | b'!' | b'<' | b'>'))
                    || matches!(next, Some(b'=' | b'>'))
                {
                    continue;
                }
                return Some((&line[..i], &line[i + 1..]));
            }
            b':' if !in_single && !in_double => {
                return Some((&line[..i], &line[i + 1..]));
            }
            _ => {}
        }
    }
    None
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut bracket_depth = 0usize;

    for (i, b) in input.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'[' if !in_double && !in_single => bracket_depth += 1,
            b']' if !in_double && !in_single => bracket_depth = bracket_depth.saturating_sub(1),
            b',' if !in_double && !in_single && bracket_depth == 0 => {
                parts.push(&input[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

fn parse_port_range_str(raw: &str) -> Option<(i64, i64)> {
    let (lo, hi) = raw.split_once('-')?;
    let a = lo.trim().parse::<i64>().ok()?;
    let b = hi.trim().parse::<i64>().ok()?;
    Some((a.min(b), a.max(b)))
}

fn parse_port_list_into(val_trimmed: &str, frame: &mut HclBlockFrame) {
    let inner = val_trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(val_trimmed);
    for item in inner.split(',') {
        let token = unquote_scalar(item.trim());
        if token == "*" {
            frame.has_wildcard_port = true;
        } else if let Ok(p) = token.parse::<u16>() {
            frame.record_port(p);
        } else if let Some((lo, hi)) = parse_port_range_str(token) {
            if lo <= 22 && 22 <= hi {
                frame.record_port(22);
            }
            if lo <= 3389 && 3389 <= hi {
                frame.record_port(3389);
            }
        }
    }
}

fn strip_hcl_comments(line: &str, in_block_comment: &mut bool) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    while i < bytes.len() {
        if *in_block_comment {
            if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let b = bytes[i];
        if escaped {
            escaped = false;
            if let Some(ch) = line[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            break;
        }
        if b == b'\\' && in_double {
            out.push('\\');
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            out.push('\'');
            i += 1;
            continue;
        }
        if !in_double && !in_single {
            if b == b'#' {
                break;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                break;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                *in_block_comment = true;
                i += 2;
                continue;
            }
        }
        // Preserve multi-byte UTF-8 characters safely.
        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

// ============================================================================
// 4. SSPM & Device-Trust Baseline Auditor
// ============================================================================

fn audit_single_sspm_snapshot(
    snapshot: &SspmSnapshot,
    policy: &SspmBaselinePolicy,
    acc: &mut AuditAccumulator,
) {
    let resource = format!("{}:{}", snapshot.provider.as_str(), snapshot.tenant_id);
    let mut eval_control = |passed: bool, finding: Option<PolicySspmFinding>| {
        if passed {
            acc.controls_passed += 1;
        } else {
            acc.controls_failed += 1;
            if let Some(f) = finding {
                acc.push_finding(f);
            }
        }
    };

    // 1. MFA enforcement (`SSPM-IDP-001`)
    eval_control(
        snapshot.mfa_enforced,
        (!snapshot.mfa_enforced).then(|| PolicySspmFinding {
            control_id: "SSPM-IDP-001".to_string(),
            domain: AuditDomain::Sspm,
            title: "Phishing-resistant MFA is not enforced across all tenant users".to_string(),
            severity: PolicySeverity::Critical,
            resource: resource.clone(),
            line: None,
            evidence: format!("provider={} mfa_enforced=false", snapshot.provider.as_str()),
            compliance_refs: vec![
                "CIS Controls v8 6.3 / 6.5".to_string(),
                "NIST SP 800-53 IA-2(1)".to_string(),
                "SOC2 CC6.1".to_string(),
            ],
            remediation: "Enforce phishing-resistant MFA (WebAuthn/FIDO2 or hardware security keys) for all interactive human and privileged accounts.".to_string(),
        }),
    );

    // 2. Legacy authentication disabled (`SSPM-IDP-002`)
    eval_control(
        snapshot.legacy_auth_disabled,
        (!snapshot.legacy_auth_disabled).then(|| PolicySspmFinding {
            control_id: "SSPM-IDP-002".to_string(),
            domain: AuditDomain::Sspm,
            title: "Legacy non-MFA authentication protocols remain enabled".to_string(),
            severity: PolicySeverity::High,
            resource: resource.clone(),
            line: None,
            evidence: format!(
                "provider={} legacy_auth_disabled=false",
                snapshot.provider.as_str()
            ),
            compliance_refs: vec![
                "CIS Controls v8 4.8".to_string(),
                "NIST SP 800-53 IA-2".to_string(),
                "SOC2 CC6.1".to_string(),
            ],
            remediation: "Block legacy basic/IMAP/POP/SMTP/ActiveSync authentication via Conditional Access or tenant sign-on policy.".to_string(),
        }),
    );

    // 3. Privileged admin count <= threshold (`SSPM-IDP-003`)
    let max_admins = snapshot
        .max_privileged_admins
        .unwrap_or(policy.max_privileged_admins);
    let admins_ok = snapshot.privileged_admin_count <= max_admins;
    eval_control(
        admins_ok,
        (!admins_ok).then(|| PolicySspmFinding {
            control_id: "SSPM-IDP-003".to_string(),
            domain: AuditDomain::Sspm,
            title: "Standing privileged administrator count exceeds baseline threshold".to_string(),
            severity: PolicySeverity::High,
            resource: resource.clone(),
            line: None,
            evidence: format!(
                "privileged_admin_count={} exceeds threshold={max_admins}",
                snapshot.privileged_admin_count
            ),
            compliance_refs: vec![
                "CIS Controls v8 5.4".to_string(),
                "NIST SP 800-53 AC-6(5)".to_string(),
                "SOC2 CC6.2".to_string(),
            ],
            remediation: "Reduce standing super-admin assignments to <= threshold and migrate operators to just-in-time (JIT) privileged access elevation.".to_string(),
        }),
    );

    // 4. OAuth app consent restrictions (`SSPM-IDP-004`)
    eval_control(
        snapshot.oauth_app_consent_restricted,
        (!snapshot.oauth_app_consent_restricted).then(|| PolicySspmFinding {
            control_id: "SSPM-IDP-004".to_string(),
            domain: AuditDomain::Sspm,
            title: "Unrestricted third-party OAuth application consent permitted".to_string(),
            severity: PolicySeverity::High,
            resource: resource.clone(),
            line: None,
            evidence: format!(
                "provider={} oauth_app_consent_restricted=false",
                snapshot.provider.as_str()
            ),
            compliance_refs: vec![
                "CIS Controls v8 6.8".to_string(),
                "NIST SP 800-53 CM-7".to_string(),
                "SOC2 CC6.1".to_string(),
            ],
            remediation: "Require administrator approval for third-party OAuth app grants and allowlist verified publisher integrations only.".to_string(),
        }),
    );

    // 5. SSO / SAML enforcement (`SSPM-IDP-005`)
    eval_control(
        snapshot.sso_saml_enforced,
        (!snapshot.sso_saml_enforced).then(|| PolicySspmFinding {
            control_id: "SSPM-IDP-005".to_string(),
            domain: AuditDomain::Sspm,
            title: "Enterprise SSO / SAML authentication is not enforced".to_string(),
            severity: PolicySeverity::High,
            resource: resource.clone(),
            line: None,
            evidence: format!(
                "provider={} sso_saml_enforced=false",
                snapshot.provider.as_str()
            ),
            compliance_refs: vec![
                "CIS Controls v8 6.7".to_string(),
                "NIST SP 800-207 (ZTA)".to_string(),
                "SOC2 CC6.1".to_string(),
            ],
            remediation: "Enforce SAML 2.0 / OIDC SSO through the central identity provider and disable local password fallback except break-glass accounts.".to_string(),
        }),
    );

    // 6. Session max lifetime (`SSPM-IDP-006`)
    let session_ok = snapshot.session_max_lifetime_hours > 0
        && snapshot.session_max_lifetime_hours <= policy.max_session_lifetime_hours;
    eval_control(
        session_ok,
        (!session_ok).then(|| {
            let unlimited = snapshot.session_max_lifetime_hours == 0;
            PolicySspmFinding {
                control_id: "SSPM-IDP-006".to_string(),
                domain: AuditDomain::Sspm,
                title: if unlimited {
                    "Interactive session lifetime is unlimited or unconfigured".to_string()
                } else {
                    "Interactive session maximum lifetime exceeds baseline threshold".to_string()
                },
                severity: if unlimited || snapshot.session_max_lifetime_hours > 24 {
                    PolicySeverity::High
                } else {
                    PolicySeverity::Medium
                },
                resource: resource.clone(),
                line: None,
                evidence: format!(
                    "session_max_lifetime_hours={} (baseline <= {}h)",
                    snapshot.session_max_lifetime_hours, policy.max_session_lifetime_hours
                ),
                compliance_refs: vec![
                    "CIS Controls v8 6.2".to_string(),
                    "NIST SP 800-53 AC-12".to_string(),
                    "SOC2 CC6.1".to_string(),
                ],
                remediation: format!(
                    "Enforce bounded session lifetimes (<= {} hours) and idle session re-authentication.",
                    policy.max_session_lifetime_hours
                ),
            }
        }),
    );

    // 7 & 8. GitHub Org / SCM controls (`SSPM-GH-001`, `SSPM-GH-002`)
    let evaluate_secret_scanning =
        snapshot.provider == SspmProvider::GitHubOrg || snapshot.secret_scanning_enabled.is_some();
    if evaluate_secret_scanning {
        let enabled = snapshot.secret_scanning_enabled == Some(true);
        eval_control(
            enabled,
            (!enabled).then(|| PolicySspmFinding {
                control_id: "SSPM-GH-001".to_string(),
                domain: AuditDomain::Sspm,
                title: "Organization secret scanning and push protection not enabled".to_string(),
                severity: PolicySeverity::High,
                resource: resource.clone(),
                line: None,
                evidence: format!(
                    "provider={} secret_scanning_enabled={:?}",
                    snapshot.provider.as_str(),
                    snapshot.secret_scanning_enabled
                ),
                compliance_refs: vec![
                    "CIS GitHub Benchmark 1.2".to_string(),
                    "NIST SP 800-218 PW.6".to_string(),
                    "SOC2 CC8.1".to_string(),
                ],
                remediation: "Enable organization-wide secret scanning with push protection across all active repositories.".to_string(),
            }),
        );
    }

    let evaluate_branch_protection = snapshot.provider == SspmProvider::GitHubOrg
        || snapshot.branch_protection_enabled.is_some();
    if evaluate_branch_protection {
        let enabled = snapshot.branch_protection_enabled == Some(true);
        eval_control(
            enabled,
            (!enabled).then(|| PolicySspmFinding {
                control_id: "SSPM-GH-002".to_string(),
                domain: AuditDomain::Sspm,
                title: "Default-branch protection rules are not enforced".to_string(),
                severity: PolicySeverity::High,
                resource: resource.clone(),
                line: None,
                evidence: format!(
                    "provider={} branch_protection_enabled={:?}",
                    snapshot.provider.as_str(),
                    snapshot.branch_protection_enabled
                ),
                compliance_refs: vec![
                    "CIS GitHub Benchmark 1.1".to_string(),
                    "NIST SP 800-218 PS.1".to_string(),
                    "SOC2 CC8.1".to_string(),
                ],
                remediation: "Enforce branch protection or rulesets requiring pull-request reviews, signed commits, status checks, and disabled force-pushes.".to_string(),
            }),
        );
    }

    // 9–12. Device-Trust compliance (`SSPM-DEV-001` .. `SSPM-DEV-004`)
    if let Some(dt) = &snapshot.device_trust {
        let mdm_ok = dt.mdm_enrollment_pct >= policy.min_mdm_enrollment_pct;
        eval_control(
            mdm_ok,
            (!mdm_ok).then(|| PolicySspmFinding {
                control_id: "SSPM-DEV-001".to_string(),
                domain: AuditDomain::DeviceTrust,
                title: "MDM endpoint enrollment below baseline threshold".to_string(),
                severity: PolicySeverity::High,
                resource: resource.clone(),
                line: None,
                evidence: format!(
                    "mdm_enrollment_pct={}% (baseline >= {}%)",
                    dt.mdm_enrollment_pct, policy.min_mdm_enrollment_pct
                ),
                compliance_refs: vec![
                    "CIS Controls v8 1.1".to_string(),
                    "NIST SP 800-207 (ZTA)".to_string(),
                    "SOC2 CC6.7".to_string(),
                ],
                remediation: "Enroll remaining corporate endpoints into MDM and quarantine unenrolled devices from corporate SaaS access.".to_string(),
            }),
        );

        let fde_ok = dt.disk_encryption_pct >= policy.min_disk_encryption_pct;
        eval_control(
            fde_ok,
            (!fde_ok).then(|| PolicySspmFinding {
                control_id: "SSPM-DEV-002".to_string(),
                domain: AuditDomain::DeviceTrust,
                title: "Endpoint full-disk encryption coverage below baseline threshold".to_string(),
                severity: PolicySeverity::High,
                resource: resource.clone(),
                line: None,
                evidence: format!(
                    "disk_encryption_pct={}% (baseline >= {}%)",
                    dt.disk_encryption_pct, policy.min_disk_encryption_pct
                ),
                compliance_refs: vec![
                    "CIS Controls v8 3.6".to_string(),
                    "NIST SP 800-53 SC-28".to_string(),
                    "SOC2 CC6.1".to_string(),
                ],
                remediation: "Mandate FileVault/BitLocker/LUKS full-disk encryption with escrowed recovery keys via MDM compliance profiles.".to_string(),
            }),
        );

        let patch_ok = dt.os_patch_compliance_pct >= policy.min_os_patch_compliance_pct;
        eval_control(
            patch_ok,
            (!patch_ok).then(|| PolicySspmFinding {
                control_id: "SSPM-DEV-003".to_string(),
                domain: AuditDomain::DeviceTrust,
                title: "Endpoint OS security patch compliance below baseline threshold".to_string(),
                severity: PolicySeverity::Medium,
                resource: resource.clone(),
                line: None,
                evidence: format!(
                    "os_patch_compliance_pct={}% (baseline >= {}%)",
                    dt.os_patch_compliance_pct, policy.min_os_patch_compliance_pct
                ),
                compliance_refs: vec![
                    "CIS Controls v8 7.3".to_string(),
                    "NIST SP 800-53 SI-2".to_string(),
                    "SOC2 CC7.1".to_string(),
                ],
                remediation: "Enforce automated OS security update deadlines via MDM and restrict access for devices past patch grace periods.".to_string(),
            }),
        );

        eval_control(
            dt.unmanaged_device_blocked,
            (!dt.unmanaged_device_blocked).then(|| PolicySspmFinding {
                control_id: "SSPM-DEV-004".to_string(),
                domain: AuditDomain::DeviceTrust,
                title: "Unmanaged devices are not blocked at identity boundary".to_string(),
                severity: PolicySeverity::High,
                resource: resource.clone(),
                line: None,
                evidence: "unmanaged_device_blocked=false".to_string(),
                compliance_refs: vec![
                    "CIS Controls v8 4.1".to_string(),
                    "NIST SP 800-207 (ZTA)".to_string(),
                    "SOC2 CC6.6".to_string(),
                ],
                remediation: "Configure Conditional Access / Device Trust policies requiring managed, compliant device posture for corporate SaaS sessions.".to_string(),
            }),
        );
    }
}

// ============================================================================
// Shared O(N) Lexical Helpers
// ============================================================================

fn strip_hash_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, b) in line.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => return &line[..i],
            _ => {}
        }
    }
    line
}

fn normalize_ascii_spaces(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn unquote_scalar(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn count_char_outside_quotes(line: &str, target: char) -> usize {
    let mut count = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            c if c == target && !in_single && !in_double => count += 1,
            _ => {}
        }
    }
    count
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opa_rego_auditor_flags_default_allow_missing_deny_wildcards_and_unguarded_claims()
    -> Result<(), Box<dyn std::error::Error>> {
        let insecure_default_allow = PolicyArtifact {
            path: "policies/insecure_allow.rego".to_string(),
            kind: PolicyArtifactKind::OpaRego,
            content: r#"
package authz
import rego.v1

default allow := true

allow if {
    input.user.role == "*"
}

allow if {
    [_, payload, _] := io.jwt.decode(input.token)
    payload.admin == true
}

allow if {
    input.headers["x-forwarded-user"] == "root"
}
"#
            .to_string(),
        };

        let missing_default_deny = PolicyArtifact {
            path: "policies/missing_default.rego".to_string(),
            kind: PolicyArtifactKind::OpaRego,
            content: r#"
package billing
import rego.v1

allow if {
    input.role == "admin"
}

allow if {
    input.claims.scope == "billing:write"
}
"#
            .to_string(),
        };

        let report = audit_policy_as_code(&[insecure_default_allow, missing_default_deny])?;
        assert_eq!(report.artifacts_audited, 2);
        assert!(report.verify_receipt());
        assert!(report.posture_score < 50);

        let ids: BTreeSet<&str> = report
            .findings
            .iter()
            .map(|f| f.control_id.as_str())
            .collect();
        assert!(ids.contains("PAC-OPA-001"), "missing default-allow finding");
        assert!(
            ids.contains("PAC-OPA-002"),
            "missing default-deny omission finding"
        );
        assert!(
            ids.contains("PAC-OPA-003"),
            "missing wildcard/admin bypass finding"
        );
        assert!(
            ids.contains("PAC-OPA-004"),
            "missing unguarded claims finding"
        );
        Ok(())
    }

    #[test]
    fn opa_rego_hardened_policy_passes_with_perfect_score() -> Result<(), Box<dyn std::error::Error>>
    {
        let hardened = PolicyArtifact {
            path: "policies/hardened.rego".to_string(),
            kind: PolicyArtifactKind::OpaRego,
            content: r#"
package authz
import rego.v1

default allow := false

allow if {
    io.jwt.verify_rs256(input.token, data.jwks)
    [_, payload, _] := io.jwt.decode(input.token)
    payload.iss == "https://idp.internal.example"
    input.subject.verified == true
    input.subject.tenant_id == input.resource.tenant_id
    input.action == "read"
}
"#
            .to_string(),
        };

        let report = audit_policy_as_code(&[hardened])?;
        assert!(
            report.findings.is_empty(),
            "findings: {:?}",
            report.findings
        );
        assert_eq!(report.controls_evaluated, 4);
        assert_eq!(report.controls_passed, 4);
        assert_eq!(report.controls_failed, 0);
        assert_eq!(report.posture_score, 100);
        assert!(report.verify_receipt());
        Ok(())
    }

    #[test]
    fn kyverno_and_k8s_yaml_auditor_flags_all_eight_controls_and_passes_hardened_manifest()
    -> Result<(), Box<dyn std::error::Error>> {
        let insecure_yaml = PolicyArtifact {
            path: "k8s/insecure-cluster.yaml".to_string(),
            kind: PolicyArtifactKind::KyvernoYaml,
            content: r#"
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: audit-only-policy
spec:
  validationFailureAction: Audit
  rules:
    - name: check-something
      validate:
        message: "audit only"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: risky-app
spec:
  template:
    spec:
      hostNetwork: true
      hostPID: true
      containers:
        - name: web
          image: ghcr.io/acme/web:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsNonRoot: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: overly-broad
rules:
  - apiGroups: [""]
    resources:
      - "*"
    verbs: ["get", "*"]
"#
            .to_string(),
        };

        let bad_report = audit_policy_as_code(&[insecure_yaml])?;
        assert!(bad_report.verify_receipt());
        let bad_ids: BTreeSet<&str> = bad_report
            .findings
            .iter()
            .map(|f| f.control_id.as_str())
            .collect();
        for expected in K8S_CONTROLS {
            assert!(
                bad_ids.contains(expected),
                "expected K8s control {expected} in {:?}",
                bad_ids
            );
        }
        assert_eq!(bad_report.controls_evaluated, 8);
        assert_eq!(bad_report.controls_failed, 8);
        assert_eq!(bad_report.controls_passed, 0);

        let hardened_yaml = PolicyArtifact {
            path: "k8s/hardened.yaml".to_string(),
            kind: PolicyArtifactKind::KyvernoYaml,
            content: r#"
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-latest-tag
spec:
  validationFailureAction: Enforce
  rules:
    - name: validate-image-tag
      validate:
        message: "Using ':latest' tag is forbidden."
        pattern:
          spec:
            containers:
              - image: "!*:latest"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-app
spec:
  template:
    spec:
      hostNetwork: false
      hostPID: false
      containers:
        - name: api
          image: ghcr.io/acme/api:1.4.2@sha256:0123456789abcdef
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            runAsNonRoot: true
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: reader
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
"#
            .to_string(),
        };

        let good_report = audit_policy_as_code(&[hardened_yaml])?;
        assert!(
            good_report.findings.is_empty(),
            "unexpected findings on hardened YAML: {:?}",
            good_report.findings
        );
        assert_eq!(good_report.posture_score, 100);
        assert_eq!(good_report.controls_passed, 8);
        assert!(good_report.verify_receipt());
        Ok(())
    }

    #[test]
    fn terraform_hcl_auditor_flags_public_storage_open_ssh_rdp_wildcard_iam_encryption_and_logging()
    -> Result<(), Box<dyn std::error::Error>> {
        let insecure_tf = PolicyArtifact {
            path: "infra/main.tf".to_string(),
            kind: PolicyArtifactKind::TerraformHcl,
            content: r#"
resource "aws_s3_bucket_acl" "data" {
  bucket = "prod-data"
  acl    = "public-read"
}

resource "aws_s3_bucket_public_access_block" "data" {
  block_public_acls = false
}

resource "aws_security_group" "bastion" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "admin_wildcard" {
  name = "too-broad"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
EOF
}

resource "aws_db_instance" "primary" {
  storage_encrypted = false
}

resource "aws_cloudtrail" "audit" {
  enable_logging = false
}
"#
            .to_string(),
        };

        let bad = audit_policy_as_code(&[insecure_tf])?;
        assert!(bad.verify_receipt());
        let ids: BTreeSet<&str> = bad.findings.iter().map(|f| f.control_id.as_str()).collect();
        for expected in TF_CONTROLS {
            assert!(ids.contains(expected), "missing TF control {expected}");
        }
        assert_eq!(bad.controls_evaluated, 5);
        assert_eq!(bad.controls_failed, 5);

        // Hardened Terraform including wildcard Deny guardrail and egress 0.0.0.0/0 must pass cleanly.
        let hardened_tf = PolicyArtifact {
            path: "infra/hardened.tf".to_string(),
            kind: PolicyArtifactKind::TerraformHcl,
            content: r#"
resource "aws_s3_bucket_acl" "data" {
  acl = "private"
}

resource "aws_s3_bucket_public_access_block" "data" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 65535
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "deny_guardrail" {
  policy = jsonencode({
    Statement = [
      {
        Effect   = "Deny"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_db_instance" "primary" {
  storage_encrypted = true
}

resource "aws_cloudtrail" "audit" {
  enable_logging             = true
  enable_log_file_validation = true
  is_multi_region_trail      = true
}
"#
            .to_string(),
        };

        let good = audit_policy_as_code(&[hardened_tf])?;
        assert!(
            good.findings.is_empty(),
            "unexpected findings on hardened TF: {:?}",
            good.findings
        );
        assert_eq!(good.controls_passed, 5);
        assert_eq!(good.posture_score, 100);
        assert!(good.verify_receipt());
        Ok(())
    }

    #[test]
    fn sspm_and_device_trust_auditor_evaluates_all_providers_and_computes_deterministic_receipt()
    -> Result<(), Box<dyn std::error::Error>> {
        let weak_github = SspmSnapshot {
            provider: SspmProvider::GitHubOrg,
            tenant_id: "acme-engineering".to_string(),
            mfa_enforced: false,
            legacy_auth_disabled: false,
            privileged_admin_count: 14,
            max_privileged_admins: Some(4),
            oauth_app_consent_restricted: false,
            sso_saml_enforced: false,
            secret_scanning_enabled: Some(false),
            branch_protection_enabled: Some(false),
            session_max_lifetime_hours: 72,
            device_trust: Some(DeviceTrustPosture {
                mdm_enrollment_pct: 78,
                disk_encryption_pct: 82,
                os_patch_compliance_pct: 70,
                unmanaged_device_blocked: false,
            }),
        };

        let hardened_okta = SspmSnapshot {
            provider: SspmProvider::Okta,
            tenant_id: "acme-corp".to_string(),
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
                os_patch_compliance_pct: 96,
                unmanaged_device_blocked: true,
            }),
        };

        let weak_report = audit_sspm_posture(std::slice::from_ref(&weak_github))?;
        assert_eq!(weak_report.snapshots_audited, 1);
        assert_eq!(weak_report.controls_evaluated, 12);
        assert_eq!(weak_report.controls_failed, 12);
        assert_eq!(weak_report.controls_passed, 0);
        assert_eq!(weak_report.posture_score, 0);
        assert!(weak_report.verify_receipt());
        assert!(
            weak_report
                .findings
                .iter()
                .all(|f| !f.compliance_refs.is_empty() && !f.remediation.is_empty())
        );

        // Deterministic receipt check: repeated audit produces identical BLAKE3 receipt.
        let repeat = audit_sspm_posture(&[weak_github])?;
        assert_eq!(weak_report.receipt_blake3, repeat.receipt_blake3);

        // Tampering with the report invalidates the BLAKE3 receipt.
        let mut tampered = repeat;
        tampered.posture_score = 99;
        assert!(!tampered.verify_receipt());

        let good_report = audit_sspm_posture(&[hardened_okta])?;
        assert_eq!(good_report.controls_evaluated, 10);
        assert_eq!(good_report.controls_passed, 10);
        assert_eq!(good_report.controls_failed, 0);
        assert_eq!(good_report.posture_score, 100);
        assert!(good_report.findings.is_empty());
        assert!(good_report.verify_receipt());
        Ok(())
    }

    #[test]
    fn bounds_and_input_validation_are_strictly_enforced() -> Result<(), Box<dyn std::error::Error>>
    {
        let oversized = PolicyArtifact {
            path: "huge.rego".to_string(),
            kind: PolicyArtifactKind::OpaRego,
            content: "a".repeat(MAX_POLICY_BYTES + 1),
        };
        assert!(matches!(
            audit_policy_as_code(&[oversized]),
            Err(PolicySspmError::ArtifactTooLarge { .. })
        ));

        let too_many: Vec<PolicyArtifact> = (0..=MAX_POLICY_ARTIFACTS)
            .map(|i| PolicyArtifact {
                path: format!("p{i}.rego"),
                kind: PolicyArtifactKind::OpaRego,
                content: "default allow := false\n".to_string(),
            })
            .collect();
        assert!(matches!(
            audit_policy_as_code(&too_many),
            Err(PolicySspmError::TooManyArtifacts { .. })
        ));

        let bad_pct = SspmSnapshot {
            provider: SspmProvider::EntraId,
            tenant_id: "contoso".to_string(),
            mfa_enforced: true,
            legacy_auth_disabled: true,
            privileged_admin_count: 2,
            max_privileged_admins: None,
            oauth_app_consent_restricted: true,
            sso_saml_enforced: true,
            secret_scanning_enabled: None,
            branch_protection_enabled: None,
            session_max_lifetime_hours: 8,
            device_trust: Some(DeviceTrustPosture {
                mdm_enrollment_pct: 105,
                disk_encryption_pct: 100,
                os_patch_compliance_pct: 95,
                unmanaged_device_blocked: true,
            }),
        };
        assert!(matches!(
            audit_sspm_posture(&[bad_pct]),
            Err(PolicySspmError::InvalidPercentage {
                field: "device_trust.mdm_enrollment_pct",
                value: 105
            })
        ));

        // Findings cap check: > MAX_POLICY_FINDINGS lines must truncate cleanly without panicking.
        let many_priv_lines = "privileged: true\n".repeat(MAX_POLICY_FINDINGS + 30);
        let cap_artifact = PolicyArtifact {
            path: "k8s/many.yaml".to_string(),
            kind: PolicyArtifactKind::KyvernoYaml,
            content: many_priv_lines,
        };
        let capped = audit_policy_as_code(&[cap_artifact])?;
        assert_eq!(capped.findings.len(), MAX_POLICY_FINDINGS);
        assert!(capped.findings_truncated);
        assert!(capped.verify_receipt());
        Ok(())
    }

    #[test]
    fn unified_audit_covers_kyverno_omitted_enforce_hcl_iam_document_and_all_four_providers()
    -> Result<(), Box<dyn std::error::Error>> {
        let artifacts = vec![
            PolicyArtifact {
                path: "k8s/omitted-enforce.yaml".to_string(),
                kind: PolicyArtifactKind::KyvernoYaml,
                content: r#"
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-labels
spec:
  rules:
    - name: check-team
      validate:
        message: "team label required"
"#
                .to_string(),
            },
            PolicyArtifact {
                path: "infra/iam_and_logs.tf".to_string(),
                kind: PolicyArtifactKind::TerraformHcl,
                content: r#"
data "aws_iam_policy_document" "broad" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_ebs_volume" "vol" {
  encrypted = false
}

resource "aws_lb" "edge" {
  access_logs {
    enabled = false
  }
}
"#
                .to_string(),
            },
        ];

        let snapshots = vec![
            SspmSnapshot {
                provider: SspmProvider::EntraId,
                tenant_id: "tenant-entra".to_string(),
                mfa_enforced: true,
                legacy_auth_disabled: true,
                privileged_admin_count: 4,
                max_privileged_admins: None,
                oauth_app_consent_restricted: true,
                sso_saml_enforced: true,
                secret_scanning_enabled: None,
                branch_protection_enabled: None,
                session_max_lifetime_hours: 0, // unlimited -> must fail SSPM-IDP-006
                device_trust: None,
            },
            SspmSnapshot {
                provider: SspmProvider::GoogleWorkspace,
                tenant_id: "tenant-gws".to_string(),
                mfa_enforced: true,
                legacy_auth_disabled: true,
                privileged_admin_count: 3,
                max_privileged_admins: None,
                oauth_app_consent_restricted: true,
                sso_saml_enforced: true,
                secret_scanning_enabled: None,
                branch_protection_enabled: None,
                session_max_lifetime_hours: 10,
                device_trust: Some(DeviceTrustPosture {
                    mdm_enrollment_pct: 97,
                    disk_encryption_pct: 98,
                    os_patch_compliance_pct: 92,
                    unmanaged_device_blocked: true,
                }),
            },
        ];

        let report = audit_policy_and_sspm(&artifacts, &snapshots)?;
        assert_eq!(report.artifacts_audited, 2);
        assert_eq!(report.snapshots_audited, 2);
        assert!(report.verify_receipt());
        assert_eq!(
            report.controls_evaluated,
            report.controls_passed + report.controls_failed
        );

        let ids: BTreeSet<&str> = report
            .findings
            .iter()
            .map(|f| f.control_id.as_str())
            .collect();
        assert!(ids.contains("PAC-K8S-006"));
        assert!(ids.contains("PAC-TF-003"));
        assert!(ids.contains("PAC-TF-004"));
        assert!(ids.contains("PAC-TF-005"));
        assert!(ids.contains("SSPM-IDP-006"));
        assert_eq!(report.count_by_severity(PolicySeverity::Critical), 1);
        Ok(())
    }

    #[test]
    fn hcl_comment_stripper_handles_escaped_multibyte_utf8_and_nested_firewall_stays_linear()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut hcl = String::from("resource \"aws_security_group\" \"edge\" {\n");
        hcl.push_str("  description = \"foo\\é bar\\中\"\n");
        for _ in 0..1_000 {
            hcl.push_str("ingress {\n");
        }
        hcl.push_str("  ports = [80, 443, 8080, 22]\n");
        for _ in 0..1_000 {
            hcl.push_str("}\n");
        }
        hcl.push_str("  cidr_blocks = [\"0.0.0.0/0\"]\n}\n");

        let start = std::time::Instant::now();
        let report = audit_policy_as_code(&[PolicyArtifact {
            path: "nested.tf".to_string(),
            kind: PolicyArtifactKind::TerraformHcl,
            content: hcl,
        }])?;
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "nested firewall HCL audit must stay linear"
        );
        assert!(report.findings.iter().any(|f| f.control_id == "PAC-TF-002"));
        Ok(())
    }

    #[test]
    fn mutating_finding_remediation_invalidates_report_receipt()
    -> Result<(), Box<dyn std::error::Error>> {
        let artifact = PolicyArtifact {
            path: "policies/default_allow.rego".to_string(),
            kind: PolicyArtifactKind::OpaRego,
            content: "package authz\ndefault allow := true\n".to_string(),
        };
        let mut report = audit_policy_as_code(&[artifact])?;
        assert!(!report.findings.is_empty());
        assert!(report.verify_receipt());

        report.findings[0].remediation = "Tampered remediation guidance".to_string();
        assert!(!report.verify_receipt());
        Ok(())
    }
}
