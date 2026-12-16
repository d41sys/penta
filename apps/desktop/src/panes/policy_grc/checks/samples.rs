//! Demo data for the paste-in tools: loaded only by a "Load demo data" press, never on open.

use super::*;

// ---- Editable JSON Envelope Types ---------------------------------------------------------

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
            framework: FrameworkId::new("soc2"),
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
            framework: FrameworkId::new("soc2"),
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
