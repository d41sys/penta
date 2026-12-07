//! 12 Canonical Standards-Grounded Security Workflows (`W01`–`W12`) across Penta's 6 Domain Suites.

use std::collections::BTreeMap;

use penta_policy::ActionRisk;

use crate::spec::{
    SuiteId, WorkflowMode, WorkflowNodeKind, WorkflowNodeSpec, WorkflowSafety, WorkflowSpec,
};

#[derive(Debug, Clone)]
struct CanonicalDef {
    id: &'static str,
    name: &'static str,
    suite: SuiteId,
    mode: WorkflowMode,
    standards: &'static [&'static str],
    summary: &'static str,
    passive_only_lock: bool,
    skills: &'static [&'static str],
}

const CANONICAL_DEFS: &[CanonicalDef] = &[
    CanonicalDef {
        id: "web-full-audit",
        name: "W01 · Full Web Application Audit & Protection",
        suite: SuiteId::AppWeb,
        mode: WorkflowMode::Hybrid,
        standards: &["OWASP WSTG v4.2", "OWASP ASVS v5.0", "PTES", "NIST CSF 2.0"],
        summary: "Scope lock -> white/black-box discovery -> passive & secret scan -> role diff & AI deep probe -> PoC verification -> redacted report.",
        passive_only_lock: false,
        skills: &[
            "api-surface-review",
            "authorization-role-diff",
            "jwt-session-hardening",
        ],
    },
    CanonicalDef {
        id: "api-protocol-audit",
        name: "W02 · REST / GraphQL / gRPC API Security Audit",
        suite: SuiteId::AppWeb,
        mode: WorkflowMode::Hybrid,
        standards: &["OWASP API Security Top 10 (2023)", "OWASP ASVS v5.0 V13"],
        summary: "Schema & code route correlation -> auth/JWT/BOLA matrix -> bounded AI logic checks -> PoC oracle -> redacted SARIF/MD.",
        passive_only_lock: false,
        skills: &["api-surface-review", "authorization-role-diff"],
    },
    CanonicalDef {
        id: "identity-sso-sspm",
        name: "W03 · Identity, OAuth2/OIDC/SAML & SaaS SSPM Review",
        suite: SuiteId::AppWeb,
        mode: WorkflowMode::Hybrid,
        standards: &["OWASP WSTG-ATHN/ATHZ/SESS", "NIST SP 800-207 (ZTA)"],
        summary: "Token & SSO boundary verification, redirect/PKCE checks, cross-role authorization diff, and JIT PAM hardening.",
        passive_only_lock: false,
        skills: &["jwt-session-hardening", "authorization-role-diff"],
    },
    CanonicalDef {
        id: "external-recon-easm",
        name: "W04 · Continuous Delta Recon & EASM Drift",
        suite: SuiteId::AppWeb,
        mode: WorkflowMode::Deterministic,
        standards: &[
            "PTES Phase 2",
            "NIST SP 800-115 Discovery",
            "OWASP WSTG-INFO",
        ],
        summary: "Zero-token continuous delta diffing (new hosts, status flips, JS endpoint diffs, port shifts) feeding targeted triage.",
        passive_only_lock: false,
        skills: &["api-surface-review"],
    },
    CanonicalDef {
        id: "appsec-supply-chain",
        name: "W05 · White-Box AppSec, Secrets & CI/CD Supply Chain",
        suite: SuiteId::AppsecSupplyChain,
        mode: WorkflowMode::Hybrid,
        standards: &[
            "NIST SP 800-218 (SSDF v1.1)",
            "SLSA",
            "OWASP Secrets Management",
            "OASIS SARIF 2.1.0",
        ],
        summary: "3-stage secret/PII scan + source route/sink correlation + optional live target verification + export redaction gate.",
        passive_only_lock: false,
        skills: &["api-surface-review"],
    },
    CanonicalDef {
        id: "network-ad-internal",
        name: "W06 · Internal Network, Active Directory & ADCS Pathing",
        suite: SuiteId::InfraAdCloud,
        mode: WorkflowMode::AssumeBreach,
        standards: &["MITRE ATT&CK Enterprise", "NIST SP 800-115", "PTES"],
        summary: "Assume-breach scoped enumeration -> BloodHound/ADCS attack-path graph -> approval-gated validation -> hardening.",
        passive_only_lock: false,
        skills: &["ssrf-redirect-guard"],
    },
    CanonicalDef {
        id: "cloud-k8s-iac",
        name: "W07 · Cloud IAM, Kubernetes RBAC & IaC Assume-Breach",
        suite: SuiteId::InfraAdCloud,
        mode: WorkflowMode::AssumeBreach,
        standards: &[
            "MITRE ATT&CK Cloud/Containers",
            "NIST SP 800-207 (ZTA)",
            "NIST CSF 2.0",
        ],
        summary: "IaC/K8s RBAC/Cloud IAM cross-plane pathing (Pod -> IRSA -> Secrets -> AD) with dynamic secret & least-privilege closure.",
        passive_only_lock: false,
        skills: &["ssrf-redirect-guard"],
    },
    CanonicalDef {
        id: "mobile-app-audit",
        name: "W08 · Mobile App (Android / iOS / Flutter) MASVS Audit",
        suite: SuiteId::ClientBinary,
        mode: WorkflowMode::Hybrid,
        standards: &["OWASP MASVS v2.1", "OWASP MASTG"],
        summary: "Static unpack & hardcoded secret sweep -> MITM proxy API verification -> MASVS compliance export.",
        passive_only_lock: false,
        skills: &["api-surface-review", "jwt-session-hardening"],
    },
    CanonicalDef {
        id: "binary-desktop-re",
        name: "W09 · Thick Client (Electron/Tauri) & Binary RE Workflow",
        suite: SuiteId::ClientBinary,
        mode: WorkflowMode::Hybrid,
        standards: &["OWASP ASVS v5.0 V17", "CWE"],
        summary: "Static capability/CSP/symbol audit -> isolated runtime analysis -> verified PoC & hardening checklist.",
        passive_only_lock: false,
        skills: &["finding-retest-closure"],
    },
    CanonicalDef {
        id: "crypto-pqc-audit",
        name: "W10 · Cryptography, TLS & Post-Quantum (CBOM) Readiness",
        suite: SuiteId::ClientBinary,
        mode: WorkflowMode::Deterministic,
        standards: &[
            "NIST FIPS 203 (ML-KEM)",
            "NIST FIPS 204 (ML-DSA)",
            "OWASP CycloneDX CBOM",
            "OWASP WSTG-CRYP",
        ],
        summary: "TLS/certificate/token entropy audit, secret scan, and PQC/CBOM migration readiness report.",
        passive_only_lock: false,
        skills: &["jwt-session-hardening"],
    },
    CanonicalDef {
        id: "ai-web3-frontier",
        name: "W11 · AI/LLM/MCP Agent & Smart Contract Red Team",
        suite: SuiteId::FrontierSpecialists,
        mode: WorkflowMode::Hybrid,
        standards: &[
            "OWASP LLM Top 10 (2025)",
            "OWASP Agentic Top 10 (2026)",
            "MITRE ATLAS",
        ],
        summary: "MCP tool-poisoning & canary prompt-injection probes -> Agent Vault Proxy defense validation -> verified PoC.",
        passive_only_lock: false,
        skills: &["api-surface-review"],
    },
    CanonicalDef {
        id: "hardware-ot-purple",
        name: "W12 · Passive-Locked OT/ICS, Firmware & Purple Team Validation",
        suite: SuiteId::DfirPurple,
        mode: WorkflowMode::PassiveOnly,
        standards: &[
            "NIST SP 800-82 Rev. 3",
            "MITRE ATT&CK",
            "MITRE D3FEND",
            "NIST CSF 2.0",
        ],
        summary: "Hard passive_only_lock enforced by policy: zero active probing on ICS/OT; passive secret/artifact dissection + ATT&CK<->D3FEND matrix.",
        passive_only_lock: true,
        skills: &["finding-retest-closure"],
    },
];

/// Return all 12 canonical built-in workflows across the 6 Domain Suites.
#[must_use]
pub fn builtin_workflows() -> Vec<WorkflowSpec> {
    CANONICAL_DEFS.iter().map(build_spec).collect()
}

/// Lookup one canonical workflow by ID.
#[must_use]
pub fn find_builtin_workflow(id: &str) -> Option<WorkflowSpec> {
    CANONICAL_DEFS
        .iter()
        .find(|d| d.id.eq_ignore_ascii_case(id))
        .map(build_spec)
}

fn build_spec(def: &CanonicalDef) -> WorkflowSpec {
    let probe_risk = ActionRisk::Passive;
    let verify_risk = if def.passive_only_lock {
        ActionRisk::Passive
    } else {
        ActionRisk::Active
    };

    let mut nodes = vec![
        WorkflowNodeSpec {
            id: "stage0_policy_lock".to_string(),
            kind: WorkflowNodeKind::PolicyLock,
            title: "Stage 0 · Scope, Safety Lock & Vault Gate".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec![
                "stage1_whitebox_correlate".to_string(),
                "stage1_protect_scan".to_string(),
            ],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "stage1_whitebox_correlate".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 1 · White-Box Repo/Schema Route Correlation".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage2_tier0_probe".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "stage1_protect_scan".to_string(),
            kind: WorkflowNodeKind::ProtectScan,
            title: "Stage 1/6 · 3-Stage Secret & PII Protection Scan".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage7_export_redacted".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "stage2_tier0_probe".to_string(),
            kind: WorkflowNodeKind::Tier0Probe,
            title: "Stage 2 · Scoped Tier-0 Discovery & Distillation".to_string(),
            risk: probe_risk,
            skills: Vec::new(),
            next: vec!["stage3_agent_intent".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "stage3_agent_intent".to_string(),
            kind: WorkflowNodeKind::AgentIntent,
            title: "Stage 3–4 · Bounded Playbook Intent Execution".to_string(),
            risk: verify_risk,
            skills: def.skills.iter().map(|s| (*s).to_string()).collect(),
            next: vec!["stage5_verify_poc".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "stage5_verify_poc".to_string(),
            kind: WorkflowNodeKind::VerifyPoc,
            title: "Stage 5 · Independent PoC Verification Oracle".to_string(),
            risk: verify_risk,
            skills: Vec::new(),
            next: vec!["stage7_export_redacted".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "stage7_export_redacted".to_string(),
            kind: WorkflowNodeKind::ExportReport,
            title: "Stage 6–7 · Redacted Report & Remediation Export".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: Vec::new(),
            params: BTreeMap::new(),
        },
    ];

    if def.id == "external-recon-easm" {
        nodes[1].kind = WorkflowNodeKind::BaselineDiff;
        nodes[1].title = "Stage 1 · Continuous Recon Delta Diff".to_string();
    }

    WorkflowSpec {
        api_version: "penta/workflow/v1".to_string(),
        id: def.id.to_string(),
        name: def.name.to_string(),
        suite: def.suite,
        mode: def.mode,
        standards: def.standards.iter().map(|s| (*s).to_string()).collect(),
        summary: def.summary.to_string(),
        safety: WorkflowSafety {
            noise_profile: if def.passive_only_lock {
                "quiet".to_string()
            } else {
                "balanced".to_string()
            },
            max_risk: if def.passive_only_lock {
                ActionRisk::Passive
            } else {
                ActionRisk::Active
            },
            passive_only_lock: def.passive_only_lock,
            token_budget: 60_000,
            wall_clock_timeout_sec: 1800,
        },
        cleanup_hook: "revoke_leases_and_prune_temp".to_string(),
        nodes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_twelve_canonical_workflows_validate_cleanly() -> Result<(), Box<dyn std::error::Error>> {
        let all = builtin_workflows();
        assert_eq!(all.len(), 12);
        for wf in &all {
            let order = wf.validate()?;
            assert!(!order.is_empty());
        }
        let ot = find_builtin_workflow("hardware-ot-purple").ok_or("OT workflow missing")?;
        assert!(ot.safety.passive_only_lock);
        assert_eq!(ot.safety.max_risk, ActionRisk::Passive);
        Ok(())
    }
}
