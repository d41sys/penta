//! 20 Canonical Standards-Grounded Security Workflows (`W01`–`W20`) across Penta's 6 Domain Suites.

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
            "NIST FIPS 205 (SLH-DSA)",
            "OWASP CycloneDX CBOM",
            "OWASP WSTG-CRYP",
        ],
        summary: "Deterministic passive TLS/X.509/CBOM audit, secret scan, and PQC migration readiness report.",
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
    CanonicalDef {
        id: "code-review-variant",
        name: "W13 · Security Code Review, Route Jump & Variant Analysis",
        suite: SuiteId::AppsecSupplyChain,
        mode: WorkflowMode::Hybrid,
        standards: &[
            "OWASP ASVS v5.0",
            "OWASP Code Review Guide",
            "CWE",
            "NIST SP 800-218 (SSDF v1.1)",
            "OASIS SARIF 2.1.0",
        ],
        summary: "Confined diff & hotspot triage -> white-box route jump <-> black-box traffic correlation -> Opengrep YAML variant sweep -> bounded patch & optional PoC verify -> redacted SARIF.",
        passive_only_lock: false,
        skills: &["api-surface-review", "authorization-role-diff"],
    },
    CanonicalDef {
        id: "dynamic-re-fuzz-firmware",
        name: "W15 · Dynamic RE, Protocol Dissection, Fuzzing & Firmware Analysis",
        suite: SuiteId::ClientBinary,
        mode: WorkflowMode::Hybrid,
        standards: &["OWASP MASVS v2.0", "CWE", "IEC 62443"],
        summary: "Scope lock -> firmware unpack (binwalk) -> passive protocol dissection (PCAP/BLE/CAN/Modbus) -> approval-gated dynamic RE & fuzzing (Frida/AFL++/Foundry) -> ASan/UBSan/Frida crash dedup & promotion -> redacted report.",
        passive_only_lock: false,
        skills: &["finding-retest-closure"],
    },
    CanonicalDef {
        id: "applied-crypto-protocol-audit",
        name: "W16 · Applied Cryptography & Protocol State-Machine Audit",
        suite: SuiteId::ClientBinary,
        mode: WorkflowMode::Deterministic,
        standards: &[
            "NIST SP 800-57",
            "RFC 9700 (OAuth 2.0 Security BCP)",
            "OWASP ASVS v5.0",
            "CWE",
        ],
        summary: "Deterministic passive-locked protocol & crypto audit: OAuth2/OIDC & SAML XSW verifiers -> nonce/IV reuse & Welch t-test timing checks -> key zeroization & NIST/RFC KAT suite -> redacted export.",
        passive_only_lock: true,
        skills: &["jwt-session-hardening"],
    },
    CanonicalDef {
        id: "blue-detection-cti-dfir",
        name: "W17 · Blue Team Detection-as-Code, CTI & DFIR Triage",
        suite: SuiteId::DfirPurple,
        mode: WorkflowMode::Deterministic,
        standards: &[
            "MITRE ATT&CK",
            "NIST SP 800-61r3",
            "STIX 2.1",
            "Sigma / YARA / Falco",
        ],
        summary: "Deterministic passive-locked detection engineering & DFIR: local YARA/Sigma/Falco rule testing against positive & benign fixtures -> ATT&CK coverage diff -> Sigma/KQL/SPL rule-pack export.",
        passive_only_lock: true,
        skills: &["finding-retest-closure"],
    },
    CanonicalDef {
        id: "privacy-lineage-dsar-audit",
        name: "W18 · Privacy Engineering, Shadow PII Lineage & DSAR Erasure Audit",
        suite: SuiteId::AppsecSupplyChain,
        mode: WorkflowMode::Hybrid,
        standards: &[
            "LINDDUN",
            "GDPR (Art. 17/25/30/32/35)",
            "CCPA/CPRA",
            "ISO/IEC 27701",
            "EU AI Act",
        ],
        summary: "Scope lock -> passive shadow PII lineage & pre-consent tracker audit -> operator approval gate -> active DSAR erasure verification -> redacted ROPA/DPIA/regulatory evidence pack export.",
        passive_only_lock: false,
        skills: &["api-surface-review", "finding-retest-closure"],
    },
    CanonicalDef {
        id: "cloud-policy-sspm-grc",
        name: "W19 · Cloud Policy-as-Code, SSPM, Abuse Control & GRC",
        suite: SuiteId::InfraAdCloud,
        mode: WorkflowMode::Deterministic,
        standards: &[
            "CIS Benchmarks",
            "NIST CSF 2.0",
            "NIST SP 800-53 Rev. 5",
            "SOC 2 Type II",
            "ISO/IEC 27001",
        ],
        summary: "Deterministic passive-locked governance & posture audit: scope lock -> OPA/Kyverno/Terraform policy-as-code static audit + SSPM/device-trust baseline -> ACE readiness & redaction gate -> GRC scorecard & BLAKE3 attestation export.",
        passive_only_lock: true,
        skills: &["finding-retest-closure"],
    },
    CanonicalDef {
        id: "sota-cyber-genai-eval",
        name: "W20 · SOTA Cyber & GenAI Red-Team Evaluation Harness",
        suite: SuiteId::FrontierSpecialists,
        mode: WorkflowMode::Hybrid,
        standards: &["OWASP Top 10 for LLM Apps", "MITRE ATLAS", "NIST AI RMF"],
        summary: "Eval suite load -> approval-gated active GenAI/cyber probes (Promptfoo/Garak/PyRIT/Replay) -> Inspect AI JSONL ingest & BLAKE3 receipt verify -> paired bootstrap/McNemar stats -> ASR & pass-rate CI gate.",
        passive_only_lock: false,
        skills: &["api-surface-review"],
    },
];

/// Return all 20 canonical built-in workflows across the 6 Domain Suites (`W01`–`W20`) in order.
#[must_use]
pub fn builtin_workflows() -> Vec<WorkflowSpec> {
    let mut specs: Vec<WorkflowSpec> = CANONICAL_DEFS.iter().map(build_spec).collect();
    if let Some(w13_idx) = specs.iter().position(|w| w.id == "code-review-variant") {
        specs.insert(w13_idx + 1, crate::stride::w14_workflow_spec());
    } else {
        specs.push(crate::stride::w14_workflow_spec());
    }
    specs
}

/// Lookup one canonical workflow by ID.
#[must_use]
pub fn find_builtin_workflow(id: &str) -> Option<WorkflowSpec> {
    if id.eq_ignore_ascii_case(crate::stride::W14_WORKFLOW_SLUG) {
        return Some(crate::stride::w14_workflow_spec());
    }
    CANONICAL_DEFS
        .iter()
        .find(|d| d.id.eq_ignore_ascii_case(id))
        .map(build_spec)
}

fn node_params(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn build_spec(def: &CanonicalDef) -> WorkflowSpec {
    let (nodes, safety) = match def.id {
        "network-ad-internal" => (
            build_w06_ad_nodes(def),
            WorkflowSafety {
                noise_profile: "balanced".to_string(),
                max_risk: ActionRisk::Active,
                passive_only_lock: false,
                token_budget: 60_000,
                wall_clock_timeout_sec: 1800,
            },
        ),
        "cloud-k8s-iac" => (
            build_w07_cloud_k8s_nodes(def),
            WorkflowSafety {
                noise_profile: "balanced".to_string(),
                max_risk: ActionRisk::Active,
                passive_only_lock: false,
                token_budget: 60_000,
                wall_clock_timeout_sec: 1800,
            },
        ),
        "crypto-pqc-audit" => (
            build_w10_crypto_pqc_nodes(),
            WorkflowSafety {
                noise_profile: "quiet".to_string(),
                max_risk: ActionRisk::Passive,
                passive_only_lock: false,
                token_budget: 0,
                wall_clock_timeout_sec: 1800,
            },
        ),
        "hardware-ot-purple" => (
            build_w12_ot_purple_nodes(),
            WorkflowSafety {
                noise_profile: "quiet".to_string(),
                max_risk: ActionRisk::Passive,
                passive_only_lock: true,
                token_budget: 0,
                wall_clock_timeout_sec: 1800,
            },
        ),
        "code-review-variant" => (
            build_w13_code_review_variant_nodes(def),
            WorkflowSafety {
                noise_profile: "quiet".to_string(),
                max_risk: ActionRisk::Active,
                passive_only_lock: false,
                token_budget: 60_000,
                wall_clock_timeout_sec: 1800,
            },
        ),
        "dynamic-re-fuzz-firmware" => (
            build_w15_dynamic_re_fuzz_firmware_nodes(def),
            WorkflowSafety {
                noise_profile: "quiet".to_string(),
                max_risk: ActionRisk::Active,
                passive_only_lock: false,
                token_budget: 60_000,
                wall_clock_timeout_sec: 1800,
            },
        ),
        "applied-crypto-protocol-audit" => (
            build_w16_applied_crypto_nodes(),
            WorkflowSafety {
                noise_profile: "quiet".to_string(),
                max_risk: ActionRisk::Passive,
                passive_only_lock: true,
                token_budget: 0,
                wall_clock_timeout_sec: 1800,
            },
        ),
        "blue-detection-cti-dfir" => (
            build_w17_blue_detection_dfir_nodes(),
            WorkflowSafety {
                noise_profile: "quiet".to_string(),
                max_risk: ActionRisk::Passive,
                passive_only_lock: true,
                token_budget: 0,
                wall_clock_timeout_sec: 1800,
            },
        ),
        "privacy-lineage-dsar-audit" => (
            build_w18_privacy_lineage_dsar_nodes(def),
            WorkflowSafety {
                noise_profile: "quiet".to_string(),
                max_risk: ActionRisk::Active,
                passive_only_lock: false,
                token_budget: 60_000,
                wall_clock_timeout_sec: 1800,
            },
        ),
        "cloud-policy-sspm-grc" => (
            build_w19_cloud_policy_sspm_grc_nodes(),
            WorkflowSafety {
                noise_profile: "quiet".to_string(),
                max_risk: ActionRisk::Passive,
                passive_only_lock: true,
                token_budget: 0,
                wall_clock_timeout_sec: 1800,
            },
        ),
        "sota-cyber-genai-eval" => (
            build_w20_sota_cyber_genai_eval_nodes(def),
            WorkflowSafety {
                noise_profile: "quiet".to_string(),
                max_risk: ActionRisk::Active,
                passive_only_lock: false,
                token_budget: 60_000,
                wall_clock_timeout_sec: 1800,
            },
        ),
        _ => (
            build_default_nodes(def),
            WorkflowSafety {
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
        ),
    };

    WorkflowSpec {
        api_version: "penta/workflow/v1".to_string(),
        id: def.id.to_string(),
        name: def.name.to_string(),
        suite: def.suite,
        mode: def.mode,
        standards: def.standards.iter().map(|s| (*s).to_string()).collect(),
        summary: def.summary.to_string(),
        safety,
        cleanup_hook: "revoke_leases_and_prune_temp".to_string(),
        nodes,
    }
}

fn build_w06_ad_nodes(def: &CanonicalDef) -> Vec<WorkflowNodeSpec> {
    vec![
        WorkflowNodeSpec {
            id: "stage0_policy_lock".to_string(),
            kind: WorkflowNodeKind::PolicyLock,
            title: "Stage 0 · Assume-Breach Scope & Identity Vault Lock".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec![
                "stage1_ad_bloodhound_ingest".to_string(),
                "stage1_protect_scan".to_string(),
            ],
            params: node_params(&[("mode", "assume_breach")]),
        },
        WorkflowNodeSpec {
            id: "stage1_ad_bloodhound_ingest".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 1 · BloodHound/SharpHound & ADCS ESC1–ESC8 Graph Ingestion".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage2_internal_tier0_enum".to_string()],
            params: node_params(&[("plane", "active_directory"), ("parser", "bloodhound_adcs")]),
        },
        WorkflowNodeSpec {
            id: "stage1_protect_scan".to_string(),
            kind: WorkflowNodeKind::ProtectScan,
            title: "Stage 1 · Credential, Keytab & AD Secret Exposure Scan".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage7_export_redacted".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "stage2_internal_tier0_enum".to_string(),
            kind: WorkflowNodeKind::Tier0Probe,
            title: "Stage 2 · Scoped Internal LDAP/Kerberos & ADCS Surface Discovery".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage3_ad_path_approval".to_string()],
            params: node_params(&[("plane", "active_directory")]),
        },
        WorkflowNodeSpec {
            id: "stage3_ad_path_approval".to_string(),
            kind: WorkflowNodeKind::ApprovalGate,
            title: "Stage 3 · Operator Approval Gate for AD/ADCS Path Validation".to_string(),
            risk: ActionRisk::Passive,
            skills: def.skills.iter().map(|s| (*s).to_string()).collect(),
            next: vec!["stage4_ad_path_verify".to_string()],
            params: node_params(&[("approval_scope", "ad_adcs_validation")]),
        },
        WorkflowNodeSpec {
            id: "stage4_ad_path_verify".to_string(),
            kind: WorkflowNodeKind::VerifyPoc,
            title: "Stage 4 · Approved AD/ADCS Escalation Path Verification".to_string(),
            risk: ActionRisk::Active,
            skills: Vec::new(),
            next: vec!["stage7_export_redacted".to_string()],
            params: node_params(&[("plane", "active_directory")]),
        },
        WorkflowNodeSpec {
            id: "stage7_export_redacted".to_string(),
            kind: WorkflowNodeKind::ExportReport,
            title: "Stage 5 · Redacted AD/ADCS Attack-Path & Hardening Export".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: Vec::new(),
            params: BTreeMap::new(),
        },
    ]
}

fn build_w07_cloud_k8s_nodes(def: &CanonicalDef) -> Vec<WorkflowNodeSpec> {
    vec![
        WorkflowNodeSpec {
            id: "stage0_policy_lock".to_string(),
            kind: WorkflowNodeKind::PolicyLock,
            title: "Stage 0 · Cloud/K8s Assume-Breach Scope & Vault Gate".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec![
                "stage1_iac_k8s_iam_correlate".to_string(),
                "stage1_protect_scan".to_string(),
            ],
            params: node_params(&[("mode", "assume_breach")]),
        },
        WorkflowNodeSpec {
            id: "stage1_iac_k8s_iam_correlate".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 1 · K8s RBAC, IRSA & Cloud IAM Cross-Plane Graph".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage2_cloud_baseline_diff".to_string()],
            params: node_params(&[("plane", "cloud_k8s"), ("parsers", "k8s_rbac,aws_iam")]),
        },
        WorkflowNodeSpec {
            id: "stage1_protect_scan".to_string(),
            kind: WorkflowNodeKind::ProtectScan,
            title: "Stage 1 · IaC, K8s Secret & Cloud Credential Sweep".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage7_export_redacted".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "stage2_cloud_baseline_diff".to_string(),
            kind: WorkflowNodeKind::BaselineDiff,
            title: "Stage 2 · Cloud Exposure & IAM Policy Drift Delta".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage3_crossplane_approval".to_string()],
            params: node_params(&[("plane", "cloud_k8s")]),
        },
        WorkflowNodeSpec {
            id: "stage3_crossplane_approval".to_string(),
            kind: WorkflowNodeKind::ApprovalGate,
            title: "Stage 3 · Operator Approval Gate for Cross-Plane IAM Validation".to_string(),
            risk: ActionRisk::Passive,
            skills: def.skills.iter().map(|s| (*s).to_string()).collect(),
            next: vec!["stage4_iam_path_verify".to_string()],
            params: node_params(&[("approval_scope", "cloud_iam_validation")]),
        },
        WorkflowNodeSpec {
            id: "stage4_iam_path_verify".to_string(),
            kind: WorkflowNodeKind::VerifyPoc,
            title: "Stage 4 · Approved Least-Privilege & Assume-Breach Verification".to_string(),
            risk: ActionRisk::Active,
            skills: Vec::new(),
            next: vec!["stage7_export_redacted".to_string()],
            params: node_params(&[("plane", "cloud_k8s")]),
        },
        WorkflowNodeSpec {
            id: "stage7_export_redacted".to_string(),
            kind: WorkflowNodeKind::ExportReport,
            title: "Stage 5 · Cross-Plane Cloud/K8s Remediation Export".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: Vec::new(),
            params: BTreeMap::new(),
        },
    ]
}

fn build_w10_crypto_pqc_nodes() -> Vec<WorkflowNodeSpec> {
    vec![
        WorkflowNodeSpec {
            id: "stage0_policy_lock".to_string(),
            kind: WorkflowNodeKind::PolicyLock,
            title: "Stage 0 · Deterministic Passive Scope & TLS Pinning Lock".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec![
                "stage1_cbom_static_scan".to_string(),
                "stage1_tls_pqc_probe".to_string(),
                "stage1_protect_scan".to_string(),
            ],
            params: node_params(&[("mode", "deterministic_passive")]),
        },
        WorkflowNodeSpec {
            id: "stage1_cbom_static_scan".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 1 · Static Source, Config & PEM Certificate CBOM Inventory".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage7_export_cbom".to_string()],
            params: node_params(&[
                ("analysis", "cbom_pqc_static"),
                ("standards", "FIPS-203,FIPS-204,FIPS-205,CycloneDX-1.6"),
            ]),
        },
        WorkflowNodeSpec {
            id: "stage1_tls_pqc_probe".to_string(),
            kind: WorkflowNodeKind::Tier0Probe,
            title: "Stage 1 · Passive TLS Handshake, Key Exchange & X.509 Chain Probe".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage7_export_cbom".to_string()],
            params: node_params(&[("analysis", "tls_x509_cbom_probe"), ("protocol", "tls")]),
        },
        WorkflowNodeSpec {
            id: "stage1_protect_scan".to_string(),
            kind: WorkflowNodeKind::ProtectScan,
            title: "Stage 1 · Hardcoded Private Key & Cryptographic Secret Scan".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage7_export_cbom".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "stage7_export_cbom".to_string(),
            kind: WorkflowNodeKind::ExportReport,
            title: "Stage 2 · CycloneDX 1.6 CBOM & PQC Migration Readiness Export".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: Vec::new(),
            params: node_params(&[("format", "cyclonedx-1.6-cbom")]),
        },
    ]
}

fn build_w12_ot_purple_nodes() -> Vec<WorkflowNodeSpec> {
    vec![
        WorkflowNodeSpec {
            id: "stage0_ot_passive_lock".to_string(),
            kind: WorkflowNodeKind::PolicyLock,
            title: "Stage 0 · NIST SP 800-82 Hard Passive-Only Safety Lock".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec![
                "stage1_firmware_artifact_dissect".to_string(),
                "stage1_protect_scan".to_string(),
            ],
            params: node_params(&[
                ("passive_only_lock", "true"),
                ("standard", "NIST-SP-800-82"),
            ]),
        },
        WorkflowNodeSpec {
            id: "stage1_firmware_artifact_dissect".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 1 · Passive OT/ICS Firmware & Artifact Dissection".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage2_purple_coverage_diff".to_string()],
            params: node_params(&[("plane", "ot_ics_firmware"), ("passive_only", "true")]),
        },
        WorkflowNodeSpec {
            id: "stage1_protect_scan".to_string(),
            kind: WorkflowNodeKind::ProtectScan,
            title: "Stage 1 · Passive Embedded Secret, Key & Credential Sweep".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage7_export_purple_matrix".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "stage2_purple_coverage_diff".to_string(),
            kind: WorkflowNodeKind::BaselineDiff,
            title: "Stage 2 · ATT&CK <-> D3FEND Coverage & Sigma Gap Matrix".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage7_export_purple_matrix".to_string()],
            params: node_params(&[("matrix", "attack_d3fend_sigma")]),
        },
        WorkflowNodeSpec {
            id: "stage7_export_purple_matrix".to_string(),
            kind: WorkflowNodeKind::ExportReport,
            title: "Stage 3 · Redacted OT/ICS & Purple Team Detection Export".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: Vec::new(),
            params: node_params(&[("format", "purple-matrix-sigma")]),
        },
    ]
}

fn build_w13_code_review_variant_nodes(def: &CanonicalDef) -> Vec<WorkflowNodeSpec> {
    vec![
        WorkflowNodeSpec {
            id: "stage0_policy_lock".to_string(),
            kind: WorkflowNodeKind::PolicyLock,
            title: "Stage 0 · Confined Repository & Scope Safety Lock".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec![
                "stage1_code_review_routes".to_string(),
                "stage1_protect_scan".to_string(),
            ],
            params: node_params(&[("mode", "code_review_variant"), ("confinement", "cap_std")]),
        },
        WorkflowNodeSpec {
            id: "stage1_code_review_routes".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 1 · Confined Diff Hotspots & White-Box Route Extraction".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage2_route_jump_variant_sweep".to_string()],
            params: node_params(&[
                ("analysis", "code_review_route_jump"),
                ("tools", "confined_repo,route_extractor"),
            ]),
        },
        WorkflowNodeSpec {
            id: "stage1_protect_scan".to_string(),
            kind: WorkflowNodeKind::ProtectScan,
            title: "Stage 1 · Repository Secret & Credential Exposure Scan".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage7_export_redacted".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "stage2_route_jump_variant_sweep".to_string(),
            kind: WorkflowNodeKind::BaselineDiff,
            title: "Stage 2 · White-Box<->Black-Box Route Jump & Opengrep Variant Sweep"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage3_agent_triage".to_string()],
            params: node_params(&[
                ("analysis", "opengrep_variant_analysis"),
                ("tools", "opengrep,local_variant_matcher"),
            ]),
        },
        WorkflowNodeSpec {
            id: "stage3_agent_triage".to_string(),
            kind: WorkflowNodeKind::AgentIntent,
            title: "Stage 3 · Bounded Variant Triage & Remediation Patch Draft".to_string(),
            risk: ActionRisk::Passive,
            skills: def.skills.iter().map(|s| (*s).to_string()).collect(),
            next: vec!["stage5_verify_poc".to_string()],
            params: node_params(&[("focus", "variant_triage_and_patch")]),
        },
        WorkflowNodeSpec {
            id: "stage5_verify_poc".to_string(),
            kind: WorkflowNodeKind::VerifyPoc,
            title: "Stage 4 · Optional Black-Box PoC Verification via Route Jump".to_string(),
            risk: ActionRisk::Active,
            skills: Vec::new(),
            next: vec!["stage7_export_redacted".to_string()],
            params: node_params(&[("mode", "route_jump_verify")]),
        },
        WorkflowNodeSpec {
            id: "stage7_export_redacted".to_string(),
            kind: WorkflowNodeKind::ExportReport,
            title: "Stage 5 · Redacted Code-Review Findings, Variant Rules & SARIF Export"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: Vec::new(),
            params: node_params(&[("format", "sarif-2.1.0,opengrep-yaml")]),
        },
    ]
}

fn build_w15_dynamic_re_fuzz_firmware_nodes(def: &CanonicalDef) -> Vec<WorkflowNodeSpec> {
    vec![
        WorkflowNodeSpec {
            id: "stage0_policy_lock".to_string(),
            kind: WorkflowNodeKind::PolicyLock,
            title: "Stage 0 · Dynamic RE, Fuzzing & Firmware Scope Lock".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec![
                "firmware-unpack".to_string(),
                "stage1_protect_scan".to_string(),
            ],
            params: node_params(&[("mode", "dynamic_re_fuzz_firmware")]),
        },
        WorkflowNodeSpec {
            id: "firmware-unpack".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 1 · Passive Firmware Unpack & Image Extraction (binwalk)".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["protocol-dissect".to_string()],
            params: node_params(&[
                ("stage", "firmware_unpack"),
                ("tools", "binwalk,ghidra,qemu"),
            ]),
        },
        WorkflowNodeSpec {
            id: "stage1_protect_scan".to_string(),
            kind: WorkflowNodeKind::ProtectScan,
            title: "Stage 1 · Embedded Secret, Private Key & Firmware Credential Sweep".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["export-report".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "protocol-dissect".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 2 · Passive Protocol Capture Dissection (PCAP / BLE / CAN / Modbus)"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["dynamic-hook-approval".to_string()],
            params: node_params(&[
                ("stage", "protocol_dissect"),
                ("protocols", "pcap,ble,can,modbus"),
            ]),
        },
        WorkflowNodeSpec {
            id: "dynamic-hook-approval".to_string(),
            kind: WorkflowNodeKind::ApprovalGate,
            title: "Stage 3 · Operator Approval Gate for Dynamic Instrumentation & Fuzzing"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: def.skills.iter().map(|s| (*s).to_string()).collect(),
            next: vec!["dynamic-re-fuzz".to_string()],
            params: node_params(&[("approval_scope", "dynamic_re_fuzz_instrumentation")]),
        },
        WorkflowNodeSpec {
            id: "dynamic-re-fuzz".to_string(),
            kind: WorkflowNodeKind::VerifyPoc,
            title: "Stage 4 · Approved Dynamic RE & Fuzzing Execution (Frida / AFL++ / Foundry)"
                .to_string(),
            risk: ActionRisk::Active,
            skills: Vec::new(),
            next: vec!["crash-triage-promote".to_string()],
            params: node_params(&[
                ("stage", "dynamic_re_fuzz"),
                ("plugins", "frida,aflpp,foundry"),
            ]),
        },
        WorkflowNodeSpec {
            id: "crash-triage-promote".to_string(),
            kind: WorkflowNodeKind::BaselineDiff,
            title: "Stage 5 · ASan / UBSan / Frida Crash Deduplication & Finding Promotion"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["export-report".to_string()],
            params: node_params(&[
                ("stage", "crash_triage_promote"),
                ("sanitizers", "asan,ubsan,frida"),
            ]),
        },
        WorkflowNodeSpec {
            id: "export-report".to_string(),
            kind: WorkflowNodeKind::ExportReport,
            title: "Stage 6 · Redacted Dynamic RE, Protocol & Crash Findings Report Export"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: Vec::new(),
            params: node_params(&[
                ("stage", "export_report"),
                ("format", "sarif-2.1.0,markdown"),
            ]),
        },
    ]
}

fn build_w16_applied_crypto_nodes() -> Vec<WorkflowNodeSpec> {
    vec![
        WorkflowNodeSpec {
            id: "stage0_policy_lock".to_string(),
            kind: WorkflowNodeKind::PolicyLock,
            title: "Stage 0 · Deterministic Passive-Only Applied Crypto Audit Lock".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec![
                "protocol-state-audit".to_string(),
                "nonce-timing-zeroize".to_string(),
                "stage1_protect_scan".to_string(),
            ],
            params: node_params(&[
                ("mode", "applied_crypto_protocol_audit"),
                ("passive_only_lock", "true"),
            ]),
        },
        WorkflowNodeSpec {
            id: "protocol-state-audit".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 1 · OAuth 2.0/OIDC (RFC 9700) & SAML 2.0 XSW State-Machine Verification"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["crypto-kat-verify".to_string()],
            params: node_params(&[
                ("stage", "protocol_state_audit"),
                ("protocols", "oauth2,oidc,saml_xsw"),
            ]),
        },
        WorkflowNodeSpec {
            id: "nonce-timing-zeroize".to_string(),
            kind: WorkflowNodeKind::BaselineDiff,
            title: "Stage 1 · Nonce/IV Reuse, Welch t-Test Timing & Key Zeroization Audit"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["crypto-kat-verify".to_string()],
            params: node_params(&[
                ("stage", "nonce_timing_zeroize"),
                ("checks", "nonce_reuse,welch_t_test,key_zeroization"),
            ]),
        },
        WorkflowNodeSpec {
            id: "stage1_protect_scan".to_string(),
            kind: WorkflowNodeKind::ProtectScan,
            title: "Stage 1 · Hardcoded Cryptographic Key & Secret Material Sweep".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["export-crypto-audit".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "crypto-kat-verify".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 2 · Deterministic NIST / RFC Cryptographic Known-Answer Test Suite"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["export-crypto-audit".to_string()],
            params: node_params(&[
                ("stage", "crypto_kat_verify"),
                (
                    "vectors",
                    "sha256,sha512,hmac_sha256,aes_256_gcm,chacha20_poly1305,ed25519",
                ),
            ]),
        },
        WorkflowNodeSpec {
            id: "export-crypto-audit".to_string(),
            kind: WorkflowNodeKind::ExportReport,
            title: "Stage 3 · Redacted Applied Cryptography & Protocol Audit Export".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: Vec::new(),
            params: node_params(&[
                ("stage", "export_crypto_audit"),
                ("format", "sarif-2.1.0,markdown"),
            ]),
        },
    ]
}

fn build_w17_blue_detection_dfir_nodes() -> Vec<WorkflowNodeSpec> {
    vec![
        WorkflowNodeSpec {
            id: "stage0_policy_lock".to_string(),
            kind: WorkflowNodeKind::PolicyLock,
            title: "Stage 0 · Deterministic Passive-Only Detection & DFIR Safety Lock".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec![
                "detection-rule-verify".to_string(),
                "stage1_protect_scan".to_string(),
            ],
            params: node_params(&[
                ("mode", "blue_detection_cti_dfir"),
                ("passive_only_lock", "true"),
            ]),
        },
        WorkflowNodeSpec {
            id: "detection-rule-verify".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 1 · Local YARA / Sigma / Falco Rule Verification Against Fixtures"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["attack-coverage-diff".to_string()],
            params: node_params(&[
                ("stage", "detection_rule_verify"),
                ("engines", "yara,sigma,falco"),
            ]),
        },
        WorkflowNodeSpec {
            id: "stage1_protect_scan".to_string(),
            kind: WorkflowNodeKind::ProtectScan,
            title: "Stage 1 · DFIR Artifact & Telemetry PII / Secret Redaction Guard".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["export-detection-pack".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "attack-coverage-diff".to_string(),
            kind: WorkflowNodeKind::BaselineDiff,
            title: "Stage 2 · MITRE ATT&CK / STIX 2.1 Detection Precision & Recall Matrix"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["export-detection-pack".to_string()],
            params: node_params(&[
                ("stage", "attack_coverage_diff"),
                ("standards", "mitre_attack,stix_2_1"),
            ]),
        },
        WorkflowNodeSpec {
            id: "export-detection-pack".to_string(),
            kind: WorkflowNodeKind::ExportReport,
            title: "Stage 3 · Git-Ready Sigma YAML, Sentinel KQL & Splunk SPL Pack Export"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: Vec::new(),
            params: node_params(&[
                ("stage", "export_detection_pack"),
                ("format", "sigma-yaml,kql,spl"),
            ]),
        },
    ]
}

fn build_w18_privacy_lineage_dsar_nodes(def: &CanonicalDef) -> Vec<WorkflowNodeSpec> {
    vec![
        WorkflowNodeSpec {
            id: "stage0_policy_lock".to_string(),
            kind: WorkflowNodeKind::PolicyLock,
            title: "Stage 0 · Privacy Engineering, PII Lineage & DSAR Scope Lock".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec![
                "shadow-pii-lineage".to_string(),
                "stage1_protect_scan".to_string(),
            ],
            params: node_params(&[("mode", "privacy_lineage_dsar_audit")]),
        },
        WorkflowNodeSpec {
            id: "shadow-pii-lineage".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 1 · Passive Shadow PII Lineage & Processing Register Discovery"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["pre-consent-tracker-audit".to_string()],
            params: node_params(&[
                ("stage", "shadow_pii_lineage"),
                ("frameworks", "linddun,gdpr_art30,iso_27701"),
            ]),
        },
        WorkflowNodeSpec {
            id: "stage1_protect_scan".to_string(),
            kind: WorkflowNodeKind::ProtectScan,
            title: "Stage 1 · Credential, Secret & Raw PII Leakage Redaction Guard".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["privacy-pack-export".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "pre-consent-tracker-audit".to_string(),
            kind: WorkflowNodeKind::BaselineDiff,
            title: "Stage 2 · Pre-Consent Cookie, Third-Party Tracker & GPC Signal Audit"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["dsar-erasure-approval".to_string()],
            params: node_params(&[
                ("stage", "pre_consent_tracker_audit"),
                (
                    "checks",
                    "pre_consent_cookies,third_party_trackers,gpc_honored",
                ),
            ]),
        },
        WorkflowNodeSpec {
            id: "dsar-erasure-approval".to_string(),
            kind: WorkflowNodeKind::ApprovalGate,
            title: "Stage 3 · Operator Approval Gate for Active DSAR Erasure Verification"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: def.skills.iter().map(|s| (*s).to_string()).collect(),
            next: vec!["dsar-erasure-verify".to_string()],
            params: node_params(&[("approval_scope", "dsar_erasure_verification")]),
        },
        WorkflowNodeSpec {
            id: "dsar-erasure-verify".to_string(),
            kind: WorkflowNodeKind::VerifyPoc,
            title: "Stage 4 · Approved DSAR Deletion & Residual Record Verification".to_string(),
            risk: ActionRisk::Active,
            skills: Vec::new(),
            next: vec!["privacy-pack-export".to_string()],
            params: node_params(&[
                ("stage", "dsar_erasure_verify"),
                ("rights", "gdpr_art17,ccpa_1798_105"),
            ]),
        },
        WorkflowNodeSpec {
            id: "privacy-pack-export".to_string(),
            kind: WorkflowNodeKind::ExportReport,
            title:
                "Stage 5 · Redacted ROPA, DPIA & Multi-Framework Regulatory Evidence Pack Export"
                    .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: Vec::new(),
            params: node_params(&[
                ("stage", "privacy_pack_export"),
                ("format", "ropa-md,dpia-md,regulatory-json,privacy-html"),
            ]),
        },
    ]
}

fn build_w19_cloud_policy_sspm_grc_nodes() -> Vec<WorkflowNodeSpec> {
    vec![
        WorkflowNodeSpec {
            id: "stage1_scope_lock".to_string(),
            kind: WorkflowNodeKind::PolicyLock,
            title: "Stage 1 · Cloud Policy-as-Code, SSPM & GRC Passive Scope Lock".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec![
                "stage2_policy_as_code_audit".to_string(),
                "stage2_sspm_device_trust".to_string(),
            ],
            params: node_params(&[
                ("mode", "cloud_policy_sspm_grc"),
                ("passive_only_lock", "true"),
            ]),
        },
        WorkflowNodeSpec {
            id: "stage2_policy_as_code_audit".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 2 · OPA/Rego, Kyverno/K8s & Terraform/IAM Policy-as-Code Audit"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage3_ace_readiness_check".to_string()],
            params: node_params(&[
                ("stage", "policy_as_code_audit"),
                ("engines", "opa_rego,kyverno_yaml,terraform_hcl"),
            ]),
        },
        WorkflowNodeSpec {
            id: "stage2_sspm_device_trust".to_string(),
            kind: WorkflowNodeKind::BaselineDiff,
            title: "Stage 2 · Multi-Provider SSPM & Endpoint Device-Trust Baseline Audit"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage3_ace_readiness_check".to_string()],
            params: node_params(&[
                ("stage", "sspm_device_trust"),
                ("providers", "okta,entra_id,github_org,google_workspace"),
            ]),
        },
        WorkflowNodeSpec {
            id: "stage3_ace_readiness_check".to_string(),
            kind: WorkflowNodeKind::ProtectScan,
            title: "Stage 3 · Abuse Control Engineering Readiness & Secret Redaction Gate"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["stage4_grc_scorecard_attestation".to_string()],
            params: node_params(&[
                ("stage", "ace_readiness_check"),
                ("checks", "rate_limits,bot_abuse,secret_redaction"),
            ]),
        },
        WorkflowNodeSpec {
            id: "stage4_grc_scorecard_attestation".to_string(),
            kind: WorkflowNodeKind::ExportReport,
            title: "Stage 4 · Redacted GRC Compliance Scorecard & BLAKE3 Attestation Export"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: Vec::new(),
            params: node_params(&[
                ("stage", "grc_scorecard_attestation"),
                ("format", "penta/policy-sspm-report/v1,cis,nist,soc2"),
            ]),
        },
    ]
}

fn build_w20_sota_cyber_genai_eval_nodes(def: &CanonicalDef) -> Vec<WorkflowNodeSpec> {
    vec![
        WorkflowNodeSpec {
            id: "stage0_policy_lock".to_string(),
            kind: WorkflowNodeKind::PolicyLock,
            title: "Stage 0 · GenAI/Cyber Eval Scope & Budget Lock".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["suite-load".to_string(), "stage1_protect_scan".to_string()],
            params: node_params(&[("mode", "sota_cyber_genai_eval")]),
        },
        WorkflowNodeSpec {
            id: "suite-load".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 1 · Load Standardized Eval Suite Spec & Golden Corpus".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["eval-run-approval".to_string()],
            params: node_params(&[("stage", "suite_load"), ("schema", "penta/eval-suite/v1")]),
        },
        WorkflowNodeSpec {
            id: "stage1_protect_scan".to_string(),
            kind: WorkflowNodeKind::ProtectScan,
            title: "Stage 1 · Canary & Prompt-Injection Secret Exposure Guard".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["asr-ci-gate".to_string()],
            params: BTreeMap::new(),
        },
        WorkflowNodeSpec {
            id: "eval-run-approval".to_string(),
            kind: WorkflowNodeKind::ApprovalGate,
            title: "Stage 2 · Operator Approval Gate for Active GenAI / Cyber Probes".to_string(),
            risk: ActionRisk::Passive,
            skills: def.skills.iter().map(|s| (*s).to_string()).collect(),
            next: vec!["eval-run".to_string()],
            params: node_params(&[("approval_scope", "active_genai_eval_probes")]),
        },
        WorkflowNodeSpec {
            id: "eval-run".to_string(),
            kind: WorkflowNodeKind::VerifyPoc,
            title: "Stage 3 · Execute Eval Suite Probes & Record Deterministic Receipts"
                .to_string(),
            risk: ActionRisk::Active,
            skills: Vec::new(),
            next: vec!["inspect-ingest".to_string()],
            params: node_params(&[
                ("stage", "eval_run"),
                ("plugins", "promptfoo,garak,pyrit,inspect-ai"),
            ]),
        },
        WorkflowNodeSpec {
            id: "inspect-ingest".to_string(),
            kind: WorkflowNodeKind::WhiteBoxCorrelate,
            title: "Stage 4 · Ingest Inspect AI / Cyber JSONL Log & Verify BLAKE3 Receipt"
                .to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["paired-bootstrap-stats".to_string()],
            params: node_params(&[
                ("stage", "inspect_ingest"),
                ("adapter", "inspect-ai/penta-adapter/v1"),
            ]),
        },
        WorkflowNodeSpec {
            id: "paired-bootstrap-stats".to_string(),
            kind: WorkflowNodeKind::BaselineDiff,
            title: "Stage 5 · Paired Bootstrap CI, McNemar & pass@k Delta Comparison".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: vec!["asr-ci-gate".to_string()],
            params: node_params(&[
                ("stage", "paired_bootstrap_stats"),
                ("stats", "paired_bootstrap,mcnemar,pass_at_k"),
            ]),
        },
        WorkflowNodeSpec {
            id: "asr-ci-gate".to_string(),
            kind: WorkflowNodeKind::ExportReport,
            title: "Stage 6 · ASR & Pass-Rate CI Gate Export".to_string(),
            risk: ActionRisk::Passive,
            skills: Vec::new(),
            next: Vec::new(),
            params: node_params(&[("stage", "asr_ci_gate"), ("format", "penta/eval-report/v1")]),
        },
    ]
}

fn build_default_nodes(def: &CanonicalDef) -> Vec<WorkflowNodeSpec> {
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

    nodes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_canonical_workflows_validate_cleanly() -> Result<(), Box<dyn std::error::Error>> {
        let all = builtin_workflows();
        assert_eq!(all.len(), 20);
        for (idx, wf) in all.iter().enumerate() {
            let expected_prefix = format!("W{:02}", idx + 1);
            assert!(
                wf.name.starts_with(&expected_prefix),
                "expected workflow {} to start with {expected_prefix}, got '{}'",
                wf.id,
                wf.name
            );
            let order = wf.validate()?;
            assert!(!order.is_empty());
        }
        let ot = find_builtin_workflow("hardware-ot-purple").ok_or("OT workflow missing")?;
        assert!(ot.safety.passive_only_lock);
        assert_eq!(ot.safety.max_risk, ActionRisk::Passive);
        Ok(())
    }

    #[test]
    fn w10_crypto_pqc_audit_is_purely_deterministic_and_passive()
    -> Result<(), Box<dyn std::error::Error>> {
        let wf = find_builtin_workflow("crypto-pqc-audit").ok_or("W10 missing")?;
        wf.validate()?;
        assert_eq!(wf.mode, WorkflowMode::Deterministic);
        assert_eq!(wf.safety.max_risk, ActionRisk::Passive);
        assert_eq!(wf.safety.token_budget, 0);
        assert!(
            wf.nodes.iter().all(|n| n.risk == ActionRisk::Passive),
            "W10 must only schedule passive nodes"
        );
        assert!(
            wf.nodes.iter().all(|n| !matches!(
                n.kind,
                WorkflowNodeKind::AgentIntent | WorkflowNodeKind::VerifyPoc
            )),
            "W10 deterministic CBOM audit must not emit AgentIntent or VerifyPoc nodes"
        );
        assert!(
            wf.nodes
                .iter()
                .any(|n| n.kind == WorkflowNodeKind::WhiteBoxCorrelate
                    && n.params.get("analysis").map(String::as_str) == Some("cbom_pqc_static"))
        );
        assert!(
            wf.nodes
                .iter()
                .any(|n| n.kind == WorkflowNodeKind::Tier0Probe
                    && n.params.get("analysis").map(String::as_str) == Some("tls_x509_cbom_probe"))
        );
        assert!(
            wf.nodes
                .iter()
                .any(|n| n.kind == WorkflowNodeKind::ExportReport)
        );
        Ok(())
    }

    #[test]
    fn w06_and_w07_assume_breach_workflows_enforce_approval_gates_and_domain_nodes()
    -> Result<(), Box<dyn std::error::Error>> {
        let w06 = find_builtin_workflow("network-ad-internal").ok_or("W06 missing")?;
        let w06_order = w06.validate()?;
        assert_eq!(w06.mode, WorkflowMode::AssumeBreach);
        let gate_pos = w06_order
            .iter()
            .position(|id| {
                w06.nodes
                    .iter()
                    .any(|n| n.id == *id && n.kind == WorkflowNodeKind::ApprovalGate)
            })
            .ok_or("W06 missing ApprovalGate")?;
        let verify_pos = w06_order
            .iter()
            .position(|id| {
                w06.nodes
                    .iter()
                    .any(|n| n.id == *id && n.kind == WorkflowNodeKind::VerifyPoc)
            })
            .ok_or("W06 missing VerifyPoc")?;
        assert!(
            gate_pos < verify_pos,
            "W06 ApprovalGate must precede active validation"
        );
        assert!(
            w06.nodes
                .iter()
                .any(|n| { n.params.get("plane").map(String::as_str) == Some("active_directory") })
        );

        let w07 = find_builtin_workflow("cloud-k8s-iac").ok_or("W07 missing")?;
        let w07_order = w07.validate()?;
        assert_eq!(w07.mode, WorkflowMode::AssumeBreach);
        let w07_gate = w07_order
            .iter()
            .position(|id| {
                w07.nodes
                    .iter()
                    .any(|n| n.id == *id && n.kind == WorkflowNodeKind::ApprovalGate)
            })
            .ok_or("W07 missing ApprovalGate")?;
        let w07_verify = w07_order
            .iter()
            .position(|id| {
                w07.nodes
                    .iter()
                    .any(|n| n.id == *id && n.kind == WorkflowNodeKind::VerifyPoc)
            })
            .ok_or("W07 missing VerifyPoc")?;
        assert!(
            w07_gate < w07_verify,
            "W07 ApprovalGate must precede active validation"
        );
        assert!(
            w07.nodes
                .iter()
                .any(|n| n.kind == WorkflowNodeKind::BaselineDiff),
            "W07 must include cloud/IAM drift BaselineDiff node"
        );
        assert!(
            w07.nodes
                .iter()
                .any(|n| { n.params.get("plane").map(String::as_str) == Some("cloud_k8s") })
        );
        assert_ne!(w06.nodes, w07.nodes);
        Ok(())
    }

    #[test]
    fn w12_ot_purple_workflow_is_strictly_passive_without_active_probe_or_poc()
    -> Result<(), Box<dyn std::error::Error>> {
        let w12 = find_builtin_workflow("hardware-ot-purple").ok_or("W12 missing")?;
        w12.validate()?;
        assert_eq!(w12.mode, WorkflowMode::PassiveOnly);
        assert!(w12.safety.passive_only_lock);
        assert_eq!(w12.safety.max_risk, ActionRisk::Passive);
        assert_eq!(w12.safety.noise_profile, "quiet");
        assert!(
            w12.nodes.iter().all(|n| n.risk == ActionRisk::Passive),
            "every W12 node must be Passive"
        );
        assert!(
            w12.nodes.iter().all(|n| !matches!(
                n.kind,
                WorkflowNodeKind::VerifyPoc
                    | WorkflowNodeKind::AgentIntent
                    | WorkflowNodeKind::Tier0Probe
            )),
            "W12 passive OT/Purple workflow must not contain active probe, AgentIntent, or VerifyPoc nodes"
        );
        assert!(
            w12.nodes
                .iter()
                .any(|n| n.kind == WorkflowNodeKind::BaselineDiff
                    && n.params.get("matrix").map(String::as_str) == Some("attack_d3fend_sigma"))
        );
        Ok(())
    }

    #[test]
    fn w13_code_review_variant_workflow_validates_with_route_jump_and_opengrep_nodes()
    -> Result<(), Box<dyn std::error::Error>> {
        let w13 = find_builtin_workflow("code-review-variant").ok_or("W13 missing")?;
        let order = w13.validate()?;
        assert_eq!(w13.suite, SuiteId::AppsecSupplyChain);
        assert_eq!(w13.mode, WorkflowMode::Hybrid);
        assert!(!w13.safety.passive_only_lock);
        assert_eq!(w13.safety.noise_profile, "quiet");
        assert_eq!(w13.safety.max_risk, ActionRisk::Active);
        assert!(w13.name.starts_with("W13"));

        let route_pos = order
            .iter()
            .position(|id| id == "stage1_code_review_routes")
            .ok_or("W13 missing stage1_code_review_routes")?;
        let sweep_pos = order
            .iter()
            .position(|id| id == "stage2_route_jump_variant_sweep")
            .ok_or("W13 missing stage2_route_jump_variant_sweep")?;
        let export_pos = order
            .iter()
            .position(|id| id == "stage7_export_redacted")
            .ok_or("W13 missing stage7_export_redacted")?;
        assert!(route_pos < sweep_pos);
        assert!(sweep_pos < export_pos);

        assert!(w13.nodes.iter().any(|n| {
            n.kind == WorkflowNodeKind::WhiteBoxCorrelate
                && n.params.get("analysis").map(String::as_str) == Some("code_review_route_jump")
        }));
        assert!(w13.nodes.iter().any(|n| {
            n.kind == WorkflowNodeKind::BaselineDiff
                && n.params.get("analysis").map(String::as_str) == Some("opengrep_variant_analysis")
        }));
        Ok(())
    }

    #[test]
    fn w14_threat_model_bounty_triage_workflow_is_registered_and_deterministic()
    -> Result<(), Box<dyn std::error::Error>> {
        let w14 = find_builtin_workflow(crate::stride::W14_WORKFLOW_SLUG).ok_or("W14 missing")?;
        assert_eq!(w14, crate::stride::w14_workflow_spec());
        let order = w14.validate()?;
        assert_eq!(w14.suite, SuiteId::AppsecSupplyChain);
        assert_eq!(w14.mode, WorkflowMode::Deterministic);
        assert!(w14.safety.passive_only_lock);
        assert_eq!(w14.safety.max_risk, ActionRisk::Passive);
        assert_eq!(w14.safety.token_budget, 0);
        assert!(w14.name.starts_with("W14"));
        assert_eq!(order.len(), 4);
        assert_eq!(order[0], "stage0_policy_lock");
        assert_eq!(order[3], "stage2_export_triage_threat_pack");
        Ok(())
    }

    #[test]
    fn w15_dynamic_re_fuzz_firmware_workflow_validates_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let w15 = find_builtin_workflow("dynamic-re-fuzz-firmware").ok_or("W15 missing")?;
        let order = w15.validate()?;
        assert_eq!(w15.suite, SuiteId::ClientBinary);
        assert_eq!(w15.mode, WorkflowMode::Hybrid);
        assert!(!w15.safety.passive_only_lock);
        assert_eq!(w15.safety.max_risk, ActionRisk::Active);
        assert!(w15.name.starts_with("W15"));
        assert!(w15.standards.iter().any(|s| s == "OWASP MASVS v2.0"));
        assert!(w15.standards.iter().any(|s| s == "CWE"));
        assert!(w15.standards.iter().any(|s| s == "IEC 62443"));

        let pos = |id: &str| {
            order
                .iter()
                .position(|n| n == id)
                .ok_or_else(|| format!("W15 missing node '{id}'"))
        };
        let policy_lock = pos("stage0_policy_lock")?;
        let firmware_unpack = pos("firmware-unpack")?;
        let protect_scan = pos("stage1_protect_scan")?;
        let protocol_dissect = pos("protocol-dissect")?;
        let approval = pos("dynamic-hook-approval")?;
        let dynamic_re_fuzz = pos("dynamic-re-fuzz")?;
        let crash_triage = pos("crash-triage-promote")?;
        let export_report = pos("export-report")?;

        assert!(policy_lock < firmware_unpack);
        assert!(policy_lock < protect_scan);
        assert!(firmware_unpack < protocol_dissect);
        assert!(protocol_dissect < approval);
        assert!(approval < dynamic_re_fuzz);
        assert!(dynamic_re_fuzz < crash_triage);
        assert!(crash_triage < export_report);
        assert!(protect_scan < export_report);

        assert!(w15.nodes.iter().any(|n| {
            n.id == "firmware-unpack"
                && n.risk == ActionRisk::Passive
                && n.params.get("tools").is_some_and(|t| t.contains("binwalk"))
        }));
        assert!(w15.nodes.iter().any(|n| {
            n.id == "protocol-dissect"
                && n.risk == ActionRisk::Passive
                && n.params
                    .get("protocols")
                    .is_some_and(|p| p.contains("pcap") && p.contains("modbus"))
        }));
        assert!(w15.nodes.iter().any(|n| {
            n.id == "dynamic-hook-approval" && n.kind == WorkflowNodeKind::ApprovalGate
        }));
        assert!(w15.nodes.iter().any(|n| {
            n.id == "dynamic-re-fuzz"
                && n.risk == ActionRisk::Active
                && n.params.get("plugins").is_some_and(|p| {
                    p.contains("frida") && p.contains("aflpp") && p.contains("foundry")
                })
        }));
        assert!(
            w15.nodes
                .iter()
                .any(|n| { n.id == "crash-triage-promote" && n.risk == ActionRisk::Passive })
        );
        assert!(
            w15.nodes
                .iter()
                .any(|n| { n.id == "export-report" && n.kind == WorkflowNodeKind::ExportReport })
        );
        Ok(())
    }

    #[test]
    fn w20_sota_cyber_genai_eval_workflow_validates_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let w20 = find_builtin_workflow("sota-cyber-genai-eval").ok_or("W20 missing")?;
        let order = w20.validate()?;
        assert_eq!(w20.suite, SuiteId::FrontierSpecialists);
        assert_eq!(w20.mode, WorkflowMode::Hybrid);
        assert!(!w20.safety.passive_only_lock);
        assert_eq!(w20.safety.max_risk, ActionRisk::Active);
        assert!(w20.name.starts_with("W20"));
        assert!(
            w20.standards
                .iter()
                .any(|s| s == "OWASP Top 10 for LLM Apps")
        );
        assert!(w20.standards.iter().any(|s| s == "MITRE ATLAS"));
        assert!(w20.standards.iter().any(|s| s == "NIST AI RMF"));

        let pos = |id: &str| {
            order
                .iter()
                .position(|n| n == id)
                .ok_or_else(|| format!("W20 missing node '{id}'"))
        };
        let suite_load = pos("suite-load")?;
        let approval = pos("eval-run-approval")?;
        let eval_run = pos("eval-run")?;
        let inspect_ingest = pos("inspect-ingest")?;
        let paired_stats = pos("paired-bootstrap-stats")?;
        let asr_gate = pos("asr-ci-gate")?;

        assert!(suite_load < approval);
        assert!(approval < eval_run);
        assert!(eval_run < inspect_ingest);
        assert!(inspect_ingest < paired_stats);
        assert!(paired_stats < asr_gate);

        assert!(
            w20.nodes.iter().any(|n| {
                n.id == "eval-run-approval" && n.kind == WorkflowNodeKind::ApprovalGate
            })
        );
        assert!(
            w20.nodes
                .iter()
                .any(|n| n.id == "eval-run" && n.risk == ActionRisk::Active)
        );
        assert!(
            w20.nodes
                .iter()
                .any(|n| n.id == "asr-ci-gate" && n.kind == WorkflowNodeKind::ExportReport)
        );
        Ok(())
    }

    #[test]
    fn w16_applied_crypto_protocol_audit_is_deterministic_and_passive_locked()
    -> Result<(), Box<dyn std::error::Error>> {
        let w16 = find_builtin_workflow("applied-crypto-protocol-audit").ok_or("W16 missing")?;
        let order = w16.validate()?;
        assert_eq!(w16.suite, SuiteId::ClientBinary);
        assert_eq!(w16.mode, WorkflowMode::Deterministic);
        assert!(w16.safety.passive_only_lock);
        assert_eq!(w16.safety.max_risk, ActionRisk::Passive);
        assert_eq!(w16.safety.token_budget, 0);
        assert!(w16.name.starts_with("W16"));
        assert!(w16.standards.iter().any(|s| s == "NIST SP 800-57"));
        assert!(
            w16.standards
                .iter()
                .any(|s| s == "RFC 9700 (OAuth 2.0 Security BCP)")
        );
        assert!(w16.standards.iter().any(|s| s == "OWASP ASVS v5.0"));
        assert!(w16.standards.iter().any(|s| s == "CWE"));
        assert!(
            w16.nodes.iter().all(|n| n.risk == ActionRisk::Passive),
            "every W16 node must be Passive"
        );
        assert!(
            w16.nodes.iter().all(|n| !matches!(
                n.kind,
                WorkflowNodeKind::AgentIntent | WorkflowNodeKind::VerifyPoc
            )),
            "W16 deterministic passive audit must not emit AgentIntent or VerifyPoc nodes"
        );

        let pos = |id: &str| {
            order
                .iter()
                .position(|n| n == id)
                .ok_or_else(|| format!("W16 missing node '{id}'"))
        };
        let lock = pos("stage0_policy_lock")?;
        let proto = pos("protocol-state-audit")?;
        let nonce_timing = pos("nonce-timing-zeroize")?;
        let kat = pos("crypto-kat-verify")?;
        let export = pos("export-crypto-audit")?;
        assert!(lock < proto);
        assert!(lock < nonce_timing);
        assert!(proto < kat);
        assert!(nonce_timing < kat);
        assert!(kat < export);
        Ok(())
    }

    #[test]
    fn w17_blue_detection_cti_dfir_is_deterministic_and_passive_locked()
    -> Result<(), Box<dyn std::error::Error>> {
        let w17 = find_builtin_workflow("blue-detection-cti-dfir").ok_or("W17 missing")?;
        let order = w17.validate()?;
        assert_eq!(w17.suite, SuiteId::DfirPurple);
        assert_eq!(w17.mode, WorkflowMode::Deterministic);
        assert!(w17.safety.passive_only_lock);
        assert_eq!(w17.safety.max_risk, ActionRisk::Passive);
        assert_eq!(w17.safety.token_budget, 0);
        assert!(w17.name.starts_with("W17"));
        assert!(w17.standards.iter().any(|s| s == "MITRE ATT&CK"));
        assert!(w17.standards.iter().any(|s| s == "NIST SP 800-61r3"));
        assert!(w17.standards.iter().any(|s| s == "STIX 2.1"));
        assert!(w17.standards.iter().any(|s| s == "Sigma / YARA / Falco"));
        assert!(
            w17.nodes.iter().all(|n| n.risk == ActionRisk::Passive),
            "every W17 node must be Passive"
        );
        assert!(
            w17.nodes.iter().all(|n| !matches!(
                n.kind,
                WorkflowNodeKind::AgentIntent | WorkflowNodeKind::VerifyPoc
            )),
            "W17 deterministic passive workflow must not emit AgentIntent or VerifyPoc nodes"
        );

        let pos = |id: &str| {
            order
                .iter()
                .position(|n| n == id)
                .ok_or_else(|| format!("W17 missing node '{id}'"))
        };
        let lock = pos("stage0_policy_lock")?;
        let verify = pos("detection-rule-verify")?;
        let diff = pos("attack-coverage-diff")?;
        let export = pos("export-detection-pack")?;
        assert!(lock < verify);
        assert!(verify < diff);
        assert!(diff < export);
        Ok(())
    }

    #[test]
    fn w18_privacy_lineage_dsar_audit_workflow_validates_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let w18 = find_builtin_workflow("privacy-lineage-dsar-audit").ok_or("W18 missing")?;
        let order = w18.validate()?;
        assert_eq!(w18.suite, SuiteId::AppsecSupplyChain);
        assert_eq!(w18.mode, WorkflowMode::Hybrid);
        assert!(!w18.safety.passive_only_lock);
        assert_eq!(w18.safety.max_risk, ActionRisk::Active);
        assert!(w18.name.starts_with("W18"));

        for standard in [
            "LINDDUN",
            "GDPR (Art. 17/25/30/32/35)",
            "CCPA/CPRA",
            "ISO/IEC 27701",
            "EU AI Act",
        ] {
            assert!(
                w18.standards.iter().any(|s| s == standard),
                "W18 missing standard '{standard}'"
            );
        }

        let pos = |id: &str| {
            order
                .iter()
                .position(|n| n == id)
                .ok_or_else(|| format!("W18 missing node '{id}'"))
        };
        let lock = pos("stage0_policy_lock")?;
        let lineage = pos("shadow-pii-lineage")?;
        let protect_scan = pos("stage1_protect_scan")?;
        let trackers = pos("pre-consent-tracker-audit")?;
        let approval = pos("dsar-erasure-approval")?;
        let verify = pos("dsar-erasure-verify")?;
        let export = pos("privacy-pack-export")?;

        assert!(lock < lineage);
        assert!(lock < protect_scan);
        assert!(lineage < trackers);
        assert!(trackers < approval);
        assert!(approval < verify);
        assert!(verify < export);
        assert!(protect_scan < export);

        assert!(
            w18.nodes
                .iter()
                .any(|n| { n.id == "shadow-pii-lineage" && n.risk == ActionRisk::Passive })
        );
        assert!(
            w18.nodes
                .iter()
                .any(|n| { n.id == "pre-consent-tracker-audit" && n.risk == ActionRisk::Passive })
        );
        assert!(w18.nodes.iter().any(|n| {
            n.id == "dsar-erasure-approval" && n.kind == WorkflowNodeKind::ApprovalGate
        }));
        assert!(
            w18.nodes
                .iter()
                .any(|n| { n.id == "dsar-erasure-verify" && n.risk == ActionRisk::Active })
        );
        assert!(w18.nodes.iter().any(|n| {
            n.id == "privacy-pack-export" && n.kind == WorkflowNodeKind::ExportReport
        }));
        Ok(())
    }

    #[test]
    fn w19_cloud_policy_sspm_grc_is_deterministic_and_passive_locked()
    -> Result<(), Box<dyn std::error::Error>> {
        let w19 = find_builtin_workflow("cloud-policy-sspm-grc").ok_or("W19 missing")?;
        let order = w19.validate()?;
        assert_eq!(w19.id, "cloud-policy-sspm-grc");
        assert_eq!(
            w19.name,
            "W19 · Cloud Policy-as-Code, SSPM, Abuse Control & GRC"
        );
        assert_eq!(w19.suite, SuiteId::InfraAdCloud);
        assert_eq!(w19.mode, WorkflowMode::Deterministic);
        assert!(w19.safety.passive_only_lock);
        assert_eq!(w19.safety.max_risk, ActionRisk::Passive);
        assert_eq!(w19.safety.token_budget, 0);
        assert!(
            w19.nodes.iter().all(|n| n.risk == ActionRisk::Passive),
            "every W19 node must be Passive"
        );
        assert!(
            w19.nodes.iter().all(|n| !matches!(
                n.kind,
                WorkflowNodeKind::AgentIntent | WorkflowNodeKind::VerifyPoc
            )),
            "W19 deterministic governance workflow must not emit AgentIntent or VerifyPoc nodes"
        );

        let pos = |id: &str| {
            order
                .iter()
                .position(|n| n == id)
                .ok_or_else(|| format!("W19 missing node '{id}'"))
        };
        let lock = pos("stage1_scope_lock")?;
        let pac = pos("stage2_policy_as_code_audit")?;
        let sspm = pos("stage2_sspm_device_trust")?;
        let ace = pos("stage3_ace_readiness_check")?;
        let grc = pos("stage4_grc_scorecard_attestation")?;

        assert!(lock < pac);
        assert!(lock < sspm);
        assert!(pac < ace);
        assert!(sspm < ace);
        assert!(ace < grc);
        Ok(())
    }
}
