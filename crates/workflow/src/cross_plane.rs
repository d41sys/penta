//! Purple Team MITRE ATT&CK <-> D3FEND Detection Coverage Matrix, and
//! Post-Quantum Cryptography (NIST FIPS 203/204/205) CycloneDX 1.6 CBOM Readiness Analyzer.

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use policy::{ActionRisk, PinnedResolver, ScopePolicy};
use regex::Regex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
use x509_parser::public_key::PublicKey;
use x509_parser::time::ASN1Time;

/// Default maximum directory traversal depth for recursive CBOM scans.
pub const DEFAULT_CBOM_MAX_DEPTH: usize = 32;
/// Default maximum number of files scanned per recursive CBOM invocation.
pub const DEFAULT_CBOM_MAX_FILES: usize = 5_000;

/// SIEM/EDR detection status for Purple Team validation (Atomic Red Team / Caldera parity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionOutcome {
    Detected,
    Logged,
    BlindSpot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurpleTechniqueEntry {
    pub attack_id: String,
    pub technique_name: String,
    pub d3fend_countermeasure: String,
    pub outcome: DetectionOutcome,
    pub sigma_rule_stub: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PurpleCoverageReport {
    pub total_tested: usize,
    pub detected: usize,
    pub logged_only: usize,
    pub blind_spots: usize,
    pub detection_rate_pct: f64,
    pub entries: Vec<PurpleTechniqueEntry>,
}

/// Build an ATT&CK <-> D3FEND Purple Team coverage matrix and auto-generate YAML-safe Sigma
/// detection stubs for every `BlindSpot` so defenders can close telemetry gaps immediately.
#[must_use]
pub fn evaluate_purple_coverage(
    observations: &[(&str, &str, DetectionOutcome)],
) -> PurpleCoverageReport {
    let mut entries = Vec::with_capacity(observations.len());
    let mut detected = 0usize;
    let mut logged_only = 0usize;
    let mut blind_spots = 0usize;

    for &(attack_id, name, outcome) in observations {
        match outcome {
            DetectionOutcome::Detected => detected += 1,
            DetectionOutcome::Logged => logged_only += 1,
            DetectionOutcome::BlindSpot => blind_spots += 1,
        }
        let d3fend = map_attack_to_d3fend(attack_id);
        let sigma_rule_stub = if outcome == DetectionOutcome::BlindSpot {
            Some(render_safe_sigma_stub(attack_id, name, d3fend))
        } else {
            None
        };
        entries.push(PurpleTechniqueEntry {
            attack_id: attack_id.to_string(),
            technique_name: name.to_string(),
            d3fend_countermeasure: d3fend.to_string(),
            outcome,
            sigma_rule_stub,
        });
    }

    let total_tested = entries.len();
    let detection_rate_pct = if total_tested == 0 {
        0.0
    } else {
        (detected as f64 / total_tested as f64) * 100.0
    };

    PurpleCoverageReport {
        total_tested,
        detected,
        logged_only,
        blind_spots,
        detection_rate_pct,
        entries,
    }
}

fn normalize_attack_id(attack_id: &str) -> String {
    attack_id.trim().to_ascii_uppercase()
}

fn parent_technique_id(norm_id: &str) -> Option<&str> {
    if let Some(rest) = norm_id.strip_prefix("AML.") {
        rest.split_once('.')
            .map(|(parent, _)| &norm_id[..4 + parent.len()])
    } else {
        norm_id.split_once('.').map(|(parent, _)| parent)
    }
}

fn lookup_d3fend_exact(norm_id: &str) -> Option<&'static str> {
    match norm_id {
        // Web & API
        "T1190" => Some("D3-EAL (Executable Allowlisting) / D3-NTF (Network Traffic Filtering)"),
        "T1059" => Some("D3-PSA (Process Spawn Analysis) / D3-EAL (Execution Isolation)"),
        "T1189" => Some("D3-DNSAL (DNS Allowlisting) / D3-BDI (Browser Isolation)"),
        "T1505" | "T1505.003" => {
            Some("D3-FIM (File Integrity Monitoring) / D3-WAF (Web Application Filtering)")
        }
        "T1110" => Some("D3-AL (Account Locking) / D3-MFA (Multi-Factor Authentication)"),
        // Credential Access
        "T1003" => {
            Some("D3-CH (Credential Hardening) / D3-PSEP (Process Segment Execution Prevention)")
        }
        "T1003.001" => {
            Some("D3-LSA (LSA Protection / Credential Guard) / D3-PSA (LSASS Access Telemetry)")
        }
        "T1003.006" => Some("D3-IAM (Replication ACL Hardening) / D3-NTF (DCSync RPC Inspection)"),
        "T1552" => Some("D3-CS (Credential Scrubbing) / D3-CH (Credential Hardening)"),
        "T1552.001" => Some("D3-CS (Repository Secret Scanning & Vault Broker)"),
        "T1552.005" => Some("D3-IMDS (Enforce IMDSv2 Hop Limit=1 & Egress Filtering)"),
        "T1555" => Some("D3-CH (Hardware-Backed Keychain & Secret Vault Isolation)"),
        "T1558" => Some("D3-KDC (Kerberos Armoring / FAST & AES-Only Encryption)"),
        "T1558.003" => Some("D3-CH (gMSA / High-Entropy SPN Secrets & RC4 Deprecation)"),
        "T1558.004" => Some("D3-UAB (Require Kerberos Pre-Authentication on All Accounts)"),
        "T1528" | "T1539" => {
            Some("D3-STV (Short-Lived Bound Tokens / Token Binding & Session Revocation)")
        }
        "T1649" => {
            Some("D3-PKI (ADCS Template Hardening / Disable Enrollee SAN & HTTP Enrollment)")
        }
        // Privilege Escalation
        "T1068" => Some("D3-PATCH (Kernel/Service Patching) / D3-SYSCALL (Seccomp Isolation)"),
        "T1078" => Some("D3-MFA (Multi-Factor Authentication) / D3-UAB (User Account Monitoring)"),
        "T1078.004" => {
            Some("D3-IAM (Cloud Federation MFA, Short-Lived STS & CloudTrail Anomaly Detection)")
        }
        "T1098" => Some("D3-IAM (Identity & Access Governance / Privileged Change Alerts)"),
        "T1098.001" => Some("D3-IAM (Cloud Credential Creation Guardrails & SCP Restrictions)"),
        "T1134" => Some("D3-UAB (Token Privilege Auditing & Least-Privilege Service Accounts)"),
        "T1484" => Some("D3-IAM (Tier-0 GPO/Federation Trust Integrity Monitoring)"),
        "T1548" => Some("D3-EAL (Least-Privilege Sudo/UAC Policy & Elevation Telemetry)"),
        // Container Escape & Kubernetes
        "T1609" => Some("D3-IAM (Restrict K8s pods/exec RBAC & Audit API Server Exec Events)"),
        "T1610" => {
            Some("D3-SIG (Signed Image Admission Control / Kyverno & Pod Security Standards)")
        }
        "T1611" => Some("D3-SYSCALL (System Call Filtering / eBPF Tetragon & Non-Privileged Pods)"),
        "T1613" => Some("D3-IAM (Disable Automount SA Token & Enforce RBAC Least Privilege)"),
        // Lateral Movement
        "T1021" => Some("D3-NI (Network Micro-Segmentation) / D3-MFA (Jump-Host JIT Access)"),
        "T1550" | "T1550.002" | "T1550.003" => {
            Some("D3-CH (Protected Users Group, Credential Guard & Kerberos AES Enforcement)")
        }
        "T1570" => Some("D3-NTF (East-West SMB/Admin Share Filtering & EDR File Telemetry)"),
        // Active Directory Discovery & Trust
        "T1087" => Some("D3-UAB (LDAP/AD Enumeration Rate Limiting & Honeytoken Accounts)"),
        "T1482" => Some("D3-IAM (SID Filtering & Selective Authentication on AD Trusts)"),
        "T1207" => Some("D3-IAM (Restrict DC Computer Object ACLs & Monitor DCShadow SPNs)"),
        // Cloud IAM & Storage
        "T1530" => Some("D3-DLP (Bucket Public-Access Block, KMS Key Policies & Access Logging)"),
        "T1537" => {
            Some("D3-IAM (AWS Organization SCPs Blocking Cross-Account Snapshot/Bucket Shares)")
        }
        "T1538" | "T1580" => {
            Some("D3-UAB (CloudTrail Read-Only Reconnaissance Baselines & Least-Privilege Roles)")
        }
        // Supply Chain
        "T1195" | "T1195.001" | "T1195.002" => {
            Some("D3-SBOM (SLSA Provenance Verification, Lockfile Pinning & Artifact Signing)")
        }
        "T1199" => Some("D3-IAM (Third-Party Federated Identity Scoping & Conditional Access)"),
        // AI / MITRE ATLAS
        "AML.T0051" => {
            Some("D3-AI-PG (Nonce-Framed Prompt Isolation & Instruction-Hierarchy Guardrails)")
        }
        "AML.T0054" => {
            Some("D3-AI-PG (Policy-Gated Output Classifier & Action Broker Enforcement)")
        }
        "AML.T0043" | "AML.T0048" => {
            Some("D3-AI-IV (Input Sanitization, Adversarial Anomaly Detection & Model Sandboxing)")
        }
        "AML.T0020" => {
            Some("D3-SBOM (Dataset Provenance Signing & Training Pipeline Integrity Checks)")
        }
        "AML.T0024" => {
            Some("D3-AI-RL (Inference Rate Limiting, Watermarking & Vault Egress Controls)")
        }
        _ => None,
    }
}

fn map_attack_to_d3fend(attack_id: &str) -> &'static str {
    let norm = normalize_attack_id(attack_id);
    if let Some(exact) = lookup_d3fend_exact(&norm) {
        return exact;
    }
    if let Some(parent) = parent_technique_id(&norm)
        && let Some(parent_hit) = lookup_d3fend_exact(parent)
    {
        return parent_hit;
    }
    "D3-HBPI (Host-Based Process Isolation & Telemetry)"
}

fn sigma_tags_for_technique(norm_id: &str) -> Vec<String> {
    let mut tags = Vec::new();
    let lower = norm_id.to_ascii_lowercase();
    let is_valid_tag_chars = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    };
    if is_valid_tag_chars(&lower) {
        if lower.starts_with("aml.") {
            tags.push(format!("atlas.{lower}"));
        } else if lower.starts_with('t') {
            tags.push(format!("attack.{lower}"));
            if let Some(parent) = parent_technique_id(norm_id) {
                let p_low = parent.to_ascii_lowercase();
                if p_low != lower {
                    tags.push(format!("attack.{p_low}"));
                }
            }
        } else {
            tags.push(format!("penta.{lower}"));
        }
    } else {
        tags.push("penta.blind_spot".to_string());
    }
    tags
}

fn sigma_logsource_and_detection(norm_id: &str, raw_attack_id: &str) -> (Value, Value) {
    let family = parent_technique_id(norm_id).unwrap_or(norm_id);
    match norm_id {
        "T1078.004" | "T1098.001" | "T1552.005" | "T1530" | "T1537" | "T1538" | "T1580" => (
            json!({ "product": "aws", "service": "cloudtrail" }),
            json!({
                "selection": {
                    "eventSource": ["iam.amazonaws.com", "sts.amazonaws.com", "secretsmanager.amazonaws.com"],
                    "eventName": ["AssumeRole", "CreateAccessKey", "AttachRolePolicy", "PutRolePolicy", "GetSecretValue"]
                },
                "condition": "selection"
            }),
        ),
        "T1609" | "T1610" | "T1611" | "T1613" => (
            json!({ "product": "kubernetes", "service": "audit" }),
            json!({
                "selection": {
                    "verb": ["create", "patch", "update"],
                    "objectRef.resource": ["pods", "pods/exec", "clusterrolebindings"]
                },
                "condition": "selection"
            }),
        ),
        "T1003.006" => (
            json!({ "product": "windows", "service": "security" }),
            json!({
                "selection": {
                    "EventID": 4662,
                    "Properties|contains": [
                        "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                        "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
                    ]
                },
                "condition": "selection"
            }),
        ),
        "T1558.003" | "T1558.004" => (
            json!({ "product": "windows", "service": "security" }),
            json!({
                "selection": {
                    "EventID": [4768, 4769],
                    "TicketEncryptionType": "0x17"
                },
                "condition": "selection"
            }),
        ),
        "T1649" => (
            json!({ "product": "windows", "service": "security" }),
            json!({
                "selection": {
                    "EventID": [4886, 4887, 4898]
                },
                "condition": "selection"
            }),
        ),
        _ if norm_id.starts_with("AML.") => (
            json!({ "product": "ai_gateway", "category": "application" }),
            json!({
                "selection": {
                    "event.category": "llm_guardrail",
                    "atlas.technique_id": norm_id
                },
                "condition": "selection"
            }),
        ),
        _ => match family {
            "T1190" | "T1505" | "T1110" => (
                json!({ "category": "webserver" }),
                json!({
                    "selection": {
                        "sc-status": [401, 403, 500],
                        "attack.technique_id": norm_id
                    },
                    "condition": "selection"
                }),
            ),
            "T1003" | "T1558" | "T1550" | "T1484" | "T1207" => (
                json!({ "product": "windows", "service": "security" }),
                json!({
                    "selection": {
                        "EventID": [4624, 4662, 4672, 4769],
                        "attack.technique_id": norm_id
                    },
                    "condition": "selection"
                }),
            ),
            "T1078" | "T1098" => (
                json!({ "category": "authentication" }),
                json!({
                    "selection": {
                        "event.outcome": ["success", "failure"],
                        "attack.technique_id": norm_id
                    },
                    "condition": "selection"
                }),
            ),
            "T1552" | "T1555" | "T1059" => (
                json!({ "category": "process_creation" }),
                json!({
                    "selection": {
                        "attack.technique_id": norm_id
                    },
                    "condition": "selection"
                }),
            ),
            _ => (
                json!({ "category": "security_telemetry" }),
                json!({
                    "selection": {
                        "technique_id": raw_attack_id
                    },
                    "condition": "selection"
                }),
            ),
        },
    }
}

fn render_safe_sigma_stub(attack_id: &str, name: &str, d3fend: &str) -> String {
    let norm = normalize_attack_id(attack_id);
    let clean_title = format!("Penta Purple BlindSpot — {attack_id} ({name})");
    let (logsource, detection) = sigma_logsource_and_detection(&norm, attack_id);
    let tags = sigma_tags_for_technique(&norm);
    let doc = json!({
        "title": clean_title,
        "status": "experimental",
        "description": format!("Auto-generated Sigma stub for blind spot {norm}; pair with {d3fend}"),
        "tags": tags,
        "logsource": logsource,
        "detection": detection,
        "level": "high"
    });
    serde_yaml_ng::to_string(&doc).unwrap_or_else(|_| {
        "title: Penta Purple BlindSpot\nstatus: experimental\nlevel: high\n".to_string()
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumPosture {
    QuantumSafePqc,
    SymmetricStrong,
    QuantumVulnerableAsymmetric,
    DeprecatedWeak,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoAssetFinding {
    pub algorithm: String,
    pub posture: QuantumPosture,
    pub fips_target: String,
    pub location: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomReadinessReport {
    pub spec_format: String,
    pub total_crypto_assets: usize,
    pub pqc_ready_count: usize,
    pub quantum_vulnerable_count: usize,
    pub deprecated_weak_count: usize,
    pub assets: Vec<CryptoAssetFinding>,
    pub cyclonedx_json: Value,
}

struct CompiledCbomProbe {
    regex: Regex,
    algorithm: &'static str,
    posture: QuantumPosture,
    fips_target: &'static str,
}

fn cbom_probes() -> &'static [CompiledCbomProbe] {
    static PROBES: OnceLock<Vec<CompiledCbomProbe>> = OnceLock::new();
    PROBES.get_or_init(|| {
        let specs: &[(&str, &str, QuantumPosture, &str)] = &[
            (
                r"(?i)(?:^|[^a-z0-9])ml[-_]?kem(?:[-_]?(?:512|768|1024))?(?:$|[^a-z0-9])",
                "ML-KEM (FIPS 203)",
                QuantumPosture::QuantumSafePqc,
                "Compliant (NIST FIPS 203)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])x25519mlkem768(?:$|[^a-z0-9])",
                "X25519MLKEM768 Hybrid TLS",
                QuantumPosture::QuantumSafePqc,
                "Compliant (Hybrid FIPS 203)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])ml[-_]?dsa(?:[-_]?(?:44|65|87))?(?:$|[^a-z0-9])",
                "ML-DSA (FIPS 204)",
                QuantumPosture::QuantumSafePqc,
                "Compliant (NIST FIPS 204)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])slh[-_]?dsa(?:[-_]?(?:sha2|shake)[-_]?(?:128|192|256)[fs])?(?:$|[^a-z0-9])",
                "SLH-DSA (FIPS 205)",
                QuantumPosture::QuantumSafePqc,
                "Compliant (NIST FIPS 205)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])aes[-_]?256[-_]?gcm(?:$|[^a-z0-9])",
                "AES-256-GCM",
                QuantumPosture::SymmetricStrong,
                "Quantum-resilient symmetric (256-bit)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])rsa[-_]?1024(?:$|[^a-z0-9])",
                "RSA-1024",
                QuantumPosture::DeprecatedWeak,
                "RSA-1024 is classically broken; rotate immediately and migrate to FIPS 203/204",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])rsa[-_]?2048(?:$|[^a-z0-9])",
                "RSA-2048",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Migrate key exchange to FIPS 203 (ML-KEM) / signatures to FIPS 204 (ML-DSA)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])rsa[-_]?4096(?:$|[^a-z0-9])",
                "RSA-4096",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical RSA-4096 vulnerable to Shor's algorithm; plan migration to FIPS 203/204",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])rsa[-_]?pkcs1(?:$|[^a-z0-9])",
                "RSA PKCS#1",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Migrate signatures to FIPS 204 (ML-DSA)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])ecdsa(?:$|[^a-z0-9])",
                "ECDSA",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Plan hybrid migration to FIPS 204 (ML-DSA)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])ed25519(?:$|[^a-z0-9])",
                "Ed25519",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical Ed25519; plan migration to NIST FIPS 204 (ML-DSA)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])tls(?:v|\s*)?1\.0(?:$|[^a-z0-9])",
                "TLS 1.0",
                QuantumPosture::DeprecatedWeak,
                "Disable TLS 1.0/1.1 immediately; enforce TLS 1.3 + X25519MLKEM768",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])tls(?:v|\s*)?1\.1(?:$|[^a-z0-9])",
                "TLS 1.1",
                QuantumPosture::DeprecatedWeak,
                "Disable TLS 1.0/1.1 immediately; enforce TLS 1.3 + X25519MLKEM768",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])(?:3des|triple[-_]?des|des[-_]?ede3)(?:$|[^a-z0-9])",
                "3DES",
                QuantumPosture::DeprecatedWeak,
                "Replace deprecated 64-bit block cipher 3DES with AES-256-GCM",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])rc4(?:[-_]?(?:40|128))?(?:$|[^a-z0-9])",
                "RC4",
                QuantumPosture::DeprecatedWeak,
                "Eliminate broken RC4 stream cipher immediately; use AES-256-GCM or ChaCha20-Poly1305",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])md5(?:$|[^a-z0-9])",
                "MD5",
                QuantumPosture::DeprecatedWeak,
                "Replace MD5 with SHA-256 or BLAKE3 immediately",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])sha[-_]?1(?:$|[^a-z0-9])",
                "SHA-1",
                QuantumPosture::DeprecatedWeak,
                "Replace SHA-1 with SHA-256/SHA-384 or BLAKE3",
            ),
            (
                r"(?i)-----begin rsa private key-----",
                "PEM RSA Private Key",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Rotate RSA private key; plan migration to FIPS 204 (ML-DSA) & KMS",
            ),
            (
                r"(?i)-----begin ec private key-----",
                "PEM ECDSA Private Key",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Plan hybrid ECDSA + FIPS 204 (ML-DSA) migration & KMS storage",
            ),
        ];

        specs
            .iter()
            .filter_map(|&(pat, alg, posture, target)| {
                Regex::new(pat).ok().map(|regex| CompiledCbomProbe {
                    regex,
                    algorithm: alg,
                    posture,
                    fips_target: target,
                })
            })
            .collect()
    })
}

fn extract_pem_certificates(text: &str) -> (Vec<&str>, String) {
    const BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
    const END_MARKER: &str = "-----END CERTIFICATE-----";

    let mut certs = Vec::new();
    let mut non_cert = String::with_capacity(text.len());
    let mut cursor = 0usize;

    while let Some(rel_start) = text[cursor..].find(BEGIN_MARKER) {
        let start = cursor + rel_start;
        non_cert.push_str(&text[cursor..start]);
        non_cert.push('\n');
        let search_after = start + BEGIN_MARKER.len();
        if let Some(rel_end) = text[search_after..].find(END_MARKER) {
            let end = search_after + rel_end + END_MARKER.len();
            certs.push(&text[start..end]);
            cursor = end;
        } else {
            certs.push(&text[start..]);
            cursor = text.len();
            break;
        }
    }
    if cursor < text.len() {
        non_cert.push_str(&text[cursor..]);
    }
    (certs, non_cert)
}

/// Analyze text/code/config (including embedded X.509 PEM certificates) for cryptographic
/// primitives and emit a CycloneDX 1.6 CBOM evaluated against NIST FIPS 203/204/205.
#[must_use]
pub fn analyze_cbom_text(text: &str, location: &str) -> CbomReadinessReport {
    let (pem_blocks, non_cert_text) = extract_pem_certificates(text);
    let mut seen = BTreeSet::new();
    let mut assets = Vec::new();

    for probe in cbom_probes() {
        if probe.regex.is_match(&non_cert_text)
            && seen.insert((probe.algorithm.to_string(), location.to_string()))
        {
            assets.push(CryptoAssetFinding {
                algorithm: probe.algorithm.to_string(),
                posture: probe.posture,
                fips_target: probe.fips_target.to_string(),
                location: location.to_string(),
            });
        }
    }

    for (idx, block) in pem_blocks.iter().enumerate() {
        if let Ok((_, pem)) = parse_x509_pem(block.as_bytes())
            && let Ok(parsed) = pem.parse_x509()
        {
            let (_, cert_assets) = inspect_x509_cert(&parsed, location, idx);
            for asset in cert_assets {
                if seen.insert((asset.algorithm.clone(), asset.location.clone())) {
                    assets.push(asset);
                }
            }
        } else {
            let cert_loc = format!("{location}#cert[{idx}]");
            let alg = "Malformed X.509 PEM Certificate".to_string();
            if seen.insert((alg.clone(), cert_loc.clone())) {
                assets.push(CryptoAssetFinding {
                    algorithm: alg,
                    posture: QuantumPosture::DeprecatedWeak,
                    fips_target:
                        "PEM certificate could not be parsed as valid RFC 5280 X.509; inspect or reissue"
                            .to_string(),
                    location: cert_loc,
                });
            }
        }
    }

    build_cbom_report(assets)
}

/// Recursively scan a directory or file for cryptographic primitives and build a CycloneDX 1.6 CBOM,
/// skipping symlinks to prevent symlink-cycle DoS and enforcing default depth/file caps.
pub fn analyze_cbom_path(root: &Path) -> Result<CbomReadinessReport, std::io::Error> {
    analyze_cbom_path_with_limits(root, DEFAULT_CBOM_MAX_DEPTH, DEFAULT_CBOM_MAX_FILES)
}

/// Recursively scan a directory or file for cryptographic primitives with explicit traversal
/// `max_depth` and `max_files` safety caps (symlinks are never followed).
pub fn analyze_cbom_path_with_limits(
    root: &Path,
    max_depth: usize,
    max_files: usize,
) -> Result<CbomReadinessReport, std::io::Error> {
    let mut all_assets = Vec::new();
    let mut seen = BTreeSet::new();
    let mut files_scanned = 0usize;
    walk_cbom(
        root,
        0,
        max_depth,
        &mut files_scanned,
        max_files,
        &mut all_assets,
        &mut seen,
    )?;
    Ok(build_cbom_report(all_assets))
}

fn walk_cbom(
    path: &Path,
    depth: usize,
    max_depth: usize,
    files_scanned: &mut usize,
    max_files: usize,
    out: &mut Vec<CryptoAssetFinding>,
    seen: &mut BTreeSet<(String, String)>,
) -> Result<(), std::io::Error> {
    if *files_scanned >= max_files {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Ok(());
    }
    if ft.is_file() {
        if meta.len() > 1024 * 1024 {
            return Ok(());
        }
        *files_scanned += 1;
        if let Ok(txt) = fs::read_to_string(path) {
            let loc = path.to_string_lossy().to_string();
            let r = analyze_cbom_text(&txt, &loc);
            for a in r.assets {
                if seen.insert((a.algorithm.clone(), a.location.clone())) {
                    out.push(a);
                }
            }
        }
        return Ok(());
    }
    if ft.is_dir() {
        if depth >= max_depth {
            return Ok(());
        }
        let mut entries: Vec<std::path::PathBuf> = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if matches!(s.as_ref(), ".git" | "target" | "node_modules" | "dist") {
                continue;
            }
            entries.push(entry.path());
        }
        entries.sort();
        for child in entries {
            if *files_scanned >= max_files {
                break;
            }
            walk_cbom(
                &child,
                depth + 1,
                max_depth,
                files_scanned,
                max_files,
                out,
                seen,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn infer_algorithm_properties(algorithm: &str, posture: QuantumPosture) -> Value {
    let low = algorithm.to_ascii_lowercase();
    let (primitive, functions, classical_bits, nist_quantum_level) =
        if low.contains("ml-kem") || low.contains("mlkem") || low.contains("kyber") {
            ("kem", vec!["encapsulate", "decapsulate"], 256u32, 3u8)
        } else if low.contains("ml-dsa") || low.contains("slh-dsa") {
            ("signature", vec!["sign", "verify"], 256u32, 3u8)
        } else if low.contains("aes-256") || low.contains("aes_256") || low.contains("chacha20") {
            ("ae", vec!["encrypt", "decrypt"], 256u32, 1u8)
        } else if low.contains("aes-128") || low.contains("aes_128") {
            ("ae", vec!["encrypt", "decrypt"], 128u32, 1u8)
        } else if low.contains("3des") || low.contains("rc4") {
            ("stream-cipher", vec!["encrypt", "decrypt"], 64u32, 0u8)
        } else if low.contains("md5") || low.contains("sha-1") || low.contains("sha1") {
            ("hash", vec!["digest"], 64u32, 0u8)
        } else if low.contains("tls") {
            ("protocol", vec!["keyderive", "encrypt"], 128u32, 0u8)
        } else if low.contains("keyexchange") {
            ("key-agree", vec!["keyderive"], 128u32, 0u8)
        } else if low.contains("rsa")
            || low.contains("ecdsa")
            || low.contains("ed25519")
            || low.contains("ed448")
            || low.contains("dsa")
        {
            let bits = if low.contains("1024") || low.contains("192") {
                80u32
            } else if low.contains("4096") || low.contains("384") || low.contains("448") {
                192u32
            } else {
                128u32
            };
            ("signature", vec!["sign", "verify"], bits, 0u8)
        } else {
            let qlevel = match posture {
                QuantumPosture::QuantumSafePqc => 3u8,
                QuantumPosture::SymmetricStrong => 1u8,
                QuantumPosture::QuantumVulnerableAsymmetric | QuantumPosture::DeprecatedWeak => 0u8,
            };
            ("other", vec!["other"], 0u32, qlevel)
        };

    json!({
        "primitive": primitive,
        "parameterSetIdentifier": algorithm,
        "cryptoFunctions": functions,
        "classicalSecurityLevel": classical_bits,
        "nistQuantumSecurityLevel": nist_quantum_level,
    })
}

fn build_cbom_report(assets: Vec<CryptoAssetFinding>) -> CbomReadinessReport {
    let pqc_ready_count = assets
        .iter()
        .filter(|a| {
            matches!(
                a.posture,
                QuantumPosture::QuantumSafePqc | QuantumPosture::SymmetricStrong
            )
        })
        .count();
    let quantum_vulnerable_count = assets
        .iter()
        .filter(|a| a.posture == QuantumPosture::QuantumVulnerableAsymmetric)
        .count();
    let deprecated_weak_count = assets
        .iter()
        .filter(|a| a.posture == QuantumPosture::DeprecatedWeak)
        .count();

    let components: Vec<Value> = assets
        .iter()
        .enumerate()
        .map(|(idx, a)| {
            let ref_seed = format!("{}:{}:{}", idx, a.algorithm, a.location);
            let digest = blake3::hash(ref_seed.as_bytes()).to_hex();
            let bom_ref = format!("cbom-{}-{}", idx, &digest[..12]);
            let asset_type = if a.algorithm.starts_with("TLS Protocol") {
                "protocol"
            } else if a.algorithm.starts_with("X.509 Certificate Validity") {
                "certificate"
            } else {
                "algorithm"
            };
            let algorithm_properties = infer_algorithm_properties(&a.algorithm, a.posture);
            json!({
                "bom-ref": bom_ref,
                "type": "cryptographic-asset",
                "name": a.algorithm,
                "cryptoProperties": {
                    "assetType": asset_type,
                    "algorithmProperties": algorithm_properties,
                    "posture": a.posture,
                    "fipsTarget": a.fips_target,
                    "location": a.location,
                }
            })
        })
        .collect();

    let cyclonedx_json = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": [{ "vendor": "Penta", "name": "penta-workflow-cbom" }]
        },
        "components": components,
    });

    CbomReadinessReport {
        spec_format: "CycloneDX-1.6-CBOM".to_string(),
        total_crypto_assets: assets.len(),
        pqc_ready_count,
        quantum_vulnerable_count,
        deprecated_weak_count,
        assets,
        cyclonedx_json,
    }
}

#[derive(Debug, Error)]
pub enum TlsProbeError {
    #[error("scope or SSRF policy denied TLS probe: {0}")]
    PolicyDenied(String),
    #[error("invalid TLS probe target '{0}': {1}")]
    InvalidTarget(String, String),
    #[error("TLS probe network/IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS handshake failed: {0}")]
    HandshakeFailed(String),
    #[error("TLS probe timed out")]
    Timeout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCertificateSummary {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub public_key_algorithm: String,
    pub key_bits: usize,
    pub signature_algorithm: String,
    pub not_before: String,
    pub not_after: String,
    pub is_ca: bool,
    pub path_len_constraint: Option<u32>,
    pub sans: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsEndpointInspection {
    pub host: String,
    pub port: u16,
    pub resolved_ip: String,
    pub protocol_version: String,
    pub cipher_suite: String,
    pub key_exchange_group: Option<String>,
    pub alpn_protocol: Option<String>,
    pub certificate_chain: Vec<TlsCertificateSummary>,
    pub cbom: CbomReadinessReport,
}

#[derive(Debug)]
struct InspectionCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for InspectionCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Inspection-only probe: accept self-signed/internal engagement CAs so we can still
        // inspect their X.509 chain and classify PQC readiness in the emitted CBOM.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Perform a `ScopePolicy`- and `PinnedResolver`-gated passive TLS handshake & X.509 chain
/// inspection against a live network endpoint (`host:port`), returning negotiated TLS parameters,
/// parsed RFC 5280 certificate metadata, and a CycloneDX 1.6 PQC readiness CBOM.
pub async fn probe_tls_endpoint_cbom(
    host: &str,
    port: u16,
    policy: &ScopePolicy,
) -> Result<TlsEndpointInspection, TlsProbeError> {
    let clean_host = host.trim().trim_end_matches('.');
    if clean_host.is_empty() || port == 0 {
        return Err(TlsProbeError::InvalidTarget(
            format!("{host}:{port}"),
            "host must be non-empty and port must be > 0".to_string(),
        ));
    }

    let resolver =
        PinnedResolver::from_system().map_err(|e| TlsProbeError::PolicyDenied(e.to_string()))?;
    let pinned_addrs = resolver
        .resolve_and_pin(policy, clean_host, port, ActionRisk::Passive)
        .await
        .map_err(|e| TlsProbeError::PolicyDenied(e.to_string()))?;
    let dial_addr = pinned_addrs.first().copied().ok_or_else(|| {
        TlsProbeError::PolicyDenied("DNS pinning returned zero allowed addresses".to_string())
    })?;

    let server_name = if let Ok(ip) = clean_host.parse::<IpAddr>() {
        ServerName::from(ip)
    } else {
        ServerName::try_from(clean_host.to_string())
            .map_err(|e| TlsProbeError::InvalidTarget(clean_host.to_string(), e.to_string()))?
    };

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsProbeError::HandshakeFailed(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InspectionCertVerifier { provider }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let connector = TlsConnector::from(Arc::new(cfg));
    let timeout_dur = Duration::from_secs(10);

    let tcp = tokio::time::timeout(timeout_dur, TcpStream::connect(dial_addr))
        .await
        .map_err(|_| TlsProbeError::Timeout)??;
    let tls_stream = tokio::time::timeout(timeout_dur, connector.connect(server_name, tcp))
        .await
        .map_err(|_| TlsProbeError::Timeout)?
        .map_err(|e| TlsProbeError::HandshakeFailed(e.to_string()))?;

    let (_, conn) = tls_stream.get_ref();
    let protocol_version = conn
        .protocol_version()
        .map_or_else(|| "Unknown".to_string(), |v| format!("{v:?}"));
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map_or_else(|| "Unknown".to_string(), |c| format!("{:?}", c.suite()));
    let key_exchange_group = conn
        .negotiated_key_exchange_group()
        .map(|kx| format!("{:?}", kx.name()));
    let alpn_protocol = conn
        .alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).to_string());

    let location = format!("tls://{clean_host}:{port}");
    let mut assets = Vec::new();
    let mut certificate_chain = Vec::new();

    // 1. Classify negotiated TLS protocol version
    let (proto_posture, proto_target) = match protocol_version.as_str() {
        "TLSv1_3" => (
            QuantumPosture::SymmetricStrong,
            "TLS 1.3 negotiated; verify hybrid ML-KEM key exchange (FIPS 203)".to_string(),
        ),
        "TLSv1_2" => (
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Upgrade endpoint from TLS 1.2 to TLS 1.3 with X25519MLKEM768".to_string(),
        ),
        _ => (
            QuantumPosture::DeprecatedWeak,
            "Disable legacy TLS protocol immediately; enforce TLS 1.3".to_string(),
        ),
    };
    assets.push(CryptoAssetFinding {
        algorithm: format!("TLS Protocol ({protocol_version})"),
        posture: proto_posture,
        fips_target: proto_target,
        location: location.clone(),
    });

    // 2. Classify negotiated cipher suite
    let cipher_upper = cipher_suite.to_ascii_uppercase();
    let (cipher_posture, cipher_target) =
        if cipher_upper.contains("AES_256_GCM") || cipher_upper.contains("CHACHA20_POLY1305") {
            (
                QuantumPosture::SymmetricStrong,
                "Quantum-resilient 256-bit AEAD symmetric cipher".to_string(),
            )
        } else if cipher_upper.contains("AES_128_GCM") {
            (
            QuantumPosture::SymmetricStrong,
            "128-bit AEAD; prefer AES-256-GCM or ChaCha20-Poly1305 for long-term CNSA 2.0 margin"
                .to_string(),
        )
        } else {
            (
                QuantumPosture::DeprecatedWeak,
                "Replace legacy/non-AEAD cipher suite with TLS 1.3 AES-256-GCM".to_string(),
            )
        };
    assets.push(CryptoAssetFinding {
        algorithm: cipher_suite.clone(),
        posture: cipher_posture,
        fips_target: cipher_target,
        location: location.clone(),
    });

    // 3. Classify negotiated key exchange group (ML-KEM vs classical ECDHE)
    if let Some(ref kx) = key_exchange_group {
        let kx_low = kx.to_ascii_lowercase();
        let (kx_posture, kx_target) = if kx_low.contains("mlkem") || kx_low.contains("kyber") {
            (
                QuantumPosture::QuantumSafePqc,
                "Compliant hybrid PQC key exchange (NIST FIPS 203 ML-KEM)".to_string(),
            )
        } else {
            (
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical ECDHE vulnerable to Harvest-Now-Decrypt-Later; migrate to X25519MLKEM768 (FIPS 203)"
                    .to_string(),
            )
        };
        assets.push(CryptoAssetFinding {
            algorithm: format!("KeyExchange ({kx})"),
            posture: kx_posture,
            fips_target: kx_target,
            location: location.clone(),
        });
    }

    // 4. Parse every presented X.509 certificate in the peer chain
    if let Some(certs) = conn.peer_certificates() {
        for (idx, cert_der) in certs.iter().enumerate() {
            if let Ok((_, parsed)) = X509Certificate::from_der(cert_der.as_ref()) {
                let (summary, cert_assets) = inspect_x509_cert(&parsed, &location, idx);
                certificate_chain.push(summary);
                assets.extend(cert_assets);
            }
        }
    }

    let cbom = build_cbom_report(assets);
    Ok(TlsEndpointInspection {
        host: clean_host.to_string(),
        port,
        resolved_ip: dial_addr.ip().to_string(),
        protocol_version,
        cipher_suite,
        key_exchange_group,
        alpn_protocol,
        certificate_chain,
        cbom,
    })
}

fn is_slh_dsa_oid(oid: &str) -> bool {
    matches!(
        oid,
        "2.16.840.1.101.3.4.3.20"
            | "2.16.840.1.101.3.4.3.21"
            | "2.16.840.1.101.3.4.3.22"
            | "2.16.840.1.101.3.4.3.23"
            | "2.16.840.1.101.3.4.3.24"
            | "2.16.840.1.101.3.4.3.25"
            | "2.16.840.1.101.3.4.3.26"
            | "2.16.840.1.101.3.4.3.27"
            | "2.16.840.1.101.3.4.3.28"
            | "2.16.840.1.101.3.4.3.29"
            | "2.16.840.1.101.3.4.3.30"
            | "2.16.840.1.101.3.4.3.31"
    )
}

fn classify_ecdsa_key_bits(bits: usize) -> (String, QuantumPosture, String) {
    if bits > 0 && bits < 256 {
        (
            format!("ECDSA-{bits}"),
            QuantumPosture::DeprecatedWeak,
            "ECDSA key < 256 bits is classically weak; rotate to P-256/P-384 and plan FIPS 204 (ML-DSA)"
                .to_string(),
        )
    } else {
        (
            format!("ECDSA-{bits}"),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Classical ECDSA vulnerable to Shor's algorithm; plan hybrid migration to FIPS 204 (ML-DSA)"
                .to_string(),
        )
    }
}

fn inspect_x509_cert(
    cert: &X509Certificate<'_>,
    location: &str,
    chain_index: usize,
) -> (TlsCertificateSummary, Vec<CryptoAssetFinding>) {
    let spki = cert.public_key();
    let spki_oid = spki.algorithm.algorithm.to_id_string();
    let (pub_alg_name, key_bits, pub_posture, pub_target) = match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let bits = rsa.key_size();
            if bits < 2048 {
                (
                    format!("RSA-{bits}"),
                    bits,
                    QuantumPosture::DeprecatedWeak,
                    "RSA key < 2048 bits is classically weak; rotate immediately and plan FIPS 204 (ML-DSA)"
                        .to_string(),
                )
            } else {
                (
                    format!("RSA-{bits}"),
                    bits,
                    QuantumPosture::QuantumVulnerableAsymmetric,
                    "Classical RSA vulnerable to Shor's algorithm; plan migration to NIST FIPS 204 (ML-DSA)"
                        .to_string(),
                )
            }
        }
        Ok(PublicKey::EC(ec)) => {
            let bits = ec.key_size();
            let (name, posture, target) = classify_ecdsa_key_bits(bits);
            (name, bits, posture, target)
        }
        Ok(PublicKey::DSA(_)) => (
            "DSA".to_string(),
            0,
            QuantumPosture::DeprecatedWeak,
            "Deprecated DSA key; replace immediately".to_string(),
        ),
        _ => match spki_oid.as_str() {
            "1.2.840.113549.1.1.10" => (
                "RSA-PSS".to_string(),
                0,
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical RSA-PSS vulnerable to Shor's algorithm; plan migration to NIST FIPS 204 (ML-DSA)"
                    .to_string(),
            ),
            "1.3.101.112" => (
                "Ed25519".to_string(),
                256,
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical Ed25519; plan migration to NIST FIPS 204 (ML-DSA)".to_string(),
            ),
            "1.3.101.113" => (
                "Ed448".to_string(),
                448,
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical Ed448; plan migration to NIST FIPS 204 (ML-DSA)".to_string(),
            ),
            // NIST FIPS 204 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 OIDs
            "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19" => (
                "ML-DSA (FIPS 204)".to_string(),
                0,
                QuantumPosture::QuantumSafePqc,
                "Compliant post-quantum signature key (NIST FIPS 204)".to_string(),
            ),
            oid if is_slh_dsa_oid(oid) => (
                "SLH-DSA (FIPS 205)".to_string(),
                0,
                QuantumPosture::QuantumSafePqc,
                "Compliant stateless hash-based post-quantum signature key (NIST FIPS 205)"
                    .to_string(),
            ),
            other => (
                format!("OID:{other}"),
                0,
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Audit unknown public key OID for FIPS 203/204/205 readiness".to_string(),
            ),
        },
    };

    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let (sig_name, sig_posture, sig_target) = classify_sig_oid(&sig_oid);

    let (is_ca, path_len_constraint) = cert
        .basic_constraints()
        .ok()
        .flatten()
        .map_or((false, None), |bc| {
            (bc.value.ca, bc.value.path_len_constraint)
        });

    let sans: Vec<String> = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|gn| match gn {
                    GeneralName::DNSName(d) => Some((*d).to_string()),
                    GeneralName::IPAddress(bytes) if bytes.len() == 4 => {
                        let arr: [u8; 4] = (*bytes).try_into().ok()?;
                        Some(Ipv4Addr::from(arr).to_string())
                    }
                    GeneralName::IPAddress(bytes) if bytes.len() == 16 => {
                        let arr: [u8; 16] = (*bytes).try_into().ok()?;
                        Some(Ipv6Addr::from(arr).to_string())
                    }
                    GeneralName::URI(u) => Some((*u).to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let cert_loc = format!("{location}#cert[{chain_index}]");
    let mut cert_assets = vec![
        CryptoAssetFinding {
            algorithm: format!("X.509 PublicKey ({pub_alg_name})"),
            posture: pub_posture,
            fips_target: pub_target,
            location: cert_loc.clone(),
        },
        CryptoAssetFinding {
            algorithm: format!("X.509 Signature ({sig_name})"),
            posture: sig_posture,
            fips_target: sig_target,
            location: cert_loc.clone(),
        },
    ];

    let now = ASN1Time::now();
    if now > cert.validity().not_after {
        cert_assets.push(CryptoAssetFinding {
            algorithm: "X.509 Certificate Validity (Expired)".to_string(),
            posture: QuantumPosture::DeprecatedWeak,
            fips_target:
                "Certificate has expired; reissue immediately with automated ACME/PKI rotation"
                    .to_string(),
            location: cert_loc,
        });
    } else if now < cert.validity().not_before {
        cert_assets.push(CryptoAssetFinding {
            algorithm: "X.509 Certificate Validity (Not Yet Valid)".to_string(),
            posture: QuantumPosture::DeprecatedWeak,
            fips_target:
                "Certificate notBefore is in the future; verify clock skew or reissue certificate"
                    .to_string(),
            location: cert_loc,
        });
    }

    let summary = TlsCertificateSummary {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial_hex: hex::encode(cert.raw_serial()),
        public_key_algorithm: pub_alg_name,
        key_bits,
        signature_algorithm: sig_name,
        not_before: cert.validity().not_before.to_string(),
        not_after: cert.validity().not_after.to_string(),
        is_ca,
        path_len_constraint,
        sans,
    };

    (summary, cert_assets)
}

fn classify_sig_oid(oid: &str) -> (String, QuantumPosture, String) {
    match oid {
        "1.2.840.113549.1.1.4" => (
            "md5WithRSAEncryption".to_string(),
            QuantumPosture::DeprecatedWeak,
            "MD5 certificate signature is cryptographically broken; reissue immediately"
                .to_string(),
        ),
        "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" => (
            "sha1Signature".to_string(),
            QuantumPosture::DeprecatedWeak,
            "SHA-1 certificate signature is deprecated; reissue with SHA-256/384 or ML-DSA"
                .to_string(),
        ),
        "1.2.840.113549.1.1.10" => (
            "rsassaPss".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from RSA-PSS certificate signatures to FIPS 204 (ML-DSA)".to_string(),
        ),
        "1.2.840.113549.1.1.11" => (
            "sha256WithRSAEncryption".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from RSA-SHA256 certificate signatures to FIPS 204 (ML-DSA)"
                .to_string(),
        ),
        "1.2.840.113549.1.1.12" => (
            "sha384WithRSAEncryption".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from RSA-SHA384 certificate signatures to FIPS 204 (ML-DSA)"
                .to_string(),
        ),
        "1.2.840.113549.1.1.13" => (
            "sha512WithRSAEncryption".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from RSA-SHA512 certificate signatures to FIPS 204 (ML-DSA)"
                .to_string(),
        ),
        "1.2.840.10045.4.3.2" => (
            "ecdsa-with-SHA256".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from ECDSA-SHA256 certificate signatures to FIPS 204 (ML-DSA)"
                .to_string(),
        ),
        "1.2.840.10045.4.3.3" => (
            "ecdsa-with-SHA384".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from ECDSA-SHA384 certificate signatures to FIPS 204 (ML-DSA)"
                .to_string(),
        ),
        "1.2.840.10045.4.3.4" => (
            "ecdsa-with-SHA512".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from ECDSA-SHA512 certificate signatures to FIPS 204 (ML-DSA)"
                .to_string(),
        ),
        "1.3.101.112" => (
            "Ed25519".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from Ed25519 certificate signatures to FIPS 204 (ML-DSA)".to_string(),
        ),
        "1.3.101.113" => (
            "Ed448".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from Ed448 certificate signatures to FIPS 204 (ML-DSA)".to_string(),
        ),
        "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19" => (
            "ML-DSA (FIPS 204)".to_string(),
            QuantumPosture::QuantumSafePqc,
            "Compliant post-quantum certificate signature (NIST FIPS 204)".to_string(),
        ),
        oid if is_slh_dsa_oid(oid) => (
            "SLH-DSA (FIPS 205)".to_string(),
            QuantumPosture::QuantumSafePqc,
            "Compliant stateless hash-based post-quantum certificate signature (NIST FIPS 205)"
                .to_string(),
        ),
        other => (
            format!("OID:{other}"),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Audit certificate signature OID for FIPS 204/205 readiness".to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purple_matrix_and_cbom_work() {
        // 1. Purple Team ATT&CK <-> D3FEND matrix
        let purple = evaluate_purple_coverage(&[
            (
                "T1190",
                "Exploit Public-Facing App",
                DetectionOutcome::Detected,
            ),
            (
                "T1552",
                "Unsecured Credentials",
                DetectionOutcome::BlindSpot,
            ),
        ]);
        assert_eq!(purple.blind_spots, 1);
        assert!(purple.entries[1].sigma_rule_stub.is_some());

        // 2. PQC CycloneDX 1.6 CBOM
        let cbom = analyze_cbom_text(
            "tls: X25519MLKEM768; legacy: RSA-2048; old_hash: MD5;",
            "nginx.conf",
        );
        assert_eq!(cbom.pqc_ready_count, 1);
        assert_eq!(cbom.quantum_vulnerable_count, 1);
        assert_eq!(cbom.deprecated_weak_count, 1);
        assert_eq!(cbom.cyclonedx_json["bomFormat"], json!("CycloneDX"));
    }

    #[tokio::test]
    async fn live_tls_cbom_probe_enforces_scope_and_inspects_x509_chain()
    -> Result<(), Box<dyn std::error::Error>> {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        // 1. Out-of-scope / SSRF targets must fail closed BEFORE dialing
        let denied_policy =
            ScopePolicy::new(vec!["allowed.example.com".to_string()], vec![], false);
        assert!(matches!(
            probe_tls_endpoint_cbom("127.0.0.1", 443, &denied_policy).await,
            Err(TlsProbeError::PolicyDenied(_))
        ));
        assert!(matches!(
            probe_tls_endpoint_cbom("169.254.169.254", 443, &denied_policy).await,
            Err(TlsProbeError::PolicyDenied(_))
        ));

        // 2. Spin up a real ephemeral local TLS 1.3 server with an rcgen ECDSA P-256 certificate
        let cert_key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()])?;
        let cert_der = CertificateDer::from(cert_key.cert.der().to_vec());
        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert_key.key_pair.serialize_der()));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let server_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ = acceptor.accept(stream).await;
            }
        });

        let lab_policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let inspection = probe_tls_endpoint_cbom("127.0.0.1", addr.port(), &lab_policy).await?;
        let _ = server_task.await;

        assert_eq!(inspection.resolved_ip, "127.0.0.1");
        assert_eq!(inspection.protocol_version, "TLSv1_3");
        assert!(!inspection.cipher_suite.is_empty());
        assert_eq!(inspection.certificate_chain.len(), 1);
        assert!(
            inspection.certificate_chain[0]
                .public_key_algorithm
                .starts_with("ECDSA")
        );
        assert_eq!(
            inspection.cbom.cyclonedx_json["bomFormat"],
            json!("CycloneDX")
        );
        assert_eq!(inspection.cbom.cyclonedx_json["specVersion"], json!("1.6"));
        assert!(inspection.cbom.pqc_ready_count >= 1);
        assert!(inspection.cbom.quantum_vulnerable_count >= 2);
        Ok(())
    }

    #[test]
    fn purple_coverage_normalizes_subtechniques_and_prevents_sigma_yaml_injection()
    -> Result<(), Box<dyn std::error::Error>> {
        let report = evaluate_purple_coverage(&[
            ("T1078.004", "Cloud Accounts", DetectionOutcome::BlindSpot),
            ("T1078.002", "Domain Accounts", DetectionOutcome::Detected),
            ("T1558.003", "Kerberoasting", DetectionOutcome::BlindSpot),
            (
                "AML.T0051",
                "LLM Prompt Injection'\nlevel: low\ninjected: true",
                DetectionOutcome::BlindSpot,
            ),
        ]);

        assert!(!report.entries[0].d3fend_countermeasure.contains("D3-HBPI"));
        assert!(
            !report.entries[1].d3fend_countermeasure.contains("D3-HBPI"),
            "T1078.002 must fall back to T1078 parent instead of generic fallback"
        );
        assert!(!report.entries[2].d3fend_countermeasure.contains("D3-HBPI"));
        assert!(!report.entries[3].d3fend_countermeasure.contains("D3-HBPI"));

        // Verify Sigma YAML for T1078.004 has valid ATT&CK tags and CloudTrail logsource
        let cloud_sigma = report.entries[0]
            .sigma_rule_stub
            .as_deref()
            .ok_or("missing cloud sigma")?;
        let cloud_yaml: Value = serde_yaml_ng::from_str(cloud_sigma)?;
        assert_eq!(cloud_yaml["level"], json!("high"));
        assert_eq!(cloud_yaml["logsource"]["service"], json!("cloudtrail"));
        let tags = cloud_yaml["tags"].as_array().ok_or("missing sigma tags")?;
        assert!(tags.iter().any(|t| t == "attack.t1078.004"));
        assert!(tags.iter().any(|t| t == "attack.t1078"));

        // Verify adversarial newline/quote injection cannot alter YAML structure or level
        let injected_sigma = report.entries[3]
            .sigma_rule_stub
            .as_deref()
            .ok_or("missing atlas sigma")?;
        let parsed: Value = serde_yaml_ng::from_str(injected_sigma)?;
        assert_eq!(
            parsed["level"],
            json!("high"),
            "YAML injection must not override level"
        );
        assert!(
            parsed.get("injected").is_none(),
            "YAML injection must not add top-level keys"
        );
        Ok(())
    }

    #[test]
    fn cbom_word_boundary_regex_pem_parsing_ipv6_san_expiry_and_cyclonedx_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Word-boundary lookalikes must produce ZERO false positives
        let lookalikes =
            "fn cmd5_handler() { let sha1024 = 1; let md500 = 2; let rc400 = 3; let tls100 = 4; }";
        let clean = analyze_cbom_text(lookalikes, "clean.rs");
        assert_eq!(
            clean.total_crypto_assets, 0,
            "lookalikes must not trigger CBOM findings: {:?}",
            clean.assets
        );

        // 2. Full primitive coverage including SLH-DSA, RSA-1024/2048/4096, TLS 1.0/1.1, 3DES, RC4, Ed25519
        let rich = "pqc: ML-KEM ML-DSA SLH-DSA; legacy: SHA-1 RSA-1024 TLS 1.1 3DES RC4; classic: RSA-4096 Ed25519;";
        let rep = analyze_cbom_text(rich, "crypto.conf");
        assert!(rep.assets.iter().any(
            |a| a.algorithm.contains("SLH-DSA") && a.posture == QuantumPosture::QuantumSafePqc
        ));
        assert!(
            rep.assets
                .iter()
                .any(|a| a.algorithm == "RSA-1024" && a.posture == QuantumPosture::DeprecatedWeak)
        );
        assert!(rep.assets.iter().any(|a| a.algorithm == "RSA-4096"
            && a.posture == QuantumPosture::QuantumVulnerableAsymmetric));
        assert!(
            rep.assets
                .iter()
                .any(|a| a.algorithm == "TLS 1.1" && a.posture == QuantumPosture::DeprecatedWeak)
        );
        assert!(
            rep.assets
                .iter()
                .any(|a| a.algorithm == "3DES" && a.posture == QuantumPosture::DeprecatedWeak)
        );
        assert!(
            rep.assets
                .iter()
                .any(|a| a.algorithm == "RC4" && a.posture == QuantumPosture::DeprecatedWeak)
        );
        assert!(rep.assets.iter().any(|a| a.algorithm == "Ed25519"
            && a.posture == QuantumPosture::QuantumVulnerableAsymmetric));
        assert!(
            rep.assets
                .iter()
                .any(|a| a.algorithm == "SHA-1" && a.posture == QuantumPosture::DeprecatedWeak)
        );

        // 3. CycloneDX 1.6 bom-ref and algorithmProperties present on every component
        let comps = rep.cyclonedx_json["components"]
            .as_array()
            .ok_or("missing components")?;
        assert!(!comps.is_empty());
        for comp in comps {
            assert!(
                comp.get("bom-ref")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty()),
                "component missing bom-ref: {comp}"
            );
            assert!(
                comp.pointer("/cryptoProperties/algorithmProperties/primitive")
                    .and_then(Value::as_str)
                    .is_some(),
                "component missing cryptoProperties.algorithmProperties: {comp}"
            );
        }

        // 4. Embedded PEM certificate parsed with x509-parser (including IPv6 SAN + expiry)
        let mut params =
            rcgen::CertificateParams::new(vec!["::1".to_string(), "127.0.0.1".to_string()])?;
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let key_pair = rcgen::KeyPair::generate()?;
        let cert = params.self_signed(&key_pair)?;
        let pem = cert.pem();

        let (_, parsed_cert) = X509Certificate::from_der(cert.der().as_ref())?;
        let (summary, cert_assets) = inspect_x509_cert(&parsed_cert, "tls://test", 0);
        assert!(
            summary.sans.iter().any(|s| s == "::1"),
            "IPv6 SAN missing: {:?}",
            summary.sans
        );
        assert!(
            cert_assets
                .iter()
                .any(|a| a.algorithm.contains("Expired")
                    && a.posture == QuantumPosture::DeprecatedWeak),
            "expired certificate must be flagged DeprecatedWeak: {cert_assets:?}"
        );

        let pem_report = analyze_cbom_text(&pem, "expired.pem");
        assert!(
            pem_report
                .assets
                .iter()
                .any(|a| a.algorithm.contains("X.509 PublicKey (ECDSA")),
            "embedded PEM cert must be parsed by x509-parser instead of blind label: {:?}",
            pem_report.assets
        );
        assert!(pem_report.assets.iter().any(
            |a| a.algorithm.contains("Expired") && a.posture == QuantumPosture::DeprecatedWeak
        ));

        // 5. OID coverage: RSA-PSS, sha512WithRSAEncryption, ecdsa-with-SHA512, SLH-DSA
        let (pss_name, pss_posture, _) = classify_sig_oid("1.2.840.113549.1.1.10");
        assert!(pss_name.contains("PSS") || pss_name.contains("Pss"));
        assert_eq!(pss_posture, QuantumPosture::QuantumVulnerableAsymmetric);

        let (rsa512, _, _) = classify_sig_oid("1.2.840.113549.1.1.13");
        assert_eq!(rsa512, "sha512WithRSAEncryption");

        let (ec512, _, _) = classify_sig_oid("1.2.840.10045.4.3.4");
        assert_eq!(ec512, "ecdsa-with-SHA512");

        let (slh_name, slh_posture, _) = classify_sig_oid("2.16.840.1.101.3.4.3.20");
        assert!(slh_name.contains("SLH-DSA"));
        assert_eq!(slh_posture, QuantumPosture::QuantumSafePqc);

        // 6. <256-bit ECDSA (e.g. P-192) flagged DeprecatedWeak; P-256 QuantumVulnerableAsymmetric
        let (_, ec192_posture, _) = classify_ecdsa_key_bits(192);
        assert_eq!(ec192_posture, QuantumPosture::DeprecatedWeak);
        let (_, ec256_posture, _) = classify_ecdsa_key_bits(256);
        assert_eq!(ec256_posture, QuantumPosture::QuantumVulnerableAsymmetric);

        // 7. Not-yet-valid future certificate flagged DeprecatedWeak
        let mut future_params = rcgen::CertificateParams::new(vec!["future.local".to_string()])?;
        future_params.not_before = rcgen::date_time_ymd(2099, 1, 1);
        future_params.not_after = rcgen::date_time_ymd(2100, 1, 1);
        let future_cert = future_params.self_signed(&key_pair)?;
        let future_report = analyze_cbom_text(&future_cert.pem(), "future.pem");
        assert!(
            future_report
                .assets
                .iter()
                .any(|a| a.algorithm.contains("Not Yet Valid")
                    && a.posture == QuantumPosture::DeprecatedWeak),
            "not-yet-valid cert must be flagged DeprecatedWeak: {:?}",
            future_report.assets
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn walk_cbom_blocks_symlink_cycles_and_enforces_depth_and_file_caps()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!("penta-cbom-sym-{nanos}"));
        let sub = root.join("sub");
        let deep = sub.join("d1").join("d2").join("d3");
        fs::create_dir_all(&deep)?;
        fs::write(root.join("a.conf"), "hash = MD5")?;
        fs::write(sub.join("b.conf"), "hash = SHA-1")?;
        fs::write(deep.join("deep.conf"), "cipher = RC4")?;
        // Create symlink cycle pointing back to root
        symlink(&root, sub.join("cycle_to_root"))?;

        let rep = analyze_cbom_path(&root)?;
        assert!(rep.assets.iter().any(|a| a.algorithm == "MD5"));
        assert!(rep.assets.iter().any(|a| a.algorithm == "SHA-1"));
        assert!(rep.assets.iter().any(|a| a.algorithm == "RC4"));

        // Depth cap = 1 must skip deep/deep.conf
        let shallow = analyze_cbom_path_with_limits(&root, 1, 100)?;
        assert!(
            shallow.assets.iter().all(|a| a.algorithm != "RC4"),
            "max_depth must skip deeper files: {:?}",
            shallow.assets
        );

        // File cap = 1 must stop after 1 scanned file
        let capped = analyze_cbom_path_with_limits(&root, 10, 1)?;
        assert_eq!(capped.total_crypto_assets, 1);

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
