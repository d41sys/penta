//! Cross-Plane Assume-Breach Graph Engine (K8s RBAC -> Cloud IAM -> AD/ADCS),
//! Purple Team MITRE ATT&CK <-> D3FEND Detection Coverage Matrix, and
//! Post-Quantum Cryptography (NIST FIPS 203/204) CycloneDX 1.6 CBOM Readiness Analyzer.

use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use penta_core::{AssetGraph, AssetKind, AssetNode};
use penta_policy::{ActionRisk, PinnedResolver, ScopePolicy};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
use x509_parser::public_key::PublicKey;

/// One directed privilege-escalation or trust edge across K8s, Cloud IAM, Secrets, or AD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAttackEdge {
    pub source_id: String,
    pub source_kind: AssetKind,
    pub source_label: String,
    pub target_id: String,
    pub target_kind: AssetKind,
    pub target_label: String,
    /// e.g., `k8s_rbac_impersonate`, `irsa_assume_role`, `iam_pass_role`, `adcs_esc1`, `unlocks_secret`
    pub relation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossPlanePathReport {
    pub foothold_id: String,
    pub crown_jewel_id: String,
    pub path_found: bool,
    pub hops: Vec<String>,
    pub total_edges_ingested: usize,
}

/// Parse real Kubernetes `ClusterRoleBinding` / `RoleBinding` YAML (single or multi-document)
/// into `IdentityAttackEdge`s for Assume-Breach KubeHound-style path analysis.
#[must_use]
pub fn parse_k8s_rbac_yaml(yaml_text: &str) -> Vec<IdentityAttackEdge> {
    let mut edges = Vec::new();
    for doc in yaml_text.split("\n---") {
        let Ok(val) = serde_yaml_ng::from_str::<Value>(doc) else {
            continue;
        };
        let kind = val.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind != "ClusterRoleBinding" && kind != "RoleBinding" {
            continue;
        }
        let role_name = val
            .pointer("/roleRef/name")
            .and_then(Value::as_str)
            .unwrap_or("unknown-role");
        let role_id = format!("k8s:role:{role_name}");
        let Some(subjects) = val.get("subjects").and_then(Value::as_array) else {
            continue;
        };
        for subj in subjects {
            let subj_kind = subj
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("ServiceAccount");
            let subj_name = subj
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let ns = subj
                .get("namespace")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let src_id = format!("k8s:{}:{ns}/{subj_name}", subj_kind.to_ascii_lowercase());
            edges.push(IdentityAttackEdge {
                source_id: src_id,
                source_kind: AssetKind::ClusterWorkload,
                source_label: format!("{subj_kind} {ns}/{subj_name}"),
                target_id: role_id.clone(),
                target_kind: AssetKind::IdentityPrincipal,
                target_label: format!("{kind} -> {role_name}"),
                relation: if role_name == "cluster-admin" {
                    "k8s_cluster_admin_binding".to_string()
                } else {
                    "k8s_rbac_binding".to_string()
                },
            });
        }
    }
    edges
}

/// Parse a real AWS IAM Policy JSON document (`Statement` array) into privilege-escalation
/// `IdentityAttackEdge`s (`iam:PassRole`, `sts:AssumeRole`, `secretsmanager:GetSecretValue`, `*`).
#[must_use]
pub fn parse_aws_iam_policy_json(principal_id: &str, policy_json: &str) -> Vec<IdentityAttackEdge> {
    let mut edges = Vec::new();
    let Ok(val) = serde_json::from_str::<Value>(policy_json) else {
        return edges;
    };
    let Some(stmts) = val.get("Statement").and_then(Value::as_array) else {
        return edges;
    };
    for stmt in stmts {
        if stmt
            .get("Effect")
            .and_then(Value::as_str)
            .is_some_and(|e| !e.eq_ignore_ascii_case("Allow"))
        {
            continue;
        }
        let actions: Vec<String> = match stmt.get("Action") {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect(),
            _ => Vec::new(),
        };
        let resources: Vec<String> = match stmt.get("Resource") {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect(),
            _ => vec!["*".to_string()],
        };
        for act in &actions {
            let low = act.to_ascii_lowercase();
            let high_risk = low == "*"
                || low.starts_with("iam:passrole")
                || low.starts_with("iam:*")
                || low.starts_with("sts:assumerole")
                || low.starts_with("secretsmanager:getsecretvalue")
                || low.starts_with("kms:decrypt");
            if !high_risk {
                continue;
            }
            for res in &resources {
                edges.push(IdentityAttackEdge {
                    source_id: principal_id.to_string(),
                    source_kind: AssetKind::IdentityPrincipal,
                    source_label: principal_id.to_string(),
                    target_id: format!("aws:resource:{res}"),
                    target_kind: if low.contains("secret") {
                        AssetKind::ExposedSecret
                    } else {
                        AssetKind::CloudResource
                    },
                    target_label: res.clone(),
                    relation: format!("aws_{}", low.replace(':', "_")),
                });
            }
        }
    }
    edges
}

/// Parse BloodHound / SharpHound-style JSON edge arrays (`source`, `target`, `edge`/`relation`)
/// into `IdentityAttackEdge`s for Active Directory & ADCS pathing.
#[must_use]
pub fn parse_bloodhound_edges_json(json_str: &str) -> Vec<IdentityAttackEdge> {
    let mut edges = Vec::new();
    let Ok(val) = serde_json::from_str::<Value>(json_str) else {
        return edges;
    };
    let arr = val
        .get("edges")
        .and_then(Value::as_array)
        .or_else(|| val.as_array());
    let Some(items) = arr else {
        return edges;
    };
    for item in items {
        let Some(src) = item.get("source").and_then(Value::as_str) else {
            continue;
        };
        let Some(dst) = item.get("target").and_then(Value::as_str) else {
            continue;
        };
        let rel = item
            .get("edge")
            .or_else(|| item.get("relation"))
            .and_then(Value::as_str)
            .unwrap_or("GenericAll");
        edges.push(IdentityAttackEdge {
            source_id: format!("ad:{src}"),
            source_kind: AssetKind::IdentityPrincipal,
            source_label: src.to_string(),
            target_id: format!("ad:{dst}"),
            target_kind: AssetKind::IdentityPrincipal,
            target_label: dst.to_string(),
            relation: rel.to_string(),
        });
    }
    edges
}

/// Ingest cross-plane KubeHound / CloudFox / BloodHound identity edges into `AssetGraph`
/// and compute the shortest directed Assume-Breach privilege-escalation path (`astar`).
pub fn analyze_assume_breach_path(
    graph: &mut AssetGraph,
    edges: &[IdentityAttackEdge],
    foothold_id: &str,
    crown_jewel_id: &str,
) -> CrossPlanePathReport {
    for edge in edges {
        graph.upsert_node(AssetNode {
            id: edge.source_id.clone(),
            kind: edge.source_kind,
            label: edge.source_label.clone(),
            metadata: json!({ "plane": "cross_plane_identity" }),
        });
        graph.upsert_node(AssetNode {
            id: edge.target_id.clone(),
            kind: edge.target_kind,
            label: edge.target_label.clone(),
            metadata: json!({ "plane": "cross_plane_identity" }),
        });
        graph.connect(&edge.source_id, &edge.target_id, &edge.relation);
    }

    let hops = graph
        .shortest_path(foothold_id, crown_jewel_id)
        .unwrap_or_default();
    CrossPlanePathReport {
        foothold_id: foothold_id.to_string(),
        crown_jewel_id: crown_jewel_id.to_string(),
        path_found: !hops.is_empty(),
        hops,
        total_edges_ingested: edges.len(),
    }
}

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

/// Build an ATT&CK <-> D3FEND Purple Team coverage matrix and auto-generate Sigma detection stubs
/// for every `BlindSpot` so defenders can close telemetry gaps immediately.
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
            Some(format!(
                "title: Penta Purple BlindSpot — {attack_id} ({name})\nstatus: experimental\nlogsource:\n  category: security_telemetry\ndetection:\n  selection:\n    technique_id: '{attack_id}'\n  condition: selection\nlevel: high\n"
            ))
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

fn map_attack_to_d3fend(attack_id: &str) -> &'static str {
    match attack_id {
        "T1190" => "D3-EAL (Executable Allowlisting) / D3-NTF (Network Traffic Filtering)",
        "T1552" => "D3-CS (Credential Scrubbing) / D3-CH (Credential Hardening)",
        "T1078" => "D3-MFA (Multi-Factor Authentication) / D3-UAB (User Account Monitoring)",
        "T1098" => "D3-IAM (Identity & Access Governance)",
        "T1611" => "D3-SYSCALL (System Call Filtering / eBPF Tetragon)",
        _ => "D3-HBPI (Host-Based Process Isolation & Telemetry)",
    }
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

/// Analyze text/code/config for cryptographic primitives and emit a CycloneDX 1.6 CBOM
/// evaluated against NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).
#[must_use]
pub fn analyze_cbom_text(text: &str, location: &str) -> CbomReadinessReport {
    let low = text.to_ascii_lowercase();
    let probes: &[(&str, &str, QuantumPosture, &str)] = &[
        (
            "ml-kem",
            "ML-KEM (FIPS 203)",
            QuantumPosture::QuantumSafePqc,
            "Compliant (NIST FIPS 203)",
        ),
        (
            "x25519mlkem768",
            "X25519MLKEM768 Hybrid TLS",
            QuantumPosture::QuantumSafePqc,
            "Compliant (Hybrid FIPS 203)",
        ),
        (
            "ml-dsa",
            "ML-DSA (FIPS 204)",
            QuantumPosture::QuantumSafePqc,
            "Compliant (NIST FIPS 204)",
        ),
        (
            "aes-256-gcm",
            "AES-256-GCM",
            QuantumPosture::SymmetricStrong,
            "Quantum-resilient symmetric (256-bit)",
        ),
        (
            "rsa-2048",
            "RSA-2048",
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Migrate key exchange to FIPS 203 (ML-KEM) / signatures to FIPS 204 (ML-DSA)",
        ),
        (
            "rsa_pkcs1",
            "RSA PKCS#1",
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Migrate signatures to FIPS 204 (ML-DSA)",
        ),
        (
            "ecdsa",
            "ECDSA",
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan hybrid migration to FIPS 204 (ML-DSA)",
        ),
        (
            "tls1.0",
            "TLS 1.0",
            QuantumPosture::DeprecatedWeak,
            "Disable TLS 1.0/1.1 immediately; enforce TLS 1.3 + X25519MLKEM768",
        ),
        (
            "md5",
            "MD5",
            QuantumPosture::DeprecatedWeak,
            "Replace MD5 with SHA-256 or BLAKE3 immediately",
        ),
        (
            "sha1",
            "SHA-1",
            QuantumPosture::DeprecatedWeak,
            "Replace SHA-1 with SHA-256/SHA-384 or BLAKE3",
        ),
        (
            "-----begin rsa private key-----",
            "PEM RSA Private Key",
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Rotate RSA private key; plan migration to FIPS 204 (ML-DSA) & KMS",
        ),
        (
            "-----begin ec private key-----",
            "PEM ECDSA Private Key",
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan hybrid ECDSA + FIPS 204 (ML-DSA) migration & KMS storage",
        ),
        (
            "-----begin certificate-----",
            "X.509 PEM Certificate",
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Audit leaf/CA public key algorithm for FIPS 203/204 readiness",
        ),
    ];

    let mut seen = BTreeSet::new();
    let mut assets = Vec::new();
    for &(needle, alg, posture, fips_target) in probes {
        if low.contains(needle) && seen.insert(alg) {
            assets.push(CryptoAssetFinding {
                algorithm: alg.to_string(),
                posture,
                fips_target: fips_target.to_string(),
                location: location.to_string(),
            });
        }
    }

    build_cbom_report(assets)
}

/// Recursively scan a directory or file for cryptographic primitives and build a CycloneDX 1.6 CBOM.
pub fn analyze_cbom_path(root: &Path) -> Result<CbomReadinessReport, std::io::Error> {
    let mut all_assets = Vec::new();
    let mut seen = BTreeSet::new();
    walk_cbom(root, &mut all_assets, &mut seen)?;
    Ok(build_cbom_report(all_assets))
}

fn walk_cbom(
    path: &Path,
    out: &mut Vec<CryptoAssetFinding>,
    seen: &mut BTreeSet<(String, String)>,
) -> Result<(), std::io::Error> {
    if path.is_file() {
        let meta = fs::metadata(path)?;
        if meta.len() > 1024 * 1024 {
            return Ok(());
        }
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
    if path.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if matches!(s.as_ref(), ".git" | "target" | "node_modules" | "dist") {
                continue;
            }
            walk_cbom(&entry.path(), out, seen)?;
        }
    }
    Ok(())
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
        .map(|a| {
            json!({
                "type": "cryptographic-asset",
                "name": a.algorithm,
                "cryptoProperties": {
                    "assetType": "algorithm",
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
            (
                format!("ECDSA-{bits}"),
                bits,
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical ECDSA vulnerable to Shor's algorithm; plan hybrid migration to FIPS 204 (ML-DSA)"
                    .to_string(),
            )
        }
        Ok(PublicKey::DSA(_)) => (
            "DSA".to_string(),
            0,
            QuantumPosture::DeprecatedWeak,
            "Deprecated DSA key; replace immediately".to_string(),
        ),
        _ => match spki_oid.as_str() {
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
            other => (
                format!("OID:{other}"),
                0,
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Audit unknown public key OID for FIPS 203/204 readiness".to_string(),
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
                    GeneralName::IPAddress(bytes) if bytes.len() == 4 => Some(format!(
                        "{}.{}.{}.{}",
                        bytes[0], bytes[1], bytes[2], bytes[3]
                    )),
                    GeneralName::URI(u) => Some((*u).to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let cert_loc = format!("{location}#cert[{chain_index}]");
    let cert_assets = vec![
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
            location: cert_loc,
        },
    ];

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
        "1.3.101.112" => (
            "Ed25519".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from Ed25519 certificate signatures to FIPS 204 (ML-DSA)".to_string(),
        ),
        "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19" => (
            "ML-DSA (FIPS 204)".to_string(),
            QuantumPosture::QuantumSafePqc,
            "Compliant post-quantum certificate signature (NIST FIPS 204)".to_string(),
        ),
        other => (
            format!("OID:{other}"),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Audit certificate signature OID for FIPS 204 readiness".to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_plane_pathing_purple_matrix_and_cbom_work() {
        // 1. Assume-Breach K8s -> AWS IAM -> Secrets -> AD
        let mut graph = AssetGraph::new();
        let edges = vec![
            IdentityAttackEdge {
                source_id: "pod:web-frontend".to_string(),
                source_kind: AssetKind::ClusterWorkload,
                source_label: "Pod web-frontend".to_string(),
                target_id: "iam:irsa-app-role".to_string(),
                target_kind: AssetKind::IdentityPrincipal,
                target_label: "AWS IRSA Role".to_string(),
                relation: "k8s_irsa_token".to_string(),
            },
            IdentityAttackEdge {
                source_id: "iam:irsa-app-role".to_string(),
                source_kind: AssetKind::IdentityPrincipal,
                source_label: "AWS IRSA Role".to_string(),
                target_id: "secret:ad-sync-cred".to_string(),
                target_kind: AssetKind::ExposedSecret,
                target_label: "SecretsManager AD Sync".to_string(),
                relation: "secretsmanager_get".to_string(),
            },
            IdentityAttackEdge {
                source_id: "secret:ad-sync-cred".to_string(),
                source_kind: AssetKind::ExposedSecret,
                source_label: "SecretsManager AD Sync".to_string(),
                target_id: "ad:domain-admin".to_string(),
                target_kind: AssetKind::IdentityPrincipal,
                target_label: "AD Domain Admin".to_string(),
                relation: "adcs_esc1".to_string(),
            },
        ];
        let path =
            analyze_assume_breach_path(&mut graph, &edges, "pod:web-frontend", "ad:domain-admin");
        assert!(path.path_found);
        assert_eq!(path.hops.len(), 4);

        // 2. Purple Team ATT&CK <-> D3FEND matrix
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

        // 3. PQC CycloneDX 1.6 CBOM
        let cbom = analyze_cbom_text(
            "tls: X25519MLKEM768; legacy: RSA-2048; old_hash: MD5;",
            "nginx.conf",
        );
        assert_eq!(cbom.pqc_ready_count, 1);
        assert_eq!(cbom.quantum_vulnerable_count, 1);
        assert_eq!(cbom.deprecated_weak_count, 1);
        assert_eq!(cbom.cyclonedx_json["bomFormat"], json!("CycloneDX"));

        // 4. Real Kubernetes RBAC YAML + AWS IAM Policy JSON + BloodHound JSON parsers
        let k8s_yaml = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: dev-admin-binding
subjects:
  - kind: ServiceAccount
    name: web-sa
    namespace: prod
roleRef:
  kind: ClusterRole
  name: cluster-admin
"#;
        let k8s_edges = parse_k8s_rbac_yaml(k8s_yaml);
        assert_eq!(k8s_edges.len(), 1);
        assert_eq!(k8s_edges[0].relation, "k8s_cluster_admin_binding");

        let aws_policy = r#"{
          "Version": "2012-10-17",
          "Statement": [{
            "Effect": "Allow",
            "Action": ["iam:PassRole", "secretsmanager:GetSecretValue"],
            "Resource": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod-db"
          }]
        }"#;
        let aws_edges = parse_aws_iam_policy_json("iam:role/app-worker", aws_policy);
        assert_eq!(aws_edges.len(), 2);

        let bh_json = r#"{"edges":[{"source":"SVC_WEB@CORP.LOCAL","target":"DOMAIN ADMINS@CORP.LOCAL","edge":"GenericAll"}]}"#;
        let bh_edges = parse_bloodhound_edges_json(bh_json);
        assert_eq!(bh_edges.len(), 1);
        assert_eq!(bh_edges[0].relation, "GenericAll");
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
}
