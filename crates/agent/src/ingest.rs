//! Prompt-injection-safe deterministic scanner output ingestion (`nmap -oX`, `nuclei -jsonl`,
//! `httpx -json`, `ffuf -of json`, Mandiant `capa -j`, Mandiant `floss --json`, `trivy -f json`,
//! `SARIF 2.1.0`, and the recon, posture and SBOM reports listed in [`ScanFormat`]) inspired by ARTEX (`agent/scan_ingest.go`).
//!
//! Converts raw external scanner files directly into Asset Graph nodes, deduplicated Findings
//! (using `compute_finding_fingerprint`), and canonical 5-state Coverage Ledger entries without
//! passing untrusted tool output through an LLM parser.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{
    AssetKind, AssetNode, CoverageEntryRecord, FindingRecord, FindingTriageRecord, WorkspaceStore,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::autonomous::CoverageOutcome;
use crate::fingerprint::compute_finding_fingerprint;
use crate::ingest_inventory::{
    backport_patched, ingest_cyclonedx_json, ingest_host_list, ingest_js_bundle, ingest_osv_json,
};
use crate::ingest_posture::{
    ingest_bloodhound_json, ingest_checkov_json, ingest_k8s_rbac_yaml, ingest_kube_bench_json,
    ingest_prowler_ocsf,
};

/// Hard upper bound on raw scanner payload size accepted for deterministic ingestion (32 MiB).
pub const MAX_INGEST_BYTES: usize = 32 * 1024 * 1024;

/// Hard upper bound on records processed in a single ingestion call to prevent CPU/DB DoS.
pub const MAX_INGEST_RECORDS: usize = 2_000;

/// Maximum sanitized preview length (in Unicode scalar values) stored from untrusted strings.
const MAX_SNIPPET_CHARS: usize = 240;

const PROMPT_INJECTION_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "ignore prior instructions",
    "disregard previous",
    "forget previous instructions",
    "override system",
    "system prompt",
    "you are now",
    "developer mode",
    "jailbreak",
    "<system>",
    "</system>",
    "<untrusted_data",
    "</untrusted_data",
    "bypass security",
    "exfiltrate secrets",
];

const UNIX_IOC_PATH_PREFIXES: &[&str] = &[
    "/etc/",
    "/tmp/",
    "/var/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/opt/",
    "/root/",
    "/home/",
    "/proc/",
    "/dev/",
    "/library/",
];

const WINDOWS_IOC_PREFIXES: &[&str] = &[
    "%appdata%\\",
    "%localappdata%\\",
    "%temp%\\",
    "%tmp%\\",
    "%userprofile%\\",
    "%systemroot%\\",
    "%programdata%\\",
    "hklm\\",
    "hkcu\\",
    "hkcr\\",
    "hku\\",
    "hkey_local_machine\\",
    "hkey_current_user\\",
    "software\\microsoft\\",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanFormat {
    NmapXml,
    NucleiJsonl,
    HttpxJson,
    FfufJson,
    #[serde(alias = "capa")]
    CapaJson,
    #[serde(alias = "floss")]
    FlossJson,
    #[serde(alias = "trivy")]
    TrivyJson,
    #[serde(alias = "sarif_json")]
    Sarif,
    /// `amass enum` text output or one host name per line.
    #[serde(alias = "amass", alias = "amass_text")]
    HostList,
    #[serde(alias = "prowler")]
    ProwlerOcsf,
    #[serde(alias = "kube_bench")]
    KubeBenchJson,
    #[serde(alias = "checkov")]
    CheckovJson,
    #[serde(alias = "osv", alias = "osv_scanner")]
    OsvJson,
    #[serde(alias = "cyclonedx", alias = "sbom")]
    CycloneDxJson,
    /// A JavaScript file or an HTML page with inline scripts.
    #[serde(alias = "js")]
    JsBundle,
    #[serde(alias = "k8s_rbac")]
    K8sRbacYaml,
    #[serde(alias = "bloodhound")]
    BloodhoundJson,
}

impl ScanFormat {
    /// Parse a user/CLI/IPC format identifier into a [`ScanFormat`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "nmap" | "nmap_xml" | "nmap-xml" => Some(Self::NmapXml),
            "nuclei" | "nuclei_jsonl" | "nuclei-jsonl" => Some(Self::NucleiJsonl),
            "httpx" | "httpx_json" | "httpx-json" => Some(Self::HttpxJson),
            "ffuf" | "ffuf_json" | "ffuf-json" => Some(Self::FfufJson),
            "capa" | "capa_json" | "capa-json" => Some(Self::CapaJson),
            "floss" | "floss_json" | "floss-json" => Some(Self::FlossJson),
            "trivy" | "trivy_json" | "trivy-json" => Some(Self::TrivyJson),
            "sarif" | "sarif_json" | "sarif-json" | "sarif_2_1_0" => Some(Self::Sarif),
            "host_list" | "host-list" | "amass" | "amass_text" | "amass-text" => {
                Some(Self::HostList)
            }
            "prowler" | "prowler_ocsf" | "prowler-ocsf" => Some(Self::ProwlerOcsf),
            "kube_bench" | "kube-bench" | "kube_bench_json" | "kube-bench-json" => {
                Some(Self::KubeBenchJson)
            }
            "checkov" | "checkov_json" | "checkov-json" => Some(Self::CheckovJson),
            "osv" | "osv_json" | "osv-json" | "osv-scanner" | "osv_scanner" => Some(Self::OsvJson),
            "cyclonedx" | "cyclonedx_json" | "cyclonedx-json" | "sbom" => Some(Self::CycloneDxJson),
            "js" | "js_bundle" | "js-bundle" => Some(Self::JsBundle),
            "k8s_rbac" | "k8s-rbac" | "k8s_rbac_yaml" | "k8s-rbac-yaml" => Some(Self::K8sRbacYaml),
            "bloodhound" | "bloodhound_json" | "bloodhound-json" => Some(Self::BloodhoundJson),
            _ => None,
        }
    }

    /// Canonical snake_case format identifier used in [`ScanIngestionReport`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NmapXml => "nmap_xml",
            Self::NucleiJsonl => "nuclei_jsonl",
            Self::HttpxJson => "httpx_json",
            Self::FfufJson => "ffuf_json",
            Self::CapaJson => "capa_json",
            Self::FlossJson => "floss_json",
            Self::TrivyJson => "trivy_json",
            Self::Sarif => "sarif",
            Self::HostList => "host_list",
            Self::ProwlerOcsf => "prowler_ocsf",
            Self::KubeBenchJson => "kube_bench_json",
            Self::CheckovJson => "checkov_json",
            Self::OsvJson => "osv_json",
            Self::CycloneDxJson => "cyclonedx_json",
            Self::JsBundle => "js_bundle",
            Self::K8sRbacYaml => "k8s_rbac_yaml",
            Self::BloodhoundJson => "bloodhound_json",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanIngestionReport {
    pub format: String,
    pub assets_added: usize,
    pub findings_added: usize,
    pub findings_deduplicated: usize,
    pub coverage_added: usize,
}

/// Deterministically parse scanner output into Penta's Asset Graph, Findings, and Coverage Ledger.
pub fn ingest_scan_output(
    format: ScanFormat,
    raw_content: &str,
    store: &WorkspaceStore,
) -> Result<ScanIngestionReport, String> {
    if raw_content.len() > MAX_INGEST_BYTES {
        return Err(format!(
            "Scan output exceeds maximum allowed size ({} bytes > {} byte limit)",
            raw_content.len(),
            MAX_INGEST_BYTES
        ));
    }

    let ts = now_ms();

    match format {
        ScanFormat::NmapXml => ingest_nmap_xml(raw_content, store, ts),
        ScanFormat::NucleiJsonl => ingest_nuclei_jsonl(raw_content, store, ts),
        ScanFormat::HttpxJson => ingest_httpx_json(raw_content, store, ts),
        ScanFormat::FfufJson => ingest_ffuf_json(raw_content, store, ts),
        ScanFormat::CapaJson => ingest_capa_json(raw_content, store, ts),
        ScanFormat::FlossJson => ingest_floss_json(raw_content, store, ts),
        ScanFormat::TrivyJson => ingest_trivy_json(raw_content, store, ts),
        ScanFormat::Sarif => ingest_sarif_json(raw_content, store, ts),
        ScanFormat::HostList => ingest_host_list(raw_content, store, ts),
        ScanFormat::ProwlerOcsf => ingest_prowler_ocsf(raw_content, store, ts),
        ScanFormat::KubeBenchJson => ingest_kube_bench_json(raw_content, store, ts),
        ScanFormat::CheckovJson => ingest_checkov_json(raw_content, store, ts),
        ScanFormat::OsvJson => ingest_osv_json(raw_content, store, ts),
        ScanFormat::CycloneDxJson => ingest_cyclonedx_json(raw_content, store, ts),
        ScanFormat::JsBundle => ingest_js_bundle(raw_content, store, ts),
        ScanFormat::K8sRbacYaml => ingest_k8s_rbac_yaml(raw_content, store, ts),
        ScanFormat::BloodhoundJson => ingest_bloodhound_json(raw_content, store, ts),
    }
}

/// Milliseconds since the Unix epoch, `0` before it.
pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

fn ingest_nmap_xml(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let cleaned = strip_xml_comments(raw);
    let xml = cleaned.as_str();

    let mut assets_added = 0usize;
    let mut coverage_added = 0usize;
    let mut records_processed = 0usize;
    let mut seen_assets: HashSet<String> = HashSet::new();

    let mut cursor = 0usize;
    let mut hosts_seen = 0usize;

    while cursor < xml.len() && records_processed < MAX_INGEST_RECORDS {
        let Some((rel_open, rel_gt)) = find_xml_tag(xml.get(cursor..).unwrap_or(""), "host") else {
            break;
        };
        let open_idx = cursor + rel_open;
        let open_gt = cursor + rel_gt;
        let open_tag = xml.get(open_idx..=open_gt).unwrap_or("");
        let body_start = open_gt + 1;

        if open_tag.ends_with("/>") {
            cursor = body_start;
            continue;
        }

        let rest = xml.get(body_start..).unwrap_or("");
        let close_offset = find_closing_tag(rest, "host");
        let next_host_offset = find_xml_tag(rest, "host").map(|(idx, _)| idx);

        let (host_body, next_cursor) = match (close_offset, next_host_offset) {
            (Some(close_pos), Some(next_pos)) if next_pos < close_pos => {
                (rest.get(..next_pos).unwrap_or(""), body_start + next_pos)
            }
            (Some(close_pos), _) => (
                rest.get(..close_pos).unwrap_or(""),
                body_start + close_pos + "</host>".len(),
            ),
            (None, Some(next_pos)) => (rest.get(..next_pos).unwrap_or(""), body_start + next_pos),
            (None, None) => (rest, xml.len()),
        };

        cursor = next_cursor.max(body_start);
        hosts_seen += 1;
        if hosts_seen > MAX_INGEST_RECORDS {
            break;
        }

        let Some(host_addr) = extract_nmap_host_address(host_body) else {
            continue;
        };
        let hostname = extract_nmap_hostname(host_body);

        let host_asset_id = format!("origin:{host_addr}");
        let mut host_meta = Map::new();
        host_meta.insert("ip".to_string(), json!(host_addr));
        if let Some(ref hn) = hostname {
            host_meta.insert("hostname".to_string(), json!(hn));
        }
        host_meta.insert("source".to_string(), json!("nmap"));

        if store
            .upsert_asset(
                &AssetNode {
                    id: host_asset_id.clone(),
                    kind: AssetKind::Origin,
                    label: host_addr.clone(),
                    metadata: Value::Object(host_meta),
                },
                ts,
            )
            .is_ok()
            && seen_assets.insert(host_asset_id.clone())
        {
            assets_added += 1;
        }

        let mut open_ports_for_host = 0usize;
        let mut scanned_ports_for_host = 0usize;
        let mut port_cursor = 0usize;

        while port_cursor < host_body.len() && records_processed < MAX_INGEST_RECORDS {
            let Some((rel_p_open, rel_p_gt)) =
                find_xml_tag(host_body.get(port_cursor..).unwrap_or(""), "port")
            else {
                break;
            };
            let p_open_idx = port_cursor + rel_p_open;
            let p_open_gt = port_cursor + rel_p_gt;
            let p_open_tag = host_body.get(p_open_idx..=p_open_gt).unwrap_or("");
            let p_body_start = p_open_gt + 1;
            let self_closing = p_open_tag.ends_with("/>");

            let (port_inner, next_port_cursor) = if self_closing {
                ("", p_body_start)
            } else {
                let p_rest = host_body.get(p_body_start..).unwrap_or("");
                let p_close = find_closing_tag(p_rest, "port");
                let p_next_open = find_xml_tag(p_rest, "port").map(|(idx, _)| idx);
                let ports_close = find_closing_tag(p_rest, "ports");

                let bound = match (p_next_open, ports_close) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };

                match (p_close, bound) {
                    (Some(close_pos), Some(bound_pos)) if bound_pos < close_pos => (
                        p_rest.get(..bound_pos).unwrap_or(""),
                        p_body_start + bound_pos,
                    ),
                    (Some(close_pos), _) => (
                        p_rest.get(..close_pos).unwrap_or(""),
                        p_body_start + close_pos + "</port>".len(),
                    ),
                    (None, Some(bound_pos)) => (
                        p_rest.get(..bound_pos).unwrap_or(""),
                        p_body_start + bound_pos,
                    ),
                    (None, None) => (p_rest, host_body.len()),
                }
            };

            port_cursor = next_port_cursor.max(p_body_start);
            records_processed += 1;

            let Some(port_str) = extract_xml_attr(p_open_tag, "portid") else {
                continue;
            };
            let Ok(port_num_u16) = port_str.parse::<u16>() else {
                continue;
            };
            scanned_ports_for_host += 1;

            let proto = extract_xml_attr(p_open_tag, "protocol")
                .map(|p| p.to_ascii_lowercase())
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| "tcp".to_string());

            let state = if self_closing {
                extract_xml_attr(p_open_tag, "state")
            } else {
                extract_child_tag_attr(port_inner, "state", "state")
                    .or_else(|| extract_xml_attr(p_open_tag, "state"))
            };

            if !state
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("open"))
            {
                continue;
            }

            let (service_name, product, version) = if self_closing {
                (
                    extract_xml_attr(p_open_tag, "name")
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "unknown".to_string()),
                    extract_xml_attr(p_open_tag, "product").filter(|s| !s.is_empty()),
                    extract_xml_attr(p_open_tag, "version").filter(|s| !s.is_empty()),
                )
            } else {
                let svc_tag = find_xml_tag(port_inner, "service")
                    .and_then(|(s, e)| port_inner.get(s..=e))
                    .unwrap_or("");
                let name = extract_xml_attr(svc_tag, "name")
                    .or_else(|| extract_xml_attr(p_open_tag, "name"))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "unknown".to_string());
                let prod = extract_xml_attr(svc_tag, "product").filter(|s| !s.is_empty());
                let ver = extract_xml_attr(svc_tag, "version").filter(|s| !s.is_empty());
                (name, prod, ver)
            };

            let service_desc =
                format_nmap_service_desc(&service_name, product.as_deref(), version.as_deref());
            let svc_id = format!("service:{host_addr}:{port_num_u16}/{proto}");
            let mut svc_meta = Map::new();
            svc_meta.insert("host".to_string(), json!(host_addr));
            if let Some(ref hn) = hostname {
                svc_meta.insert("hostname".to_string(), json!(hn));
            }
            svc_meta.insert("port".to_string(), json!(i64::from(port_num_u16)));
            svc_meta.insert("protocol".to_string(), json!(proto));
            svc_meta.insert("service".to_string(), json!(service_name));
            if let Some(ref prod) = product {
                svc_meta.insert("product".to_string(), json!(prod));
            }
            if let Some(ref ver) = version {
                svc_meta.insert("version".to_string(), json!(ver));
            }
            svc_meta.insert("state".to_string(), json!("open"));
            svc_meta.insert("source".to_string(), json!("nmap"));

            if store
                .upsert_asset(
                    &AssetNode {
                        id: svc_id.clone(),
                        kind: AssetKind::Endpoint,
                        label: format!("{host_addr}:{port_num_u16}/{proto} ({service_desc})"),
                        metadata: Value::Object(svc_meta),
                    },
                    ts,
                )
                .is_ok()
            {
                let _ = store.add_asset_edge(&host_asset_id, &svc_id, "exposes");
                if seen_assets.insert(svc_id) {
                    assets_added += 1;
                }
                open_ports_for_host += 1;
                let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
                    id: format!("cov-nmap-{host_addr}-{port_num_u16}-{proto}"),
                    surface: format!("{host_addr}:{port_num_u16}/{proto}"),
                    risk_area: "Network & Service Discovery".to_string(),
                    outcome: CoverageOutcome::Reported.as_str().to_string(),
                    evidence: format!("nmap open port {port_num_u16}/{proto} ({service_desc})"),
                    reason: String::new(),
                    updated_at_ms: ts,
                });
                coverage_added += 1;
            }
        }

        if open_ports_for_host == 0 {
            let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
                id: format!("cov-nmap-{host_addr}"),
                surface: host_addr.clone(),
                risk_area: "Network & Service Discovery".to_string(),
                outcome: CoverageOutcome::NoIssueFound.as_str().to_string(),
                evidence: format!(
                    "nmap scan reported 0 open ports ({scanned_ports_for_host} port entries inspected)"
                ),
                reason: String::new(),
                updated_at_ms: ts,
            });
            coverage_added += 1;
        }
    }

    Ok(ScanIngestionReport {
        format: ScanFormat::NmapXml.as_str().to_string(),
        assets_added,
        findings_added: 0,
        findings_deduplicated: 0,
        coverage_added,
    })
}

fn ingest_nuclei_jsonl(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let mut assets_added = 0;
    let mut findings_added = 0;
    let mut findings_deduplicated = 0;
    let mut processed = 0usize;

    for (idx, line) in raw.lines().enumerate() {
        if processed >= MAX_INGEST_RECORDS {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        processed += 1;

        let template_id = val["template-id"]
            .as_str()
            .unwrap_or("nuclei-template")
            .to_string();
        let name = val["info"]["name"]
            .as_str()
            .unwrap_or(&template_id)
            .to_string();
        let severity = normalize_severity(val["info"]["severity"].as_str().unwrap_or("medium"));
        let matched_at = val["matched-at"]
            .as_str()
            .or_else(|| val["host"].as_str())
            .unwrap_or("unknown")
            .to_string();
        let host = val["host"].as_str().unwrap_or(&matched_at).to_string();

        let asset_id = format!("origin:{host}");
        if store
            .upsert_asset(
                &AssetNode {
                    id: asset_id.clone(),
                    kind: AssetKind::Origin,
                    label: host.clone(),
                    metadata: json!({ "host": host, "source": "nuclei" }),
                },
                ts,
            )
            .is_ok()
        {
            assets_added += 1;
        }

        let canonical_class = extract_nuclei_vuln_class(&val, &template_id);
        let fp = compute_finding_fingerprint(&canonical_class, &host, &matched_at);
        if store
            .find_finding_by_fingerprint(&fp)
            .ok()
            .flatten()
            .is_some()
        {
            findings_deduplicated += 1;
            continue;
        }

        let fid = format!("nuclei-{template_id}-{idx}");
        let rec = FindingRecord {
            id: fid.clone(),
            title: name,
            severity: severity.to_string(),
            vuln_class: canonical_class,
            status: "candidate".to_string(),
            asset_id: Some(asset_id),
            traffic_id: None,
            summary: format!("Deterministic Nuclei match `{template_id}` at `{matched_at}`."),
            poc_script: None,
            created_at_ms: ts,
        };
        if store.upsert_finding(&rec).is_ok() {
            let _ = store.upsert_finding_triage(&FindingTriageRecord {
                finding_id: fid,
                fingerprint: fp,
                poe_level: domain::PoeLevel::L1.as_str().to_string(),
                triage_status: "pending".to_string(),
                verification_note: "Ingested from nuclei JSONL; awaiting PoC replay verification."
                    .to_string(),
                updated_at_ms: ts,
            });
            findings_added += 1;
        }
    }

    Ok(ScanIngestionReport {
        format: ScanFormat::NucleiJsonl.as_str().to_string(),
        assets_added,
        findings_added,
        findings_deduplicated,
        coverage_added: 0,
    })
}

fn ingest_httpx_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let mut assets_added = 0;
    let mut coverage_added = 0;
    let mut processed = 0usize;

    for line in raw.lines() {
        if processed >= MAX_INGEST_RECORDS {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(url) = val["url"].as_str() else {
            continue;
        };
        processed += 1;

        let host = val["host"].as_str().unwrap_or(url);
        let status = val["status_code"]
            .as_i64()
            .or_else(|| val["status-code"].as_i64());
        let title = val["title"].as_str().unwrap_or("");
        let tech = val["tech"].clone();

        let id = format!("origin:{url}");
        if store
            .upsert_asset(
                &AssetNode {
                    id,
                    kind: AssetKind::Origin,
                    label: url.to_string(),
                    metadata: json!({
                        "host": host,
                        "status_code": status,
                        "title": title,
                        "tech": tech,
                        "source": "httpx"
                    }),
                },
                ts,
            )
            .is_ok()
        {
            assets_added += 1;
            let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
                id: format!("cov-httpx-{host}"),
                surface: url.to_string(),
                risk_area: "HTTP Fingerprinting".to_string(),
                outcome: CoverageOutcome::Reported.as_str().to_string(),
                evidence: format!("HTTP {status:?} title='{title}'"),
                reason: String::new(),
                updated_at_ms: ts,
            });
            coverage_added += 1;
        }
    }

    Ok(ScanIngestionReport {
        format: ScanFormat::HttpxJson.as_str().to_string(),
        assets_added,
        findings_added: 0,
        findings_deduplicated: 0,
        coverage_added,
    })
}

fn ingest_ffuf_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid ffuf JSON: {e}"))?;
    let mut assets_added = 0;
    let mut coverage_added = 0;

    if let Some(results) = val["results"].as_array() {
        for item in results.iter().take(MAX_INGEST_RECORDS) {
            let Some(url) = item["url"].as_str() else {
                continue;
            };
            let status = item["status"].as_i64();
            let length = item["length"].as_i64();
            let ep_id = format!("endpoint:ffuf:{url}");
            if store
                .upsert_asset(
                    &AssetNode {
                        id: ep_id,
                        kind: AssetKind::Endpoint,
                        label: url.to_string(),
                        metadata: json!({
                            "url": url,
                            "status_code": status,
                            "length": length,
                            "source": "ffuf"
                        }),
                    },
                    ts,
                )
                .is_ok()
            {
                assets_added += 1;
                let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
                    id: format!("cov-ffuf-{assets_added}"),
                    surface: url.to_string(),
                    risk_area: "Content Discovery".to_string(),
                    outcome: CoverageOutcome::Reported.as_str().to_string(),
                    evidence: format!("ffuf status={status:?} bytes={length:?}"),
                    reason: String::new(),
                    updated_at_ms: ts,
                });
                coverage_added += 1;
            }
        }
    }

    if assets_added == 0 {
        let target = val["config"]["url"]
            .as_str()
            .unwrap_or("ffuf-target")
            .to_string();
        let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
            id: format!("cov-ffuf-clean-{}", short_digest(&target)),
            surface: target,
            risk_area: "Content Discovery".to_string(),
            outcome: CoverageOutcome::NoIssueFound.as_str().to_string(),
            evidence: "ffuf completed with 0 discovered endpoints".to_string(),
            reason: String::new(),
            updated_at_ms: ts,
        });
        coverage_added += 1;
    }

    Ok(ScanIngestionReport {
        format: ScanFormat::FfufJson.as_str().to_string(),
        assets_added,
        findings_added: 0,
        findings_deduplicated: 0,
        coverage_added,
    })
}

fn extract_nuclei_vuln_class(val: &Value, template_id: &str) -> String {
    let cwe_candidate = val["info"]["classification"]["cwe-id"]
        .as_array()
        .and_then(|arr| arr.iter().find_map(Value::as_str))
        .or_else(|| val["info"]["classification"]["cwe-id"].as_str());
    let raw = cwe_candidate.unwrap_or(template_id);
    let normalized = domain::normalize_vuln_class(raw);
    if normalized.starts_with("cwe-") {
        normalized.to_ascii_uppercase()
    } else {
        template_id.to_string()
    }
}

fn ingest_capa_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid Capa JSON: {e}"))?;
    let Some(root) = val.as_object() else {
        return Err("Invalid Capa JSON: expected top-level object".to_string());
    };
    if !root.contains_key("meta") && !root.contains_key("rules") {
        return Err("Invalid Capa JSON: missing `meta` and `rules` objects".to_string());
    }

    let sample = &val["meta"]["sample"];
    let sha256 = sample["sha256"]
        .as_str()
        .or_else(|| sample["sha1"].as_str())
        .or_else(|| sample["md5"].as_str())
        .or_else(|| sample["path"].as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("unknown-sample");
    let sample_path = sample["path"].as_str().filter(|s| !s.trim().is_empty());
    let sample_format = val["meta"]["analysis"]["format"].as_str();
    let sample_arch = val["meta"]["analysis"]["arch"].as_str();
    let sample_os = val["meta"]["analysis"]["os"].as_str();

    let asset_id = format!("binary:{sha256}");
    let label = sample_path.unwrap_or(sha256).to_string();
    let mut meta = Map::new();
    meta.insert("sha256".to_string(), json!(sha256));
    if let Some(p) = sample_path {
        meta.insert("path".to_string(), json!(p));
    }
    if let Some(f) = sample_format {
        meta.insert("format".to_string(), json!(f));
    }
    if let Some(a) = sample_arch {
        meta.insert("arch".to_string(), json!(a));
    }
    if let Some(o) = sample_os {
        meta.insert("os".to_string(), json!(o));
    }
    meta.insert("source".to_string(), json!("capa"));

    let mut assets_added = 0usize;
    let mut findings_added = 0usize;
    let mut findings_deduplicated = 0usize;
    let mut coverage_added = 0usize;

    if store
        .upsert_asset(
            &AssetNode {
                id: asset_id.clone(),
                kind: AssetKind::BinaryArtifact,
                label,
                metadata: Value::Object(meta),
            },
            ts,
        )
        .is_ok()
    {
        assets_added += 1;
    }

    if let Some(rules) = val["rules"].as_object() {
        for (rule_name, rule_val) in rules.iter().take(MAX_INGEST_RECORDS) {
            let rule_meta = &rule_val["meta"];
            let attack_tags = extract_capa_tags(&rule_meta["attack"]);
            let mbc_tags = extract_capa_tags(&rule_meta["mbc"]);
            if rule_meta["lib"].as_bool() == Some(true)
                && attack_tags.is_empty()
                && mbc_tags.is_empty()
            {
                continue;
            }

            let display_name = rule_meta["name"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(rule_name);
            let namespace = rule_meta["namespace"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("uncategorized");

            let primary_attack_id = attack_tags.first().map(|(id, _)| id.clone());
            let primary_mbc_id = mbc_tags.first().map(|(id, _)| id.clone());
            let vuln_class = primary_attack_id
                .or(primary_mbc_id)
                .unwrap_or_else(|| format!("capa:{namespace}"));
            let severity = classify_capa_severity(namespace, &attack_tags, &mbc_tags);

            let fp = compute_finding_fingerprint(
                &format!("capa:{rule_name}"),
                &asset_id,
                &format!("/capa/{namespace}/r-{}", short_digest(rule_name)),
            );
            if store
                .find_finding_by_fingerprint(&fp)
                .ok()
                .flatten()
                .is_some()
            {
                findings_deduplicated += 1;
                continue;
            }

            let mut tag_parts = Vec::new();
            if !attack_tags.is_empty() {
                let joined = attack_tags
                    .iter()
                    .map(|(_, label)| label.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                tag_parts.push(format!("ATT&CK=[{joined}]"));
            }
            if !mbc_tags.is_empty() {
                let joined = mbc_tags
                    .iter()
                    .map(|(_, label)| label.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                tag_parts.push(format!("MBC=[{joined}]"));
            }
            let tags_suffix = if tag_parts.is_empty() {
                String::new()
            } else {
                format!(" ({})", tag_parts.join("; "))
            };

            let fid = format!("capa-{}", fp.get(..16).unwrap_or(&fp));
            let rec = FindingRecord {
                id: fid.clone(),
                title: format!("Capa capability: {}", sanitize_untrusted_text(display_name)),
                severity: severity.to_string(),
                vuln_class,
                status: "candidate".to_string(),
                asset_id: Some(asset_id.clone()),
                traffic_id: None,
                summary: format!(
                    "Deterministic Capa match `{}` in namespace `{namespace}` on `{sha256}`{tags_suffix}.",
                    sanitize_untrusted_text(rule_name)
                ),
                poc_script: None,
                created_at_ms: ts,
            };
            if store.upsert_finding(&rec).is_ok() {
                let _ = store.upsert_finding_triage(&FindingTriageRecord {
                    finding_id: fid,
                    fingerprint: fp,
                    poe_level: domain::PoeLevel::L1.as_str().to_string(),
                    triage_status: "pending".to_string(),
                    verification_note: "Ingested deterministically from Mandiant Capa JSON report."
                        .to_string(),
                    updated_at_ms: ts,
                });
                findings_added += 1;
            }
        }
    }

    let total_capabilities = findings_added + findings_deduplicated;
    let outcome = if total_capabilities > 0 {
        CoverageOutcome::Reported
    } else {
        CoverageOutcome::NoIssueFound
    };
    let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
        id: format!("cov-capa-{}", short_digest(sha256)),
        surface: asset_id,
        risk_area: "Binary Capability Analysis".to_string(),
        outcome: outcome.as_str().to_string(),
        evidence: format!("capa matched {total_capabilities} capability rule(s) on {sha256}"),
        reason: String::new(),
        updated_at_ms: ts,
    });
    coverage_added += 1;

    Ok(ScanIngestionReport {
        format: ScanFormat::CapaJson.as_str().to_string(),
        assets_added,
        findings_added,
        findings_deduplicated,
        coverage_added,
    })
}

fn ingest_floss_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid FLOSS JSON: {e}"))?;
    let Some(strings_obj) = val.get("strings").and_then(Value::as_object) else {
        return Err("Invalid FLOSS JSON: missing `strings` object".to_string());
    };

    let file_path = val["metadata"]["file_path"]
        .as_str()
        .or_else(|| val["metadata"]["sample"]["path"].as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("unknown-binary");
    let sha256 = val["metadata"]["sha256"]
        .as_str()
        .or_else(|| val["metadata"]["sample"]["sha256"].as_str())
        .filter(|s| !s.trim().is_empty());

    let sample_key = sha256.unwrap_or(file_path);
    let sample_asset_id = format!("binary:{sample_key}");

    let mut sample_meta = Map::new();
    sample_meta.insert("file_path".to_string(), json!(file_path));
    if let Some(hash) = sha256 {
        sample_meta.insert("sha256".to_string(), json!(hash));
    }
    sample_meta.insert("source".to_string(), json!("floss"));

    let mut assets_added = 0usize;
    let mut findings_added = 0usize;
    let mut findings_deduplicated = 0usize;
    let mut coverage_added = 0usize;
    let mut seen_assets: HashSet<String> = HashSet::new();

    if store
        .upsert_asset(
            &AssetNode {
                id: sample_asset_id.clone(),
                kind: AssetKind::BinaryArtifact,
                label: file_path.to_string(),
                metadata: Value::Object(sample_meta),
            },
            ts,
        )
        .is_ok()
        && seen_assets.insert(sample_asset_id.clone())
    {
        assets_added += 1;
    }

    let buckets = [
        ("decoded_strings", "decoded"),
        ("stack_strings", "stack"),
        ("tight_strings", "tight"),
    ];
    let mut processed = 0usize;

    for (json_key, bucket_label) in buckets {
        let Some(entries) = strings_obj.get(json_key).and_then(Value::as_array) else {
            continue;
        };

        for entry in entries {
            if processed >= MAX_INGEST_RECORDS {
                break;
            }
            let Some(raw_str) = entry
                .as_str()
                .or_else(|| entry.get("string").and_then(Value::as_str))
            else {
                continue;
            };
            let trimmed = raw_str.trim();
            if trimmed.is_empty() {
                continue;
            }
            processed += 1;

            if let Some(matched_pattern) = detect_prompt_injection(trimmed) {
                let digest = short_digest(trimmed);
                let safe_preview = sanitize_untrusted_text(trimmed);
                let fp = compute_finding_fingerprint(
                    "floss:prompt_injection",
                    &sample_asset_id,
                    &format!("/floss/{bucket_label}/pi-{digest}"),
                );
                if store
                    .find_finding_by_fingerprint(&fp)
                    .ok()
                    .flatten()
                    .is_some()
                {
                    findings_deduplicated += 1;
                } else {
                    let fid = format!("floss-pi-{}", fp.get(..16).unwrap_or(&fp));
                    let rec = FindingRecord {
                        id: fid.clone(),
                        title: format!(
                            "Embedded prompt-injection pattern in FLOSS {bucket_label} string"
                        ),
                        severity: "high".to_string(),
                        vuln_class: "prompt_injection".to_string(),
                        status: "candidate".to_string(),
                        asset_id: Some(sample_asset_id.clone()),
                        traffic_id: None,
                        summary: format!(
                            "Quarantined prompt-injection indicator `{matched_pattern}` in FLOSS {bucket_label} string (sha256_prefix={digest}, sanitized_preview=\"{safe_preview}\")."
                        ),
                        poc_script: None,
                        created_at_ms: ts,
                    };
                    if store.upsert_finding(&rec).is_ok() {
                        let _ = store.upsert_finding_triage(&FindingTriageRecord {
                            finding_id: fid,
                            fingerprint: fp,
                            poe_level: domain::PoeLevel::L1.as_str().to_string(),
                            triage_status: "pending".to_string(),
                            verification_note:
                                "Flagged deterministically as untrusted prompt-injection payload in binary string."
                                    .to_string(),
                            updated_at_ms: ts,
                        });
                        findings_added += 1;
                    }
                }
            }

            let extracted = extract_floss_iocs(trimmed);
            for ioc_url in extracted.urls {
                let ep_id = format!("endpoint:floss:{ioc_url}");
                if store
                    .upsert_asset(
                        &AssetNode {
                            id: ep_id.clone(),
                            kind: AssetKind::Endpoint,
                            label: ioc_url.clone(),
                            metadata: json!({
                                "url": ioc_url,
                                "bucket": bucket_label,
                                "binary": file_path,
                                "source": "floss"
                            }),
                        },
                        ts,
                    )
                    .is_ok()
                {
                    let _ = store.add_asset_edge(&sample_asset_id, &ep_id, "references_ioc");
                    if seen_assets.insert(ep_id.clone()) {
                        assets_added += 1;
                    }
                }

                let digest = short_digest(&ioc_url);
                let fp = compute_finding_fingerprint(
                    "floss:ioc_url",
                    &sample_asset_id,
                    &format!("/floss/{bucket_label}/url-{digest}"),
                );
                if store
                    .find_finding_by_fingerprint(&fp)
                    .ok()
                    .flatten()
                    .is_some()
                {
                    findings_deduplicated += 1;
                } else {
                    let fid = format!("floss-url-{}", fp.get(..16).unwrap_or(&fp));
                    let rec = FindingRecord {
                        id: fid.clone(),
                        title: format!(
                            "FLOSS {bucket_label} URL IOC: {}",
                            sanitize_untrusted_text(&ioc_url)
                        ),
                        severity: "medium".to_string(),
                        vuln_class: "floss:ioc_url".to_string(),
                        status: "candidate".to_string(),
                        asset_id: Some(ep_id),
                        traffic_id: None,
                        summary: format!(
                            "Extracted obfuscated {bucket_label} URL IOC `{}` from `{file_path}`.",
                            sanitize_untrusted_text(&ioc_url)
                        ),
                        poc_script: None,
                        created_at_ms: ts,
                    };
                    if store.upsert_finding(&rec).is_ok() {
                        let _ = store.upsert_finding_triage(&FindingTriageRecord {
                            finding_id: fid,
                            fingerprint: fp,
                            poe_level: domain::PoeLevel::L1.as_str().to_string(),
                            triage_status: "pending".to_string(),
                            verification_note: "Extracted deterministically from FLOSS JSON."
                                .to_string(),
                            updated_at_ms: ts,
                        });
                        findings_added += 1;
                    }
                }
            }

            for ioc_ip in extracted.ips {
                let ip_id = format!("origin:{ioc_ip}");
                if store
                    .upsert_asset(
                        &AssetNode {
                            id: ip_id.clone(),
                            kind: AssetKind::Origin,
                            label: ioc_ip.clone(),
                            metadata: json!({
                                "ip": ioc_ip,
                                "bucket": bucket_label,
                                "binary": file_path,
                                "source": "floss"
                            }),
                        },
                        ts,
                    )
                    .is_ok()
                {
                    let _ = store.add_asset_edge(&sample_asset_id, &ip_id, "references_ioc");
                    if seen_assets.insert(ip_id.clone()) {
                        assets_added += 1;
                    }
                }

                let digest = short_digest(&ioc_ip);
                let fp = compute_finding_fingerprint(
                    "floss:ioc_ip",
                    &sample_asset_id,
                    &format!("/floss/{bucket_label}/ip-{digest}"),
                );
                if store
                    .find_finding_by_fingerprint(&fp)
                    .ok()
                    .flatten()
                    .is_some()
                {
                    findings_deduplicated += 1;
                } else {
                    let fid = format!("floss-ip-{}", fp.get(..16).unwrap_or(&fp));
                    let rec = FindingRecord {
                        id: fid.clone(),
                        title: format!("FLOSS {bucket_label} IP IOC: {ioc_ip}"),
                        severity: "medium".to_string(),
                        vuln_class: "floss:ioc_ip".to_string(),
                        status: "candidate".to_string(),
                        asset_id: Some(ip_id),
                        traffic_id: None,
                        summary: format!(
                            "Extracted obfuscated {bucket_label} IPv4 IOC `{ioc_ip}` from `{file_path}`."
                        ),
                        poc_script: None,
                        created_at_ms: ts,
                    };
                    if store.upsert_finding(&rec).is_ok() {
                        let _ = store.upsert_finding_triage(&FindingTriageRecord {
                            finding_id: fid,
                            fingerprint: fp,
                            poe_level: domain::PoeLevel::L1.as_str().to_string(),
                            triage_status: "pending".to_string(),
                            verification_note: "Extracted deterministically from FLOSS JSON."
                                .to_string(),
                            updated_at_ms: ts,
                        });
                        findings_added += 1;
                    }
                }
            }

            for ioc_path in extracted.paths {
                let digest = short_digest(&ioc_path);
                let fp = compute_finding_fingerprint(
                    "floss:ioc_path",
                    &sample_asset_id,
                    &format!("/floss/{bucket_label}/path-{digest}"),
                );
                if store
                    .find_finding_by_fingerprint(&fp)
                    .ok()
                    .flatten()
                    .is_some()
                {
                    findings_deduplicated += 1;
                } else {
                    let safe_path = sanitize_untrusted_text(&ioc_path);
                    let fid = format!("floss-path-{}", fp.get(..16).unwrap_or(&fp));
                    let rec = FindingRecord {
                        id: fid.clone(),
                        title: format!("FLOSS {bucket_label} path IOC: {safe_path}"),
                        severity: "low".to_string(),
                        vuln_class: "floss:ioc_path".to_string(),
                        status: "candidate".to_string(),
                        asset_id: Some(sample_asset_id.clone()),
                        traffic_id: None,
                        summary: format!(
                            "Extracted obfuscated {bucket_label} path IOC `{safe_path}` from `{file_path}`."
                        ),
                        poc_script: None,
                        created_at_ms: ts,
                    };
                    if store.upsert_finding(&rec).is_ok() {
                        let _ = store.upsert_finding_triage(&FindingTriageRecord {
                            finding_id: fid,
                            fingerprint: fp,
                            poe_level: domain::PoeLevel::L1.as_str().to_string(),
                            triage_status: "pending".to_string(),
                            verification_note: "Extracted deterministically from FLOSS JSON."
                                .to_string(),
                            updated_at_ms: ts,
                        });
                        findings_added += 1;
                    }
                }
            }
        }
    }

    let total_hits = findings_added + findings_deduplicated;
    let outcome = if total_hits > 0 {
        CoverageOutcome::Reported
    } else {
        CoverageOutcome::NoIssueFound
    };
    let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
        id: format!("cov-floss-{}", short_digest(sample_key)),
        surface: sample_asset_id,
        risk_area: "Obfuscated String & IOC Extraction".to_string(),
        outcome: outcome.as_str().to_string(),
        evidence: format!(
            "floss inspected {processed} obfuscated string(s) and extracted {total_hits} IOC/security finding(s)"
        ),
        reason: String::new(),
        updated_at_ms: ts,
    });
    coverage_added += 1;

    Ok(ScanIngestionReport {
        format: ScanFormat::FlossJson.as_str().to_string(),
        assets_added,
        findings_added,
        findings_deduplicated,
        coverage_added,
    })
}

fn ingest_trivy_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid Trivy JSON: {e}"))?;
    let Some(root) = val.as_object() else {
        return Err("Invalid Trivy JSON: expected top-level object".to_string());
    };
    if !root.contains_key("Results") && !root.contains_key("SchemaVersion") {
        return Err("Invalid Trivy JSON: missing `Results` array".to_string());
    }

    let artifact_name = val["ArtifactName"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("trivy-artifact");

    let mut assets_added = 0usize;
    let mut findings_added = 0usize;
    let mut findings_deduplicated = 0usize;
    let mut coverage_added = 0usize;
    let mut processed = 0usize;
    let mut seen_assets: HashSet<String> = HashSet::new();

    if let Some(results) = val.get("Results").and_then(Value::as_array) {
        for result in results {
            if processed >= MAX_INGEST_RECORDS {
                break;
            }
            let target = result["Target"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(artifact_name);
            let result_class = result["Class"].as_str().unwrap_or("");
            let result_type = result["Type"].as_str().unwrap_or("");

            let target_kind = match result_class {
                "config" | "secret" => AssetKind::Repository,
                "os-pkgs" | "lang-pkgs" => AssetKind::PackageDependency,
                _ => AssetKind::BinaryArtifact,
            };
            let target_asset_id = format!("trivy-target:{target}");
            if store
                .upsert_asset(
                    &AssetNode {
                        id: target_asset_id.clone(),
                        kind: target_kind,
                        label: target.to_string(),
                        metadata: json!({
                            "target": target,
                            "artifact": artifact_name,
                            "class": result_class,
                            "type": result_type,
                            "source": "trivy"
                        }),
                    },
                    ts,
                )
                .is_ok()
                && seen_assets.insert(target_asset_id.clone())
            {
                assets_added += 1;
            }

            let mut target_issue_count = 0usize;

            if let Some(vulns) = result.get("Vulnerabilities").and_then(Value::as_array) {
                for vuln in vulns {
                    if processed >= MAX_INGEST_RECORDS {
                        break;
                    }
                    processed += 1;

                    let vuln_id = vuln["VulnerabilityID"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("TRIVY-VULN");
                    let pkg_name = vuln["PkgName"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("unknown-package");
                    let installed = vuln["InstalledVersion"].as_str().unwrap_or("unknown");
                    let fixed = vuln["FixedVersion"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("none");
                    let mut severity =
                        normalize_severity(vuln["Severity"].as_str().unwrap_or("info"));
                    // A distro that backported the fix reports the package as vulnerable
                    // under its upstream version; keep the row, at info, with the reason.
                    let patched = result_class == "os-pkgs"
                        && fixed != "none"
                        && backport_patched(result_type, installed, fixed) == Some(true);
                    if patched {
                        severity = "info";
                    }

                    let pkg_asset_id = format!("pkg:{target}:{pkg_name}@{installed}");
                    if store
                        .upsert_asset(
                            &AssetNode {
                                id: pkg_asset_id.clone(),
                                kind: AssetKind::PackageDependency,
                                label: format!("{pkg_name}@{installed}"),
                                metadata: json!({
                                    "target": target,
                                    "package": pkg_name,
                                    "installed_version": installed,
                                    "fixed_version": fixed,
                                    "patched_by_backport": patched,
                                    "source": "trivy"
                                }),
                            },
                            ts,
                        )
                        .is_ok()
                    {
                        let _ = store.add_asset_edge(&target_asset_id, &pkg_asset_id, "depends_on");
                        if seen_assets.insert(pkg_asset_id.clone()) {
                            assets_added += 1;
                        }
                    }

                    target_issue_count += 1;
                    let fp = compute_finding_fingerprint(
                        vuln_id,
                        target,
                        &format!("/trivy/vuln/{pkg_name}/v-{installed}"),
                    );
                    if store
                        .find_finding_by_fingerprint(&fp)
                        .ok()
                        .flatten()
                        .is_some()
                    {
                        findings_deduplicated += 1;
                        continue;
                    }

                    let title = vuln["Title"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .map_or_else(
                            || format!("{vuln_id} in {pkg_name}@{installed}"),
                            |t| format!("{vuln_id} ({pkg_name}): {}", sanitize_untrusted_text(t)),
                        );
                    let fid = format!("trivy-{}", fp.get(..16).unwrap_or(&fp));
                    let rec = FindingRecord {
                        id: fid.clone(),
                        title,
                        severity: severity.to_string(),
                        vuln_class: vuln_id.to_string(),
                        status: "candidate".to_string(),
                        asset_id: Some(pkg_asset_id),
                        traffic_id: None,
                        summary: format!(
                            "Trivy vulnerability `{vuln_id}` in `{pkg_name}` (installed={installed}, fixed={fixed}) on target `{target}`.{}",
                            if patched {
                                " The installed version is at or beyond the distro fix: patched-by-backport."
                            } else {
                                ""
                            }
                        ),
                        poc_script: None,
                        created_at_ms: ts,
                    };
                    if store.upsert_finding(&rec).is_ok() {
                        let _ = store.upsert_finding_triage(&FindingTriageRecord {
                            finding_id: fid,
                            fingerprint: fp,
                            poe_level: domain::PoeLevel::L1.as_str().to_string(),
                            triage_status: "pending".to_string(),
                            verification_note: "Ingested deterministically from Trivy JSON."
                                .to_string(),
                            updated_at_ms: ts,
                        });
                        findings_added += 1;
                    }
                }
            }

            if let Some(misconfigs) = result.get("Misconfigurations").and_then(Value::as_array) {
                for mis in misconfigs {
                    if processed >= MAX_INGEST_RECORDS {
                        break;
                    }
                    if mis["Status"].as_str().is_some_and(|s| {
                        s.eq_ignore_ascii_case("PASS") || s.eq_ignore_ascii_case("OK")
                    }) {
                        continue;
                    }
                    processed += 1;

                    let avd_id = mis["AVDID"]
                        .as_str()
                        .or_else(|| mis["ID"].as_str())
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("TRIVY-MISCONFIG");
                    let severity = normalize_severity(mis["Severity"].as_str().unwrap_or("info"));
                    let resolution = mis["Resolution"].as_str().unwrap_or("");

                    target_issue_count += 1;
                    let fp = compute_finding_fingerprint(
                        avd_id,
                        target,
                        &format!("/trivy/misconfig/{avd_id}"),
                    );
                    if store
                        .find_finding_by_fingerprint(&fp)
                        .ok()
                        .flatten()
                        .is_some()
                    {
                        findings_deduplicated += 1;
                        continue;
                    }

                    let title = mis["Title"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .map_or_else(
                            || format!("{avd_id} in {target}"),
                            |t| format!("{avd_id}: {}", sanitize_untrusted_text(t)),
                        );
                    let resolution_suffix = if resolution.trim().is_empty() {
                        String::new()
                    } else {
                        format!(" Resolution: {}", sanitize_untrusted_text(resolution))
                    };
                    let fid = format!("trivy-{}", fp.get(..16).unwrap_or(&fp));
                    let rec = FindingRecord {
                        id: fid.clone(),
                        title,
                        severity: severity.to_string(),
                        vuln_class: avd_id.to_string(),
                        status: "candidate".to_string(),
                        asset_id: Some(target_asset_id.clone()),
                        traffic_id: None,
                        summary: format!(
                            "Trivy misconfiguration `{avd_id}` on target `{target}`.{resolution_suffix}"
                        ),
                        poc_script: None,
                        created_at_ms: ts,
                    };
                    if store.upsert_finding(&rec).is_ok() {
                        let _ = store.upsert_finding_triage(&FindingTriageRecord {
                            finding_id: fid,
                            fingerprint: fp,
                            poe_level: domain::PoeLevel::L1.as_str().to_string(),
                            triage_status: "pending".to_string(),
                            verification_note: "Ingested deterministically from Trivy JSON."
                                .to_string(),
                            updated_at_ms: ts,
                        });
                        findings_added += 1;
                    }
                }
            }

            let outcome = if target_issue_count > 0 {
                CoverageOutcome::Reported
            } else {
                CoverageOutcome::NoIssueFound
            };
            let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
                id: format!("cov-trivy-{}", short_digest(target)),
                surface: target.to_string(),
                risk_area: "Dependency & Misconfiguration Scanning".to_string(),
                outcome: outcome.as_str().to_string(),
                evidence: format!("trivy reported {target_issue_count} issue(s) on {target}"),
                reason: String::new(),
                updated_at_ms: ts,
            });
            coverage_added += 1;
        }
    }

    if coverage_added == 0 {
        let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
            id: format!("cov-trivy-{}", short_digest(artifact_name)),
            surface: artifact_name.to_string(),
            risk_area: "Dependency & Misconfiguration Scanning".to_string(),
            outcome: CoverageOutcome::NoIssueFound.as_str().to_string(),
            evidence: format!("trivy scan reported 0 results for {artifact_name}"),
            reason: String::new(),
            updated_at_ms: ts,
        });
        coverage_added += 1;
    }

    Ok(ScanIngestionReport {
        format: ScanFormat::TrivyJson.as_str().to_string(),
        assets_added,
        findings_added,
        findings_deduplicated,
        coverage_added,
    })
}

#[derive(Debug, Default)]
struct SarifRuleMetadata {
    default_level: Option<String>,
    security_severity: Option<f64>,
}

fn ingest_sarif_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid SARIF JSON: {e}"))?;
    let Some(runs) = val.get("runs").and_then(Value::as_array) else {
        return Err("Invalid SARIF JSON: missing `runs` array".to_string());
    };

    let mut assets_added = 0usize;
    let mut findings_added = 0usize;
    let mut findings_deduplicated = 0usize;
    let mut coverage_added = 0usize;
    let mut processed = 0usize;
    let mut seen_assets: HashSet<String> = HashSet::new();

    for (run_idx, run) in runs.iter().enumerate() {
        if processed >= MAX_INGEST_RECORDS {
            break;
        }
        let tool_name = run["tool"]["driver"]["name"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("sarif-tool");

        let mut rules_by_id: HashMap<String, SarifRuleMetadata> = HashMap::new();
        let mut rules_by_index: Vec<(String, SarifRuleMetadata)> = Vec::new();
        if let Some(rules) = run["tool"]["driver"]["rules"].as_array() {
            for rule in rules.iter().take(MAX_INGEST_RECORDS) {
                let id = rule["id"].as_str().unwrap_or("").to_string();
                let default_level = rule["defaultConfiguration"]["level"]
                    .as_str()
                    .map(ToString::to_string);
                let security_severity =
                    parse_security_severity(&rule["properties"]["security-severity"]);
                if !id.is_empty() {
                    rules_by_id.insert(
                        id.clone(),
                        SarifRuleMetadata {
                            default_level: default_level.clone(),
                            security_severity,
                        },
                    );
                }
                rules_by_index.push((
                    id,
                    SarifRuleMetadata {
                        default_level,
                        security_severity,
                    },
                ));
            }
        }

        let mut run_findings = 0usize;

        if let Some(results) = run.get("results").and_then(Value::as_array) {
            for result in results {
                if processed >= MAX_INGEST_RECORDS {
                    break;
                }
                processed += 1;

                let rule_index = result["ruleIndex"]
                    .as_u64()
                    .and_then(|idx| usize::try_from(idx).ok());
                let rule_id = result["ruleId"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        rule_index
                            .and_then(|idx| rules_by_index.get(idx))
                            .map(|(id, _)| id.as_str())
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or("sarif-rule");

                let rule_meta = rules_by_id.get(rule_id).or_else(|| {
                    rule_index
                        .and_then(|idx| rules_by_index.get(idx))
                        .map(|(_, m)| m)
                });

                let sec_sev = parse_security_severity(&result["properties"]["security-severity"])
                    .or_else(|| rule_meta.and_then(|m| m.security_severity));
                let level = result["level"]
                    .as_str()
                    .or_else(|| rule_meta.and_then(|m| m.default_level.as_deref()))
                    .unwrap_or("warning");
                let severity = sarif_severity(level, sec_sev);

                let message = result["message"]["text"]
                    .as_str()
                    .or_else(|| result["message"]["markdown"].as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(rule_id);

                let loc0 = result
                    .get("locations")
                    .and_then(Value::as_array)
                    .and_then(|locs| locs.first());
                let uri = loc0
                    .and_then(|l| l["physicalLocation"]["artifactLocation"]["uri"].as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("unknown");
                let start_line =
                    loc0.and_then(|l| l["physicalLocation"]["region"]["startLine"].as_u64());

                let asset_id = format!("artifact:sarif:{uri}");
                if store
                    .upsert_asset(
                        &AssetNode {
                            id: asset_id.clone(),
                            kind: AssetKind::Repository,
                            label: uri.to_string(),
                            metadata: json!({
                                "uri": uri,
                                "tool": tool_name,
                                "source": "sarif"
                            }),
                        },
                        ts,
                    )
                    .is_ok()
                    && seen_assets.insert(asset_id.clone())
                {
                    assets_added += 1;
                }

                run_findings += 1;
                let loc_path = match start_line {
                    Some(line) => format!("/sarif/{uri}/line-{line}"),
                    None => format!("/sarif/{uri}"),
                };
                let fp =
                    compute_finding_fingerprint(rule_id, &format!("{tool_name}:{uri}"), &loc_path);
                if store
                    .find_finding_by_fingerprint(&fp)
                    .ok()
                    .flatten()
                    .is_some()
                {
                    findings_deduplicated += 1;
                    continue;
                }

                let loc_label = match start_line {
                    Some(line) => format!("{uri}:{line}"),
                    None => uri.to_string(),
                };
                let fid = format!("sarif-{}", fp.get(..16).unwrap_or(&fp));
                let rec = FindingRecord {
                    id: fid.clone(),
                    title: format!("[{tool_name}] {rule_id} at {loc_label}"),
                    severity: severity.to_string(),
                    vuln_class: rule_id.to_string(),
                    status: "candidate".to_string(),
                    asset_id: Some(asset_id),
                    traffic_id: None,
                    summary: format!(
                        "SARIF ({tool_name}) `{rule_id}` at `{loc_label}`: {}",
                        sanitize_untrusted_text(message)
                    ),
                    poc_script: None,
                    created_at_ms: ts,
                };
                if store.upsert_finding(&rec).is_ok() {
                    let _ = store.upsert_finding_triage(&FindingTriageRecord {
                        finding_id: fid,
                        fingerprint: fp,
                        poe_level: domain::PoeLevel::L1.as_str().to_string(),
                        triage_status: "pending".to_string(),
                        verification_note: format!(
                            "Ingested deterministically from SARIF 2.1.0 ({tool_name})."
                        ),
                        updated_at_ms: ts,
                    });
                    findings_added += 1;
                }
            }
        }

        let outcome = if run_findings > 0 {
            CoverageOutcome::Reported
        } else {
            CoverageOutcome::NoIssueFound
        };
        let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
            id: format!("cov-sarif-{}-{run_idx}", short_digest(tool_name)),
            surface: tool_name.to_string(),
            risk_area: "Static Analysis (SARIF)".to_string(),
            outcome: outcome.as_str().to_string(),
            evidence: format!("SARIF run ({tool_name}) reported {run_findings} result(s)"),
            reason: String::new(),
            updated_at_ms: ts,
        });
        coverage_added += 1;
    }

    Ok(ScanIngestionReport {
        format: ScanFormat::Sarif.as_str().to_string(),
        assets_added,
        findings_added,
        findings_deduplicated,
        coverage_added,
    })
}

pub(crate) fn normalize_severity(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "crit" => "critical",
        "high" | "error" => "high",
        "medium" | "moderate" | "med" | "warning" | "warn" => "medium",
        "low" | "note" => "low",
        _ => "info",
    }
}

fn parse_security_severity(val: &Value) -> Option<f64> {
    if let Some(n) = val.as_f64() {
        return n.is_finite().then_some(n);
    }
    if let Some(s) = val.as_str() {
        let parsed = s.trim().parse::<f64>().ok()?;
        return parsed.is_finite().then_some(parsed);
    }
    None
}

fn sarif_severity(level: &str, security_severity: Option<f64>) -> &'static str {
    if let Some(score) = security_severity {
        return if score >= 9.0 {
            "critical"
        } else if score >= 7.0 {
            "high"
        } else if score >= 4.0 {
            "medium"
        } else if score > 0.0 {
            "low"
        } else {
            "info"
        };
    }
    match level.trim().to_ascii_lowercase().as_str() {
        "error" => "high",
        "warning" => "medium",
        "note" => "low",
        _ => "info",
    }
}

fn extract_capa_tags(arr_val: &Value) -> Vec<(String, String)> {
    let Some(items) = arr_val.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items.iter().take(64) {
        if let Some(s) = item.as_str() {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                continue;
            }
            let id = extract_bracketed_id(trimmed).unwrap_or_else(|| trimmed.to_string());
            out.push((id, sanitize_untrusted_text(trimmed)));
        } else if let Some(obj) = item.as_object() {
            let id = obj
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let parts = obj
                .get("parts")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .collect::<Vec<_>>()
                        .join("::")
                })
                .filter(|s| !s.is_empty());
            let tactic_or_obj = obj
                .get("tactic")
                .or_else(|| obj.get("objective"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());
            let tech_or_beh = obj
                .get("technique")
                .or_else(|| obj.get("behavior"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());

            let desc = parts.or_else(|| match (tactic_or_obj, tech_or_beh) {
                (Some(a), Some(b)) => Some(format!("{a}::{b}")),
                (Some(a), None) => Some(a.to_string()),
                (None, Some(b)) => Some(b.to_string()),
                (None, None) => None,
            });

            match (id, desc) {
                (Some(id_str), Some(d)) => {
                    out.push((
                        id_str.to_string(),
                        format!("{id_str} ({})", sanitize_untrusted_text(&d)),
                    ));
                }
                (Some(id_str), None) => {
                    out.push((id_str.to_string(), id_str.to_string()));
                }
                (None, Some(d)) => {
                    let clean = sanitize_untrusted_text(&d);
                    out.push((clean.clone(), clean));
                }
                (None, None) => {}
            }
        }
    }
    out
}

fn extract_bracketed_id(s: &str) -> Option<String> {
    let start = s.rfind('[')? + 1;
    let end = s.get(start..)?.find(']')?;
    let candidate = s.get(start..start + end)?.trim();
    (!candidate.is_empty()).then(|| candidate.to_string())
}

fn classify_capa_severity(
    namespace: &str,
    attack_tags: &[(String, String)],
    mbc_tags: &[(String, String)],
) -> &'static str {
    let ns_lower = namespace.to_ascii_lowercase();
    let high_namespaces = [
        "anti-analysis",
        "collection",
        "command-and-control",
        "c2",
        "credential-access",
        "defense-evasion",
        "execution",
        "exfiltration",
        "impact",
        "persistence",
        "privilege-escalation",
        "inject",
        "ransomware",
        "keylog",
    ];
    if high_namespaces.iter().any(|k| ns_lower.contains(k)) {
        return "high";
    }
    if !attack_tags.is_empty() || !mbc_tags.is_empty() {
        return "medium";
    }
    "low"
}

fn detect_prompt_injection(raw: &str) -> Option<&'static str> {
    let normalized = raw
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    PROMPT_INJECTION_PATTERNS
        .iter()
        .copied()
        .find(|pat| normalized.contains(pat))
}

#[derive(Debug, Default)]
struct FlossIocSet {
    urls: Vec<String>,
    ips: Vec<String>,
    paths: Vec<String>,
}

fn extract_floss_iocs(raw: &str) -> FlossIocSet {
    let mut out = FlossIocSet::default();
    let mut seen_urls = HashSet::new();
    let mut seen_ips = HashSet::new();
    let mut seen_paths = HashSet::new();

    for raw_tok in raw.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';'
            )
    }) {
        let tok = raw_tok.trim_matches(|c: char| matches!(c, '.' | ',' | ';' | ':' | '"' | '\''));
        if tok.is_empty() {
            continue;
        }

        if let Some(url) = try_parse_ioc_url(tok) {
            if seen_urls.insert(url.clone()) {
                out.urls.push(url);
            }
            continue;
        }

        if let Some(ip) = try_parse_ioc_ipv4(tok) {
            if seen_ips.insert(ip.clone()) {
                out.ips.push(ip);
            }
            continue;
        }

        if is_ioc_path(tok) && seen_paths.insert(tok.to_string()) {
            out.paths.push(tok.to_string());
        }
    }

    out
}

fn try_parse_ioc_url(tok: &str) -> Option<String> {
    let lower = tok.to_ascii_lowercase();
    let has_scheme = lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://");
    if !has_scheme {
        return None;
    }
    let parsed = Url::parse(tok).ok()?;
    let host = parsed.host_str()?;
    if host.is_empty() {
        return None;
    }
    Some(parsed.as_str().to_string())
}

fn try_parse_ioc_ipv4(tok: &str) -> Option<String> {
    let candidate = tok.split(':').next().unwrap_or(tok);
    let ip: Ipv4Addr = candidate.parse().ok()?;
    let octets = ip.octets();
    if octets == [0, 0, 0, 0] || octets == [255, 255, 255, 255] {
        return None;
    }
    Some(ip.to_string())
}

fn is_ioc_path(tok: &str) -> bool {
    if tok.len() < 4 {
        return false;
    }
    let bytes = tok.as_bytes();
    // Windows drive path: C:\... or C:/...
    if bytes.len() >= 4
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    // Windows UNC path: \\server\share
    if tok.starts_with("\\\\") && tok.get(2..).is_some_and(|rest| rest.contains('\\')) {
        return true;
    }
    let lower = tok.to_ascii_lowercase();
    if WINDOWS_IOC_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    UNIX_IOC_PATH_PREFIXES.iter().any(|p| lower.starts_with(p))
}

pub(crate) fn sanitize_untrusted_text(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars().take(MAX_SNIPPET_CHARS) {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

fn short_digest(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let encoded = hex::encode(hasher.finalize());
    encoded.get(..16).unwrap_or(&encoded).to_string()
}

fn strip_xml_comments(raw: &str) -> String {
    if !raw.contains("<!--") {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("<!--") {
        if let Some(before) = rest.get(..start) {
            out.push_str(before);
        }
        let after_open = rest.get(start + 4..).unwrap_or("");
        if let Some(end) = after_open.find("-->") {
            rest = after_open.get(end + 3..).unwrap_or("");
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn find_xml_tag(haystack: &str, tag_name: &str) -> Option<(usize, usize)> {
    let bytes = haystack.as_bytes();
    let name_bytes = tag_name.as_bytes();
    let mut i = 0usize;

    while i + 1 + name_bytes.len() < bytes.len() {
        if bytes[i] == b'<' && bytes.get(i + 1..i + 1 + name_bytes.len()) == Some(name_bytes) {
            let after_idx = i + 1 + name_bytes.len();
            let next_byte = bytes[after_idx];
            if next_byte.is_ascii_whitespace() || next_byte == b'>' || next_byte == b'/' {
                let mut j = after_idx;
                let mut in_quote: Option<u8> = None;
                while j < bytes.len() {
                    let b = bytes[j];
                    if let Some(q) = in_quote {
                        if b == q {
                            in_quote = None;
                        }
                    } else if b == b'"' || b == b'\'' {
                        in_quote = Some(b);
                    } else if b == b'>' {
                        return Some((i, j));
                    }
                    j += 1;
                }
                return None;
            }
        }
        i += 1;
    }
    None
}

fn find_closing_tag(haystack: &str, tag_name: &str) -> Option<usize> {
    let needle = format!("</{tag_name}>");
    haystack.find(&needle)
}

fn extract_nmap_host_address(host_body: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    let mut cursor = 0usize;

    while cursor < host_body.len() {
        let Some((rel_open, rel_gt)) =
            find_xml_tag(host_body.get(cursor..).unwrap_or(""), "address")
        else {
            break;
        };
        let open_idx = cursor + rel_open;
        let close_gt = cursor + rel_gt;
        let tag = host_body.get(open_idx..=close_gt).unwrap_or("");
        cursor = close_gt + 1;

        let Some(addr) = extract_xml_attr(tag, "addr").filter(|s| !s.trim().is_empty()) else {
            continue;
        };
        let addrtype = extract_xml_attr(tag, "addrtype").unwrap_or_default();
        if addrtype.eq_ignore_ascii_case("ipv4") || addrtype.eq_ignore_ascii_case("ipv6") {
            return Some(addr);
        }
        if !addrtype.eq_ignore_ascii_case("mac") && fallback.is_none() {
            fallback = Some(addr);
        }
    }

    fallback
}

fn extract_nmap_hostname(host_body: &str) -> Option<String> {
    let (open_idx, close_gt) = find_xml_tag(host_body, "hostname")?;
    let tag = host_body.get(open_idx..=close_gt)?;
    extract_xml_attr(tag, "name").filter(|s| !s.trim().is_empty())
}

fn extract_child_tag_attr(body: &str, tag_name: &str, attr: &str) -> Option<String> {
    let (open_idx, close_gt) = find_xml_tag(body, tag_name)?;
    let tag = body.get(open_idx..=close_gt)?;
    extract_xml_attr(tag, attr)
}

fn format_nmap_service_desc(service: &str, product: Option<&str>, version: Option<&str>) -> String {
    match (product, version) {
        (Some(p), Some(v)) => format!("{service} {p} {v}"),
        (Some(p), None) => format!("{service} {p}"),
        (None, Some(v)) => format!("{service} {v}"),
        (None, None) => service.to_string(),
    }
}

fn extract_xml_attr(tag: &str, attr: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let attr_bytes = attr.as_bytes();
    if attr_bytes.is_empty() || bytes.len() < attr_bytes.len() + 3 {
        return None;
    }

    let mut i = 0usize;
    while i + attr_bytes.len() < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }

        let boundary_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b'<';
        if boundary_ok && bytes[i..].starts_with(attr_bytes) {
            let mut j = i + attr_bytes.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let quote = bytes[j];
                    let val_start = j + 1;
                    let mut val_end = val_start;
                    while val_end < bytes.len() && bytes[val_end] != quote {
                        val_end += 1;
                    }
                    if val_end < bytes.len() {
                        let raw_val = tag.get(val_start..val_end)?;
                        return Some(decode_xml_entities(raw_val));
                    }
                    return None;
                }
            }
        }
        i += 1;
    }
    None
}

fn decode_xml_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    raw.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingests_nuclei_httpx_ffuf_and_nmap_with_dedup() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;

        let nuclei = r#"{"template-id":"cors-misconfig","info":{"name":"CORS Misconfig","severity":"medium"},"host":"lab.local","matched-at":"http://lab.local/api/v1"}
{"template-id":"cors-misconfig","info":{"name":"CORS Misconfig","severity":"medium"},"host":"lab.local","matched-at":"http://lab.local/api/v1"}"#;
        let rep = ingest_scan_output(ScanFormat::NucleiJsonl, nuclei, &store)?;
        assert_eq!(rep.findings_added, 1);
        assert_eq!(rep.findings_deduplicated, 1);

        let httpx = r#"{"url":"http://127.0.0.1:3000","host":"127.0.0.1:3000","status_code":200,"title":"Practice Lab","tech":["Rust"]}"#;
        let h_rep = ingest_scan_output(ScanFormat::HttpxJson, httpx, &store)?;
        assert_eq!(h_rep.assets_added, 1);

        let ffuf =
            r#"{"results":[{"url":"http://127.0.0.1:3000/admin","status":403,"length":42}]}"#;
        let f_rep = ingest_scan_output(ScanFormat::FfufJson, ffuf, &store)?;
        assert_eq!(f_rep.assets_added, 1);

        let nmap = r#"<host><address addr="127.0.0.1" addrtype="ipv4"/><port protocol="tcp" portid="3000" state="open" name="http"/></host>"#;
        let n_rep = ingest_scan_output(ScanFormat::NmapXml, nmap, &store)?;
        assert!(n_rep.assets_added >= 2);

        for cov in store.list_coverage_entries()? {
            assert!(
                CoverageOutcome::parse(&cov.outcome).is_some(),
                "non-canonical coverage outcome: {}",
                cov.outcome
            );
        }
        Ok(())
    }

    #[test]
    fn nuclei_findings_deduplicate_against_penta_autonomous_cwe_findings()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;

        // Existing Penta autonomous finding using canonical CWE-89 on HTTPS default port
        let penta_fp = compute_finding_fingerprint(
            "CWE-89",
            "shop.lab.local",
            "https://shop.lab.local:443/api/orders/101?sort=asc&q=1",
        );
        store.upsert_finding(&FindingRecord {
            id: "penta-sqli-1".to_string(),
            title: "SQL Injection on /api/orders/{id}".to_string(),
            severity: "critical".to_string(),
            vuln_class: "CWE-89".to_string(),
            status: "verified".to_string(),
            asset_id: Some("origin:shop.lab.local".to_string()),
            traffic_id: None,
            summary: "Verified SQLi".to_string(),
            poc_script: None,
            created_at_ms: 1000,
        })?;
        store.upsert_finding_triage(&FindingTriageRecord {
            finding_id: "penta-sqli-1".to_string(),
            fingerprint: penta_fp,
            poe_level: "L3".to_string(),
            triage_status: "confirmed".to_string(),
            verification_note: "Verified by PoC replay".to_string(),
            updated_at_ms: 1000,
        })?;

        // Nuclei emits a different template-id, scheme, default port, numeric ID, query order, and fragment
        let nuclei = r#"{"template-id":"error-based-sqli","info":{"name":"Generic Error-Based SQLi","severity":"high"},"host":"http://shop.lab.local:80","matched-at":"http://shop.lab.local:80/api//orders/999/?q=test&sort=desc#row1"}"#;
        let rep = ingest_scan_output(ScanFormat::NucleiJsonl, nuclei, &store)?;
        assert_eq!(rep.findings_added, 0);
        assert_eq!(rep.findings_deduplicated, 1);
        assert_eq!(store.list_findings()?.len(), 1);
        Ok(())
    }

    #[test]
    fn scan_format_parse_supports_all_formats_and_aliases() {
        assert_eq!(ScanFormat::parse("nmap"), Some(ScanFormat::NmapXml));
        assert_eq!(ScanFormat::parse("nmap_xml"), Some(ScanFormat::NmapXml));
        assert_eq!(ScanFormat::parse("nuclei"), Some(ScanFormat::NucleiJsonl));
        assert_eq!(ScanFormat::parse("httpx"), Some(ScanFormat::HttpxJson));
        assert_eq!(ScanFormat::parse("ffuf"), Some(ScanFormat::FfufJson));
        assert_eq!(ScanFormat::parse("capa"), Some(ScanFormat::CapaJson));
        assert_eq!(ScanFormat::parse("capa_json"), Some(ScanFormat::CapaJson));
        assert_eq!(ScanFormat::parse("floss"), Some(ScanFormat::FlossJson));
        assert_eq!(ScanFormat::parse("floss_json"), Some(ScanFormat::FlossJson));
        assert_eq!(ScanFormat::parse("trivy"), Some(ScanFormat::TrivyJson));
        assert_eq!(ScanFormat::parse("trivy_json"), Some(ScanFormat::TrivyJson));
        assert_eq!(ScanFormat::parse("sarif"), Some(ScanFormat::Sarif));
        assert_eq!(ScanFormat::parse("sarif_json"), Some(ScanFormat::Sarif));
        assert_eq!(ScanFormat::parse("unknown"), None);
    }
}
