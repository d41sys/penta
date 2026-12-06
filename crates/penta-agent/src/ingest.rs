//! Prompt-injection-safe deterministic scanner output ingestion (`nmap -oX`, `nuclei -jsonl`,
//! `httpx -json`, `ffuf -of json`) inspired by ARTEX (`agent/scan_ingest.go`).
//!
//! Converts raw external scanner files directly into Asset Graph nodes, deduplicated Findings
//! (using `compute_finding_fingerprint`), and Coverage Ledger entries without passing untrusted
//! tool output through an LLM parser.

use std::time::{SystemTime, UNIX_EPOCH};

use penta_core::{
    AssetKind, AssetNode, CoverageEntryRecord, FindingRecord, FindingTriageRecord, WorkspaceStore,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::fingerprint::compute_finding_fingerprint;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanFormat {
    NmapXml,
    NucleiJsonl,
    HttpxJson,
    FfufJson,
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
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0);

    match format {
        ScanFormat::NmapXml => ingest_nmap_xml(raw_content, store, ts),
        ScanFormat::NucleiJsonl => ingest_nuclei_jsonl(raw_content, store, ts),
        ScanFormat::HttpxJson => ingest_httpx_json(raw_content, store, ts),
        ScanFormat::FfufJson => ingest_ffuf_json(raw_content, store, ts),
    }
}

fn ingest_nmap_xml(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let mut assets_added = 0;
    let mut coverage_added = 0;
    let mut current_host = String::new();

    for chunk in raw.split('<') {
        let trimmed = chunk.trim();
        if trimmed.starts_with("address ")
            && let Some(addr) = extract_xml_attr(trimmed, "addr")
        {
            current_host = addr.clone();
            let id = format!("origin:{addr}");
            if store
                .upsert_asset(
                    &AssetNode {
                        id,
                        kind: AssetKind::Origin,
                        label: addr.clone(),
                        metadata: json!({ "ip": addr, "source": "nmap" }),
                    },
                    ts,
                )
                .is_ok()
            {
                assets_added += 1;
            }
        }
        if trimmed.starts_with("port ")
            && (trimmed.contains("state=\"open\"") || raw.contains("state=\"open\""))
            && let Some(port_str) = extract_xml_attr(trimmed, "portid")
        {
            let proto = extract_xml_attr(trimmed, "protocol").unwrap_or_else(|| "tcp".to_string());
            let service =
                extract_xml_attr(trimmed, "name").unwrap_or_else(|| "service".to_string());
            let host = if current_host.is_empty() {
                "unknown".to_string()
            } else {
                current_host.clone()
            };
            let port_num = port_str.parse::<i64>().ok();
            let svc_id = format!("service:{host}:{port_str}/{proto}");
            if store
                .upsert_asset(
                    &AssetNode {
                        id: svc_id.clone(),
                        kind: AssetKind::Endpoint,
                        label: format!("{host}:{port_str}/{proto} ({service})"),
                        metadata: json!({
                            "host": host,
                            "port": port_num,
                            "protocol": proto,
                            "service": service,
                            "source": "nmap"
                        }),
                    },
                    ts,
                )
                .is_ok()
            {
                let _ = store.add_asset_edge(&format!("origin:{host}"), &svc_id, "exposes");
                assets_added += 1;
                let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
                    id: format!("cov-nmap-{host}-{port_str}"),
                    surface: format!("{host}:{port_str}/{proto}"),
                    risk_area: "Network & Service Discovery".to_string(),
                    outcome: "tested".to_string(),
                    evidence: format!("nmap open port {port_str}/{proto} ({service})"),
                    reason: String::new(),
                    updated_at_ms: ts,
                });
                coverage_added += 1;
            }
        }
    }

    Ok(ScanIngestionReport {
        format: "nmap_xml".to_string(),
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

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let template_id = val["template-id"]
            .as_str()
            .unwrap_or("nuclei-template")
            .to_string();
        let name = val["info"]["name"]
            .as_str()
            .unwrap_or(&template_id)
            .to_string();
        let severity = val["info"]["severity"]
            .as_str()
            .unwrap_or("medium")
            .to_ascii_lowercase();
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
            severity,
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
                poe_level: "L1".to_string(),
                triage_status: "pending".to_string(),
                verification_note: "Ingested from nuclei JSONL; awaiting PoC replay verification."
                    .to_string(),
                updated_at_ms: ts,
            });
            findings_added += 1;
        }
    }

    Ok(ScanIngestionReport {
        format: "nuclei_jsonl".to_string(),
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

    for line in raw.lines() {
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
                outcome: "tested".to_string(),
                evidence: format!("HTTP {:?} title='{title}'", status),
                reason: String::new(),
                updated_at_ms: ts,
            });
            coverage_added += 1;
        }
    }

    Ok(ScanIngestionReport {
        format: "httpx_json".to_string(),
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
        for item in results {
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
                    outcome: "tested".to_string(),
                    evidence: format!("ffuf status={status:?} bytes={length:?}"),
                    reason: String::new(),
                    updated_at_ms: ts,
                });
                coverage_added += 1;
            }
        }
    }

    Ok(ScanIngestionReport {
        format: "ffuf_json".to_string(),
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
    let normalized = penta_core::normalize_vuln_class(raw);
    if normalized.starts_with("cwe-") {
        normalized.to_ascii_uppercase()
    } else {
        template_id.to_string()
    }
}

fn extract_xml_attr(line: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let start = line.find(&needle)? + needle.len();
    let end = line[start..].find('"')?;
    Some(line[start..start + end].to_string())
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
}
