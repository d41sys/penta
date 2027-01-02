//! Prompt-injection-safe deterministic scanner output ingestion (`nmap -oX`, `nuclei -jsonl`,
//! `httpx -json`, `ffuf -of json`, Mandiant `capa -j`, Mandiant `floss --json`, `trivy -f json`,
//! and `SARIF 2.1.0`) inspired by ARTEX (`agent/scan_ingest.go`).
//!
//! Converts raw external scanner files directly into Asset Graph nodes, deduplicated Findings
//! (using `compute_finding_fingerprint`), and canonical 5-state Coverage Ledger entries without
//! passing untrusted tool output through an LLM parser.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{
    AssetKind, AssetNode, CoverageEntryRecord, FindingRecord, FindingTriageRecord, Imported,
    WorkspaceStore, fingerprint_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::autonomous::CoverageOutcome;
use crate::fingerprint::compute_finding_fingerprint;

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
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanIngestionReport {
    pub format: String,
    pub assets_added: usize,
    pub findings_added: usize,
    pub findings_deduplicated: usize,
    /// Findings only the proof gate had dismissed, open again as the scanner reports them.
    pub findings_reopened: usize,
    /// Results the workspace did not take; the rest of the file was still imported.
    pub findings_not_saved: usize,
    /// Why the first of those was not taken.
    pub not_saved_why: Option<String>,
    pub coverage_added: usize,
}

impl ScanIngestionReport {
    /// What became of the results that match a finding already in the workspace, such as
    /// `2 deduplicated, 1 reopened`.
    pub fn matched_findings(&self) -> String {
        let mut text = format!("{} deduplicated", self.findings_deduplicated);
        if self.findings_reopened > 0 {
            let _ = write!(text, ", {} reopened", self.findings_reopened);
        }
        if self.findings_not_saved > 0 {
            let why = self.not_saved_why.as_deref().unwrap_or_default();
            let _ = write!(text, ", {} not saved ({why})", self.findings_not_saved);
        }
        text
    }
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

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0);

    match format {
        ScanFormat::NmapXml => ingest_nmap_xml(raw_content, store, ts),
        ScanFormat::NucleiJsonl => ingest_nuclei_jsonl(raw_content, store, ts),
        ScanFormat::HttpxJson => ingest_httpx_json(raw_content, store, ts),
        ScanFormat::FfufJson => ingest_ffuf_json(raw_content, store, ts),
        ScanFormat::CapaJson => ingest_capa_json(raw_content, store, ts),
        ScanFormat::FlossJson => ingest_floss_json(raw_content, store, ts),
        ScanFormat::TrivyJson => ingest_trivy_json(raw_content, store, ts),
        ScanFormat::Sarif => ingest_sarif_json(raw_content, store, ts),
    }
}

/// The words of a record limit, after what it did to the row.
static LIMIT_REASON: LazyLock<String> =
    LazyLock::new(|| format!("Penta reads only the first {MAX_INGEST_RECORDS} records of a file"));

/// Add the finding an import came to, or note on the one that has its fingerprint that it was
/// seen again. A proof that did not hold is not a judgement: what only the proof gate dismissed
/// opens again.
fn add_finding(
    store: &WorkspaceStore,
    rec: &FindingRecord,
    fingerprint: String,
    verification_note: String,
    format: &str,
    ts: i64,
) -> Result<Imported, String> {
    let triage = FindingTriageRecord {
        finding_id: rec.id.clone(),
        fingerprint,
        poe_level: "L1".to_string(),
        triage_status: "pending".to_string(),
        verification_note,
        updated_at_ms: ts,
    };
    let seen = format!("Seen again in a {format} import.");
    store
        .import_finding(rec, &triage, &seen)
        .map_err(|e| e.to_string())
}

/// Why a row is not the whole story when the import stopped at the limit: it is `partial`, or the
/// thing was `not read`.
fn limit_reason(state: &str) -> String {
    format!("{state}: {}", *LIMIT_REASON)
}

/// The outcome of a scan with `found` results. An `incomplete` one with none is not clean.
fn imported_outcome(found: usize, incomplete: bool) -> CoverageOutcome {
    match (found, incomplete) {
        (0, true) => CoverageOutcome::NeedsFollowup,
        (0, false) => CoverageOutcome::NoIssueFound,
        _ => CoverageOutcome::Reported,
    }
}

/// Store the Coverage rows of an import, each marked partial when it stopped at the record limit.
/// Returns how many were stored.
fn store_rows(store: &WorkspaceStore, rows: Vec<CoverageEntryRecord>, limited: bool) -> usize {
    rows.into_iter()
        .filter_map(|mut row| {
            if limited && row.reason.is_empty() {
                row.reason = limit_reason("partial");
            }
            store.upsert_coverage_entry(&row).ok()
        })
        .count()
}

/// One row for the runs or targets of a file (`what`, `count` of them) past the record limit.
fn unread_rest(
    raw: &str,
    what: &str,
    count: usize,
    risk_area: &str,
    ts: i64,
) -> Option<CoverageEntryRecord> {
    let unread = count.checked_sub(MAX_INGEST_RECORDS).filter(|n| *n > 0)?;
    Some(CoverageEntryRecord {
        id: format!("cov-unread-{}", short_digest(raw)),
        surface: format!("{unread} more {what} of the file"),
        risk_area: risk_area.to_string(),
        outcome: CoverageOutcome::NeedsFollowup.as_str().to_string(),
        evidence: String::new(),
        reason: limit_reason("not read"),
        updated_at_ms: ts,
    })
}

/// One row for the lines of a file that are no result of `tool`. A file that has nothing but such
/// lines is not its output.
fn unreadable_lines(
    raw: &str,
    tool: &str,
    unreadable: usize,
    read: usize,
    risk_area: &str,
    ts: i64,
) -> Result<Option<CoverageEntryRecord>, String> {
    if unreadable == 0 {
        return Ok(None);
    }
    if read == 0 {
        return Err(format!(
            "Invalid {tool} output: no line is a JSON object of a {tool} result"
        ));
    }
    Ok(Some(CoverageEntryRecord {
        id: format!("cov-unreadable-{}", short_digest(raw)),
        surface: format!("{unreadable} line(s) of the file"),
        risk_area: risk_area.to_string(),
        outcome: CoverageOutcome::NeedsFollowup.as_str().to_string(),
        evidence: String::new(),
        reason: format!("not read: no {tool} result"),
        updated_at_ms: ts,
    }))
}

fn ingest_nmap_xml(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let cleaned = strip_xml_comments(raw);
    let xml = cleaned.as_str();

    let mut assets_added = 0usize;
    let mut rows = Vec::new();
    let mut records_processed = 0usize;
    let mut limited = false;
    let mut seen_assets: HashSet<String> = HashSet::new();

    let mut cursor = 0usize;
    let mut hosts_seen = 0usize;

    while cursor < xml.len() {
        let Some((rel_open, rel_gt)) = find_xml_tag(xml.get(cursor..).unwrap_or(""), "host") else {
            break;
        };
        if records_processed >= MAX_INGEST_RECORDS {
            limited = true;
            break;
        }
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
            limited = true;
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
        let mut cut = false;

        while port_cursor < host_body.len() {
            let Some((rel_p_open, rel_p_gt)) =
                find_xml_tag(host_body.get(port_cursor..).unwrap_or(""), "port")
            else {
                break;
            };
            if records_processed >= MAX_INGEST_RECORDS {
                cut = true;
                break;
            }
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
                rows.push(CoverageEntryRecord {
                    id: format!("cov-nmap-{host_addr}-{port_num_u16}-{proto}"),
                    surface: format!("{host_addr}:{port_num_u16}/{proto}"),
                    risk_area: "Network & Service Discovery".to_string(),
                    outcome: CoverageOutcome::Reported.as_str().to_string(),
                    evidence: format!("nmap open port {port_num_u16}/{proto} ({service_desc})"),
                    reason: String::new(),
                    updated_at_ms: ts,
                });
            }
        }

        limited |= cut;
        if open_ports_for_host == 0 {
            let down = extract_child_tag_attr(host_body, "status", "state")
                .is_some_and(|state| state.eq_ignore_ascii_case("down"));
            let unscanned = if down {
                "nmap found the host down"
            } else if !cut
                && scanned_ports_for_host == 0
                && find_xml_tag(host_body, "extraports").is_none()
            {
                "nmap scanned no port of the host"
            } else {
                ""
            };
            rows.push(CoverageEntryRecord {
                id: format!("cov-nmap-{host_addr}"),
                surface: host_addr.clone(),
                risk_area: "Network & Service Discovery".to_string(),
                outcome: imported_outcome(0, cut || !unscanned.is_empty())
                    .as_str()
                    .to_string(),
                evidence: format!(
                    "nmap scan reported 0 open ports ({scanned_ports_for_host} port entries inspected)"
                ),
                reason: unscanned.to_string(),
                updated_at_ms: ts,
            });
        }
    }

    Ok(ScanIngestionReport {
        format: ScanFormat::NmapXml.as_str().to_string(),
        assets_added,
        findings_added: 0,
        findings_deduplicated: 0,
        findings_reopened: 0,
        findings_not_saved: 0,
        not_saved_why: None,
        coverage_added: store_rows(store, rows, limited),
    })
}

const NUCLEI_RISK: &str = "Vulnerability Scanning (nuclei)";

fn ingest_nuclei_jsonl(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let mut assets_added = 0;
    let mut findings_added = 0;
    let mut findings_deduplicated = 0;
    let mut findings_not_saved = 0;
    let mut not_saved_why = None;
    let mut findings_reopened = 0;
    let mut matches = 0usize;
    let mut unreadable = 0usize;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val = serde_json::from_str::<Value>(trimmed).unwrap_or_default();
        let Some(template_id) = val["template-id"].as_str() else {
            unreadable += 1;
            continue;
        };
        matches += 1;
        if matches > MAX_INGEST_RECORDS {
            continue;
        }

        let template_id = template_id.to_string();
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
        // The request line nuclei sent says the method.
        let method = val["request"]
            .as_str()
            .and_then(|request| request.split_whitespace().next());
        let location = method.map_or_else(
            || matched_at.clone(),
            |method| format!("{method} {matched_at}"),
        );
        let fp = compute_finding_fingerprint(&canonical_class, &host, &location);
        let fid = format!("nuclei-{}", fingerprint_id(&fp));
        let rec = FindingRecord {
            id: fid.clone(),
            title: name,
            severity: severity.to_string(),
            vuln_class: canonical_class,
            status: "candidate".to_string(),
            asset_id: Some(asset_id),
            traffic_id: None,
            summary: format!("Deterministic Nuclei match `{template_id}` at `{location}`."),
            poc_script: None,
            created_at_ms: ts,
        };
        let note = "Ingested from nuclei JSONL; awaiting PoC replay verification.".to_string();
        match add_finding(store, &rec, fp, note, "nuclei", ts) {
            Ok(Imported::Added) => findings_added += 1,
            Ok(Imported::Known) => findings_deduplicated += 1,
            Ok(Imported::Reopened) => findings_reopened += 1,
            Err(why) => {
                findings_not_saved += 1;
                not_saved_why.get_or_insert(why);
            }
        }
    }

    let rows = unreadable_lines(raw, "nuclei", unreadable, matches, NUCLEI_RISK, ts)?
        .into_iter()
        .chain(unread_rest(raw, "matches", matches, NUCLEI_RISK, ts))
        .collect();

    Ok(ScanIngestionReport {
        format: ScanFormat::NucleiJsonl.as_str().to_string(),
        assets_added,
        findings_added,
        findings_deduplicated,
        findings_reopened,
        findings_not_saved,
        not_saved_why,
        coverage_added: store_rows(store, rows, false),
    })
}

const HTTPX_RISK: &str = "HTTP Fingerprinting";

fn ingest_httpx_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let mut assets_added = 0;
    let mut rows = Vec::new();
    let mut processed = 0usize;
    let mut unreadable = 0usize;
    let mut limited = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val = serde_json::from_str::<Value>(trimmed).unwrap_or_default();
        let Some(url) = val["url"].as_str() else {
            unreadable += 1;
            continue;
        };
        if processed >= MAX_INGEST_RECORDS {
            limited = true;
            break;
        }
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
            rows.push(CoverageEntryRecord {
                // Not by its host: httpx gives the address it connected to there.
                id: format!("cov-httpx-{}", short_digest(url)),
                surface: url.to_string(),
                risk_area: HTTPX_RISK.to_string(),
                outcome: CoverageOutcome::Reported.as_str().to_string(),
                evidence: format!("HTTP {status:?} title='{title}'"),
                reason: String::new(),
                updated_at_ms: ts,
            });
        }
    }

    rows.extend(unreadable_lines(
        raw, "httpx", unreadable, processed, HTTPX_RISK, ts,
    )?);

    Ok(ScanIngestionReport {
        format: ScanFormat::HttpxJson.as_str().to_string(),
        assets_added,
        findings_added: 0,
        findings_deduplicated: 0,
        findings_reopened: 0,
        findings_not_saved: 0,
        not_saved_why: None,
        coverage_added: store_rows(store, rows, limited),
    })
}

fn ingest_ffuf_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid ffuf JSON: {e}"))?;
    // A list left null is one with nothing in it.
    if !matches!(val.get("results"), Some(Value::Array(_) | Value::Null)) {
        return Err("Invalid ffuf JSON: missing `results` array".to_string());
    }
    let mut assets_added = 0;
    let mut rows = Vec::new();
    let mut limited = false;

    if let Some(results) = val["results"].as_array() {
        limited = results.len() > MAX_INGEST_RECORDS;
        for item in results.iter().take(MAX_INGEST_RECORDS) {
            let Some(url) = item["url"].as_str() else {
                continue;
            };
            let status = item["status"].as_i64();
            let length = item["length"].as_i64();
            // Results of one address differ by the Host header or by what was put in the request.
            let mut told_by = String::new();
            if let Some(host) = item["host"].as_str().filter(|host| !host.is_empty()) {
                let _ = write!(told_by, " host={host}");
            }
            let words: BTreeMap<_, _> = item["input"].as_object().into_iter().flatten().collect();
            // The hash is new in every run.
            for (name, word) in words.into_iter().filter(|(name, _)| *name != "FFUFHASH") {
                let word = word.as_str().unwrap_or_default();
                let _ = write!(told_by, " {name}={word}");
            }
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
                rows.push(CoverageEntryRecord {
                    id: format!("cov-ffuf-{}", short_digest(&format!("{url}{told_by}"))),
                    surface: url.to_string(),
                    risk_area: "Content Discovery".to_string(),
                    outcome: CoverageOutcome::Reported.as_str().to_string(),
                    evidence: format!("ffuf status={status:?} bytes={length:?}{told_by}"),
                    reason: String::new(),
                    updated_at_ms: ts,
                });
            }
        }
    }

    if assets_added == 0 {
        let target = val["config"]["url"]
            .as_str()
            .unwrap_or("ffuf-target")
            .to_string();
        rows.push(CoverageEntryRecord {
            id: format!("cov-ffuf-clean-{}", short_digest(&target)),
            surface: target,
            risk_area: "Content Discovery".to_string(),
            outcome: imported_outcome(0, limited).as_str().to_string(),
            evidence: "ffuf completed with 0 discovered endpoints".to_string(),
            reason: String::new(),
            updated_at_ms: ts,
        });
    }

    Ok(ScanIngestionReport {
        format: ScanFormat::FfufJson.as_str().to_string(),
        assets_added,
        findings_added: 0,
        findings_deduplicated: 0,
        findings_reopened: 0,
        findings_not_saved: 0,
        not_saved_why: None,
        coverage_added: store_rows(store, rows, limited),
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
    let mut findings_not_saved = 0;
    let mut not_saved_why = None;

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

    let mut limited = false;
    if let Some(rules) = val["rules"].as_object() {
        limited = rules.len() > MAX_INGEST_RECORDS;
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

            let fid = format!("capa-{}", fingerprint_id(&fp));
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
            match add_finding(
                store,
                &rec,
                fp,
                "Ingested deterministically from Mandiant Capa JSON report.".to_string(),
                "capa",
                ts,
            ) {
                Ok(Imported::Added) => findings_added += 1,
                Ok(Imported::Known | Imported::Reopened) => findings_deduplicated += 1,
                Err(why) => {
                    findings_not_saved += 1;
                    not_saved_why.get_or_insert(why);
                }
            }
        }
    }

    let total_capabilities = findings_added + findings_deduplicated + findings_not_saved;
    let row = CoverageEntryRecord {
        id: format!("cov-capa-{}", short_digest(sha256)),
        surface: asset_id,
        risk_area: "Binary Capability Analysis".to_string(),
        outcome: imported_outcome(total_capabilities, limited)
            .as_str()
            .to_string(),
        evidence: format!("capa matched {total_capabilities} capability rule(s) on {sha256}"),
        reason: String::new(),
        updated_at_ms: ts,
    };

    Ok(ScanIngestionReport {
        format: ScanFormat::CapaJson.as_str().to_string(),
        assets_added,
        findings_added,
        findings_deduplicated,
        findings_reopened: 0,
        findings_not_saved,
        not_saved_why,
        coverage_added: store_rows(store, vec![row], limited),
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
    let mut findings_not_saved = 0;
    let mut not_saved_why = None;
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
    let mut limited = false;

    for (json_key, bucket_label) in buckets {
        let Some(entries) = strings_obj.get(json_key).and_then(Value::as_array) else {
            continue;
        };

        for entry in entries {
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
            if processed >= MAX_INGEST_RECORDS {
                limited = true;
                break;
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
                let fid = format!("floss-pi-{}", fingerprint_id(&fp));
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
                match add_finding(store, &rec, fp, "Flagged deterministically as untrusted prompt-injection payload in binary string."
                                    .to_string(), "FLOSS", ts) {
                        Ok(Imported::Added) => findings_added += 1,
                        Ok(Imported::Known | Imported::Reopened) => findings_deduplicated += 1,
                        Err(why) => {
                            findings_not_saved += 1;
                            not_saved_why.get_or_insert(why);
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
                let fid = format!("floss-url-{}", fingerprint_id(&fp));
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
                match add_finding(
                    store,
                    &rec,
                    fp,
                    "Extracted deterministically from FLOSS JSON.".to_string(),
                    "FLOSS",
                    ts,
                ) {
                    Ok(Imported::Added) => findings_added += 1,
                    Ok(Imported::Known | Imported::Reopened) => findings_deduplicated += 1,
                    Err(why) => {
                        findings_not_saved += 1;
                        not_saved_why.get_or_insert(why);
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
                let fid = format!("floss-ip-{}", fingerprint_id(&fp));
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
                match add_finding(
                    store,
                    &rec,
                    fp,
                    "Extracted deterministically from FLOSS JSON.".to_string(),
                    "FLOSS",
                    ts,
                ) {
                    Ok(Imported::Added) => findings_added += 1,
                    Ok(Imported::Known | Imported::Reopened) => findings_deduplicated += 1,
                    Err(why) => {
                        findings_not_saved += 1;
                        not_saved_why.get_or_insert(why);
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
                let safe_path = sanitize_untrusted_text(&ioc_path);
                let fid = format!("floss-path-{}", fingerprint_id(&fp));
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
                match add_finding(
                    store,
                    &rec,
                    fp,
                    "Extracted deterministically from FLOSS JSON.".to_string(),
                    "FLOSS",
                    ts,
                ) {
                    Ok(Imported::Added) => findings_added += 1,
                    Ok(Imported::Known | Imported::Reopened) => findings_deduplicated += 1,
                    Err(why) => {
                        findings_not_saved += 1;
                        not_saved_why.get_or_insert(why);
                    }
                }
            }
        }
    }

    let total_hits = findings_added + findings_deduplicated + findings_not_saved;
    let row = CoverageEntryRecord {
        id: format!("cov-floss-{}", short_digest(sample_key)),
        surface: sample_asset_id,
        risk_area: "Obfuscated String & IOC Extraction".to_string(),
        outcome: imported_outcome(total_hits, limited).as_str().to_string(),
        evidence: format!(
            "floss inspected {processed} obfuscated string(s) and extracted {total_hits} IOC/security finding(s)"
        ),
        reason: String::new(),
        updated_at_ms: ts,
    };

    Ok(ScanIngestionReport {
        format: ScanFormat::FlossJson.as_str().to_string(),
        assets_added,
        findings_added,
        findings_deduplicated,
        findings_reopened: 0,
        findings_not_saved,
        not_saved_why,
        coverage_added: store_rows(store, vec![row], limited),
    })
}

const TRIVY_RISK: &str = "Dependency & Misconfiguration Scanning";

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
    let mut findings_not_saved = 0;
    let mut not_saved_why = None;
    let mut rows = Vec::new();
    let mut processed = 0usize;
    let mut seen_assets: HashSet<String> = HashSet::new();

    if let Some(results) = val.get("Results").and_then(Value::as_array) {
        rows.extend(unread_rest(raw, "targets", results.len(), TRIVY_RISK, ts));
        for result in results.iter().take(MAX_INGEST_RECORDS) {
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
            let mut cut = false;

            if let Some(vulns) = result.get("Vulnerabilities").and_then(Value::as_array) {
                for vuln in vulns {
                    if processed >= MAX_INGEST_RECORDS {
                        cut = true;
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
                    let severity = normalize_severity(vuln["Severity"].as_str().unwrap_or("info"));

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
                    let title = vuln["Title"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .map_or_else(
                            || format!("{vuln_id} in {pkg_name}@{installed}"),
                            |t| format!("{vuln_id} ({pkg_name}): {}", sanitize_untrusted_text(t)),
                        );
                    let fid = format!("trivy-{}", fingerprint_id(&fp));
                    let rec = FindingRecord {
                        id: fid.clone(),
                        title,
                        severity: severity.to_string(),
                        vuln_class: vuln_id.to_string(),
                        status: "candidate".to_string(),
                        asset_id: Some(pkg_asset_id),
                        traffic_id: None,
                        summary: format!(
                            "Trivy vulnerability `{vuln_id}` in `{pkg_name}` (installed={installed}, fixed={fixed}) on target `{target}`."
                        ),
                        poc_script: None,
                        created_at_ms: ts,
                    };
                    match add_finding(
                        store,
                        &rec,
                        fp,
                        "Ingested deterministically from Trivy JSON.".to_string(),
                        "Trivy",
                        ts,
                    ) {
                        Ok(Imported::Added) => findings_added += 1,
                        Ok(Imported::Known | Imported::Reopened) => findings_deduplicated += 1,
                        Err(why) => {
                            findings_not_saved += 1;
                            not_saved_why.get_or_insert(why);
                        }
                    }
                }
            }

            if let Some(misconfigs) = result.get("Misconfigurations").and_then(Value::as_array) {
                for mis in misconfigs {
                    if mis["Status"].as_str().is_some_and(|s| {
                        s.eq_ignore_ascii_case("PASS") || s.eq_ignore_ascii_case("OK")
                    }) {
                        continue;
                    }
                    if processed >= MAX_INGEST_RECORDS {
                        cut = true;
                        break;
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
                    let fid = format!("trivy-{}", fingerprint_id(&fp));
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
                    match add_finding(
                        store,
                        &rec,
                        fp,
                        "Ingested deterministically from Trivy JSON.".to_string(),
                        "Trivy",
                        ts,
                    ) {
                        Ok(Imported::Added) => findings_added += 1,
                        Ok(Imported::Known | Imported::Reopened) => findings_deduplicated += 1,
                        Err(why) => {
                            findings_not_saved += 1;
                            not_saved_why.get_or_insert(why);
                        }
                    }
                }
            }

            if let Some(secrets) = result.get("Secrets").and_then(Value::as_array) {
                for secret in secrets {
                    if processed >= MAX_INGEST_RECORDS {
                        cut = true;
                        break;
                    }
                    processed += 1;

                    let rule_id = secret["RuleID"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("TRIVY-SECRET");
                    let severity =
                        normalize_severity(secret["Severity"].as_str().unwrap_or("info"));
                    let line = secret["StartLine"].as_u64().unwrap_or(0);

                    target_issue_count += 1;
                    let fp = compute_finding_fingerprint(
                        rule_id,
                        target,
                        &format!("/trivy/secret/{rule_id}/line-{line}"),
                    );
                    let title = secret["Title"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .map_or_else(
                            || format!("{rule_id} in {target}"),
                            |t| format!("{} in {target}", sanitize_untrusted_text(t)),
                        );
                    // `Match` and `Code` can hold the secret itself: neither is kept.
                    let rec = FindingRecord {
                        id: format!("trivy-{}", fingerprint_id(&fp)),
                        title,
                        severity: severity.to_string(),
                        vuln_class: rule_id.to_string(),
                        status: "candidate".to_string(),
                        asset_id: Some(target_asset_id.clone()),
                        traffic_id: None,
                        summary: format!(
                            "Trivy secret `{rule_id}` on target `{target}`, line {line}."
                        ),
                        poc_script: None,
                        created_at_ms: ts,
                    };
                    match add_finding(
                        store,
                        &rec,
                        fp,
                        "Ingested deterministically from Trivy JSON.".to_string(),
                        "Trivy",
                        ts,
                    ) {
                        Ok(Imported::Added) => findings_added += 1,
                        Ok(Imported::Known | Imported::Reopened) => findings_deduplicated += 1,
                        Err(why) => {
                            findings_not_saved += 1;
                            not_saved_why.get_or_insert(why);
                        }
                    }
                }
            }

            let licenses = result["Licenses"].as_array().map_or(0, Vec::len);
            let mut reasons = Vec::new();
            if cut {
                reasons.push(limit_reason(match target_issue_count {
                    0 => "not read",
                    _ => "partial",
                }));
            }
            if licenses > 0 {
                reasons.push(format!("not read: {licenses} license result(s)"));
            }

            // A target's name repeats: every image has its "Java", and a file is scanned for
            // packages and for secrets.
            let scanned = json!([artifact_name, target, result_class, result_type]).to_string();
            let class = match result_class {
                "" => String::new(),
                class => format!(" ({class})"),
            };
            rows.push(CoverageEntryRecord {
                id: format!("cov-trivy-{}", short_digest(&scanned)),
                surface: target.to_string(),
                risk_area: TRIVY_RISK.to_string(),
                outcome: imported_outcome(target_issue_count, !reasons.is_empty())
                    .as_str()
                    .to_string(),
                evidence: format!(
                    "trivy reported {target_issue_count} issue(s) on {target}{class} of \
                     {artifact_name}"
                ),
                reason: reasons.join("; "),
                updated_at_ms: ts,
            });
        }
    }

    if rows.is_empty() {
        rows.push(CoverageEntryRecord {
            id: format!("cov-trivy-{}", short_digest(artifact_name)),
            surface: artifact_name.to_string(),
            risk_area: TRIVY_RISK.to_string(),
            outcome: CoverageOutcome::NoIssueFound.as_str().to_string(),
            evidence: format!("trivy scan reported 0 results for {artifact_name}"),
            reason: String::new(),
            updated_at_ms: ts,
        });
    }

    Ok(ScanIngestionReport {
        format: ScanFormat::TrivyJson.as_str().to_string(),
        assets_added,
        findings_added,
        findings_deduplicated,
        findings_reopened: 0,
        findings_not_saved,
        not_saved_why,
        coverage_added: store_rows(store, rows, false),
    })
}

#[derive(Debug, Default)]
struct SarifRuleMetadata {
    default_level: Option<String>,
    security_severity: Option<f64>,
}

const SARIF_RISK: &str = "Static Analysis (SARIF)";

/// Why a run's row cannot stand on its results alone.
#[derive(Debug, PartialEq, Eq)]
enum SarifProblem {
    /// The tool failed or logged an error, in the words of the ledger.
    Failed(String),
    /// The run has no list of results, not even an empty one.
    Unsaid,
    /// The import stopped before the end of the run.
    Limit,
}

/// The Coverage row of every run of one tool over one scope.
struct SarifRow {
    id: String,
    surface: String,
    tool: String,
    found: usize,
    problems: Vec<SarifProblem>,
}

impl SarifRow {
    fn into_entry(self, ts: i64) -> CoverageEntryRecord {
        let found = self.found;
        let words = |problem: &SarifProblem| match problem {
            SarifProblem::Failed(_) if found > 0 => "the run failed".to_string(),
            SarifProblem::Failed(message) => message.clone(),
            SarifProblem::Unsaid => "the file does not say the scan ran".to_string(),
            SarifProblem::Limit if found > 0 => LIMIT_REASON.clone(),
            SarifProblem::Limit => limit_reason("not read"),
        };
        let mut reason = self
            .problems
            .iter()
            .map(words)
            .collect::<Vec<_>>()
            .join("; ");
        if found > 0 && !reason.is_empty() {
            reason.insert_str(0, "partial: ");
        }
        CoverageEntryRecord {
            id: self.id,
            surface: self.surface,
            risk_area: SARIF_RISK.to_string(),
            outcome: imported_outcome(found, !self.problems.is_empty())
                .as_str()
                .to_string(),
            evidence: format!("SARIF ({}): {found} result(s) read", self.tool),
            reason,
            updated_at_ms: ts,
        }
    }
}

/// What keeps a run from standing on its results: a failed invocation, an error logged by a run
/// that found nothing, or no results at all.
fn sarif_problem(run: &Value, results: Option<&Vec<Value>>) -> Option<SarifProblem> {
    let invocations = run["invocations"].as_array().map_or(&[][..], Vec::as_slice);
    let logged = |invocation: &Value| {
        [
            "toolExecutionNotifications",
            "toolConfigurationNotifications",
        ]
        .iter()
        .filter_map(|key| invocation[*key].as_array())
        .flatten()
        .find(|note| note["level"].as_str() == Some("error"))
        .map(|note| text_of(&note["message"]["text"]).unwrap_or_default())
    };
    let words = |what: &str, message: String| match message.is_empty() {
        true => what.to_string(),
        false => format!("{what}: {message}"),
    };
    let failed: Vec<&Value> = invocations
        .iter()
        .filter(|i| i["executionSuccessful"].as_bool() == Some(false))
        .collect();
    if !failed.is_empty() {
        let message = failed.iter().find_map(|i| {
            logged(i)
                .filter(|text| !text.is_empty())
                .or_else(|| text_of(&i["processStartFailureMessage"]))
                .or_else(|| text_of(&i["exitCodeDescription"]))
        });
        return Some(SarifProblem::Failed(words(
            "the run failed",
            message.unwrap_or_default(),
        )));
    }
    if results.is_some_and(|results| !results.is_empty()) {
        return None;
    }
    match invocations.iter().find_map(logged) {
        Some(message) => Some(SarifProblem::Failed(words(
            "the run logged an error",
            message,
        ))),
        None => results.is_none().then_some(SarifProblem::Unsaid),
    }
}

/// A string of the file made safe to show, `None` when it says nothing.
fn text_of(value: &Value) -> Option<String> {
    value
        .as_str()
        .map(sanitize_untrusted_text)
        .filter(|text| !text.is_empty())
}

/// The row a run belongs to, as its id and its surface. The scope is the run's automation id, the
/// repository or the source root, whichever the run states first. An automation id is often only
/// the name of a workflow, the same in every repository, so a stated repository stays beside it.
/// A run that names no scope is known by its content.
fn sarif_scope(run: &Value, tool: &str) -> (String, String) {
    let stated = |value: &Value| {
        value
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    let automation = stated(&run["automationDetails"]["id"]);
    let repository = run["versionControlProvenance"]
        .as_array()
        .and_then(|all| all.iter().find_map(|v| stated(&v["repositoryUri"])))
        .map(without_login);
    let root = ["%SRCROOT%", "SRCROOT"]
        .iter()
        .find_map(|key| stated(&run["originalUriBaseIds"][*key]["uri"]))
        .map(without_login);
    let (identity, scope) = match (automation, repository, root) {
        (Some(id), Some(repo), _) => (json!([tool, id, repo]), format!("{id} ({repo})")),
        (Some(scope), None, _) | (None, Some(scope), _) | (None, None, Some(scope)) => {
            (json!([tool, scope]), scope)
        }
        (None, None, None) => (json!([tool, run]), "scope not stated".to_string()),
    };
    (
        format!("cov-sarif-{}", short_digest(&identity.to_string())),
        sanitize_untrusted_text(&format!("{tool}: {scope}")),
    )
}

/// `address` without the user name and password a clone address may carry.
fn without_login(address: String) -> String {
    let Ok(mut url) = Url::parse(&address) else {
        return address;
    };
    if url.username().is_empty() && url.password().is_none() {
        return address;
    }
    let cleared = url.set_username("").is_ok() && url.set_password(None).is_ok();
    if cleared { url.into() } else { String::new() }
}

/// Whether a result is no problem to import: one that passed or does not apply, one the file says
/// was suppressed, or one of an earlier run that is gone.
fn sarif_settled(result: &Value) -> bool {
    let passed = result["kind"]
        .as_str()
        .is_some_and(|kind| !matches!(kind, "fail" | "open" | "review"));
    let suppressed = result["suppressions"].as_array().is_some_and(|all| {
        !all.is_empty()
            && all
                .iter()
                .all(|one| one["status"].as_str().is_none_or(|s| s == "accepted"))
    });
    passed || suppressed || result["baselineState"].as_str() == Some("absent")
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
    let mut findings_not_saved = 0;
    let mut not_saved_why = None;
    let mut rows: Vec<SarifRow> = Vec::new();
    let mut processed = 0usize;
    let mut seen_assets: HashSet<String> = HashSet::new();

    for run in runs.iter().take(MAX_INGEST_RECORDS) {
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
        let results = run.get("results").and_then(Value::as_array);
        let mut problems: Vec<SarifProblem> = sarif_problem(run, results).into_iter().collect();

        if let Some(results) = results {
            for result in results.iter().filter(|result| !sarif_settled(result)) {
                if processed >= MAX_INGEST_RECORDS {
                    problems.push(SarifProblem::Limit);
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
                let loc_label = match start_line {
                    Some(line) => format!("{uri}:{line}"),
                    None => uri.to_string(),
                };
                let fid = format!("sarif-{}", fingerprint_id(&fp));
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
                match add_finding(
                    store,
                    &rec,
                    fp,
                    format!("Ingested deterministically from SARIF 2.1.0 ({tool_name})."),
                    "SARIF",
                    ts,
                ) {
                    Ok(Imported::Added) => findings_added += 1,
                    Ok(Imported::Known | Imported::Reopened) => findings_deduplicated += 1,
                    Err(why) => {
                        findings_not_saved += 1;
                        not_saved_why.get_or_insert(why);
                    }
                }
            }
        }

        let (id, surface) = sarif_scope(run, tool_name);
        let index = rows.iter().position(|row| row.id == id);
        let index = index.unwrap_or_else(|| {
            rows.push(SarifRow {
                id,
                surface,
                tool: tool_name.to_string(),
                found: 0,
                problems: Vec::new(),
            });
            rows.len() - 1
        });
        if let Some(row) = rows.get_mut(index) {
            row.found += run_findings;
            for problem in problems {
                if !row.problems.contains(&problem) {
                    row.problems.push(problem);
                }
            }
        }
    }

    let rest = unread_rest(raw, "runs", runs.len(), SARIF_RISK, ts);
    let rows = rows
        .into_iter()
        .map(|row| row.into_entry(ts))
        .chain(rest)
        .collect();

    Ok(ScanIngestionReport {
        format: ScanFormat::Sarif.as_str().to_string(),
        assets_added,
        findings_added,
        findings_deduplicated,
        findings_reopened: 0,
        findings_not_saved,
        not_saved_why,
        coverage_added: store_rows(store, rows, false),
    })
}

fn normalize_severity(raw: &str) -> &'static str {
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

fn sanitize_untrusted_text(raw: &str) -> String {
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
    use domain::{FindingLane, ProvenFinding, StoreError};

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
        store.upsert_finding(
            &FindingRecord {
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
            },
            domain::VerdictSource::Scan,
        )?;
        store.upsert_finding_triage(
            &FindingTriageRecord {
                finding_id: "penta-sqli-1".to_string(),
                fingerprint: penta_fp,
                poe_level: "L3".to_string(),
                triage_status: "confirmed".to_string(),
                verification_note: "Verified by PoC replay".to_string(),
                updated_at_ms: 1000,
            },
            domain::VerdictSource::Scan,
        )?;

        // Nuclei emits a different template-id, scheme, default port, numeric ID, query order, and fragment
        let nuclei = r#"{"template-id":"error-based-sqli","info":{"name":"Generic Error-Based SQLi","severity":"high"},"host":"http://shop.lab.local:80","matched-at":"http://shop.lab.local:80/api//orders/999/?q=test&sort=desc#row1"}"#;
        let rep = ingest_scan_output(ScanFormat::NucleiJsonl, nuclei, &store)?;
        assert_eq!(rep.findings_added, 0);
        assert_eq!(rep.findings_deduplicated, 1);
        assert_eq!(store.list_findings()?.len(), 1);
        Ok(())
    }

    #[test]
    fn a_nuclei_match_on_two_ports_is_two_findings() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        // Nuclei 3 names the host without its port, and a service by `host:port`.
        let scan = [
            "http://shop.lab.local:3000/login",
            "http://shop.lab.local:8080/login",
            "http://shop.lab.local/login",
            "http://shop.lab.local:80/login",
            "shop.lab.local:22",
            "shop.lab.local:2222",
        ]
        .map(|at| {
            format!(
                r#"{{"template-id":"xss-q","info":{{"name":"XSS","severity":"high"}},"host":"shop.lab.local","matched-at":"{at}"}}"#
            )
        })
        .join("\n");
        let report = ingest_scan_output(ScanFormat::NucleiJsonl, &scan, &store)?;
        assert_eq!(
            (report.findings_added, report.findings_deduplicated),
            (5, 1)
        );

        // An earlier Penta kept the one on port 22 under a key without it.
        let mut triage = store
            .list_finding_triages()?
            .into_iter()
            .find(|t| t.fingerprint.contains(":22:"))
            .ok_or("port 22")?;
        let place = triage.fingerprint.rsplit(':').next().ok_or("key")?;
        triage.fingerprint = format!("{place}:");
        store.upsert_finding_triage(&triage, domain::VerdictSource::Scan)?;
        let again = ingest_scan_output(ScanFormat::NucleiJsonl, &scan, &store)?;
        assert_eq!((again.findings_added, again.findings_deduplicated), (0, 6));
        Ok(())
    }

    /// Stores the finding `id` as the proof gate leaves one whose proof did not hold.
    fn gate_dismissed(store: &WorkspaceStore, id: &str, url: &str) -> Result<(), StoreError> {
        store
            .record_proven_finding(&ProvenFinding {
                finding: &FindingRecord {
                    id: id.to_string(),
                    title: "First try".to_string(),
                    severity: "critical".to_string(),
                    vuln_class: "CWE-79".to_string(),
                    status: "dismissed".to_string(),
                    asset_id: None,
                    traffic_id: None,
                    summary: "a proof that did not hold".to_string(),
                    poc_script: None,
                    created_at_ms: 1,
                },
                cvss4_vector: Some(
                    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                ),
                lane: FindingLane::Refuted,
                triage: &FindingTriageRecord {
                    finding_id: id.to_string(),
                    fingerprint: compute_finding_fingerprint("CWE-79", "shop.lab.local", url),
                    poe_level: "L1".to_string(),
                    triage_status: "pending".to_string(),
                    verification_note: "Dismissed: the control matched too".to_string(),
                    updated_at_ms: 1,
                },
                evidence: &[],
                replay: None,
                retest_check: None,
            })
            .map(drop)
    }

    #[test]
    fn an_import_reopens_only_what_nobody_but_the_proof_gate_dismissed()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        gate_dismissed(&store, "F-gate", "https://shop.lab.local/search?q=1")?;
        gate_dismissed(&store, "F-person", "https://shop.lab.local/help?q=1")?;
        store.set_findings_triage_state(&["F-person".to_string()], "false_positive")?;
        // A proof of an open finding that did not hold leaves a second row beside it.
        gate_dismissed(
            &store,
            "F-open-dismissed-1",
            "https://shop.lab.local/cart?q=1",
        )?;
        let mut open = store.get_finding("F-open-dismissed-1")?.ok_or("finding")?;
        open.id = "F-open".to_string();
        open.status = "candidate".to_string();
        store.upsert_finding(&open, domain::VerdictSource::Scan)?;
        store.upsert_finding_triage(
            &FindingTriageRecord {
                finding_id: "F-open".to_string(),
                fingerprint: compute_finding_fingerprint(
                    "CWE-79",
                    "shop.lab.local",
                    "https://shop.lab.local/cart?q=1",
                ),
                poe_level: "L1".to_string(),
                triage_status: "pending".to_string(),
                verification_note: String::new(),
                updated_at_ms: 2,
            },
            domain::VerdictSource::Scan,
        )?;
        let others = |store: &WorkspaceStore| -> Result<Vec<FindingRecord>, StoreError> {
            let mut all = store.list_findings()?;
            all.retain(|f| f.id != "F-gate");
            all.sort_by(|a, b| a.id.cmp(&b.id));
            Ok(all)
        };
        let before = others(&store)?;

        let scan = ["search", "help", "cart"]
            .map(|page| {
                format!(
                    r#"{{"template-id":"xss-q","info":{{"name":"Reflected XSS","severity":"high","classification":{{"cwe-id":["cwe-79"]}}}},"host":"https://shop.lab.local","matched-at":"https://shop.lab.local/{page}?q=1"}}"#
                )
            })
            .join("\n");
        let report = ingest_scan_output(ScanFormat::NucleiJsonl, &scan, &store)?;
        assert_eq!(
            (report.findings_added, report.matched_findings().as_str()),
            (0, "2 deduplicated, 1 reopened")
        );
        assert_eq!(others(&store)?, before);

        let finding = store.get_finding("F-gate")?.ok_or("finding")?;
        assert_eq!(
            (finding.title.as_str(), finding.severity.as_str()),
            ("Reflected XSS", "high")
        );
        assert_eq!(finding.status, "candidate");
        assert!(finding.summary.contains("xss-q"), "{}", finding.summary);
        let lane = store
            .list_finding_lifecycles()?
            .into_iter()
            .find(|l| l.finding_id == "F-gate")
            .map(|l| l.lane);
        assert_eq!(lane, Some(FindingLane::Candidate));
        let note = store
            .list_finding_triages()?
            .into_iter()
            .find(|t| t.finding_id == "F-gate")
            .map(|t| t.verification_note)
            .ok_or("triage")?;
        assert!(note.contains("the control matched too"), "{note}");

        // The same file again finds it open.
        let again = ingest_scan_output(ScanFormat::NucleiJsonl, &scan, &store)?;
        assert_eq!(again.matched_findings(), "3 deduplicated");
        assert_eq!(store.get_finding("F-gate")?.ok_or("finding")?, finding);
        assert_eq!(others(&store)?, before);
        Ok(())
    }

    #[test]
    fn a_second_nuclei_file_leaves_the_findings_of_the_first_alone()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        // The same template on the same line of each file.
        let scan = |host: &str| {
            format!(
                r#"{{"template-id":"xss-q","info":{{"name":"XSS on {host}","severity":"high","classification":{{"cwe-id":["cwe-79"]}}}},"host":"https://{host}","matched-at":"https://{host}/search?q=1"}}"#
            )
        };
        ingest_scan_output(ScanFormat::NucleiJsonl, &scan("a.lab.local"), &store)?;
        let first = store.list_findings()?.pop().ok_or("finding")?;
        store.set_findings_triage_state(std::slice::from_ref(&first.id), "false_positive")?;
        let first = store.get_finding(&first.id)?.ok_or("finding")?;

        let report = ingest_scan_output(ScanFormat::NucleiJsonl, &scan("b.lab.local"), &store)?;
        assert_eq!(report.findings_added, 1);
        assert_eq!(store.get_finding(&first.id)?.as_ref(), Some(&first));
        assert_eq!(store.list_findings()?.len(), 2);

        // Each file again finds its own.
        for host in ["a.lab.local", "b.lab.local"] {
            let again = ingest_scan_output(ScanFormat::NucleiJsonl, &scan(host), &store)?;
            assert_eq!(again.matched_findings(), "1 deduplicated", "{host}");
        }
        assert_eq!(store.list_findings()?.len(), 2);
        Ok(())
    }

    #[test]
    fn a_report_made_while_an_import_runs_makes_no_second_finding()
    -> Result<(), Box<dyn std::error::Error>> {
        const ROUNDS: u32 = 300;
        let dir = tempfile::tempdir()?;
        let db = dir.path().join("workspace.sqlite");
        let store = WorkspaceStore::open(&db)?;
        // As another process has it: a connection of its own.
        let other = WorkspaceStore::open(&db)?;
        let avd = |i: u32| format!("AVD-{i}");
        let start = std::sync::Arc::new(std::sync::Barrier::new(2));

        let theirs = start.clone();
        let reporter = std::thread::spawn(move || {
            // Every round is taken part in, so that a failure cannot leave the import waiting.
            let mut failed = None;
            for i in 0..ROUNDS {
                let id = avd(i);
                let fp = compute_finding_fingerprint(&id, "app", &format!("/trivy/misconfig/{id}"));
                let finding = FindingRecord {
                    id: format!("reported-{i}"),
                    title: "reported".to_string(),
                    severity: "low".to_string(),
                    vuln_class: "misconfiguration".to_string(),
                    status: "candidate".to_string(),
                    asset_id: None,
                    traffic_id: None,
                    summary: String::new(),
                    poc_script: None,
                    created_at_ms: 1,
                };
                theirs.wait();
                // Arrive at a different point of the import each round.
                let at = std::time::Instant::now()
                    + std::time::Duration::from_micros(u64::from(i % 60) * 10);
                while std::time::Instant::now() < at {
                    std::hint::spin_loop();
                }
                if let Err(e) = other.report_finding(&finding, &fp, domain::VerdictSource::Scan) {
                    failed = Some(e);
                }
            }
            failed
        });
        for i in 0..ROUNDS {
            let report = json!({ "Results": [{ "Target": "app", "Misconfigurations": [
                { "ID": avd(i), "Severity": "LOW", "Status": "FAIL" }
            ] }] })
            .to_string();
            start.wait();
            ingest_scan_output(ScanFormat::TrivyJson, &report, &store)?;
        }
        assert!(
            reporter
                .join()
                .map_err(|_| "the reporter panicked")?
                .is_none()
        );
        assert_eq!(store.list_findings()?.len(), usize::try_from(ROUNDS)?);
        Ok(())
    }

    #[test]
    fn a_result_the_workspace_refuses_is_counted_and_the_rest_imported()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let db = dir.path().join("workspace.sqlite");
        let store = WorkspaceStore::open(&db)?;
        rusqlite::Connection::open(&db)?.execute_batch(
            "CREATE TRIGGER refuse BEFORE INSERT ON findings WHEN NEW.title LIKE 'AVD-1 %'
             BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        )?;
        let misconfigs: Vec<Value> = (0..3)
            .map(|i| json!({ "ID": format!("AVD-{i}"), "Severity": "LOW", "Status": "FAIL" }))
            .collect();
        let report = json!({ "Results": [{ "Target": "app", "Misconfigurations": misconfigs }] });
        let done = ingest_scan_output(ScanFormat::TrivyJson, &report.to_string(), &store)?;
        assert_eq!((done.findings_added, done.findings_not_saved), (2, 1));
        let said = done.matched_findings();
        assert!(said.starts_with("0 deduplicated, 1 not saved ("), "{said}");
        assert!(said.contains("refused"), "{said}");
        assert_eq!(store.list_findings()?.len(), 2);
        Ok(())
    }

    /// Imports `file` into a new workspace.
    fn import(
        format: ScanFormat,
        file: &str,
    ) -> Result<(WorkspaceStore, ScanIngestionReport), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let report = ingest_scan_output(format, file, &store)?;
        Ok((store, report))
    }

    #[test]
    fn a_trivy_secret_is_a_finding_without_its_text() -> Result<(), Box<dyn std::error::Error>> {
        let secret = json!({ "RuleID": "aws-access-key-id", "Title": "AWS Access Key ID",
            "Severity": "CRITICAL", "StartLine": 3, "Match": "key = AKIA-THE-SECRET" });
        let file = json!({ "Results": [
            { "Target": ".env", "Class": "secret", "Secrets": [secret] },
            { "Target": "pkgs", "Class": "license", "Licenses": [{ "Name": "GPL-3.0" }] },
        ] })
        .to_string();
        let (store, _) = import(ScanFormat::TrivyJson, &file)?;
        let findings = store.list_findings()?;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, "critical");
        assert!(!format!("{findings:?}").contains("AKIA"), "{findings:?}");
        let mut rows: Vec<_> = store
            .list_coverage_entries()?
            .into_iter()
            .map(|r| (r.surface, r.outcome))
            .collect();
        rows.sort();
        let row = |surface: &str, outcome: &str| (surface.to_string(), outcome.to_string());
        assert_eq!(
            rows,
            [row(".env", "reported"), row("pkgs", "needs_followup")]
        );
        Ok(())
    }

    #[test]
    fn an_nmap_host_is_clean_only_when_its_ports_were_scanned()
    -> Result<(), Box<dyn std::error::Error>> {
        let closed = r#"<ports><extraports state="closed" count="1000"/></ports>"#;
        for (state, ports, outcome) in [
            ("up", "", "needs_followup"),
            ("down", "", "needs_followup"),
            ("up", closed, "no_issue_found"),
        ] {
            let file = format!(
                r#"<host><status state="{state}"/><address addr="10.0.0.1" addrtype="ipv4"/>{ports}</host>"#
            );
            let (store, _) = import(ScanFormat::NmapXml, &file)?;
            let rows = store.list_coverage_entries()?;
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows[0].outcome, outcome,
                "{state} {ports}: {}",
                rows[0].reason
            );
        }
        Ok(())
    }

    #[test]
    fn a_file_that_is_not_ffufs_is_refused_and_an_empty_run_is_clean()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(import(ScanFormat::FfufJson, "{}").is_err());
        for empty in [r#"{"results":[]}"#, r#"{"results":null}"#] {
            let (store, _) = import(ScanFormat::FfufJson, empty)?;
            assert_eq!(store.list_coverage_entries()?[0].outcome, "no_issue_found");
        }
        Ok(())
    }

    #[test]
    fn what_an_import_of_lines_left_out_is_in_coverage() -> Result<(), Box<dyn std::error::Error>> {
        let nuclei = |i: usize| {
            format!(r#"{{"template-id":"t","host":"h.lab","matched-at":"http://h.lab/p{i}x"}}"#)
        };
        let many: String = (0..=MAX_INGEST_RECORDS).map(|i| nuclei(i) + "\n").collect();
        let (store, report) = import(ScanFormat::NucleiJsonl, &many)?;
        assert_eq!(report.coverage_added, 1);
        let rows = store.list_coverage_entries()?;
        assert_eq!(rows[0].surface, "1 more matches of the file");
        assert_eq!(rows[0].outcome, "needs_followup");

        for (format, good) in [
            (ScanFormat::NucleiJsonl, nuclei(1)),
            (
                ScanFormat::HttpxJson,
                r#"{"url":"http://h.lab"}"#.to_string(),
            ),
        ] {
            let (store, _) = import(format, &format!("{good}\n{{\"cut"))?;
            let rows = store.list_coverage_entries()?;
            assert!(
                rows.iter()
                    .any(|r| r.surface == "1 line(s) of the file" && r.outcome == "needs_followup"),
                "{rows:?}"
            );
            // The tool's other export, one array, and any other file.
            assert!(import(format, &format!("[{good}]")).is_err());
            // A run that found nothing writes nothing.
            assert!(import(format, "")?.0.list_coverage_entries()?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn only_open_sarif_results_become_findings() -> Result<(), Box<dyn std::error::Error>> {
        let result = |line: usize, extra: Value| {
            let mut result = json!({ "ruleId": "r", "message": { "text": "m" },
                "locations": [{ "physicalLocation": {
                    "artifactLocation": { "uri": "a.rs" }, "region": { "startLine": line } } }] });
            if let (Some(all), Some(extra)) = (result.as_object_mut(), extra.as_object()) {
                all.extend(extra.clone());
            }
            result
        };
        let results = [
            result(1, json!({ "kind": "fail" })),
            result(2, json!({ "kind": "pass" })),
            result(3, json!({ "suppressions": [{ "kind": "inSource" }] })),
            result(
                4,
                json!({ "suppressions": [{ "kind": "external", "status": "rejected" }] }),
            ),
            result(5, json!({ "baselineState": "absent" })),
            result(6, json!({ "suppressions": [] })),
        ];
        let file =
            json!({ "runs": [{ "tool": { "driver": { "name": "s" } }, "results": results }] });
        let (store, _) = import(ScanFormat::Sarif, &file.to_string())?;
        let mut titles: Vec<_> = store
            .list_findings()?
            .into_iter()
            .map(|f| f.title)
            .collect();
        titles.sort();
        assert_eq!(
            titles,
            ["[s] r at a.rs:1", "[s] r at a.rs:4", "[s] r at a.rs:6"]
        );
        Ok(())
    }

    #[test]
    fn nuclei_tells_two_methods_apart_and_a_rerun_adds_nothing()
    -> Result<(), Box<dyn std::error::Error>> {
        let line = |method: &str| {
            format!(
                r#"{{"template-id":"idor-check","info":{{"severity":"high"}},"host":"http://h.lab","matched-at":"http://h.lab/Items/1","request":"{method} /Items/1 HTTP/1.1"}}"#
            )
        };
        let both = format!("{}\n{}", line("GET"), line("DELETE"));
        let store = WorkspaceStore::open_in_memory()?;
        assert_eq!(
            ingest_scan_output(ScanFormat::NucleiJsonl, &both, &store)?.findings_added,
            2
        );
        let again = ingest_scan_output(ScanFormat::NucleiJsonl, &both, &store)?;
        assert_eq!((again.findings_added, again.findings_deduplicated), (0, 2));
        assert_eq!(store.list_findings()?.len(), 2);
        Ok(())
    }
}
